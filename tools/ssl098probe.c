// A minimal HTTPS client on OpenSSL's own API, for tools/openssl098-selftest.sh.
//
// build-macos.sh builds it three ways from this one file:
//   ssl098probe    against the SDK's -lssl -lcrypto, i.e. Apple's /usr/lib/libssl.0.9.8.dylib,
//                  which is what the 0.9.8 hooks are for
//   ssl098private  against copies of the same two dylibs under another install name (build/
//                  private098/), which the hooks must never touch
//   ssl35probe     against the build's own OpenSSL 3.5, statically, which they must never touch
//
//   ssl098probe [-n] [-k] [-C cafile] [-j threads] [-r repeats] [-b bufsize] URL [URL...]
//     -n  non-blocking socket: the handshake and I/O wait out SSL_ERROR_WANT_READ/WRITE
//     -k  SSL_VERIFY_NONE; by default SSL_VERIFY_PEER, against -C or the default verify paths
//     -C  a CA file, through SSL_CTX_load_verify_locations
//     -j  threads, all sharing one SSL_CTX (default 1)
//     -r  requests per thread (default 1), all on one SSL reset with SSL_clear between them;
//         request i goes to URL i modulo the number given
//     -b  the SSL_read buffer size (default 16384)
//
// Each request prints its status line, body bytes, the body's sha256, SSL_get_version, the
// cipher, the peer's subject and SSL_get_verify_result. Exits 0 only when every request was
// answered 2xx or 3xx.

#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/sha.h>
#include <openssl/x509.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

#define LEGACY_API (OPENSSL_VERSION_NUMBER < 0x10100000L)

static int opt_nonblock, opt_insecure, opt_threads = 1, opt_repeats = 1, opt_bufsize = 16384;
static const char *opt_cafile;
static char **urls;
static int nurls;
static SSL_CTX *ctx;
static pthread_mutex_t out_lock = PTHREAD_MUTEX_INITIALIZER;
static int n_ok;

struct url { char host[256]; char port[8]; char path[1024]; };

static int parse_url(const char *s, struct url *u) {
    if (strncmp(s, "https://", 8)) return -1;
    s += 8;
    const char *path = strchr(s, '/'), *end = path ? path : s + strlen(s);
    const char *colon = memchr(s, ':', (size_t)(end - s));
    size_t hl = (size_t)((colon ? colon : end) - s);
    if (!hl || hl >= sizeof u->host) return -1;
    memcpy(u->host, s, hl); u->host[hl] = 0;
    snprintf(u->port, sizeof u->port, "%.*s", colon ? (int)(end - colon - 1) : 3, colon ? colon + 1 : "443");
    snprintf(u->path, sizeof u->path, "%s", path ? path : "/");
    return 0;
}

static int dial(const struct url *u) {
    struct addrinfo hints = { 0 }, *ai, *p;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(u->host, u->port, &hints, &ai)) return -1;
    int fd = -1;
    for (p = ai; p; p = p->ai_next) {
        fd = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (fd < 0) continue;
        if (!connect(fd, p->ai_addr, p->ai_addrlen)) break;
        close(fd); fd = -1;
    }
    freeaddrinfo(ai);
    if (fd >= 0 && opt_nonblock) fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
    return fd;
}

// After a call returned rv <= 0: waits on the socket when that was a would-block and says to
// call again (1), or reports the SSL_get_error code that ended it (0, *err set).
static int again(SSL *ssl, int fd, int rv, int *err) {
    int e = SSL_get_error(ssl, rv);
    if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) { *err = e; return 0; }
    fd_set set; FD_ZERO(&set); FD_SET(fd, &set);
    struct timeval tv = { 30, 0 };
    if (select(fd + 1, e == SSL_ERROR_WANT_READ ? &set : NULL,
               e == SSL_ERROR_WANT_WRITE ? &set : NULL, NULL, &tv) <= 0) { *err = e; return 0; }
    return 1;
}

static void report_error(const char *what, int err) {
    unsigned long e = ERR_get_error();
    char buf[256] = "";
    if (e) ERR_error_string_n(e, buf, sizeof buf);
    fprintf(stderr, "%s failed: SSL_get_error %d, errno %d%s%s\n", what, err, errno, *buf ? ", " : "", buf);
}

static int request(SSL *ssl, const struct url *u, int tag) {
    int fd = dial(u), err = 0, rv, ok = 0;
    if (fd < 0) { fprintf(stderr, "connect %s:%s failed\n", u->host, u->port); return 0; }
    SSL_set_fd(ssl, fd);
#ifdef SSL_CTRL_SET_TLSEXT_HOSTNAME
    struct in_addr a4; struct in6_addr a6;
    if (inet_pton(AF_INET, u->host, &a4) != 1 && inet_pton(AF_INET6, u->host, &a6) != 1)
        SSL_set_tlsext_host_name(ssl, u->host);
#endif
    while ((rv = SSL_connect(ssl)) <= 0)
        if (!again(ssl, fd, rv, &err)) { report_error("SSL_connect", err); goto out; }

    char req[1400];
    int reqlen = snprintf(req, sizeof req, "GET %s HTTP/1.0\r\nHost: %s\r\nUser-Agent: ssl098probe\r\n"
                          "Connection: close\r\n\r\n", u->path, u->host);
    for (int off = 0; off < reqlen; ) {
        if ((rv = SSL_write(ssl, req + off, reqlen - off)) > 0) { off += rv; continue; }
        if (!again(ssl, fd, rv, &err)) { report_error("SSL_write", err); goto out; }
    }

    // The first byte is peeked before it is read, so SSL_peek is exercised on every request.
    char peek;
    while ((rv = SSL_peek(ssl, &peek, 1)) <= 0)
        if (!again(ssl, fd, rv, &err)) { report_error("SSL_peek", err); goto out; }

    char *buf = malloc((size_t)opt_bufsize), head[8192] = "", status[256];
    if (!buf) { fprintf(stderr, "cannot allocate a %d-byte buffer\n", opt_bufsize); exit(2); }
    size_t hlen = 0; long body = -1;
    SHA256_CTX sha; SHA256_Init(&sha);
    for (;;) {
        // As curl does: wait on the socket only when SSL_pending says nothing is buffered.
        if (opt_nonblock && SSL_pending(ssl) <= 0) {
            fd_set set; FD_ZERO(&set); FD_SET(fd, &set);
            struct timeval tv = { 30, 0 };
            select(fd + 1, &set, NULL, NULL, &tv);
        }
        rv = SSL_read(ssl, buf, opt_bufsize);
        if (rv <= 0) {
            if (again(ssl, fd, rv, &err)) continue;
            // The end of the response: a close_notify, or a peer that just hangs up.
            if (err != SSL_ERROR_ZERO_RETURN && !(err == SSL_ERROR_SYSCALL && rv == 0))
                report_error("SSL_read", err);
            break;
        }
        const char *p = buf; size_t n = (size_t)rv;
        if (body < 0) {   // still in the headers
            size_t take = n < sizeof head - 1 - hlen ? n : sizeof head - 1 - hlen;
            memcpy(head + hlen, p, take); hlen += take; head[hlen] = 0;
            char *eoh = strstr(head, "\r\n\r\n");
            if (!eoh) { if (hlen == sizeof head - 1) break; continue; }
            size_t hdr = (size_t)(eoh + 4 - head), before = hlen - take;
            p += hdr - before; n -= hdr - before; body = 0;
        }
        SHA256_Update(&sha, p, n); body += (long)n;
    }
    free(buf);
    unsigned char md[SHA256_DIGEST_LENGTH]; SHA256_Final(md, &sha);
    char hex[2 * SHA256_DIGEST_LENGTH + 1];
    for (int i = 0; i < SHA256_DIGEST_LENGTH; i++) sprintf(hex + 2 * i, "%02x", md[i]);
    size_t sl = strcspn(head, "\r\n");
    snprintf(status, sizeof status, "%.*s", (int)sl, head);
    const char *sp = strchr(status, ' ');
    ok = body >= 0 && sp && (sp[1] == '2' || sp[1] == '3');

    long vr = SSL_get_verify_result(ssl);
    X509 *peer = SSL_get_peer_certificate(ssl);
    char subject[256] = "(none)";
    if (peer) { X509_NAME_oneline(X509_get_subject_name(peer), subject, sizeof subject); X509_free(peer); }
    const SSL_CIPHER *cipher = SSL_get_current_cipher(ssl);
    pthread_mutex_lock(&out_lock);
    char pre[16] = "";
    if (opt_threads > 1 || opt_repeats > 1) snprintf(pre, sizeof pre, "[%d] ", tag);
    printf("%sstatus: %s\n%sbytes: %ld\n%ssha256: %s\n%sversion: %s\n%scipher: %s\n%speer: %s\n%sverify: %ld %s\n",
           pre, status, pre, body < 0 ? 0 : body, pre, hex, pre, SSL_get_version(ssl),
           pre, cipher ? SSL_CIPHER_get_name(cipher) : "(none)", pre, subject,
           pre, vr, X509_verify_cert_error_string(vr));
    pthread_mutex_unlock(&out_lock);

    while ((rv = SSL_shutdown(ssl)) < 0)
        if (!again(ssl, fd, rv, &err)) break;
out:
    close(fd);
    return ok;
}

static void *worker(void *arg) {
    int t = (int)(long)arg, ok = 0;
    SSL *ssl = SSL_new(ctx);
    for (int i = 0; i < opt_repeats; i++) {
        if (i) SSL_clear(ssl);
        struct url u;
        if (parse_url(urls[i % nurls], &u)) { fprintf(stderr, "not an https URL: %s\n", urls[i % nurls]); continue; }
        ok += request(ssl, &u, t * opt_repeats + i);
    }
    SSL_free(ssl);
    pthread_mutex_lock(&out_lock); n_ok += ok; pthread_mutex_unlock(&out_lock);
    return NULL;
}

#if LEGACY_API
// 0.9.8 is thread-safe only once the application supplies its locks; 1.1 and later keep their own.
static pthread_mutex_t *locks;
static void lock_cb(int mode, int n, const char *file, int line) {
    (void)file; (void)line;
    if (mode & CRYPTO_LOCK) pthread_mutex_lock(&locks[n]); else pthread_mutex_unlock(&locks[n]);
}
static unsigned long id_cb(void) { return (unsigned long)pthread_self(); }
#endif

int main(int argc, char **argv) {
    int c;
    while ((c = getopt(argc, argv, "nkC:j:r:b:")) != -1) {
        switch (c) {
        case 'n': opt_nonblock = 1; break;
        case 'k': opt_insecure = 1; break;
        case 'C': opt_cafile = optarg; break;
        case 'j': opt_threads = atoi(optarg); break;
        case 'r': opt_repeats = atoi(optarg); break;
        case 'b': opt_bufsize = atoi(optarg); break;
        default: goto usage;
        }
    }
    urls = argv + optind; nurls = argc - optind;
    if (nurls < 1 || opt_threads < 1 || opt_repeats < 1 || opt_bufsize < 1) {
    usage:
        fprintf(stderr, "usage: %s [-n] [-k] [-C cafile] [-j threads] [-r repeats] [-b bufsize] URL [URL...]\n", argv[0]);
        return 2;
    }

    SSL_library_init();
    SSL_load_error_strings();
#if LEGACY_API
    locks = calloc((size_t)CRYPTO_num_locks(), sizeof *locks);
    for (int i = 0; i < CRYPTO_num_locks(); i++) pthread_mutex_init(&locks[i], NULL);
    CRYPTO_set_locking_callback(lock_cb);
    CRYPTO_set_id_callback(id_cb);
#endif
    ctx = SSL_CTX_new(SSLv23_client_method());
    if (opt_cafile && !SSL_CTX_load_verify_locations(ctx, opt_cafile, NULL)) {
        fprintf(stderr, "cannot load %s\n", opt_cafile);
        return 2;
    }
    if (!opt_cafile) SSL_CTX_set_default_verify_paths(ctx);
    SSL_CTX_set_verify(ctx, opt_insecure ? SSL_VERIFY_NONE : SSL_VERIFY_PEER, NULL);

    pthread_t *th = calloc((size_t)opt_threads, sizeof *th);
    for (int t = 0; t < opt_threads; t++) pthread_create(&th[t], NULL, worker, (void *)(long)t);
    for (int t = 0; t < opt_threads; t++) pthread_join(th[t], NULL);
    SSL_CTX_free(ctx);
    int total = opt_threads * opt_repeats;
    printf("ok: %d/%d\n", n_ok, total);
    return n_ok == total ? 0 : 1;
}
