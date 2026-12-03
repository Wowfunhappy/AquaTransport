// A minimal HTTPS client on OpenSSL's own API, for tools/openssl098-selftest.sh.
//
// build-macos.sh builds it three ways from this one file:
//   ssl098probe    against the SDK's -lssl -lcrypto, i.e. Apple's /usr/lib/libssl.0.9.8.dylib,
//                  which is what the 0.9.8 hooks are for
//   ssl098private  against copies of the same two dylibs under another install name (build/
//                  private098/), which the hooks must never touch
//   ssl35probe     against the build's own OpenSSL 3.5, statically, which they must never touch
//
//   ssl098probe [-n] [-k] [-C cafile] [-j threads] [-r repeats] [-N | -F] [-H] [-E] [-S] [-b bufsize]
//               [-v | -V | -O | -W] [-A] [-X] [-Y] [-Z] [-P] [-D depth] [-L] [-R] [-I n] [-T] [-G | -1] [-h]
//               [-M] [-Q] [-U] [-s] [-w] [-B | -K] [-m n[,n...]] URL [URL...]
//     -n  non-blocking socket: the handshake and I/O wait out SSL_ERROR_WANT_READ/WRITE
//     -k  SSL_VERIFY_NONE; by default SSL_VERIFY_PEER, against -C or the default verify paths
//     -C  a CA file, through SSL_CTX_load_verify_locations
//     -j  threads, all sharing one SSL_CTX (default 1: the requests run on the main thread)
//     -r  requests per thread (default 1), all on one SSL reset with SSL_clear between them;
//         request i goes to URL i modulo the number given
//     -N  with -r: no SSL_clear between requests, only a new SSL_set_fd -- legal, since 0.9.8's
//         SSL_connect clears an SSL that has finished a handshake by itself
//     -F  with -r: a new SSL for each request, the old one freed inside libssl (through a
//         BIO_f_ssl with BIO_CLOSE, so SSL_free is never called by name); up to 16 are made
//         to land one at the old one's address, and "ssl at the same address" says when one did
//     -H  SSL_do_handshake again once SSL_connect has finished: a no-op on a finished connection
//     -E  leave an error on the thread's queue before each connect (a PEM read of junk), as a
//         failed load does in real programs; SSL_connect clears the queue, so nothing changes
//     -S  SSL_set_fd again, with the same descriptor, once the handshake is done: the same socket
//     -b  the SSL_read buffer size (default 16384)
//     -v  a verify callback (SSL_CTX_set_verify) that prints each call -- depth, preverify_ok,
//         error, the chain's length, the certificate's subject, whether the SSL is found through
//         the X509_STORE_CTX's ex_data -- and returns preverify_ok, as most callers' do
//     -V  as -v, but rejecting depth 0 whatever preverify_ok says: SSL_connect must then fail
//     -O  as -v, but at depth 0 overriding errors 10, 18 and 20 (preverify_ok 0, returns 1), then
//         rejecting depth 0 on its preverify_ok 1 call -- which 0.9.8 makes after an overridden
//         error, the error still set: the order of calls and errors is the check's own
//     -W  as -v, but returning 1 to every call: every error 0.9.8's check finds, in its order
//     -A  an application verify callback (SSL_CTX_set_cert_verify_callback) that runs
//         X509_verify_cert itself; -X  CRL checking on the context's store (X509_STORE_set_flags);
//     -Y  CRL checking on each SSL's own X509_VERIFY_PARAM, written directly as 0.9.8 callers do;
//     -Z  X509_V_FLAG_CRL_CHECK_ALL on the context's store, which Ruby 2.0's default store sets
//         alone (with -X, the two together);
//     -P  SSL_CTX_set_purpose to SSL client, which a server's certificate fails;
//     -D  SSL_CTX_set_verify_depth
//     -L  load CoreFoundation on the main thread first, as a process that links it has it loaded
//     -R  with -r: each request's SSL_get1_session goes to every later request's SSL_set_session
//         (the latest one SSL_get1_session gave), as curl's session cache does; each request
//         prints whether SSL_get1_session and SSL_get_session gave one, and SSL_session_reused
//     -I  an info callback (SSL_set_info_callback) on the first n requests, taken off again for
//         the rest: those are 0.9.8's own handshakes, so with -R their sessions are real ones, and
//         with -N a later request resumes on stock before one that bridges
//     -T  SSL_set_connect_state before each SSL_connect, as curl and Python do: with -N, an SSL
//         that 0.9.8 has finished with is back at the start of a client handshake, its other
//         state (SSL_session_reused's flag among it) as the last connection left it
//     -G  the generic SSLv23_method, which both connects and accepts, and no SSL_set_connect_state:
//         each SSL starts as a server's until SSL_connect makes it a client's, as Ruby 1.8's do
//     -1  TLSv1_client_method, a version's own method, in place of SSLv23_client_method (0.9.8
//         builds; a 3.5 build keeps its version-flexible one)
//     -h  SSL_do_handshake in place of SSL_connect: with -T, on an SSL in connect state; without,
//         on one given no role, which 0.9.8 refuses ("connection type not set")
//     -M  a message callback (SSL_CTX_set_msg_callback) that counts its calls, printed per request
//         as "msgcb: <n>"
//     -Q  SSL_CTX_set_quiet_shutdown: SSL_shutdown sends no close_notify
//     -U  SSL_shutdown straight after the handshake, before any request: the close reported (see
//         below) is one the server has not answered; nothing else is sent
//     -s  SSL_set_shutdown(SSL_SENT_SHUTDOWN), keeping what was received, before SSL_shutdown:
//         the caller says its close_notify has gone, so SSL_shutdown sends none
//     -w  shutdown(2) the socket's write side before SSL_shutdown, so a close_notify SSL_shutdown
//         tries to send fails, and shows (SIGPIPE ignored)
//     -B  after the handshake, replace the write BIO with a memory BIO while retaining a socket
//         read BIO on the same descriptor; the bridge must stop bypassing the SSL's BIOs
//     -K  after the handshake, wrap a same-descriptor socket BIO in a buffering filter for both
//         directions; the bridge must stop bypassing that filter
//     -m  after the given requests (counted from 1, on one thread), the process's resident size
//         from ps -o rss, and the bytes malloc has in use, as "rss@<n>: <KB> heap=<bytes>"
//
// Each request prints its status line, body bytes, the body's sha256, SSL_get_version, the
// cipher (SSL_CIPHER_get_name, SSL_CIPHER_get_bits, SSL_CIPHER_get_version), the peer's subject
// and notBefore (through X509_get_subject_name and X509_get_notBefore), the length of
// SSL_get_peer_cert_chain, SSL_get_verify_result, and how the stream ended: the last
// SSL_read's return value and SSL_get_error (6 is a close_notify, 5 with rv 0 a bare hang-up), and
// how it was closed: "close: shutdown=<SSL_get_shutdown before SSL_shutdown> rv=<SSL_shutdown's>
// err=<its SSL_get_error, or 0> after=<SSL_get_shutdown after it>". A handshake that fails prints
// "failed: verify: <SSL_get_verify_result>", then "failed: shutdown=<SSL_get_shutdown>": what it
// says was closed once the handshake has failed (2 if the peer's fatal alert was read).
// Exits 0 only when every request was answered 2xx or 3xx.

#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/sha.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/pem.h>
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <malloc/malloc.h>
#include <netdb.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

#define LEGACY_API (OPENSSL_VERSION_NUMBER < 0x10100000L)

static int opt_verifycb, opt_appverify, opt_crlcheck, opt_crlall, opt_sslflags, opt_purpose, opt_depth = -1;
static int opt_nonblock, opt_insecure, opt_noclear, opt_biofree, opt_rehandshake, opt_staleerr, opt_resetfd, opt_threads = 1, opt_repeats = 1, opt_bufsize = 16384;
static int opt_loadcf, opt_session, opt_infocb, opt_connstate, opt_generic, opt_tls1;
static int opt_dohandshake, opt_msgcb, opt_quiet, opt_early, opt_setsent, opt_wrclosed;
static int opt_splitbio, opt_filterbio;
static int msgcb_calls;          // -M: counts for the request running, with one thread
static const char *opt_cafile, *opt_rss;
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

// -v, -V, -O and -W. Prints one line per call, in the order 0.9.8 makes them (deepest certificate first).
static int verify_cb(int ok, X509_STORE_CTX *c) {
    X509 *x = X509_STORE_CTX_get_current_cert(c);
    int depth = X509_STORE_CTX_get_error_depth(c), err = X509_STORE_CTX_get_error(c);
    STACK_OF(X509) *chain = X509_STORE_CTX_get_chain(c);
    SSL *s = (SSL *)X509_STORE_CTX_get_ex_data(c, SSL_get_ex_data_X509_STORE_CTX_idx());
    char subject[256] = "(none)";
    if (x) X509_NAME_oneline(X509_get_subject_name(x), subject, sizeof subject);
    pthread_mutex_lock(&out_lock);
    printf("cb: depth=%d ok=%d err=%d chain=%d ssl=%s %s\n", depth, ok, err, chain ? sk_X509_num(chain) : -1,
           s && SSL_get_app_data(s) == (void *)s ? "found" : "missing", subject);
    pthread_mutex_unlock(&out_lock);
    if (opt_verifycb == 2 && depth == 0) return 0;
    if (opt_verifycb == 4) return 1;
    if (opt_verifycb == 3 && depth == 0)
        return ok ? 0 : err == X509_V_ERR_CERT_HAS_EXPIRED || err == X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT ||
                        err == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY;
    return ok;
}

// -A: the application takes the whole check on itself, as SSL_CTX_set_cert_verify_callback allows.
static int app_verify(X509_STORE_CTX *c, void *arg) { (void)arg; return X509_verify_cert(c); }

static void report_error(const char *what, int err) {
    unsigned long e = ERR_get_error();
    char buf[256] = "";
    if (e) ERR_error_string_n(e, buf, sizeof buf);
    fprintf(stderr, "%s failed: SSL_get_error %d, errno %d%s%s\n", what, err, errno, *buf ? ", " : "", buf);
}

// -M. Counts the calls, for the one request running (-M is for one thread).
static void msg_cb(int write_p, int version, int content_type, const void *buf, size_t len, SSL *s, void *arg) {
    (void)write_p; (void)version; (void)content_type; (void)buf; (void)len; (void)s; (void)arg;
    msgcb_calls++;
}

// SSL_shutdown, as -Q, -s and -w arrange it, and the "close:" line it reports.
static void close_line(SSL *ssl, int fd, char *line, size_t size) {
    int before = SSL_get_shutdown(ssl), rv, err = 0;
    if (opt_setsent) SSL_set_shutdown(ssl, before | SSL_SENT_SHUTDOWN);
    if (opt_wrclosed) shutdown(fd, SHUT_WR);
    while ((rv = SSL_shutdown(ssl)) < 0)
        if (!again(ssl, fd, rv, &err)) break;
    snprintf(line, size, "close: shutdown=%d rv=%d err=%d after=%d\n", before, rv, rv < 0 ? err : 0,
             SSL_get_shutdown(ssl));
}

// -I. Its being set is what counts; it says nothing.
static void info_cb(const SSL *s, int where, int ret) { (void)s; (void)where; (void)ret; }

// -m: whether request n (from 1) is one to sample after.
static int rss_at(int n) {
    if (!opt_rss) return 0;
    for (const char *p = opt_rss; *p; ) {
        char *end;
        long v = strtol(p, &end, 10);
        if (end == p) break;
        if (v == n) return 1;
        p = *end == ',' ? end + 1 : end;
    }
    return 0;
}

static void print_rss(int n) {
    char cmd[64], line[64] = "";
    snprintf(cmd, sizeof cmd, "ps -o rss= -p %d", (int)getpid());
    FILE *f = popen(cmd, "r");
    if (f) { if (!fgets(line, sizeof line, f)) line[0] = 0; pclose(f); }
    line[strcspn(line, "\n")] = 0;
    malloc_statistics_t st;
    malloc_zone_statistics(NULL, &st);
    pthread_mutex_lock(&out_lock);
    printf("rss@%d: %s heap=%lu\n", n, line + strspn(line, " "), (unsigned long)st.size_in_use);
    pthread_mutex_unlock(&out_lock);
}

static int request(SSL *ssl, const struct url *u, int tag, SSL_SESSION **session) {
    int fd = dial(u), err = 0, rv, ok = 0;
    if (fd < 0) { fprintf(stderr, "connect %s:%s failed\n", u->host, u->port); return 0; }
    SSL_set_fd(ssl, fd);
    SSL_set_app_data(ssl, ssl);
    // The SSL's own X509_VERIFY_PARAM, which 0.9.8 has no setter for: callers write it directly.
#if OPENSSL_VERSION_NUMBER < 0x10100000L
    if (opt_sslflags) X509_VERIFY_PARAM_set_flags(ssl->param, X509_V_FLAG_CRL_CHECK);
#else
    if (opt_sslflags) X509_VERIFY_PARAM_set_flags(SSL_get0_param(ssl), X509_V_FLAG_CRL_CHECK);
#endif
#ifdef SSL_CTRL_SET_TLSEXT_HOSTNAME
    struct in_addr a4; struct in6_addr a6;
    if (inet_pton(AF_INET, u->host, &a4) != 1 && inet_pton(AF_INET6, u->host, &a6) != 1)
        SSL_set_tlsext_host_name(ssl, u->host);
#endif
    if (opt_session && *session && !SSL_set_session(ssl, *session)) { report_error("SSL_set_session", 0); goto out; }
    if (opt_staleerr) {
        BIO *junk = BIO_new_mem_buf((void *)"not a certificate", -1);
        X509 *x = junk ? PEM_read_bio_X509(junk, NULL, NULL, NULL) : NULL;
        if (x) X509_free(x);
        if (junk) BIO_free(junk);
        if (!ERR_peek_error()) fprintf(stderr, "-E: no error left on the queue\n");
    }
    if (opt_connstate) SSL_set_connect_state(ssl);
    msgcb_calls = 0;
    while ((rv = opt_dohandshake ? SSL_do_handshake(ssl) : SSL_connect(ssl)) <= 0)
        if (!again(ssl, fd, rv, &err)) {
            long vr = SSL_get_verify_result(ssl);
            report_error(opt_dohandshake ? "SSL_do_handshake" : "SSL_connect", err);
            pthread_mutex_lock(&out_lock);
            printf("failed: verify: %ld %s\n", vr, X509_verify_cert_error_string(vr));
            printf("failed: shutdown=%d\n", SSL_get_shutdown(ssl));
            pthread_mutex_unlock(&out_lock);
            goto out;
        }
    if (opt_resetfd && !SSL_set_fd(ssl, fd)) { report_error("SSL_set_fd", 0); goto out; }
    if (opt_rehandshake)
        while ((rv = SSL_do_handshake(ssl)) <= 0)
            if (!again(ssl, fd, rv, &err)) { report_error("SSL_do_handshake", err); goto out; }
    if (opt_early) {
        char line[128];
        close_line(ssl, fd, line, sizeof line);
        pthread_mutex_lock(&out_lock);
        fputs(line, stdout);
        pthread_mutex_unlock(&out_lock);
        ok = 1;
        goto out;
    }

    char req[1400];
    int reqlen = snprintf(req, sizeof req, "GET %s HTTP/1.0\r\nHost: %s\r\nUser-Agent: ssl098probe\r\n"
                          "Connection: close\r\n\r\n", u->path, u->host);
    if (opt_splitbio || opt_filterbio) {
        BIO *socket_bio = BIO_new_socket(fd, BIO_NOCLOSE);
        BIO *rb = socket_bio, *wb = NULL;
        if (opt_splitbio) wb = BIO_new(BIO_s_mem());
        else {
            rb = BIO_new(BIO_f_buffer());
            if (rb && socket_bio) BIO_push(rb, socket_bio);
            wb = rb;
        }
        if (!rb || !wb) {
            if (rb && rb != socket_bio) BIO_free_all(rb);
            else if (socket_bio) BIO_free(socket_bio);
            if (wb && wb != rb) BIO_free(wb);
            fprintf(stderr, "BIO mutation setup failed\n");
            goto out;
        }
        SSL_set_bio(ssl, rb, wb);
        fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
        rv = SSL_write(ssl, req, reqlen);
        int mutation_error = rv <= 0 ? SSL_get_error(ssl, rv) : 0;
        long pending = opt_splitbio ? BIO_ctrl_pending(wb) : 0;
        pthread_mutex_lock(&out_lock);
        printf("bio-mutation: %s write=%d error=%d pending=%ld\n",
               opt_splitbio ? "split-memory" : "socket-filter", rv, mutation_error, pending);
        pthread_mutex_unlock(&out_lock);
        ok = opt_splitbio ? pending > 0 : 1;
        goto out;
    }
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
    int end_rv = 1, end_err = -1;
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
            end_rv = rv; end_err = err;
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
    char subject[256] = "(none)", notbefore[64] = "(none)";
    if (peer) {
        X509_NAME_oneline(X509_get_subject_name(peer), subject, sizeof subject);
        BIO *mb = BIO_new(BIO_s_mem());
        if (mb && ASN1_TIME_print(mb, X509_get_notBefore(peer))) {
            int n = BIO_read(mb, notbefore, sizeof notbefore - 1);
            notbefore[n > 0 ? n : 0] = 0;
        }
        if (mb) BIO_free(mb);
        X509_free(peer);
    }
    STACK_OF(X509) *pchain = SSL_get_peer_cert_chain(ssl);
    const SSL_CIPHER *cipher = SSL_get_current_cipher(ssl);
    char sess[64] = "";
    if (opt_session) {
        SSL_SESSION *got = SSL_get1_session(ssl);
        snprintf(sess, sizeof sess, "session: %s get0: %s reused: %d\n", got ? "yes" : "none",
                 SSL_get_session(ssl) ? "yes" : "none", (int)SSL_session_reused(ssl));
        if (got) { if (*session) SSL_SESSION_free(*session); *session = got; }
    }
    char closed[128];
    close_line(ssl, fd, closed, sizeof closed);
    pthread_mutex_lock(&out_lock);
    char pre[16] = "";
    if (opt_threads > 1 || opt_repeats > 1) snprintf(pre, sizeof pre, "[%d] ", tag);
    if (opt_msgcb) printf("%smsgcb: %d\n", pre, msgcb_calls);
    char ciph[128] = "(none)";
    if (cipher) snprintf(ciph, sizeof ciph, "%s %d %s", SSL_CIPHER_get_name(cipher),
                         SSL_CIPHER_get_bits(cipher, NULL), SSL_CIPHER_get_version(cipher));
    printf("%sstatus: %s\n%sbytes: %ld\n%ssha256: %s\n%sversion: %s\n%scipher: %s\n%speer: %s\n%snotbefore: %s\n"
           "%schain: %d\n%sverify: %ld %s\n%send: rv=%d err=%d\n%s%s",
           pre, status, pre, body < 0 ? 0 : body, pre, hex, pre, SSL_get_version(ssl),
           pre, ciph, pre, subject, pre, notbefore,
           pre, pchain ? sk_X509_num(pchain) : -1, pre, vr, X509_verify_cert_error_string(vr), pre, end_rv, end_err,
           *sess ? pre : "", sess);
    printf("%s%s", pre, closed);
    pthread_mutex_unlock(&out_lock);
out:
    close(fd);
    return ok;
}

static void *worker(void *arg) {
    int t = (int)(long)arg, ok = 0;
    SSL *ssl = SSL_new(ctx);
    SSL_SESSION *session = NULL;
    for (int i = 0; i < opt_repeats; i++) {
        if (i && opt_biofree) {
            void *was = ssl;
            BIO *b = BIO_new(BIO_f_ssl());
            BIO_set_ssl(b, ssl, BIO_CLOSE);
            BIO_free(b);
            // Allocate until one lands where the old one was, which is the case worth testing,
            // and free the others; the last is kept if none does.
            SSL *spare[16]; int n = 0;
            while ((ssl = SSL_new(ctx)) && (void *)ssl != was && n < 16) spare[n++] = ssl;
            for (int k = 0; k < n; k++) if (spare[k] != ssl) SSL_free(spare[k]);
            if (!ssl) { fprintf(stderr, "SSL_new failed\n"); break; }
            if ((void *)ssl == was) fprintf(stderr, "[%d] ssl at the same address\n", t * opt_repeats + i);
        } else if (i && !opt_noclear) SSL_clear(ssl);
        struct url u;
        if (parse_url(urls[i % nurls], &u)) { fprintf(stderr, "not an https URL: %s\n", urls[i % nurls]); continue; }
        if (opt_infocb) SSL_set_info_callback(ssl, i < opt_infocb ? info_cb : NULL);
        ok += request(ssl, &u, t * opt_repeats + i, &session);
        if (opt_threads == 1 && rss_at(i + 1)) print_rss(i + 1);
    }
    if (session) SSL_SESSION_free(session);
    if (ssl) SSL_free(ssl);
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
    while ((c = getopt(argc, argv, "nkC:j:r:NFHESb:vVOWAXYZPD:LRI:TG1hMQUswBKm:")) != -1) {
        switch (c) {
        case 'n': opt_nonblock = 1; break;
        case 'k': opt_insecure = 1; break;
        case 'C': opt_cafile = optarg; break;
        case 'j': opt_threads = atoi(optarg); break;
        case 'r': opt_repeats = atoi(optarg); break;
        case 'N': opt_noclear = 1; break;
        case 'F': opt_biofree = 1; break;
        case 'H': opt_rehandshake = 1; break;
        case 'E': opt_staleerr = 1; break;
        case 'S': opt_resetfd = 1; break;
        case 'b': opt_bufsize = atoi(optarg); break;
        case 'v': opt_verifycb = 1; break;
        case 'V': opt_verifycb = 2; break;
        case 'O': opt_verifycb = 3; break;
        case 'W': opt_verifycb = 4; break;
        case 'A': opt_appverify = 1; break;
        case 'X': opt_crlcheck = 1; break;
        case 'Y': opt_sslflags = 1; break;
        case 'Z': opt_crlall = 1; break;
        case 'P': opt_purpose = 1; break;
        case 'D': opt_depth = atoi(optarg); break;
        case 'L': opt_loadcf = 1; break;
        case 'R': opt_session = 1; break;
        case 'I': opt_infocb = atoi(optarg); break;
        case 'T': opt_connstate = 1; break;
        case 'G': opt_generic = 1; break;
        case '1': opt_tls1 = 1; break;
        case 'h': opt_dohandshake = 1; break;
        case 'M': opt_msgcb = 1; break;
        case 'Q': opt_quiet = 1; break;
        case 'U': opt_early = 1; break;
        case 's': opt_setsent = 1; break;
        case 'w': opt_wrclosed = 1; break;
        case 'B': opt_splitbio = 1; break;
        case 'K': opt_filterbio = 1; break;
        case 'm': opt_rss = optarg; break;
        default: goto usage;
        }
    }
    urls = argv + optind; nurls = argc - optind;
    if (nurls < 1 || opt_threads < 1 || opt_repeats < 1 || opt_bufsize < 1) {
    usage:
        fprintf(stderr, "usage: %s [-n] [-k] [-C cafile] [-j threads] [-r repeats] [-N | -F] [-H] [-E] [-S] [-b bufsize]"
                " [-v | -V | -O | -W] [-A] [-X] [-Y] [-Z] [-P] [-D depth] [-L] [-R] [-I n] [-T] [-G | -1] [-h] [-M] [-Q] [-U] [-s] [-w] [-B | -K]"
                " [-m n[,n...]] URL [URL...]\n", argv[0]);
        return 2;
    }

    // Before 10.9, CoreFoundation initialises only on the main thread; a process that links it
    // has it loaded there before its first thread starts.
    if (opt_loadcf && !dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", RTLD_LAZY)) {
        fprintf(stderr, "cannot load CoreFoundation: %s\n", dlerror());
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
#if LEGACY_API
    if (opt_tls1) ctx = SSL_CTX_new(TLSv1_client_method());
    else
#endif
    ctx = SSL_CTX_new(opt_generic ? SSLv23_method() : SSLv23_client_method());
    if (opt_cafile && !SSL_CTX_load_verify_locations(ctx, opt_cafile, NULL)) {
        fprintf(stderr, "cannot load %s\n", opt_cafile);
        return 2;
    }
    if (!opt_cafile) SSL_CTX_set_default_verify_paths(ctx);
    SSL_CTX_set_verify(ctx, opt_insecure ? SSL_VERIFY_NONE : SSL_VERIFY_PEER, opt_verifycb ? verify_cb : NULL);
    if (opt_appverify) SSL_CTX_set_cert_verify_callback(ctx, app_verify, NULL);
    if (opt_crlcheck) X509_STORE_set_flags(SSL_CTX_get_cert_store(ctx), X509_V_FLAG_CRL_CHECK);
    if (opt_crlall) X509_STORE_set_flags(SSL_CTX_get_cert_store(ctx), X509_V_FLAG_CRL_CHECK_ALL);
    if (opt_purpose) SSL_CTX_set_purpose(ctx, X509_PURPOSE_SSL_CLIENT);
    if (opt_depth >= 0) SSL_CTX_set_verify_depth(ctx, opt_depth);
    if (opt_msgcb) SSL_CTX_set_msg_callback(ctx, msg_cb);
    if (opt_quiet) SSL_CTX_set_quiet_shutdown(ctx, 1);
    if (opt_wrclosed) signal(SIGPIPE, SIG_IGN);

    // One thread is the main thread, as in most clients; more are threads of their own.
    if (opt_threads == 1) worker((void *)0L);
    else {
        pthread_t *th = calloc((size_t)opt_threads, sizeof *th);
        for (int t = 0; t < opt_threads; t++) pthread_create(&th[t], NULL, worker, (void *)(long)t);
        for (int t = 0; t < opt_threads; t++) pthread_join(th[t], NULL);
        free(th);
    }
    SSL_CTX_free(ctx);
    int total = opt_threads * opt_repeats;
    printf("ok: %d/%d\n", n_ok, total);
    return n_ok == total ? 0 : 1;
}
