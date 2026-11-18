// OpenSSL 0.9.8 hooks for AquaTransport (10.6 - 10.9).
//
// Mac OS X ships OpenSSL 0.9.8 as /usr/lib/libssl.0.9.8.dylib, and plenty of the system still
// speaks TLS through it rather than Secure Transport: curl on 10.6 - 10.8, and Python's and
// Ruby's SSL modules through 10.9. It negotiates TLS 1.0 at most, which most hosts now refuse,
// and nothing the Secure Transport hooks do reaches it. This group hooks its client entry
// points and runs each connection it can on the engine instead, over the caller's own socket.
//
// Only Apple's copy is touched. fishhook matches an import by its name and by the library its
// two-level ordinal names, and the one provider here is /usr/lib/libssl.0.9.8.dylib, exactly.
// A program on an OpenSSL of its own -- MacPorts', Homebrew's, a private copy of 0.9.8 under
// another install name, one linked statically -- imports from some other library, or imports
// nothing at all, and is never rebound. The engine's own OpenSSL 3.5 is linked statically and
// hidden, so it has no such imports either: its SSL_connect is a direct call inside the image.
//
// disable-openssl098 in flags.txt leaves the group out entirely, so 0.9.8 runs as stock in every
// process; disabled.txt still excludes a process from this group along with everything else.
//
// THE BRIDGE
//
// The caller keeps its genuine 0.9.8 objects -- SSL_CTX, SSL, X509 -- and keeps configuring them
// through 0.9.8 as it always has; curl reads 0.9.8's structures directly, so nothing else would
// do. What changes is who speaks on the socket. At the first SSL_connect (or SSL_do_handshake in
// connect state) the bridge reads what the handshake needs from the 0.9.8 SSL through 0.9.8's own
// accessors -- the socket, the SNI name, the verify mode -- and opens an engine connection, a
// Shadow, whose read and write callbacks are that socket. From then on the hooks below answer
// for that SSL from the Shadow: handshake, reads, writes, errors, shutdown. The 0.9.8 SSL itself
// never handshakes and never touches the socket.
//
// The decision is made once per connection, before a byte is sent, and kept: a connection the
// bridge cannot carry faithfully is left to 0.9.8 whole ("stepped aside"), and every later call
// for it goes to the original. See b098_decide for the cases. Once the engine has started a
// handshake there is no going back: a failure is reported as a failure, never retried on 0.9.8,
// since a downgrade an attacker can provoke is a downgrade.
//
// Protocol policy is the engine's: TLS 1.2 and 1.3, and 1.0/1.1 only with allow-legacy-tls, as
// for every Secure Transport connection it carries. A connection that asks for peer verification
// is left to 0.9.8, whose own check decides its chain; the bridge carries SSL_VERIFY_NONE ones.
//
// CALLING THE ORIGINAL -- as in the Secure Transport hooks, never call a hooked function by
// name. This file compiles against OpenSSL 3.5, whose SSL_connect is the engine's own, so the
// name would not even reach 0.9.8. Always call through the o_* pointers, which are resolved
// only through libssl.0.9.8's and libcrypto.0.9.8's exports. The unprefixed SSL_* and ERR_*
// calls in this file are 3.5's, on the Shadow's SSL.

#include "../aquatransport.h"
#include "aquatransport_openssl098.h"
#include "aquatransport_config.h"
#include "aquatransport_symbols.h"
#include <openssl/err.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <dlfcn.h>
#include <sys/utsname.h>

static const char *const kSSL098Providers[]    = { "/usr/lib/libssl.0.9.8.dylib", NULL };
static const char *const kCrypto098Providers[] = { "/usr/lib/libcrypto.0.9.8.dylib", NULL };

// The real 0.9.8 entry points the group hooks. Resolved at first use; see resolve_098.
static int             (*o_SSL_connect)(ssl098 *);
static int             (*o_SSL_do_handshake)(ssl098 *);
static int             (*o_SSL_read)(ssl098 *, void *, int);
static int             (*o_SSL_peek)(ssl098 *, void *, int);
static int             (*o_SSL_write)(ssl098 *, const void *, int);
static int             (*o_SSL_pending)(const ssl098 *);
static int             (*o_SSL_get_error)(const ssl098 *, int);
static int             (*o_SSL_want)(const ssl098 *);
static int             (*o_SSL_state)(const ssl098 *);
static int             (*o_SSL_shutdown)(ssl098 *);
static void            (*o_SSL_free)(ssl098 *);
static int             (*o_SSL_clear)(ssl098 *);
static long            (*o_SSL_ctrl)(ssl098 *, int, long, void *);
static void            (*o_SSL_CTX_free)(ssl098_ctx *);
static int             (*o_SSL_CTX_load_verify_locations)(ssl098_ctx *, const char *, const char *);
static x509_098       *(*o_SSL_get_peer_certificate)(const ssl098 *);
static stack098       *(*o_SSL_get_peer_cert_chain)(const ssl098 *);
static long            (*o_SSL_get_verify_result)(const ssl098 *);
static ssl098_cipher  *(*o_SSL_get_current_cipher)(const ssl098 *);
static const char     *(*o_SSL_get_version)(const ssl098 *);
static ssl098_session *(*o_SSL_get1_session)(ssl098 *);
static int             (*o_SSL_set_session)(ssl098 *, ssl098_session *);

// 0.9.8 accessors the bridge reads the caller's configuration through. Not hooked: nothing about
// them changes, they are only asked.
typedef void (*info_cb098)(void);
static int          (*o_SSL_get_fd)(const ssl098 *);
static bio098      *(*o_SSL_get_rbio)(const ssl098 *);
static bio098      *(*o_SSL_get_wbio)(const ssl098 *);
static int          (*o_BIO_method_type)(const bio098 *);
static x509_098    *(*o_SSL_get_certificate)(const ssl098 *);
static int          (*o_SSL_get_verify_mode)(const ssl098 *);
static const char  *(*o_SSL_get_servername)(const ssl098 *, int);
static ssl098_ctx  *(*o_SSL_get_SSL_CTX)(const ssl098 *);
static info_cb098   (*o_SSL_get_info_callback)(const ssl098 *);
static info_cb098   (*o_SSL_CTX_get_info_callback)(ssl098_ctx *);
static info_cb098   (*o_SSL_CTX_sess_get_new_cb)(ssl098_ctx *);
static info_cb098   (*o_SSL_CTX_sess_get_remove_cb)(ssl098_ctx *);
static info_cb098   (*o_SSL_CTX_sess_get_get_cb)(ssl098_ctx *);
static info_cb098   (*o_SSL_CTX_get_client_cert_cb)(ssl098_ctx *);
static const void  *(*o_TLSv1_client_method)(void);
static ssl098_ctx  *(*o_SSL_CTX_new)(const void *);
static ssl098      *(*o_SSL_new)(ssl098_ctx *);
static void         (*o_SSL_set_connect_state)(ssl098 *);
static void         (*o_SSL_set_accept_state)(ssl098 *);
// libcrypto.0.9.8: certificates for the caller, and its error queue.
static x509_098     *(*o_d2i_X509)(x509_098 **, const unsigned char **, long);
static void          (*o_ERR_put_error)(int, int, int, const char *, int);
static unsigned long (*o_ERR_peek_error)(void);
static void          (*o_ERR_clear_error)(void);
typedef void (*ex_free098)(void *, void *, void *, int, long, void *);
static int           (*o_SSL_get_ex_new_index)(long, void *, void *, void *, ex_free098);
static int           (*o_SSL_set_ex_data)(ssl098 *, int, void *);
static int           (*o_ERR_get_next_error_library)(void);
static void          (*o_ERR_load_strings)(int, err098_string *);
static const char   *(*o_ERR_reason_error_string)(unsigned long);

static pthread_once_t g_098_once = PTHREAD_ONCE_INIT;
static int g_098_ok = 0;

static void resolve_098(void);

// True once every original is resolved, which is when the group does anything of its own. The
// hooks are installed before libssl.0.9.8 need be loaded, so resolution waits for the first
// hook entered: a call into 0.9.8 is what put that call site there, so by then it is loaded.
// Every hook calls this before its first o_* call, pass-throughs included: it is what fills
// the slot.
static int ssl098_ready(void) {
    pthread_once(&g_098_once, resolve_098);
    return g_098_ok;
}

// ---- the side table -------------------------------------------------------------------------
//
// One Bridge098 per caller SSL the bridge has decided about, keyed on the SSL's address. The
// table owns it, and it owns its Shadow, which is allocated here and never enters the engine's
// own table: that one is keyed on Secure Transport contexts and evicts under pressure, and a
// 0.9.8 connection must neither be found by a Secure Transport lookup nor lose its Shadow to an
// eviction while the caller still holds the SSL.
//
// The entry goes when the connection does: with SSL_clear; with an SSL_connect that starts a new
// one on a finished SSL, or a socket that is no longer the one decided on (b098_current,
// bridged()); and with SSL_free, however it is called. libssl frees an SSL itself in places --
// a BIO_f_ssl with BIO_CLOSE calls SSL_free directly, past the hook -- so each SSL the bridge
// decides about carries a mark in its ex_data, whose free callback drops the entry whenever 0.9.8
// frees the SSL. Nothing outlives its SSL, and a new SSL at a freed one's address starts clean.
//
// The lock guards the table, not the entries. An SSL is used by one thread at a time -- 0.9.8's
// own rule -- so an entry is only ever touched by the thread driving its SSL.
typedef struct Bridge098 {
    struct Bridge098 *next;
    const ssl098     *ssl;             // the key
    Shadow           *sh;              // the engine connection; NULL once stepped aside
    int               stepped_aside;   // 0.9.8 carries this connection, start to finish
    int               fd;              // the socket decided on; see same_transport
    int               nonblocking;     // the socket's mode at the handshake, for the log
    char              sni[256];        // the caller's SSL_set_tlsext_host_name, if any
    char             *cafile, *capath; // its SSL_CTX_load_verify_locations, if any
    int               verify_peer;     // SSL_VERIFY_PEER asked for
    int               connected;
    int               failed;          // the engine's handshake failed: so does every later call
    int               last_error;      // SSL_get_error for the last call, 0.9.8's numbering
    int               want;            // SSL_want for the last call
    long              verify_result;   // -1 until known; see my_SSL_get_verify_result
} Bridge098;

#define NBUCKETS 64
static Bridge098 *gBridges[NBUCKETS];
static pthread_mutex_t gBridgeLock = PTHREAD_MUTEX_INITIALIZER;

static unsigned bucket(const void *p) { return (unsigned)(((uintptr_t)p >> 4) % NBUCKETS); }

static Bridge098 *b098_get(const void *ssl) {
    pthread_mutex_lock(&gBridgeLock);
    Bridge098 *b = gBridges[bucket(ssl)];
    while (b && b->ssl != ssl) b = b->next;
    pthread_mutex_unlock(&gBridgeLock);
    return b;
}

static void b098_put(Bridge098 *b) {
    unsigned i = bucket(b->ssl);
    pthread_mutex_lock(&gBridgeLock);
    b->next = gBridges[i];
    gBridges[i] = b;
    pthread_mutex_unlock(&gBridgeLock);
}

// Unlinks the SSL's entry, if it has one, and frees it with its Shadow.
static int b098_drop(const void *ssl) {
    pthread_mutex_lock(&gBridgeLock);
    Bridge098 **pp = &gBridges[bucket(ssl)], *b = NULL;
    while (*pp && (*pp)->ssl != ssl) pp = &(*pp)->next;
    if (*pp) { b = *pp; *pp = b->next; }
    pthread_mutex_unlock(&gBridgeLock);
    if (!b) return 0;
    if (b->sh) sh_release(b->sh);
    free(b->cafile); free(b->capath);
    free(b);
    return 1;
}

// The ex_data index that marks an SSL with an entry; -1 when 0.9.8 would not give one, and then
// nothing is bridged (b098_decide): without the reclaim, a new SSL at a freed one's address, on
// a descriptor with the same number, would find the old connected entry. Its free callback runs
// inside 0.9.8's SSL_free, by whatever path that was called, and only when the SSL really goes
// (not on a free that just drops a reference), for every SSL: a marked one has its entry dropped. The mark is only ever a
// sign that there may be an entry -- dropping is by the SSL's address, so a mark copied by
// SSL_dup, or left by an entry already gone, drops nothing that is not that SSL's own.
static int g_exidx = -1;

static void b098_ex_free(void *parent, void *ptr, void *ad, int idx, long argl, void *argp) {
    (void)ad; (void)idx; (void)argl; (void)argp;
    if (ptr && b098_drop(parent) && tf_debug())
        tf_log("openssl098: SSL freed; its entry goes");
}

// Whether the SSL is still on the socket its entry was decided on. The descriptor is what counts,
// not the BIO: SSL_set_fd with the same descriptor, or SSL_set_bio with a new socket BIO on it,
// leaves a stock connection running, and so leaves this one. A memory BIO or another descriptor
// is another transport.
static int same_transport(const Bridge098 *b, const ssl098 *ssl) {
    return (o_SSL_get_rbio(ssl) ? o_SSL_get_fd(ssl) : -1) == b->fd;
}

// A bridged connection: one the engine carries. Stepped-aside and undecided SSLs are not, and
// neither is one whose transport has changed under its entry: that entry is the old
// connection's, and is dropped, so nothing of it -- buffered plaintext, its peer, its socket --
// reaches whatever the SSL is on now. 0.9.8 answers for the SSL as it is.
static Bridge098 *bridged(const void *ssl) {
    if (!ssl098_ready()) return NULL;
    Bridge098 *b = b098_get(ssl);
    if (!b || !b->sh) return NULL;
    if (!same_transport(b, (const ssl098 *)ssl)) {
        if (tf_debug()) tf_log("openssl098: transport changed; the old connection's entry goes");
        b098_drop(ssl);
        return NULL;
    }
    return b;
}

// ---- CA locations, per SSL_CTX --------------------------------------------------------------
//
// What the caller handed SSL_CTX_load_verify_locations, kept for the connections made on that
// context. Dropped by the caller's SSL_CTX_free, never later, so an address reused by a new
// context cannot inherit an old one's anchors.
typedef struct CaLoc { struct CaLoc *next; const ssl098_ctx *ctx; char *file, *path; } CaLoc;
static CaLoc *gCaLocs;
static pthread_mutex_t gCaLock = PTHREAD_MUTEX_INITIALIZER;

static char *dup_or_null(const char *s) { return s ? strdup(s) : NULL; }

// The latest of each that was loaded. Copies into *file and *path, which the caller frees.
static void caloc_get(const ssl098_ctx *ctx, char **file, char **path) {
    *file = *path = NULL;
    pthread_mutex_lock(&gCaLock);
    for (CaLoc *c = gCaLocs; c; c = c->next)
        if (c->ctx == ctx) { *file = dup_or_null(c->file); *path = dup_or_null(c->path); break; }
    pthread_mutex_unlock(&gCaLock);
}

static void caloc_drop(const ssl098_ctx *ctx) {
    CaLoc *dead = NULL;
    pthread_mutex_lock(&gCaLock);
    for (CaLoc **pp = &gCaLocs; *pp; pp = &(*pp)->next)
        if ((*pp)->ctx == ctx) { dead = *pp; *pp = dead->next; break; }
    pthread_mutex_unlock(&gCaLock);
    if (dead) { free(dead->file); free(dead->path); free(dead); }
}

// ---- 0.9.8's error queue --------------------------------------------------------------------
//
// A caller learns why a call failed from 0.9.8's error queue: curl prints ERR_error_string of
// the first entry, and decides between "SSL certificate problem" (60) and a connect error (35)
// by its exact code. So each failure the engine reports is pushed onto 0.9.8's queue, the way
// 0.9.8 itself would have:
//
//   - a chain the engine refused under SSL_VERIFY_PEER is 0.9.8's own 14090086,
//     SSL3_GET_SERVER_CERTIFICATE "certificate verify failed", the code curl tests for;
//   - any other SSL reason whose number means the same in both -- 0.9.8 has the same text for
//     it, received alerts among them -- keeps its number, under SSL routines;
//   - the rest carry the engine's own text, under a library of our own, "Aqua Transport",
//     whose reason strings are registered as they are first met. 0.9.8 keeps a pointer to each,
//     so they live in a fixed table; past its end, one generic reason stands in.
//
// The engine's 3.5 queue is emptied as it is translated, so nothing is left there to confuse
// the next call on the thread.
#define NREASONS 48
#define REASON_TEXT 120
static int g_lib098 = 0;                                  // our library's number, 0 until registered
static err098_string g_libname[] = { { 0, "Aqua Transport" }, { 0, NULL } };
static err098_string g_funcs[] = {
    { ERR098_PACK(0, 1, 0), "SSL_connect" }, { ERR098_PACK(0, 2, 0), "SSL_read" },
    { ERR098_PACK(0, 3, 0), "SSL_write" },   { ERR098_PACK(0, 4, 0), "SSL_shutdown" },
    { 0, NULL }
};
static err098_string g_reason_generic[] = { { ERR098_PACK(0, 0, 1), "TLS failure in the engine" }, { 0, NULL } };
static char g_reason_text[NREASONS][REASON_TEXT];
static err098_string g_reason_str[NREASONS][2];
static int g_nreasons = 0;
static pthread_mutex_t gReasonLock = PTHREAD_MUTEX_INITIALIZER;

enum { FN_CONNECT = 1, FN_READ = 2, FN_WRITE = 3, FN_SHUTDOWN = 4 };

static void register_lib(void) {
    g_exidx = o_SSL_get_ex_new_index(0, NULL, NULL, NULL, b098_ex_free);
    g_lib098 = o_ERR_get_next_error_library();
    o_ERR_load_strings(g_lib098, g_libname);
    o_ERR_load_strings(g_lib098, g_funcs);
    o_ERR_load_strings(g_lib098, g_reason_generic);
}

// Our library's reason for this text: 2 and up are registered texts, 1 the generic one.
static int reason_for(const char *text) {
    int r = 1;
    pthread_mutex_lock(&gReasonLock);
    for (int i = 0; i < g_nreasons; i++)
        if (!strcmp(g_reason_text[i], text)) { r = i + 2; goto out; }
    if (g_nreasons < NREASONS) {
        int i = g_nreasons++;
        strlcpy(g_reason_text[i], text, REASON_TEXT);
        g_reason_str[i][0].error = ERR098_PACK(0, 0, i + 2);
        g_reason_str[i][0].string = g_reason_text[i];
        o_ERR_load_strings(g_lib098, g_reason_str[i]);
        r = i + 2;
    }
out:
    pthread_mutex_unlock(&gReasonLock);
    return r;
}

static int ssl_func098(int fn) {
    switch (fn) {
    case FN_READ:     return SSL098_F_SSL_READ;
    case FN_WRITE:    return SSL098_F_SSL_WRITE;
    case FN_SHUTDOWN: return SSL098_F_SSL_SHUTDOWN;
    default:          return SSL098_F_SSL3_CONNECT;
    }
}

// Moves the engine's queue onto 0.9.8's, translated. Returns how many entries it pushed.
static int push_errors(int fn) {
    int pushed = 0;
    unsigned long e;
    while ((e = ERR_get_error()) != 0) {
        if (ERR_SYSTEM_ERROR(e)) {
            o_ERR_put_error(ERR098_LIB_SYS, 0, ERR_GET_REASON(e), __FILE__, __LINE__);
            pushed++;
            continue;
        }
        int lib = ERR_GET_LIB(e), reason = ERR_GET_REASON(e);
        const char *text = ERR_reason_error_string(e);
        if (lib == ERR_LIB_SSL && reason == SSL_R_CERTIFICATE_VERIFY_FAILED) {
            o_ERR_put_error(ERR098_LIB_SSL, SSL098_F_SSL3_GET_SERVER_CERTIFICATE,
                            SSL098_R_CERTIFICATE_VERIFY_FAILED, __FILE__, __LINE__);
        } else if (lib == ERR_LIB_SSL && reason > 0 && reason <= 0xfff && text) {
            const char *old = o_ERR_reason_error_string(ERR098_PACK(ERR098_LIB_SSL, 0, reason));
            if (old && !strcasecmp(old, text))
                o_ERR_put_error(ERR098_LIB_SSL, reason >= SSL098_AD_REASON_OFFSET ? SSL098_F_SSL3_READ_BYTES
                                                                                  : ssl_func098(fn),
                                reason, __FILE__, __LINE__);
            else
                o_ERR_put_error(g_lib098, fn, reason_for(text), __FILE__, __LINE__);
        } else {
            o_ERR_put_error(g_lib098, fn, text ? reason_for(text) : 1, __FILE__, __LINE__);
        }
        pushed++;
    }
    return pushed;
}

// ---- the socket, as the engine's transport --------------------------------------------------
//
// The Shadow's read and write callbacks, over the caller's socket. They behave as 0.9.8's own
// socket BIO does, so a caller sees the same thing from the same socket: a would-block or an
// interrupted call asks to be retried (SSL_ERROR_WANT_READ/WRITE), end of file is end of file,
// and any other failure leaves errno for the caller to read under SSL_ERROR_SYSCALL. write(2),
// as 0.9.8 uses: a caller that has arranged for SIGPIPE not to kill it has done so for 0.9.8.
static OSStatus b098_sock_read(SSLConnectionRef conn, void *data, size_t *len) {
    const Bridge098 *b = (const Bridge098 *)conn;
    ssize_t n = read(b->fd, data, *len);
    *len = n > 0 ? (size_t)n : 0;
    if (n > 0) return noErr;
    if (n == 0) return ST_ClosedGraceful;
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return errSSLWouldBlock;
    return ST_ClosedAbort;
}

static OSStatus b098_sock_write(SSLConnectionRef conn, const void *data, size_t *len) {
    const Bridge098 *b = (const Bridge098 *)conn;
    ssize_t n = write(b->fd, data, *len);
    *len = n > 0 ? (size_t)n : 0;
    if (n > 0) return noErr;
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return errSSLWouldBlock;
    return ST_ClosedAbort;
}

// ---- deciding -------------------------------------------------------------------------------

// The one SSL field the bridge reads that 0.9.8 has no accessor for, handshake_func
// (SSL098_HANDSHAKE_FUNC_AT), checked once against 0.9.8 itself on an SSL of our own. A mismatch
// leaves every connection to 0.9.8.
static pthread_once_t g_layout_once = PTHREAD_ONCE_INIT;
static int g_layout_ok = 0;

static void *field_at(const void *base, size_t off) { return *(void *const *)((const char *)base + off); }

static int ssl098_layout_check(void) {
    const void *meth = o_TLSv1_client_method();
    ssl098_ctx *sc = meth ? o_SSL_CTX_new(meth) : NULL;
    ssl098 *ss = sc ? o_SSL_new(sc) : NULL;
    int ok = ss != NULL;
    if (ok) {
        // handshake_func: NULL on a new SSL, set by SSL_set_connect_state, and set to something
        // else by SSL_set_accept_state (a client method's ssl_accept is ssl_undefined_function).
        void *none = field_at(ss, SSL098_HANDSHAKE_FUNC_AT), *conn, *acc;
        o_SSL_set_connect_state(ss);
        conn = field_at(ss, SSL098_HANDSHAKE_FUNC_AT);
        o_SSL_set_accept_state(ss);
        acc = field_at(ss, SSL098_HANDSHAKE_FUNC_AT);
        ok = !none && conn && acc && conn != acc;
    }
    if (ss) o_SSL_free(ss);
    if (sc) o_SSL_CTX_free(sc);
    return ok;
}

static void layout098_check(void) {
    g_layout_ok = ssl098_layout_check();
    if (!g_layout_ok) tf_log("openssl098: SSL is not laid out as 0.9.8y's; every connection stays on 0.9.8");
}

static int layout098_ok(void) {
    pthread_once(&g_layout_once, layout098_check);
    return g_layout_ok;
}

// Whether the engine would be the first to load CoreFoundation, on a thread where that kills the
// process. The engine links CoreFoundation and Security lazily, and a 0.9.8 client need not have
// loaded either: the first trust evaluation then loads them, on whatever thread is handshaking.
// Before 10.9 CoreFoundation will only initialise on the main thread -- measured on 10.6.8, a
// plain 0.9.8 client handshaking on a second thread: SIGTRAP in __CFInitialize, under the
// engine's lazy-load stub. 10.9.5 initialises it on any thread. 10.7 and 10.8 are untested, so
// they are held to 10.6's rule.
//
// So before 10.9, off the main thread, a process without CoreFoundation already loaded is left
// to 0.9.8. Every process that reaches Secure Transport has it, and so does every 0.9.8 client
// that loads Security at launch -- 10.6's curl does, through Kerberos.
static int cf_would_load_off_main(void) {
    if (pthread_main_np()) return 0;
    static int darwin = -1;                              // racing initialisation is benign
    if (darwin < 0) { struct utsname u; darwin = uname(&u) == 0 ? atoi(u.release) : 0; }
    if (darwin >= 13) return 0;                          // 10.9
    void *h = dlopen(tf_corefoundation_providers[0], RTLD_LAZY | RTLD_LOCAL | RTLD_NOLOAD);
    if (h) { dlclose(h); return 0; }
    return 1;
}

// Called at a connection's first handshake call, before any byte has been sent. Returns the
// entry: bridged (sh set), or stepped aside, with the reason logged. NULL only when there was no
// memory for an entry, or the SSL would not take its mark, which leaves the SSL with none, so
// 0.9.8 carries it as if stepped aside.
//
// Stepped aside, so 0.9.8 runs the connection exactly as it does without us:
//   - it is not at the start of a client handshake: 0.9.8 has already begun one, or this is a
//     server's SSL (in accept state, whether SSL_do_handshake or SSL_connect is called on it --
//     SSL_connect makes only an SSL with no role yet a client's; see connect_role098);
//   - its transport is not one plain socket BIO for both directions, through SSL_set_fd: a
//     memory BIO, a BIO pair, a filter pushed in front, or separate read and write fds;
//   - it presents a client certificate (SSL_get_certificate), or could be asked for one
//     (SSL_CTX_get_client_cert_cb): the key is in a 0.9.8 EVP_PKEY, which the engine has no way
//     to sign with, and stock would send the certificate where the engine would send none;
//   - it asks for peer verification (SSL_VERIFY_PEER): the bridge makes no check of a chain that
//     decides as 0.9.8's does, so a connection whose chain decides anything stays 0.9.8's. Under
//     SSL_VERIFY_NONE the handshake goes ahead whatever the chain, as in 0.9.8;
//   - an info callback is set, on the SSL or its context, or a session callback on the context:
//     each expects to observe 0.9.8's own handshake and sessions, which do not happen;
//   - the engine could not start, or would have to load CoreFoundation where it cannot (above);
//   - the SSL could not be given its ex_data mark, so nothing would reclaim the entry (b098_ex_free);
//   - the SSL is not laid out as 0.9.8y's (layout098_check).
//
// A message callback (SSL_CTX_set_msg_callback, which curl -v and --trace set) is not a reason:
// it is never called for a bridged connection, which has no 0.9.8 records to show it, and leaving
// such connections to 0.9.8 would make turning on a trace change what is traced.
//
// Two ways into a connection never reach this, and stay 0.9.8's whole:
//   - an implicit handshake, started by SSL_read, SSL_peek or SSL_write on an SSL nothing has called
//     SSL_connect or SSL_do_handshake on: those hooks carry only connections already decided, so
//     0.9.8 starts and runs that one itself, as stock;
//   - BIO_f_ssl's own reads and writes, which call SSL_read and SSL_write inside libssl, where no
//     hook sees them. On an SSL the bridge carries (its handshake made through SSL_connect), they
//     reach a 0.9.8 SSL that never handshook, which then tries a handshake of its own mid-stream
//     and fails: closed, never in the clear.
static Bridge098 *b098_decide(ssl098 *ssl, int from_connect) {
    Bridge098 *b = (Bridge098 *)calloc(1, sizeof *b);
    if (!b) return NULL;
    b->ssl = ssl; b->verify_result = -1;
    const char *why = NULL;
    int state = o_SSL_state(ssl);
    ssl098_ctx *ctx = o_SSL_get_SSL_CTX(ssl);
    bio098 *rb = o_SSL_get_rbio(ssl);
    b->fd = rb ? o_SSL_get_fd(ssl) : -1;
    if (g_exidx < 0)
        why = "no ex_data index, so no reclaim";
    else if (!(state & SSL098_ST_BEFORE) || (state & SSL098_ST_ACCEPT) ||
             (!from_connect && !(state & SSL098_ST_CONNECT)))
        why = "not the start of a client handshake";
    else if (!layout098_ok())
        why = "SSL not as 0.9.8y lays it out";
    else if (!rb || rb != o_SSL_get_wbio(ssl) || o_BIO_method_type(rb) != BIO098_TYPE_SOCKET || b->fd < 0)
        why = "transport is not a socket";
    else if (o_SSL_get_certificate(ssl) || (ctx && o_SSL_CTX_get_client_cert_cb(ctx)))
        why = "client certificate";
    else if (o_SSL_get_verify_mode(ssl) & SSL098_VERIFY_PEER)
        why = "peer verification, which 0.9.8 checks";
    else if (o_SSL_get_info_callback(ssl) || (ctx && o_SSL_CTX_get_info_callback(ctx)))
        why = "info callback";
    else if (ctx && (o_SSL_CTX_sess_get_new_cb(ctx) || o_SSL_CTX_sess_get_remove_cb(ctx) ||
                     o_SSL_CTX_sess_get_get_cb(ctx)))
        why = "session callbacks";
    else if (cf_would_load_off_main())
        why = "CoreFoundation not loaded, and not the main thread";
    else if (ensure_ready() != 1)
        why = "engine unavailable";
    if (!why) {
        const char *name = o_SSL_get_servername(ssl, SSL098_TLSEXT_NAMETYPE_host_name);
        if (name) strlcpy(b->sni, name, sizeof b->sni);
        if (ctx) caloc_get(ctx, &b->cafile, &b->capath);
        int fl = fcntl(b->fd, F_GETFL);
        b->nonblocking = fl >= 0 && (fl & O_NONBLOCK);
        b->verify_peer = (o_SSL_get_verify_mode(ssl) & SSL098_VERIFY_PEER) != 0;
        Shadow *sh = (Shadow *)calloc(1, sizeof *sh);
        if (!sh) why = "out of memory";
        else {
            sh->refcount = 1;                       // the entry's; sh_release frees it
            sh->rf = b098_sock_read;
            sh->wf = b098_sock_write;
            sh->conn = (SSLConnectionRef)b;
            memcpy(sh->host, b->sni, sizeof sh->host);
            // SSL_VERIFY_NONE: the handshake completes whatever the chain, as in 0.9.8, and
            // SSL_get_verify_result still answers for it.
            sh->noCertVerify = !b->verify_peer;
            if (ossl_init(sh)) { sh_release(sh); why = "engine could not open a connection"; }
            else {
                // A caller that asked 0.9.8 for partial writes gets them from the engine too.
                if (o_SSL_ctrl(ssl, SSL098_CTRL_MODE, 0, NULL) & SSL098_MODE_ENABLE_PARTIAL_WRITE)
                    SSL_set_mode(sh->ssl, SSL_MODE_ENABLE_PARTIAL_WRITE);
                b->sh = sh;
            }
        }
    }
    // The mark that drops the entry when 0.9.8 frees the SSL, by whatever path (b098_ex_free).
    // Without it nothing would, and a new SSL at this one's address could find the entry: so then
    // there is none, and 0.9.8 carries the connection, as for want of memory.
    if (g_exidx >= 0 && o_SSL_set_ex_data(ssl, g_exidx, b) != 1) {
        if (b->sh) sh_release(b->sh);
        free(b);
        if (tf_debug()) tf_log("openssl098: stepped aside (no ex_data mark, so no reclaim)");
        return NULL;
    }
    if (why) {
        b->stepped_aside = 1;
        if (tf_debug()) tf_log("openssl098: stepped aside (%s)", why);
    } else if (tf_debug()) {
        tf_log("openssl098: bridged fd=%d host=%s %s verify=%s%s%s", b->fd, b->sni[0] ? b->sni : "(none)",
               b->nonblocking ? "non-blocking" : "blocking", b->verify_peer ? "peer" : "none",
               b->cafile ? " cafile=" : "", b->cafile ? b->cafile : "");
    }
    b098_put(b);
    return b;
}

// ---- driving the engine ---------------------------------------------------------------------

// After an engine call returned ret <= 0: records what SSL_get_error and SSL_want will say for
// it, moves any errors to 0.9.8's queue, and returns what the 0.9.8 call returns. errno is the
// transport's on the way out, as a caller reading SSL_ERROR_SYSCALL expects.
static int b098_settle(Bridge098 *b, int ret, int fn) {
    int saved = errno;
    int e = SSL_get_error(b->sh->ssl, ret);
    b->want = SSL098_NOTHING;
    switch (e) {
    case SSL_ERROR_WANT_READ:   b->last_error = SSL098_ERROR_WANT_READ;  b->want = SSL098_READING; ERR_clear_error(); break;
    case SSL_ERROR_WANT_WRITE:  b->last_error = SSL098_ERROR_WANT_WRITE; b->want = SSL098_WRITING; ERR_clear_error(); break;
    case SSL_ERROR_ZERO_RETURN: b->last_error = SSL098_ERROR_ZERO_RETURN; ERR_clear_error(); ret = 0; break;
    case SSL_ERROR_SSL:
        // A peer that hangs up without a close_notify. 0.9.8 has no reason for that: its read
        // returns 0 with SSL_ERROR_SYSCALL and an empty queue, which is how its callers tell a
        // bare EOF from a failure. Said the same way here.
        if (ERR_GET_LIB(ERR_peek_error()) == ERR_LIB_SSL &&
            ERR_GET_REASON(ERR_peek_error()) == SSL_R_UNEXPECTED_EOF_WHILE_READING) {
            ERR_clear_error();
            b->last_error = SSL098_ERROR_SYSCALL;
            ret = 0;
            break;
        }
        b->last_error = SSL098_ERROR_SSL;
        if (!push_errors(fn)) o_ERR_put_error(g_lib098, fn, 1, __FILE__, __LINE__);
        break;
    default:                    // SSL_ERROR_SYSCALL, and anything 0.9.8 has no word for
        b->last_error = SSL098_ERROR_SYSCALL;
        push_errors(fn);
        break;
    }
    errno = saved;
    return ret;
}

// A call on a connection whose handshake has failed fails the same way, without touching the
// socket again.
static int b098_dead(Bridge098 *b, int fn) {
    b->last_error = SSL098_ERROR_SSL;
    b->want = SSL098_NOTHING;
    o_ERR_put_error(g_lib098, fn, 1, __FILE__, __LINE__);
    return -1;
}

static int b098_handshake(Bridge098 *b) {
    if (b->connected) { b->last_error = SSL098_ERROR_NONE; return 1; }
    // As ssl23_connect and ssl3_connect begin: this thread's 0.9.8 queue is cleared, so what
    // SSL_get_error finds there afterwards is this handshake's (see my_SSL_get_error).
    o_ERR_clear_error();
    if (b->failed) return b098_dead(b, FN_CONNECT);
    Shadow *s = b->sh;
    sh_unblock_write(s);   // an entry like any other; see bio_bwrite
    ERR_clear_error();     // see the note above my_SSLRead in aquatransport_hooks_mac.c
    int ret = SSL_do_handshake(s->ssl);
    if (ret == 1) {
        b->connected = 1;
        b->last_error = SSL098_ERROR_NONE;
        b->want = SSL098_NOTHING;
        if (b->verify_peer) b->verify_result = X509098_V_OK;   // verified, or it would have failed
        if (tf_debug()) tf_log("openssl098: handshake ok host=%s proto=%s cipher=%s",
                               b->sni[0] ? b->sni : "(none)", SSL_get_version(s->ssl), SSL_get_cipher(s->ssl));
        return 1;
    }
    unsigned long oe = ERR_peek_last_error();
    ret = b098_settle(b, ret, FN_CONNECT);
    int saved = errno;                                   // the transport's, past the log below
    if (b->last_error != SSL098_ERROR_WANT_READ && b->last_error != SSL098_ERROR_WANT_WRITE) {
        b->failed = 1;
        if (ERR_GET_LIB(oe) == ERR_LIB_SSL && ERR_GET_REASON(oe) == SSL_R_CERTIFICATE_VERIFY_FAILED)
            b->verify_result = X509098_V_ERR_CERT_UNTRUSTED;
        if (tf_debug()) {
            char why[192] = "";
            if (oe) ERR_error_string_n(oe, why, sizeof why);
            tf_log("openssl098: handshake FAILED host=%s ssl_err=%d %s", b->sni[0] ? b->sni : "(none)",
                   b->last_error, why);
        }
    }
    errno = saved;
    return ret;
}

// SSL_read and SSL_peek. As in 0.9.8, a read before the handshake has finished finishes it.
static int b098_read(Bridge098 *b, void *buf, int num, int peek) {
    if (!b->connected) {
        int r = b098_handshake(b);
        if (r <= 0) return r;
    }
    sh_unblock_write(b->sh);
    ERR_clear_error();
    int n = peek ? SSL_peek(b->sh->ssl, buf, num) : SSL_read(b->sh->ssl, buf, num);
    if (n > 0) { b->last_error = SSL098_ERROR_NONE; b->want = SSL098_NOTHING; return n; }
    return b098_settle(b, n, FN_READ);
}

// ---- the hooks ------------------------------------------------------------------------------

// The SSL's entry, if it still describes the connection this handshake call is about; otherwise
// the old entry is dropped and NULL returned, so the call decides afresh. Two rules, both 0.9.8's:
//
//   - SSL_connect on a finished SSL starts a new connection. ssl23_connect and ssl3_connect begin
//     `if (!SSL_in_init(s) || SSL_in_before(s)) SSL_clear(s);`, an internal call no hook sees, so
//     `SSL_shutdown; close; SSL_set_fd(s, new); SSL_connect(s)` is a new connection on stock with
//     no SSL_clear from the caller. A bridged entry that is connected, or a stepped-aside one that
//     0.9.8's own test says is finished, goes. A failed one stays: stock keeps a failed SSL in
//     init, so a retry goes on failing on the same socket, and here too.
//   - SSL_do_handshake runs a handshake only `if (SSL_in_init(s) || SSL_in_before(s))`; on a
//     finished connection it is a no-op returning 1, and so it is here: the entry stays.
//
// Either way an entry whose socket has changed goes (same_transport).
static Bridge098 *b098_current(ssl098 *s, int from_connect) {
    Bridge098 *b = b098_get(s);
    if (!b) return NULL;
    int stale = !same_transport(b, s);
    if (from_connect && !stale) {
        if (b->sh) stale = b->connected;
        else {
            int st = o_SSL_state(s);
            stale = !(st & (SSL098_ST_CONNECT | SSL098_ST_ACCEPT)) || (st & SSL098_ST_BEFORE);
        }
    }
    if (!stale) return b;
    if (tf_debug()) tf_log("openssl098: a new connection on a decided SSL; deciding afresh");
    b098_drop(s);
    return NULL;
}

// 0.9.8's SSL_connect begins by making an SSL that has no role yet a client's (SSL_set_connect_state),
// and the bridge does the same before it asks the SSL anything. An SSL of the generic
// SSLv23_method starts out a server's, and Ruby 1.8 calls SSL_connect on one with nothing before
// it. 0.9.8 answers some questions differently for a server: 10.6.8's SSL_get_certificate, which
// b098_decide asks, looks for the certificate a negotiated cipher needs, and with no cipher yet it
// crashes. Stock's own SSL_connect would make the same call first, so a connection then left to
// 0.9.8 finds the SSL as it would have anyway.
static void connect_role098(ssl098 *s) {
    if (layout098_ok() && !field_at(s, SSL098_HANDSHAKE_FUNC_AT)) o_SSL_set_connect_state(s);
}

static int my_SSL_connect(ssl098 *s) {
    if (!ssl098_ready()) return o_SSL_connect(s);
    Bridge098 *b = b098_current(s, 1);
    if (!b) { connect_role098(s); b = b098_decide(s, 1); }
    if (!b || !b->sh) return o_SSL_connect(s);
    return b098_handshake(b);
}

// Unlike SSL_connect, SSL_do_handshake gives an SSL no role: 0.9.8's refuses one that has none yet,
// "connection type not set", and that failure is left to it, deciding nothing.
static int my_SSL_do_handshake(ssl098 *s) {
    if (!ssl098_ready()) return o_SSL_do_handshake(s);
    Bridge098 *b = b098_current(s, 0);
    if (!b && layout098_ok() && !field_at(s, SSL098_HANDSHAKE_FUNC_AT)) {
        if (tf_debug()) tf_log("openssl098: stepped aside (no role yet: SSL_do_handshake's connection type not set)");
        return o_SSL_do_handshake(s);
    }
    if (!b) b = b098_decide(s, 0);
    if (!b || !b->sh) return o_SSL_do_handshake(s);
    return b098_handshake(b);
}

static int my_SSL_read(ssl098 *s, void *buf, int num) {
    Bridge098 *b = bridged(s);
    if (!b) return o_SSL_read(s, buf, num);
    return b098_read(b, buf, num, 0);
}

static int my_SSL_peek(ssl098 *s, void *buf, int num) {
    Bridge098 *b = bridged(s);
    if (!b) return o_SSL_peek(s, buf, num);
    return b098_read(b, buf, num, 1);
}

// 0.9.8's write contract, which is 3.5's too: a write that would block returns -1 with
// SSL_ERROR_WANT_WRITE (or WANT_READ), and the caller retries with the same arguments. So,
// unlike Secure Transport's, it needs no write queue here; the engine's own record layer holds
// what it has encrypted, and the context's SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER lets a caller
// retry from a buffer that has moved, as 0.9.8 callers are entitled to with that mode set.
static int my_SSL_write(ssl098 *s, const void *buf, int num) {
    Bridge098 *b = bridged(s);
    if (!b) return o_SSL_write(s, buf, num);
    if (!b->connected) {
        int r = b098_handshake(b);
        if (r <= 0) return r;
    }
    sh_unblock_write(b->sh);
    ERR_clear_error();
    int n = SSL_write(b->sh->ssl, buf, num);
    if (n > 0) { b->last_error = SSL098_ERROR_NONE; b->want = SSL098_NOTHING; return n; }
    return b098_settle(b, n, FN_WRITE);
}

static int my_SSL_pending(const ssl098 *s) {
    Bridge098 *b = bridged(s);
    if (!b) return o_SSL_pending(s);
    return b->connected ? SSL_pending(b->sh->ssl) : 0;
}

// Answers for the call just made on this SSL, which is when callers ask. 0.9.8's own answer
// would come from the 0.9.8 SSL, which has done nothing. In 0.9.8's order: anything on the
// thread's 0.9.8 error queue decides first -- SSL_ERROR_SYSCALL for a system error, else
// SSL_ERROR_SSL -- and only an empty queue leaves it to what the call itself ran into.
static int my_SSL_get_error(const ssl098 *s, int ret) {
    Bridge098 *b = bridged(s);
    if (!b) return o_SSL_get_error(s, ret);
    if (ret > 0) return SSL098_ERROR_NONE;
    unsigned long e = o_ERR_peek_error();
    if (e) return ERR098_GET_LIB(e) == ERR098_LIB_SYS ? SSL098_ERROR_SYSCALL : SSL098_ERROR_SSL;
    return b->last_error != SSL098_ERROR_NONE ? b->last_error : SSL098_ERROR_SYSCALL;
}

// SSL_want_read() and SSL_want_write() are macros over this.
static int my_SSL_want(const ssl098 *s) {
    Bridge098 *b = bridged(s);
    if (!b) return o_SSL_want(s);
    return b->want ? b->want : SSL098_NOTHING;
}

// SSL_is_init_finished(), SSL_in_init() and their kin are macros over this. The 0.9.8 SSL never
// leaves SSL_ST_BEFORE, so once the engine is connected that is said here instead.
static int my_SSL_state(const ssl098 *s) {
    Bridge098 *b = bridged(s);
    if (!b || !b->connected) return o_SSL_state(s);
    return SSL098_ST_OK;
}

// As 0.9.8: a connection that never finished its handshake has nothing to close and says so
// with 1; otherwise the engine sends its close_notify.
static int my_SSL_shutdown(ssl098 *s) {
    Bridge098 *b = bridged(s);
    if (!b) return o_SSL_shutdown(s);
    if (!b->connected) { b->last_error = SSL098_ERROR_NONE; return 1; }
    sh_unblock_write(b->sh);
    ERR_clear_error();
    int r = SSL_shutdown(b->sh->ssl);
    if (r >= 0) { b->last_error = SSL098_ERROR_NONE; b->want = SSL098_NOTHING; return r; }
    return b098_settle(b, r, FN_SHUTDOWN);
}

// The entry goes with the SSL in b098_ex_free, which runs only when 0.9.8 really frees it: an
// SSL_free that drops one of several references leaves the SSL, and its connection, in use. Only
// without an ex_data index does the entry go here, where it can only be a stepped-aside one.
static void my_SSL_free(ssl098 *s) {
    if (ssl098_ready() && g_exidx < 0) b098_drop(s);
    o_SSL_free(s);
}

// SSL_clear readies an SSL for a new connection, possibly on another socket to another server,
// so whatever was decided about the old one goes; the next handshake decides afresh.
static int my_SSL_clear(ssl098 *s) {
    if (ssl098_ready()) b098_drop(s);
    return o_SSL_clear(s);
}

// Every SSL_set_* and SSL_get_* that 0.9.8 spells as a macro arrives here, SNI's
// SSL_set_tlsext_host_name among them. The bridge reads the name back with SSL_get_servername
// when it decides, so what it sends is what 0.9.8 holds, SSL_clear and all.
static long my_SSL_ctrl(ssl098 *s, int cmd, long larg, void *parg) {
    (void)ssl098_ready();
    return o_SSL_ctrl(s, cmd, larg, parg);
}

static void my_SSL_CTX_free(ssl098_ctx *ctx) {
    if (ssl098_ready()) caloc_drop(ctx);
    o_SSL_CTX_free(ctx);
}

static int my_SSL_CTX_load_verify_locations(ssl098_ctx *ctx, const char *file, const char *path) {
    int ready = ssl098_ready();
    int r = o_SSL_CTX_load_verify_locations(ctx, file, path);
    if (r != 1 || !ready || (!file && !path)) return r;
    pthread_mutex_lock(&gCaLock);
    CaLoc *c = gCaLocs;
    while (c && c->ctx != ctx) c = c->next;
    if (!c && (c = (CaLoc *)calloc(1, sizeof *c))) { c->ctx = ctx; c->next = gCaLocs; gCaLocs = c; }
    if (c) {
        if (file) { char *d = strdup(file); if (d) { free(c->file); c->file = d; } }
        if (path) { char *d = strdup(path); if (d) { free(c->path); c->path = d; } }
    }
    pthread_mutex_unlock(&gCaLock);
    return r;
}

// A new 0.9.8 X509 the caller owns and frees, as 0.9.8's own returns: the engine's leaf, made
// from its DER by 0.9.8's d2i_X509.
static x509_098 *my_SSL_get_peer_certificate(const ssl098 *s) {
    Bridge098 *b = bridged(s);
    if (!b) return o_SSL_get_peer_certificate(s);
    X509 *leaf = b->connected ? SSL_get0_peer_certificate(b->sh->ssl) : NULL;
    if (!leaf) return NULL;
    unsigned char *der = NULL;
    int len = i2d_X509(leaf, &der);
    x509_098 *x = NULL;
    if (len > 0 && der) { const unsigned char *p = der; x = o_d2i_X509(NULL, &p, len); }
    OPENSSL_free(der);
    return x;
}

static stack098 *my_SSL_get_peer_cert_chain(const ssl098 *s) {
    (void)ssl098_ready();
    return o_SSL_get_peer_cert_chain(s);
}

// A bridged connection is an SSL_VERIFY_NONE one (b098_decide), whose chain nothing here checks as
// 0.9.8 would, so once connected it is never reported as good: X509_V_ERR_CERT_UNTRUSTED. Before
// any handshake, 0.9.8's own answer: X509_V_OK, as SSL_new leaves it.
static long my_SSL_get_verify_result(const ssl098 *s) {
    Bridge098 *b = bridged(s);
    if (!b) return o_SSL_get_verify_result(s);
    if (b->verify_result >= 0) return b->verify_result;
    return b->connected ? X509098_V_ERR_CERT_UNTRUSTED : o_SSL_get_verify_result(s);
}

static ssl098_cipher *my_SSL_get_current_cipher(const ssl098 *s) {
    (void)ssl098_ready();
    return o_SSL_get_current_cipher(s);
}

static const char *my_SSL_get_version(const ssl098 *s) {
    (void)ssl098_ready();
    return o_SSL_get_version(s);
}

static ssl098_session *my_SSL_get1_session(ssl098 *s) {
    (void)ssl098_ready();
    return o_SSL_get1_session(s);
}

static int my_SSL_set_session(ssl098 *s, ssl098_session *session) {
    (void)ssl098_ready();
    return o_SSL_set_session(s, session);
}

// Stands in for an original that could not be resolved, so no o_* slot is ever NULL. Called
// through pointers with parameters and int, long or pointer results; on i386 and x86_64 all of
// those come back in the same register, and a zero there is a failure or NULL to every caller.
// Unreachable in practice: a caller binds each of these by name from libssl.0.9.8, so the one
// its own call would need cannot be missing.
static long ssl098_unavailable(void) { return 0; }

static const struct {
    const char *name;
    void       *repl;
    void      **orig;
} kHooks098[] = {
    { "SSL_connect",                   (void *)my_SSL_connect,                   (void **)&o_SSL_connect },
    { "SSL_do_handshake",              (void *)my_SSL_do_handshake,              (void **)&o_SSL_do_handshake },
    { "SSL_read",                      (void *)my_SSL_read,                      (void **)&o_SSL_read },
    { "SSL_peek",                      (void *)my_SSL_peek,                      (void **)&o_SSL_peek },
    { "SSL_write",                     (void *)my_SSL_write,                     (void **)&o_SSL_write },
    { "SSL_pending",                   (void *)my_SSL_pending,                   (void **)&o_SSL_pending },
    { "SSL_get_error",                 (void *)my_SSL_get_error,                 (void **)&o_SSL_get_error },
    { "SSL_want",                      (void *)my_SSL_want,                      (void **)&o_SSL_want },
    { "SSL_state",                     (void *)my_SSL_state,                     (void **)&o_SSL_state },
    { "SSL_shutdown",                  (void *)my_SSL_shutdown,                  (void **)&o_SSL_shutdown },
    { "SSL_free",                      (void *)my_SSL_free,                      (void **)&o_SSL_free },
    { "SSL_clear",                     (void *)my_SSL_clear,                     (void **)&o_SSL_clear },
    { "SSL_ctrl",                      (void *)my_SSL_ctrl,                      (void **)&o_SSL_ctrl },
    { "SSL_CTX_free",                  (void *)my_SSL_CTX_free,                  (void **)&o_SSL_CTX_free },
    { "SSL_CTX_load_verify_locations", (void *)my_SSL_CTX_load_verify_locations, (void **)&o_SSL_CTX_load_verify_locations },
    { "SSL_get_peer_certificate",      (void *)my_SSL_get_peer_certificate,      (void **)&o_SSL_get_peer_certificate },
    { "SSL_get_peer_cert_chain",       (void *)my_SSL_get_peer_cert_chain,       (void **)&o_SSL_get_peer_cert_chain },
    { "SSL_get_verify_result",         (void *)my_SSL_get_verify_result,         (void **)&o_SSL_get_verify_result },
    { "SSL_get_current_cipher",        (void *)my_SSL_get_current_cipher,        (void **)&o_SSL_get_current_cipher },
    { "SSL_get_version",               (void *)my_SSL_get_version,               (void **)&o_SSL_get_version },
    { "SSL_get1_session",              (void *)my_SSL_get1_session,              (void **)&o_SSL_get1_session },
    { "SSL_set_session",               (void *)my_SSL_set_session,               (void **)&o_SSL_set_session },
};
#define NHOOKS098 (sizeof kHooks098 / sizeof kHooks098[0])

// The accessors, in the same shape; never rebound.
static const struct {
    const char *const *providers;
    const char        *name;
    void             **orig;
} kHelpers098[] = {
    { kSSL098Providers,    "SSL_get_fd",                  (void **)&o_SSL_get_fd },
    { kSSL098Providers,    "SSL_get_rbio",                (void **)&o_SSL_get_rbio },
    { kSSL098Providers,    "SSL_get_wbio",                (void **)&o_SSL_get_wbio },
    { kSSL098Providers,    "SSL_get_certificate",         (void **)&o_SSL_get_certificate },
    { kSSL098Providers,    "SSL_set_connect_state",       (void **)&o_SSL_set_connect_state },
    { kSSL098Providers,    "SSL_set_accept_state",        (void **)&o_SSL_set_accept_state },
    { kSSL098Providers,    "SSL_get_verify_mode",         (void **)&o_SSL_get_verify_mode },
    { kSSL098Providers,    "SSL_get_servername",          (void **)&o_SSL_get_servername },
    { kSSL098Providers,    "SSL_get_SSL_CTX",             (void **)&o_SSL_get_SSL_CTX },
    { kSSL098Providers,    "SSL_get_info_callback",       (void **)&o_SSL_get_info_callback },
    { kSSL098Providers,    "SSL_CTX_get_info_callback",   (void **)&o_SSL_CTX_get_info_callback },
    { kSSL098Providers,    "SSL_CTX_sess_get_new_cb",     (void **)&o_SSL_CTX_sess_get_new_cb },
    { kSSL098Providers,    "SSL_CTX_sess_get_remove_cb",  (void **)&o_SSL_CTX_sess_get_remove_cb },
    { kSSL098Providers,    "SSL_CTX_sess_get_get_cb",     (void **)&o_SSL_CTX_sess_get_get_cb },
    { kSSL098Providers,    "SSL_CTX_get_client_cert_cb",  (void **)&o_SSL_CTX_get_client_cert_cb },
    { kSSL098Providers,    "TLSv1_client_method",         (void **)&o_TLSv1_client_method },
    { kSSL098Providers,    "SSL_CTX_new",                 (void **)&o_SSL_CTX_new },
    { kSSL098Providers,    "SSL_new",                     (void **)&o_SSL_new },
    { kCrypto098Providers, "BIO_method_type",             (void **)&o_BIO_method_type },
    { kCrypto098Providers, "d2i_X509",                    (void **)&o_d2i_X509 },
    { kCrypto098Providers, "ERR_put_error",               (void **)&o_ERR_put_error },
    { kCrypto098Providers, "ERR_peek_error",              (void **)&o_ERR_peek_error },
    { kCrypto098Providers, "ERR_clear_error",             (void **)&o_ERR_clear_error },
    { kSSL098Providers,    "SSL_get_ex_new_index",        (void **)&o_SSL_get_ex_new_index },
    { kSSL098Providers,    "SSL_set_ex_data",             (void **)&o_SSL_set_ex_data },
    { kCrypto098Providers, "ERR_get_next_error_library",  (void **)&o_ERR_get_next_error_library },
    { kCrypto098Providers, "ERR_load_strings",            (void **)&o_ERR_load_strings },
    { kCrypto098Providers, "ERR_reason_error_string",     (void **)&o_ERR_reason_error_string },
};
#define NHELPERS098 (sizeof kHelpers098 / sizeof kHelpers098[0])

// Only libssl.0.9.8's and libcrypto.0.9.8's exports are searched, as Secure Transport's
// originals are only Security's. One missing entry point leaves the whole group inert -- every
// hook a plain pass-through -- since a bridge that has some of a connection's calls and not
// others would be worse than none.
static void resolve_098(void) {
    int ok = 1;
    for (size_t i = 0; i < NHOOKS098; i++) {
        void *real = fishhook_resolve(kSSL098Providers, kHooks098[i].name);
        if (!real) {
            tf_log("could not resolve 0.9.8 %s", kHooks098[i].name);
            real = (void *)ssl098_unavailable;
            ok = 0;
        }
        *(kHooks098[i].orig) = real;
    }
    for (size_t i = 0; i < NHELPERS098; i++) {
        void *real = fishhook_resolve(kHelpers098[i].providers, kHelpers098[i].name);
        if (!real) {
            tf_log("could not resolve 0.9.8 %s", kHelpers098[i].name);
            real = (void *)ssl098_unavailable;
            ok = 0;
        }
        *(kHelpers098[i].orig) = real;
    }
    if (ok) register_lib();
    g_098_ok = ok;
    tf_log(ok ? "OpenSSL 0.9.8 resolved" : "OpenSSL 0.9.8 incomplete; its hooks pass through");
}

// Collects the group. Called from the engine constructor once the process is found eligible,
// so excluded processes never carry it. As with Secure Transport, rebinding needs nothing
// loaded: fishhook's add-image callback rebinds libssl.0.9.8's callers whenever they arrive.
struct tf_hook_group tf_openssl098_hooks(void) {
    static struct rebinding r[NHOOKS098];
    if (tf_flag("disable-openssl098")) {
        if (tf_debug()) tf_log("OpenSSL 0.9.8 hooks off: disable-openssl098");
        return (struct tf_hook_group){ NULL, 0 };
    }
    for (size_t i = 0; i < NHOOKS098; i++)
        r[i] = (struct rebinding){ kHooks098[i].name, kHooks098[i].repl, NULL, kSSL098Providers };
    return (struct tf_hook_group){ r, NHOOKS098 };
}
