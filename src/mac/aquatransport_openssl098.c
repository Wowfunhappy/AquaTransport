// OpenSSL 0.9.8 bridge for AquaTransport (10.6 - 10.9).
//
// Mac OS X ships OpenSSL 0.9.8 as /usr/lib/libssl.0.9.8.dylib, and plenty of the system still
// speaks TLS through it rather than Secure Transport: curl on 10.6 - 10.8, and Python's and
// Ruby's SSL modules through 10.9. It negotiates TLS 1.0 at most, which most hosts now refuse,
// and nothing the Secure Transport hooks do reaches it. The libssl facade asks this bridge for
// replacements for its client entry points and runs each supported connection on the engine.
//
// Only Apple's copy is touched. The facade keeps Apple's implementation as the runtime delegate
// /usr/lib/libssl.0.9.8.apple, and this bridge resolves originals only from that retained image.
// A program on an OpenSSL of its own never loads the facade and never reaches this entry point.
// disabled.txt still excludes a process from this bridge along with everything else.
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
// for every Secure Transport connection it carries. Trust is stock 10.6's -- the caller's own
// anchors plus the keychain, the caller's verify callback, SSL_get_verify_result -- see "trust,
// as 0.9.8 decides it" below; under SSL_VERIFY_PEER a chain it refuses fails the handshake with
// 0.9.8's own "certificate verify failed".
//
// CALLING THE ORIGINAL -- as in the Secure Transport hooks, never call a hooked function by
// name. This file compiles against OpenSSL 3.5, whose SSL_connect is the engine's own, so the
// name would not even reach 0.9.8. Always call through the o_* pointers, which are resolved
// only through libssl.0.9.8's and libcrypto.0.9.8's exports. The unprefixed SSL_* and ERR_*
// calls in this file are 3.5's, on the Shadow's SSL.

#include "../aquatransport.h"
#include "aquatransport_openssl098.h"
#include "aquatransport_openssl098_dispatch.h"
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
#include <malloc/malloc.h>
#include <sys/utsname.h>

static const char kSSL098Delegate[] = "/usr/lib/libssl.0.9.8.apple";
static const char *const kCrypto098Providers[] = { "/usr/lib/libcrypto.0.9.8.dylib", NULL };
static void *gSSL098Handle;
static void *gCrypto098Handle;

// The real 0.9.8 entry points the facade replaces. Resolved at registration; see resolve_098.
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
static int             (*o_SSL_get_shutdown)(const ssl098 *);
static void            (*o_SSL_set_shutdown)(ssl098 *, int);
static void            (*o_SSL_free)(ssl098 *);
static int             (*o_SSL_clear)(ssl098 *);
static long            (*o_SSL_ctrl)(ssl098 *, int, long, void *);
static x509_098       *(*o_SSL_get_peer_certificate)(const ssl098 *);
static stack098       *(*o_SSL_get_peer_cert_chain)(const ssl098 *);
static long            (*o_SSL_get_verify_result)(const ssl098 *);
static ssl098_cipher  *(*o_SSL_get_current_cipher)(const ssl098 *);
static const char     *(*o_SSL_get_version)(const ssl098 *);
static ssl098_session *(*o_SSL_get1_session)(ssl098 *);
static ssl098_session *(*o_SSL_get_session)(const ssl098 *);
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
static int          (*o_SSL_get_quiet_shutdown)(const ssl098 *);
static const char  *(*o_SSL_get_servername)(const ssl098 *, int);
static ssl098_ctx  *(*o_SSL_get_SSL_CTX)(const ssl098 *);
static info_cb098   (*o_SSL_get_info_callback)(const ssl098 *);
static info_cb098   (*o_SSL_CTX_get_info_callback)(ssl098_ctx *);
static info_cb098   (*o_SSL_CTX_sess_get_new_cb)(ssl098_ctx *);
static info_cb098   (*o_SSL_CTX_sess_get_remove_cb)(ssl098_ctx *);
static info_cb098   (*o_SSL_CTX_sess_get_get_cb)(ssl098_ctx *);
static info_cb098   (*o_SSL_CTX_get_client_cert_cb)(ssl098_ctx *);
static x509_store098 *(*o_SSL_CTX_get_cert_store)(const ssl098_ctx *);
static verify_cb098 (*o_SSL_get_verify_callback)(const ssl098 *);
static int          (*o_SSL_get_verify_depth)(const ssl098 *);
static int          (*o_SSL_get_ex_data_X509_STORE_CTX_idx)(void);
static stack098    *(*o_SSL_get_ciphers)(const ssl098 *);
static const char  *(*o_SSL_CIPHER_get_version)(const ssl098_cipher *);
static const char  *(*o_SSL_CIPHER_get_name)(const ssl098_cipher *);
static int          (*o_SSL_CIPHER_get_bits)(const ssl098_cipher *, int *);
static const void  *(*o_TLSv1_client_method)(void);
static const void  *(*o_SSLv23_method)(void);
static const void  *(*o_SSLv23_client_method)(void);
static const void  *(*o_SSL_get_ssl_method)(ssl098 *);
static ssl098_ctx  *(*o_SSL_CTX_new)(const void *);
static void         (*o_SSL_CTX_free)(ssl098_ctx *);
static ssl098      *(*o_SSL_new)(ssl098_ctx *);
static void         (*o_SSL_set_verify_depth)(ssl098 *, int);
static void         (*o_SSL_set_connect_state)(ssl098 *);
static void         (*o_SSL_set_accept_state)(ssl098 *);
static void         (*o_SSL_CTX_set_cert_verify_callback)(ssl098_ctx *, int (*)(x509_sctx098 *, void *), void *);
// libcrypto.0.9.8: certificates for the caller, and its error queue.
static x509_098     *(*o_d2i_X509)(x509_098 **, const unsigned char **, long);
static int           (*o_i2d_X509)(x509_098 *, unsigned char **);
static x509_098     *(*o_X509_new)(void);
static void          (*o_X509_free)(x509_098 *);
static int           (*o_X509_check_issued)(x509_098 *, x509_098 *);
static int           (*o_X509_check_trust)(x509_098 *, int, int);
static int           (*o_X509_check_ca)(x509_098 *);
static int           (*o_X509_check_purpose)(x509_098 *, int, int);
static int           (*o_X509_cmp)(const x509_098 *, const x509_098 *);
static int           (*o_X509_cmp_current_time)(void *);
static int           (*o_X509_get_ext_count)(x509_098 *);
static void         *(*o_X509_get_ext)(x509_098 *, int);
static int           (*o_X509_get_ext_by_NID)(x509_098 *, int, int);
static void         *(*o_X509_get_ext_d2i)(x509_098 *, int, int *, int *);
static int           (*o_X509_EXTENSION_get_critical)(void *);
static int           (*o_X509_supported_extension)(void *);
static long          (*o_ASN1_INTEGER_get)(void *);
static void          (*o_BASIC_CONSTRAINTS_free)(void *);
static void          (*o_PROXY_CERT_INFO_EXTENSION_free)(void *);
static void         *(*o_X509_get_subject_name)(x509_098 *);
static void         *(*o_X509_get_issuer_name)(x509_098 *);
static int           (*o_X509_NAME_cmp)(const void *, const void *);
static int           (*o_CRYPTO_add_lock)(int *, int, int, const char *, int);
static int           (*o_X509_STORE_add_cert)(x509_store098 *, x509_098 *);
static int           (*o_X509_set_notBefore)(x509_098 *, void *);
static int           (*o_X509_set_notAfter)(x509_098 *, void *);
static void         *(*o_X509_gmtime_adj)(void *, long);
static void          (*o_ASN1_TIME_free)(void *);
static x509_store098 *(*o_X509_STORE_new)(void);
static void          (*o_X509_STORE_free)(x509_store098 *);
static x509_sctx098 *(*o_X509_STORE_CTX_new)(void);
static int           (*o_X509_STORE_CTX_init)(x509_sctx098 *, x509_store098 *, x509_098 *, stack098 *);
static void          (*o_X509_STORE_CTX_free)(x509_sctx098 *);
static int           (*o_X509_STORE_CTX_set_default)(x509_sctx098 *, const char *);
static int           (*o_X509_STORE_CTX_set_ex_data)(x509_sctx098 *, int, void *);
static void          (*o_X509_STORE_CTX_set_verify_cb)(x509_sctx098 *, verify_cb098);
static void          (*o_X509_STORE_CTX_set_flags)(x509_sctx098 *, unsigned long);
static void          (*o_X509_STORE_CTX_set_depth)(x509_sctx098 *, int);
static int           (*o_X509_STORE_CTX_get_error)(x509_sctx098 *);
static int           (*o_X509_STORE_CTX_get_error_depth)(x509_sctx098 *);
static x509_098     *(*o_X509_STORE_CTX_get_current_cert)(x509_sctx098 *);
static stack098     *(*o_X509_STORE_CTX_get_chain)(x509_sctx098 *);
static int           (*o_X509_STORE_CTX_get1_issuer)(x509_098 **, x509_sctx098 *, x509_098 *);
static unsigned long (*o_X509_VERIFY_PARAM_get_flags)(void *);
static int           (*o_X509_VERIFY_PARAM_get_depth)(const void *);
static void          (*o_X509_VERIFY_PARAM_set_depth)(void *, int);
static int           (*o_X509_VERIFY_PARAM_set1)(void *, const void *);
static stack098     *(*o_sk_new_null)(void);
static int           (*o_sk_push)(stack098 *, void *);
static void         *(*o_sk_pop)(stack098 *);
static int           (*o_sk_num)(const stack098 *);
static void         *(*o_sk_value)(const stack098 *, int);
static void         *(*o_sk_delete)(stack098 *, int);
static void          (*o_sk_free)(stack098 *);
static void          (*o_sk_pop_free)(stack098 *, void (*)(void *));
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

// True once every original is resolved. Registration resolves the retained Apple delegate before
// the facade can select any replacement, so a missing entry point leaves the whole facade on its
// original dispatch table.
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
    int               diagnostic_only; // observed only through a pass-through read/write/handshake
    int               fd;              // the socket decided on; see same_transport
    int               nonblocking;     // the socket's mode at the handshake, for the log
    char              sni[256];        // the caller's SSL_set_tlsext_host_name, if any
    int               verify_peer;     // SSL_VERIFY_PEER asked for
    stack098         *peer;            // the server's chain as 0.9.8 X509s, leaf first
    int               connected;
    int               failed;          // the engine's handshake failed: so does every later call
    int               hello_alert;     // it failed on the server's alert, its first record; see
                                       // my_SSL_get_shutdown
    int               last_error;      // SSL_get_error for the last call, 0.9.8's numbering
    int               want;            // SSL_want for the last call
    long              verify_result;   // -1 until checked; see b098_verify
    const ssl098_cipher *cipher;       // what SSL_get_current_cipher says once connected
} Bridge098;

#define NBUCKETS 64
static Bridge098 *gBridges[NBUCKETS];
static pthread_mutex_t gBridgeLock = PTHREAD_MUTEX_INITIALIZER;
static int g_exidx = -1;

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
    if (b->peer) o_sk_pop_free(b->peer, (void (*)(void *))o_X509_free);
    free(b);
    return 1;
}

// Remember an implicit or role-less connection solely so its step-aside event is emitted once.
// This entry never gains a Shadow, so every TLS call continues to the same 0.9.8 function it did
// before diagnostics existed. SSL_clear, SSL_free and a later new connection discard it through
// the same lifecycle as every other side-table entry.
static Bridge098 *b098_note_passthrough(ssl098 *ssl, const char *reason) {
    if (!tf_debug()) return NULL;
    int fd = o_SSL_get_fd(ssl);
    Bridge098 *b = b098_get(ssl);
    if (b && b->fd != fd) { b098_drop(ssl); b = NULL; }
    if (b) return b;
    b = (Bridge098 *)calloc(1, sizeof *b);
    if (!b) return NULL;
    b->ssl = ssl;
    b->verify_result = -1;
    b->stepped_aside = 1;
    b->diagnostic_only = 1;
    b->fd = fd;
    if (g_exidx >= 0 && o_SSL_set_ex_data(ssl, g_exidx, b) != 1) {
        free(b);
        return NULL;
    }
    b098_put(b);
    if (tf_debug()) tf_log("openssl098: stepped aside (%s)", reason);
    return b;
}

// The ex_data index that marks an SSL with an entry; -1 when 0.9.8 would not give one, and then
// nothing is bridged (b098_decide): without the reclaim, a new SSL at a freed one's address, on
// a descriptor with the same number, would find the old connected entry. Its free callback runs
// inside 0.9.8's SSL_free, by whatever path that was called, and only when the SSL really goes
// (not on a free that just drops a reference), for every SSL: a marked one has its entry dropped. The mark is only ever a
// sign that there may be an entry -- dropping is by the SSL's address, so a mark copied by
// SSL_dup, or left by an entry already gone, drops nothing that is not that SSL's own.
static void b098_ex_free(void *parent, void *ptr, void *ad, int idx, long argl, void *argp) {
    (void)ad; (void)idx; (void)argl; (void)argp;
    if (ptr && b098_drop(parent) && tf_debug())
        tf_log("openssl098: SSL freed; its entry goes");
}

// Whether the SSL is still on the plain, shared socket BIO its entry was decided on.
// SSL_set_fd with the same descriptor, or SSL_set_bio with one new socket BIO for both directions,
// leaves a stock connection running, and so leaves this one. Split BIOs, a filter or memory BIO,
// or another descriptor are another transport; the bridge must not bypass what the caller put in.
static int same_transport(const Bridge098 *b, const ssl098 *ssl) {
    bio098 *rb = o_SSL_get_rbio(ssl);
    return rb && rb == o_SSL_get_wbio(ssl) && o_BIO_method_type(rb) == BIO098_TYPE_SOCKET &&
           o_SSL_get_fd(ssl) == b->fd;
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

// 0.9.8 hands out ex_data index 0 like any other, but SSL_set_app_data writes to it without
// asking for it (1.1 reserves it for that). Measured: a probe's own SSL_set_app_data was
// overwritten by the bridge's mark, which had been given 0. So the bridge never keeps 0: a first
// index is taken without a free callback and left unused -- 0, if 0.9.8 had it to give, which
// stays the application's -- and the mark's is the next.
static void register_lib(void) {
    (void)o_SSL_get_ex_new_index(0, NULL, NULL, NULL, NULL);
    g_exidx = o_SSL_get_ex_new_index(0, NULL, NULL, NULL, b098_ex_free);
    if (g_exidx == 0) g_exidx = -1;            // only if the first failed: then nothing is bridged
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

// ---- trust, as 0.9.8 decides it -------------------------------------------------------------
//
// Stock 10.6 trusts a server's chain when 0.9.8's own check passes -- the chain reaches a root
// in the caller's own certificate store (what SSL_CTX_load_verify_locations loaded, file or
// hashed directory, or what the caller added to the store itself) -- or, when that check has
// failed for want of an issuer, when Apple's Trust Evaluation Agent finds one in the keychain.
// OPENSSL_X509_TEA_DISABLE in the environment turns the agent off, and the caller's store is then
// all there is: measured on 10.6.8, curl --cacert reaches a server under a root trusted only in
// the System keychain, and with the variable set is refused.
//
// The bridge makes that same check, 0.9.8's X509_verify_cert step by step (check098), on 0.9.8's
// own objects and with 0.9.8's own functions wherever 0.9.8 has one, so that each step decides
// as stock's does and the caller's verify callback is called as stock calls it:
//
//   - The chain is built as 0.9.8 builds it: from the leaf through the certificates the server
//     sent (X509_check_issued, as its find_issuer), then from the caller's store
//     (X509_STORE_CTX_get1_issuer), as far as the verify depth allows, holding the same objects
//     0.9.8's chain would. Where it stops short of a root the store holds, the error is 0.9.8's:
//     18 a lone self-signed certificate, 19 a self-signed one the server sent atop the chain, 20
//     or 2 an issuer nowhere to be found.
//   - The certificates the server sent are checked as check_chain_extensions checks them, in its
//     order: 34 a critical extension 0.9.8 does not support (X509_supported_extension), 40 a
//     proxy certificate, 24 or 37 a CA where none should be or none where one should
//     (X509_check_ca), 26 the wrong purpose (X509_check_purpose), 25 a path length exceeded
//     (basicConstraints, through X509_get_ext_d2i).
//   - The last certificate is checked for trust as check_trust does (X509_check_trust, for the
//     context's trust, SSL server's): 28 if its trust settings reject that use, 27 if they do
//     not allow it. A root the store holds, trusted or not, is where the check ends either way:
//     the keychain is never asked about it.
//   - Then internal_verify, deepest certificate first: its signature under the certificate above
//     it (6 if that one's key will not decode, 7 if the signature does not verify), its dates
//     (check_cert_time: 9, 10, 13, 14, by 0.9.8's own X509_cmp_current_time), then the callback
//     with preverify_ok 1 -- after an error the callback let through, with that error still set,
//     as 0.9.8 leaves it. A last certificate that is not self-signed gets no call of its own:
//     there the walk starts one below it, or ends with 21 if there is nothing below.
//   - The one step 0.9.8's own code cannot make is the signature check: it cannot verify the
//     ECDSA, or the SHA-2 signatures over ECDSA keys, that most of the web now sends. The engine's
//     OpenSSL 3.5 makes it, link by link, on the two certificates' own DER (sig_error): the
//     issuer's key, X509_verify of the subject. Nothing else -- not the dates, the keychain or how
//     SecTrust would build a chain -- has a say in it. X509_verify is not bound by 3.5's security
//     levels, so MD5 and SHA-1 signatures verify as they do in 0.9.8; what 3.5 cannot verify at
//     all (MD2, say) fails with 7. Unlike 0.9.8, every link is verified every time: 0.9.8 skips
//     one it has verified before in the same X509 object (its valid flag), a store's certificate
//     included.
//
// Then Apple's addition, as its X509_verify_cert has it (x509_vfy_apple.c) and as measured on
// 10.6.8 and 10.9.5: if that check failed with 2, 19 or 20 and the agent is on, the server's chain
// is evaluated again against the keychain, its roots and its trust settings (SecTrust with the
// system's anchors), and trusted if that evaluation trusts it. What the agent is given is pruned
// to the verify depth (tea_trusts): measured on 10.6.8, 8448's leaf and intermediate under a
// keychain root pass at depth 2 and fail at 1 and 0, where the intermediate is pruned away -- and
// pass at 1 and 0 too once that intermediate is in the keychain, through a chain of 3 the agent
// built (on 10.6.8 and 10.9.5, stock and here alike): what it builds is not bounded. The
// callback is not called again; the result becomes X509_V_OK. This is the only use of SecTrust. No
// host name in it: 0.9.8 checks none, and its callers check their own (curl does). The name the
// handshake sends is the caller's SNI, which 0.9.8 keeps across SSL_clear, so it may not even be
// this server's.
//
// A leaf sent alone is no exception. Its missing issuer is 0.9.8's 20, so the agent is asked, as
// for any other chain: measured on 10.6.8, a leaf issued by a root only the keychain trusts, sent
// alone (8463), is trusted by stock and here alike, and one whose intermediate is nowhere (8464) is
// refused by both. Only a callback that lets the 20 through goes on to 21 (and, before it, 27 from
// check_trust), and then the agent is not asked, since the check passed.
//
// A second, and the point of the bridge: signatures are checked by OpenSSL 3, so algorithms 0.9.8
// cannot verify -- RSA-PSS, ECDSA with SHA-2, Ed25519 -- verify here, where stock fails the link
// with 7 (certificate signature failure). A chain today's servers send is checked, not refused for
// its age. Every other step, and every signature 0.9.8 can verify, is judged as stock would.
//
// What the bridge does not take on, it leaves to 0.9.8 before the first byte (b098_decide, through
// check_differs): an application verify callback (SSL_CTX_set_cert_verify_callback), which
// replaces the whole check; a purpose or trust other than SSL server's, from the SSL, its context
// or the store; verify flags other than ignoring critical extensions and reporting policies, among
// them CRL checks, a fixed check time, policy checks and proxy certificates allowed (the flag, or
// OPENSSL_ALLOW_PROXY_CERTS); a store with verification functions of its own; and an SSL,
// X509_STORE_CTX or X509 not laid out as 0.9.8y's.

// The SSL and X509_STORE_CTX layout (sctx098_fields, SSL098_*_AT), checked once against 0.9.8's
// accessors on objects of our own; and what a fresh store puts in an X509_STORE_CTX, set up for
// an SSL server as ssl_verify_cert_chain sets it up, which a caller's must match.
static pthread_once_t g_layout_once = PTHREAD_ONCE_INIT;
static int g_layout_ok = 0;
static sctx098_fields g_sctx_fresh;
static param098_fields g_param_fresh;

static void *field_at(const void *base, size_t off) { return *(void *const *)((const char *)base + off); }

static int layout_probe_cb(int ok, x509_sctx098 *c) { (void)c; return ok; }
static int layout_probe_app(x509_sctx098 *c, void *arg) { (void)c; (void)arg; return 0; }

// The SSL fields: a context and an SSL of our own, each field set through 0.9.8 and read back
// where the bridge reads it. Before reading through the param pointer, malloc_size makes sure it
// is a heap block of at least the size the bridge reads: a wrong offset is caught, not followed.
static int ssl098_layout_check(void) {
    const void *meth = o_TLSv1_client_method();
    ssl098_ctx *sc = meth ? o_SSL_CTX_new(meth) : NULL;
    ssl098 *ss = sc ? o_SSL_new(sc) : NULL;
    int ok = ss && field_at(sc, SSL098_CTX_CERT_STORE_AT) == o_SSL_CTX_get_cert_store(sc) &&
             field_at(sc, SSL098_CTX_APP_VERIFY_AT) == NULL;
    if (ok) {
        o_SSL_CTX_set_cert_verify_callback(sc, layout_probe_app, NULL);
        ok = field_at(sc, SSL098_CTX_APP_VERIFY_AT) == (void *)layout_probe_app;
        o_SSL_set_verify_depth(ss, 7);
        void *p = field_at(ss, SSL098_PARAM_AT);
        ok = ok && p && malloc_size(p) >= sizeof(param098_fields) && ((param098_fields *)p)->depth == 7 &&
             o_X509_VERIFY_PARAM_get_depth(p) == 7 && o_SSL_get_verify_depth(ss) == 7;
        // handshake_func: NULL on a new SSL, set by SSL_set_connect_state, and set to something
        // else by SSL_set_accept_state (a client method's ssl_accept is ssl_undefined_function).
        void *none = field_at(ss, SSL098_HANDSHAKE_FUNC_AT), *conn, *acc;
        o_SSL_set_connect_state(ss);
        conn = field_at(ss, SSL098_HANDSHAKE_FUNC_AT);
        o_SSL_set_accept_state(ss);
        acc = field_at(ss, SSL098_HANDSHAKE_FUNC_AT);
        ok = ok && !none && conn && acc && conn != acc;
    }
    if (ss) o_SSL_free(ss);
    if (sc) o_SSL_CTX_free(sc);
    return ok;
}

// The X509_STORE_CTX fields, on a context initialised on a store of our own. Each is checked
// through 0.9.8's accessor where it has one, set through one where it is set, or found where
// X509_STORE_CTX_init leaves it. current_issuer has neither accessor nor setter: it and
// current_crl are the two pointers between current_cert and ex_data, both checked here, both
// NULL after init; the bridge writes current_issuer only while it calls the callback, and clears
// it again before the context is freed.
static int sctx098_layout_check(void) {
    x509_store098 *st = o_X509_STORE_new();
    x509_098 *x = o_X509_new();
    stack098 *sk = o_sk_new_null();
    x509_sctx098 *c = o_X509_STORE_CTX_new();
    sctx098_fields *f = (sctx098_fields *)c;
    int inited = st && x && sk && c && o_X509_STORE_CTX_init(c, st, x, sk) == 1;
    int ok = inited && f->ctx == st && f->cert == x && f->untrusted == sk && f->param && !f->chain &&
             !f->current_cert && !f->current_issuer && !f->current_crl;
    if (ok) {
        param098_fields *p = (param098_fields *)f->param;
        g_sctx_fresh = *f;
        o_X509_STORE_CTX_set_default(c, "ssl_server");
        g_param_fresh = *p;
        ok = p->flags == o_X509_VERIFY_PARAM_get_flags(f->param) &&
             p->depth == o_X509_VERIFY_PARAM_get_depth(f->param);
        o_X509_VERIFY_PARAM_set_depth(f->param, 5);
        o_X509_STORE_CTX_set_flags(c, X509098_V_FLAG_CHECK_SS_SIGNATURE);
        o_X509_STORE_CTX_set_verify_cb(c, layout_probe_cb);
        ok = ok && p->depth == 5 && (p->flags & X509098_V_FLAG_CHECK_SS_SIGNATURE) &&
             f->verify_cb == layout_probe_cb;
        f->error_depth = 7; f->error = 42; f->current_cert = x; f->chain = sk;
        ok = ok && o_X509_STORE_CTX_get_error_depth(c) == 7 && o_X509_STORE_CTX_get_error(c) == 42 &&
             o_X509_STORE_CTX_get_current_cert(c) == x && o_X509_STORE_CTX_get_chain(c) == sk;
        f->error_depth = 0; f->error = 0; f->current_cert = NULL; f->chain = NULL;
        int idx = o_SSL_get_ex_data_X509_STORE_CTX_idx();
        ok = ok && idx >= 0 && o_X509_STORE_CTX_set_ex_data(c, idx, (void *)layout_probe_cb) == 1 &&
             f->ex_data_sk && o_sk_num(f->ex_data_sk) > idx && o_sk_value(f->ex_data_sk, idx) == (void *)layout_probe_cb;
    }
    // 0.9.8y's X509_STORE_CTX_init frees the context itself when it fails for want of memory for
    // its ex_data, so one whose init failed is never freed here: it may already be gone. (Its
    // other failure, no memory for a param, leaves it allocated; that is leaked, once.)
    if (c && (inited || !(st && x && sk))) o_X509_STORE_CTX_free(c);
    if (sk) o_sk_free(sk);
    if (x) o_X509_free(x);
    if (st) o_X509_STORE_free(st);
    return ok;
}

static void *x098_time(x509_098 *x, int after);

// The X509 fields (X509098_*_AT), on a certificate of our own: its reference count as a store
// counts the reference it takes (X509_STORE_add_cert), and its dates as X509_set_notBefore and
// X509_set_notAfter set them -- one in the future, one in the past, so neither can pass for the
// other. malloc_size guards each pointer before it is followed, as above.
static int x509_layout_check(void) {
    x509_store098 *st = o_X509_STORE_new();
    x509_098 *x = o_X509_new();
    void *later = o_X509_gmtime_adj(NULL, 86400), *earlier = o_X509_gmtime_adj(NULL, -86400);
    int *refs = x ? (int *)((char *)x + X509098_REFERENCES_AT) : NULL;
    int ok = st && x && later && earlier && *refs == 1 && o_X509_STORE_add_cert(st, x) == 1 && *refs == 2 &&
             o_X509_set_notBefore(x, later) == 1 && o_X509_set_notAfter(x, earlier) == 1;
    void *cinf = ok ? field_at(x, X509098_CERT_INFO_AT) : NULL;
    void *val = cinf && malloc_size(cinf) >= X509098_CINF_VALIDITY_AT + sizeof(void *)
              ? field_at(cinf, X509098_CINF_VALIDITY_AT) : NULL;
    ok = ok && val && malloc_size(val) >= 2 * sizeof(void *) && x098_time(x, 0) && x098_time(x, 1) &&
         o_X509_cmp_current_time(x098_time(x, 0)) > 0 && o_X509_cmp_current_time(x098_time(x, 1)) < 0;
    if (st) o_X509_STORE_free(st);
    if (x) o_X509_free(x);
    if (later) o_ASN1_TIME_free(later);
    if (earlier) o_ASN1_TIME_free(earlier);
    return ok;
}

static void layout098_check(void) {
    g_layout_ok = sctx098_layout_check() && ssl098_layout_check() && x509_layout_check();
    if (!g_layout_ok) tf_log("openssl098: SSL, X509_STORE_CTX or X509 is not laid out as 0.9.8y's; every connection stays on 0.9.8");
}

static int layout098_ok(void) {
    pthread_once(&g_layout_once, layout098_check);
    return g_layout_ok;
}

// The context set up as ssl_verify_cert_chain sets it up, in its order: the SSL's verify depth,
// the SSL in its ex_data, an SSL server's defaults, then the SSL's own parameters over them.
static void setup_as_ssl(x509_sctx098 *c, ssl098 *ssl) {
    int depth = o_SSL_get_verify_depth(ssl);
    if (depth >= 0) o_X509_STORE_CTX_set_depth(c, depth);
    o_X509_STORE_CTX_set_ex_data(c, o_SSL_get_ex_data_X509_STORE_CTX_idx(), ssl);
    o_X509_STORE_CTX_set_default(c, "ssl_server");
    o_X509_VERIFY_PARAM_set1(((sctx098_fields *)c)->param, field_at(ssl, SSL098_PARAM_AT));
}

// Set once an X509_STORE_CTX_init has failed, which 0.9.8y does only for want of memory: it may
// then have freed the context itself, or not (sctx098_layout_check), so the bridge never frees
// one whose init failed -- and, so that what it may leak is leaked once, never tries again.
static int g_init_failed = 0;

// NULL when 0.9.8 would check this SSL's chains as the bridge does; else why not. Its parameters
// are the ones 0.9.8 would verify with: the store's, an SSL server's defaults, then the SSL's own
// (which SSL_new copied from its context's; 0.9.8 reads the SSL's alone).
static const char *check_differs(ssl098 *ssl, ssl098_ctx *ctx) {
    if (field_at(ctx, SSL098_CTX_APP_VERIFY_AT)) return "application verify callback";
    if (getenv("OPENSSL_ALLOW_PROXY_CERTS")) return "proxy certificates allowed";
    if (g_init_failed) return "an X509_STORE_CTX failed to initialise before";
    x509_store098 *st = o_SSL_CTX_get_cert_store(ctx);
    if (!st) return "no certificate store";
    x509_sctx098 *c = o_X509_STORE_CTX_new();
    if (!c) return "out of memory";
    if (o_X509_STORE_CTX_init(c, st, NULL, NULL) != 1) { g_init_failed = 1; return "certificate store unusable"; }
    const char *why = NULL;
    sctx098_fields *f = (sctx098_fields *)c, *g = &g_sctx_fresh;
    if (f->verify != g->verify || f->get_issuer != g->get_issuer || f->check_issued != g->check_issued ||
        f->check_revocation != g->check_revocation || f->get_crl != g->get_crl ||
        f->check_crl != g->check_crl || f->cert_crl != g->cert_crl ||
        f->check_policy != g->check_policy || f->cleanup != g->cleanup)
        why = "a store that verifies its own way";
    else {
        setup_as_ssl(c, ssl);
        const param098_fields *p = (const param098_fields *)f->param;
        // Flags check098 carries: ignoring unhandled critical extensions, as check_chain_extensions
        // does, and reporting policies, which only matters to the policy check none of these
        // makes. CRL_CHECK_ALL is harmless too: 0.9.8 reads it only in check_revocation, after
        // CRL_CHECK, to say how far up the chain CRL_CHECK reaches, so alone it checks nothing --
        // and Ruby 2.0's default store sets it alone. Nothing bridges for it yet: Ruby 2.0's
        // connections are also left to 0.9.8 for their info callback, so this pairs with whatever
        // lets those bridge, and the two are to be judged together. Any other -- CRL checks, a
        // fixed check time, policy checks, X509_STRICT, issuer checks reported to the callback, a
        // self-signed root's own signature checked, proxy certificates allowed -- would have 0.9.8
        // refuse, or tell the callback, what the bridge cannot. (purpose and trust lie between
        // flags and depth, both checked against 0.9.8's accessors.)
        unsigned long harmless = g_param_fresh.flags | X509098_V_FLAG_IGNORE_CRITICAL |
                                 X509098_V_FLAG_NOTIFY_POLICY | X509098_V_FLAG_CRL_CHECK_ALL;
        if (o_X509_VERIFY_PARAM_get_flags(f->param) & ~harmless) why = "verify flags";
        else if (p->purpose != g_param_fresh.purpose || p->trust != g_param_fresh.trust)
            why = "verify purpose or trust";
    }
    o_X509_STORE_CTX_free(c);
    return why;
}

static int is_self_issued(x509_098 *x) { return o_X509_check_issued(x, x) == X509098_V_OK; }

// A reference to a 0.9.8 X509 for a stack that frees what it holds, as 0.9.8 takes one: the same
// object, counted once more.
static x509_098 *x098_up(x509_098 *x) {
    o_CRYPTO_add_lock((int *)((char *)x + X509098_REFERENCES_AT), 1, CRYPTO098_LOCK_X509, __FILE__, __LINE__);
    return x;
}

// A certificate's notBefore (0) or notAfter (1), where X509_get_notBefore and X509_get_notAfter,
// macros in 0.9.8, find it.
static void *x098_time(x509_098 *x, int after) {
    void *val = field_at(field_at(x, X509098_CERT_INFO_AT), X509098_CINF_VALIDITY_AT);
    return val ? field_at(val, (size_t)after * sizeof(void *)) : NULL;
}

// A certificate from one side to the other, through DER. NULL when it will not convert.
static unsigned char *der_of_098(x509_098 *x, int *len) {
    *len = o_i2d_X509(x, NULL);
    unsigned char *der = *len > 0 ? (unsigned char *)malloc((size_t)*len) : NULL, *p = der;
    if (der && o_i2d_X509(x, &p) != *len) { free(der); der = NULL; }
    return der;
}

static x509_098 *x098_of_der(const unsigned char *der, long len) {
    const unsigned char *p = der;
    return len > 0 ? o_d2i_X509(NULL, &p, len) : NULL;
}

static x509_098 *x098_of_x509(X509 *x) {
    unsigned char *der = NULL;
    int len = i2d_X509(x, &der);
    x509_098 *y = len > 0 && der ? x098_of_der(der, len) : NULL;
    OPENSSL_free(der);
    return y;
}

static X509 *x509_of_098(x509_098 *x) {
    int len;
    unsigned char *der = der_of_098(x, &len);
    const unsigned char *p = der;
    X509 *y = der ? d2i_X509(NULL, &p, len) : NULL;
    free(der);
    return y;
}

static SecCertificateRef sec_of_098(x509_098 *x) {
    int len;
    unsigned char *der = der_of_098(x, &len);
    SecCertificateRef sc = NULL;
    if (der) {
        CFDataRef d = CFDataCreate(NULL, der, len);
        if (d) { sc = SecCertificateCreateWithData(NULL, d); CFRelease(d); }
    }
    free(der);
    return sc;
}

static int add_sec(CFMutableArrayRef a, x509_098 *x) {
    SecCertificateRef sc = sec_of_098(x);
    if (!sc) return 0;
    CFArrayAppendValue(a, sc);
    CFRelease(sc);
    return 1;
}

// internal_verify's signature check of xs under its issuer xi, made by 3.5 on the two
// certificates' own DER (see "trust, as 0.9.8 decides it"): 0 when it verifies; 0.9.8's error
// when xi's key will not decode (6) or the signature does not verify (7). Anything that keeps 3.5
// from verifying it -- an algorithm it lacks, a certificate it will not parse -- is 7, never 0.
static int sig_error(x509_098 *xs, x509_098 *xi) {
    ERR_set_mark();
    X509 *s = x509_of_098(xs), *i = x509_of_098(xi);
    EVP_PKEY *k = i ? X509_get0_pubkey(i) : NULL;
    int err = !k ? X509098_V_ERR_UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY
            : s && X509_verify(s, k) == 1 ? X509098_V_OK : X509098_V_ERR_CERT_SIGNATURE_FAILURE;
    X509_free(s);
    X509_free(i);
    ERR_pop_to_mark();
    return err;
}

// One SecTrust evaluation of the server's chain, against the system's anchors: the keychain and
// its trust settings, as TEA asks.
typedef struct {
    SecTrustRef        t;
    SecTrustResultType rr;
    CFArrayRef         built;       // the chain it built, leaf first
} Eval;

static void eval_run(Eval *e, CFArrayRef certs) {
    memset(e, 0, sizeof *e);
    e->rr = kSecTrustResultInvalid;
    OSStatus st = -1, est = -1, gst = -1;
    CSSM_TP_APPLE_EVIDENCE_INFO *ev = NULL;
    tf_guard_enter();
    SecPolicyRef pol = SecPolicyCreateSSL(true, NULL);
    if (pol && (st = SecTrustCreateWithCertificates(certs, pol, &e->t)) == errSecSuccess && e->t) {
        est = SecTrustEvaluate(e->t, &e->rr);
        if (!est) gst = SecTrustGetResult(e->t, &e->rr, &e->built, &ev);
        else e->rr = kSecTrustResultInvalid;
    }
    if (pol) CFRelease(pol);
    tf_guard_leave();
    if (tf_debug()) tf_log("openssl098: keychain trust create=%d evaluate=%d result=%d chain=%d built=%ld",
                           (int)st, (int)est, (int)e->rr, (int)gst, e->built ? (long)CFArrayGetCount(e->built) : -1L);
}

static void eval_done(Eval *e) {
    if (e->built) CFRelease(e->built);
    if (e->t) CFRelease(e->t);
}

// Apple's Trust Evaluation Agent, as stock asks it once 0.9.8's own check has failed for want
// of an issuer: the server's chain, against the keychain. Apple's X509_verify_cert
// (x509_vfy_apple.c) hands the agent the leaf and then the certificates the server sent, the leaf
// among them, pruned to the verify depth -- so the leaf and the next depth - 1 of the chain as
// sent -- and trusts whatever it trusts, however long the chain it builds (measured: see above).
// A depth below 0 prunes nothing.
static int tea_trusts(stack098 *peer, int depth) {
    const CFArrayCallBacks *cb = cf_type_array_cb();
    CFMutableArrayRef certs = cb ? CFArrayCreateMutable(NULL, 0, cb) : NULL;
    int n = o_sk_num(peer), take = depth < 0 || depth > n ? n : depth, trusted = 0;
    if (take < 1) take = 1;
    int whole = certs && n > 0;
    for (int i = 0; whole && i < take; i++) whole = add_sec(certs, (x509_098 *)o_sk_value(peer, i));
    if (whole) {
        Eval e;
        eval_run(&e, certs);
        trusted = e.rr == kSecTrustResultProceed || e.rr == kSecTrustResultUnspecified;
        eval_done(&e);
    }
    if (certs) CFRelease(certs);
    return trusted;
}

// The callback, as 0.9.8 calls it where it finds an error: the error, its depth and certificate
// set on the context first.
static int fail_at(x509_sctx098 *c, int err, int depth, x509_098 *x) {
    sctx098_fields *f = (sctx098_fields *)c;
    f->error = err;
    f->error_depth = depth;
    f->current_cert = x;
    return f->verify_cb ? f->verify_cb(0, c) : 0;
}

// check_chain_extensions' reading of a certificate, from 0.9.8's own functions where
// x509v3_cache_extensions keeps it in fields it has no accessor for: EXFLAG_CRITICAL, a critical
// extension X509_supported_extension does not know; EXFLAG_PROXY, a proxyCertInfo extension;
// ex_pathlen, basicConstraints' pathLenConstraint (0 when it is negative or the certificate is no
// CA, -1 without one).
static int x098_unhandled_critical(x509_098 *x) {
    for (int i = 0, n = o_X509_get_ext_count(x); i < n; i++) {
        void *ex = o_X509_get_ext(x, i);
        if (ex && o_X509_EXTENSION_get_critical(ex) && !o_X509_supported_extension(ex)) return 1;
    }
    return 0;
}

static long x098_pathlen(x509_098 *x) {
    basic_constraints098 *bc = (basic_constraints098 *)o_X509_get_ext_d2i(x, NID098_basic_constraints, NULL, NULL);
    long len = -1;
    if (bc) {
        if (bc->pathlen) { len = o_ASN1_INTEGER_get(bc->pathlen); if (len < 0 || !bc->ca) len = 0; }
        o_BASIC_CONSTRAINTS_free(bc);
    }
    return len;
}

// A proxy certificate's own path length, as x509v3_cache_extensions reads it: -1 when it sets no
// limit, -2 when the certificate is no proxy (no proxyCertInfo that decodes; one that does not is
// no proxy to 0.9.8 either).
static long x098_proxy_pathlen(x509_098 *x) {
    proxy_cert_info098 *pci = (proxy_cert_info098 *)o_X509_get_ext_d2i(x, NID098_proxyCertInfo, NULL, NULL);
    if (!pci) return -2;
    long len = pci->pathlen ? o_ASN1_INTEGER_get(pci->pathlen) : -1;
    o_PROXY_CERT_INFO_EXTENSION_free(pci);
    return len;
}

// EXFLAG_SI: subject and issuer names the same, whatever key signed it.
static int x098_names_itself(x509_098 *x) {
    return o_X509_NAME_cmp(o_X509_get_subject_name(x), o_X509_get_issuer_name(x)) == 0;
}

// 0.9.8y's X509_verify_cert on the server's chain (peer, leaf first; the context's untrusted
// certificates), through its internal_verify, as described above. The chain it builds becomes
// the context's (f->chain), holding the same objects 0.9.8's would -- the server's own and the
// store's, each counted once more -- for the callback to see as it grows. Returns 1 when the
// check passed, the callback having let through whatever it was told; the context's error is
// what SSL_get_verify_result will say.
static int check098(x509_sctx098 *c, stack098 *peer) {
    sctx098_fields *f = (sctx098_fields *)c;
    const param098_fields *param = (const param098_fields *)f->param;
    unsigned long flags = o_X509_VERIFY_PARAM_get_flags(f->param);
    int depth = o_X509_VERIFY_PARAM_get_depth(f->param);
    int ok = 0, num = 1, rooted = 0, bad_chain = 0;
    x509_098 *x, *chain_ss = NULL;
    stack098 *chain = o_sk_new_null(), *sktmp = o_sk_new_null();
    if (!chain || !sktmp) goto fail;
    for (int i = 1; i < o_sk_num(peer); i++)
        if (!o_sk_push(sktmp, o_sk_value(peer, i))) goto fail;
    x = (x509_098 *)o_sk_value(peer, 0);
    if (!o_sk_push(chain, x)) goto fail;
    x098_up(x);
    f->chain = chain;                      // the context's now, freed with it as its own chain is
    chain = NULL;
    // How many of the chain's certificates came from the server, kept where 0.9.8 keeps it
    // (ctx->last_untrusted), at every step 0.9.8 sets it, for a callback that reads it.
    f->last_untrusted = 1;

    // The certificates the server sent, as far as they go.
    for (;;) {
        if (depth < num || is_self_issued(x)) break;
        int k, n = o_sk_num(sktmp);
        for (k = 0; k < n; k++)
            if (o_X509_check_issued((x509_098 *)o_sk_value(sktmp, k), x) == X509098_V_OK) break;
        if (k == n) break;
        x509_098 *y = (x509_098 *)o_sk_value(sktmp, k);
        if (!o_sk_push(f->chain, y)) goto fail;
        x098_up(y);
        (void)o_sk_delete(sktmp, k);
        x = y;
        num++;
        f->last_untrusted++;
    }

    // A self-signed certificate last: a lone one must be in the store, exactly; one atop a chain
    // is set aside, to be put back only if the store has nothing better.
    if (is_self_issued(x)) {
        if (num == 1) {
            x509_098 *xt = NULL;
            int r = o_X509_STORE_CTX_get1_issuer(&xt, c, x);
            if (r <= 0 || o_X509_cmp(x, xt)) {
                if (r == 1) o_X509_free(xt);
                bad_chain = 1;
                if (!fail_at(c, X509098_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT, 0, x)) goto done;
            } else {
                o_X509_free((x509_098 *)o_sk_pop(f->chain));
                if (!o_sk_push(f->chain, xt)) { o_X509_free(xt); goto fail; }
                x = xt;
                f->last_untrusted = 0;
            }
        } else {
            chain_ss = (x509_098 *)o_sk_pop(f->chain);
            f->last_untrusted--;
            num--;
            x = (x509_098 *)o_sk_value(f->chain, num - 1);
        }
    }

    // Then the caller's store.
    for (;;) {
        if (depth < num || is_self_issued(x)) break;
        x509_098 *xt = NULL;
        int r = o_X509_STORE_CTX_get1_issuer(&xt, c, x);
        if (r < 0) goto fail;
        if (r == 0) break;
        if (!o_sk_push(f->chain, xt)) { o_X509_free(xt); goto fail; }
        x = xt;
        num++;
    }

    if (!is_self_issued(x)) {
        int err;
        if (!chain_ss || o_X509_check_issued(chain_ss, x) != X509098_V_OK) {
            err = f->last_untrusted >= num ? X509098_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY
                                        : X509098_V_ERR_UNABLE_TO_GET_ISSUER_CERT;
        } else {
            if (!o_sk_push(f->chain, chain_ss)) goto fail;
            x = chain_ss;                  // the chain's last now, for check_trust too
            chain_ss = NULL;
            num++;
            f->last_untrusted = num;
            err = X509098_V_ERR_SELF_SIGNED_CERT_IN_CHAIN;
        }
        bad_chain = 1;
        if (!fail_at(c, err, num - 1, x)) goto done;
    } else {
        rooted = !bad_chain;               // a root the caller's store holds
    }

    // check_chain_extensions, over the certificates the server sent, in its order, as
    // OpenSSL098-35.1 and -52 (0.9.8r, 0.9.8za; the function is the same in both) have it in
    // crypto/x509/x509_vfy.c, with the flags x509v3_cache_extensions (v3_purp.c) would set: a proxy
    // is a certificate whose proxyCertInfo decodes, and a self-issued one (subject and issuer names
    // equal) neither has its path length checked nor counts toward the next's. Proxy certificates
    // allowed are left to 0.9.8 before the first byte (check_differs), so here one is always
    // refused; after a callback lets that through, its own path length is checked and the next
    // must be a proxy or an end entity.
    for (int i = 0, must_be_ca = -1, plen = 0, proxy_plen = 0; i < f->last_untrusted; i++) {
        x509_098 *y = (x509_098 *)o_sk_value(f->chain, i);
        long pcpl = x098_proxy_pathlen(y);
        int proxy = pcpl != -2, si = x098_names_itself(y);
        if (!(flags & X509098_V_FLAG_IGNORE_CRITICAL) && x098_unhandled_critical(y) &&
            !fail_at(c, X509098_V_ERR_UNHANDLED_CRITICAL_EXTENSION, i, y)) goto done;
        if (proxy && !fail_at(c, X509098_V_ERR_PROXY_CERTIFICATES_NOT_ALLOWED, i, y)) goto done;
        int r = o_X509_check_ca(y);
        if ((must_be_ca == 0 && r != 0 && !fail_at(c, X509098_V_ERR_INVALID_NON_CA, i, y)) ||
            (must_be_ca > 0 && r == 0 && !fail_at(c, X509098_V_ERR_INVALID_CA, i, y))) goto done;
        if (param->purpose > 0 && o_X509_check_purpose(y, param->purpose, must_be_ca > 0) == 0 &&
            !fail_at(c, X509098_V_ERR_INVALID_PURPOSE, i, y)) goto done;
        long pl = x098_pathlen(y);
        if (i > 1 && !si && pl != -1 && plen > pl + proxy_plen + 1 &&
            !fail_at(c, X509098_V_ERR_PATH_LENGTH_EXCEEDED, i, y)) goto done;
        if (!si) plen++;
        if (proxy) {
            if (pcpl != -1 && i > pcpl &&
                !fail_at(c, X509098_V_ERR_PROXY_PATH_LENGTH_EXCEEDED, i, y)) goto done;
            proxy_plen++;
            must_be_ca = 0;
        } else must_be_ca = 1;
    }

    // check_trust: the last certificate, for the context's trust.
    if (param->trust > 0) {
        int r = o_X509_check_trust(x, param->trust, 0);
        if (r != X509098_TRUST_TRUSTED &&
            !fail_at(c, r == X509098_TRUST_REJECTED ? X509098_V_ERR_CERT_REJECTED : X509098_V_ERR_CERT_UNTRUSTED,
                     num - 1, x)) goto done;
    }

    // internal_verify. A self-signed last certificate's own signature is not checked: 0.9.8 checks
    // it only under X509_V_FLAG_CHECK_SS_SIGNATURE, which is left to 0.9.8 (check_differs).
    int n = num - 1;
    x509_098 *xi = (x509_098 *)o_sk_value(f->chain, n), *xs = xi;
    f->error_depth = n;
    if (!is_self_issued(xi)) {
        if (n <= 0) {
            f->error = X509098_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE;
            f->current_cert = xi;
            ok = f->verify_cb ? f->verify_cb(0, c) : 0;
            goto done;
        }
        xs = (x509_098 *)o_sk_value(f->chain, --n);
    }
    for (; n >= 0; n--) {
        f->error_depth = n;
        if (xs != xi) {
            int e = sig_error(xs, xi);
            if (e && !fail_at(c, e, n, e == X509098_V_ERR_UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY ? xi : xs)) goto done;
        }
        // check_cert_time, with 0.9.8's own comparison on 0.9.8's own dates.
        void *nb = x098_time(xs, 0), *na = x098_time(xs, 1);
        int b = nb ? o_X509_cmp_current_time(nb) : 0;
        if (b == 0 && !fail_at(c, X509098_V_ERR_ERROR_IN_CERT_NOT_BEFORE_FIELD, n, xs)) goto done;
        if (b > 0 && !fail_at(c, X509098_V_ERR_CERT_NOT_YET_VALID, n, xs)) goto done;
        int a = na ? o_X509_cmp_current_time(na) : 0;
        if (a == 0 && !fail_at(c, X509098_V_ERR_ERROR_IN_CERT_NOT_AFTER_FIELD, n, xs)) goto done;
        if (a < 0 && !fail_at(c, X509098_V_ERR_CERT_HAS_EXPIRED, n, xs)) goto done;
        f->error_depth = n;
        f->current_issuer = xi;
        f->current_cert = xs;
        if (!(f->verify_cb ? f->verify_cb(1, c) : 1)) goto done;
        if (n > 0) { xi = xs; xs = (x509_098 *)o_sk_value(f->chain, n - 1); }
    }
    ok = 1;
    goto done;

fail:
    // Out of memory, or a store lookup that failed outright: 0.9.8 fails the check, its error
    // whatever it was.
    ok = 0;
done:
    if (tf_debug()) tf_log("openssl098: checked chain=%d rooted=%d error=%d %s", f->chain ? o_sk_num(f->chain) : 0,
                           rooted, f->error, ok ? "passed" : "failed");
    f->current_issuer = NULL;
    if (chain_ss) o_X509_free(chain_ss);
    if (chain) o_sk_free(chain);
    if (sktmp) o_sk_free(sktmp);
    return ok;
}

// The check itself, inside the engine's handshake, where 0.9.8 makes its own (the Shadow's
// verify, called by verify_chain): a genuine 0.9.8 X509_STORE_CTX on the caller's store, set up
// as ssl_verify_cert_chain sets it up, checked by check098 and then, as Apple's X509_verify_cert
// does, by the agent. Returns whether the chain passed; under SSL_VERIFY_NONE the handshake goes
// on either way (b098_verify).
static int verify098(Bridge098 *b, STACK_OF(X509) *sent) {
    ssl098 *ssl = (ssl098 *)b->ssl;
    // Set once the check is over: a callback that asks meanwhile gets 0.9.8's own answer, as
    // SSL_new left it, which is what 0.9.8 tells it too.
    b->verify_result = -1;
    // Whatever chain an earlier check left goes first, so a conversion that fails below leaves
    // none: never the last connection's.
    if (b->peer) { o_sk_pop_free(b->peer, (void (*)(void *))o_X509_free); b->peer = NULL; }
    long result = X509098_V_ERR_CERT_UNTRUSTED;
    x509_sctx098 *c = NULL;
    int pass = 0, inited = 0;
    stack098 *peer = o_sk_new_null();
    if (!peer) goto out;
    for (int i = 0; sent && i < sk_X509_num(sent); i++) {
        x509_098 *x = x098_of_x509(sk_X509_value(sent, i));
        if (!x || !o_sk_push(peer, x)) {
            if (x) o_X509_free(x);
            o_sk_pop_free(peer, (void (*)(void *))o_X509_free);
            peer = NULL;
            goto out;
        }
    }
    b->peer = peer;
    if (o_sk_num(peer) < 1) goto out;
    ssl098_ctx *ctx = o_SSL_get_SSL_CTX(ssl);
    x509_store098 *store = ctx ? o_SSL_CTX_get_cert_store(ctx) : NULL;
    if (!store) goto out;                 // b098_decide saw one; an SSL moved to another context since
    c = o_X509_STORE_CTX_new();
    if (!c) goto out;
    // A failed init may have freed the context already (see sctx098_layout_check).
    if (o_X509_STORE_CTX_init(c, store, (x509_098 *)o_sk_value(peer, 0), peer) != 1) { g_init_failed = 1; goto out; }
    inited = 1;
    setup_as_ssl(c, ssl);
    verify_cb098 vcb = o_SSL_get_verify_callback(ssl);
    if (vcb) o_X509_STORE_CTX_set_verify_cb(c, vcb);
    sctx098_fields *f = (sctx098_fields *)c;
    pass = check098(c, peer);
    int err = f->error;
    if (!pass && !getenv("OPENSSL_X509_TEA_DISABLE") &&
        (err == X509098_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY || err == X509098_V_ERR_UNABLE_TO_GET_ISSUER_CERT ||
         err == X509098_V_ERR_SELF_SIGNED_CERT_IN_CHAIN) &&
        tea_trusts(peer, o_X509_VERIFY_PARAM_get_depth(f->param))) {
        pass = 1;
        f->error = X509098_V_OK;
        if (tf_debug()) tf_log("openssl098: trusted by the keychain, after 0.9.8's error %d", err);
    }
    result = f->error;
    f->current_cert = NULL;
out:
    if (c && inited) o_X509_STORE_CTX_free(c);
    b->verify_result = result;
    // As ssl3_get_server_certificate goes on once the chain is checked: 0.9.8's queue is cleared,
    // the result kept. Whatever the check's own calls left there -- a d2i that failed on an
    // extension, say -- is gone, and cannot turn a later would-block into SSL_ERROR_SSL. A refused
    // chain under SSL_VERIFY_PEER fails the handshake instead, as there, and its error follows.
    if (pass || !b->verify_peer) o_ERR_clear_error();
    if (tf_debug()) tf_log("openssl098: verification translated_result=%ld outcome=%s", result,
                           pass ? "passed" : "refused");
    return pass;
}

static int b098_verify(void *shadow, X509_STORE_CTX *sctx) {
    Bridge098 *b = (Bridge098 *)((Shadow *)shadow)->conn;
    // Our own calls into 3.5 leave nothing on its queue for the handshake to find.
    int mark = ERR_set_mark();
    int pass = verify098(b, X509_STORE_CTX_get0_untrusted(sctx));
    if (mark) ERR_pop_to_mark();
    else ERR_clear_error();
    return b->verify_peer ? pass : 1;
}

// ---- deciding -------------------------------------------------------------------------------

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
// that loads Security at launch -- 10.6's curl does, through Kerberos. So do the two the libssl
// load command is for (measured on 10.6.8): Python links CoreFoundation itself, so its threads'
// connections are bridged, and Ruby 1.8's threads are its own, all run on the main thread. The
// engine does not load CoreFoundation into a process ahead of time, so what is left to 0.9.8 is a
// client with neither, handshaking on a thread of its own.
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
//   - an info callback is set, on the SSL or its context, or a session callback on the context:
//     each expects to observe 0.9.8's own handshake and sessions, which do not happen;
//   - its chain would not be checked as 0.9.8 checks it (see "trust, as 0.9.8 decides it");
//   - the engine could not start, or would have to load CoreFoundation where it cannot (above);
//   - the SSL could not be given its ex_data mark, so nothing would reclaim the entry (b098_ex_free).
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
        why = "SSL, X509_STORE_CTX or X509 not as 0.9.8y lays it out";
    else if (!rb || rb != o_SSL_get_wbio(ssl) || o_BIO_method_type(rb) != BIO098_TYPE_SOCKET || b->fd < 0)
        why = "transport is not a socket";
    else if (o_SSL_get_certificate(ssl) || (ctx && o_SSL_CTX_get_client_cert_cb(ctx)))
        why = "client certificate";
    else if (!ctx)
        why = "no SSL_CTX";
    else if ((why = check_differs(ssl, ctx)) != NULL)
        ;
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
            memcpy(sh->host, b->sni, sizeof sh->host);   // sent as SNI; never checked (b098_verify)
            sh->verify = b098_verify;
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
        tf_log("openssl098: bridged fd=%d %s verify=%s", b->fd,
               b->nonblocking ? "non-blocking" : "blocking", b->verify_peer ? "peer" : "none");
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

// Whether a 0.9.8 cipher's key exchange is forward-secret: ephemeral Diffie-Hellman, which 0.9.8
// names EDH-, DHE-, ADH-, ECDHE- and AECDH- (export variants included); fixed ECDH- and DH- are not.
static int fs098(const char *name) {
    return name && (strstr(name, "EDH-") || strstr(name, "DHE-") || strstr(name, "ADH-") || strstr(name, "AECDH-"));
}

// The same of the engine's suite. TLS 1.3's (NID_kx_any) always is, for a bridged connection,
// because the engine offers it no session to resume: the Shadow sets no peerID, the engine's
// session lookup is skipped without one, and new_session_cb caches nothing without one. So every
// TLS 1.3 handshake here is a full one, with a fresh key share. A change to the engine's session
// cache that reaches bridged connections has to keep that, or revisit this.
static int fs35(const SSL_CIPHER *c) {
    int kx = SSL_CIPHER_get_kx_nid(c);
    return kx == NID_kx_ecdhe || kx == NID_kx_dhe || kx == NID_kx_ecdhe_psk || kx == NID_kx_dhe_psk ||
           kx == NID_kx_any;
}

// What SSL_get_current_cipher says for a bridged connection, chosen as the Secure Transport
// hooks choose theirs (aquatransport_reporting.inc): from the caller's own configuration, since
// 0.9.8 has no object for most of today's suites and its callers know none of them. It is a
// cipher this caller would expect of 0.9.8 at TLS 1.0, the version SSL_get_version reports: the
// first of its own enabled list (SSL_get_ciphers) that TLS 1.0 can use and that claims no more
// than the wire has -- no more bits than the engine's suite, and forward secrecy only if that
// has it -- so a caller deciding on what it reads (bits, DHE in the name) is never told better
// than it got. If none is that modest, the weakest such cipher it has enabled.
//
// The object is 0.9.8's own, an entry in its static cipher table, so it outlives every SSL, and
// SSL_CIPHER_get_name, _get_bits and _get_version answer for it as for any other. NULL, as
// before a handshake, if the caller has no TLS 1.0 cipher at all.
static const ssl098_cipher *reported_cipher(const ssl098 *ssl, const SSL_CIPHER *wire) {
    int wbits = wire ? SSL_CIPHER_get_bits(wire, NULL) : 0, wfs = wire && fs35(wire);
    stack098 *sk = o_SSL_get_ciphers(ssl);
    int n = sk ? o_sk_num(sk) : 0, weakest_bits = 0, weakest_fs = 0;
    const ssl098_cipher *weakest = NULL;
    for (int i = 0; i < n; i++) {
        const ssl098_cipher *c = (const ssl098_cipher *)o_sk_value(sk, i);
        const char *v = c ? o_SSL_CIPHER_get_version(c) : NULL;
        if (!v || strcmp(v, "TLSv1/SSLv3")) continue;
        int bits = o_SSL_CIPHER_get_bits(c, NULL), fs = fs098(o_SSL_CIPHER_get_name(c));
        if (bits <= wbits && (wfs || !fs)) return c;
        if (!weakest || bits < weakest_bits || (bits == weakest_bits && weakest_fs && !fs)) {
            weakest = c; weakest_bits = bits; weakest_fs = fs;
        }
    }
    return weakest;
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
        const SSL_CIPHER *wire = SSL_get_current_cipher(s->ssl);
        b->cipher = reported_cipher(b->ssl, wire);
        if (tf_debug()) tf_log("openssl098: handshake ok proto=%s cipher=%s bits=%d fs=%d reported=%s",
                               SSL_get_version(s->ssl), SSL_get_cipher(s->ssl),
                               wire ? SSL_CIPHER_get_bits(wire, NULL) : 0, wire && fs35(wire),
                               b->cipher ? o_SSL_CIPHER_get_name(b->cipher) : "(none)");
        return 1;
    }
    unsigned long oe = ERR_peek_last_error();
    ret = b098_settle(b, ret, FN_CONNECT);
    int saved = errno;                                   // the transport's, past the log below
    if (b->last_error != SSL098_ERROR_WANT_READ && b->last_error != SSL098_ERROR_WANT_WRITE) {
        b->failed = 1;
        // Whether the server answered the ClientHello with the alert that ended it: the alert
        // received, and no ServerHello (nor HelloRetryRequest) read before it, so no server random.
        unsigned char sr[SSL3_RANDOM_SIZE];
        size_t n = SSL_get_server_random(s->ssl, sr, sizeof sr), i = 0;
        while (i < n && !sr[i]) i++;
        b->hello_alert = (SSL_get_shutdown(s->ssl) & SSL_RECEIVED_SHUTDOWN) && i == n;
        if (tf_debug()) {
            char why[192] = "";
            if (oe) ERR_error_string_n(oe, why, sizeof why);
            tf_log("openssl098: handshake FAILED ssl_err=%d %s", b->last_error, why);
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
    int no_role = layout098_ok() && !field_at(s, SSL098_HANDSHAKE_FUNC_AT);
    // A diagnostic-only marker must not decide behavior. If the caller assigns a role after a
    // role-less failure, discard the marker and make the eligibility decision this call would
    // have made without diagnostics.
    if (b && b->diagnostic_only && !no_role) { b098_drop(s); b = NULL; }
    if (!b && no_role) {
        b098_note_passthrough(s, "no role yet: SSL_do_handshake's connection type not set");
        return o_SSL_do_handshake(s);
    }
    if (!b) b = b098_decide(s, 0);
    if (!b || !b->sh) return o_SSL_do_handshake(s);
    return b098_handshake(b);
}

static int my_SSL_read(ssl098 *s, void *buf, int num) {
    Bridge098 *b = bridged(s);
    if (!b) {
        b098_note_passthrough(s, "implicit handshake through SSL_read");
        return o_SSL_read(s, buf, num);
    }
    return b098_read(b, buf, num, 0);
}

static int my_SSL_peek(ssl098 *s, void *buf, int num) {
    Bridge098 *b = bridged(s);
    if (!b) {
        b098_note_passthrough(s, "implicit handshake through SSL_peek");
        return o_SSL_peek(s, buf, num);
    }
    return b098_read(b, buf, num, 1);
}

// 0.9.8's write contract, which is 3.5's too: a write that would block returns -1 with
// SSL_ERROR_WANT_WRITE (or WANT_READ), and the caller retries with the same arguments. So,
// unlike Secure Transport's, it needs no write queue here; the engine's own record layer holds
// what it has encrypted, and the context's SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER lets a caller
// retry from a buffer that has moved, as 0.9.8 callers are entitled to with that mode set.
static int my_SSL_write(ssl098 *s, const void *buf, int num) {
    Bridge098 *b = bridged(s);
    if (!b) {
        b098_note_passthrough(s, "implicit handshake through SSL_write");
        return o_SSL_write(s, buf, num);
    }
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
// with 1; otherwise the engine closes it as ssl3_shutdown would -- 3.5's is the same function: a
// close_notify unless one is marked sent (SSL_set_shutdown), 1 once both ways are closed, 0 while
// the peer's is awaited -- and, with the caller's quiet shutdown (SSL_set_quiet_shutdown, or the
// context's, which SSL_new copied), nothing sent at all, both ways marked closed, 1.
static int my_SSL_shutdown(ssl098 *s) {
    Bridge098 *b = bridged(s);
    if (!b) return o_SSL_shutdown(s);
    if (!b->connected) { b->last_error = SSL098_ERROR_NONE; return 1; }
    sh_unblock_write(b->sh);
    ERR_clear_error();
    SSL_set_quiet_shutdown(b->sh->ssl, o_SSL_get_quiet_shutdown(s) != 0);
    int r = SSL_shutdown(b->sh->ssl);
    if (r >= 0) { b->last_error = SSL098_ERROR_NONE; b->want = SSL098_NOTHING; return r; }
    return b098_settle(b, r, FN_SHUTDOWN);
}

// What has been closed, each way: SSL_SENT_SHUTDOWN (1) and SSL_RECEIVED_SHUTDOWN (2), the same
// bits in both. A bridged connection's are the engine's: a close_notify received is one the engine
// read. Python's _ssl reads a stream's end as clean only when SSL_get_shutdown says one was
// received. SSL_set_shutdown sets the engine's, so a caller that marks its close_notify sent has
// none sent; the 0.9.8 SSL's own are set too, so the SSL says the same whichever way it is asked.
//
// A handshake that failed says what stock's would. A fatal alert received marks the connection
// closed that way in 0.9.8 too (ssl3_read_bytes), and one sent marks nothing, in either -- but
// for one alert: the server's answer to the ClientHello, when that is its first record. An
// SSLv23 method's client reads that record itself (ssl23_get_server_hello), and fails on an
// alert there without marking it received; so its SSL says 0 where the engine says 2. A
// version's own method (TLSv1_client_method, say) reads it through ssl3_read_bytes, and says 2.
// SSL_set_shutdown, which replaces the bits, ends the exception.
static int v23_method(const ssl098 *s) {
    const void *m = o_SSL_get_ssl_method((ssl098 *)s);
    return m && (m == o_SSLv23_client_method() || m == o_SSLv23_method());
}

static int my_SSL_get_shutdown(const ssl098 *s) {
    Bridge098 *b = bridged(s);
    if (!b) return o_SSL_get_shutdown(s);
    int r = SSL_get_shutdown(b->sh->ssl);
    if (b->hello_alert && v23_method(s)) r &= ~SSL_RECEIVED_SHUTDOWN;
    return r;
}

static void my_SSL_set_shutdown(ssl098 *s, int mode) {
    Bridge098 *b = bridged(s);
    o_SSL_set_shutdown(s, mode);
    if (b) {
        b->hello_alert = 0;
        SSL_set_shutdown(b->sh->ssl, mode);
    }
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
//
// SSL_session_reused is one of them: a bridged connection never resumes a 0.9.8 session (see
// SSL_get1_session below), whatever an earlier connection on the SSL left in 0.9.8's own flag.
static long my_SSL_ctrl(ssl098 *s, int cmd, long larg, void *parg) {
    if (ssl098_ready() && cmd == SSL098_CTRL_GET_SESSION_REUSED && bridged(s)) return 0;
    return o_SSL_ctrl(s, cmd, larg, parg);
}

// The server's leaf, as 0.9.8 returns it: the very object its chain starts with (and the check's
// X509_STORE_CTX held), counted once more for the caller to free.
static x509_098 *my_SSL_get_peer_certificate(const ssl098 *s) {
    Bridge098 *b = bridged(s);
    if (!b) return o_SSL_get_peer_certificate(s);
    if (!b->connected || !b->peer || o_sk_num(b->peer) < 1) return NULL;
    return x098_up((x509_098 *)o_sk_value(b->peer, 0));
}

// The server's chain, leaf first, as 0.9.8 gives it on the client side: borrowed, freed with the
// SSL. Made from the engine's DER when the chain was checked (verify098).
static stack098 *my_SSL_get_peer_cert_chain(const ssl098 *s) {
    Bridge098 *b = bridged(s);
    if (!b) return o_SSL_get_peer_cert_chain(s);
    return b->connected ? b->peer : NULL;
}

// What the check left (verify098). Before any handshake, 0.9.8's own answer: X509_V_OK, as
// SSL_new leaves it. A connection that finished without a check is never reported as good.
static long my_SSL_get_verify_result(const ssl098 *s) {
    Bridge098 *b = bridged(s);
    if (!b) return o_SSL_get_verify_result(s);
    if (b->verify_result >= 0) return b->verify_result;
    return b->connected ? X509098_V_ERR_CERT_UNTRUSTED : o_SSL_get_verify_result(s);
}

// What a 0.9.8 caller expects to read about its connection, as the Secure Transport hooks report
// what their callers expect rather than the wire: TLS 1.0, 0.9.8's newest, and a cipher of
// 0.9.8's (reported_cipher). The engine's real protocol and suite are in the debug log.
static ssl098_cipher *my_SSL_get_current_cipher(const ssl098 *s) {
    Bridge098 *b = bridged(s);
    if (!b || !b->connected) return o_SSL_get_current_cipher(s);
    return (ssl098_cipher *)b->cipher;
}

static const char *my_SSL_get_version(const ssl098 *s) {
    Bridge098 *b = bridged(s);
    if (!b || !b->connected) return o_SSL_get_version(s);
    return "TLSv1";
}

// Sessions. A bridged connection is never resumed: each is a full handshake, its chain checked
// in full (verify098) -- a resumed one would skip that check, and would have to carry its
// verify result and peer chain along with the session. So it has no 0.9.8 session to give, and
// SSL_get1_session and SSL_get_session say so, as 0.9.8 does for a connection without one; a
// caller that keeps sessions to resume (curl's cache, Ruby's Net::HTTP) then keeps none.
//
// SSL_set_session is 0.9.8's, always, as on stock: before the handshake, whether the connection
// bridges is not known until SSL_connect, and one left to 0.9.8 may resume; after it, the SSL may
// yet carry a connection 0.9.8 makes. The bridge never reads the session 0.9.8 keeps, so a bridged
// connection ignores it; it is freed with the SSL as 0.9.8 frees it, and the bridge never takes or
// drops a reference.
static ssl098_session *my_SSL_get1_session(ssl098 *s) {
    if (bridged(s)) return NULL;
    return o_SSL_get1_session(s);
}

static ssl098_session *my_SSL_get_session(const ssl098 *s) {
    if (bridged(s)) return NULL;
    return o_SSL_get_session(s);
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
    void      **orig;
} kHooks098[] = {
    { "SSL_connect",                   (void **)&o_SSL_connect },
    { "SSL_do_handshake",              (void **)&o_SSL_do_handshake },
    { "SSL_read",                      (void **)&o_SSL_read },
    { "SSL_peek",                      (void **)&o_SSL_peek },
    { "SSL_write",                     (void **)&o_SSL_write },
    { "SSL_pending",                   (void **)&o_SSL_pending },
    { "SSL_get_error",                 (void **)&o_SSL_get_error },
    { "SSL_want",                      (void **)&o_SSL_want },
    { "SSL_state",                     (void **)&o_SSL_state },
    { "SSL_shutdown",                  (void **)&o_SSL_shutdown },
    { "SSL_get_shutdown",              (void **)&o_SSL_get_shutdown },
    { "SSL_set_shutdown",              (void **)&o_SSL_set_shutdown },
    { "SSL_free",                      (void **)&o_SSL_free },
    { "SSL_clear",                     (void **)&o_SSL_clear },
    { "SSL_ctrl",                      (void **)&o_SSL_ctrl },
    { "SSL_get_peer_certificate",      (void **)&o_SSL_get_peer_certificate },
    { "SSL_get_peer_cert_chain",       (void **)&o_SSL_get_peer_cert_chain },
    { "SSL_get_verify_result",         (void **)&o_SSL_get_verify_result },
    { "SSL_get_current_cipher",        (void **)&o_SSL_get_current_cipher },
    { "SSL_get_version",               (void **)&o_SSL_get_version },
    { "SSL_get1_session",              (void **)&o_SSL_get1_session },
    { "SSL_get_session",               (void **)&o_SSL_get_session },
    { "SSL_set_session",               (void **)&o_SSL_set_session },
};
#define NHOOKS098 (sizeof kHooks098 / sizeof kHooks098[0])

// The accessors, in the same shape; never rebound.
static const struct {
    const char *const *providers;
    const char        *name;
    void             **orig;
} kHelpers098[] = {
    { NULL,                "SSL_get_fd",                  (void **)&o_SSL_get_fd },
    { NULL,                "SSL_get_rbio",                (void **)&o_SSL_get_rbio },
    { NULL,                "SSL_get_wbio",                (void **)&o_SSL_get_wbio },
    { NULL,                "SSL_get_certificate",         (void **)&o_SSL_get_certificate },
    { NULL,                "SSL_set_connect_state",       (void **)&o_SSL_set_connect_state },
    { NULL,                "SSL_set_accept_state",        (void **)&o_SSL_set_accept_state },
    { NULL,                "SSL_get_verify_mode",         (void **)&o_SSL_get_verify_mode },
    { NULL,                "SSL_get_quiet_shutdown",      (void **)&o_SSL_get_quiet_shutdown },
    { NULL,                "SSL_get_servername",          (void **)&o_SSL_get_servername },
    { NULL,                "SSL_get_SSL_CTX",             (void **)&o_SSL_get_SSL_CTX },
    { NULL,                "SSL_get_info_callback",       (void **)&o_SSL_get_info_callback },
    { NULL,                "SSL_CTX_get_info_callback",   (void **)&o_SSL_CTX_get_info_callback },
    { NULL,                "SSL_CTX_sess_get_new_cb",     (void **)&o_SSL_CTX_sess_get_new_cb },
    { NULL,                "SSL_CTX_sess_get_remove_cb",  (void **)&o_SSL_CTX_sess_get_remove_cb },
    { NULL,                "SSL_CTX_sess_get_get_cb",     (void **)&o_SSL_CTX_sess_get_get_cb },
    { NULL,                "SSL_CTX_get_client_cert_cb",  (void **)&o_SSL_CTX_get_client_cert_cb },
    { NULL,                "SSL_CTX_get_cert_store",      (void **)&o_SSL_CTX_get_cert_store },
    { NULL,                "SSL_get_verify_callback",     (void **)&o_SSL_get_verify_callback },
    { NULL,                "SSL_get_verify_depth",        (void **)&o_SSL_get_verify_depth },
    { NULL,                "SSL_get_ex_data_X509_STORE_CTX_idx", (void **)&o_SSL_get_ex_data_X509_STORE_CTX_idx },
    { NULL,                "SSL_get_ciphers",             (void **)&o_SSL_get_ciphers },
    { NULL,                "SSL_CIPHER_get_version",      (void **)&o_SSL_CIPHER_get_version },
    { NULL,                "SSL_CIPHER_get_name",         (void **)&o_SSL_CIPHER_get_name },
    { NULL,                "SSL_CIPHER_get_bits",         (void **)&o_SSL_CIPHER_get_bits },
    { NULL,                "TLSv1_client_method",         (void **)&o_TLSv1_client_method },
    { NULL,                "SSLv23_method",               (void **)&o_SSLv23_method },
    { NULL,                "SSLv23_client_method",        (void **)&o_SSLv23_client_method },
    { NULL,                "SSL_get_ssl_method",          (void **)&o_SSL_get_ssl_method },
    { NULL,                "SSL_CTX_new",                 (void **)&o_SSL_CTX_new },
    { NULL,                "SSL_CTX_free",                (void **)&o_SSL_CTX_free },
    { NULL,                "SSL_new",                     (void **)&o_SSL_new },
    { NULL,                "SSL_set_verify_depth",        (void **)&o_SSL_set_verify_depth },
    { NULL,                "SSL_CTX_set_cert_verify_callback", (void **)&o_SSL_CTX_set_cert_verify_callback },
    { kCrypto098Providers, "BIO_method_type",             (void **)&o_BIO_method_type },
    { kCrypto098Providers, "d2i_X509",                    (void **)&o_d2i_X509 },
    { kCrypto098Providers, "i2d_X509",                    (void **)&o_i2d_X509 },
    { kCrypto098Providers, "X509_new",                    (void **)&o_X509_new },
    { kCrypto098Providers, "X509_free",                   (void **)&o_X509_free },
    { kCrypto098Providers, "X509_check_issued",           (void **)&o_X509_check_issued },
    { kCrypto098Providers, "X509_check_trust",            (void **)&o_X509_check_trust },
    { kCrypto098Providers, "X509_check_ca",               (void **)&o_X509_check_ca },
    { kCrypto098Providers, "X509_check_purpose",          (void **)&o_X509_check_purpose },
    { kCrypto098Providers, "X509_cmp",                    (void **)&o_X509_cmp },
    { kCrypto098Providers, "X509_cmp_current_time",       (void **)&o_X509_cmp_current_time },
    { kCrypto098Providers, "X509_get_ext_count",          (void **)&o_X509_get_ext_count },
    { kCrypto098Providers, "X509_get_ext",                (void **)&o_X509_get_ext },
    { kCrypto098Providers, "X509_get_ext_by_NID",         (void **)&o_X509_get_ext_by_NID },
    { kCrypto098Providers, "X509_get_ext_d2i",            (void **)&o_X509_get_ext_d2i },
    { kCrypto098Providers, "X509_EXTENSION_get_critical", (void **)&o_X509_EXTENSION_get_critical },
    { kCrypto098Providers, "X509_supported_extension",    (void **)&o_X509_supported_extension },
    { kCrypto098Providers, "ASN1_INTEGER_get",            (void **)&o_ASN1_INTEGER_get },
    { kCrypto098Providers, "BASIC_CONSTRAINTS_free",      (void **)&o_BASIC_CONSTRAINTS_free },
    { kCrypto098Providers, "PROXY_CERT_INFO_EXTENSION_free", (void **)&o_PROXY_CERT_INFO_EXTENSION_free },
    { kCrypto098Providers, "X509_get_subject_name",       (void **)&o_X509_get_subject_name },
    { kCrypto098Providers, "X509_get_issuer_name",        (void **)&o_X509_get_issuer_name },
    { kCrypto098Providers, "X509_NAME_cmp",               (void **)&o_X509_NAME_cmp },
    { kCrypto098Providers, "CRYPTO_add_lock",             (void **)&o_CRYPTO_add_lock },
    { kCrypto098Providers, "X509_STORE_add_cert",         (void **)&o_X509_STORE_add_cert },
    { kCrypto098Providers, "X509_set_notBefore",          (void **)&o_X509_set_notBefore },
    { kCrypto098Providers, "X509_set_notAfter",           (void **)&o_X509_set_notAfter },
    { kCrypto098Providers, "X509_gmtime_adj",             (void **)&o_X509_gmtime_adj },
    { kCrypto098Providers, "ASN1_TIME_free",              (void **)&o_ASN1_TIME_free },
    { kCrypto098Providers, "X509_STORE_new",              (void **)&o_X509_STORE_new },
    { kCrypto098Providers, "X509_STORE_free",             (void **)&o_X509_STORE_free },
    { kCrypto098Providers, "X509_STORE_CTX_new",          (void **)&o_X509_STORE_CTX_new },
    { kCrypto098Providers, "X509_STORE_CTX_init",         (void **)&o_X509_STORE_CTX_init },
    { kCrypto098Providers, "X509_STORE_CTX_free",         (void **)&o_X509_STORE_CTX_free },
    { kCrypto098Providers, "X509_STORE_CTX_set_default",  (void **)&o_X509_STORE_CTX_set_default },
    { kCrypto098Providers, "X509_STORE_CTX_set_ex_data",  (void **)&o_X509_STORE_CTX_set_ex_data },
    { kCrypto098Providers, "X509_STORE_CTX_set_verify_cb", (void **)&o_X509_STORE_CTX_set_verify_cb },
    { kCrypto098Providers, "X509_STORE_CTX_set_flags",    (void **)&o_X509_STORE_CTX_set_flags },
    { kCrypto098Providers, "X509_STORE_CTX_set_depth",    (void **)&o_X509_STORE_CTX_set_depth },
    { kCrypto098Providers, "X509_STORE_CTX_get_error",    (void **)&o_X509_STORE_CTX_get_error },
    { kCrypto098Providers, "X509_STORE_CTX_get_error_depth", (void **)&o_X509_STORE_CTX_get_error_depth },
    { kCrypto098Providers, "X509_STORE_CTX_get_current_cert", (void **)&o_X509_STORE_CTX_get_current_cert },
    { kCrypto098Providers, "X509_STORE_CTX_get_chain",    (void **)&o_X509_STORE_CTX_get_chain },
    { kCrypto098Providers, "X509_STORE_CTX_get1_issuer",  (void **)&o_X509_STORE_CTX_get1_issuer },
    { kCrypto098Providers, "X509_VERIFY_PARAM_get_flags", (void **)&o_X509_VERIFY_PARAM_get_flags },
    { kCrypto098Providers, "X509_VERIFY_PARAM_get_depth", (void **)&o_X509_VERIFY_PARAM_get_depth },
    { kCrypto098Providers, "X509_VERIFY_PARAM_set_depth", (void **)&o_X509_VERIFY_PARAM_set_depth },
    { kCrypto098Providers, "X509_VERIFY_PARAM_set1",      (void **)&o_X509_VERIFY_PARAM_set1 },
    { kCrypto098Providers, "sk_new_null",                 (void **)&o_sk_new_null },
    { kCrypto098Providers, "sk_push",                     (void **)&o_sk_push },
    { kCrypto098Providers, "sk_pop",                      (void **)&o_sk_pop },
    { kCrypto098Providers, "sk_num",                      (void **)&o_sk_num },
    { kCrypto098Providers, "sk_value",                    (void **)&o_sk_value },
    { kCrypto098Providers, "sk_delete",                   (void **)&o_sk_delete },
    { kCrypto098Providers, "sk_free",                     (void **)&o_sk_free },
    { kCrypto098Providers, "sk_pop_free",                 (void **)&o_sk_pop_free },
    { kCrypto098Providers, "ERR_put_error",               (void **)&o_ERR_put_error },
    { kCrypto098Providers, "ERR_peek_error",              (void **)&o_ERR_peek_error },
    { kCrypto098Providers, "ERR_clear_error",             (void **)&o_ERR_clear_error },
    { NULL,                "SSL_get_ex_new_index",        (void **)&o_SSL_get_ex_new_index },
    { NULL,                "SSL_set_ex_data",             (void **)&o_SSL_set_ex_data },
    { kCrypto098Providers, "ERR_get_next_error_library",  (void **)&o_ERR_get_next_error_library },
    { kCrypto098Providers, "ERR_load_strings",            (void **)&o_ERR_load_strings },
    { kCrypto098Providers, "ERR_reason_error_string",     (void **)&o_ERR_reason_error_string },
};
#define NHELPERS098 (sizeof kHelpers098 / sizeof kHelpers098[0])

// Only the retained Apple delegate's and Apple's exact libcrypto's exports are searched. One
// missing entry point leaves registration unavailable, so the facade keeps every call on its
// complete original table rather than splitting a connection between implementations.
static void resolve_098(void) {
    int ok = 1;
    gSSL098Handle = dlopen(kSSL098Delegate, RTLD_LAZY | RTLD_LOCAL | RTLD_FIRST);
    gCrypto098Handle = dlopen(kCrypto098Providers[0], RTLD_LAZY | RTLD_LOCAL | RTLD_FIRST);
    if (!gSSL098Handle) {
        tf_log("could not load 0.9.8 delegate %s", kSSL098Delegate);
        ok = 0;
    }
    if (!gCrypto098Handle) {
        tf_log("could not load 0.9.8 crypto %s", kCrypto098Providers[0]);
        ok = 0;
    }
    for (size_t i = 0; i < NHOOKS098; i++) {
        void *real = gSSL098Handle ? dlsym(gSSL098Handle, kHooks098[i].name) : NULL;
        if (!real) {
            tf_log("could not resolve 0.9.8 %s", kHooks098[i].name);
            real = (void *)ssl098_unavailable;
            ok = 0;
        }
        *(kHooks098[i].orig) = real;
    }
    for (size_t i = 0; i < NHELPERS098; i++) {
        void *handle = kHelpers098[i].providers ? gCrypto098Handle : gSSL098Handle;
        void *real = handle ? dlsym(handle, kHelpers098[i].name) : NULL;
        if (!real) {
            tf_log("could not resolve 0.9.8 %s", kHelpers098[i].name);
            real = (void *)ssl098_unavailable;
            ok = 0;
        }
        *(kHelpers098[i].orig) = real;
    }
    if (ok) register_lib();
    g_098_ok = ok;
    tf_log(ok ? "OpenSSL 0.9.8 delegate resolved" : "OpenSSL 0.9.8 bridge unavailable");
}

__attribute__((visibility("default")))
int AQOpenSSL098BridgeV1(uint32_t requested_abi, size_t table_size,
                         AQOpenSSL098DispatchV1 *out) {
    if (!out) return 0;
    if (requested_abi != AQ_SSL098_BRIDGE_ABI_V1 || table_size != sizeof(*out)) {
        memset(out, 0, table_size < sizeof(*out) ? table_size : sizeof(*out));
        return 0;
    }
    memset(out, 0, sizeof(*out));
    if (!tf_process_eligible() || !ssl098_ready()) return 0;

    AQOpenSSL098DispatchV1 dispatch = {
        .abi_version = AQ_SSL098_BRIDGE_ABI_V1,
        .struct_size = sizeof dispatch,
        .SSL_connect = my_SSL_connect,
        .SSL_do_handshake = my_SSL_do_handshake,
        .SSL_read = my_SSL_read,
        .SSL_peek = my_SSL_peek,
        .SSL_write = my_SSL_write,
        .SSL_pending = my_SSL_pending,
        .SSL_get_error = my_SSL_get_error,
        .SSL_want = my_SSL_want,
        .SSL_state = my_SSL_state,
        .SSL_shutdown = my_SSL_shutdown,
        .SSL_get_shutdown = my_SSL_get_shutdown,
        .SSL_set_shutdown = my_SSL_set_shutdown,
        .SSL_free = my_SSL_free,
        .SSL_clear = my_SSL_clear,
        .SSL_ctrl = my_SSL_ctrl,
        .SSL_get_peer_certificate = my_SSL_get_peer_certificate,
        .SSL_get_peer_cert_chain = my_SSL_get_peer_cert_chain,
        .SSL_get_verify_result = my_SSL_get_verify_result,
        .SSL_get_current_cipher = my_SSL_get_current_cipher,
        .SSL_get_version = my_SSL_get_version,
        .SSL_get1_session = my_SSL_get1_session,
        .SSL_get_session = my_SSL_get_session,
        .SSL_set_session = my_SSL_set_session,
    };
    *out = dispatch;
    return 1;
}
