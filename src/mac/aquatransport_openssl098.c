// OpenSSL 0.9.8 hooks for AquaTransport (10.6 - 10.9).
//
// Mac OS X ships OpenSSL 0.9.8 as /usr/lib/libssl.0.9.8.dylib, and plenty of the system still
// speaks TLS through it rather than Secure Transport: curl on 10.6 - 10.8, and Python's and
// Ruby's SSL modules through 10.9. It negotiates TLS 1.0 at most, which most hosts now refuse,
// and nothing the Secure Transport hooks do reaches it. This group hooks its client entry
// points. For now every hook passes through: it logs, when debug is on, and calls the original.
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
// CALLING THE ORIGINAL -- as in the Secure Transport hooks, never call a hooked function by
// name. This file compiles against OpenSSL 3.5, whose SSL_connect is the engine's own, so the
// name would not even reach 0.9.8. Always call through the o_* pointers, which are resolved
// only through libssl.0.9.8's exports.

#include "aquatransport_openssl098.h"
#include "aquatransport_config.h"
#include "aquatransport_symbols.h"
#include <pthread.h>

static const char *const kSSL098Providers[] = { "/usr/lib/libssl.0.9.8.dylib", NULL };

// The real 0.9.8 entry points. Resolved at first use; see resolve_098.
static int             (*o_SSL_connect)(ssl098 *);
static int             (*o_SSL_do_handshake)(ssl098 *);
static int             (*o_SSL_read)(ssl098 *, void *, int);
static int             (*o_SSL_peek)(ssl098 *, void *, int);
static int             (*o_SSL_write)(ssl098 *, const void *, int);
static int             (*o_SSL_pending)(const ssl098 *);
static int             (*o_SSL_get_error)(const ssl098 *, int);
static int             (*o_SSL_shutdown)(ssl098 *);
static void            (*o_SSL_free)(ssl098 *);
static int             (*o_SSL_clear)(ssl098 *);
static long            (*o_SSL_ctrl)(ssl098 *, int, long, void *);
static int             (*o_SSL_CTX_load_verify_locations)(ssl098_ctx *, const char *, const char *);
static x509_098       *(*o_SSL_get_peer_certificate)(const ssl098 *);
static stack098       *(*o_SSL_get_peer_cert_chain)(const ssl098 *);
static long            (*o_SSL_get_verify_result)(const ssl098 *);
static ssl098_cipher  *(*o_SSL_get_current_cipher)(const ssl098 *);
static const char     *(*o_SSL_get_version)(const ssl098 *);
static ssl098_session *(*o_SSL_get1_session)(ssl098 *);
static int             (*o_SSL_set_session)(ssl098 *, ssl098_session *);

static pthread_once_t g_098_once = PTHREAD_ONCE_INIT;
static int g_098_ok = 0;

static void resolve_098(void);

// True once every original is resolved, which is when the group does anything of its own. The
// hooks are installed before libssl.0.9.8 need be loaded, so resolution waits for the first
// hook entered: a call into 0.9.8 is what put that call site there, so by then it is loaded.
static int ssl098_ready(void) {
    pthread_once(&g_098_once, resolve_098);
    return g_098_ok;
}

static void trace(const char *fn) {
    if (ssl098_ready() && tf_debug()) tf_log("openssl098: %s", fn);
}

static int my_SSL_connect(ssl098 *s) {
    trace("SSL_connect");
    return o_SSL_connect(s);
}

static int my_SSL_do_handshake(ssl098 *s) {
    trace("SSL_do_handshake");
    return o_SSL_do_handshake(s);
}

static int my_SSL_read(ssl098 *s, void *buf, int num) {
    trace("SSL_read");
    return o_SSL_read(s, buf, num);
}

static int my_SSL_peek(ssl098 *s, void *buf, int num) {
    trace("SSL_peek");
    return o_SSL_peek(s, buf, num);
}

static int my_SSL_write(ssl098 *s, const void *buf, int num) {
    trace("SSL_write");
    return o_SSL_write(s, buf, num);
}

static int my_SSL_pending(const ssl098 *s) {
    trace("SSL_pending");
    return o_SSL_pending(s);
}

static int my_SSL_get_error(const ssl098 *s, int ret) {
    trace("SSL_get_error");
    return o_SSL_get_error(s, ret);
}

static int my_SSL_shutdown(ssl098 *s) {
    trace("SSL_shutdown");
    return o_SSL_shutdown(s);
}

static void my_SSL_free(ssl098 *s) {
    trace("SSL_free");
    o_SSL_free(s);
}

static int my_SSL_clear(ssl098 *s) {
    trace("SSL_clear");
    return o_SSL_clear(s);
}

// Every SSL_set_* and SSL_get_* that 0.9.8 spells as a macro arrives here, SNI's
// SSL_set_tlsext_host_name among them.
static long my_SSL_ctrl(ssl098 *s, int cmd, long larg, void *parg) {
    trace("SSL_ctrl");
    return o_SSL_ctrl(s, cmd, larg, parg);
}

static int my_SSL_CTX_load_verify_locations(ssl098_ctx *ctx, const char *file, const char *path) {
    trace("SSL_CTX_load_verify_locations");
    return o_SSL_CTX_load_verify_locations(ctx, file, path);
}

static x509_098 *my_SSL_get_peer_certificate(const ssl098 *s) {
    trace("SSL_get_peer_certificate");
    return o_SSL_get_peer_certificate(s);
}

static stack098 *my_SSL_get_peer_cert_chain(const ssl098 *s) {
    trace("SSL_get_peer_cert_chain");
    return o_SSL_get_peer_cert_chain(s);
}

static long my_SSL_get_verify_result(const ssl098 *s) {
    trace("SSL_get_verify_result");
    return o_SSL_get_verify_result(s);
}

static ssl098_cipher *my_SSL_get_current_cipher(const ssl098 *s) {
    trace("SSL_get_current_cipher");
    return o_SSL_get_current_cipher(s);
}

static const char *my_SSL_get_version(const ssl098 *s) {
    trace("SSL_get_version");
    return o_SSL_get_version(s);
}

static ssl098_session *my_SSL_get1_session(ssl098 *s) {
    trace("SSL_get1_session");
    return o_SSL_get1_session(s);
}

static int my_SSL_set_session(ssl098 *s, ssl098_session *session) {
    trace("SSL_set_session");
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
    { "SSL_shutdown",                  (void *)my_SSL_shutdown,                  (void **)&o_SSL_shutdown },
    { "SSL_free",                      (void *)my_SSL_free,                      (void **)&o_SSL_free },
    { "SSL_clear",                     (void *)my_SSL_clear,                     (void **)&o_SSL_clear },
    { "SSL_ctrl",                      (void *)my_SSL_ctrl,                      (void **)&o_SSL_ctrl },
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

// Only libssl.0.9.8's exports are searched, as Secure Transport's originals are only Security's.
// One missing entry point leaves the whole group inert -- every hook a plain pass-through -- since
// a bridge that has some of a connection's calls and not others would be worse than none.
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
