#include <dlfcn.h>
#include <pthread.h>
#include <string.h>

#include "aquatransport_openssl098_dispatch.h"

#ifndef AQ_SSL098_DELEGATE
#define AQ_SSL098_DELEGATE "/usr/lib/libssl.0.9.8.apple"
#endif
#ifndef AQ_ENGINE_PATH
#define AQ_ENGINE_PATH "/usr/share/aquatransport/aquatransport_engine.dylib"
#endif
#ifndef AQ_ENGINE_ENTRY
#define AQ_ENGINE_ENTRY "AQOpenSSL098BridgeV1"
#endif

#define AQ_EXPORT __attribute__((visibility("default")))

typedef int (*AQOpenSSL098BridgeEntryV1)(uint32_t, size_t,
                                         AQOpenSSL098DispatchV1 *);

static pthread_once_t dispatch_once = PTHREAD_ONCE_INIT;
static AQOpenSSL098DispatchV1 original_dispatch;
static AQOpenSSL098DispatchV1 engine_dispatch;
static int engine_compatible;
static void *engine_handle;

static void assign_symbol(void *destination, void *handle, const char *name,
                          int *complete)
{
    void *symbol = dlsym(handle, name);
    memcpy(destination, &symbol, sizeof(symbol));
    if (!symbol)
        *complete = 0;
}

#define RESOLVE_ORIGINAL(name) \
    assign_symbol(&originals.name, delegate, #name, &complete)

static void select_dispatch(void)
{
    AQOpenSSL098DispatchV1 originals;
    AQOpenSSL098DispatchV1 candidate;
    AQOpenSSL098BridgeEntryV1 entry = 0;
    void *entry_symbol;
    void *delegate;
    int complete = 1;

    memset(&originals, 0, sizeof(originals));
    originals.abi_version = AQ_SSL098_BRIDGE_ABI_V1;
    originals.struct_size = sizeof(originals);

    delegate = dlopen(AQ_SSL098_DELEGATE,
                      RTLD_LAZY | RTLD_LOCAL | RTLD_NOLOAD | RTLD_FIRST);
    if (!delegate)
        return;

    RESOLVE_ORIGINAL(SSL_connect);
    RESOLVE_ORIGINAL(SSL_do_handshake);
    RESOLVE_ORIGINAL(SSL_read);
    RESOLVE_ORIGINAL(SSL_peek);
    RESOLVE_ORIGINAL(SSL_write);
    RESOLVE_ORIGINAL(SSL_pending);
    RESOLVE_ORIGINAL(SSL_get_error);
    RESOLVE_ORIGINAL(SSL_want);
    RESOLVE_ORIGINAL(SSL_state);
    RESOLVE_ORIGINAL(SSL_shutdown);
    RESOLVE_ORIGINAL(SSL_get_shutdown);
    RESOLVE_ORIGINAL(SSL_set_shutdown);
    RESOLVE_ORIGINAL(SSL_free);
    RESOLVE_ORIGINAL(SSL_clear);
    RESOLVE_ORIGINAL(SSL_ctrl);
    RESOLVE_ORIGINAL(SSL_get_peer_certificate);
    RESOLVE_ORIGINAL(SSL_get_peer_cert_chain);
    RESOLVE_ORIGINAL(SSL_get_verify_result);
    RESOLVE_ORIGINAL(SSL_get_current_cipher);
    RESOLVE_ORIGINAL(SSL_get_version);
    RESOLVE_ORIGINAL(SSL_get1_session);
    RESOLVE_ORIGINAL(SSL_get_session);
    RESOLVE_ORIGINAL(SSL_set_session);
    original_dispatch = originals;

    if (!complete)
        return;

    engine_handle = dlopen(AQ_ENGINE_PATH, RTLD_LAZY | RTLD_LOCAL | RTLD_FIRST);
    if (!engine_handle)
        return;
    entry_symbol = dlsym(engine_handle, AQ_ENGINE_ENTRY);
    memcpy(&entry, &entry_symbol, sizeof(entry));
    if (!entry)
        return;

    memset(&candidate, 0, sizeof(candidate));
    if (!entry(AQ_SSL098_BRIDGE_ABI_V1, sizeof(candidate), &candidate))
        return;
    if (candidate.abi_version != AQ_SSL098_BRIDGE_ABI_V1 ||
        candidate.struct_size < sizeof(candidate))
        return;

    engine_dispatch = candidate;
    engine_compatible = 1;
}

#define DISPATCH(name) \
    (pthread_once(&dispatch_once, select_dispatch), \
     engine_compatible && engine_dispatch.name \
         ? engine_dispatch.name : original_dispatch.name)

AQ_EXPORT int SSL_connect(ssl098 *ssl)
{ int (*fn)(ssl098 *) = DISPATCH(SSL_connect); return fn ? fn(ssl) : 0; }
AQ_EXPORT int SSL_do_handshake(ssl098 *ssl)
{ int (*fn)(ssl098 *) = DISPATCH(SSL_do_handshake); return fn ? fn(ssl) : 0; }
AQ_EXPORT int SSL_read(ssl098 *ssl, void *buffer, int length)
{ int (*fn)(ssl098 *, void *, int) = DISPATCH(SSL_read); return fn ? fn(ssl, buffer, length) : 0; }
AQ_EXPORT int SSL_peek(ssl098 *ssl, void *buffer, int length)
{ int (*fn)(ssl098 *, void *, int) = DISPATCH(SSL_peek); return fn ? fn(ssl, buffer, length) : 0; }
AQ_EXPORT int SSL_write(ssl098 *ssl, const void *buffer, int length)
{ int (*fn)(ssl098 *, const void *, int) = DISPATCH(SSL_write); return fn ? fn(ssl, buffer, length) : 0; }
AQ_EXPORT int SSL_pending(const ssl098 *ssl)
{ int (*fn)(const ssl098 *) = DISPATCH(SSL_pending); return fn ? fn(ssl) : 0; }
AQ_EXPORT int SSL_get_error(const ssl098 *ssl, int result)
{ int (*fn)(const ssl098 *, int) = DISPATCH(SSL_get_error); return fn ? fn(ssl, result) : 0; }
AQ_EXPORT int SSL_want(const ssl098 *ssl)
{ int (*fn)(const ssl098 *) = DISPATCH(SSL_want); return fn ? fn(ssl) : 0; }
AQ_EXPORT int SSL_state(const ssl098 *ssl)
{ int (*fn)(const ssl098 *) = DISPATCH(SSL_state); return fn ? fn(ssl) : 0; }
AQ_EXPORT int SSL_shutdown(ssl098 *ssl)
{ int (*fn)(ssl098 *) = DISPATCH(SSL_shutdown); return fn ? fn(ssl) : 0; }
AQ_EXPORT int SSL_get_shutdown(const ssl098 *ssl)
{ int (*fn)(const ssl098 *) = DISPATCH(SSL_get_shutdown); return fn ? fn(ssl) : 0; }
AQ_EXPORT void SSL_set_shutdown(ssl098 *ssl, int mode)
{ void (*fn)(ssl098 *, int) = DISPATCH(SSL_set_shutdown); if (fn) fn(ssl, mode); }
AQ_EXPORT void SSL_free(ssl098 *ssl)
{ void (*fn)(ssl098 *) = DISPATCH(SSL_free); if (fn) fn(ssl); }
AQ_EXPORT int SSL_clear(ssl098 *ssl)
{ int (*fn)(ssl098 *) = DISPATCH(SSL_clear); return fn ? fn(ssl) : 0; }
AQ_EXPORT long SSL_ctrl(ssl098 *ssl, int command, long argument, void *pointer)
{ long (*fn)(ssl098 *, int, long, void *) = DISPATCH(SSL_ctrl); return fn ? fn(ssl, command, argument, pointer) : 0; }
AQ_EXPORT x509_098 *SSL_get_peer_certificate(const ssl098 *ssl)
{ x509_098 *(*fn)(const ssl098 *) = DISPATCH(SSL_get_peer_certificate); return fn ? fn(ssl) : 0; }
AQ_EXPORT stack098 *SSL_get_peer_cert_chain(const ssl098 *ssl)
{ stack098 *(*fn)(const ssl098 *) = DISPATCH(SSL_get_peer_cert_chain); return fn ? fn(ssl) : 0; }
AQ_EXPORT long SSL_get_verify_result(const ssl098 *ssl)
{ long (*fn)(const ssl098 *) = DISPATCH(SSL_get_verify_result); return fn ? fn(ssl) : 0; }
AQ_EXPORT ssl098_cipher *SSL_get_current_cipher(const ssl098 *ssl)
{ ssl098_cipher *(*fn)(const ssl098 *) = DISPATCH(SSL_get_current_cipher); return fn ? fn(ssl) : 0; }
AQ_EXPORT const char *SSL_get_version(const ssl098 *ssl)
{ const char *(*fn)(const ssl098 *) = DISPATCH(SSL_get_version); return fn ? fn(ssl) : 0; }
AQ_EXPORT ssl098_session *SSL_get1_session(ssl098 *ssl)
{ ssl098_session *(*fn)(ssl098 *) = DISPATCH(SSL_get1_session); return fn ? fn(ssl) : 0; }
AQ_EXPORT ssl098_session *SSL_get_session(const ssl098 *ssl)
{ ssl098_session *(*fn)(const ssl098 *) = DISPATCH(SSL_get_session); return fn ? fn(ssl) : 0; }
AQ_EXPORT int SSL_set_session(ssl098 *ssl, ssl098_session *session)
{ int (*fn)(ssl098 *, ssl098_session *) = DISPATCH(SSL_set_session); return fn ? fn(ssl, session) : 0; }
