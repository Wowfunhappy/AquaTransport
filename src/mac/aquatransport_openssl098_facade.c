#include <dlfcn.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "aquatransport_config.h"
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
static int delegate_selected;
static void *engine_handle;
static void *delegate_handle;

static void report_selection(const char *delegate_status, const char *engine_abi,
                             const char *dispatch, const char *reason)
{
    if (reason)
        tf_log("openssl098: selection facade_abi=0x%08x delegate_abi=0.9.8 "
               "delegate_status=%s engine_abi=%s dispatch=%s reason=%s",
               (unsigned)AQ_SSL098_BRIDGE_ABI_V1, delegate_status, engine_abi,
               dispatch, reason);
    else
        tf_log("openssl098: selection facade_abi=0x%08x delegate_abi=0.9.8 "
               "delegate_status=%s engine_abi=%s dispatch=%s",
               (unsigned)AQ_SSL098_BRIDGE_ABI_V1, delegate_status, engine_abi,
               dispatch);
}

// The engine owns per-SSL state when it is selected. When the once-only process selection keeps
// the complete Apple delegate instead, this diagnostics-only table remembers that a connection's
// pass-through decision was already reported. It never changes dispatch: every call below still
// goes to the original function. The delegate's ex_data callback removes entries even when an
// SSL is freed internally (for example by BIO_f_ssl), so a reused address starts clean.
typedef void (*ex_free098)(void *, void *, void *, int, long, void *);
typedef int (*ssl_get_ex_new_index098)(long, void *, void *, void *, ex_free098);
typedef int (*ssl_set_ex_data098)(ssl098 *, int, void *);
typedef int (*ssl_get_fd098)(const ssl098 *);

typedef struct DelegateDecision098 {
    struct DelegateDecision098 *next;
    const ssl098 *ssl;
    int fd;
} DelegateDecision098;

#define DELEGATE_DECISION_BUCKETS 64
static DelegateDecision098 *delegate_decisions[DELEGATE_DECISION_BUCKETS];
static pthread_mutex_t delegate_decision_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_once_t delegate_diagnostic_once = PTHREAD_ONCE_INIT;
static ssl_get_ex_new_index098 delegate_get_ex_new_index;
static ssl_set_ex_data098 delegate_set_ex_data;
static ssl_get_fd098 delegate_get_fd;
static int delegate_ex_index = -1;

static unsigned delegate_bucket(const void *pointer)
{
    return (unsigned)(((uintptr_t)pointer >> 4) % DELEGATE_DECISION_BUCKETS);
}

static void delegate_decision_drop(const void *ssl)
{
    unsigned bucket = delegate_bucket(ssl);
    DelegateDecision098 *decision = 0;
    DelegateDecision098 **cursor;

    pthread_mutex_lock(&delegate_decision_lock);
    cursor = &delegate_decisions[bucket];
    while (*cursor && (*cursor)->ssl != ssl)
        cursor = &(*cursor)->next;
    if (*cursor) {
        decision = *cursor;
        *cursor = decision->next;
    }
    pthread_mutex_unlock(&delegate_decision_lock);
    free(decision);
}

static void delegate_ex_free(void *parent, void *pointer, void *ad, int index,
                             long argument, void *argument_pointer)
{
    (void)ad;
    (void)index;
    (void)argument;
    (void)argument_pointer;
    if (pointer)
        delegate_decision_drop(parent);
}

static void delegate_diagnostic_init(void)
{
    void *symbol;

    if (!delegate_handle)
        return;
    symbol = dlsym(delegate_handle, "SSL_get_ex_new_index");
    memcpy(&delegate_get_ex_new_index, &symbol, sizeof(symbol));
    symbol = dlsym(delegate_handle, "SSL_set_ex_data");
    memcpy(&delegate_set_ex_data, &symbol, sizeof(symbol));
    symbol = dlsym(delegate_handle, "SSL_get_fd");
    memcpy(&delegate_get_fd, &symbol, sizeof(symbol));
    if (!delegate_get_ex_new_index || !delegate_set_ex_data || !delegate_get_fd)
        return;

    // 0.9.8's SSL_set_app_data uses index 0 without reserving it. Leave the first index unused,
    // as the engine does for its own mark, and put our callback only on the next one.
    (void)delegate_get_ex_new_index(0, 0, 0, 0, 0);
    delegate_ex_index = delegate_get_ex_new_index(0, 0, 0, 0, delegate_ex_free);
    if (delegate_ex_index == 0)
        delegate_ex_index = -1;
}

static void report_delegate_decision(ssl098 *ssl, int from_connect)
{
    DelegateDecision098 *decision;
    DelegateDecision098 **cursor;
    int fd;
    int state;
    int new_connection = 0;
    unsigned bucket;

    if (!ssl || !tf_debug())
        return;
    pthread_once(&delegate_diagnostic_once, delegate_diagnostic_init);
    fd = delegate_get_fd ? delegate_get_fd(ssl) : -1;
    state = original_dispatch.SSL_state ? original_dispatch.SSL_state(ssl) : 0;
    bucket = delegate_bucket(ssl);

    pthread_mutex_lock(&delegate_decision_lock);
    cursor = &delegate_decisions[bucket];
    while (*cursor && (*cursor)->ssl != ssl)
        cursor = &(*cursor)->next;
    decision = *cursor;
    if (decision) {
        new_connection = decision->fd >= 0 && fd >= 0 && decision->fd != fd;
        if (from_connect && !new_connection)
            new_connection = !(state & (SSL098_ST_CONNECT | SSL098_ST_ACCEPT)) ||
                             (state & SSL098_ST_BEFORE);
        if (!new_connection) {
            pthread_mutex_unlock(&delegate_decision_lock);
            return;
        }
        *cursor = decision->next;
    }
    pthread_mutex_unlock(&delegate_decision_lock);
    free(decision);

    decision = (DelegateDecision098 *)calloc(1, sizeof(*decision));
    if (!decision)
        return;
    decision->ssl = ssl;
    decision->fd = fd;
    if (delegate_ex_index >= 0 && delegate_set_ex_data(ssl, delegate_ex_index, decision) != 1) {
        free(decision);
        return;
    }
    pthread_mutex_lock(&delegate_decision_lock);
    decision->next = delegate_decisions[bucket];
    delegate_decisions[bucket] = decision;
    pthread_mutex_unlock(&delegate_decision_lock);
    tf_log("openssl098: stepped aside (facade dispatch=delegate)");
}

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

static int dispatch_complete(const AQOpenSSL098DispatchV1 *dispatch)
{
    return dispatch->SSL_connect && dispatch->SSL_do_handshake &&
           dispatch->SSL_read && dispatch->SSL_peek && dispatch->SSL_write &&
           dispatch->SSL_pending && dispatch->SSL_get_error &&
           dispatch->SSL_want && dispatch->SSL_state &&
           dispatch->SSL_shutdown && dispatch->SSL_get_shutdown &&
           dispatch->SSL_set_shutdown && dispatch->SSL_free &&
           dispatch->SSL_clear && dispatch->SSL_ctrl &&
           dispatch->SSL_get_peer_certificate &&
           dispatch->SSL_get_peer_cert_chain &&
           dispatch->SSL_get_verify_result &&
           dispatch->SSL_get_current_cipher && dispatch->SSL_get_version &&
           dispatch->SSL_get1_session && dispatch->SSL_get_session &&
           dispatch->SSL_set_session;
}

static void select_dispatch(void)
{
    AQOpenSSL098DispatchV1 originals;
    AQOpenSSL098DispatchV1 candidate;
    AQOpenSSL098BridgeEntryV1 entry = 0;
    char selected_abi[16];
    void *entry_symbol;
    void *delegate;
    int complete = 1;

    memset(&originals, 0, sizeof(originals));
    originals.abi_version = AQ_SSL098_BRIDGE_ABI_V1;
    originals.struct_size = sizeof(originals);

    delegate = dlopen(AQ_SSL098_DELEGATE,
                      RTLD_LAZY | RTLD_LOCAL | RTLD_NOLOAD | RTLD_FIRST);
    delegate_handle = delegate;
    if (!delegate) {
        report_selection("incomplete", "not-requested", "unavailable",
                         "delegate-load-failed");
        return;
    }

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

    if (!complete) {
        report_selection("incomplete", "not-requested", "unavailable",
                         "original-symbols-missing");
        return;
    }

    engine_handle = dlopen(AQ_ENGINE_PATH, RTLD_LAZY | RTLD_LOCAL | RTLD_FIRST);
    if (!engine_handle) {
        delegate_selected = 1;
        report_selection("complete", "unavailable", "delegate", "load-failed");
        return;
    }
    entry_symbol = dlsym(engine_handle, AQ_ENGINE_ENTRY);
    memcpy(&entry, &entry_symbol, sizeof(entry));
    if (!entry) {
        delegate_selected = 1;
        report_selection("complete", "missing-entry", "delegate", "entry-missing");
        return;
    }

    memset(&candidate, 0, sizeof(candidate));
    if (!entry(AQ_SSL098_BRIDGE_ABI_V1, sizeof(candidate), &candidate)) {
        delegate_selected = 1;
        report_selection("complete", "rejected", "delegate", "entry-rejected");
        return;
    }
    if (candidate.abi_version != AQ_SSL098_BRIDGE_ABI_V1 ||
        candidate.struct_size < sizeof(candidate)) {
        delegate_selected = 1;
        report_selection("complete", "incompatible", "delegate", "table-incompatible");
        return;
    }
    if (!dispatch_complete(&candidate)) {
        delegate_selected = 1;
        report_selection("complete", "incomplete", "delegate", "table-incomplete");
        return;
    }

    engine_dispatch = candidate;
    engine_compatible = 1;
    snprintf(selected_abi, sizeof(selected_abi), "0x%08x", (unsigned)candidate.abi_version);
    report_selection("complete", selected_abi, "engine", 0);
}

#define DISPATCH(name) \
    (pthread_once(&dispatch_once, select_dispatch), \
     engine_compatible ? engine_dispatch.name : original_dispatch.name)

AQ_EXPORT int SSL_connect(ssl098 *ssl)
{
    int (*fn)(ssl098 *) = DISPATCH(SSL_connect);
    if (delegate_selected) report_delegate_decision(ssl, 1);
    return fn ? fn(ssl) : 0;
}
AQ_EXPORT int SSL_do_handshake(ssl098 *ssl)
{
    int (*fn)(ssl098 *) = DISPATCH(SSL_do_handshake);
    if (delegate_selected) report_delegate_decision(ssl, 0);
    return fn ? fn(ssl) : 0;
}
AQ_EXPORT int SSL_read(ssl098 *ssl, void *buffer, int length)
{
    int (*fn)(ssl098 *, void *, int) = DISPATCH(SSL_read);
    if (delegate_selected) report_delegate_decision(ssl, 0);
    return fn ? fn(ssl, buffer, length) : 0;
}
AQ_EXPORT int SSL_peek(ssl098 *ssl, void *buffer, int length)
{
    int (*fn)(ssl098 *, void *, int) = DISPATCH(SSL_peek);
    if (delegate_selected) report_delegate_decision(ssl, 0);
    return fn ? fn(ssl, buffer, length) : 0;
}
AQ_EXPORT int SSL_write(ssl098 *ssl, const void *buffer, int length)
{
    int (*fn)(ssl098 *, const void *, int) = DISPATCH(SSL_write);
    if (delegate_selected) report_delegate_decision(ssl, 0);
    return fn ? fn(ssl, buffer, length) : 0;
}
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
{
    void (*fn)(ssl098 *) = DISPATCH(SSL_free);
    if (delegate_selected && delegate_ex_index < 0) delegate_decision_drop(ssl);
    if (fn) fn(ssl);
}
AQ_EXPORT int SSL_clear(ssl098 *ssl)
{
    int (*fn)(ssl098 *) = DISPATCH(SSL_clear);
    int result = fn ? fn(ssl) : 0;
    if (delegate_selected && result == 1) delegate_decision_drop(ssl);
    return result;
}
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
