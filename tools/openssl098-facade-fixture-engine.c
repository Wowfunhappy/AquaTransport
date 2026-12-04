#include <string.h>

#include "aquatransport_openssl098_dispatch.h"

#ifndef AQ_FIXTURE_ABI
#define AQ_FIXTURE_ABI AQ_SSL098_BRIDGE_ABI_V1
#endif

static int fixture_SSL_connect(ssl098 *ssl)
{
    (void)ssl;
    return 42;
}

static int fixture_SSL_do_handshake(ssl098 *ssl) { (void)ssl; return 1; }
static int fixture_SSL_read(ssl098 *ssl, void *buffer, int length)
{ (void)ssl; (void)buffer; return length; }
static int fixture_SSL_peek(ssl098 *ssl, void *buffer, int length)
{ (void)ssl; (void)buffer; return length; }
static int fixture_SSL_write(ssl098 *ssl, const void *buffer, int length)
{ (void)ssl; (void)buffer; return length; }
static int fixture_SSL_pending(const ssl098 *ssl) { (void)ssl; return 0; }
static int fixture_SSL_get_error(const ssl098 *ssl, int result)
{ (void)ssl; return result; }
static int fixture_SSL_want(const ssl098 *ssl) { (void)ssl; return 0; }
static int fixture_SSL_state(const ssl098 *ssl) { (void)ssl; return 0; }
static int fixture_SSL_shutdown(ssl098 *ssl) { (void)ssl; return 1; }
static int fixture_SSL_get_shutdown(const ssl098 *ssl) { (void)ssl; return 0; }
static void fixture_SSL_set_shutdown(ssl098 *ssl, int mode) { (void)ssl; (void)mode; }
static void fixture_SSL_free(ssl098 *ssl) { (void)ssl; }
static int fixture_SSL_clear(ssl098 *ssl) { (void)ssl; return 1; }
static long fixture_SSL_ctrl(ssl098 *ssl, int command, long argument, void *pointer)
{ (void)ssl; (void)command; (void)pointer; return argument; }
static x509_098 *fixture_SSL_get_peer_certificate(const ssl098 *ssl)
{ (void)ssl; return (x509_098 *)1; }
static stack098 *fixture_SSL_get_peer_cert_chain(const ssl098 *ssl)
{ (void)ssl; return (stack098 *)1; }
static long fixture_SSL_get_verify_result(const ssl098 *ssl) { (void)ssl; return 0; }
static ssl098_cipher *fixture_SSL_get_current_cipher(const ssl098 *ssl)
{ (void)ssl; return (ssl098_cipher *)1; }
static const char *fixture_SSL_get_version(const ssl098 *ssl)
{ (void)ssl; return "fixture"; }
static ssl098_session *fixture_SSL_get1_session(ssl098 *ssl)
{ (void)ssl; return (ssl098_session *)1; }
static ssl098_session *fixture_SSL_get_session(const ssl098 *ssl)
{ (void)ssl; return (ssl098_session *)1; }
static int fixture_SSL_set_session(ssl098 *ssl, ssl098_session *session)
{ (void)ssl; (void)session; return 1; }

int AQOpenSSL098BridgeV1(uint32_t requested_abi, size_t table_size,
                         AQOpenSSL098DispatchV1 *out)
{
    if (requested_abi != AQ_SSL098_BRIDGE_ABI_V1 || table_size < sizeof(*out) || !out)
        return 0;

    memset(out, 0, sizeof(*out));
    out->abi_version = AQ_FIXTURE_ABI;
#if defined(AQ_FIXTURE_TRUNCATED)
    out->struct_size = offsetof(AQOpenSSL098DispatchV1, SSL_set_session);
#elif defined(AQ_FIXTURE_OVERSIZED)
    out->struct_size = sizeof(*out) + 64;
#else
    out->struct_size = sizeof(*out);
#endif
    out->SSL_connect = fixture_SSL_connect;
    out->SSL_do_handshake = fixture_SSL_do_handshake;
    out->SSL_read = fixture_SSL_read;
    out->SSL_peek = fixture_SSL_peek;
    out->SSL_write = fixture_SSL_write;
    out->SSL_pending = fixture_SSL_pending;
    out->SSL_get_error = fixture_SSL_get_error;
    out->SSL_want = fixture_SSL_want;
    out->SSL_state = fixture_SSL_state;
    out->SSL_shutdown = fixture_SSL_shutdown;
    out->SSL_get_shutdown = fixture_SSL_get_shutdown;
    out->SSL_set_shutdown = fixture_SSL_set_shutdown;
    out->SSL_free = fixture_SSL_free;
    out->SSL_clear = fixture_SSL_clear;
    out->SSL_ctrl = fixture_SSL_ctrl;
    out->SSL_get_peer_certificate = fixture_SSL_get_peer_certificate;
    out->SSL_get_peer_cert_chain = fixture_SSL_get_peer_cert_chain;
    out->SSL_get_verify_result = fixture_SSL_get_verify_result;
    out->SSL_get_current_cipher = fixture_SSL_get_current_cipher;
    out->SSL_get_version = fixture_SSL_get_version;
    out->SSL_get1_session = fixture_SSL_get1_session;
    out->SSL_get_session = fixture_SSL_get_session;
    out->SSL_set_session = fixture_SSL_set_session;
#if defined(AQ_FIXTURE_NULL_MEMBER)
    out->SSL_free = 0;
#endif
    return 1;
}
