#include "aquatransport_openssl098.h"

int SSL_connect(ssl098 *ssl) { (void)ssl; return 8; }
int SSL_do_handshake(ssl098 *ssl) { (void)ssl; return 0; }
int SSL_read(ssl098 *ssl, void *buffer, int length)
{ (void)ssl; (void)buffer; (void)length; return 0; }
int SSL_peek(ssl098 *ssl, void *buffer, int length)
{ (void)ssl; (void)buffer; (void)length; return 0; }
int SSL_write(ssl098 *ssl, const void *buffer, int length)
{ (void)ssl; (void)buffer; (void)length; return 0; }
int SSL_pending(const ssl098 *ssl) { (void)ssl; return 0; }
int SSL_get_error(const ssl098 *ssl, int result)
{ (void)ssl; (void)result; return 0; }
int SSL_want(const ssl098 *ssl) { (void)ssl; return 0; }
int SSL_state(const ssl098 *ssl) { (void)ssl; return 0; }
int SSL_shutdown(ssl098 *ssl) { (void)ssl; return 0; }
int SSL_get_shutdown(const ssl098 *ssl) { (void)ssl; return 0; }
void SSL_set_shutdown(ssl098 *ssl, int mode) { (void)ssl; (void)mode; }
void SSL_free(ssl098 *ssl) { (void)ssl; }
int SSL_clear(ssl098 *ssl) { (void)ssl; return 0; }
long SSL_ctrl(ssl098 *ssl, int command, long argument, void *pointer)
{ (void)ssl; (void)command; (void)argument; (void)pointer; return 0; }
x509_098 *SSL_get_peer_certificate(const ssl098 *ssl) { (void)ssl; return 0; }
stack098 *SSL_get_peer_cert_chain(const ssl098 *ssl) { (void)ssl; return 0; }
long SSL_get_verify_result(const ssl098 *ssl) { (void)ssl; return 0; }
ssl098_cipher *SSL_get_current_cipher(const ssl098 *ssl) { (void)ssl; return 0; }
const char *SSL_get_version(const ssl098 *ssl) { (void)ssl; return "fixture"; }
ssl098_session *SSL_get1_session(ssl098 *ssl) { (void)ssl; return 0; }
ssl098_session *SSL_get_session(const ssl098 *ssl) { (void)ssl; return 0; }
int SSL_set_session(ssl098 *ssl, ssl098_session *session)
{ (void)ssl; (void)session; return 0; }

int fixture_passthrough_symbol(void) { return 7; }
int fixture_internal_override_call(void) { return SSL_connect(0); }
