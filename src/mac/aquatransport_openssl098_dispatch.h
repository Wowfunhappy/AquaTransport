#ifndef AQUATRANSPORT_OPENSSL098_DISPATCH_H
#define AQUATRANSPORT_OPENSSL098_DISPATCH_H

#include <stddef.h>
#include <stdint.h>

#include "aquatransport_openssl098.h"

#define AQ_SSL098_BRIDGE_ABI_V1 UINT32_C(0x09800001)

typedef struct AQOpenSSL098DispatchV1 {
    uint32_t abi_version;
    size_t struct_size;
    int (*SSL_connect)(ssl098 *);
    int (*SSL_do_handshake)(ssl098 *);
    int (*SSL_read)(ssl098 *, void *, int);
    int (*SSL_peek)(ssl098 *, void *, int);
    int (*SSL_write)(ssl098 *, const void *, int);
    int (*SSL_pending)(const ssl098 *);
    int (*SSL_get_error)(const ssl098 *, int);
    int (*SSL_want)(const ssl098 *);
    int (*SSL_state)(const ssl098 *);
    int (*SSL_shutdown)(ssl098 *);
    int (*SSL_get_shutdown)(const ssl098 *);
    void (*SSL_set_shutdown)(ssl098 *, int);
    void (*SSL_free)(ssl098 *);
    int (*SSL_clear)(ssl098 *);
    long (*SSL_ctrl)(ssl098 *, int, long, void *);
    x509_098 *(*SSL_get_peer_certificate)(const ssl098 *);
    stack098 *(*SSL_get_peer_cert_chain)(const ssl098 *);
    long (*SSL_get_verify_result)(const ssl098 *);
    ssl098_cipher *(*SSL_get_current_cipher)(const ssl098 *);
    const char *(*SSL_get_version)(const ssl098 *);
    ssl098_session *(*SSL_get1_session)(ssl098 *);
    ssl098_session *(*SSL_get_session)(const ssl098 *);
    int (*SSL_set_session)(ssl098 *, ssl098_session *);
} AQOpenSSL098DispatchV1;

int AQOpenSSL098BridgeV1(uint32_t requested_abi, size_t table_size,
                         AQOpenSSL098DispatchV1 *out);

#endif
