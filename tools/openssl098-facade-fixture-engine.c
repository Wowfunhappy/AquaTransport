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

int AQOpenSSL098BridgeV1(uint32_t requested_abi, size_t table_size,
                         AQOpenSSL098DispatchV1 *out)
{
    if (requested_abi != AQ_SSL098_BRIDGE_ABI_V1 || table_size < sizeof(*out) || !out)
        return 0;

    memset(out, 0, sizeof(*out));
    out->abi_version = AQ_FIXTURE_ABI;
    out->struct_size = sizeof(*out);
    out->SSL_connect = fixture_SSL_connect;
    return 1;
}
