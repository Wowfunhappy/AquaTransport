#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "aquatransport_openssl098_dispatch.h"

#define CHECK(x) do { \
    if (!(x)) { \
        fprintf(stderr, "FAIL %d: %s\n", __LINE__, #x); \
        exit(1); \
    } \
} while (0)

typedef int (*bridge_entry)(uint32_t, size_t, AQOpenSSL098DispatchV1 *);

static int bytes_zero(const void *memory, size_t length)
{
    const unsigned char *bytes = (const unsigned char *)memory;
    for (size_t i = 0; i < length; i++)
        if (bytes[i] != 0) return 0;
    return 1;
}

static void check_no_installed_aquatransport(void)
{
    const char prefix[] = "/usr/share/aquatransport/";
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *name = _dyld_get_image_name(i);
        CHECK(!name || strncmp(name, prefix, sizeof(prefix) - 1) != 0);
    }
}

static int delegate_loaded(void)
{
    void *handle = dlopen("/usr/lib/libssl.0.9.8.apple",
                          RTLD_LAZY | RTLD_LOCAL | RTLD_NOLOAD | RTLD_FIRST);
    if (!handle) return 0;
    dlclose(handle);
    return 1;
}

static void check_dispatch(bridge_entry entry)
{
    AQOpenSSL098DispatchV1 table;
    memset(&table, 0xa5, sizeof table);
    CHECK(entry(AQ_SSL098_BRIDGE_ABI_V1, sizeof table, &table) == 1);
    CHECK(table.abi_version == AQ_SSL098_BRIDGE_ABI_V1);
    CHECK(table.struct_size == sizeof table);
    CHECK(table.SSL_connect && table.SSL_do_handshake);
    CHECK(table.SSL_read && table.SSL_peek && table.SSL_write && table.SSL_pending);
    CHECK(table.SSL_get_error && table.SSL_want && table.SSL_state);
    CHECK(table.SSL_shutdown && table.SSL_get_shutdown && table.SSL_set_shutdown);
    CHECK(table.SSL_free && table.SSL_clear && table.SSL_ctrl);
    CHECK(table.SSL_get_peer_certificate && table.SSL_get_peer_cert_chain);
    CHECK(table.SSL_get_verify_result && table.SSL_get_current_cipher);
    CHECK(table.SSL_get_version && table.SSL_get1_session && table.SSL_get_session);
    CHECK(table.SSL_set_session);

    memset(&table, 0xa5, sizeof table);
    CHECK(entry(AQ_SSL098_BRIDGE_ABI_V1 + 1, sizeof table, &table) == 0);
    CHECK(bytes_zero(&table, sizeof table));
    memset(&table, 0xa5, sizeof table);
    CHECK(entry(AQ_SSL098_BRIDGE_ABI_V1, sizeof table - 1, &table) == 0);
    CHECK(bytes_zero(&table, sizeof table - 1));
    memset(&table, 0xa5, sizeof table);
    CHECK(entry(AQ_SSL098_BRIDGE_ABI_V1, sizeof table + 1, &table) == 0);
    CHECK(bytes_zero(&table, sizeof table));
}

int main(int argc, char **argv)
{
    CHECK(argc == 3);
    check_no_installed_aquatransport();

    void *engine = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL | RTLD_FIRST);
    CHECK(engine);
    bridge_entry entry = (bridge_entry)dlsym(engine, "AQOpenSSL098BridgeV1");
    CHECK(entry);

    if (strcmp(argv[2], "eligible") == 0) {
        CHECK(!delegate_loaded());
        check_dispatch(entry);
        CHECK(delegate_loaded());
    } else if (strcmp(argv[2], "incompatible") == 0) {
        AQOpenSSL098DispatchV1 table;
        CHECK(!delegate_loaded());
        memset(&table, 0xa5, sizeof table);
        CHECK(entry(AQ_SSL098_BRIDGE_ABI_V1 + 1, sizeof table, &table) == 0);
        CHECK(bytes_zero(&table, sizeof table));
        CHECK(!delegate_loaded());
        memset(&table, 0xa5, sizeof table);
        CHECK(entry(AQ_SSL098_BRIDGE_ABI_V1, sizeof table - 1, &table) == 0);
        CHECK(bytes_zero(&table, sizeof table - 1));
        CHECK(!delegate_loaded());
        memset(&table, 0xa5, sizeof table);
        CHECK(entry(AQ_SSL098_BRIDGE_ABI_V1, sizeof table + 1, &table) == 0);
        CHECK(bytes_zero(&table, sizeof table));
        CHECK(!delegate_loaded());
    } else {
        AQOpenSSL098DispatchV1 table;
        int excluded = strcmp(argv[2], "excluded") == 0;
        CHECK(excluded || strcmp(argv[2], "unavailable") == 0);
        CHECK(!delegate_loaded());
        memset(&table, 0xa5, sizeof table);
        CHECK(entry(AQ_SSL098_BRIDGE_ABI_V1, sizeof table, &table) == 0);
        CHECK(bytes_zero(&table, sizeof table));
        CHECK(delegate_loaded() == !excluded);
    }

    check_no_installed_aquatransport();
    return 0;
}
