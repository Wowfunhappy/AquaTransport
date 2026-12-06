#include <mach-o/dyld.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "aquatransport_openssl098.h"

int SSL_connect(ssl098 *);
int fixture_passthrough_symbol(void);
int fixture_internal_override_call(void);

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition); \
        return 1; \
    } \
} while (0)

static int client_external_override(void) { return SSL_connect(0); }
static int client_passthrough_symbol(void) { return fixture_passthrough_symbol(); }
static int client_internal_override_call(void) { return fixture_internal_override_call(); }

static int image_loaded(const char *needle)
{
    uint32_t i;

    for (i = 0; i < _dyld_image_count(); ++i) {
        const char *name = _dyld_get_image_name(i);
        if (name && strstr(name, needle))
            return 1;
    }
    return 0;
}

static void print_images(void)
{
    uint32_t i;

    for (i = 0; i < _dyld_image_count(); ++i) {
        const char *name = _dyld_get_image_name(i);
        if (name)
            printf("IMAGE %s\n", name);
    }
}

int main(int argc, char **argv)
{
    int external;
    int expect_engine;

    if (argc != 3) {
        fprintf(stderr, "usage: %s compatible|fallback engine-loaded\n", argv[0]);
        return 2;
    }
    expect_engine = atoi(argv[2]);

    if (!strcmp(argv[1], "compatible")) {
        CHECK(client_external_override() == 42);
    } else {
        CHECK(client_external_override() == 8);
    }
    CHECK(client_passthrough_symbol() == 7);
    CHECK(client_internal_override_call() == 8);

    external = client_external_override();
    CHECK(image_loaded("libaq-openssl098-facade.dylib"));
    CHECK(image_loaded("libaq-openssl098-delegate.dylib"));
    CHECK(image_loaded("aquatransport_engine.dylib") == expect_engine);
    print_images();
    printf("external=%d internal=8 passthrough=7 engine=%d\n", external, expect_engine);
    return 0;
}
