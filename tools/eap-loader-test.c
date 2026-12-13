// Load the actual staged stub after naming the process. No Wi-Fi, keychain,
// or installed configuration changes are needed for this regression check.
#include <Security/SecureTransport.h>
#include <mach-o/dyld.h>
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAIL %d: %s\n", __LINE__, #x); return 1; } } while (0)

static int engine_loaded(void) {
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *path = _dyld_get_image_name(i);
        const char *name = strrchr(path, '/');
        if (!strcmp(name ? name + 1 : path, "aquatransport_engine.dylib")) return 1;
    }
    return 0;
}

int main(int argc, char **argv) {
    CHECK(argc == 5);
    // The installed loader is disabled for this fixture at process startup.
    CHECK(!engine_loaded());
    setprogname(argv[3]);
    CHECK(setenv("AQUATRANSPORT_DIR", argv[2], 1) == 0);
    CHECK(dlopen(argv[1], RTLD_NOW | RTLD_LOCAL));
    CHECK(engine_loaded() == atoi(argv[4]));
    // Retain a real Security dependency and verify context creation still works.
    SSLContextRef context = NULL;
    CHECK(SSLNewContext(false, &context) == noErr);
    CHECK(SSLDisposeContext(context) == noErr);
    printf("PASS loader: %s engine=%d\n", argv[3], engine_loaded());
    return 0;
}
