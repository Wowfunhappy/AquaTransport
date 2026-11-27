// exitcontract -- OpenSSL process-exit ownership regression.
//
// AquaTransport is loaded into applications it does not own. Those applications may still
// have live network threads, or their own exit handlers which use Security.framework, while
// exit() is running. OpenSSL's automatic cleanup cannot precede that work.
//
// The ordering here is deterministic. Our handler is registered first, then the first
// AquaTransport TLS call historically registered OPENSSL_cleanup. C requires reverse-order
// execution, so the vulnerable build tears OpenSSL down before probe_at_exit tries a handshake.
// A fixed build keeps its process-lifetime OpenSSL state and emits a TLS 1.3 ClientHello.
//
// The test also rejects any AquaTransport loader or engine other than the two paths supplied
// on the command line. This matters on a development Mac with AquaTransport already installed:
// DYLD_INSERT_LIBRARIES must select the staged pair before Security.framework's load command.

#include <CoreFoundation/CoreFoundation.h>
#include <Security/SecureTransport.h>
#include <mach-o/dyld.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static SSLContextRef context;
static unsigned char output[32768];
static size_t output_len;

static OSStatus blocked_read(SSLConnectionRef connection, void *data, size_t *length) {
    (void)connection; (void)data;
    *length = 0;
    return errSSLWouldBlock;
}

static OSStatus capture_write(SSLConnectionRef connection, const void *data, size_t *length) {
    (void)connection;
    size_t n = *length;
    if (n > sizeof output - output_len) n = sizeof output - output_len;
    if (n) memcpy(output + output_len, data, n);
    output_len += n;
    *length = n;
    return n ? noErr : errSSLWouldBlock;
}

static int client_hello_offers_tls13(void) {
    size_t record = 0;
    while (record + 5 <= output_len) {
        size_t record_len = ((size_t)output[record + 3] << 8) | output[record + 4];
        size_t record_end = record + 5 + record_len;
        if (record_end > output_len) return 0;
        if (output[record] != 0x16) { record = record_end; continue; }

        const unsigned char *hello = output + record + 5;
        size_t n = record_len;
        if (n < 4 + 2 + 32 + 1 || hello[0] != 0x01) return 0;
        size_t off = 4 + 2 + 32;
        if (off >= n) return 0;
        off += 1 + hello[off];                         // legacy session id
        if (off + 2 > n) return 0;
        size_t ciphers = ((size_t)hello[off] << 8) | hello[off + 1];
        off += 2 + ciphers;
        if (off >= n) return 0;
        off += 1 + hello[off];                         // compression methods
        if (off + 2 > n) return 0;
        size_t extensions = ((size_t)hello[off] << 8) | hello[off + 1];
        off += 2;
        size_t end = off + extensions;
        if (end > n) return 0;
        while (off + 4 <= end) {
            unsigned type = ((unsigned)hello[off] << 8) | hello[off + 1];
            size_t len = ((size_t)hello[off + 2] << 8) | hello[off + 3];
            off += 4;
            if (off + len > end) return 0;
            if (type == 0x002b && len >= 3) {          // supported_versions
                size_t listed = hello[off];
                if (listed + 1 > len) return 0;
                for (size_t i = 1; i + 1 <= listed; i += 2)
                    if (hello[off + i] == 0x03 && hello[off + i + 1] == 0x04) return 1;
            }
            off += len;
        }
        return 0;
    }
    return 0;
}

static void say(const char *message) {
    (void)write(STDOUT_FILENO, message, strlen(message));
}

static void probe_at_exit(void) {
    OSStatus status = SSLHandshake(context);
    if ((status == errSSLWouldBlock || status == noErr) && client_hello_offers_tls13()) {
        say("PASS: OpenSSL remains usable during host exit and emits TLS 1.3\n");
        _exit(0);
    }
    say("FAIL: AquaTransport TLS was unavailable after an earlier exit handler\n");
    _exit(71);
}

static int exact_image_loaded(const char *path) {
    int count = 0;
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *image = _dyld_get_image_name(i);
        if (image && !strcmp(image, path)) count++;
    }
    return count == 1;
}

static int foreign_aquatransport_loaded(const char *loader, const char *engine) {
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *image = _dyld_get_image_name(i);
        if (!image) continue;
        const char *base = strrchr(image, '/');
        base = base ? base + 1 : image;
        if ((!strcmp(base, "aquatransport.dylib") ||
             !strcmp(base, "aquatransport_engine.dylib")) &&
            strcmp(image, loader) && strcmp(image, engine)) return 1;
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: exitcontract /absolute/loader /absolute/engine\n");
        return 2;
    }
    if (!exact_image_loaded(argv[1]) || !exact_image_loaded(argv[2]) ||
        foreign_aquatransport_loaded(argv[1], argv[2])) {
        fprintf(stderr, "FAIL: process did not load only the requested AquaTransport build\n");
        return 90;
    }

    alarm(10);
    if (atexit(probe_at_exit) != 0) return 3;
    if (SSLNewContext(false, &context) != noErr || !context) return 4;
    static int connection;
    if (SSLSetIOFuncs(context, blocked_read, capture_write) != noErr ||
        SSLSetConnection(context, &connection) != noErr ||
        SSLSetPeerDomainName(context, "exit.invalid", strlen("exit.invalid")) != noErr)
        return 5;

    // A nonzero normal status makes a missing handler a failure. probe_at_exit uses _exit with
    // the definitive result after all handlers registered later than it have already run.
    exit(99);
}
