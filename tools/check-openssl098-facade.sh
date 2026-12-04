#!/bin/bash
# Structural and fake-root runtime contract for the freshly staged OpenSSL 0.9.8 facade.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
CC=${AQUATRANSPORT_CC:-/usr/bin/clang}
OTOOL=${AQUATRANSPORT_OTOOL:-/usr/bin/otool}
FACADE="$ROOT/build/stage/usr/share/aquatransport/libssl.0.9.8.facade-intel.dylib"
ENGINE="$ROOT/build/stage/usr/share/aquatransport/aquatransport_engine.dylib"
OUT="$ROOT/build/openssl098-facade-check"

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

case "$CC" in
    /*) ;;
    *) fail "AQUATRANSPORT_CC must be an absolute compiler path" ;;
esac
[ -x "$CC" ] || fail "compiler is not executable: $CC"
case "$OTOOL" in
    /*) ;;
    *) fail "AQUATRANSPORT_OTOOL must be an absolute executable path" ;;
esac
[ -x "$OTOOL" ] || fail "otool is not executable: $OTOOL"
[ -f "$FACADE" ] || fail "missing freshly staged facade: $FACADE"
[ -f "$ENGINE" ] || fail "missing freshly staged engine: $ENGINE"

actual_archs=$(/usr/bin/lipo -info "$FACADE" | /usr/bin/sed 's/.* are: //' |
    /usr/bin/tr ' ' '\n' | /usr/bin/sort | /usr/bin/xargs)
[ "$actual_archs" = "i386 x86_64" ] ||
    fail "facade architectures are '$actual_archs', expected 'i386 x86_64'"

rm -rf "$OUT"
mkdir -p "$OUT"
cat > "$OUT/expected-exports" <<'EOF'
_SSL_clear
_SSL_connect
_SSL_ctrl
_SSL_do_handshake
_SSL_free
_SSL_get1_session
_SSL_get_current_cipher
_SSL_get_error
_SSL_get_peer_cert_chain
_SSL_get_peer_certificate
_SSL_get_session
_SSL_get_shutdown
_SSL_get_verify_result
_SSL_get_version
_SSL_peek
_SSL_pending
_SSL_read
_SSL_set_session
_SSL_set_shutdown
_SSL_shutdown
_SSL_state
_SSL_want
_SSL_write
EOF

for arch in x86_64 i386; do
    id=$("$OTOOL" -arch "$arch" -D "$FACADE" | /usr/bin/tail -n 1)
    [ "$id" = "/usr/lib/libssl.0.9.8.dylib" ] ||
        fail "$arch facade ID is '$id'"
    "$OTOOL" -arch "$arch" -L "$FACADE" |
        /usr/bin/grep -Fq '/usr/lib/libssl.0.9.8.dylib (compatibility version 0.9.8, current version 0.9.8)' ||
        fail "$arch facade does not carry 0.9.8 compatibility/current versions"

    reexport=$("$OTOOL" -arch "$arch" -l "$FACADE" | /usr/bin/awk '
        $1 == "cmd" && $2 == "LC_REEXPORT_DYLIB" { found = 1; next }
        found && $1 == "name" { print $2; exit }
    ')
    [ "$reexport" = "/usr/lib/libssl.0.9.8.apple" ] ||
        fail "$arch facade re-export is '$reexport'"

    if "$OTOOL" -arch "$arch" -L "$FACADE" |
        /usr/bin/grep -q 'aquatransport_engine\.dylib'; then
        fail "$arch facade has a hard engine dependency"
    fi

    /usr/bin/nm -arch "$arch" -g "$FACADE" 2>/dev/null |
        /usr/bin/awk '/ (T|D|B|S) _SSL_/ { print $NF }' |
        /usr/bin/sort > "$OUT/actual-exports-$arch"
    /usr/bin/diff -u "$OUT/expected-exports" "$OUT/actual-exports-$arch" ||
        fail "$arch facade does not define exactly the 23 dispatch SSL symbols"

    floor=$("$OTOOL" -arch "$arch" -l "$FACADE" | /usr/bin/awk '
        $1 == "cmd" { found = ($2 == "LC_VERSION_MIN_MACOSX"); next }
        found && $1 == "version" { print $2; exit }
    ')
    /usr/bin/awk -v floor="$floor" 'BEGIN {
        exit !(floor ~ /^[0-9][0-9]*\.[0-9][0-9]*(\.[0-9][0-9]*)?$/)
    }' || fail "$arch facade deployment floor is missing or malformed: '$floor'"
    /usr/bin/awk -v floor="$floor" 'BEGIN {
        split(floor, v, ".")
        exit !((v[1] + 0) < 10 || ((v[1] + 0) == 10 && (v[2] + 0) <= 6))
    }' || fail "$arch facade deployment floor is '$floor', expected 10.6 or older"
done

APPLE_SSL=/usr/lib/libssl.0.9.8.dylib
if [ -f "$APPLE_SSL.original" ]; then
    APPLE_SSL="$APPLE_SSL.original"
elif "$OTOOL" -L "$APPLE_SSL" | /usr/bin/grep -q '/usr/share/aquatransport/'; then
    fail "installed libssl is modified and has no pristine .original copy"
fi

FAKE_ROOT="$OUT/fake-root"
FAKE_LIB="$FAKE_ROOT/usr/lib"
FAKE_AQ="$FAKE_ROOT/usr/share/aquatransport"
mkdir -p "$FAKE_LIB" "$FAKE_AQ" "$OUT/config"
printf 'ssl098probe\n' > "$OUT/config/disabled.txt"
: > "$OUT/config/flags.txt"
cp "$FACADE" "$FAKE_LIB/libssl.0.9.8.dylib"
cp "$APPLE_SSL" "$FAKE_LIB/libssl.0.9.8.apple"
cp "$ENGINE" "$FAKE_AQ/aquatransport_engine.dylib"
chmod u+w "$FAKE_LIB/libssl.0.9.8.apple"
/usr/bin/install_name_tool -id /usr/lib/libssl.0.9.8.apple \
    "$FAKE_LIB/libssl.0.9.8.apple"

PROBE="$OUT/ssl098probe"
cat > "$OUT/socketpair-tls-server.c" <<'EOF'
#include <errno.h>
#include <openssl/ssl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

static void *serve_tls(void *argument)
{
    int fd = (int)(intptr_t)argument;
    const char *cert = getenv("AQ_TEST_TLS_CERT");
    const char *key = getenv("AQ_TEST_TLS_KEY");
    SSL_CTX *context = SSL_CTX_new(SSLv23_server_method());
    SSL *ssl = NULL;

    if (!context || !cert || !key ||
        SSL_CTX_use_certificate_file(context, cert, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_use_PrivateKey_file(context, key, SSL_FILETYPE_PEM) != 1 ||
        !(ssl = SSL_new(context)) || SSL_set_fd(ssl, fd) != 1 ||
        SSL_accept(ssl) != 1)
        fprintf(stderr, "socketpair TLS server failed\n");
    if (ssl)
        SSL_free(ssl);
    if (context)
        SSL_CTX_free(context);
    close(fd);
    return NULL;
}

int connect(int fd, const struct sockaddr *address, socklen_t length)
{
    int pair[2];
    pthread_t thread;
    (void)address;
    (void)length;

    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0)
        return -1;
    if (dup2(pair[0], fd) < 0) {
        close(pair[0]);
        close(pair[1]);
        return -1;
    }
    close(pair[0]);
    if (pthread_create(&thread, NULL, serve_tls, (void *)(intptr_t)pair[1]) != 0) {
        close(pair[1]);
        errno = ECONNREFUSED;
        return -1;
    }
    pthread_detach(thread);
    return 0;
}
EOF
"$CC" -arch x86_64 -arch i386 -mmacosx-version-min=10.6 \
    -O2 -Wall -Wno-deprecated-declarations "$ROOT/tools/ssl098probe.c" \
    "$OUT/socketpair-tls-server.c" \
    "$FACADE" \
    -Wl,-dylib_file,/usr/lib/libssl.0.9.8.apple:"$FAKE_LIB/libssl.0.9.8.apple" \
    -lcrypto -o "$PROBE"

/usr/bin/openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$OUT/key.pem" -out "$OUT/cert.pem" -days 1 -subj /CN=localhost \
    > "$OUT/certificate.log" 2>&1

for arch in x86_64 i386; do
    log="$OUT/runtime-$arch.log"
    AQUATRANSPORT_DIR="$OUT/config" \
    AQ_TEST_TLS_CERT="$OUT/cert.pem" AQ_TEST_TLS_KEY="$OUT/key.pem" \
    DYLD_LIBRARY_PATH="$FAKE_LIB:$FAKE_AQ" DYLD_PRINT_LIBRARIES=1 \
        /usr/bin/arch -"$arch" "$PROBE" -k -U -w "https://127.0.0.1:443/" \
        > "$log" 2>&1 || {
            /bin/cat "$log" >&2
            fail "$arch fake-root facade probe failed"
        }
    /usr/bin/grep -Fq "$FAKE_LIB/libssl.0.9.8.dylib" "$log" ||
        fail "$arch probe did not load the fake-root facade"
    /usr/bin/grep -Fq "$FAKE_LIB/libssl.0.9.8.apple" "$log" ||
        fail "$arch probe did not load the fake-root delegate"
    /usr/bin/grep -Fq "$FAKE_AQ/aquatransport_engine.dylib" "$log" ||
        fail "$arch probe did not load the freshly staged engine"
    if /usr/bin/grep -q '^dyld: loaded: /usr/share/aquatransport/aquatransport_engine.dylib$' "$log"; then
        fail "$arch probe loaded an installed AquaTransport engine"
    fi
    echo "PASS OpenSSL 0.9.8 facade: $arch structure and fake-root runtime"
done
