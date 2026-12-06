#!/bin/bash
# Offline. Synthetic credentials only; HTTP is intercepted by a catch-all
# NSURLProtocol. IPC tests use temporary Unix sockets (no IP networking).
set -eu
DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$DIR"
CC=${AQUATRANSPORT_CC:-/usr/bin/clang}
GSA_CC="${AQUATRANSPORT_GSA_CC:-$DIR/build/gsa-toolchain/bin/clang}"
[ -x "$GSA_CC" ] || GSA_CC="${AQUATRANSPORT_GSA_CC:-/usr/bin/clang}"
case "$CC" in
    /*) ;;
    *) echo "FAIL: AQUATRANSPORT_CC must be an absolute compiler path" >&2; exit 1 ;;
esac
[ -x "$CC" ] || { echo "FAIL: compiler is not executable: $CC" >&2; exit 1; }
LIB="$DIR/build/stage/usr/share/aquatransport/aquatransport.dylib"
[ -f "$LIB" ] || { echo 'Run ./build-macos.sh first'; exit 1; }
CONF=$(mktemp -d /tmp/aquatransport-gsa-test.XXXXXX)
trap 'rm -rf "$CONF"' EXIT
: > "$CONF/flags.txt"
mkdir "$CONF/diagnostic"
# The diagnostic embeds production source. Prevent the installed loader from
# loading a second copy when the provisioning fixture creates Apple requests.
printf 'disable-icloud-gsa\n' > "$CONF/diagnostic/flags.txt"
# Obsolete configuration must never re-enable HTTP device authentication.
printf 'https://retired-provider.example.invalid/anisette\n' > "$CONF/gsa-anisette-url.txt"
# These would break the exchange if authentication were subject to generic rules.
printf '*\nhttps://gsa.apple.com/\nhttps://example.invalid/\n' > "$CONF/redirects.txt"
printf '*\nhttps://setup.icloud.com/\nAuthorization: must-not-replace-token\n\n*\nhttps://profile.ess.apple.com/\nAuthorization: must-not-replace-token\n' > "$CONF/headers.txt"
restart_test() {
    local binary="$1" architecture="$2" directory socket broker ready
    directory=$(mktemp -d /tmp/aquatransport-gsa-restart.XXXXXX)
    socket="$directory/broker.sock"
    AQUATRANSPORT_DIR="$CONF" DYLD_INSERT_LIBRARIES="$LIB" arch -"$architecture" "$binary" \
        ids-2fa-process-restart-broker "$socket" &
    broker=$!
    ready=0
    for attempt in $(jot 100 1); do
        if [ -S "$socket" ]; then ready=1; break; fi
        sleep .05
    done
    if [ "$ready" != 1 ]; then
        kill "$broker" 2>/dev/null || true
        wait "$broker" 2>/dev/null || true
        rmdir "$directory" 2>/dev/null || true
        echo "FAIL: $architecture restart broker did not become ready"
        return 1
    fi
    for phase in begin wrong-key finish consumed; do
        AQUATRANSPORT_DIR="$CONF" DYLD_INSERT_LIBRARIES="$LIB" arch -"$architecture" "$binary" \
            "ids-2fa-process-restart-$phase" "$socket"
    done
    wait "$broker"
    rmdir "$directory"
    echo "PASS: $architecture iMessage 2FA crossed a real authentication-process restart"
}
python tools/gsa-vectors.py > build/gsa-vectors.h
"$CC" -arch x86_64 -arch i386 -mmacosx-version-min=10.7 tools/pending-state-test.c -o build/pending-state-test
"$CC" -arch x86_64 -arch i386 -mmacosx-version-min=10.7 tools/anisette-state-test.c -o build/anisette-state-test
"$CC" -arch x86_64 -arch i386 -mmacosx-version-min=10.7 -Wno-deprecated-declarations \
    -Ibuild -Ibuild/openssl/include tools/gsacrypto.c build/openssl/lib/libcrypto.a -o build/gsacrypto
"$CC" -arch x86_64 -arch i386 -mmacosx-version-min=10.7 -Wno-deprecated-declarations \
    -Ibuild/openssl/include tools/gsaprobe.m build/openssl/lib/libcrypto.a -lz -framework Foundation -o build/gsaprobe
"$CC" -arch x86_64 -arch i386 -mmacosx-version-min=10.7 -Wno-deprecated-declarations \
    -Ibuild/openssl/include tools/gsa-diagnose.m src/mac/aquatransport_gsa_crypto.c \
    src/mac/aquatransport_config.c build/openssl/lib/libcrypto.a \
    -framework Foundation -framework IOKit -lz -o build/gsa-diagnose
"$CC" -arch x86_64 -arch i386 -mmacosx-version-min=10.7 -Wno-deprecated-declarations \
    -Ibuild/openssl/include tools/anisette-service-test.m build/openssl/lib/libcrypto.a \
    -framework Foundation -framework IOKit -o build/anisette-service-test
"$CC" -arch x86_64 -arch i386 -mmacosx-version-min=10.7 -Wno-deprecated-declarations \
    -Ibuild/openssl/include tools/anisette-ipc-test.m src/mac/aquatransport_gsa_crypto.c \
    src/mac/aquatransport_config.c build/openssl/lib/libcrypto.a \
    -framework Foundation -framework IOKit -lz -o build/anisette-ipc-test
"$CC" -arch x86_64 -arch i386 -mmacosx-version-min=10.7 tools/davprobe.m -framework Foundation -o build/davprobe
"$CC" -arch x86_64 -mmacosx-version-min=10.7 tools/mailprobe.m -framework Foundation -framework Security -o build/mailprobe
for mode in success success-opaque missing missing-opaque; do
    # Mavericks MailCore is x86_64 and cannot load into a GC process.
    AQUATRANSPORT_DIR="$CONF" DYLD_INSERT_LIBRARIES="$LIB" build/mailprobe "$mode"
done
"$GSA_CC" -arch x86_64 -mmacosx-version-min=10.7 -fobjc-gc tools/davprobe.m -framework Foundation -o build/davprobe-gc
for a in x86_64 i386; do
    for mode in success auth missing native-calendar native-contacts; do
        AQUATRANSPORT_DIR="$CONF" DYLD_INSERT_LIBRARIES="$LIB" arch -"$a" build/davprobe "$mode"
    done
done
for mode in success auth missing native-calendar native-contacts; do
    AQUATRANSPORT_DIR="$CONF" DYLD_INSERT_LIBRARIES="$LIB" build/davprobe-gc "$mode"
done
for a in x86_64 i386; do
    arch -"$a" build/gsacrypto
    arch -"$a" build/pending-state-test
    arch -"$a" build/anisette-state-test
    AQUATRANSPORT_DIR="$CONF/diagnostic" arch -"$a" build/gsa-diagnose --selftest
    AQUATRANSPORT_DIR="$CONF/diagnostic" arch -"$a" build/anisette-service-test
    AQUATRANSPORT_DIR="$CONF/diagnostic" arch -"$a" build/anisette-ipc-test
    for mode in success resync resync-header resync-complete resync-routing resync-missing resync-malformed resync-native-failure resync-server-failure resync-invalid-url resync-repeat bad-proof short-proof malformed redirect missing-anisette 2fa 2fa-missing-token 2fa-old-status 2fa-old-status-200 2fa-six-digits 2fa-code-only 2fa-notify-failure 2fa-digits 2fa-long-digits 2fa-numeric 2fa-changed 2fa-changed-nondigit 2fa-unicode aos aos-basic aos-mixed settings settings-opaque settings-missing settings-redirect aos-settings aos-settings-opaque ids-success ids-gzip ids-2fa ids-2fa-missing-token ids-2fa-old-status ids-2fa-six-digits ids-2fa-code-only ids-2fa-remove-failure ids-2fa-scope-url ids-2fa-scope-client ids-2fa-scope-protocol ids-2fa-notify-failure ids-2fa-digits ids-2fa-long-digits ids-2fa-numeric ids-2fa-changed ids-2fa-changed-nondigit ids-2fa-unicode ids-rejected ids-bad-gzip ids-gzip-limit ids-gzip-trailing ids-bad-proof ids-missing-anisette ids-redirect ids-bad-delegate ids-missing-token ids-missing-profile ids-bad-status-type; do
        AQUATRANSPORT_DIR="$CONF" DYLD_INSERT_LIBRARIES="$LIB" arch -"$a" build/gsaprobe "$mode"
    done
    restart_test build/gsaprobe "$a"
done
"$GSA_CC" -arch x86_64 -mmacosx-version-min=10.7 -fobjc-gc -Wno-deprecated-declarations \
    -Ibuild/openssl/include tools/gsaprobe.m build/openssl/lib/libcrypto.a -lz -framework Foundation -o build/gsaprobe-gc
"$GSA_CC" -arch x86_64 -mmacosx-version-min=10.7 -fobjc-gc -Wno-deprecated-declarations \
    -Ibuild/openssl/include tools/anisette-ipc-test.m src/mac/aquatransport_gsa_crypto.c \
    src/mac/aquatransport_config.c build/openssl/lib/libcrypto.a \
    -framework Foundation -framework IOKit -lz -o build/anisette-ipc-test-gc
AQUATRANSPORT_DIR="$CONF/diagnostic" build/anisette-ipc-test-gc
for mode in success resync resync-header resync-complete resync-routing resync-repeat 2fa 2fa-missing-token 2fa-old-status 2fa-old-status-200 2fa-six-digits 2fa-code-only 2fa-notify-failure 2fa-digits 2fa-long-digits 2fa-numeric 2fa-changed 2fa-changed-nondigit 2fa-unicode aos aos-basic aos-mixed settings settings-opaque aos-settings aos-settings-opaque ids-gzip ids-2fa ids-2fa-missing-token ids-2fa-old-status ids-2fa-six-digits ids-2fa-code-only ids-2fa-remove-failure ids-2fa-scope-url ids-2fa-scope-client ids-2fa-scope-protocol ids-2fa-notify-failure ids-2fa-digits ids-2fa-long-digits ids-2fa-numeric ids-2fa-changed ids-2fa-changed-nondigit ids-2fa-unicode ids-rejected ids-bad-gzip; do
    AQUATRANSPORT_DIR="$CONF" DYLD_INSERT_LIBRARIES="$LIB" build/gsaprobe-gc "$mode"
done
restart_test build/gsaprobe-gc x86_64
printf 'disable-icloud-gsa\n' > "$CONF/flags.txt"
AQUATRANSPORT_DIR="$CONF" DYLD_INSERT_LIBRARIES="$LIB" build/mailprobe disabled
AQUATRANSPORT_DIR="$CONF" DYLD_INSERT_LIBRARIES="$LIB" build/mailprobe disabled-opaque
# Remove intentionally conflicting rules to test the ordinary native request.
: > "$CONF/redirects.txt"
: > "$CONF/headers.txt"
for a in x86_64 i386; do
    AQUATRANSPORT_DIR="$CONF" DYLD_INSERT_LIBRARIES="$LIB" arch -"$a" build/gsaprobe disabled
    AQUATRANSPORT_DIR="$CONF" DYLD_INSERT_LIBRARIES="$LIB" arch -"$a" build/gsaprobe ids-disabled
done
AQUATRANSPORT_DIR="$CONF" DYLD_INSERT_LIBRARIES="$LIB" build/gsaprobe-gc disabled
AQUATRANSPORT_DIR="$CONF" DYLD_INSERT_LIBRARIES="$LIB" build/gsaprobe-gc ids-disabled
for a in x86_64 i386; do
    AQUATRANSPORT_DIR="$CONF" DYLD_INSERT_LIBRARIES="$LIB" arch -"$a" build/davprobe disabled
done
AQUATRANSPORT_DIR="$CONF" DYLD_INSERT_LIBRARIES="$LIB" build/davprobe-gc disabled
