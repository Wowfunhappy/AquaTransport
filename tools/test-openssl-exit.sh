#!/bin/bash
# Offline process-exit lifecycle regression. The supplied staged loader must be the only
# AquaTransport loaded, even when the development system has another copy installed.
set -euo pipefail
DIR="$(cd "$(dirname "$0")/.." && pwd)"
LOADER="${1:-$DIR/build/stage/usr/share/aquatransport/aquatransport.dylib}"
case "$LOADER" in /*) ;; *) LOADER="$(cd "$(dirname "$LOADER")" && pwd)/$(basename "$LOADER")" ;; esac
ENGINE="$(dirname "$LOADER")/aquatransport_engine.dylib"
OUT="$DIR/build/openssl-exit-test"
CONF="$OUT/config"
TEST="$OUT/exitcontract"
TEST_CC="${AQUATRANSPORT_TEST_CC:-${AQUATRANSPORT_CC:-/usr/bin/clang}}"
TEST_DYLD_ROOT_PATH="${AQUATRANSPORT_TEST_DYLD_ROOT_PATH:-${DYLD_ROOT_PATH:-}}"

case "$TEST_CC" in
    /*) ;;
    *) echo "AQUATRANSPORT_TEST_CC/AQUATRANSPORT_CC must be an absolute compiler path: $TEST_CC" >&2; exit 1 ;;
esac
[ -x "$TEST_CC" ] || { echo "compiler is not executable: $TEST_CC" >&2; exit 1; }
[ -f "$LOADER" ] || { echo "missing staged loader: $LOADER"; exit 1; }
[ -f "$ENGINE" ] || { echo "missing staged engine: $ENGINE"; exit 1; }
mkdir -p "$CONF"
: > "$CONF/disabled.txt"
: > "$CONF/flags.txt"

"$TEST_CC" -arch x86_64 -arch i386 -mmacosx-version-min=10.6 -Wall -Wextra \
    -Wno-deprecated-declarations "$DIR/tools/exitcontract.c" \
    -framework Security -framework CoreFoundation -o "$TEST"

for architecture in x86_64 i386; do
    if nm -arch "$architecture" -u "$TEST" 2>/dev/null | tr -d ' ' | grep -qx '_SSLCreateContext'; then
        echo "FAIL: $architecture lifecycle probe imports SSLCreateContext (requires OS X 10.8)"
        exit 1
    fi
    if nm -arch "$architecture" -u "$ENGINE" 2>/dev/null | tr -d ' ' | grep -qx '_atexit'; then
        echo "FAIL: $architecture staged engine imports atexit"
        exit 1
    fi
    output=$(AQUATRANSPORT_DIR="$CONF" DYLD_ROOT_PATH="$TEST_DYLD_ROOT_PATH" \
        DYLD_INSERT_LIBRARIES="$LOADER" \
        /usr/bin/arch -"$architecture" "$TEST" "$LOADER" "$ENGINE" 2>&1) || {
        status=$?
        echo "$output"
        echo "FAIL: $architecture exit lifecycle status $status"
        exit 1
    }
    echo "$output" | grep -q '^PASS: OpenSSL remains usable during host exit and emits TLS 1.3$' || {
        echo "$output"; echo "FAIL: $architecture missing lifecycle result"; exit 1;
    }
    echo "PASS: $architecture staged-only process-exit lifecycle"
done
