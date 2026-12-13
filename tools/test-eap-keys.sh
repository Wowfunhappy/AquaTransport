#!/bin/bash
set -euo pipefail
DIR="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$DIR/build/eap-keys-test"
ENGINE="${1:-$DIR/build/stage/usr/share/aquatransport/aquatransport_engine.dylib}"
mkdir -p "$OUT/startup" "$OUT/runtime"
printf 'eap-keys-test\n' > "$OUT/startup/disabled.txt"
printf 'allow-legacy-tls\ndisable-modern-airdrop\ndisable-maps-fixes\n' > "$OUT/runtime/flags.txt"
: > "$OUT/exports.txt"
if [ ! -f "$OUT/server.pem" ]; then
    openssl req -new -x509 -newkey rsa:2048 -nodes -sha256 -days 2 \
        -subj /CN=localhost -keyout "$OUT/server.key" -out "$OUT/server.pem" 2>/dev/null
fi
clang -arch x86_64 -arch i386 -mmacosx-version-min=10.6 \
    -Wall -Wextra -Wno-deprecated-declarations -I"$DIR/build/openssl/include" \
    "$DIR/tools/eap-keys-test.c" \
    "$DIR/build/openssl/lib/libssl.a" "$DIR/build/openssl/lib/libcrypto.a" \
    -framework Security -framework CoreFoundation \
    -Wl,-exported_symbols_list,"$OUT/exports.txt" -o "$OUT/eap-keys-test"
for architecture in x86_64 i386; do
    echo "== EAP key integration: $architecture =="
    AQUATRANSPORT_DIR="$OUT/startup" arch -"$architecture" \
        "$OUT/eap-keys-test" "$ENGINE" "$OUT/runtime" "$OUT/server.pem" "$OUT/server.key"
done
