#!/bin/bash
set -euo pipefail
DIR="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$DIR/build/eap-matrix"
mkdir -p "$OUT/startup" "$OUT/runtime"
printf 'eap-matrix-client\n' > "$OUT/startup/disabled.txt"
printf 'disable-modern-airdrop\ndisable-maps-fixes\nallow-legacy-tls\n' > "$OUT/runtime/flags.txt"
clang -arch x86_64 -arch i386 -mmacosx-version-min=10.6 -Wall -Wextra -Wno-deprecated-declarations \
 "$DIR/tools/eap-matrix-client.c" "$DIR/deps/fishhook/fishhook.c" \
 -F/System/Library/PrivateFrameworks -framework EAP8021X -framework Security -framework CoreFoundation \
 -o "$OUT/eap-matrix-client"

clang -arch x86_64 -arch i386 -mmacosx-version-min=10.6 -dynamiclib -Wno-deprecated-declarations \
 "$DIR/tools/eap-identity-isolation.c" -framework Security -framework CoreFoundation \
 -Wl,-exported_symbol,_aq_eap_fixture_identity_isolation -o "$OUT/identity-isolation.dylib"
