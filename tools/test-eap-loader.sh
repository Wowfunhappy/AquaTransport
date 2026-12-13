#!/bin/bash
set -euo pipefail
DIR="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$DIR/build/eap-loader-test"
LOADER="${1:-$DIR/build/stage/usr/share/aquatransport/aquatransport.dylib}"
mkdir -p "$OUT/startup" "$OUT/runtime" "$OUT/disabled"
printf 'eap-loader-test\n' > "$OUT/startup/disabled.txt"
printf 'disable-modern-airdrop\ndisable-maps-fixes\n' > "$OUT/runtime/flags.txt"
printf 'eap-test-app\n' > "$OUT/disabled/disabled.txt"
clang -arch x86_64 -arch i386 -mmacosx-version-min=10.6 \
    -Wall -Wextra -Wno-deprecated-declarations -Wl,-lazy_framework,Security \
    "$DIR/tools/eap-loader-test.c" -o "$OUT/eap-loader-test"
for architecture in x86_64 i386; do
    for process in eapolclient eapolclient-helper eap-test-app; do
        expected=1
        AQUATRANSPORT_DIR="$OUT/startup" /usr/bin/arch -"$architecture" \
            "$OUT/eap-loader-test" "$LOADER" "$OUT/runtime" "$process" "$expected"
    done
    AQUATRANSPORT_DIR="$OUT/startup" /usr/bin/arch -"$architecture" \
        "$OUT/eap-loader-test" "$LOADER" "$OUT/disabled" eap-test-app 0
done
