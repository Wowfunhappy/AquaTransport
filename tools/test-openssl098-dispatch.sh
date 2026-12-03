#!/bin/bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
CC=${AQUATRANSPORT_CC:-/usr/bin/clang}
ENGINE="$ROOT/build/stage/usr/share/aquatransport/aquatransport_engine.dylib"
OUT="$ROOT/build/openssl098-dispatch-test"
TEST="$OUT/openssl098-dispatch-test"

case "$CC" in
    /*) ;;
    *) echo "FAIL: AQUATRANSPORT_CC must be an absolute compiler path" >&2; exit 1 ;;
esac
[ -x "$CC" ] || { echo "FAIL: compiler is not executable: $CC" >&2; exit 1; }
[ -f "$ENGINE" ] || { echo "FAIL: missing freshly staged engine: $ENGINE" >&2; exit 1; }

APPLE_SSL=/usr/lib/libssl.0.9.8.dylib
if [ -f "$APPLE_SSL.original" ]; then
    APPLE_SSL="$APPLE_SSL.original"
elif /usr/bin/otool -L "$APPLE_SSL" | /usr/bin/grep -q '/usr/share/aquatransport/'; then
    echo "FAIL: installed libssl is modified and has no pristine .original copy" >&2
    exit 1
fi

rm -rf "$OUT"
mkdir -p "$OUT/lib" "$OUT/missing" "$OUT/eligible" "$OUT/excluded"
: > "$OUT/eligible/disabled.txt"
: > "$OUT/eligible/flags.txt"
printf 'openssl098-dispatch-test\n' > "$OUT/excluded/disabled.txt"
: > "$OUT/excluded/flags.txt"

cp "$APPLE_SSL" "$OUT/lib/libssl.0.9.8.apple"
chmod u+w "$OUT/lib/libssl.0.9.8.apple"
/usr/bin/install_name_tool -id /usr/lib/libssl.0.9.8.apple \
    "$OUT/lib/libssl.0.9.8.apple"

"$CC" -arch x86_64 -arch i386 -mmacosx-version-min=10.6 \
    -Wall -Wextra -Werror -I"$ROOT/src/mac" \
    "$ROOT/tools/openssl098-dispatch-test.c" -o "$TEST"
"$CC" -arch x86_64 -arch i386 -mmacosx-version-min=10.6 \
    -Wall -Wextra -Werror -dynamiclib "$ROOT/tools/fishhook/provider.c" \
    -Wl,-install_name,/usr/lib/libssl.0.9.8.apple \
    -o "$OUT/missing/libssl.0.9.8.apple"

for arch in x86_64 i386; do
    AQUATRANSPORT_DIR="$OUT/eligible" DYLD_LIBRARY_PATH="$OUT/lib" \
        /usr/bin/arch -"$arch" "$TEST" "$ENGINE" eligible
    AQUATRANSPORT_DIR="$OUT/excluded" DYLD_LIBRARY_PATH="$OUT/lib" \
        /usr/bin/arch -"$arch" "$TEST" "$ENGINE" excluded
    AQUATRANSPORT_DIR="$OUT/eligible" DYLD_LIBRARY_PATH="$OUT/lib" \
        /usr/bin/arch -"$arch" "$TEST" "$ENGINE" incompatible
    AQUATRANSPORT_DIR="$OUT/eligible" DYLD_LIBRARY_PATH="$OUT/missing" \
        /usr/bin/arch -"$arch" "$TEST" "$ENGINE" unavailable
    echo "PASS OpenSSL 0.9.8 engine dispatch: $arch eligible, excluded, incompatible, and incomplete"
done
