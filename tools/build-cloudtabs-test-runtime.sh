#!/bin/bash
set -eu
DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$DIR"
CC=${AQUATRANSPORT_CC:-/usr/bin/clang}
case "$CC" in
    /*) ;;
    *) echo "FAIL: AQUATRANSPORT_CC must be an absolute compiler path" >&2; exit 1 ;;
esac
[ -x "$CC" ] || { echo "FAIL: compiler is not executable: $CC" >&2; exit 1; }
OUT="$DIR/build/cloudtabs-system"
mkdir -p "$OUT"
find "$OUT" -name '*.pyc' -delete
printf '_AQCloudTabsNativeCall\n_AQCloudTabsNativeFree\n' > build/cloudtabs-native.exp
"$CC" -arch x86_64 -arch i386 -mmacosx-version-min=10.7 -O2 -Wall -Wno-deprecated-declarations -fvisibility=hidden \
    -Ibuild/openssl/include -dynamiclib src/mac/cloudtabs/native.m build/openssl/lib/libcrypto.a \
    -framework Foundation -Wl,-exported_symbols_list,build/cloudtabs-native.exp \
    -install_name /usr/share/aquatransport/cloudtabs/aquatransport_cloudtabs_native.dylib \
    -o "$OUT/aquatransport_cloudtabs_native.dylib"
cp src/mac/cloudtabs/*.py "$OUT/"
