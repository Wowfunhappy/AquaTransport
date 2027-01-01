#!/bin/bash
# Mavericks, after installation. Map the on-disk cache privately so this also
# tests a fresh rebuild while the running system still uses the previous cache.
set -euo pipefail
DIR="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$DIR/build/shared-cache-test"
CACHE=/var/db/dyld
LIB=/usr/share/aquatransport
mkdir -p "$OUT"
unset DYLD_INSERT_LIBRARIES DYLD_LIBRARY_PATH DYLD_SHARED_CACHE_DONT_VALIDATE

for arch in x86_64 i386; do
    map="$CACHE/dyld_shared_cache_$arch.map"
    for image in aquatransport.dylib Security CFNetwork AppKit CoreGraphics CoreUI CoreImage OpenGL libGFXShared.dylib; do
        # Only count image paths. Exclusion comments also contain the names.
        awk -F/ -v image="$image" '/^\// && $NF == image { found=1 } END { exit !found }' "$map" ||
            { echo "FAIL: $image missing from $map"; exit 1; }
    done
    echo "PASS: $arch cache contains the loader, Security and graphics frameworks"

    # No insertion. Security must load the cached stub and the stub must find
    # the installed engine. The probe also rejects duplicate copies of either.
    loader=$(otool -arch "$arch" -D "$LIB/aquatransport.dylib" | tail -1)
    clang -arch "$arch" -Wno-deprecated-declarations "$DIR/tools/exitcontract.c" \
        -framework AppKit -framework Security -framework CoreFoundation -o "$OUT/probe-$arch"
    DYLD_SHARED_REGION=private DYLD_SHARED_CACHE_DIR="$CACHE" \
        "$OUT/probe-$arch" "$loader" "$LIB/aquatransport_engine.dylib"
done
