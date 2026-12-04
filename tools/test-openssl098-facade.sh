#!/bin/bash
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
CC=${AQUATRANSPORT_CC:-/usr/bin/clang}
TEST=$(mktemp -d "${TMPDIR:-/tmp}/aquatransport-openssl098-facade.XXXXXX")
trap 'rm -rf "$TEST"' EXIT HUP INT TERM

case "$CC" in
    /*) ;;
    *) echo "FAIL: AQUATRANSPORT_CC must be an absolute compiler path" >&2; exit 1 ;;
esac
[ -x "$CC" ] || { echo "FAIL: compiler is not executable: $CC" >&2; exit 1; }

mkdir -p "$TEST/delegate" "$TEST/facade" "$TEST/engine" "$TEST/output"
DELEGATE="$TEST/delegate/libaq-openssl098-delegate.dylib"
FACADE="$TEST/facade/libaq-openssl098-facade.dylib"
ENGINE="$TEST/engine/aquatransport_engine.dylib"
CLIENT="$TEST/openssl098-facade-client"
FLAGS=(-arch x86_64 -arch i386 -mmacosx-version-min=10.6 -Wall -Wextra -Werror)
INCLUDES=(-I"$ROOT/src/mac")

"$CC" "${FLAGS[@]}" "${INCLUDES[@]}" -dynamiclib \
    "$ROOT/tools/openssl098-facade-fixture-original.c" \
    -Wl,-install_name,"$DELEGATE" -o "$DELEGATE"

"$CC" "${FLAGS[@]}" "${INCLUDES[@]}" -dynamiclib \
    -fvisibility=hidden \
    "-DAQ_SSL098_DELEGATE=\"$DELEGATE\"" \
    "-DAQ_ENGINE_PATH=\"$ENGINE\"" \
    "$ROOT/src/mac/aquatransport_openssl098_facade.c" \
    "$ROOT/src/mac/aquatransport_config.c" \
    -Wl,-reexport_library,"$DELEGATE" -Wl,-install_name,"$FACADE" -o "$FACADE"

"$CC" "${FLAGS[@]}" "${INCLUDES[@]}" -dynamiclib \
    "$ROOT/tools/openssl098-facade-fixture-engine.c" \
    -Wl,-install_name,"$TEST/engine/compatible.dylib" \
    -o "$TEST/engine/compatible.dylib"
"$CC" "${FLAGS[@]}" "${INCLUDES[@]}" -dynamiclib \
    -DAQ_FIXTURE_ABI=0x09800002u \
    "$ROOT/tools/openssl098-facade-fixture-engine.c" \
    -Wl,-install_name,"$TEST/engine/incompatible.dylib" \
    -o "$TEST/engine/incompatible.dylib"
"$CC" "${FLAGS[@]}" "${INCLUDES[@]}" -dynamiclib \
    -DAQ_FIXTURE_NULL_MEMBER=1 \
    "$ROOT/tools/openssl098-facade-fixture-engine.c" \
    -Wl,-install_name,"$TEST/engine/null-member.dylib" \
    -o "$TEST/engine/null-member.dylib"
"$CC" "${FLAGS[@]}" "${INCLUDES[@]}" -dynamiclib \
    -DAQ_FIXTURE_TRUNCATED=1 \
    "$ROOT/tools/openssl098-facade-fixture-engine.c" \
    -Wl,-install_name,"$TEST/engine/truncated.dylib" \
    -o "$TEST/engine/truncated.dylib"
"$CC" "${FLAGS[@]}" "${INCLUDES[@]}" -dynamiclib \
    -DAQ_FIXTURE_OVERSIZED=1 \
    "$ROOT/tools/openssl098-facade-fixture-engine.c" \
    -Wl,-install_name,"$TEST/engine/oversized.dylib" \
    -o "$TEST/engine/oversized.dylib"

"$CC" "${FLAGS[@]}" "${INCLUDES[@]}" \
    "$ROOT/tools/openssl098-facade-fixture-client.c" "$FACADE" -o "$CLIENT"

for arch in i386 x86_64; do
    if [ "$arch" = i386 ]; then other=x86_64; else other=i386; fi
    /usr/bin/lipo "$TEST/engine/compatible.dylib" -thin "$other" \
        -output "$TEST/engine/wrong-$arch.dylib"

    cp "$TEST/engine/compatible.dylib" "$ENGINE"
    /usr/bin/arch -"$arch" "$CLIENT" compatible 1 >"$TEST/output/$arch-compatible.log"
    grep -q '^external=42 internal=8 passthrough=7 engine=1$' \
        "$TEST/output/$arch-compatible.log"

    rm -f "$ENGINE"
    /usr/bin/arch -"$arch" "$CLIENT" fallback 0 >"$TEST/output/$arch-absent.log"
    grep -q '^external=8 internal=8 passthrough=7 engine=0$' \
        "$TEST/output/$arch-absent.log"

    cp "$TEST/engine/incompatible.dylib" "$ENGINE"
    /usr/bin/arch -"$arch" "$CLIENT" fallback 1 >"$TEST/output/$arch-incompatible.log"
    grep -q '^external=8 internal=8 passthrough=7 engine=1$' \
        "$TEST/output/$arch-incompatible.log"

    cp "$TEST/engine/null-member.dylib" "$ENGINE"
    /usr/bin/arch -"$arch" "$CLIENT" fallback 1 >"$TEST/output/$arch-null-member.log"
    grep -q '^external=8 internal=8 passthrough=7 engine=1$' \
        "$TEST/output/$arch-null-member.log"

    cp "$TEST/engine/truncated.dylib" "$ENGINE"
    /usr/bin/arch -"$arch" "$CLIENT" fallback 1 >"$TEST/output/$arch-truncated.log"
    grep -q '^external=8 internal=8 passthrough=7 engine=1$' \
        "$TEST/output/$arch-truncated.log"

    cp "$TEST/engine/oversized.dylib" "$ENGINE"
    /usr/bin/arch -"$arch" "$CLIENT" compatible 1 >"$TEST/output/$arch-oversized.log"
    grep -q '^external=42 internal=8 passthrough=7 engine=1$' \
        "$TEST/output/$arch-oversized.log"

    cp "$TEST/engine/wrong-$arch.dylib" "$ENGINE"
    /usr/bin/arch -"$arch" "$CLIENT" fallback 0 >"$TEST/output/$arch-wrong-arch.log"
    grep -q '^external=8 internal=8 passthrough=7 engine=0$' \
        "$TEST/output/$arch-wrong-arch.log"
done

for artifact in "$DELEGATE" "$FACADE" "$CLIENT" \
    "$TEST/engine/compatible.dylib" "$TEST/engine/incompatible.dylib" \
    "$TEST/engine/null-member.dylib" "$TEST/engine/truncated.dylib" \
    "$TEST/engine/oversized.dylib"; do
    /usr/bin/lipo "$artifact" -verify_arch i386 x86_64
done
echo "PASS OpenSSL 0.9.8 facade: complete, null, truncated, oversized, incompatible, absent and wrong-architecture"
