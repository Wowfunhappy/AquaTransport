#!/bin/bash
# The production build compiler is explicit, cache-identifying, and preflighted transactionally.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT="$ROOT/build/compiler-contract-test"
STAMP="$ROOT/build/openssl/.aquatransport-config"
FACADE_CHECK="$ROOT/tools/check-openssl098-facade.sh"
rm -rf "$OUT"
mkdir -p "$OUT/fake-path"

cat > "$OUT/fake-path/clang" <<'EOF'
#!/bin/sh
echo "ambient clang called: $*" >> "$AQ_FAKE_CLANG_LOG"
exit 97
EOF
chmod +x "$OUT/fake-path/clang"

FAKE_LOG="$OUT/ambient-clang.log"
BUILD_LOG="$OUT/default-build.log"
(
    unset AQUATRANSPORT_CC
    unset AQUATRANSPORT_MIN_OS
    AQ_FAKE_CLANG_LOG="$FAKE_LOG" PATH="$OUT/fake-path:$PATH" \
        "$ROOT/build-macos.sh"
) > "$BUILD_LOG" 2>&1 || {
    /usr/bin/tail -n 80 "$BUILD_LOG" >&2
    echo "FAIL: build did not ignore the ambient PATH compiler" >&2
    exit 1
}
[ ! -s "$FAKE_LOG" ] || {
    /bin/cat "$FAKE_LOG" >&2
    echo "FAIL: build invoked the ambient PATH compiler" >&2
    exit 1
}

/usr/bin/grep -Fq 'compiler: /usr/bin/clang' "$BUILD_LOG" || {
    echo "FAIL: build did not report the default absolute compiler" >&2
    exit 1
}
for arch in x86_64 i386; do
    /usr/bin/grep -Fq "compiler preflight: $arch at 10.6" "$BUILD_LOG" || {
        echo "FAIL: build did not preflight $arch" >&2
        exit 1
    }
done

[ -f "$STAMP" ] || { echo "FAIL: missing OpenSSL cache identity" >&2; exit 1; }
/usr/bin/grep -Fq 'cc=/usr/bin/clang' "$STAMP" || {
    echo "FAIL: compiler path is absent from the OpenSSL cache identity" >&2
    exit 1
}
compiler_version=$(/usr/bin/clang --version | /usr/bin/sed -n '1p')
/usr/bin/grep -Fq "cc_version=$compiler_version" "$STAMP" || {
    echo "FAIL: compiler version is absent from the OpenSSL cache identity" >&2
    exit 1
}

snapshot() {
    (
        cd "$ROOT"
        find build/obj build/stage -type f -print | LC_ALL=C /usr/bin/sort |
            while IFS= read -r path; do
                /usr/bin/shasum -a 256 "$path"
            done
    )
}

snapshot > "$OUT/before.sha256"

if AQUATRANSPORT_CC=/usr/bin/clang AQUATRANSPORT_MIN_OS=10.7 \
    AQUATRANSPORT_GSA_CC="$OUT/missing-gsa-compiler" \
    "$ROOT/build-macos.sh" > "$OUT/newer-floor.log" 2>&1; then
    echo "FAIL: build accepted deployment floor 10.7" >&2
    exit 1
fi
/usr/bin/grep -Fq 'AQUATRANSPORT_MIN_OS must be numeric and 10.6 or older: 10.7' \
    "$OUT/newer-floor.log" || {
    /bin/cat "$OUT/newer-floor.log" >&2
    echo "FAIL: build did not reject deployment floor 10.7 before compiler preflight" >&2
    exit 1
}
if /usr/bin/grep -q 'compiler preflight:' "$OUT/newer-floor.log"; then
    echo "FAIL: deployment floor 10.7 reached compiler preflight" >&2
    exit 1
fi
snapshot > "$OUT/after-newer-floor.sha256"
/usr/bin/cmp -s "$OUT/before.sha256" "$OUT/after-newer-floor.sha256" || {
    /usr/bin/diff -u "$OUT/before.sha256" "$OUT/after-newer-floor.sha256" >&2 || true
    echo "FAIL: rejected deployment floor changed production objects or staged artifacts" >&2
    exit 1
}

cat > "$OUT/floor-otool" <<'EOF'
#!/bin/bash
set -euo pipefail
/usr/bin/otool "$@" | /usr/bin/awk -v mode="$AQ_FAKE_FLOOR_MODE" '
    $1 == "cmd" && $2 == "LC_VERSION_MIN_MACOSX" {
        in_floor = 1
        print
        next
    }
    in_floor && $1 == "version" {
        if (mode == "malformed") {
            sub($2, "not-a-version")
            print
        }
        in_floor = 0
        next
    }
    { print }
'
EOF
chmod +x "$OUT/floor-otool"
for mode in missing malformed; do
    if AQ_FAKE_FLOOR_MODE="$mode" AQUATRANSPORT_OTOOL="$OUT/floor-otool" \
        bash "$FACADE_CHECK" > "$OUT/$mode-floor.log" 2>&1; then
        echo "FAIL: artifact checker accepted $mode deployment floor data" >&2
        exit 1
    fi
    /usr/bin/grep -Fq 'facade deployment floor is missing or malformed' \
        "$OUT/$mode-floor.log" || {
        /bin/cat "$OUT/$mode-floor.log" >&2
        echo "FAIL: artifact checker did not diagnose $mode deployment floor data" >&2
        exit 1
    }
done

cat > "$OUT/bad-compiler" <<'EOF'
#!/bin/sh
if [ "${1:-}" = --version ]; then
    echo 'AquaTransport deliberately unlinkable compiler 1.0'
    exit 0
fi
echo "$*" >> "$AQ_BAD_COMPILER_LOG"
exit 86
EOF
chmod +x "$OUT/bad-compiler"

BAD_LOG="$OUT/bad-compiler.log"
if AQ_BAD_COMPILER_LOG="$BAD_LOG" AQUATRANSPORT_CC="$OUT/bad-compiler" \
    AQUATRANSPORT_MIN_OS=10.6 \
    "$ROOT/build-macos.sh" > "$OUT/bad-build.log" 2>&1; then
    echo "FAIL: explicitly unlinkable compiler was accepted" >&2
    exit 1
fi
/usr/bin/grep -Fq -- '-arch x86_64 -mmacosx-version-min=10.6' "$BAD_LOG" || {
    echo "FAIL: bad compiler did not reach the link preflight" >&2
    exit 1
}
/usr/bin/grep -Fq 'compiler preflight failed for x86_64 at 10.6' "$OUT/bad-build.log" || {
    /bin/cat "$OUT/bad-build.log" >&2
    echo "FAIL: bad compiler did not fail at preflight" >&2
    exit 1
}
snapshot > "$OUT/after.sha256"
/usr/bin/cmp -s "$OUT/before.sha256" "$OUT/after.sha256" || {
    /usr/bin/diff -u "$OUT/before.sha256" "$OUT/after.sha256" >&2 || true
    echo "FAIL: compiler preflight failure changed production objects or staged artifacts" >&2
    exit 1
}

echo 'PASS build compiler: absolute default, cache identity, two-slice preflight, transactional failure'
