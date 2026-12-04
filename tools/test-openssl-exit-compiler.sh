#!/bin/bash
# The lifecycle harness must select only an explicitly absolute compiler contract.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd -P)
TEST="$ROOT/tools/test-openssl-exit.sh"
TMP=$(mktemp -d "${TMPDIR:-/tmp}/aquatransport-exit-compiler.XXXXXX")
trap 'rm -rf "$TMP"' EXIT HUP INT TERM
fail() { echo "FAIL: $*" >&2; exit 1; }

mkdir -p "$TMP/bin"
cat > "$TMP/bin/xcrun" <<'EOF'
#!/bin/bash
: > "$AQUATRANSPORT_TEST_XCRUN_MARKER"
echo AMBIENT-XCRUN-SELECTED >&2
exit 89
EOF
cat > "$TMP/bin/clang" <<'EOF'
#!/bin/bash
: > "$AQUATRANSPORT_TEST_AMBIENT_CLANG_MARKER"
exit 88
EOF
cat > "$TMP/compiler" <<'EOF'
#!/bin/bash
: > "$AQUATRANSPORT_TEST_CC_MARKER"
exec /usr/bin/clang "$@"
EOF
cat > "$TMP/test-compiler" <<'EOF'
#!/bin/bash
: > "$AQUATRANSPORT_TEST_CC_MARKER"
exec /usr/bin/clang "$@"
EOF
chmod +x "$TMP/bin/xcrun" "$TMP/bin/clang" "$TMP/compiler" "$TMP/test-compiler"

rm -f "$TMP"/*.marker
PATH="$TMP/bin:/usr/bin:/bin" \
AQUATRANSPORT_TEST_XCRUN_MARKER="$TMP/xcrun.marker" \
AQUATRANSPORT_TEST_AMBIENT_CLANG_MARKER="$TMP/ambient.marker" \
"$TEST" >"$TMP/default.log" 2>&1 || { cat "$TMP/default.log" >&2; fail "absolute default compiler run failed"; }
[ ! -e "$TMP/xcrun.marker" ] || fail "default selected xcrun"
[ ! -e "$TMP/ambient.marker" ] || fail "default selected ambient clang"
echo "PASS: default selects /usr/bin/clang without xcrun or PATH"

rm -f "$TMP"/*.marker
PATH="$TMP/bin:/usr/bin:/bin" \
AQUATRANSPORT_CC="$TMP/compiler" \
AQUATRANSPORT_TEST_CC_MARKER="$TMP/compiler.marker" \
"$TEST" >"$TMP/compiler.log" 2>&1 || { cat "$TMP/compiler.log" >&2; fail "AQUATRANSPORT_CC run failed"; }
[ -e "$TMP/compiler.marker" ] || fail "AQUATRANSPORT_CC was not selected"
echo "PASS: AQUATRANSPORT_CC is the fallback override"

rm -f "$TMP"/*.marker
PATH="$TMP/bin:/usr/bin:/bin" \
AQUATRANSPORT_CC="$TMP/compiler" \
AQUATRANSPORT_TEST_CC="$TMP/test-compiler" \
AQUATRANSPORT_TEST_CC_MARKER="$TMP/test-compiler.marker" \
"$TEST" >"$TMP/test-compiler.log" 2>&1 || { cat "$TMP/test-compiler.log" >&2; fail "AQUATRANSPORT_TEST_CC run failed"; }
[ -e "$TMP/test-compiler.marker" ] || fail "AQUATRANSPORT_TEST_CC was not selected"
echo "PASS: AQUATRANSPORT_TEST_CC retains precedence"

for variable in AQUATRANSPORT_TEST_CC AQUATRANSPORT_CC; do
  log="$TMP/$variable-relative.log"
  if (
      unset AQUATRANSPORT_TEST_CC AQUATRANSPORT_CC
      export "$variable=relative-clang"
      "$TEST"
    ) >"$log" 2>&1; then
    fail "$variable accepted a relative compiler"
  fi
  grep -q 'must be an absolute compiler path' "$log" || {
    cat "$log" >&2; fail "$variable relative-path failure lacked diagnostic";
  }
done
nonexec="$TMP/nonexec"
: > "$nonexec"
if AQUATRANSPORT_TEST_CC="$nonexec" "$TEST" >"$TMP/nonexec.log" 2>&1; then
  fail "non-executable compiler override passed"
fi
grep -q 'compiler is not executable' "$TMP/nonexec.log" || {
  cat "$TMP/nonexec.log" >&2; fail "non-executable failure lacked diagnostic";
}
echo "PASS: relative and non-executable compiler overrides fail closed"
