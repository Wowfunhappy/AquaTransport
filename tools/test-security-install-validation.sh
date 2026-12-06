#!/bin/bash
# Installed Security.framework validation must fail before any stock probe is built.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd -P)
STAGE="$ROOT/build/stage/usr/share/aquatransport"
SYSTEM_SECURITY_CANONICAL=/System/Library/Frameworks/Security.framework/Versions/A/Security
SYSTEM_SECURITY_RECOVERY="$SYSTEM_SECURITY_CANONICAL.original"
SYSTEM_INSTALLED=/usr/share/aquatransport
VALIDATOR="$ROOT/tools/validate-security-install.sh"
ROOT_BUILDER="$ROOT/tools/openssl098-facade-roots.sh"
TMP=$(mktemp -d "${TMPDIR:-/tmp}/aquatransport-security-validation.XXXXXX")
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT HUP INT TERM

fail() { echo "FAIL: $*" >&2; exit 1; }
[ -f "$STAGE/aquatransport.dylib" ] || fail "missing staged loader"
[ -f "$STAGE/aquatransport_engine.dylib" ] || fail "missing staged engine"
SYSTEM_SECURITY=$("$VALIDATOR" "$STAGE" "$SYSTEM_SECURITY_CANONICAL" \
  "$SYSTEM_SECURITY_RECOVERY" "$SYSTEM_INSTALLED") ||
  fail "cannot select an exact host Security source"
[ -f "$SYSTEM_SECURITY" ] || fail "selected Security source is missing: $SYSTEM_SECURITY"

BASE="$TMP/base"
mkdir -p "$BASE/installed"
cp -p "$SYSTEM_SECURITY" "$BASE/Security.original"
"$ROOT/packaging/insert_dylib" --weak --all-yes --strip-codesig \
  /usr/share/aquatransport/aquatransport.dylib \
  "$BASE/Security.original" "$BASE/Security" >/dev/null
cp -p "$STAGE/aquatransport.dylib" "$BASE/installed/aquatransport.dylib"
cp -p "$STAGE/aquatransport_engine.dylib" "$BASE/installed/aquatransport_engine.dylib"

MARKER="$TMP/stock-probe-reached"
MARKER_CC="$TMP/marker-cc"
cat > "$MARKER_CC" <<'EOF'
#!/bin/bash
: > "$AQUATRANSPORT_TEST_PROBE_MARKER"
exit 91
EOF
chmod +x "$MARKER_CC"

assert_guard_rejects_before_probe() {
  local name=$1 fixture=$2 log="$TMP/$1.log"
  rm -f "$MARKER"
  if "$VALIDATOR" "$STAGE" "$fixture/Security" "$fixture/Security.original" \
      "$fixture/installed" >"$log" 2>&1 &&
      AQUATRANSPORT_TEST_PROBE_MARKER="$MARKER" "$MARKER_CC"; then
    fail "$name unexpectedly passed"
  fi
  [ ! -e "$MARKER" ] || fail "$name reached a stock-probe compiler before rejection"
  grep -q '^FAIL:' "$log" || { cat "$log" >&2; fail "$name lacked a fail-closed diagnostic"; }
  echo "PASS: $name rejected before stock probe"
}

make_case() {
  local name=$1
  cp -R "$BASE" "$TMP/$name"
}

make_case altered-recovery
printf X >> "$TMP/altered-recovery/Security.original"
assert_guard_rejects_before_probe altered-recovery "$TMP/altered-recovery"

make_case missing-engine
rm -f "$TMP/missing-engine/installed/aquatransport_engine.dylib"
assert_guard_rejects_before_probe patched-missing-engine "$TMP/missing-engine"

make_case mismatched-loader
printf X >> "$TMP/mismatched-loader/installed/aquatransport.dylib"
assert_guard_rejects_before_probe mismatched-installed-loader "$TMP/mismatched-loader"

make_case mismatched-engine
printf X >> "$TMP/mismatched-engine/installed/aquatransport_engine.dylib"
assert_guard_rejects_before_probe mismatched-installed-engine "$TMP/mismatched-engine"

make_case stale-original
cp -p "$TMP/stale-original/Security.original" "$TMP/stale-original/Security"
assert_guard_rejects_before_probe stale-unproven-original "$TMP/stale-original"

# Preserve the exact current-install path: trusted recovery plus byte-identical loader/engine.
[ -x "$VALIDATOR" ] || fail "missing validator: $VALIDATOR"
validated=$("$VALIDATOR" "$STAGE" "$BASE/Security" "$BASE/Security.original" "$BASE/installed")
[ "$validated" = "$BASE/Security.original" ] ||
  fail "validator returned unexpected recovery path: $validated"
rm -f "$MARKER"
set +e
AQUATRANSPORT_TEST_PROBE_MARKER="$MARKER" AQUATRANSPORT_CC="$MARKER_CC" \
  "$ROOT_BUILDER" "$TMP/roots-valid" >"$TMP/valid.log" 2>&1
valid_rc=$?
set -e
[ "$valid_rc" -eq 91 ] || { cat "$TMP/valid.log" >&2; fail "live exact install did not reach probe compiler"; }
[ -e "$MARKER" ] || fail "valid install was rejected before stock probe"
echo "PASS: exact current install reaches isolated stock probe"
