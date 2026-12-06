#!/bin/bash

set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
STAGE="$ROOT/build/stage/usr/share/aquatransport"
MANIFEST="$STAGE/openssl098-supported-builds.tsv"
MACHO_TOOL="$STAGE/openssl098-macho.py"
FACADE="$STAGE/libssl.0.9.8.facade-intel.dylib"
REWRITE_HELPER="$STAGE/aquatransport-macho-rewrite-id"
SELECTOR="$ROOT/tools/select-openssl098-pristine.sh"
SECURITY_SELECTOR="$ROOT/tools/validate-security-install.sh"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/aquatransport-pristine-selection.XXXXXX")"
TMP="$(cd "$TMP" && pwd -P)"
trap 'rm -rf "$TMP"' EXIT HUP INT TERM

fail() { echo "FAIL: $*" >&2; exit 1; }
sha() { /usr/bin/shasum -a 256 "$1" | /usr/bin/awk '{print $1}'; }
mode() { /usr/bin/stat -f '%Lp' "$1"; }
uid() { /usr/bin/stat -f '%u' "$1"; }
gid() { /usr/bin/stat -f '%g' "$1"; }

for file in "$MANIFEST" "$MACHO_TOOL" "$FACADE" "$REWRITE_HELPER"; do
  [ -f "$file" ] || fail "missing fresh staged artifact: $file"
done
[ -x "$REWRITE_HELPER" ] || fail "rewrite helper is not executable"
[ -x "$SECURITY_SELECTOR" ] || fail "Security selector is not executable"

product_version=$(/usr/bin/sw_vers -productVersion)
product_build=$(/usr/bin/sw_vers -buildVersion)
record=$(/usr/bin/python "$MACHO_TOOL" record "$MANIFEST" "$product_version" "$product_build") ||
  fail "host is not represented by the staged manifest"
expected_sha=$(printf '%s\n' "$record" | /usr/bin/awk -F '\t' '{print $4}')

# Bootstrap test bytes from an exact manifest identity without assuming that a recovery file
# exists. This test setup is deliberately independent of the selector under test.
system_canonical=/usr/lib/libssl.0.9.8.dylib
system_recovery=/usr/lib/libssl.0.9.8.dylib.original
if [ -f "$system_canonical" ] && [ "$(sha "$system_canonical")" = "$expected_sha" ]; then
  libssl_source=$system_canonical
elif [ -f "$system_recovery" ] && [ "$(sha "$system_recovery")" = "$expected_sha" ]; then
  libssl_source=$system_recovery
else
  fail "no exact manifest-matching Apple libssl is available for selection tests"
fi

run_selector() {
  "$SELECTOR" "$MANIFEST" "$MACHO_TOOL" "$FACADE" "$REWRITE_HELPER" \
    "$1" "$2" "$3" "$4" "$5" "$product_version" "$product_build"
}

if [ "${AQ_SELECTION_CASE:-all}" != security ]; then
  clean="$TMP/libssl-clean"
  mkdir -p "$clean"
  cp -p "$libssl_source" "$clean/libssl.0.9.8.dylib"
  selected=$(run_selector "$clean/libssl.0.9.8.dylib" \
    "$clean/libssl.0.9.8.dylib.original" "$clean/libssl.0.9.8.apple" \
    "$clean/openssl098-component.state" "$clean/.openssl098-cache-pending") ||
    fail "clean canonical libssl was not selected without a recovery file"
  [ "$selected" = "$clean/libssl.0.9.8.dylib" ] ||
    fail "clean libssl selector returned an unexpected source: $selected"

  managed="$TMP/libssl-managed"
  mkdir -p "$managed"
  cp -p "$libssl_source" "$managed/libssl.0.9.8.dylib.original"
  "$REWRITE_HELPER" "$managed/libssl.0.9.8.dylib.original" \
    "$managed/libssl.0.9.8.apple" /usr/lib/libssl.0.9.8.dylib \
    /usr/lib/libssl.0.9.8.apple
  /usr/bin/python "$MACHO_TOOL" compose "$MANIFEST" "$product_version" "$product_build" \
    "$managed/libssl.0.9.8.dylib.original" "$FACADE" \
    "$managed/libssl.0.9.8.dylib"
  chmod 0755 "$managed/libssl.0.9.8.dylib" "$managed/libssl.0.9.8.dylib.original" \
    "$managed/libssl.0.9.8.apple"
  managed_uid=$(uid "$managed/libssl.0.9.8.dylib")
  managed_gid=$(gid "$managed/libssl.0.9.8.dylib")
  {
    printf '%s\n' \
      'schema=openssl098-component-v2' "product_version=$product_version" \
      "product_build=$product_build" "pristine_sha256=$expected_sha" \
      "facade_sha256=$(sha "$managed/libssl.0.9.8.dylib")" \
      "delegate_sha256=$(sha "$managed/libssl.0.9.8.apple")" \
      "original_mode=$(mode "$managed/libssl.0.9.8.dylib.original")" \
      "original_uid=$(uid "$managed/libssl.0.9.8.dylib.original")" \
      "original_gid=$(gid "$managed/libssl.0.9.8.dylib.original")" \
      "canonical_mode=$(mode "$managed/libssl.0.9.8.dylib")" \
      "canonical_uid=$managed_uid" "canonical_gid=$managed_gid" \
      "delegate_mode=$(mode "$managed/libssl.0.9.8.apple")" \
      "delegate_uid=$(uid "$managed/libssl.0.9.8.apple")" \
      "delegate_gid=$(gid "$managed/libssl.0.9.8.apple")" \
      'state_mode=644' "state_uid=$managed_uid" "state_gid=$managed_gid"
  } > "$managed/openssl098-component.state"
  chmod 0644 "$managed/openssl098-component.state"
  selected=$(run_selector "$managed/libssl.0.9.8.dylib" \
    "$managed/libssl.0.9.8.dylib.original" "$managed/libssl.0.9.8.apple" \
    "$managed/openssl098-component.state" "$managed/.openssl098-cache-pending") ||
    fail "deterministic managed libssl recovery was not selected"
  [ "$selected" = "$managed/libssl.0.9.8.dylib.original" ] ||
    fail "managed libssl selector returned an unexpected source: $selected"

  unmanaged="$TMP/libssl-unmanaged"
  cp -R "$clean" "$unmanaged"
  cp -p "$libssl_source" "$unmanaged/libssl.0.9.8.dylib.original"
  printf x | /bin/dd of="$unmanaged/libssl.0.9.8.dylib" bs=1 seek=4096 \
    conv=notrunc 2>/dev/null
  if run_selector "$unmanaged/libssl.0.9.8.dylib" \
      "$unmanaged/libssl.0.9.8.dylib.original" "$unmanaged/libssl.0.9.8.apple" \
      "$unmanaged/openssl098-component.state" "$unmanaged/.openssl098-cache-pending" \
      >"$TMP/unmanaged.log" 2>&1; then
    fail "exact recovery was trusted without a recognized managed install"
  fi
  echo "PASS: libssl pristine selection accepts clean canonical and recognized managed recovery"
fi

if [ "${AQ_SELECTION_CASE:-all}" != libssl ]; then
  system_security=/System/Library/Frameworks/Security.framework/Versions/A/Security
  system_security_recovery="$system_security.original"
  security_sha=d84b99af62c29eb27ede6ed111f799688fd44a22542cc34322ac122ab34341d3
  if [ -f "$system_security" ] && [ "$(sha "$system_security")" = "$security_sha" ]; then
    security_source=$system_security
  elif [ -f "$system_security_recovery" ] && \
      [ "$(sha "$system_security_recovery")" = "$security_sha" ]; then
    security_source=$system_security_recovery
  else
    fail "no exact source-anchored Security image is available for selection tests"
  fi

  clean_security="$TMP/security-clean"
  mkdir -p "$clean_security/installed"
  cp -p "$security_source" "$clean_security/Security"
  selected=$("$SECURITY_SELECTOR" "$STAGE" "$clean_security/Security" \
    "$clean_security/Security.original" "$clean_security/installed") ||
    fail "clean canonical Security was not source-anchored"
  [ "$selected" = "$clean_security/Security" ] ||
    fail "clean Security selector returned an unexpected source: $selected"

  altered_security="$TMP/security-altered"
  cp -R "$clean_security" "$altered_security"
  printf X >> "$altered_security/Security"
  if "$SECURITY_SELECTOR" "$STAGE" "$altered_security/Security" \
      "$altered_security/Security.original" "$altered_security/installed" \
      >"$TMP/security-altered.log" 2>&1; then
    fail "Security trust was inferred from the absence of an AquaTransport string"
  fi

  managed_security="$TMP/security-managed"
  mkdir -p "$managed_security/installed"
  cp -p "$security_source" "$managed_security/Security.original"
  "$ROOT/packaging/insert_dylib" --weak --all-yes --strip-codesig \
    /usr/share/aquatransport/aquatransport.dylib \
    "$managed_security/Security.original" "$managed_security/Security" >/dev/null
  cp -p "$STAGE/aquatransport.dylib" "$managed_security/installed/aquatransport.dylib"
  cp -p "$STAGE/aquatransport_engine.dylib" \
    "$managed_security/installed/aquatransport_engine.dylib"
  selected=$("$SECURITY_SELECTOR" "$STAGE" "$managed_security/Security" \
    "$managed_security/Security.original" "$managed_security/installed") ||
    fail "recognized current Security install did not select its exact recovery"
  [ "$selected" = "$managed_security/Security.original" ] ||
    fail "managed Security selector returned an unexpected source: $selected"
  echo "PASS: Security pristine selection is source-anchored for clean and managed hosts"
fi
