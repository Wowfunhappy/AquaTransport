#!/bin/bash
# Classify Security.framework for stock probes. A patched image is accepted only when the
# recovery identity is source-anchored for this exact OS build and the installed loader/engine
# are byte-identical to the current stage. No installer state or recovery journal is trusted.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd -P)
INSERT_DYLIB="$ROOT/packaging/insert_dylib"
EXPECTED_LOADER=/usr/share/aquatransport/aquatransport.dylib

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

[ $# -eq 4 ] || fail "usage: $0 STAGE SECURITY RECOVERY INSTALLED-DIR"
STAGE=${1%/}
SECURITY=$2
RECOVERY=$3
INSTALLED=${4%/}
for path in "$STAGE" "$SECURITY" "$RECOVERY" "$INSTALLED"; do
  case "$path" in
    /*) ;;
    *) fail "validation path must be absolute: $path" ;;
  esac
done

[ -f "$SECURITY" ] && [ ! -L "$SECURITY" ] ||
  fail "Security image is missing or not a regular file: $SECURITY"

product_version=$(/usr/bin/sw_vers -productVersion)
product_build=$(/usr/bin/sw_vers -buildVersion)
case "$product_version/$product_build" in
  10.9.5/13F1911)
    # Exact pristine Security.framework measured for the only graduated host identity. Do not
    # infer other rows from version strings, CodeDirectory presence, or installer-owned state.
    expected_recovery_sha=d84b99af62c29eb27ede6ed111f799688fd44a22542cc34322ac122ab34341d3
    ;;
  *)
    fail "no trusted Security recovery identity for $product_version/$product_build"
    ;;
esac

# A clean host is trusted by exact source identity, never by the absence of a string. A recovery
# beside an apparently clean canonical is an incomplete/stale transaction, not evidence of
# cleanliness. Return the selected pristine path for both clean and managed hosts.
if ! LC_ALL=C /usr/bin/grep -q -a -F aquatransport.dylib "$SECURITY"; then
  [ ! -e "$RECOVERY" ] ||
    fail "Security recovery exists without a current AquaTransport patch: $RECOVERY"
  actual_security_sha=$(/usr/bin/shasum -a 256 "$SECURITY" | /usr/bin/awk '{print $1}')
  [ "$actual_security_sha" = "$expected_recovery_sha" ] ||
    fail "clean Security hash is untrusted for $product_version/$product_build: $actual_security_sha"
  echo "$SECURITY"
  exit 0
fi

LC_ALL=C /usr/bin/grep -q -a -F "$EXPECTED_LOADER" "$SECURITY" ||
  fail "Security has an unrecognized AquaTransport load command: $SECURITY"
[ -f "$RECOVERY" ] && [ ! -L "$RECOVERY" ] ||
  fail "patched Security has no regular recovery image: $RECOVERY"
[ -x "$INSERT_DYLIB" ] || fail "missing deterministic Security patch helper: $INSERT_DYLIB"

actual_recovery_sha=$(/usr/bin/shasum -a 256 "$RECOVERY" | /usr/bin/awk '{print $1}')
[ "$actual_recovery_sha" = "$expected_recovery_sha" ] ||
  fail "Security recovery hash is untrusted for $product_version/$product_build: $actual_recovery_sha"

stage_loader="$STAGE/aquatransport.dylib"
stage_engine="$STAGE/aquatransport_engine.dylib"
installed_loader="$INSTALLED/aquatransport.dylib"
installed_engine="$INSTALLED/aquatransport_engine.dylib"
for file in "$stage_loader" "$stage_engine" "$installed_loader" "$installed_engine"; do
  [ -f "$file" ] && [ ! -L "$file" ] ||
    fail "current-install identity is missing or not a regular file: $file"
done
/usr/bin/cmp -s "$stage_loader" "$installed_loader" ||
  fail "installed loader does not match the current staged build: $installed_loader"
/usr/bin/cmp -s "$stage_engine" "$installed_engine" ||
  fail "installed engine does not match the current staged build: $installed_engine"

expected_patch=$(mktemp "${TMPDIR:-/tmp}/aquatransport-security-patch.XXXXXX") ||
  fail "cannot allocate Security validation image"
cleanup() { rm -f "$expected_patch"; }
trap cleanup EXIT HUP INT TERM
if ! "$INSERT_DYLIB" --weak --all-yes --strip-codesig "$EXPECTED_LOADER" \
    "$RECOVERY" "$expected_patch" >/dev/null 2>&1; then
  fail "cannot derive the exact expected Security patch from trusted recovery"
fi
/usr/bin/cmp -s "$expected_patch" "$SECURITY" ||
  fail "installed Security is not the exact patch derived from trusted recovery"

echo "$RECOVERY"
