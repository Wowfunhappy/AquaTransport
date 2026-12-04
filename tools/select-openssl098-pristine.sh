#!/bin/bash
# Select an exact Apple libssl source for offline/fake-root work. A canonical image is trusted
# only when it is the manifest pristine image. A recovery image is trusted only when every file
# in the current managed install is exact, the delegate is the deterministic derivative of that
# recovery, and the managed state records every installed identity. The new staged facade is
# validated independently, so a legitimate upgrade need not match the already installed facade.
# This command never mutates any target path.

set -eu

fail() { echo "openssl098 pristine selector: $*" >&2; exit 1; }

[ "$#" -eq 11 ] || fail "usage: $0 MANIFEST MACHO-TOOL FACADE REWRITE-HELPER CANONICAL RECOVERY DELEGATE STATE PENDING PRODUCT-VERSION PRODUCT-BUILD"
MANIFEST=$1
MACHO_TOOL=$2
FACADE=$3
REWRITE_HELPER=$4
CANONICAL=$5
RECOVERY=$6
DELEGATE=$7
STATE=$8
PENDING=$9
PRODUCT_VERSION=${10}
PRODUCT_BUILD=${11}

require_absolute() {
  case "$1" in /*) ;; *) fail "$2 path is not absolute: $1" ;; esac
}
require_file() {
  require_absolute "$1" "$2"
  [ -f "$1" ] && [ ! -L "$1" ] || fail "$2 is not a regular file: $1"
}
optional_safe() {
  require_absolute "$1" "$2"
  [ ! -e "$1" ] || { [ -f "$1" ] && [ ! -L "$1" ]; } ||
    fail "$2 is not a safe regular file: $1"
}
sha256() { /usr/bin/shasum -a 256 "$1" | /usr/bin/awk '{print $1}'; }
mode_of() { /usr/bin/stat -f '%Lp' "$1"; }
uid_of() { /usr/bin/stat -f '%u' "$1"; }
gid_of() { /usr/bin/stat -f '%g' "$1"; }
state_value() {
  /usr/bin/awk -F= -v wanted="$2" '
    $1 == wanted { if (++count > 1) exit 2; print substr($0, length(wanted) + 2) }
    END { if (count != 1) exit 3 }
  ' "$1"
}

require_file "$MANIFEST" manifest
require_file "$MACHO_TOOL" Mach-O-tool
require_file "$FACADE" staged-facade
require_file "$REWRITE_HELPER" rewrite-helper
[ -x "$REWRITE_HELPER" ] || fail "rewrite helper is not executable: $REWRITE_HELPER"
require_file "$CANONICAL" canonical
optional_safe "$RECOVERY" recovery
optional_safe "$DELEGATE" delegate
optional_safe "$STATE" state
optional_safe "$PENDING" pending
[ ! -e "$PENDING" ] || fail "a cache-pending transaction cannot supply pristine test bytes"

record=$(/usr/bin/python "$MACHO_TOOL" record "$MANIFEST" \
  "$PRODUCT_VERSION" "$PRODUCT_BUILD") || fail "manifest does not support this product/build"
expected_sha=$(printf '%s\n' "$record" | /usr/bin/awk -F '\t' '{print $4}')
[ -n "$expected_sha" ] || fail "manifest record is malformed"
/usr/bin/python "$MACHO_TOOL" validate payload-facade "$MANIFEST" \
  "$PRODUCT_VERSION" "$PRODUCT_BUILD" "$FACADE" >/dev/null ||
  fail "new staged facade is invalid"

if /usr/bin/python "$MACHO_TOOL" validate pristine "$MANIFEST" \
    "$PRODUCT_VERSION" "$PRODUCT_BUILD" "$CANONICAL" >/dev/null 2>&1; then
  [ ! -e "$DELEGATE" ] || fail "pristine canonical has an unexpected managed delegate"
  [ ! -e "$STATE" ] || fail "pristine canonical has unexpected managed state"
  if [ -e "$RECOVERY" ]; then
    /usr/bin/python "$MACHO_TOOL" validate pristine "$MANIFEST" \
      "$PRODUCT_VERSION" "$PRODUCT_BUILD" "$RECOVERY" >/dev/null ||
      fail "recovery beside pristine canonical is not exact"
    [ "$(sha256 "$RECOVERY")" = "$expected_sha" ] ||
      fail "recovery beside pristine canonical has the wrong checksum"
  fi
  printf '%s\n' "$CANONICAL"
  exit 0
fi

require_file "$RECOVERY" recovery
require_file "$DELEGATE" delegate
require_file "$STATE" state
/usr/bin/python "$MACHO_TOOL" validate pristine "$MANIFEST" \
  "$PRODUCT_VERSION" "$PRODUCT_BUILD" "$RECOVERY" >/dev/null ||
  fail "managed recovery is not the exact manifest pristine image"
/usr/bin/python "$MACHO_TOOL" validate delegate "$MANIFEST" \
  "$PRODUCT_VERSION" "$PRODUCT_BUILD" "$DELEGATE" >/dev/null ||
  fail "managed delegate is not exact"
/usr/bin/python "$MACHO_TOOL" validate managed-facade "$MANIFEST" \
  "$PRODUCT_VERSION" "$PRODUCT_BUILD" "$CANONICAL" >/dev/null ||
  fail "managed canonical is not a valid facade"

/usr/bin/awk -F= '
  NF != 2 || $1 !~ /^(schema|product_version|product_build|pristine_sha256|facade_sha256|delegate_sha256|original_mode|original_uid|original_gid|canonical_mode|canonical_uid|canonical_gid|delegate_mode|delegate_uid|delegate_gid|state_mode|state_uid|state_gid)$/ || seen[$1]++ { bad=1 }
  END { count=0; for (key in seen) count++; exit bad || count != 18 }
' "$STATE" || fail "managed state syntax is invalid"
[ "$(state_value "$STATE" schema)" = openssl098-component-v2 ] ||
  fail "managed state schema is invalid"
[ "$(state_value "$STATE" product_version)" = "$PRODUCT_VERSION" ] &&
  [ "$(state_value "$STATE" product_build)" = "$PRODUCT_BUILD" ] ||
  fail "managed state targets another product/build"
[ "$(state_value "$STATE" pristine_sha256)" = "$expected_sha" ] ||
  fail "managed state has the wrong pristine checksum"
[ "$(state_value "$STATE" facade_sha256)" = "$(sha256 "$CANONICAL")" ] ||
  fail "managed state has the wrong facade checksum"
[ "$(state_value "$STATE" delegate_sha256)" = "$(sha256 "$DELEGATE")" ] ||
  fail "managed state has the wrong delegate checksum"

for role in original canonical delegate state; do
  case "$role" in
    original) path=$RECOVERY; expected_mode=755 ;;
    canonical) path=$CANONICAL; expected_mode=755 ;;
    delegate) path=$DELEGATE; expected_mode=755 ;;
    state) path=$STATE; expected_mode=644 ;;
  esac
  [ "$(state_value "$STATE" "${role}_mode")" = "$expected_mode" ] &&
    [ "$(state_value "$STATE" "${role}_mode")" = "$(mode_of "$path")" ] &&
    [ "$(state_value "$STATE" "${role}_uid")" = "$(uid_of "$path")" ] &&
    [ "$(state_value "$STATE" "${role}_gid")" = "$(gid_of "$path")" ] ||
    fail "managed $role metadata is not exact"
done

compare_dir=$(mktemp -d "${TMPDIR:-/tmp}/aquatransport-openssl098-selection.XXXXXX") ||
  fail "cannot allocate comparison directory"
cleanup() { rm -rf "$compare_dir"; }
trap cleanup EXIT HUP INT TERM
"$REWRITE_HELPER" "$RECOVERY" "$compare_dir/delegate" \
  /usr/lib/libssl.0.9.8.dylib /usr/lib/libssl.0.9.8.apple >/dev/null ||
  fail "cannot derive the expected managed delegate"
/usr/bin/cmp -s "$compare_dir/delegate" "$DELEGATE" ||
  fail "managed delegate is not the deterministic recovery derivative"

printf '%s\n' "$RECOVERY"
