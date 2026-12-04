#!/bin/bash

set -eu

CANONICAL_ID=/usr/lib/libssl.0.9.8.dylib
DELEGATE_ID=/usr/lib/libssl.0.9.8.apple
DEVELOPMENT_LOAD=/usr/share/aquatransport/aquatransport.dylib
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd -P)"

fail() { echo "openssl098 component: $*" >&2; exit 1; }
usage() {
  echo "usage: $0 preflight|install|restore --root ROOT --payload DIR --manifest FILE --cache-command PATH" >&2
  exit 2
}

[ "$#" -ge 1 ] || usage
ACTION="$1"
shift
case "$ACTION" in preflight|install|restore) ;; *) usage ;; esac
ROOT= PAYLOAD= MANIFEST= CACHE_COMMAND=
while [ "$#" -gt 0 ]; do
  [ "$#" -ge 2 ] || usage
  case "$1" in
    --root) [ -z "$ROOT" ] || usage; ROOT="$2" ;;
    --payload) [ -z "$PAYLOAD" ] || usage; PAYLOAD="$2" ;;
    --manifest) [ -z "$MANIFEST" ] || usage; MANIFEST="$2" ;;
    --cache-command) [ -z "$CACHE_COMMAND" ] || usage; CACHE_COMMAND="$2" ;;
    *) usage ;;
  esac
  shift 2
done
[ -n "$ROOT" ] && [ -n "$PAYLOAD" ] && [ -n "$MANIFEST" ] &&
  [ -n "$CACHE_COMMAND" ] || usage

validate_absolute_dir() {
  value="$1" label="$2"
  case "$value" in /*) ;; *) fail "$label must be an absolute path: $value" ;; esac
  [ -d "$value" ] && [ ! -L "$value" ] || fail "$label is not a real directory: $value"
  [ "$(cd "$value" && pwd -P)" = "$value" ] || fail "$label is not fully resolved: $value"
}

validate_absolute_file() {
  value="$1" label="$2"
  case "$value" in /*) ;; *) fail "$label must be an absolute path: $value" ;; esac
  [ -f "$value" ] && [ ! -L "$value" ] || fail "$label is not a regular file: $value"
  parent="$(dirname "$value")"
  [ "$(cd "$parent" && pwd -P)/$(basename "$value")" = "$value" ] ||
    fail "$label is not fully resolved: $value"
}

validate_absolute_dir "$ROOT" root
if [ "$ROOT" = / ]; then
  [ "$EUID" = 0 ] || fail "the production root requires effective UID 0"
fi
validate_absolute_dir "$PAYLOAD" payload
validate_absolute_file "$MANIFEST" manifest
validate_absolute_file "$CACHE_COMMAND" cache-command
[ -x "$CACHE_COMMAND" ] || fail "cache-command is not executable"
[ "$MANIFEST" = "$PAYLOAD/openssl098-supported-builds.tsv" ] ||
  fail "manifest must be the resolved staged manifest inside the payload"

FACADE_PAYLOAD="$PAYLOAD/libssl.0.9.8.facade-intel.dylib"
HELPER_PAYLOAD="$PAYLOAD/aquatransport-macho-rewrite-id"
MACHO_TOOL="$PAYLOAD/openssl098-macho.py"
validate_absolute_file "$MACHO_TOOL" Mach-O-tool

root_path() {
  if [ "$ROOT" = / ]; then printf '/%s\n' "$1"; else printf '%s/%s\n' "$ROOT" "$1"; fi
}

check_target_chain() {
  relative="$1" current="$ROOT" old_ifs=$IFS
  IFS=/
  set -- $relative
  IFS=$old_ifs
  for component in "$@"; do
    [ -n "$component" ] || continue
    if [ "$current" = / ]; then current="/$component"; else current="$current/$component"; fi
    [ ! -L "$current" ] || fail "target path contains a symlink: $current"
    [ -e "$current" ] || break
  done
}

for target in usr usr/lib usr/share usr/share/aquatransport \
  System System/Library System/Library/CoreServices \
  System/Library/CoreServices/SystemVersion.plist \
  usr/lib/libssl.0.9.8.dylib usr/lib/libssl.0.9.8.dylib.original \
  usr/lib/libssl.0.9.8.apple usr/share/aquatransport/openssl098-component.state \
  usr/share/aquatransport/.openssl098-cache-pending; do
  check_target_chain "$target"
done

LIBDIR="$(root_path usr/lib)"
AQDIR="$(root_path usr/share/aquatransport)"
SYSTEM_VERSION="$(root_path System/Library/CoreServices/SystemVersion.plist)"
CANONICAL="$LIBDIR/libssl.0.9.8.dylib"
ORIGINAL="$LIBDIR/libssl.0.9.8.dylib.original"
DELEGATE="$LIBDIR/libssl.0.9.8.apple"
STATE="$AQDIR/openssl098-component.state"
PENDING="$AQDIR/.openssl098-cache-pending"

[ -d "$LIBDIR" ] || fail "target lib directory is missing"
if [ -d "$AQDIR" ]; then
  AQ_DEVICE_PATH=$AQDIR
elif [ "$ACTION" = preflight ] && [ ! -e "$AQDIR" ] && [ -d "$(dirname "$AQDIR")" ]; then
  AQ_DEVICE_PATH=$(dirname "$AQDIR")
else
  fail "target state directory is missing"
fi
[ "$(/usr/bin/stat -f '%d' "$LIBDIR")" = "$(/usr/bin/stat -f '%d' "$AQ_DEVICE_PATH")" ] ||
  fail "libssl and AquaTransport state directories must share a filesystem"
[ -f "$SYSTEM_VERSION" ] || fail "target SystemVersion.plist is missing"
[ -f "$CANONICAL" ] && [ ! -L "$CANONICAL" ] || fail "canonical libssl is not a regular file"
for optional in "$ORIGINAL" "$DELEGATE" "$STATE" "$PENDING"; do
  [ ! -e "$optional" ] || { [ -f "$optional" ] && [ ! -L "$optional" ]; } ||
    fail "unsafe component path: $optional"
done

PRODUCT_VERSION="$(/usr/libexec/PlistBuddy -c 'Print :ProductVersion' "$SYSTEM_VERSION" 2>/dev/null)" ||
  fail "cannot read target product version"
PRODUCT_BUILD="$(/usr/libexec/PlistBuddy -c 'Print :ProductBuildVersion' "$SYSTEM_VERSION" 2>/dev/null)" ||
  fail "cannot read target product build"
SUPPORT_STATUS="$(/usr/bin/python "$MACHO_TOOL" support-status "$MANIFEST" \
  "$PRODUCT_VERSION" "$PRODUCT_BUILD")" || fail "manifest is malformed"
case "$SUPPORT_STATUS" in
  supported) ;;
  unsupported)
    if [ "$ACTION" = preflight ]; then
      echo unsupported
      exit 0
    fi
    fail "manifest does not support $PRODUCT_VERSION/$PRODUCT_BUILD"
    ;;
  *) fail "manifest returned an invalid support status" ;;
esac
validate_absolute_file "$FACADE_PAYLOAD" facade-payload
validate_absolute_file "$HELPER_PAYLOAD" rewrite-helper
[ -x "$HELPER_PAYLOAD" ] || fail "rewrite helper is not executable"
MANIFEST_RECORD="$(/usr/bin/python "$MACHO_TOOL" record "$MANIFEST" "$PRODUCT_VERSION" "$PRODUCT_BUILD")" ||
  fail "manifest is malformed or does not support $PRODUCT_VERSION/$PRODUCT_BUILD"
tab="$(printf '\t')"
IFS="$tab" read -r SCHEMA MANIFEST_VERSION MANIFEST_BUILD PRISTINE_SHA SLICE_SPECS \
  MANIFEST_ID COMPAT_VERSION CURRENT_VERSION DEPENDENCIES <<EOF
$MANIFEST_RECORD
EOF
[ "$SCHEMA" = openssl098-v2 ] || fail "internal manifest selection failure"

/usr/bin/python "$MACHO_TOOL" validate payload-facade "$MANIFEST" \
  "$PRODUCT_VERSION" "$PRODUCT_BUILD" "$FACADE_PAYLOAD" || fail "staged facade validation failed"
/usr/bin/python "$MACHO_TOOL" validate-helper "$HELPER_PAYLOAD" || fail "rewrite helper validation failed"

sha256() { /usr/bin/shasum -a 256 "$1" | /usr/bin/awk '{print $1}'; }
mode_of() { /usr/bin/stat -f '%Lp' "$1"; }
uid_of() { /usr/bin/stat -f '%u' "$1"; }
gid_of() { /usr/bin/stat -f '%g' "$1"; }
fsync_file() {
  /usr/bin/python -c 'import os,sys; f=open(sys.argv[1], "rb"); os.fsync(f.fileno()); f.close()' "$1"
}
barrier() {
  label="$1"
  /bin/sync
  if [ -n "${AQ_INSTALL_DURABILITY_LOG:-}" ] && [ "$ROOT" != / ]; then
    printf '%s\n' "$label" >> "$AQ_INSTALL_DURABILITY_LOG"
  fi
}
crash_if() {
  if [ "${AQ_INSTALL_CRASH_PHASE:-}" = "$1" ]; then /bin/kill -9 "$$"; fi
}
run_cache() { AQ_INSTALL_ROOT="$ROOT" "$CACHE_COMMAND"; }

if [ "$ROOT" = / ]; then
  FIXTURE_UID=0
  FIXTURE_GID=0
else
  FIXTURE_UID="$(uid_of "$ROOT")"
  FIXTURE_GID="$(gid_of "$ROOT")"
fi

identity() {
  path="$1"
  if [ -e "$path" ]; then
    printf 'present|%s|%s|%s|%s\n' "$(sha256 "$path")" "$(mode_of "$path")" \
      "$(uid_of "$path")" "$(gid_of "$path")"
  else
    printf 'absent|-|-|-|-\n'
  fi
}

identity_matches() {
  path="$1" expected="$2"
  [ "$(identity "$path")" = "$expected" ]
}

set_metadata() {
  path="$1" mode="$2" uid="$3" gid="$4"
  chmod "$mode" "$path"
  chown "$uid:$gid" "$path"
}

validate_production_metadata() {
  mode="$1" uid="$2" gid="$3" label="$4"
  case "$label" in
    pristine|original|canonical|delegate|journal-canonical|journal-delegate)
      expected_mode=755
      ;;
    state|pending|journal-state|journal-pending)
      expected_mode=644
      ;;
    *) fail "unknown managed metadata role $label" ;;
  esac
  [ "$mode" = "$expected_mode" ] ||
    fail "$label must have mode 0$expected_mode"
  [ "$uid" = "$FIXTURE_UID" ] && [ "$gid" = "$FIXTURE_GID" ] || {
    if [ "$ROOT" = / ]; then
      fail "$label must be owned by root:wheel"
    fi
    fail "$label must be owned by the fake-root fixture owner/group"
  }
}

record_value() {
  file="$1" key="$2"
  /usr/bin/awk -F= -v wanted="$key" '
    $1 == wanted { if (++count > 1) exit 2; print substr($0, length(wanted) + 2) }
    END { if (count != 1) exit 3 }
  ' "$file"
}

validate_state_syntax() {
  file="$1"
  [ -f "$file" ] || return 1
  /usr/bin/awk -F= '
    NF != 2 || $1 !~ /^(schema|product_version|product_build|pristine_sha256|facade_sha256|delegate_sha256|original_mode|original_uid|original_gid|canonical_mode|canonical_uid|canonical_gid|delegate_mode|delegate_uid|delegate_gid|state_mode|state_uid|state_gid)$/ || seen[$1]++ { bad=1 }
    END { count=0; for (key in seen) count++; exit bad || count != 18 }
  ' "$file"
}

validate_state_contents() {
  file="$1"
  validate_state_syntax "$file" || fail "managed state is malformed"
  [ "$(record_value "$file" schema)" = openssl098-component-v2 ] || fail "managed state schema is unknown"
  [ "$(record_value "$file" product_version)" = "$PRODUCT_VERSION" ] &&
    [ "$(record_value "$file" product_build)" = "$PRODUCT_BUILD" ] ||
    fail "managed state targets another OS build"
  [ "$(record_value "$file" pristine_sha256)" = "$PRISTINE_SHA" ] ||
    fail "managed state pristine checksum differs from manifest"
  for prefix in original canonical delegate state; do
    mode="$(record_value "$file" "${prefix}_mode")"
    uid="$(record_value "$file" "${prefix}_uid")"
    gid="$(record_value "$file" "${prefix}_gid")"
    validate_production_metadata "$mode" "$uid" "$gid" "$prefix"
  done
}

validate_managed_state() {
  validate_state_contents "$STATE"
  original_expected="present|$PRISTINE_SHA|$(record_value "$STATE" original_mode)|$(record_value "$STATE" original_uid)|$(record_value "$STATE" original_gid)"
  canonical_expected="present|$(record_value "$STATE" facade_sha256)|$(record_value "$STATE" canonical_mode)|$(record_value "$STATE" canonical_uid)|$(record_value "$STATE" canonical_gid)"
  delegate_expected="present|$(record_value "$STATE" delegate_sha256)|$(record_value "$STATE" delegate_mode)|$(record_value "$STATE" delegate_uid)|$(record_value "$STATE" delegate_gid)"
  state_expected="present|$(sha256 "$STATE")|$(record_value "$STATE" state_mode)|$(record_value "$STATE" state_uid)|$(record_value "$STATE" state_gid)"
  identity_matches "$ORIGINAL" "$original_expected" || fail "managed recovery identity changed"
  identity_matches "$CANONICAL" "$canonical_expected" || fail "managed facade identity changed"
  identity_matches "$DELEGATE" "$delegate_expected" || fail "managed delegate identity changed"
  identity_matches "$STATE" "$state_expected" || fail "managed state metadata changed"
  /usr/bin/python "$MACHO_TOOL" validate pristine "$MANIFEST" \
    "$PRODUCT_VERSION" "$PRODUCT_BUILD" "$ORIGINAL" || fail "managed recovery image metadata changed"
  /usr/bin/python "$MACHO_TOOL" validate delegate "$MANIFEST" \
    "$PRODUCT_VERSION" "$PRODUCT_BUILD" "$DELEGATE" || fail "managed delegate metadata changed"
  /usr/bin/python "$MACHO_TOOL" validate managed-facade "$MANIFEST" \
    "$PRODUCT_VERSION" "$PRODUCT_BUILD" "$CANONICAL" || fail "managed facade metadata changed"
}

validate_journal_syntax() {
  [ -f "$PENDING" ] || return 1
  /usr/bin/awk -F= '
    NF != 2 || $1 !~ /^(schema|phase|product_version|product_build|pristine_sha256|original_identity|start_kind|start_canonical|start_delegate|start_state|new_canonical|new_delegate|new_state|managed_uid|managed_gid|canonical_mode|delegate_mode|state_mode|pending_mode)$/ || seen[$1]++ { bad=1 }
    END { count=0; for (key in seen) count++; exit bad || count != 19 }
  ' "$PENDING"
}

validate_journal_identity() {
  value="$1" role="$2" presence="$3" expected_hash="$4"
  if [ "$value" = 'absent|-|-|-|-' ]; then
    [ "$presence" = optional ] || fail "cache-pending $role identity must be present"
    return
  fi
  parsed="$(printf '%s\n' "$value" | /usr/bin/awk -F'|' '
    NF == 5 && $1 == "present" && length($2) == 64 && $2 !~ /[^0-9a-f]/ &&
      $3 ~ /^[0-9]+$/ && $4 ~ /^[0-9]+$/ && $5 ~ /^[0-9]+$/ {
        print $2, $3, $4, $5
      }
  ')"
  [ -n "$parsed" ] || fail "cache-pending $role identity is malformed"
  set -- $parsed
  [ "$#" = 4 ] || fail "cache-pending $role identity is malformed"
  identity_hash="$1" identity_mode="$2" identity_uid="$3" identity_gid="$4"
  validate_production_metadata "$identity_mode" "$identity_uid" "$identity_gid" "$role"
  if [ "$expected_hash" != - ]; then
    [ "$identity_hash" = "$expected_hash" ] ||
      fail "cache-pending $role identity checksum differs from manifest"
  fi
}

journal_load() {
  validate_journal_syntax || fail "cache-pending journal is malformed"
  J_PHASE="$(record_value "$PENDING" phase)"
  J_PRISTINE="$(record_value "$PENDING" pristine_sha256)"
  J_ORIGINAL="$(record_value "$PENDING" original_identity)"
  J_START_KIND="$(record_value "$PENDING" start_kind)"
  J_START_C="$(record_value "$PENDING" start_canonical)"
  J_START_D="$(record_value "$PENDING" start_delegate)"
  J_START_S="$(record_value "$PENDING" start_state)"
  J_NEW_C="$(record_value "$PENDING" new_canonical)"
  J_NEW_D="$(record_value "$PENDING" new_delegate)"
  J_NEW_S="$(record_value "$PENDING" new_state)"
  J_UID="$(record_value "$PENDING" managed_uid)"
  J_GID="$(record_value "$PENDING" managed_gid)"
  J_CMODE="$(record_value "$PENDING" canonical_mode)"
  J_DMODE="$(record_value "$PENDING" delegate_mode)"
  J_SMODE="$(record_value "$PENDING" state_mode)"
  J_PMODE="$(record_value "$PENDING" pending_mode)"
  [ "$(record_value "$PENDING" schema)" = openssl098-pending-v2 ] || fail "cache-pending schema is unknown"
  [ "$(record_value "$PENDING" product_version)" = "$PRODUCT_VERSION" ] &&
    [ "$(record_value "$PENDING" product_build)" = "$PRODUCT_BUILD" ] ||
    fail "cache-pending journal targets another OS build"
  [ "$J_PRISTINE" = "$PRISTINE_SHA" ] || fail "cache-pending checksum differs from manifest"
  case "$J_PHASE" in install|restore|recovery) ;; *) fail "cache-pending phase is invalid" ;; esac
  case "$J_START_KIND" in pristine|development|managed) ;; *) fail "cache-pending start kind is invalid" ;; esac
  validate_production_metadata "$J_CMODE" "$J_UID" "$J_GID" journal-canonical
  validate_production_metadata "$J_DMODE" "$J_UID" "$J_GID" journal-delegate
  validate_production_metadata "$J_SMODE" "$J_UID" "$J_GID" journal-state
  validate_production_metadata "$J_PMODE" "$J_UID" "$J_GID" journal-pending
  validate_journal_identity "$J_ORIGINAL" original present "$PRISTINE_SHA"
  validate_journal_identity "$J_START_C" canonical present -
  validate_journal_identity "$J_START_D" delegate optional -
  validate_journal_identity "$J_START_S" state optional -
  validate_journal_identity "$J_NEW_C" canonical present -
  validate_journal_identity "$J_NEW_D" delegate optional -
  validate_journal_identity "$J_NEW_S" state optional -
  [ "$(mode_of "$PENDING")" = 644 ] &&
    [ "$(uid_of "$PENDING")" = "$FIXTURE_UID" ] &&
    [ "$(gid_of "$PENDING")" = "$FIXTURE_GID" ] ||
    fail "cache-pending journal metadata changed"
  identity_matches "$ORIGINAL" "$J_ORIGINAL" || fail "cache-pending recovery identity changed"
  /usr/bin/python "$MACHO_TOOL" validate pristine "$MANIFEST" \
    "$PRODUCT_VERSION" "$PRODUCT_BUILD" "$ORIGINAL" || fail "cache-pending recovery image is invalid"
}

tuple_matches() {
  wanted_c="$1" wanted_d="$2" wanted_s="$3"
  [ "$CURRENT_C" = "$wanted_c" ] && [ "$CURRENT_D" = "$wanted_d" ] &&
    [ "$CURRENT_S" = "$wanted_s" ]
}

journal_tuple_allowed() {
  CURRENT_C="$(identity "$CANONICAL")"
  CURRENT_D="$(identity "$DELEGATE")"
  CURRENT_S="$(identity "$STATE")"
  pristine_identity="present|$PRISTINE_SHA|755|$FIXTURE_UID|$FIXTURE_GID"
  if [ "$J_PHASE" = restore ]; then
    tuple_matches "$J_START_C" "$J_START_D" "$J_START_S" ||
      tuple_matches "$pristine_identity" "$J_START_D" "$J_START_S" ||
      tuple_matches "$pristine_identity" 'absent|-|-|-|-' "$J_START_S" ||
      tuple_matches "$pristine_identity" 'absent|-|-|-|-' 'absent|-|-|-|-'
    return
  fi
  tuple_matches "$J_START_C" "$J_START_D" "$J_START_S" ||
    tuple_matches "$J_START_C" "$J_NEW_D" "$J_START_S" ||
    tuple_matches "$J_NEW_C" "$J_NEW_D" "$J_START_S" ||
    tuple_matches "$J_NEW_C" "$J_NEW_D" "$J_NEW_S" ||
    { [ "$J_PHASE" = recovery ] && {
        tuple_matches "$pristine_identity" "$J_START_D" "$J_START_S" ||
        tuple_matches "$pristine_identity" "$J_NEW_D" "$J_START_S" ||
        tuple_matches "$pristine_identity" "$J_NEW_D" "$J_NEW_S" ||
        tuple_matches "$pristine_identity" 'absent|-|-|-|-' "$J_START_S" ||
        tuple_matches "$pristine_identity" 'absent|-|-|-|-' "$J_NEW_S" ||
        tuple_matches "$pristine_identity" 'absent|-|-|-|-' 'absent|-|-|-|-';
      }; }
}

journal_set_phase() {
  phase="$1" tmp="$AQDIR/.openssl098-cache-pending.phase.$$"
  /usr/bin/awk -F= -v phase="$phase" '$1 == "phase" { print "phase=" phase; next } { print }' \
    "$PENDING" > "$tmp"
  set_metadata "$tmp" 644 "$FIXTURE_UID" "$FIXTURE_GID"
  fsync_file "$tmp"
  mv -f "$tmp" "$PENDING"
  barrier journal-recovery
  J_PHASE="$phase"
}

recover_pending() {
  journal_load
  journal_tuple_allowed || fail "cache-pending files do not match an enumerated transaction state"
  journal_set_phase recovery
  crash_if recovery-journal
  recovery_tmp="$LIBDIR/.libssl.0.9.8.recovery.$$"
  cp -p "$ORIGINAL" "$recovery_tmp"
  set_metadata "$recovery_tmp" 755 "$FIXTURE_UID" "$FIXTURE_GID"
  fsync_file "$recovery_tmp"
  pristine_identity="present|$PRISTINE_SHA|755|$FIXTURE_UID|$FIXTURE_GID"
  if ! identity_matches "$CANONICAL" "$pristine_identity"; then
    mv -f "$recovery_tmp" "$CANONICAL"
  else
    rm -f "$recovery_tmp"
  fi
  barrier recovery-canonical
  crash_if recovery-canonical
  if ! run_cache; then
    echo "openssl098 component: shared-cache recovery remains pending" >&2
    return 1
  fi
  barrier recovery-cache
  crash_if recovery-cache
  rm -f "$DELEGATE"
  barrier recovery-delegate-cleanup
  crash_if recovery-delegate-cleanup
  rm -f "$STATE"
  barrier recovery-state-cleanup
  crash_if recovery-state-cleanup
  rm -f "$PENDING"
  barrier recovery-pending-removal
  crash_if recovery-pending-removal
  return 0
}

if [ -e "$PENDING" ]; then
  if [ "$ACTION" = preflight ]; then
    journal_load
    journal_tuple_allowed || fail "cache-pending files do not match an enumerated transaction state"
    echo supported
    exit 0
  fi
  recover_pending || exit 1
fi

SOURCE_PRISTINE= START_KIND=
canonical_sha="$(sha256 "$CANONICAL")"
if [ -e "$STATE" ]; then
  validate_managed_state
  SOURCE_PRISTINE="$ORIGINAL"
  START_KIND=managed
else
  [ ! -e "$DELEGATE" ] || fail "unmanaged delegate is an unsafe partial state"
  if [ "$canonical_sha" = "$PRISTINE_SHA" ]; then
    /usr/bin/python "$MACHO_TOOL" validate pristine "$MANIFEST" \
      "$PRODUCT_VERSION" "$PRODUCT_BUILD" "$CANONICAL" || fail "canonical pristine metadata differs"
    if [ -e "$ORIGINAL" ]; then
      [ "$(sha256 "$ORIGINAL")" = "$PRISTINE_SHA" ] || fail "recovery image checksum differs"
      /usr/bin/python "$MACHO_TOOL" validate pristine "$MANIFEST" \
        "$PRODUCT_VERSION" "$PRODUCT_BUILD" "$ORIGINAL" || fail "recovery image metadata differs"
    fi
    SOURCE_PRISTINE="$CANONICAL"
    START_KIND=pristine
  else
    [ -f "$ORIGINAL" ] || fail "unknown canonical replacement has no recovery image"
    [ "$(sha256 "$ORIGINAL")" = "$PRISTINE_SHA" ] || fail "recovery image checksum differs"
    /usr/bin/python "$MACHO_TOOL" validate pristine "$MANIFEST" \
      "$PRODUCT_VERSION" "$PRODUCT_BUILD" "$ORIGINAL" || fail "recovery image metadata differs"
    INSERT_DYLIB="$(cd "$SCRIPT_DIR/.." && pwd -P)/packaging/insert_dylib"
    validate_absolute_file "$INSERT_DYLIB" development-patch-helper
    [ -x "$INSERT_DYLIB" ] || fail "development patch helper is not executable"
    compare_dir="$(mktemp -d "${TMPDIR:-/tmp}/aquatransport-openssl098-compare.XXXXXX")"
    trap 'rm -rf "$compare_dir"' EXIT
    trap 'exit 129' HUP; trap 'exit 130' INT; trap 'exit 143' TERM
    "$INSERT_DYLIB" --weak --all-yes --strip-codesig "$DEVELOPMENT_LOAD" \
      "$ORIGINAL" "$compare_dir/expected" >/dev/null 2>&1 || fail "cannot derive development patch"
    cmp -s "$compare_dir/expected" "$CANONICAL" || fail "canonical is not the exact development patch"
    rm -rf "$compare_dir"
    trap - EXIT HUP INT TERM
    SOURCE_PRISTINE="$ORIGINAL"
    START_KIND=development
  fi
fi

MANAGED_UID="$FIXTURE_UID" MANAGED_GID="$FIXTURE_GID"
CANONICAL_MODE=755 DELEGATE_MODE=755 STATE_MODE=644 PENDING_MODE=644
validate_production_metadata "$(mode_of "$SOURCE_PRISTINE")" \
  "$(uid_of "$SOURCE_PRISTINE")" "$(gid_of "$SOURCE_PRISTINE")" pristine
if [ -e "$ORIGINAL" ]; then
  validate_production_metadata "$(mode_of "$ORIGINAL")" \
    "$(uid_of "$ORIGINAL")" "$(gid_of "$ORIGINAL")" original
fi
validate_production_metadata "$CANONICAL_MODE" "$MANAGED_UID" "$MANAGED_GID" canonical
validate_production_metadata "$DELEGATE_MODE" "$MANAGED_UID" "$MANAGED_GID" delegate
validate_production_metadata "$STATE_MODE" "$MANAGED_UID" "$MANAGED_GID" state
validate_production_metadata "$PENDING_MODE" "$MANAGED_UID" "$MANAGED_GID" pending
if [ "$ROOT" = / ]; then
  [ "$(mode_of "$CANONICAL")" = 755 ] && [ "$(uid_of "$CANONICAL")" = 0 ] &&
    [ "$(gid_of "$CANONICAL")" = 0 ] || fail "production canonical must be root:wheel mode 0755"
fi

if [ "$ACTION" = preflight ]; then
  echo supported
  exit 0
fi

publish_journal() {
  source_file="$1"
  set_metadata "$source_file" "$PENDING_MODE" "$MANAGED_UID" "$MANAGED_GID"
  fsync_file "$source_file"
  mv -f "$source_file" "$PENDING"
  barrier pending-publication
}

write_journal() {
  phase="$1" start_c="$2" start_d="$3" start_s="$4" new_c="$5" new_d="$6" new_s="$7" output="$8"
  original_identity="$(identity "$ORIGINAL")"
  ( umask 022
    printf '%s\n' \
      'schema=openssl098-pending-v2' "phase=$phase" \
      "product_version=$PRODUCT_VERSION" "product_build=$PRODUCT_BUILD" \
      "pristine_sha256=$PRISTINE_SHA" "original_identity=$original_identity" \
      "start_kind=$START_KIND" "start_canonical=$start_c" \
      "start_delegate=$start_d" "start_state=$start_s" \
      "new_canonical=$new_c" "new_delegate=$new_d" "new_state=$new_s" \
      "managed_uid=$MANAGED_UID" "managed_gid=$MANAGED_GID" \
      "canonical_mode=$CANONICAL_MODE" "delegate_mode=$DELEGATE_MODE" \
      "state_mode=$STATE_MODE" "pending_mode=$PENDING_MODE" > "$output"
  )
}

TXN="$(mktemp -d "$LIBDIR/.aquatransport-openssl098.XXXXXX")"
PENDING_ACTIVE=0
finish() {
  rc=$?
  trap - EXIT HUP INT TERM
  if [ "$rc" != 0 ] && [ "$PENDING_ACTIVE" = 1 ] && [ -f "$PENDING" ]; then
    recover_pending || echo "openssl098 component: rollback recovery remains pending" >&2
  fi
  rm -rf "$TXN"
  exit "$rc"
}
trap finish EXIT
trap 'exit 129' HUP; trap 'exit 130' INT; trap 'exit 143' TERM

if [ ! -e "$ORIGINAL" ]; then
  cp -p "$SOURCE_PRISTINE" "$TXN/original"
  set_metadata "$TXN/original" 755 "$MANAGED_UID" "$MANAGED_GID"
  fsync_file "$TXN/original"
  mv "$TXN/original" "$ORIGINAL"
  barrier original-publication
  crash_if original-publication
fi
[ "$(sha256 "$ORIGINAL")" = "$PRISTINE_SHA" ] || fail "recovery image changed before transaction"
/usr/bin/python "$MACHO_TOOL" validate pristine "$MANIFEST" \
  "$PRODUCT_VERSION" "$PRODUCT_BUILD" "$ORIGINAL" || fail "recovery image metadata changed"
if [ "$ROOT" = / ]; then
  [ "$(uid_of "$ORIGINAL")" = 0 ] && [ "$(gid_of "$ORIGINAL")" = 0 ] ||
    fail "production recovery image must be root:wheel"
fi
[ "$(mode_of "$ORIGINAL")" = 755 ] &&
  [ "$(uid_of "$ORIGINAL")" = "$MANAGED_UID" ] &&
  [ "$(gid_of "$ORIGINAL")" = "$MANAGED_GID" ] || fail "recovery image metadata is not exact"

START_C="$(identity "$CANONICAL")"
START_D="$(identity "$DELEGATE")"
START_S="$(identity "$STATE")"
ABSENT='absent|-|-|-|-'
PRISTINE_C="present|$PRISTINE_SHA|$CANONICAL_MODE|$MANAGED_UID|$MANAGED_GID"

if [ "$ACTION" = restore ]; then
  if [ "$START_KIND" = pristine ]; then
    trap - EXIT HUP INT TERM
    rm -rf "$TXN"
    echo "OpenSSL 0.9.8 facade is already restored. Reboot is recommended."
    exit 0
  fi
  write_journal restore "$START_C" "$START_D" "$START_S" \
    "$PRISTINE_C" "$ABSENT" "$ABSENT" "$TXN/pending"
  publish_journal "$TXN/pending"
  PENDING_ACTIVE=1
  crash_if restore-pending

  cp -p "$ORIGINAL" "$TXN/restore-canonical"
  set_metadata "$TXN/restore-canonical" "$CANONICAL_MODE" "$MANAGED_UID" "$MANAGED_GID"
  fsync_file "$TXN/restore-canonical"
  mv -f "$TXN/restore-canonical" "$CANONICAL"
  barrier restore-canonical
  crash_if restore-canonical
  run_cache
  barrier restore-cache
  crash_if restore-cache
  rm -f "$DELEGATE"
  barrier restore-delegate-cleanup
  crash_if restore-delegate-cleanup
  rm -f "$STATE"
  barrier restore-state-cleanup
  crash_if restore-cleanup
  rm -f "$PENDING"
  barrier restore-pending-removal
  PENDING_ACTIVE=0
  crash_if restore-pending-removal
  trap - EXIT HUP INT TERM
  rm -rf "$TXN"
  echo "Restored Apple's pristine OpenSSL 0.9.8 library. Reboot is recommended."
  exit 0
fi

FACADE_PAYLOAD_SHA="$(sha256 "$FACADE_PAYLOAD")"
HELPER_PAYLOAD_SHA="$(sha256 "$HELPER_PAYLOAD")"
MACHO_TOOL_SHA="$(sha256 "$MACHO_TOOL")"
MANIFEST_PAYLOAD_SHA="$(sha256 "$MANIFEST")"
mkdir "$TXN/payload"
cp "$FACADE_PAYLOAD" "$TXN/payload/libssl.0.9.8.facade-intel.dylib"
cp "$HELPER_PAYLOAD" "$TXN/payload/aquatransport-macho-rewrite-id"
cp "$MACHO_TOOL" "$TXN/payload/openssl098-macho.py"
cp "$MANIFEST" "$TXN/payload/openssl098-supported-builds.tsv"
chmod 755 "$TXN/payload/aquatransport-macho-rewrite-id" "$TXN/payload/openssl098-macho.py"
[ "$(sha256 "$TXN/payload/libssl.0.9.8.facade-intel.dylib")" = "$FACADE_PAYLOAD_SHA" ] &&
  [ "$(sha256 "$TXN/payload/aquatransport-macho-rewrite-id")" = "$HELPER_PAYLOAD_SHA" ] &&
  [ "$(sha256 "$TXN/payload/openssl098-macho.py")" = "$MACHO_TOOL_SHA" ] &&
  [ "$(sha256 "$TXN/payload/openssl098-supported-builds.tsv")" = "$MANIFEST_PAYLOAD_SHA" ] ||
  fail "staged payload changed while being snapshotted"
cp -p "$ORIGINAL" "$TXN/pristine"
[ "$(sha256 "$TXN/pristine")" = "$PRISTINE_SHA" ] || fail "pristine source changed while snapshotted"
/usr/bin/python "$TXN/payload/openssl098-macho.py" validate pristine \
  "$TXN/payload/openssl098-supported-builds.tsv" "$PRODUCT_VERSION" "$PRODUCT_BUILD" \
  "$TXN/pristine" || fail "pristine snapshot metadata changed"
if [ "${AQ_INSTALL_FAIL_PHASE:-}" = payload-copy ]; then fail "injected failure after payload-copy"; fi

"$TXN/payload/aquatransport-macho-rewrite-id" "$TXN/pristine" "$TXN/delegate" \
  "$CANONICAL_ID" "$DELEGATE_ID"
set_metadata "$TXN/delegate" "$DELEGATE_MODE" "$MANAGED_UID" "$MANAGED_GID"
/usr/bin/python "$TXN/payload/openssl098-macho.py" validate delegate \
  "$TXN/payload/openssl098-supported-builds.tsv" "$PRODUCT_VERSION" "$PRODUCT_BUILD" \
  "$TXN/delegate" || fail "derived delegate validation failed"
fsync_file "$TXN/delegate"
if [ "${AQ_INSTALL_FAIL_PHASE:-}" = delegate-creation ]; then fail "injected failure after delegate-creation"; fi

/usr/bin/python "$TXN/payload/openssl098-macho.py" compose \
  "$TXN/payload/openssl098-supported-builds.tsv" "$PRODUCT_VERSION" "$PRODUCT_BUILD" \
  "$TXN/pristine" "$TXN/payload/libssl.0.9.8.facade-intel.dylib" "$TXN/facade"
set_metadata "$TXN/facade" "$CANONICAL_MODE" "$MANAGED_UID" "$MANAGED_GID"
fsync_file "$TXN/facade"
if [ "${AQ_INSTALL_FAIL_PHASE:-}" = facade-staging ]; then fail "injected failure after facade-staging"; fi

( umask 022
  printf '%s\n' \
    'schema=openssl098-component-v2' "product_version=$PRODUCT_VERSION" \
    "product_build=$PRODUCT_BUILD" "pristine_sha256=$PRISTINE_SHA" \
    "facade_sha256=$(sha256 "$TXN/facade")" "delegate_sha256=$(sha256 "$TXN/delegate")" \
    "original_mode=$(mode_of "$ORIGINAL")" "original_uid=$(uid_of "$ORIGINAL")" \
    "original_gid=$(gid_of "$ORIGINAL")" "canonical_mode=$CANONICAL_MODE" \
    "canonical_uid=$MANAGED_UID" "canonical_gid=$MANAGED_GID" \
    "delegate_mode=$DELEGATE_MODE" "delegate_uid=$MANAGED_UID" \
    "delegate_gid=$MANAGED_GID" "state_mode=$STATE_MODE" \
    "state_uid=$MANAGED_UID" "state_gid=$MANAGED_GID" > "$TXN/state"
)
set_metadata "$TXN/state" "$STATE_MODE" "$MANAGED_UID" "$MANAGED_GID"
fsync_file "$TXN/state"
validate_state_contents "$TXN/state"

NEW_C="$(identity "$TXN/facade")"
NEW_D="$(identity "$TXN/delegate")"
NEW_S="$(identity "$TXN/state")"
write_journal install "$START_C" "$START_D" "$START_S" "$NEW_C" "$NEW_D" "$NEW_S" "$TXN/pending"
publish_journal "$TXN/pending"
PENDING_ACTIVE=1
crash_if pending-publication

mv -f "$TXN/delegate" "$DELEGATE"
barrier delegate-rename
crash_if delegate-rename
mv -f "$TXN/facade" "$CANONICAL"
barrier canonical-rename
if [ "${AQ_INSTALL_FAIL_PHASE:-}" = canonical-rename ]; then fail "injected failure after canonical-rename"; fi
crash_if canonical-rename
run_cache
barrier cache-success
if [ "${AQ_INSTALL_FAIL_PHASE:-}" = cache-command ]; then fail "injected failure after cache-command"; fi
crash_if cache-success
mv -f "$TXN/state" "$STATE"
barrier state-publication
crash_if state-publication
validate_managed_state
rm -f "$PENDING"
barrier pending-removal
PENDING_ACTIVE=0
crash_if pending-removal
trap - EXIT HUP INT TERM
rm -rf "$TXN"
echo "Installed the AquaTransport OpenSSL 0.9.8 facade. Reboot is recommended."
