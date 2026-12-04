#!/bin/bash

set -eu

REPO="$(cd "$(dirname "$0")/.." && pwd -P)"
INSTALLER="$REPO/tools/install-openssl098-component.sh"
STAGE="$REPO/build/stage/usr/share/aquatransport"
PRISTINE_OVERRIDE="${AQUATRANSPORT_PRISTINE_LIBSSL:-}"
SELECTOR="$REPO/tools/select-openssl098-pristine.sh"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/aquatransport-openssl098-install.XXXXXX")"
WORK="$(cd "$WORK" && pwd -P)"
ACTIVE_PIDS=""
cleanup() {
  for pid in $ACTIVE_PIDS; do
    /bin/kill "$pid" >/dev/null 2>&1 || true
    wait "$pid" >/dev/null 2>&1 || true
  done
  rm -rf "$WORK"
}
trap cleanup EXIT HUP INT TERM

fail() { echo "FAIL: $*" >&2; exit 1; }
sha() { /usr/bin/shasum -a 256 "$1" | /usr/bin/awk '{print $1}'; }

[ -x "$INSTALLER" ] || fail "component installer does not exist: $INSTALLER"
for file in libssl.0.9.8.facade-intel.dylib aquatransport-macho-rewrite-id \
  openssl098-macho.py \
  openssl098-supported-builds.tsv; do
  [ -f "$STAGE/$file" ] || fail "missing fresh staged artifact: $STAGE/$file"
done

PAYLOAD="$WORK/payload"
mkdir -p "$PAYLOAD"
cp "$STAGE/libssl.0.9.8.facade-intel.dylib" "$PAYLOAD/"
cp "$STAGE/aquatransport-macho-rewrite-id" "$PAYLOAD/"
cp "$STAGE/openssl098-macho.py" "$PAYLOAD/"
cp "$STAGE/openssl098-supported-builds.tsv" "$PAYLOAD/"
chmod 755 "$PAYLOAD/aquatransport-macho-rewrite-id"
MANIFEST="$PAYLOAD/openssl098-supported-builds.tsv"
first_schema=$(/usr/bin/awk -F '\t' '!/^#/ && NF { print $1; exit }' "$MANIFEST")
[ "$first_schema" = openssl098-v2 ] || fail "fresh staged manifest is not schema v2"
product_version=$(/usr/bin/sw_vers -productVersion)
product_build=$(/usr/bin/sw_vers -buildVersion)
if [ -n "$PRISTINE_OVERRIDE" ]; then
  PRISTINE=$("$SELECTOR" "$MANIFEST" "$PAYLOAD/openssl098-macho.py" \
    "$PAYLOAD/libssl.0.9.8.facade-intel.dylib" "$PAYLOAD/aquatransport-macho-rewrite-id" \
    "$PRISTINE_OVERRIDE" "$PRISTINE_OVERRIDE.aq-no-recovery" \
    "$PRISTINE_OVERRIDE.aq-no-delegate" "$PRISTINE_OVERRIDE.aq-no-state" \
    "$PRISTINE_OVERRIDE.aq-no-pending" "$product_version" "$product_build")
else
  PRISTINE=$("$SELECTOR" "$MANIFEST" "$PAYLOAD/openssl098-macho.py" \
    "$PAYLOAD/libssl.0.9.8.facade-intel.dylib" "$PAYLOAD/aquatransport-macho-rewrite-id" \
    /usr/lib/libssl.0.9.8.dylib /usr/lib/libssl.0.9.8.dylib.original \
    /usr/lib/libssl.0.9.8.apple /usr/share/aquatransport/openssl098-component.state \
    /usr/share/aquatransport/.openssl098-cache-pending "$product_version" "$product_build")
fi
[ -f "$PRISTINE" ] || fail "missing selected pristine Apple libssl fixture: $PRISTINE"
PRISTINE_SHA="$(sha "$PRISTINE")"

CACHE="$WORK/cache command"
cat > "$CACHE" <<'CACHE_EOF'
#!/bin/bash
[ "$#" = 0 ] || exit 91
[ -n "${AQ_INSTALL_ROOT:-}" ] || exit 92
[ -d "$AQ_INSTALL_ROOT" ] || exit 93
log="$AQ_INSTALL_ROOT/cache-invocations"
printf '%s\n' "$AQ_INSTALL_ROOT" >> "$log"
count=$(/usr/bin/wc -l < "$log" | /usr/bin/tr -d ' ')
if [ "${AQ_TEST_CACHE_FAIL:-}" = always ]; then
  exit 94
fi
if [ "${AQ_TEST_CACHE_FAIL:-}" = once ] && [ "$count" = 1 ]; then
  exit 95
fi
managed=0
if LC_ALL=C /usr/bin/grep -q -a -F /usr/lib/libssl.0.9.8.apple \
    "$AQ_INSTALL_ROOT/usr/lib/libssl.0.9.8.dylib"; then
  managed=1
fi
wrong=0
case "${AQ_TEST_CACHE_WRONG:-}" in
  always) wrong=1 ;;
  install-once) [ "$managed" = 1 ] && [ "$count" = 1 ] && wrong=1 ;;
  restore-once) [ "$managed" = 0 ] && [ "$count" = 1 ] && wrong=1 ;;
esac
if [ "$wrong" = 1 ]; then
  if [ "$managed" = 1 ]; then managed=0; else managed=1; fi
fi
for arch in x86_64 i386; do
  map="$AQ_INSTALL_ROOT/cache-map-$arch"
  printf '%s\n' /usr/lib/libssl.0.9.8.dylib > "$map"
  if [ "$managed" = 1 ]; then
    printf '%s\n' /usr/lib/libssl.0.9.8.apple >> "$map"
  fi
done
exit 0
CACHE_EOF
chmod 755 "$CACHE"

CACHE_VERIFIER="$WORK/cache verifier"
cat > "$CACHE_VERIFIER" <<'VERIFY_EOF'
#!/bin/bash
[ "$#" = 2 ] || exit 81
case "$1" in install|restore) ;; *) exit 82 ;; esac
case "$2" in x86_64|i386) ;; *) exit 83 ;; esac
[ -n "${AQ_INSTALL_ROOT:-}" ] || exit 84
[ "${AQ_INSTALL_CANONICAL:-}" = "$AQ_INSTALL_ROOT/usr/lib/libssl.0.9.8.dylib" ] || exit 85
[ "${AQ_INSTALL_DELEGATE:-}" = "$AQ_INSTALL_ROOT/usr/lib/libssl.0.9.8.apple" ] || exit 86
map="$AQ_INSTALL_ROOT/cache-map-$2"
[ -f "$map" ] || exit 87
printf '%s %s\n' "$1" "$2" >> "$AQ_INSTALL_ROOT/cache-verifications"
canonical_count=$(/usr/bin/awk '$0 == "/usr/lib/libssl.0.9.8.dylib" { count++ } END { print count + 0 }' "$map")
delegate_count=$(/usr/bin/awk '$0 == "/usr/lib/libssl.0.9.8.apple" { count++ } END { print count + 0 }' "$map")
[ "$canonical_count" = 1 ] || exit 88
if [ "$1" = install ]; then
  [ "$delegate_count" = 1 ] || exit 89
else
  [ "$delegate_count" = 0 ] || exit 90
fi
VERIFY_EOF
chmod 755 "$CACHE_VERIFIER"

make_root() {
  root="$1"
  mkdir -p "$root/usr/lib" "$root/usr/share/aquatransport" \
    "$root/System/Library/CoreServices"
  cp /System/Library/CoreServices/SystemVersion.plist \
    "$root/System/Library/CoreServices/SystemVersion.plist"
  cp -p "$PRISTINE" "$root/usr/lib/libssl.0.9.8.dylib"
}

run_component() {
  action="$1"
  root="$2"
  shift 2
  env "$@" "$INSTALLER" "$action" --root "$root" --payload "$PAYLOAD" \
    --manifest "$MANIFEST" --cache-command "$CACHE" --cache-verifier "$CACHE_VERIFIER"
}

# Start the installer directly from this shell so $! is the process that writes the lock owner,
# not a background subshell running the run_component function.
start_component_install() {
  root="$1"
  log="$2"
  shift 2
  env "$@" "$INSTALLER" install --root "$root" --payload "$PAYLOAD" \
    --manifest "$MANIFEST" --cache-command "$CACHE" --cache-verifier "$CACHE_VERIFIER" \
    >"$log" 2>&1 &
  STARTED_PID=$!
}

assert_pristine() {
  root="$1"
  [ "$(sha "$root/usr/lib/libssl.0.9.8.dylib")" = "$PRISTINE_SHA" ] ||
    fail "canonical libssl is not byte-identical pristine in $root"
}

assert_no_active_component() {
  root="$1"
  assert_pristine "$root"
  [ ! -e "$root/usr/lib/libssl.0.9.8.apple" ] ||
    fail "delegate remains after rollback in $root"
  [ ! -e "$root/usr/share/aquatransport/openssl098-component.state" ] ||
    fail "managed state remains after rollback in $root"
  [ ! -e "$root/usr/share/aquatransport/.openssl098-cache-pending" ] ||
    fail "cache-pending remains after successful rollback in $root"
}

assert_managed() {
  root="$1"
  [ -f "$root/usr/lib/libssl.0.9.8.apple" ] || fail "delegate missing in $root"
  [ -f "$root/usr/lib/libssl.0.9.8.dylib.original" ] || fail "recovery image missing in $root"
  [ -f "$root/usr/share/aquatransport/openssl098-component.state" ] ||
    fail "managed state missing in $root"
  [ ! -e "$root/usr/share/aquatransport/.openssl098-cache-pending" ] ||
    fail "cache-pending not cleared in $root"
  [ "$(sha "$root/usr/lib/libssl.0.9.8.dylib.original")" = "$PRISTINE_SHA" ] ||
    fail "recovery image changed in $root"
  [ "$(sha "$root/usr/lib/libssl.0.9.8.dylib")" != "$PRISTINE_SHA" ] ||
    fail "facade was not activated in $root"
  [ "$(/usr/bin/stat -f '%Lp' "$root/usr/lib/libssl.0.9.8.dylib")" = 755 ] ||
    fail "facade mode is not 0755 in $root"
  [ "$(/usr/bin/stat -f '%Lp' "$root/usr/lib/libssl.0.9.8.apple")" = 755 ] ||
    fail "delegate mode is not 0755 in $root"
  [ "$(/usr/bin/stat -f '%Lp' "$root/usr/lib/libssl.0.9.8.dylib.original")" = 755 ] ||
    fail "recovery image mode is not 0755 in $root"
  [ "$(/usr/bin/stat -f '%Lp' "$root/usr/share/aquatransport/openssl098-component.state")" = 644 ] ||
    fail "managed state mode is not 0644 in $root"
  /usr/bin/otool -D "$root/usr/lib/libssl.0.9.8.dylib" |
    /usr/bin/grep -Fxq /usr/lib/libssl.0.9.8.dylib || fail "facade ID is wrong in $root"
  /usr/bin/otool -D "$root/usr/lib/libssl.0.9.8.apple" |
    /usr/bin/grep -Fxq /usr/lib/libssl.0.9.8.apple || fail "delegate ID is wrong in $root"
  if /usr/bin/otool -l "$root/usr/lib/libssl.0.9.8.apple" |
      /usr/bin/grep -q LC_CODE_SIGNATURE; then
    fail "delegate retains LC_CODE_SIGNATURE in $root"
  fi
}

assert_cache_verified() {
  root="$1" action="$2"
  for arch in x86_64 i386; do
    /usr/bin/grep -Fxq "$action $arch" "$root/cache-verifications" ||
      fail "$action cache postcondition was not checked for $arch in $root"
  done
}

snapshot_root_details() {
  root="$1"
  (
    cd "$root"
    find . -type f \
      ! -path './usr/share/aquatransport/.openssl098-component.lock' \
      ! -path './usr/share/aquatransport/.openssl098-component.lock/*' \
      -print | LC_ALL=C sort | while IFS= read -r file; do
      /usr/bin/stat -f '%N %p %u %g %z' "$file"
      /usr/bin/shasum -a 256 "$file"
    done
  )
}

snapshot_root() {
  snapshot_root_details "$1" | /usr/bin/shasum -a 256 | /usr/bin/awk '{print $1}'
}

expect_rejected_unchanged() {
  label="$1"
  root="$2"
  before_details="$WORK/$label.before"
  after_details="$WORK/$label.after"
  snapshot_root_details "$root" > "$before_details"
  before=$(/usr/bin/shasum -a 256 "$before_details" | /usr/bin/awk '{print $1}')
  if run_component install "$root" > "$WORK/$label.log" 2>&1; then
    fail "$label was accepted"
  fi
  snapshot_root_details "$root" > "$after_details"
  after=$(/usr/bin/shasum -a 256 "$after_details" | /usr/bin/awk '{print $1}')
  if [ "$before" != "$after" ]; then
    /usr/bin/diff -u "$before_details" "$after_details" >&2 || true
    fail "$label mutated its rejected root"
  fi
}

rewrite_pending_identity() {
  root="$1" key="$2" mode="$3" uid="$4" gid="$5"
  pending="$root/usr/share/aquatransport/.openssl098-cache-pending"
  output="$WORK/rewrite-$key-$$"
  /usr/bin/awk -F= -v key="$key" -v mode="$mode" -v uid="$uid" -v gid="$gid" '
    $1 == key {
      count=split(substr($0, length(key) + 2), identity, "|")
      if (count != 5 || identity[1] != "present") exit 2
      print key "=present|" identity[2] "|" mode "|" uid "|" gid
      found=1
      next
    }
    { print }
    END { if (!found) exit 3 }
  ' "$pending" > "$output" || fail "cannot rewrite pending identity $key"
  mv "$output" "$pending"
  chmod 0644 "$pending"
}

wait_for_pause() {
  marker="$1" pid="$2" label="$3" attempts=0
  while [ ! -e "$marker" ]; do
    /bin/kill -0 "$pid" >/dev/null 2>&1 || {
      /bin/cat "$WORK/$label-owner.log" >&2 || true
      fail "$label owner exited before pausing"
    }
    attempts=$((attempts + 1))
    [ "$attempts" -lt 15 ] || fail "$label owner never published its pause marker"
    /bin/sleep 1
  done
}

run_paused_install() {
  root="$1" label="$2"
  ready="$WORK/$label.ready"
  release="$WORK/$label.release"
  start_component_install "$root" "$WORK/$label-owner.log" \
    AQ_INSTALL_TEST_PAUSE_PHASE=pending-publication \
    AQ_INSTALL_TEST_PAUSE_READY="$ready" AQ_INSTALL_TEST_PAUSE_RELEASE="$release"
  PAUSED_PID=$STARTED_PID
  ACTIVE_PIDS="$ACTIVE_PIDS $PAUSED_PID"
  wait_for_pause "$ready" "$PAUSED_PID" "$label"
  lock="$root/usr/share/aquatransport/.openssl098-component.lock"
  recorded_pid=$(/usr/bin/awk -F= '$1 == "pid" { print $2 }' "$lock")
  [ "$recorded_pid" = "$PAUSED_PID" ] ||
    fail "$label tracks wrapper pid $PAUSED_PID instead of lock owner $recorded_pid"
}

test_lock_live_owner_across_timezones() {
  root="$WORK/lock-live-owner-timezone"
  make_root "$root"
  ready="$WORK/lock-live-owner-timezone.ready"
  release="$WORK/lock-live-owner-timezone.release"
  start_component_install "$root" "$WORK/lock-live-owner-timezone-owner.log" \
    TZ=UTC LC_ALL=C \
    AQ_INSTALL_TEST_PAUSE_PHASE=pending-publication \
    AQ_INSTALL_TEST_PAUSE_READY="$ready" AQ_INSTALL_TEST_PAUSE_RELEASE="$release"
  owner_pid=$STARTED_PID
  ACTIVE_PIDS="$ACTIVE_PIDS $owner_pid"
  wait_for_pause "$ready" "$owner_pid" lock-live-owner-timezone
  before=$(snapshot_root "$root")
  if TZ=America/New_York LC_ALL=en_US.UTF-8 run_component install "$root" \
      >"$WORK/lock-live-owner-timezone-contender.log" 2>&1; then
    /bin/cat "$WORK/lock-live-owner-timezone-owner.log" >&2 || true
    /bin/cat "$WORK/lock-live-owner-timezone-contender.log" >&2 || true
    fail "different-timezone contender reclaimed a live owner"
  fi
  /usr/bin/grep -Fq 'component transaction is active' \
    "$WORK/lock-live-owner-timezone-contender.log" ||
    fail "different-timezone contender lacked an active-owner diagnostic"
  [ "$before" = "$(snapshot_root "$root")" ] ||
    fail "different-timezone contender mutated the live transaction"
  touch "$release"
  wait "$owner_pid" || fail "timezone lock owner did not finish"
  ACTIVE_PIDS=""
  assert_managed "$root"
  [ ! -e "$root/usr/share/aquatransport/.openssl098-component.lock" ] ||
    fail "timezone lock owner left its component lock"
}

test_lock_publication_is_complete() {
  root="$WORK/lock-publication-complete"
  make_root "$root"
  lock_ready="$WORK/lock-publication-complete.lock-ready"
  lock_release="$WORK/lock-publication-complete.lock-release"
  transaction_ready="$WORK/lock-publication-complete.ready"
  transaction_release="$WORK/lock-publication-complete.release"
  start_component_install "$root" "$WORK/lock-publication-complete-owner.log" \
    AQ_INSTALL_TEST_LOCK_PAUSE_PHASE=before-publication \
    AQ_INSTALL_TEST_LOCK_PAUSE_READY="$lock_ready" \
    AQ_INSTALL_TEST_LOCK_PAUSE_RELEASE="$lock_release" \
    AQ_INSTALL_TEST_PAUSE_PHASE=pending-publication \
    AQ_INSTALL_TEST_PAUSE_READY="$transaction_ready" \
    AQ_INSTALL_TEST_PAUSE_RELEASE="$transaction_release"
  PAUSED_PID=$STARTED_PID
  ACTIVE_PIDS="$ACTIVE_PIDS $PAUSED_PID"
  wait_for_pause "$lock_ready" "$PAUSED_PID" lock-publication-complete
  lock="$root/usr/share/aquatransport/.openssl098-component.lock"
  [ ! -e "$lock" ] ||
    fail "canonical lock appeared before its complete owner record was published"
  touch "$lock_release"
  wait_for_pause "$transaction_ready" "$PAUSED_PID" lock-publication-complete
  [ -f "$lock" ] && [ ! -L "$lock" ] ||
    fail "canonical lock was observable before its complete owner record"
  /usr/bin/awk -F= '
    NF != 2 || $1 !~ /^(schema|pid|boot_sha256)$/ || seen[$1]++ { bad=1 }
    END { count=0; for (key in seen) count++; exit bad || count != 3 }
  ' "$lock" || fail "canonical lock owner record was incomplete"
  [ "$(/usr/bin/awk -F= '$1 == "pid" { print $2 }' "$lock")" = "$PAUSED_PID" ] ||
    fail "canonical lock did not identify its live owner"
  touch "$transaction_release"
  wait "$PAUSED_PID" || fail "atomic-publication owner did not finish"
  ACTIVE_PIDS=""
  assert_managed "$root"
  [ ! -e "$lock" ] || fail "atomic-publication owner left its component lock"
}

test_lock_two_stale_reclaimers() {
  root="$WORK/lock-two-stale-reclaimers"
  make_root "$root"
  run_paused_install "$root" lock-two-stale-reclaimers-dead
  dead_pid="$PAUSED_PID"
  /bin/kill -9 "$dead_pid"
  wait "$dead_pid" >/dev/null 2>&1 || true
  ACTIVE_PIDS=""
  lock="$root/usr/share/aquatransport/.openssl098-component.lock"
  [ -e "$lock" ] || fail "SIGKILL did not leave a stale lock generation"

  stale_ready1="$WORK/lock-two-stale-reclaimers-1.stale-ready"
  stale_release1="$WORK/lock-two-stale-reclaimers-1.stale-release"
  ready1="$WORK/lock-two-stale-reclaimers-1.ready"
  release1="$WORK/lock-two-stale-reclaimers-1.release"
  guard_ready2="$WORK/lock-two-stale-reclaimers-2.guard-ready"
  stale_ready2="$WORK/lock-two-stale-reclaimers-2.stale-ready"
  stale_release2="$WORK/lock-two-stale-reclaimers-2.stale-release"
  start_component_install "$root" "$WORK/lock-two-stale-reclaimers-1-owner.log" \
    AQ_INSTALL_TEST_LOCK_PAUSE_PHASE=stale-observed \
    AQ_INSTALL_TEST_LOCK_PAUSE_READY="$stale_ready1" \
    AQ_INSTALL_TEST_LOCK_PAUSE_RELEASE="$stale_release1" \
    AQ_INSTALL_TEST_PAUSE_PHASE=pending-publication \
    AQ_INSTALL_TEST_PAUSE_READY="$ready1" AQ_INSTALL_TEST_PAUSE_RELEASE="$release1"
  pid1=$STARTED_PID
  ACTIVE_PIDS="$pid1"
  wait_for_pause "$stale_ready1" "$pid1" lock-two-stale-reclaimers-1

  start_component_install "$root" "$WORK/lock-two-stale-reclaimers-2-owner.log" \
    AQ_INSTALL_TEST_LOCK_CONTENDED_READY="$guard_ready2" \
    AQ_INSTALL_TEST_LOCK_PAUSE_PHASE=stale-observed \
    AQ_INSTALL_TEST_LOCK_PAUSE_READY="$stale_ready2" \
    AQ_INSTALL_TEST_LOCK_PAUSE_RELEASE="$stale_release2" \
    AQ_INSTALL_TEST_PAUSE_PHASE=pending-publication \
    AQ_INSTALL_TEST_PAUSE_READY="$WORK/lock-two-stale-reclaimers-2.ready" \
    AQ_INSTALL_TEST_PAUSE_RELEASE="$WORK/lock-two-stale-reclaimers-2.release"
  pid2=$STARTED_PID
  ACTIVE_PIDS="$pid1 $pid2"

  wait_for_pause "$guard_ready2" "$pid2" lock-two-stale-reclaimers-2
  [ ! -e "$stale_ready2" ] ||
    fail "second stale-lock reclaimer inspected the generation while the first held the guard"

  touch "$stale_release1"
  wait_for_pause "$ready1" "$pid1" lock-two-stale-reclaimers-1
  if wait "$pid2"; then
    fail "losing stale-lock reclaimer unexpectedly completed a transaction"
  fi
  /usr/bin/grep -Fq 'component transaction is active' \
    "$WORK/lock-two-stale-reclaimers-2-owner.log" ||
    fail "losing stale-lock reclaimer lacked an active-owner diagnostic"
  /bin/kill -0 "$pid1" 2>/dev/null ||
    fail "losing stale-lock reclaimer removed the successor owner"
  touch "$release1"
  wait "$pid1" || fail "winning stale-lock reclaimer did not finish"
  ACTIVE_PIDS=""
  assert_managed "$root"
  [ ! -e "$lock" ] || fail "stale-lock reclaimer left its component lock"
}

test_lock_live_owner_without_ps_details() {
  root="$WORK/lock-live-owner-no-ps"
  make_root "$root"
  run_paused_install "$root" lock-live-owner-no-ps
  before=$(snapshot_root "$root")
  profile="$WORK/lock-live-owner-no-ps.sb"
  cat > "$profile" <<'SB_EOF'
(version 1)
(allow default)
(deny process-exec (literal "/bin/ps"))
SB_EOF
  if /usr/bin/sandbox-exec -f "$profile" "$INSTALLER" install \
      --root "$root" --payload "$PAYLOAD" --manifest "$MANIFEST" \
      --cache-command "$CACHE" --cache-verifier "$CACHE_VERIFIER" \
      >"$WORK/lock-live-owner-no-ps-contender.log" 2>&1; then
    fail "no-ps contender reclaimed a live owner"
  fi
  /usr/bin/grep -Fq 'component transaction is active' \
    "$WORK/lock-live-owner-no-ps-contender.log" || {
    /bin/cat "$WORK/lock-live-owner-no-ps-contender.log" >&2 || true
    fail "no-ps contender lacked an active-owner diagnostic"
  }
  [ "$before" = "$(snapshot_root "$root")" ] ||
    fail "no-ps contender mutated the live transaction"
  touch "$WORK/lock-live-owner-no-ps.release"
  wait "$PAUSED_PID" || fail "no-ps lock owner did not finish"
  ACTIVE_PIDS=""
  assert_managed "$root"
}

test_lock_delayed_release_preserves_successor() {
  root="$WORK/lock-delayed-release"
  make_root "$root"
  ready1="$WORK/lock-delayed-release-1.ready"
  release1="$WORK/lock-delayed-release-1.release"
  start_component_install "$root" "$WORK/lock-delayed-release-1-owner.log" \
    AQ_INSTALL_TEST_PAUSE_PHASE=lock-acquired \
    AQ_INSTALL_TEST_PAUSE_READY="$ready1" AQ_INSTALL_TEST_PAUSE_RELEASE="$release1"
  pid1=$STARTED_PID
  ACTIVE_PIDS="$pid1"
  wait_for_pause "$ready1" "$pid1" lock-delayed-release-1

  lock="$root/usr/share/aquatransport/.openssl098-component.lock"
  altered="$WORK/lock-delayed-release-altered"
  /usr/bin/awk -F= '
    $1 == "boot_sha256" { print "boot_sha256=0000000000000000000000000000000000000000000000000000000000000000"; next }
    { print }
  ' "$lock" > "$altered"
  chmod 0644 "$altered"
  chown "$(/usr/bin/stat -f '%u:%g' "$root")" "$altered"
  mv "$altered" "$lock"

  ready2="$WORK/lock-delayed-release-2.ready"
  release2="$WORK/lock-delayed-release-2.release"
  start_component_install "$root" "$WORK/lock-delayed-release-2-owner.log" \
    AQ_INSTALL_TEST_PAUSE_PHASE=lock-acquired \
    AQ_INSTALL_TEST_PAUSE_READY="$ready2" AQ_INSTALL_TEST_PAUSE_RELEASE="$release2"
  pid2=$STARTED_PID
  ACTIVE_PIDS="$pid1 $pid2"
  wait_for_pause "$ready2" "$pid2" lock-delayed-release-2

  touch "$release1"
  if wait "$pid1"; then
    fail "superseded owner unexpectedly released another generation"
  fi
  /usr/bin/grep -Fq 'refusing to remove a component lock whose owner changed' \
    "$WORK/lock-delayed-release-1-owner.log" || {
    /bin/cat "$WORK/lock-delayed-release-1-owner.log" >&2 || true
    fail "superseded owner lacked an owner-change diagnostic"
  }
  /bin/kill -0 "$pid2" 2>/dev/null ||
    fail "superseded owner removed the successor process"
  [ -f "$lock" ] || fail "superseded owner removed the successor lock"

  touch "$release2"
  wait "$pid2" || fail "successor owner did not finish after delayed release"
  ACTIVE_PIDS=""
  assert_managed "$root"
  [ ! -e "$lock" ] || fail "successor owner left its component lock"
}

case "${AQ_TEST_LOCK_FOLLOWUP_CASE:-}" in
  timezone)
    test_lock_live_owner_across_timezones
    echo "PASS: live component owner cannot be reclaimed across timezone changes"
    exit 0
    ;;
  publication)
    test_lock_publication_is_complete
    echo "PASS: canonical component lock publication is atomic and complete"
    exit 0
    ;;
  reclaimers)
    test_lock_two_stale_reclaimers
    echo "PASS: two stale-lock reclaimers preserve one successor owner"
    exit 0
    ;;
  no-ps)
    test_lock_live_owner_without_ps_details
    echo "PASS: unavailable ps detail cannot make a live owner reclaimable"
    exit 0
    ;;
  delayed-release)
    test_lock_delayed_release_preserves_successor
    echo "PASS: delayed old-owner release cannot remove a successor generation"
    exit 0
    ;;
esac

# A zero cache-command status is not success when the action-specific maps are wrong. Install
# must roll back through the journal; restore must not delete delegate/state until its pristine
# mapping is verified; and a wrong recovery map must leave the journal for a later invocation.
root="$WORK/cache-wrong-install"
make_root "$root"
if run_component install "$root" AQ_TEST_CACHE_WRONG=install-once \
    >"$WORK/cache-wrong-install.log" 2>&1; then
  fail "successful-but-wrong install cache unexpectedly committed the component"
fi
assert_no_active_component "$root"
assert_cache_verified "$root" install
assert_cache_verified "$root" restore

root="$WORK/cache-wrong-restore"
make_root "$root"
run_component install "$root" >"$WORK/cache-wrong-restore-setup.log"
rm -f "$root/cache-invocations" "$root/cache-map-x86_64" "$root/cache-map-i386" \
  "$root/cache-verifications"
if run_component restore "$root" AQ_TEST_CACHE_WRONG=restore-once \
    >"$WORK/cache-wrong-restore.log" 2>&1; then
  fail "successful-but-wrong restore cache unexpectedly removed managed state"
fi
assert_no_active_component "$root"
assert_cache_verified "$root" restore

root="$WORK/cache-wrong-recovery"
make_root "$root"
if run_component install "$root" AQ_TEST_CACHE_WRONG=always \
    >"$WORK/cache-wrong-recovery.log" 2>&1; then
  fail "permanently wrong cache unexpectedly installed the component"
fi
assert_pristine "$root"
[ -f "$root/usr/share/aquatransport/.openssl098-cache-pending" ] ||
  fail "wrong recovery mapping did not retain the durable journal"
assert_cache_verified "$root" install
assert_cache_verified "$root" restore
run_component install "$root" >"$WORK/cache-wrong-recovery-final.log"
assert_managed "$root"
echo "PASS: action-specific cache mismatches roll back or retain their recovery journal"

if [ "${AQ_TEST_FOCUSED_CACHE_ONLY:-}" = 1 ]; then
  exit 0
fi

# A live transaction owns the canonical/journal tuple until final cleanup. Neither a second
# install nor restore may inspect/recover its pending journal or interleave a cache operation.
root="$WORK/concurrent-install-install"
make_root "$root"
run_paused_install "$root" concurrent-install-install
before=$(snapshot_root "$root")
if run_component install "$root" >"$WORK/concurrent-install-install-second.log" 2>&1; then
  fail "concurrent install/install second owner unexpectedly succeeded"
fi
/usr/bin/grep -Fq 'component transaction is active' \
  "$WORK/concurrent-install-install-second.log" ||
  fail "concurrent install/install lacked an active-owner diagnostic"
[ "$before" = "$(snapshot_root "$root")" ] ||
  fail "concurrent install/install interleaved target writes"
[ ! -e "$root/cache-invocations" ] ||
  fail "concurrent install/install interleaved a cache operation"
touch "$WORK/concurrent-install-install.release"
wait "$PAUSED_PID" || fail "first concurrent install did not complete"
ACTIVE_PIDS=""
assert_managed "$root"
[ ! -e "$root/usr/share/aquatransport/.openssl098-component.lock" ] ||
  fail "install/install owner left its component lock"

root="$WORK/concurrent-install-restore"
cp -R "$WORK/concurrent-install-install" "$root"
run_paused_install "$root" concurrent-install-restore
before=$(snapshot_root "$root")
if run_component restore "$root" >"$WORK/concurrent-install-restore-second.log" 2>&1; then
  fail "concurrent install/restore second owner unexpectedly succeeded"
fi
/usr/bin/grep -Fq 'component transaction is active' \
  "$WORK/concurrent-install-restore-second.log" ||
  fail "concurrent install/restore lacked an active-owner diagnostic"
[ "$before" = "$(snapshot_root "$root")" ] ||
  fail "concurrent install/restore interleaved target writes"
touch "$WORK/concurrent-install-restore.release"
wait "$PAUSED_PID" || fail "first install in install/restore control did not complete"
ACTIVE_PIDS=""
assert_managed "$root"

# SIGKILL leaves the atomic owner record behind. Its PID/boot identity is stale, so the next
# invocation must reclaim it before journal recovery and converge without manual cleanup.
root="$WORK/stale-owner"
make_root "$root"
run_paused_install "$root" stale-owner
/bin/kill -9 "$PAUSED_PID"
wait "$PAUSED_PID" >/dev/null 2>&1 || true
ACTIVE_PIDS=""
[ -f "$root/usr/share/aquatransport/.openssl098-component.lock" ] ||
  fail "SIGKILL did not leave the crash-safe owner lock"
run_component install "$root" >"$WORK/stale-owner-recovery.log"
assert_managed "$root"
[ ! -e "$root/usr/share/aquatransport/.openssl098-component.lock" ] ||
  fail "stale owner lock was not removed after recovery"
echo "PASS: component lock serializes install/install and install/restore and reclaims stale owners"

if [ "${AQ_TEST_FOCUSED_CONCURRENCY_ONLY:-}" = 1 ]; then
  exit 0
fi

# Supported pristine install and explicit restoration preserve the signed source byte-for-byte.
root="$WORK/pristine"
make_root "$root"
run_component install "$root" > "$WORK/pristine-install.log"
assert_managed "$root"
run_component restore "$root" > "$WORK/pristine-restore.log"
assert_no_active_component "$root"
[ "$(sha "$root/usr/lib/libssl.0.9.8.dylib.original")" = "$PRISTINE_SHA" ] ||
  fail "restore damaged the recovery image"
/usr/bin/grep -qi reboot "$WORK/pristine-restore.log" ||
  fail "restore did not recommend a reboot"

# The production transaction has no developer-tool dependency. Deny both PATH lookups and direct
# filesystem/exec access to the usual lipo/otool/nm/dwarfdump locations during install and restore.
mkdir "$WORK/no-xcode-bin"
for tool in lipo otool nm dwarfdump; do
  cat > "$WORK/no-xcode-bin/$tool" <<'TOOL_EOF'
#!/bin/sh
exit 97
TOOL_EOF
  chmod 755 "$WORK/no-xcode-bin/$tool"
done
cat > "$WORK/no-xcode.sb" <<'SB_EOF'
(version 1)
(allow default)
(deny file-read* process-exec
  (literal "/usr/bin/lipo")
  (literal "/usr/bin/otool")
  (literal "/usr/bin/nm")
  (literal "/usr/bin/dwarfdump")
  (literal "/Library/Developer/CommandLineTools/usr/bin/lipo")
  (literal "/Library/Developer/CommandLineTools/usr/bin/otool")
  (literal "/Library/Developer/CommandLineTools/usr/bin/nm")
  (literal "/Library/Developer/CommandLineTools/usr/bin/dwarfdump"))
SB_EOF
root="$WORK/no-xcode-root"
make_root "$root"
PATH="$WORK/no-xcode-bin:/usr/bin:/bin:/usr/sbin:/sbin" /usr/bin/sandbox-exec \
  -f "$WORK/no-xcode.sb" /usr/bin/env PATH="$WORK/no-xcode-bin:/usr/bin:/bin:/usr/sbin:/sbin" \
  "$INSTALLER" install --root "$root" --payload "$PAYLOAD" --manifest "$MANIFEST" \
  --cache-command "$CACHE" --cache-verifier "$CACHE_VERIFIER" > "$WORK/no-xcode-install.log"
assert_managed "$root"
PATH="$WORK/no-xcode-bin:/usr/bin:/bin:/usr/sbin:/sbin" /usr/bin/sandbox-exec \
  -f "$WORK/no-xcode.sb" /usr/bin/env PATH="$WORK/no-xcode-bin:/usr/bin:/bin:/usr/sbin:/sbin" \
  "$INSTALLER" restore --root "$root" --payload "$PAYLOAD" --manifest "$MANIFEST" \
  --cache-command "$CACHE" --cache-verifier "$CACHE_VERIFIER" > "$WORK/no-xcode-restore.log"
assert_no_active_component "$root"

# Migrate only the exact deterministic development load-command patch with its verified original.
root="$WORK/development-patch"
make_root "$root"
mv "$root/usr/lib/libssl.0.9.8.dylib" \
  "$root/usr/lib/libssl.0.9.8.dylib.original"
"$REPO/packaging/insert_dylib" --weak --all-yes --strip-codesig \
  /usr/share/aquatransport/aquatransport.dylib \
  "$root/usr/lib/libssl.0.9.8.dylib.original" \
  "$root/usr/lib/libssl.0.9.8.dylib" >/dev/null
run_component install "$root" > "$WORK/development-patch.log"
assert_managed "$root"

root="$WORK/development-patch-restore"
make_root "$root"
mv "$root/usr/lib/libssl.0.9.8.dylib" \
  "$root/usr/lib/libssl.0.9.8.dylib.original"
"$REPO/packaging/insert_dylib" --weak --all-yes --strip-codesig \
  /usr/share/aquatransport/aquatransport.dylib \
  "$root/usr/lib/libssl.0.9.8.dylib.original" \
  "$root/usr/lib/libssl.0.9.8.dylib" >/dev/null
run_component restore "$root" > "$WORK/development-patch-restore.log"
assert_no_active_component "$root"

# Intel facade slices replace Intel Apple slices, while any additional Apple slice stays exact.
ppc_payload="$WORK/ppc-payload"
cp -R "$PAYLOAD" "$ppc_payload"
/usr/bin/lipo -thin i386 "$PRISTINE" -output "$WORK/pristine-ppc"
/usr/bin/python -c 'import sys; p=sys.argv[1]; f=open(p,"r+b"); f.seek(4); f.write("\x12\x00\x00\x00"); f.close()' \
  "$WORK/pristine-ppc"
/usr/bin/lipo -create "$PRISTINE" -arch ppc "$WORK/pristine-ppc" \
  -output "$WORK/pristine-intel-ppc"
ppc_sha="$(sha "$WORK/pristine-intel-ppc")"
ppc_slice='ppc603|18|3|F92BD361-2640-359E-A2EB-AB84B78CA1AD|present|1376|290720|6672'
/usr/bin/awk -F '\t' -v OFS='\t' -v hash="$ppc_sha" \
  -v ppc="$ppc_slice" '!/^#/ && NF { $4=hash; $5=$5 ";" ppc } { print }' "$MANIFEST" > \
  "$ppc_payload/openssl098-supported-builds.tsv"
root="$WORK/additional-apple-slice"
make_root "$root"
cp "$WORK/pristine-intel-ppc" "$root/usr/lib/libssl.0.9.8.dylib"
"$INSTALLER" install --root "$root" --payload "$ppc_payload" \
  --manifest "$ppc_payload/openssl098-supported-builds.tsv" --cache-command "$CACHE" \
  --cache-verifier "$CACHE_VERIFIER" > "$WORK/additional-apple-slice.log"
/usr/bin/lipo -thin ppc603 "$root/usr/lib/libssl.0.9.8.dylib.original" \
  -output "$WORK/original-ppc-after"
/usr/bin/lipo -thin ppc603 "$root/usr/lib/libssl.0.9.8.dylib" \
  -output "$WORK/canonical-ppc-after"
cmp "$WORK/original-ppc-after" "$WORK/canonical-ppc-after" ||
  fail "additional Apple slice changed in final canonical"

# Every named phase must roll back a pristine start to a usable Apple canonical.
for phase in payload-copy delegate-creation facade-staging canonical-rename cache-command; do
  root="$WORK/fail-pristine-$phase"
  make_root "$root"
  if run_component install "$root" AQ_INSTALL_FAIL_PHASE="$phase" \
      > "$WORK/fail-pristine-$phase.log" 2>&1; then
    fail "injected $phase failure unexpectedly succeeded from pristine"
  fi
  assert_no_active_component "$root"
done

# A managed upgrade may retain the old complete state or fall back to pristine Apple bytes.
managed_base="$WORK/managed-base"
make_root "$managed_base"
run_component install "$managed_base" > "$WORK/managed-base.log"
assert_managed "$managed_base"

# Journal identity metadata never defines a role policy. Coordinately changing a real file and its
# matching journal identity must still be rejected before recovery mutates anything.
for identity_case in original start-canonical start-delegate start-state \
  new-canonical new-delegate new-state; do
  root="$WORK/pending-coordinated-$identity_case"
  case "$identity_case" in
    original)
      make_root "$root"; phase=pending-publication
      mutate="$root/usr/lib/libssl.0.9.8.dylib.original"
      key=original_identity; wrong_mode=644
      ;;
    start-canonical)
      cp -R "$managed_base" "$root"; phase=pending-publication
      mutate="$root/usr/lib/libssl.0.9.8.dylib"
      key=start_canonical; wrong_mode=644
      ;;
    start-delegate)
      cp -R "$managed_base" "$root"; phase=pending-publication
      mutate="$root/usr/lib/libssl.0.9.8.apple"
      key=start_delegate; wrong_mode=644
      ;;
    start-state)
      cp -R "$managed_base" "$root"; phase=pending-publication
      mutate="$root/usr/share/aquatransport/openssl098-component.state"
      key=start_state; wrong_mode=755
      ;;
    new-canonical)
      make_root "$root"; phase=canonical-rename
      mutate="$root/usr/lib/libssl.0.9.8.dylib"
      key=new_canonical; wrong_mode=644
      ;;
    new-delegate)
      make_root "$root"; phase=delegate-rename
      mutate="$root/usr/lib/libssl.0.9.8.apple"
      key=new_delegate; wrong_mode=644
      ;;
    new-state)
      make_root "$root"; phase=state-publication
      mutate="$root/usr/share/aquatransport/openssl098-component.state"
      key=new_state; wrong_mode=755
      ;;
  esac
  if run_component install "$root" AQ_INSTALL_CRASH_PHASE="$phase" \
      > "$WORK/pending-coordinated-$identity_case-crash.log" 2>&1; then
    fail "coordinated identity setup $identity_case unexpectedly succeeded"
  fi
  chmod "$wrong_mode" "$mutate"
  fixture_uid="$(/usr/bin/stat -f '%u' "$root")"
  fixture_gid="$(/usr/bin/stat -f '%g' "$root")"
  rewrite_pending_identity "$root" "$key" "$wrong_mode" "$fixture_uid" "$fixture_gid"
  expect_rejected_unchanged "pending-coordinated-$identity_case" "$root"
done

# Every non-absent identity is checked even when the current tuple does not reference it. At the
# delegate-rename window new_state is proposed but not published, so this forged UID cannot be
# rejected merely by comparing an identity with an on-disk file.
root="$WORK/pending-forged-unused-uid"
make_root "$root"
if run_component install "$root" AQ_INSTALL_CRASH_PHASE=delegate-rename \
    > "$WORK/pending-forged-unused-uid-crash.log" 2>&1; then
  fail "forged unused UID setup unexpectedly succeeded"
fi
fixture_gid="$(/usr/bin/stat -f '%g' "$root")"
rewrite_pending_identity "$root" new_state 644 4294967294 "$fixture_gid"
expect_rejected_unchanged pending-forged-unused-uid "$root"
if [ "${AQ_TEST_FOCUSED_PENDING_ONLY:-}" = 1 ]; then
  echo "PASS: focused pending identity metadata controls"
  exit 0
fi

# A trapless crash immediately after durable recovery publication leaves a recognizable pristine
# fixture. The next invocation converges, while either recovery or canonical mutation is refused.
root="$WORK/crash-original-publication"
make_root "$root"
if run_component install "$root" AQ_INSTALL_CRASH_PHASE=original-publication \
    > "$WORK/crash-original-publication.log" 2>&1; then
  fail "original-publication SIGKILL unexpectedly succeeded"
fi
[ -f "$root/usr/lib/libssl.0.9.8.dylib.original" ] ||
  fail "original-publication crash did not publish recovery image"
run_component install "$root" > "$WORK/crash-original-publication-recover.log"
assert_managed "$root"

for target in original canonical; do
  root="$WORK/crash-original-publication-unknown-$target"
  make_root "$root"
  if run_component install "$root" AQ_INSTALL_CRASH_PHASE=original-publication \
      > "$WORK/crash-original-publication-unknown-$target.log" 2>&1; then
    fail "original-publication mutation setup unexpectedly succeeded"
  fi
  case "$target" in
    original) mutate="$root/usr/lib/libssl.0.9.8.dylib.original" ;;
    canonical) mutate="$root/usr/lib/libssl.0.9.8.dylib" ;;
  esac
  printf x | dd of="$mutate" bs=1 seek=4096 conv=notrunc 2>/dev/null
  expect_rejected_unchanged "original-publication-unknown-$target" "$root"
done

# Durability barriers are ordered around publication and pending removal.
root="$WORK/durability-order"
make_root "$root"
durability_log="$root/durability.log"
run_component install "$root" AQ_INSTALL_DURABILITY_LOG="$durability_log" \
  > "$WORK/durability-order.log"
cat > "$WORK/install-barriers.expected" <<'EOF'
original-publication
pending-publication
delegate-rename
canonical-rename
cache-success
state-publication
pending-removal
EOF
cmp "$WORK/install-barriers.expected" "$durability_log" ||
  fail "install durability barriers are out of order"
: > "$durability_log"
run_component restore "$root" AQ_INSTALL_DURABILITY_LOG="$durability_log" \
  > "$WORK/durability-restore.log"
cat > "$WORK/restore-barriers.expected" <<'EOF'
pending-publication
restore-canonical
restore-cache
restore-delegate-cleanup
restore-state-cleanup
restore-pending-removal
EOF
cmp "$WORK/restore-barriers.expected" "$durability_log" ||
  fail "restore durability barriers are out of order"

# SIGKILL bypasses EXIT traps and exercises each persisted install state. The next invocation must
# recognize only the journaled tuple, restore pristine, rebuild cache, and then install cleanly.
for start in pristine managed; do
  for phase in pending-publication delegate-rename canonical-rename cache-success \
    state-publication pending-removal; do
    root="$WORK/crash-$start-$phase"
    if [ "$start" = pristine ]; then make_root "$root"; else cp -R "$managed_base" "$root"; fi
    if run_component install "$root" AQ_INSTALL_CRASH_PHASE="$phase" \
        > "$WORK/crash-$start-$phase.log" 2>&1; then
      fail "SIGKILL phase $phase unexpectedly succeeded from $start"
    fi
    run_component install "$root" > "$WORK/crash-$start-$phase-recover.log"
    assert_managed "$root"
  done
done

# Recovery itself remains journaled across power loss at each restore/cache/cleanup barrier.
for phase in recovery-journal recovery-canonical recovery-cache \
  recovery-delegate-cleanup recovery-state-cleanup recovery-pending-removal; do
  root="$WORK/crash-$phase"
  make_root "$root"
  if run_component install "$root" AQ_INSTALL_CRASH_PHASE=canonical-rename \
      > "$WORK/crash-$phase-setup.log" 2>&1; then
    fail "recovery crash setup unexpectedly succeeded"
  fi
  if run_component install "$root" AQ_INSTALL_CRASH_PHASE="$phase" \
      > "$WORK/crash-$phase.log" 2>&1; then
    fail "recovery SIGKILL phase $phase unexpectedly succeeded"
  fi
  run_component install "$root" > "$WORK/crash-$phase-final.log"
  assert_managed "$root"
done

# Restoration has its own persisted windows and must converge to pristine after a trapless crash.
for phase in restore-pending restore-canonical restore-cache restore-delegate-cleanup \
  restore-cleanup \
  restore-pending-removal; do
  root="$WORK/crash-restore-$phase"
  cp -R "$managed_base" "$root"
  if run_component restore "$root" AQ_INSTALL_CRASH_PHASE="$phase" \
      > "$WORK/crash-restore-$phase.log" 2>&1; then
    fail "restore SIGKILL phase $phase unexpectedly succeeded"
  fi
  run_component restore "$root" > "$WORK/crash-restore-$phase-recover.log"
  assert_no_active_component "$root"
done

# The delegate-absent/state-present restore window is explicitly journaled. Unknown state bytes
# at that window must prevent any recovery mutation.
root="$WORK/crash-restore-delegate-cleanup-unknown"
cp -R "$managed_base" "$root"
if run_component restore "$root" AQ_INSTALL_CRASH_PHASE=restore-delegate-cleanup \
    > "$WORK/crash-restore-delegate-cleanup-unknown.log" 2>&1; then
  fail "restore delegate-cleanup mutation setup unexpectedly succeeded"
fi
[ ! -e "$root/usr/lib/libssl.0.9.8.apple" ] ||
  fail "restore delegate-cleanup crash retained delegate"
[ -f "$root/usr/share/aquatransport/openssl098-component.state" ] ||
  fail "restore delegate-cleanup crash removed state too early"
printf '\nunknown=state\n' >> "$root/usr/share/aquatransport/openssl098-component.state"
expect_rejected_unchanged restore-delegate-cleanup-unknown "$root"

# A valid journal never authorizes mutation of an unknown canonical, delegate, state, or pending
# metadata identity.
for target in canonical delegate; do
  root="$WORK/pending-unknown-$target"
  make_root "$root"
  if run_component install "$root" AQ_INSTALL_CRASH_PHASE=canonical-rename \
      > "$WORK/pending-unknown-$target-crash.log" 2>&1; then
    fail "setup crash unexpectedly succeeded"
  fi
  case "$target" in
    canonical) mutate="$root/usr/lib/libssl.0.9.8.dylib" ;;
    delegate) mutate="$root/usr/lib/libssl.0.9.8.apple" ;;
  esac
  printf x | dd of="$mutate" bs=1 seek=4096 conv=notrunc 2>/dev/null
  expect_rejected_unchanged "pending-unknown-$target" "$root"
done

root="$WORK/pending-unknown-state"
make_root "$root"
if run_component install "$root" AQ_INSTALL_CRASH_PHASE=state-publication \
    > "$WORK/pending-unknown-state-crash.log" 2>&1; then
  fail "setup state crash unexpectedly succeeded"
fi
printf '\nunknown=state\n' >> "$root/usr/share/aquatransport/openssl098-component.state"
expect_rejected_unchanged pending-unknown-state "$root"

root="$WORK/pending-metadata"
make_root "$root"
if run_component install "$root" AQ_INSTALL_CRASH_PHASE=pending-publication \
    > "$WORK/pending-metadata-crash.log" 2>&1; then
  fail "setup pending crash unexpectedly succeeded"
fi
chmod 0600 "$root/usr/share/aquatransport/.openssl098-cache-pending"
expect_rejected_unchanged pending-metadata "$root"

root="$WORK/pending-role-mode"
make_root "$root"
if run_component install "$root" AQ_INSTALL_CRASH_PHASE=pending-publication \
    > "$WORK/pending-role-mode-crash.log" 2>&1; then
  fail "setup pending role-mode crash unexpectedly succeeded"
fi
chmod 0755 "$root/usr/share/aquatransport/.openssl098-cache-pending"
expect_rejected_unchanged pending-role-mode "$root"

# Every managed file's recorded mode participates in recognition.
for target in canonical delegate original state; do
  root="$WORK/managed-metadata-$target"
  cp -R "$managed_base" "$root"
  case "$target" in
    canonical) mutate="$root/usr/lib/libssl.0.9.8.dylib" ;;
    delegate) mutate="$root/usr/lib/libssl.0.9.8.apple" ;;
    original) mutate="$root/usr/lib/libssl.0.9.8.dylib.original" ;;
    state) mutate="$root/usr/share/aquatransport/openssl098-component.state" ;;
  esac
  chmod 0600 "$mutate"
  expect_rejected_unchanged "managed-metadata-$target" "$root"
done

# Modes are role-specific, not a shared 0644-or-0755 allowlist.
for target in canonical delegate original state; do
  root="$WORK/managed-role-mode-$target"
  cp -R "$managed_base" "$root"
  case "$target" in
    canonical) mutate="$root/usr/lib/libssl.0.9.8.dylib"; wrong_mode=0644 ;;
    delegate) mutate="$root/usr/lib/libssl.0.9.8.apple"; wrong_mode=0644 ;;
    original) mutate="$root/usr/lib/libssl.0.9.8.dylib.original"; wrong_mode=0644 ;;
    state) mutate="$root/usr/share/aquatransport/openssl098-component.state"; wrong_mode=0755 ;;
  esac
  chmod "$wrong_mode" "$mutate"
  expect_rejected_unchanged "managed-role-mode-$target" "$root"
done

root="$WORK/pristine-role-mode-canonical"
make_root "$root"
chmod 0644 "$root/usr/lib/libssl.0.9.8.dylib"
expect_rejected_unchanged pristine-role-mode-canonical "$root"

root="$WORK/pristine-role-mode-original"
make_root "$root"
cp -p "$root/usr/lib/libssl.0.9.8.dylib" \
  "$root/usr/lib/libssl.0.9.8.dylib.original"
chmod 0644 "$root/usr/lib/libssl.0.9.8.dylib.original"
expect_rejected_unchanged pristine-role-mode-original "$root"

# Fake-root owner/group values are derived from the fixture and cannot be self-declared by state
# or journal content. This safely exercises the policy without changing filesystem ownership.
root="$WORK/managed-recorded-owner"
cp -R "$managed_base" "$root"
/usr/bin/awk -F= '$1 == "canonical_uid" { print "canonical_uid=4294967294"; next } { print }' \
  "$root/usr/share/aquatransport/openssl098-component.state" > "$WORK/managed-owner.state"
mv "$WORK/managed-owner.state" "$root/usr/share/aquatransport/openssl098-component.state"
chmod 0644 "$root/usr/share/aquatransport/openssl098-component.state"
expect_rejected_unchanged managed-recorded-owner "$root"

root="$WORK/pending-recorded-owner"
make_root "$root"
if run_component install "$root" AQ_INSTALL_CRASH_PHASE=pending-publication \
    > "$WORK/pending-recorded-owner-crash.log" 2>&1; then
  fail "setup pending recorded-owner crash unexpectedly succeeded"
fi
/usr/bin/awk -F= '$1 == "managed_gid" { print "managed_gid=4294967294"; next } { print }' \
  "$root/usr/share/aquatransport/.openssl098-cache-pending" > "$WORK/pending-owner.state"
mv "$WORK/pending-owner.state" "$root/usr/share/aquatransport/.openssl098-cache-pending"
chmod 0644 "$root/usr/share/aquatransport/.openssl098-cache-pending"
expect_rejected_unchanged pending-recorded-owner "$root"

for phase in payload-copy delegate-creation facade-staging canonical-rename cache-command; do
  root="$WORK/fail-managed-$phase"
  cp -R "$managed_base" "$root"
  old_facade="$(sha "$root/usr/lib/libssl.0.9.8.dylib")"
  old_delegate="$(sha "$root/usr/lib/libssl.0.9.8.apple")"
  if run_component install "$root" AQ_INSTALL_FAIL_PHASE="$phase" \
      > "$WORK/fail-managed-$phase.log" 2>&1; then
    fail "injected $phase failure unexpectedly succeeded from managed state"
  fi
  canonical="$(sha "$root/usr/lib/libssl.0.9.8.dylib")"
  if [ "$canonical" = "$old_facade" ]; then
    [ "$(sha "$root/usr/lib/libssl.0.9.8.apple")" = "$old_delegate" ] ||
      fail "$phase retained facade but changed its delegate"
    assert_managed "$root"
  else
    assert_no_active_component "$root"
  fi
done

# Every row is parsed before product/build selection. A non-selected row accepts exact uint32 and
# packed-version boundaries, then each overflow, zero signature size, negative, and overlong
# decimal is rejected without consulting the selected image.
bounded_manifest="$WORK/manifest-unused-boundaries.tsv"
cp "$MANIFEST" "$bounded_manifest"
/usr/bin/awk -F '\t' -v OFS='\t' '!/^#/ && NF {
  $2="10.9.4"; $3="13F1909"
  sub(/[|]present[|][0-9]+[|][0-9]+[|][0-9]+/, "|present|0|4294967295|1", $5)
  $7="65535.255.255"; $8="65535.255.255"
  $9="/usr/lib/libcrypto.0.9.8.dylib|65535.255.255|65535.255.255"
  print
}' "$MANIFEST" >> "$bounded_manifest"
/usr/bin/python "$PAYLOAD/openssl098-macho.py" record "$bounded_manifest" \
  10.9.5 13F1911 > "$WORK/manifest-unused-boundaries.log" ||
  fail "valid unused-row numeric boundaries were rejected"

case_number=1
for mutation in cpu-overflow subtype-overflow command-overflow data-overflow size-overflow \
  size-zero negative overlong compat-major compat-minor compat-patch current-major \
  dependency-compat-major dependency-current-minor; do
  bad_manifest="$WORK/manifest-unused-$mutation.tsv"
  /usr/bin/awk -F '\t' -v OFS='\t' -v mutation="$mutation" '
    /^#/ || !NF { print; next }
    { data++ }
    data != 2 { print; next }
    mutation == "cpu-overflow" { sub(/^x86_64[|]16777223/, "x86_64|4294967296", $5) }
    mutation == "subtype-overflow" { sub(/^x86_64[|]16777223[|]3/, "x86_64|16777223|4294967296", $5) }
    mutation == "command-overflow" { sub(/[|]present[|]0[|]/, "|present|4294967296|", $5) }
    mutation == "data-overflow" { sub(/[|]4294967295[|]1/, "|4294967296|1", $5) }
    mutation == "size-overflow" { sub(/[|]4294967295[|]1/, "|4294967295|4294967296", $5) }
    mutation == "size-zero" { sub(/[|]4294967295[|]1/, "|4294967295|0", $5) }
    mutation == "negative" { sub(/[|]present[|]0[|]/, "|present|-1|", $5) }
    mutation == "overlong" { sub(/[|]present[|]0[|]/, "|present|123456789012345678901234567890|", $5) }
    mutation == "compat-major" { $7="65536.255.255" }
    mutation == "compat-minor" { $7="65535.256.255" }
    mutation == "compat-patch" { $7="65535.255.256" }
    mutation == "current-major" { $8="65536.255.255" }
    mutation == "dependency-compat-major" { $9="/usr/lib/libcrypto.0.9.8.dylib|65536.255.255|65535.255.255" }
    mutation == "dependency-current-minor" { $9="/usr/lib/libcrypto.0.9.8.dylib|65535.255.255|65535.256.255" }
    { print }
  ' "$bounded_manifest" > "$bad_manifest"
  if /usr/bin/python "$PAYLOAD/openssl098-macho.py" record "$bad_manifest" \
      10.9.5 13F1911 > "$WORK/manifest-unused-$case_number.log" 2>&1; then
    fail "malformed unused manifest row $mutation was accepted"
  fi
  case_number=$((case_number + 1))
done

# A cache failure triggers a second direct cache invocation for rollback.
root="$WORK/cache-failure"
make_root "$root"
if run_component install "$root" AQ_TEST_CACHE_FAIL=once > "$WORK/cache-failure.log" 2>&1; then
  fail "failing cache command unexpectedly installed the component"
fi
assert_no_active_component "$root"
[ "$(/usr/bin/wc -l < "$root/cache-invocations" | /usr/bin/tr -d ' ')" = 2 ] ||
  fail "cache failure did not invoke cache again after restoring pristine"

# If both activation and rollback cache calls fail, durable pending state is recovered next run.
root="$WORK/cache-pending"
make_root "$root"
if run_component install "$root" AQ_TEST_CACHE_FAIL=always > "$WORK/cache-pending.log" 2>&1; then
  fail "permanently failing cache command unexpectedly installed the component"
fi
assert_pristine "$root"
[ -f "$root/usr/share/aquatransport/.openssl098-cache-pending" ] ||
  fail "cache failure did not retain durable pending state"
run_component install "$root" > "$WORK/cache-pending-recovery.log"
assert_managed "$root"

# Unknown, unsupported and unsafe partial inputs are rejected without mutation.
root="$WORK/unknown"
make_root "$root"
printf x | dd of="$root/usr/lib/libssl.0.9.8.dylib" bs=1 seek=4096 conv=notrunc 2>/dev/null
expect_rejected_unchanged unknown-canonical "$root"

root="$WORK/mismatched-original"
make_root "$root"
mv "$root/usr/lib/libssl.0.9.8.dylib" "$root/usr/lib/libssl.0.9.8.dylib.original"
"$REPO/packaging/insert_dylib" --weak --all-yes --strip-codesig \
  /usr/share/aquatransport/aquatransport.dylib \
  "$root/usr/lib/libssl.0.9.8.dylib.original" \
  "$root/usr/lib/libssl.0.9.8.dylib" >/dev/null
printf x | dd of="$root/usr/lib/libssl.0.9.8.dylib.original" bs=1 seek=4096 conv=notrunc 2>/dev/null
expect_rejected_unchanged mismatched-original "$root"

root="$WORK/unsupported-build"
make_root "$root"
chmod u+w "$root/System/Library/CoreServices/SystemVersion.plist"
/usr/libexec/PlistBuddy -c 'Set :ProductBuildVersion 13F9999' \
  "$root/System/Library/CoreServices/SystemVersion.plist"
expect_rejected_unchanged unsupported-build "$root"

root="$WORK/partial-delegate"
make_root "$root"
cp "$root/usr/lib/libssl.0.9.8.dylib" "$root/usr/lib/libssl.0.9.8.apple"
expect_rejected_unchanged partial-delegate "$root"

root="$WORK/malformed-cache-pending"
make_root "$root"
cp "$root/usr/lib/libssl.0.9.8.dylib" "$root/usr/lib/libssl.0.9.8.dylib.original"
printf 'openssl098-cache-pending-v1\n' > \
  "$root/usr/share/aquatransport/.openssl098-cache-pending"
expect_rejected_unchanged malformed-cache-pending "$root"

# Exact manifest identity fields are checked before target writes.
case_number=1
for mutation in hash uuid dependencies signature; do
  bad_payload="$WORK/bad-manifest-$case_number"
  cp -R "$PAYLOAD" "$bad_payload"
  case "$mutation" in
    hash) awk_program='{ $4="b526546ae6d69e4aa1a79f101714fde7d911296ffb031eb0e50a7a6a242c042f" }' ;;
    uuid) awk_program='{ sub(/3F8ADCC3/, "4F8ADCC3", $5) }' ;;
    dependencies) awk_program='{ $9="/usr/lib/libwrong.dylib|0.9.8|0.9.8" }' ;;
    signature) awk_program='{ sub(/298640[|]6704/, "298640|1", $5) }' ;;
  esac
  /usr/bin/awk -F '\t' -v OFS='\t' -v program="$awk_program" \
    '!/^#/ && NF { if (program ~ /\$4=/) $4="b526546ae6d69e4aa1a79f101714fde7d911296ffb031eb0e50a7a6a242c042f"; else if (program ~ /3F8/) sub(/3F8ADCC3/, "4F8ADCC3", $5); else if (program ~ /\$9=/) $9="/usr/lib/libwrong.dylib|0.9.8|0.9.8"; else sub(/298640[|]6704/, "298640|1", $5) } { print }' "$MANIFEST" > \
    "$bad_payload/openssl098-supported-builds.tsv"
  root="$WORK/bad-manifest-root-$case_number"
  make_root "$root"
  before="$(snapshot_root "$root")"
  if "$INSTALLER" install --root "$root" --payload "$bad_payload" \
      --manifest "$bad_payload/openssl098-supported-builds.tsv" \
      --cache-command "$CACHE" --cache-verifier "$CACHE_VERIFIER" \
      > "$WORK/bad-manifest-$case_number.log" 2>&1; then
    fail "bad manifest $mutation was accepted"
  fi
  [ "$before" = "$(snapshot_root "$root")" ] ||
    fail "bad manifest $mutation mutated the root"
  case_number=$((case_number + 1))
done

# Root, payload, manifest and executable paths must be absolute and fully resolved.
root="$WORK/path-root"
make_root "$root"
ln -s "$root" "$WORK/root-link"
if "$INSTALLER" install --root "$WORK/root-link" --payload "$PAYLOAD" \
    --manifest "$MANIFEST" --cache-command "$CACHE" --cache-verifier "$CACHE_VERIFIER" \
    > "$WORK/root-link.log" 2>&1; then
  fail "symlinked fake root was accepted"
fi
[ ! -e "$root/usr/lib/libssl.0.9.8.apple" ] || fail "symlinked root was mutated"
if "$INSTALLER" install --root "$root" --payload payload \
    --manifest "$MANIFEST" --cache-command "$CACHE" --cache-verifier "$CACHE_VERIFIER" \
    > "$WORK/relative.log" 2>&1; then
  fail "relative payload was accepted"
fi

root="$WORK/escape-root"
make_root "$root"
mv "$root/usr/share/aquatransport" "$root/usr/share/aquatransport-real"
ln -s "$WORK" "$root/usr/share/aquatransport"
before="$(sha "$root/usr/lib/libssl.0.9.8.dylib")"
if run_component install "$root" > "$WORK/escape.log" 2>&1; then
  fail "escaping target symlink was accepted"
fi
[ "$before" = "$(sha "$root/usr/lib/libssl.0.9.8.dylib")" ] ||
  fail "escaping target symlink changed canonical libssl"

# The local installer exposes restoration as a real command. A fake non-root id stops it before
# any system mutation while distinguishing command recognition from the usage fallback.
mkdir "$WORK/fake-bin"
cat > "$WORK/fake-bin/id" <<'ID_EOF'
#!/bin/sh
[ "${1:-}" = -u ] && { echo 0; exit 0; }
exec /usr/bin/id "$@"
ID_EOF
chmod 755 "$WORK/fake-bin/id"
if [ "$EUID" != 0 ]; then
  if PATH="$WORK/fake-bin:/usr/bin:/bin:/usr/sbin:/sbin" \
      bash "$REPO/install-macos.sh" restore-openssl098 > "$WORK/local-restore.log" 2>&1; then
    fail "PATH-spoofed id bypassed local installer privilege check"
  fi
  /usr/bin/grep -Fq 'run with sudo' "$WORK/local-restore.log" ||
    fail "local installer does not recognize restore-openssl098"
  if PATH="$WORK/fake-bin:/usr/bin:/bin:/usr/sbin:/sbin" \
      "$INSTALLER" install --root / --payload relative --manifest relative \
      --cache-command relative --cache-verifier relative \
      > "$WORK/component-root-euid.log" 2>&1; then
    fail "PATH-spoofed id bypassed component production-root privilege check"
  fi
  /usr/bin/grep -Fq 'requires effective UID 0' "$WORK/component-root-euid.log" ||
    fail "component production-root check did not use EUID"
fi

echo "PASS: OpenSSL 0.9.8 install/restore transaction matrix"
