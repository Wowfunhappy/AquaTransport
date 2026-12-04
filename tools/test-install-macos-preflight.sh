#!/bin/bash

set -eu

REPO="$(cd "$(dirname "$0")/.." && pwd -P)"
STAGE="$REPO/build/stage/usr/share/aquatransport"
COMPONENT="$REPO/tools/install-openssl098-component.sh"
SELECTOR="$REPO/tools/select-openssl098-pristine.sh"
SECURITY_SELECTOR="$REPO/tools/validate-security-install.sh"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/aquatransport-install-preflight.XXXXXX")"
TMP="$(cd "$TMP" && pwd -P)"
trap 'rm -rf "$TMP"' EXIT HUP INT TERM

fail() { echo "FAIL: $*" >&2; exit 1; }
sha() { /usr/bin/shasum -a 256 "$1" | /usr/bin/awk '{print $1}'; }
snapshot_root() {
  root=$1
  (
    cd "$root"
    find . -type f -print | LC_ALL=C sort | while IFS= read -r file; do
      /usr/bin/stat -f '%N %p %u %g %z' "$file"
      /usr/bin/shasum -a 256 "$file"
    done
  ) | /usr/bin/shasum -a 256 | /usr/bin/awk '{print $1}'
}

for file in aquatransport.dylib aquatransport_engine.dylib \
  libssl.0.9.8.facade-intel.dylib aquatransport-macho-rewrite-id \
  openssl098-macho.py openssl098-supported-builds.tsv; do
  [ -f "$STAGE/$file" ] || fail "missing fresh staged artifact: $STAGE/$file"
done

product_version=$(/usr/bin/sw_vers -productVersion)
product_build=$(/usr/bin/sw_vers -buildVersion)
PRISTINE=$("$SELECTOR" "$STAGE/openssl098-supported-builds.tsv" \
  "$STAGE/openssl098-macho.py" "$STAGE/libssl.0.9.8.facade-intel.dylib" \
  "$STAGE/aquatransport-macho-rewrite-id" /usr/lib/libssl.0.9.8.dylib \
  /usr/lib/libssl.0.9.8.dylib.original /usr/lib/libssl.0.9.8.apple \
  /usr/share/aquatransport/openssl098-component.state \
  /usr/share/aquatransport/.openssl098-cache-pending "$product_version" "$product_build") ||
  fail "cannot select exact host libssl fixture"
PRISTINE_SECURITY=$("$SECURITY_SELECTOR" "$STAGE" \
  /System/Library/Frameworks/Security.framework/Versions/A/Security \
  /System/Library/Frameworks/Security.framework/Versions/A/Security.original \
  /usr/share/aquatransport) || fail "cannot select exact host Security fixture"

FAKE_BIN="$TMP/bin"
mkdir -p "$FAKE_BIN"
cat > "$FAKE_BIN/chown" <<'EOF'
#!/bin/sh
exit 0
EOF
cat > "$FAKE_BIN/update_dyld_shared_cache" <<'EOF'
#!/bin/sh
printf '%s\n' "${AQ_INSTALL_ROOT:-postinstall}" >> "$AQ_TEST_CACHE_LOG"
exit 0
EOF
chmod 755 "$FAKE_BIN/chown" "$FAKE_BIN/update_dyld_shared_cache"
CACHE="$FAKE_BIN/update_dyld_shared_cache"
cat > "$FAKE_BIN/verify-openssl098-cache" <<'EOF'
#!/bin/sh
exit 0
EOF
chmod 755 "$FAKE_BIN/verify-openssl098-cache"
CACHE_VERIFIER="$FAKE_BIN/verify-openssl098-cache"

make_root() {
  root=$1 build=$2
  mkdir -p "$root/usr/lib" "$root/usr/share/aquatransport" \
    "$root/System/Library/CoreServices" \
    "$root/System/Library/Frameworks/Security.framework/Versions/A" \
    "$root/Library/LaunchDaemons"
  cp /System/Library/CoreServices/SystemVersion.plist \
    "$root/System/Library/CoreServices/SystemVersion.plist"
  chmod u+w "$root/System/Library/CoreServices/SystemVersion.plist"
  /usr/libexec/PlistBuddy -c "Set :ProductBuildVersion $build" \
    "$root/System/Library/CoreServices/SystemVersion.plist"
  cp -p "$PRISTINE" "$root/usr/lib/libssl.0.9.8.dylib"
  cp -p "$PRISTINE_SECURITY" \
    "$root/System/Library/Frameworks/Security.framework/Versions/A/Security"
}

run_local_install() {
  root=$1 log=$2
  AQ_TEST_CACHE_LOG="$root/cache-writes" \
    AQUATRANSPORT_INSTALL_ROOT="$root" \
    AQ_OPENSSL098_CACHE_COMMAND="$CACHE" \
    AQ_OPENSSL098_CACHE_VERIFIER="$CACHE_VERIFIER" \
    PATH="$FAKE_BIN:/usr/bin:/bin:/usr/sbin:/sbin" \
    bash "$REPO/install-macos.sh" install >"$log" 2>&1
}

# The component's supported-host preflight is itself read-only.
root="$TMP/preflight-clean"
make_root "$root" "$product_build"
before=$(snapshot_root "$root")
status=$("$COMPONENT" preflight --root "$root" --payload "$STAGE" \
  --manifest "$STAGE/openssl098-supported-builds.tsv" --cache-command "$CACHE" \
  --cache-verifier "$CACHE_VERIFIER") ||
  fail "supported pristine component preflight failed"
[ "$status" = supported ] || fail "component preflight returned unexpected status: $status"
[ "$before" = "$(snapshot_root "$root")" ] || fail "component preflight wrote to its fake root"
echo "PASS: component preflight is read-only on a supported pristine root"

# An unsupported OS build omits only the optional libssl component. Base and Security still
# install into the fake root, and the postinstall cache marker proves execution continued.
root="$TMP/unsupported"
make_root "$root" 13F9999
run_local_install "$root" "$TMP/unsupported.log" || {
  cat "$TMP/unsupported.log" >&2
  fail "unsupported build did not continue base/Security installation"
}
[ -f "$root/usr/share/aquatransport/aquatransport.dylib" ] ||
  fail "unsupported build skipped the base installation"
[ -f "$root/System/Library/Frameworks/Security.framework/Versions/A/Security.original" ] ||
  fail "unsupported build skipped Security postinstall"
[ -s "$root/cache-writes" ] || fail "unsupported build never reached the cache marker"
[ ! -e "$root/usr/lib/libssl.0.9.8.apple" ] ||
  fail "unsupported build installed the optional libssl delegate"
[ ! -e "$root/usr/share/aquatransport/openssl098-component.state" ] ||
  fail "unsupported build installed optional component state"
grep -Fq 'skipping optional OpenSSL 0.9.8 facade' "$TMP/unsupported.log" ||
  fail "unsupported build lacked an explicit optional-component diagnostic"
echo "PASS: unsupported build continues base/Security installation only"

# A supported row with unrecognized canonical bytes must fail before the first system write.
root="$TMP/supported-unknown"
make_root "$root" "$product_build"
printf x | /bin/dd of="$root/usr/lib/libssl.0.9.8.dylib" bs=1 seek=4096 \
  conv=notrunc 2>/dev/null
before=$(snapshot_root "$root")
if run_local_install "$root" "$TMP/supported-unknown.log"; then
  fail "supported build with unknown canonical libssl was accepted"
fi
[ "$before" = "$(snapshot_root "$root")" ] ||
  fail "supported unknown libssl was rejected only after a fake-root write"
[ ! -e "$root/cache-writes" ] || fail "supported unknown libssl reached a cache write marker"
[ ! -e "$root/usr/share/aquatransport/aquatransport.dylib" ] ||
  fail "supported unknown libssl reached a base payload write"
echo "PASS: supported unknown libssl aborts before every install-macos system write"
