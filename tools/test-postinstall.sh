#!/bin/bash
# Offline fault-injection checks for the two-binary patch transaction. All binaries,
# ownership commands, and the shared-cache command are temporary fakes.
set -eu
DIR="$(cd "$(dirname "$0")/.." && pwd)"
TEST=$(mktemp -d /tmp/aquatransport-postinstall-test.XXXXXX)
trap 'rm -rf "$TEST"' EXIT
mkdir -p "$TEST/bin" "$TEST/system" "$TEST/state"
printf 'Security fixture\n' > "$TEST/system/Security"
printf 'libssl fixture\n' > "$TEST/system/libssl.0.9.8.dylib"

for command in chown chmod; do
    printf '#!/bin/sh\nexit 0\n' > "$TEST/bin/$command"
    chmod +x "$TEST/bin/$command"
done
cat > "$TEST/bin/insert_dylib" <<'EOF'
#!/bin/sh
count=0
[ ! -f "$AQ_TEST_STATE/insert-count" ] || count=$(cat "$AQ_TEST_STATE/insert-count")
count=$((count + 1))
printf '%s\n' "$count" > "$AQ_TEST_STATE/insert-count"
[ ! -e "$AQ_TEST_STATE/fail-insert-$count" ] || exit 42
for last; do :; done
input=$(( $# - 1 ))
eval "source=\${$input}"
cp "$source" "$last"
printf 'AquaTransport load command\n' >> "$last"
EOF
chmod +x "$TEST/bin/insert_dylib"
cat > "$TEST/bin/update_dyld_shared_cache" <<'EOF'
#!/bin/sh
printf 'attempt\n' >> "$AQ_TEST_STATE/attempts"
[ -e "$AQ_TEST_STATE/allow-cache" ]
EOF
chmod +x "$TEST/bin/update_dyld_shared_cache"

run_postinstall() {
    PATH="$TEST/bin:/usr/bin:/bin:/usr/sbin:/sbin" \
    AQ_SECURITY_PATH="$TEST/system/Security" \
    AQ_LIBSSL_PATH="$TEST/system/libssl.0.9.8.dylib" \
    AQ_INSERT_DYLIB="$TEST/bin/insert_dylib" \
    AQ_CACHE_PENDING="$TEST/state/cache-pending" \
    AQ_TEST_STATE="$TEST/state" \
    bash "$DIR/packaging/postinstall.sh"
}

reset_fixture() {
    rm -rf "$TEST/system" "$TEST/state"
    mkdir -p "$TEST/system" "$TEST/state"
    printf 'Security fixture\n' > "$TEST/system/Security"
    printf 'libssl fixture\n' > "$TEST/system/libssl.0.9.8.dylib"
}

# Failure while preparing libssl happens after Security was replaced. The cache failure in the
# EXIT cleanup leaves a marker; the next invocation patches only libssl and repairs the cache.
reset_fixture
: > "$TEST/state/fail-insert-2"
if run_postinstall; then
    echo 'FAIL: postinstall ignored the injected libssl patch failure'
    exit 1
fi
[ -e "$TEST/system/Security.original" ]
[ ! -e "$TEST/system/libssl.0.9.8.dylib.original" ]
[ -e "$TEST/state/cache-pending" ]
rm -f "$TEST/state/fail-insert-2"
: > "$TEST/state/allow-cache"
run_postinstall
[ -e "$TEST/system/libssl.0.9.8.dylib.original" ]
[ ! -e "$TEST/state/cache-pending" ]

# A cache failure after both replacements must survive a whole process and be retried without
# repatching either binary on the next invocation.
reset_fixture
if run_postinstall; then
    echo 'FAIL: postinstall unexpectedly ignored a failed shared-cache rebuild'
    exit 1
fi
[ -e "$TEST/system/Security.original" ]
[ -e "$TEST/system/libssl.0.9.8.dylib.original" ]
[ -e "$TEST/state/cache-pending" ] || {
    echo 'FAIL: failed cache rebuild left no durable retry marker'
    exit 1
}
[ "$(wc -l < "$TEST/state/attempts")" -ge 1 ]
: > "$TEST/state/allow-cache"
run_postinstall
[ ! -e "$TEST/state/cache-pending" ] || {
    echo 'FAIL: successful cache rebuild left its retry marker'
    exit 1
}
[ "$(wc -l < "$TEST/state/attempts")" -ge 2 ]
printf 'Security fixture\n' > "$TEST/expected-security"
printf 'libssl fixture\n' > "$TEST/expected-libssl"
cmp -s "$TEST/system/Security.original" "$TEST/expected-security"
cmp -s "$TEST/system/libssl.0.9.8.dylib.original" "$TEST/expected-libssl"
echo 'PASS: postinstall recovers failures after Security, libssl and shared-cache replacement steps'
