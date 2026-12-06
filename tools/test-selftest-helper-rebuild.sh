#!/bin/bash
# A stale executable helper must be replaced from source before selftest can execute it.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd -P)
HELPER="$ROOT/build/httpsprobe"
TMP=$(mktemp -d "${TMPDIR:-/tmp}/aquatransport-selftest-helper.XXXXXX")
BACKUP=""
cleanup() {
  if [ -n "$BACKUP" ] && [ -e "$BACKUP" ]; then
    cp "$BACKUP" "$HELPER"
    chmod +x "$HELPER"
  else
    rm -f "$HELPER"
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT HUP INT TERM
fail() { echo "FAIL: $*" >&2; exit 1; }

if [ -e "$HELPER" ]; then
  BACKUP="$TMP/httpsprobe.backup"
  cp "$HELPER" "$BACKUP"
fi
cat > "$HELPER" <<'EOF'
#!/bin/bash
echo STALE-HELPER-EXECUTED
exit 97
EOF
chmod +x "$HELPER"
stale_sha=$(/usr/bin/shasum -a 256 "$HELPER" | /usr/bin/awk '{print $1}')

set +e
AQUATRANSPORT_SELFTEST_BUILD_ONLY=1 \
/usr/bin/perl -e 'alarm 120; exec @ARGV' "$ROOT/tools/selftest.sh" \
  >"$TMP/build-only.log" 2>&1
rc=$?
set -e
[ "$rc" -eq 0 ] || { cat "$TMP/build-only.log" >&2; fail "selftest helper build-only mode failed ($rc)"; }
fresh_sha=$(/usr/bin/shasum -a 256 "$HELPER" | /usr/bin/awk '{print $1}')
[ "$fresh_sha" != "$stale_sha" ] || fail "stale executable helper was reused"
/usr/bin/file "$HELPER" | /usr/bin/grep -q 'Mach-O universal binary' ||
  fail "rebuilt helper is not the expected universal Mach-O"
if "$HELPER" 2>&1 | /usr/bin/grep -q STALE-HELPER-EXECUTED; then
  fail "stale helper executed after rebuild"
fi
echo "PASS: selftest rebuilt stale helper atomically before execution"
