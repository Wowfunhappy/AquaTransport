#!/bin/bash
# Test suite for the OpenSSL 0.9.8 hooks (src/mac/aquatransport_openssl098.c). Touches no
# system state: everything runs with DYLD_INSERT_LIBRARIES on individual commands, with its
# own rule directory, as tools/selftest.sh does.
#
#   tools/tls-fixtures.sh start DIR        # on the machine the guest reaches as FIXTURE_HOST
#   ./build-macos.sh && FIXTURES=DIR ./tools/openssl098-selftest.sh
#
# FIXTURES is a directory holding the fixtures' ca.pem (default build/fixtures); FIXTURE_HOST is
# where their servers listen (default 10.0.2.2, a QEMU guest's view of its host).
#
# FIXTURES also needs client.pem and client-key.pem for the client-certificate cases. The bridging
# cases reach github.com, release-assets.githubusercontent.com and downloads.claude.ai, so they
# need the network and modern roots in the keychain (the installer's Modern Root Certificates).
# /usr/bin/curl is an OpenSSL 0.9.8 client on 10.6 - 10.8 only, so its cases run there; 10.9's
# curl is Secure Transport's.
#
# Each case reads the engine's debug log, /tmp/aquatransport-<uid>.log, written when "debug" is
# in flags.txt. The group logs its decisions there as "openssl098: ..." lines -- each connection
# it bridges, each it leaves to 0.9.8 and why, each handshake's outcome -- so a process's lines
# say whether its calls reached the group, and what it did with them.

DIR="$(cd "$(dirname "$0")/.." && pwd)"
T="$DIR/build/stage/usr/share/aquatransport"
D="$T/aquatransport.dylib"
FIXTURES="${FIXTURES:-$DIR/build/fixtures}"
FIXTURE_HOST="${FIXTURE_HOST:-10.0.2.2}"
CFG="$DIR/build/openssl098-selftest"
LOG="/tmp/aquatransport-$(id -u).log"
URL="https://$FIXTURE_HOST:8441/"
pass=0; fail=0

[ -f "$D" ] || { echo "no build -- run ./build-macos.sh"; exit 1; }
for p in ssl098probe ssl098private ssl35probe; do
  [ -x "$DIR/build/$p" ] || { echo "no $p -- run ./build-macos.sh"; exit 1; }
done
[ -f "$FIXTURES/ca.pem" ] || { echo "no $FIXTURES/ca.pem -- set FIXTURES (see the header)"; exit 1; }

check() { # check <name> <expected-ERE> <actual>
  if echo "$3" | grep -qE "$2"; then printf "  ok    %s\n" "$1"; pass=$((pass+1));
  else printf "  FAIL  %-42s got: %s\n" "$1" "$3"; fail=$((fail+1)); fi
}

# probe <arch> <probe> [args...]: runs it with the library inserted and prints one line,
#   exit=<status> engine=<engine images mapped into the probe> hooks=<its openssl098: lines>
# The probe is backgrounded to learn its pid, which the log lines carry; arch(1) execs it in
# place, so the pid is the probe's own. The engine count is taken from dyld's list after the
# probe's own image, so arch's copy of the library is not counted: it shows the engine was there
# for the hooks to be in, which is what makes a count of zero hooks mean anything.
probe() {
  local a=$1 p=$2; shift 2
  local out="$CFG/out.$p.$a" pid st size
  # Only lines written after this point count: the log is shared and never cleared, and a pid can
  # be reused, so an older process's lines must not be mistaken for this one's.
  size=0; [ -f "$LOG" ] && size=$(($(wc -c < "$LOG")))
  AQUATRANSPORT_DIR="$CFG" DYLD_INSERT_LIBRARIES="$D" DYLD_PRINT_LIBRARIES=1 \
    arch "-$a" "$DIR/build/$p" -C "$FIXTURES/ca.pem" "$@" "$URL" >"$out" 2>&1 &
  pid=$!; wait $pid; st=$?
  local engine hooks
  engine=$(sed -n "\#loaded: .*/build/$p\$#,\$p" "$out" | grep -c 'aquatransport_engine\.dylib$')
  hooks=$(tail -c +$((size + 1)) "$LOG" 2>/dev/null | grep -F "[$pid " | grep -c 'openssl098: ')
  echo "exit=$st engine=$engine hooks=$hooks"
}

# A fresh rule directory per case: flags.txt and disabled.txt are what the cases vary.
setup() { # setup <flags...>
  rm -rf "$CFG"; mkdir -p "$CFG"
  printf '%s\n' debug "$@" > "$CFG/flags.txt"
}

echo "== scope: only Apple's libssl.0.9.8 =="
for a in x86_64 i386; do
  setup
  # -k: the bridge carries this one, and these fixtures' CA is in no keychain.
  check "$a: scope_apple: ssl098probe reaches the hooks" "^exit=0 engine=1 hooks=[1-9]" "$(probe $a ssl098probe -k)"
  check "$a: scope_private: private 0.9.8 copy untouched" "^exit=0 engine=1 hooks=0$" "$(probe $a ssl098private)"
  check "$a: scope_35: static OpenSSL 3.5 untouched" "^exit=0 engine=1 hooks=0$" "$(probe $a ssl35probe)"
done

echo "== turning it off =="
for a in x86_64 i386; do
  setup disable-openssl098
  check "$a: flag_off: disable-openssl098 leaves it stock" "^exit=0 engine=1 hooks=0$" "$(probe $a ssl098probe)"
  setup
  echo ssl098probe > "$CFG/disabled.txt"
  check "$a: disabled_txt: an excluded process is untouched" "^exit=0 engine=0 hooks=0$" "$(probe $a ssl098probe)"
done

# run <name> <command...>: runs a command with the library inserted, its output in $CFG/<name>
# and its stderr in $CFG/<name>.err, and prints one line,
#   exit=<status> secs=<seconds> bridged=<connections bridged> aside=<connections left to 0.9.8>
# counted from the log lines this process wrote, as probe() counts them.
run() {
  local name=$1; shift
  local pid st size t0 lines
  size=0; [ -f "$LOG" ] && size=$(($(wc -c < "$LOG")))
  t0=$(date +%s)
  AQUATRANSPORT_DIR="$CFG" DYLD_INSERT_LIBRARIES="$D" "$@" >"$CFG/$name" 2>"$CFG/$name.err" &
  pid=$!; wait $pid; st=$?
  lines=$(tail -c +$((size + 1)) "$LOG" 2>/dev/null | grep -F "[$pid ")
  echo "$lines" > "$CFG/$name.log"
  echo "exit=$st secs=$(($(date +%s) - t0)) bridged=$(echo "$lines" | grep -c 'openssl098: bridged')" \
       "aside=$(echo "$lines" | grep -c 'openssl098: stepped aside')"
}

# Crash reports a process named <name> has left, in both places 10.6 - 10.9 write them.
crashes() {
  local n=0 f
  for f in ~/Library/Logs/DiagnosticReports/"$1"_* /Library/Logs/DiagnosticReports/"$1"_*; do [ -e "$f" ] && n=$((n+1)); done
  echo $n
}

FH="https://$FIXTURE_HOST"
P="$DIR/build/ssl098probe"
CURL=(/usr/bin/curl --max-time 60 -sS)
OSV=$(sw_vers -productVersion 2>/dev/null)

echo "== bridging: the probe, through the engine =="
setup
# The bridge carries SSL_VERIFY_NONE connections (-k); one that asks for peer verification is left
# to 0.9.8, whose own check decides its chain (verify_aside, below).
for a in x86_64 i386; do
  check "$a: probe_nonblocking: -n github.com" "^exit=0 secs=[0-9]+ bridged=1 " \
    "$(run nb.$a arch -$a "$P" -k -n https://github.com/)"
done
check "probe_smallbuf: -b 16384" "^exit=0 .* bridged=1 " "$(run big "$P" -k -b 16384 https://github.com/robots.txt)"
check "probe_smallbuf: -b 7" "^exit=0 .* bridged=1 " "$(run small "$P" -k -b 7 https://github.com/robots.txt)"
check "probe_smallbuf: same body, read 7 bytes at a time" "^sha256: [0-9a-f]{64}$" \
  "$(grep '^sha256:' "$CFG/small" | grep -Fx "$(grep '^sha256:' "$CFG/big")")"
check "zero_return: a close_notify reads as 0, SSL_ERROR_ZERO_RETURN" "^exit=0 .* bridged=1 aside=0 / end: rv=0 err=6$" \
  "$(run zr "$P" -k "$FH:8441/") / $(grep '^end:' "$CFG/zr")"
check "reuse_clear: one SSL, SSL_clear, two servers" "^exit=0 .* bridged=2 aside=0 / \[0\] peer: .*CN=valid \[1\] peer: .*CN=valid2$" \
  "$(run rc "$P" -k -r 2 "$FH:8441/" "$FH:8448/") / $(grep 'peer:' "$CFG/rc" | tr '\n' ' ' | sed 's/ $//')"
# Two threads in a process with no CoreFoundation: before 10.9 the engine must not be the first
# to load it off the main thread (it halts there), so both connections are left to 0.9.8.
# Reuse without SSL_clear: 0.9.8's own SSL_connect clears a finished SSL, so a new socket and a
# new SSL_connect is a new connection -- the second answer must be the second server's.
check "reuse_noclear: one SSL, new fd, no SSL_clear" "^exit=0 .* bridged=2 aside=0 / \\[0\\] peer: .*CN=valid \\[1\\] peer: .*CN=valid2$" \
  "$(run nc "$P" -k -r 2 -N "$FH:8441/" "$FH:8448/") / $(grep 'peer:' "$CFG/nc" | tr '\n' ' ' | sed 's/ $//')"
# SSL_do_handshake on a finished connection is a no-op in 0.9.8 (only SSL_connect starts over):
# the connection goes on, and the response is whole.
check "rehandshake_noop: SSL_do_handshake after SSL_connect" "^exit=0 .* bridged=1 aside=0 / status: HTTP/1.0 200 ok end: rv=0 err=6$" \
  "$(run rh "$P" -k -H "$FH:8441/") / $(grep -E '^(status|end):' "$CFG/rh" | tr '\n' ' ' | sed 's/ $//')"
# SSL_set_fd with the same descriptor after the handshake leaves the same socket, and on stock the
# same connection: it goes on.
check "same_fd: SSL_set_fd again, same descriptor, after the handshake" "^exit=0 .* bridged=1 aside=0 / status: HTTP/1.0 200 ok end: rv=0 err=6$" \
  "$(run sf "$P" -k -S "$FH:8441/") / $(grep -E '^(status|end):' "$CFG/sf" | tr '\n' ' ' | sed 's/ $//')"
# An error left on 0.9.8's queue by an earlier failure (a PEM read) must not turn a non-blocking
# handshake's would-block into SSL_ERROR_SSL: SSL_connect clears the queue first, as 0.9.8's does.
check "stale_error: a leftover 0.9.8 error, then a non-blocking connect" "^exit=0 .* bridged=1 aside=0 / $" \
  "$(run se "$P" -k -n -E "$FH:8441/") / $(grep -v 'GET\|^$' "$CFG/se.err" | head -1)"
# An SSL freed inside libssl (BIO_f_ssl, BIO_CLOSE), where no hook sees it, and a new one at the
# same address: nothing of the first connection may reach the second. The allocator puts it there
# only some of the time, so the case runs until it has (10 tries); every run must pass. 10.9.5's
# does within a few tries; 10.6.8's was not seen to in 10, so there it is reported, not required.
for _ in 1 2 3 4 5 6 7 8 9 10; do
  fa="$(run fa "$P" -k -r 2 -F "$FH:8441/" "$FH:8448/") / $(grep 'peer:' "$CFG/fa" | tr '\n' ' ' | sed 's/ $//')"
  fa="$fa / same=$(grep -c 'same address' "$CFG/fa.err")"
  case "$fa" in *"same=1") break ;; esac
  echo "$fa" | grep -qE '^exit=0 .* bridged=2 aside=0 / ' || break
done
case "$OSV" in 10.[678]*) same="[01]" ;; *) same=1 ;; esac
check "reuse_address: SSL freed inside libssl, new SSL at its address" "^exit=0 .* bridged=2 aside=0 / \\[0\\] peer: .*CN=valid \\[1\\] peer: .*CN=valid2 / same=$same$" "$fa"
# Both SSLs' entries went when 0.9.8 freed them: the one BIO_free freed inside libssl, past the
# SSL_free hook, and the one the probe freed itself.
check "reuse_address: both freed SSLs' entries were reclaimed" "^reclaimed=2$" \
  "reclaimed=$(grep -c 'openssl098: SSL freed; its entry goes' "$CFG/fa.log")"
echo "        reuse_address: the new SSL had the old one's address: ${fa##*same=}"
case "$OSV" in
  10.[678]*) cf_want="bridged=0 aside=2" ;;
  *)         cf_want="bridged=2 aside=0" ;;
esac
check "cf_thread: second threads, no CoreFoundation loaded" "^exit=0 .* $cf_want$" \
  "$(run cf "$P" -k -j 2 "$FH:8441/")"
# Peer verification: left to 0.9.8 whole, so its own check decides, as stock -- trusted, refused,
# and trusted through the keychain alike.
check "verify_aside: SSL_VERIFY_PEER, 8441, left to 0.9.8, trusted as stock" "^exit=0 .* bridged=0 aside=1 / verify: 0 ok$" \
  "$(run vas "$P" -C "$FIXTURES/ca.pem" "$FH:8441/") / $(grep '^verify:' "$CFG/vas")"
check "verify_aside: SSL_VERIFY_PEER, 8444, left to 0.9.8, refused as stock" "^exit=1 .* bridged=0 aside=1$" \
  "$(run var "$P" -C "$FIXTURES/ca.pem" "$FH:8444/")"
grep -q 'stepped aside (peer verification' "$CFG/vas.log"; check "verify_aside: the reason logged is peer verification" "^0$" "$?"
check "verify_none: SSL_VERIFY_NONE, bridged, its chain never reported good" "^exit=0 .* bridged=1 aside=0 / verify: 27 " \
  "$(run vno "$P" -k "$FH:8441/") / $(grep '^verify:' "$CFG/vno")"
case "$OSV" in 10.6*)
  check "verify_on: a chain the keychain trusts (ca2, 10.6 test guest), left to 0.9.8" "^exit=0 .* bridged=0 aside=1 / verify: 0 ok$" \
    "$(run von "$P" "$FH:8448/") / $(grep '^verify:' "$CFG/von")" ;;
esac
# An SSL of the generic SSLv23_method starts as a server's, and 0.9.8's SSL_connect makes it a
# client's (SSL_set_connect_state) before anything else. Ruby 1.8 calls nothing else first.
n0=$(crashes ssl098probe)
check "generic_method: SSLv23_method, no SSL_set_connect_state, 8441, bridged" "^exit=0 .* bridged=1 aside=0$" \
  "$(run pgm "$P" -G -k "$FH:8441/")"
check "generic_method: verifying, 8441, left to 0.9.8, trusted as stock" "^exit=0 .* bridged=0 aside=1 / verify: 0 ok$" \
  "$(run pgv "$P" -G -C "$FIXTURES/ca.pem" "$FH:8441/") / $(grep '^verify:' "$CFG/pgv")"
check "generic_method: verifying, 8444, left to 0.9.8, refused as stock" "^exit=1 .* bridged=0 aside=1$" \
  "$(run pgs "$P" -G -C "$FIXTURES/ca.pem" "$FH:8444/")"
check "generic_method: no crash report" "^0$" "$(($(crashes ssl098probe) - n0))"
# SSL_do_handshake on an SSL with no role is 0.9.8's own failure, "connection type not set": it is
# left to 0.9.8. In connect state it bridges, as SSL_connect does.
check "handshake_no_role: SSL_do_handshake, no role given, left to 0.9.8" "^exit=1 .* bridged=0 aside=1$" \
  "$(run pnr "$P" -h -k "$FH:8441/")"
grep -q "connection type not set" "$CFG/pnr.err"; check "handshake_no_role: 0.9.8's connection type not set" "^0$" "$?"
check "handshake_connect_state: SSL_do_handshake after SSL_set_connect_state, bridged" "^exit=0 .* bridged=1 aside=0$" \
  "$(run pdh "$P" -h -T -k "$FH:8441/")"

case "$OSV" in 10.[678]*)
echo "== bridging: /usr/bin/curl, OpenSSL 0.9.8 on this release =="
# A Mavergreen release asset over 50 MB, and the digest its release publishes (the API's digest).
ASSET=https://github.com/Mavergreen/clang-22/releases/download/22.1.8-mavericks.20/llvm22-dev-22.1.8-mavericks.20-darwin-x86_64.tar.gz
ASSET_SHA=bb06b70a40d18f1d17500dd530a9b1ff552b1c97c88002b38c876c79437cd928
setup
# curl verifies unless -k, and a verifying connection is left to 0.9.8, so these ask with -k.
check "curl_github" "^exit=0 .* bridged=1 " "$(run gh "${CURL[@]}" -k -f -o /dev/null https://github.com/)"
check "i386_curl" "^exit=0 .* bridged=1 " "$(run gh32 arch -i386 "${CURL[@]}" -k -f -o /dev/null https://github.com/)"
run loc "${CURL[@]}" -k -o /dev/null -w '%{redirect_url}' "$ASSET" >/dev/null
check "curl_assets: release-assets.githubusercontent.com" "^exit=0 .* bridged=1 " \
  "$(run ra "${CURL[@]}" -k -f -o /dev/null "$(cat "$CFG/loc")")"
check "curl_claude: downloads.claude.ai" "^exit=0 .* bridged=1 " \
  "$(run cl "${CURL[@]}" -k -f -o /dev/null https://downloads.claude.ai/claude-code-releases/latest)"
check "curl_asset_sha: a release asset, through the redirect" "^exit=0 .* bridged=2 aside=0 / $ASSET_SHA$" \
  "$(run as "${CURL[@]}" -k -f -L -o "$CFG/asset" "$ASSET") / $(shasum -a 256 "$CFG/asset" 2>/dev/null | cut -d' ' -f1)"
check "curl_verify_aside: verifying, 8441, left to 0.9.8, as stock (0)" "^exit=0 .* bridged=0 aside=1$" \
  "$(run cva "${CURL[@]}" -o /dev/null --cacert "$FIXTURES/ca.pem" "$FH:8441/")"
rm -f "$CFG/asset"
# Renegotiation: stock 0.9.8 follows the server's HelloRequest. Passing means either outcome,
# so long as it is clean: completed, or failed with a message -- no crash report, no hang (curl's
# own 30 s limit, exit 28, would be one).
n0=$(crashes curl)
r=$(run rn /usr/bin/curl --max-time 30 -sS -k -o /dev/null "$FH:8447/reneg")
st=${r%% *}; st=${st#exit=}; msg=$(head -1 "$CFG/rn.err")
if [ "$st" = 0 ]; then how=completed; elif [ "$st" != 28 ] && [ -n "$msg" ]; then how="failed cleanly"; else how=unclean; fi
echo "        reneg: $how${msg:+: $msg}"
check "reneg: completes, or fails with a message; no crash, no hang" "^exit=[0-9]+ .* bridged=1 aside=0 (completed|failed cleanly) crashes=0$" \
  "$r $how crashes=$(($(crashes curl) - n0))"
check "curl_error_text: TLS 1.0-only server refused, with a message" "^exit=35 .* bridged=1 .* msg=.+$" \
  "$(run t10 "${CURL[@]}" -k -o /dev/null "$FH:8446/") msg=$(head -1 "$CFG/t10.err")"
setup allow-legacy-tls
check "legacy_flag: reached with allow-legacy-tls" "^exit=0 .* bridged=1 " "$(run t10l "${CURL[@]}" -k -o /dev/null "$FH:8446/")"
setup
check "step_aside_clientcert: 8441 as stock (0), left to 0.9.8" "^exit=0 .* bridged=0 aside=1$" \
  "$(run cc "${CURL[@]}" -o /dev/null --cacert "$FIXTURES/ca.pem" --cert "$FIXTURES/client.pem" --key "$FIXTURES/client-key.pem" "$FH:8441/")"
check "step_aside_clientcert: 8449 requiring one, as stock (0)" "^exit=0 .* bridged=0 aside=1$" \
  "$(run cc2 "${CURL[@]}" -o /dev/null --cacert "$FIXTURES/ca.pem" --cert "$FIXTURES/client.pem" --key "$FIXTURES/client-key.pem" "$FH:8449/")"
;; esac

rm -rf "$CFG"
echo
echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
