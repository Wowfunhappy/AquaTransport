#!/bin/bash
# Per-process test suite for the macOS build. Touches no system state: everything runs
# with DYLD_INSERT_LIBRARIES on individual commands, so nothing here can affect other
# processes or require an install.
#
#   ./build-macos.sh && ./tools/selftest.sh
#
# Needs network access. Uses api.twitter.com as the TLS regression target because stock
# Secure Transport fails it (-9824 on 10.9, -9836 on 10.6) while OpenSSL
# negotiates TLS 1.3 fine.

DIR="$(cd "$(dirname "$0")/.." && pwd)"
T="$DIR/build/stage/usr/share/aquatransport"
D="$T/aquatransport.dylib"
PROBE="$DIR/build/httpsprobe"
URLPROBE="$DIR/build/urlprobe"
ASYNCPROBE="$DIR/build/asyncprobe"
SESSIONPROBE="$DIR/build/sessionprobe"
MULTIPROBE="$DIR/build/multiprobe"
UPLOADPROBE="$DIR/build/uploadprobe"
BIGBUFPROBE="$DIR/build/bigbufprobe"
WRITECONTRACT="$DIR/build/writecontract"
READCONTRACT="$DIR/build/readcontract"
STATECONTRACT="$DIR/build/statecontract"
RELEASECONTRACT="$DIR/build/releasecontract"
ERRORCONTRACT="$DIR/build/errorcontract"
LATECHECK="$DIR/build/latecheck"
POOLPROBE="$DIR/build/poolprobe"
MTLSSRV="$DIR/build/mtlssrv"
MTLSPROBE="$DIR/build/mtlsprobe"
CC=${AQUATRANSPORT_CC:-/usr/bin/clang}
pass=0; fail=0

[ -f "$D" ] || { echo "no build -- run ./build-macos.sh"; exit 1; }
case "$CC" in
  /*) ;;
  *) echo "AQUATRANSPORT_CC must be an absolute path: $CC" >&2; exit 1 ;;
esac
[ -x "$CC" ] || { echo "compiler is not executable: $CC" >&2; exit 1; }

# The "stock fails" cases launch a probe with no library inserted and require it to fail. An
# installed patch loads the library into every process that loads Security, these probes
# included, so those cases turn into passes-that-report-as-failures -- the suite ends up
# measuring the installed patch rather than the build. Refuse to run rather than report a
# confusing result.
#
# The source-anchored validator classifies a genuinely clean host or returns the only trusted
# recovery eligible for a stock fake root. Any partial, stale, or different install refuses here,
# before a stock helper can be rebuilt or executed.
SECBIN=/System/Library/Frameworks/Security.framework/Versions/A/Security
SECORIG="$SECBIN.original"
INSTALLED_DIR=/usr/share/aquatransport
SECURITY_VALIDATOR="$DIR/tools/validate-security-install.sh"
[ -x "$SECURITY_VALIDATOR" ] || { echo "FAIL: missing Security install validator: $SECURITY_VALIDATOR" >&2; exit 1; }
validated_security=$("$SECURITY_VALIDATOR" "$T" "$SECBIN" "$SECORIG" "$INSTALLED_DIR") || exit 1
if [ "$validated_security" != clean ]; then
    SELFTEST_STOCK_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/aquatransport-selftest-stock.XXXXXX") || exit 1
    cleanup_selftest_stock_root() { rm -rf "$SELFTEST_STOCK_ROOT"; }
    selftest_stock_signal() {
        trap - HUP INT TERM
        cleanup_selftest_stock_root
        exit 130
    }
    trap cleanup_selftest_stock_root EXIT
    trap selftest_stock_signal HUP INT TERM
    SELFTEST_STOCK_SECURITY="$SELFTEST_STOCK_ROOT/System/Library/Frameworks/Security.framework/Versions/A"
    mkdir -p "$SELFTEST_STOCK_SECURITY" || exit 1
    cp -p "$validated_security" "$SELFTEST_STOCK_SECURITY/Security" || exit 1
    cmp -s "$validated_security" "$SELFTEST_STOCK_SECURITY/Security" || exit 1
    export DYLD_ROOT_PATH="$SELFTEST_STOCK_ROOT"
    echo "Security.framework is installed from this build; stock probes use its exact trusted fake root."
fi

# Never execute a helper left by another revision or compiler. Each compile publishes by rename,
# so a failed compiler cannot replace the last complete output.
compile_helper() {
    local output=$1 temporary
    shift
    temporary="$output.selftest.$$"
    rm -f "$temporary"
    if ! "$CC" "$@" -o "$temporary"; then
        rm -f "$temporary"
        return 1
    fi
    if ! mv -f "$temporary" "$output"; then
        rm -f "$temporary"
        return 1
    fi
}

compile_helper "$PROBE" -arch x86_64 -arch i386 -mmacosx-version-min=10.6 \
    -Wno-deprecated-declarations "$DIR/tools/httpsprobe.c" \
    -framework CoreFoundation -framework CFNetwork || exit 1
compile_helper "$URLPROBE" -arch x86_64 -arch i386 -mmacosx-version-min=10.6 \
    "$DIR/tools/urlprobe.m" -framework Foundation || exit 1
compile_helper "$ASYNCPROBE" -arch x86_64 -arch i386 -mmacosx-version-min=10.6 \
    "$DIR/tools/asyncprobe.m" -framework Foundation || exit 1
compile_helper "$LATECHECK" -arch x86_64 -arch i386 -mmacosx-version-min=10.6 \
    "$DIR/tools/latecheck.c" || exit 1
compile_helper "$POOLPROBE" -arch x86_64 -mmacosx-version-min=10.6 \
    "$DIR/tools/poolprobe.m" -framework Foundation || exit 1
compile_helper "$MULTIPROBE" -arch x86_64 -arch i386 -mmacosx-version-min=10.6 \
    -Wno-deprecated-declarations "$DIR/tools/multiprobe.c" \
    -framework CoreFoundation -framework CFNetwork || exit 1
compile_helper "$UPLOADPROBE" -arch x86_64 -arch i386 -mmacosx-version-min=10.6 \
    -Wno-deprecated-declarations "$DIR/tools/uploadprobe.c" \
    -framework CoreFoundation -framework CFNetwork || exit 1
# x86_64 only: the >INT_MAX buffer it passes needs a 64-bit size_t to be a distinct case.
compile_helper "$BIGBUFPROBE" -arch x86_64 -mmacosx-version-min=10.6 \
    -Wno-deprecated-declarations "$DIR/tools/bigbufprobe.c" \
    -framework CoreFoundation -framework Security || exit 1
compile_helper "$WRITECONTRACT" -arch x86_64 -mmacosx-version-min=10.6 \
    -Wno-deprecated-declarations "$DIR/tools/writecontract.c" \
    -framework CoreFoundation -framework Security || exit 1
compile_helper "$READCONTRACT" -arch x86_64 -mmacosx-version-min=10.6 \
    -Wno-deprecated-declarations "$DIR/tools/readcontract.c" \
    -framework CoreFoundation -framework Security || exit 1
compile_helper "$STATECONTRACT" -arch x86_64 -mmacosx-version-min=10.6 \
    -Wno-deprecated-declarations "$DIR/tools/statecontract.c" \
    -framework CoreFoundation -framework Security || exit 1
compile_helper "$RELEASECONTRACT" -arch x86_64 -mmacosx-version-min=10.6 \
    -Wno-deprecated-declarations "$DIR/tools/releasecontract.c" \
    -framework CoreFoundation -framework Security || exit 1
compile_helper "$ERRORCONTRACT" -arch x86_64 -mmacosx-version-min=10.6 \
    -Wno-deprecated-declarations "$DIR/tools/errorcontract.c" \
    -framework CoreFoundation -framework Security || exit 1
case "$(sw_vers -productVersion)" in
  10.9*|10.1[0-9]*|1[1-9].*)
    compile_helper "$SESSIONPROBE" -arch x86_64 -mmacosx-version-min=10.9 \
        "$DIR/tools/sessionprobe.m" -framework Foundation || exit 1
    ;;
esac
compile_helper "$MTLSSRV" -mmacosx-version-min=10.6 "$DIR/tools/mtlssrv.c" \
    -I"$DIR/build/openssl/include" "$DIR/build/openssl/lib/libssl.a" \
    "$DIR/build/openssl/lib/libcrypto.a" || exit 1
compile_helper "$MTLSPROBE" -arch x86_64 -mmacosx-version-min=10.6 \
    -Wno-deprecated-declarations "$DIR/tools/mtlsprobe.c" \
    -framework Security -framework CoreFoundation || exit 1

if [ "${AQUATRANSPORT_SELFTEST_BUILD_ONLY:-0}" = 1 ]; then
    echo "PASS: selftest helpers rebuilt from current sources"
    exit 0
fi

# Rules used only by the rewrite tests. example.invalid deliberately does not resolve:
# if the redirect works, DNS is never consulted for it.
mkdir -p "$T"
# Blocks are: scope, from, to.  "*" applies to every process.
cat > "$T/redirects.txt" <<'EOF'
*
https://example.invalid/gone
https://httpbin.org/get?rewritten=yes

*
http://neverssl.com/aquatransport
https://httpbin.org/get?upgraded=yes

urlprobe
https://example.invalid/scoped-to-urlprobe
https://httpbin.org/get?scoped=urlprobe

asyncprobe
https://example.invalid/scoped-elsewhere
https://httpbin.org/get?scoped=wrongapp
EOF
cat > "$T/headers.txt" <<'EOF'
*
https://httpbin.org/headers
X-AquaTransport-Test: hello
EOF
: > "$T/flags.txt"

run() { AQUATRANSPORT_DIR="$T" DYLD_INSERT_LIBRARIES="$D" "$@" 2>&1 | tail -1; }
# Stock Secure Transport rejects api.twitter.com across the whole supported range, but the
# code it reports differs by version: 10.9 gives -9824 (errSSLPeerHandshakeFail), 10.6.8
# gives -9836. Match either, or every "must behave like stock" assertion fails on 10.6 for
# a reason that has nothing to do with what is being tested.
STOCKFAIL="9824|9836"

check() { # check <name> <expected-ERE> <actual>
  if echo "$3" | grep -qE "$2"; then printf "  ok    %s\n" "$1"; pass=$((pass+1));
  else printf "  FAIL  %-42s got: %s\n" "$1" "$3"; fail=$((fail+1)); fi
}

echo "== TLS engine =="
for a in x86_64 i386; do
  check "$a: stock fails api.twitter.com" "$STOCKFAIL" "$(arch -$a "$PROBE" https://api.twitter.com/ 2>&1|tail -1)"
  check "$a: AquaTransport connects api.twitter.com" "^404" "$(run arch -$a "$PROBE" https://api.twitter.com/)"
  check "$a: no regression on cloudflare" "^200" "$(run arch -$a "$PROBE" https://www.cloudflare.com/)"
done

echo "== certificate validation (must still reject) =="
for h in expired self-signed wrong.host untrusted-root; do
  check "rejects $h.badssl.com" "FAIL" "$(run "$PROBE" "https://$h.badssl.com/")"
done
check "accepts valid badssl.com" "^200" "$(run "$PROBE" https://badssl.com/)"

echo "== URL rewriting =="
# Sync and async requests funnel through different CFNetwork entry points
# (CFURLConnectionSendSynchronousRequest vs CFURLConnectionCreateWithProperties), so both
# are covered here. Real apps are async.
for a in x86_64 i386; do
  check "$a: cross-host redirect" "rewritten=yes" "$(run arch -$a "$URLPROBE" 'https://example.invalid/gone')"
  check "$a: cross-host redirect (async)" "rewritten=yes" "$(run arch -$a "$ASYNCPROBE" 'https://example.invalid/gone')"
  check "$a: http->https upgrade"  "upgraded=yes"  "$(run arch -$a "$URLPROBE" 'http://neverssl.com/aquatransport')"
  check "$a: http->https upgrade (async)" "upgraded=yes" "$(run arch -$a "$ASYNCPROBE" 'http://neverssl.com/aquatransport')"
  check "$a: header injection" "X-Aquatransport-Test" \
    "$(AQUATRANSPORT_DIR=$T DYLD_INSERT_LIBRARIES=$D arch -$a "$URLPROBE" https://httpbin.org/headers show 2>&1 | grep -i 'X-Aquatransport-Test' | head -1)"
done

# NSURLSession is 10.9+ and reaches the network without touching any CFURLConnection*
# entry point, so it is only covered by the CFURLRequestCreateMutableCopy hook. Skipped on
# older systems, where the API does not exist.
case "$(sw_vers -productVersion)" in
  10.9*|10.1[0-9]*|1[1-9].*)
    check "NSURLSession: cross-host redirect" "rewritten=yes" \
      "$(run "$SESSIONPROBE" 'https://example.invalid/gone')"
    ;;
  *) echo "  skip  NSURLSession (not present before 10.9)" ;;
esac

echo "== app scoping =="
# The rules file scopes one redirect to "urlprobe" and another to "asyncprobe". A rule must
# fire for the named process and must NOT fire for any other.
check "scoped rule fires for its own app" "scoped=urlprobe" \
  "$(run "$URLPROBE" 'https://example.invalid/scoped-to-urlprobe')"
check "scoped rule ignored by another app" "FAIL" \
  "$(run "$ASYNCPROBE" 'https://example.invalid/scoped-to-urlprobe')"
check "other app's rule not applied here" "FAIL" \
  "$(run "$URLPROBE" 'https://example.invalid/scoped-elsewhere')"
check "and it does fire for that other app" "scoped=wrongapp" \
  "$(run "$ASYNCPROBE" 'https://example.invalid/scoped-elsewhere')"

echo "== flags.txt =="
# A flag is on when its name is a line in flags.txt. Exercise it through "debug", which makes
# the engine log each handshake -- so a log line proves flags.txt is read and honoured.
LOG="/tmp/aquatransport-$(id -u).log"
rm -f "$LOG"
echo debug > "$T/flags.txt"
run "$PROBE" https://api.twitter.com/ >/dev/null
check "debug flag in flags.txt enables logging" "handshake" "$(grep 'httpsprobe\]' "$LOG" 2>/dev/null)"
: > "$T/flags.txt"; rm -f "$LOG"

echo "== loading with no gate =="
# The property the loader design rests on: loaded into a process with no CoreFoundation and no
# Security, the library must pull in neither, and must still work if Secure Transport turns up
# later. Without it, injection would have to wait for Security.framework before it was safe.
for a in x86_64 i386; do
  out=$(arch -$a "$LATECHECK" "$D" 2>&1)
  check "$a: loading pulls in no frameworks" "injected=|loaded\): CF=0 Security=0" "$(echo "$out" | sed -n 2p)"
  check "$a: works when Security arrives later" "HTTP 404" "$(echo "$out" | tail -1)"
done

echo "== process-exit lifecycle =="
# OPENSSL_cleanup must not run while host exit handlers or network threads can still enter the
# engine. The subprocess verifies both that its ClientHello is produced during exit and that
# dyld selected this staged build rather than any AquaTransport installed on the test machine.
exit_result=$(DYLD_ROOT_PATH= AQUATRANSPORT_TEST_DYLD_ROOT_PATH="${SELFTEST_STOCK_ROOT:-}" \
    bash "$DIR/tools/test-openssl-exit.sh" "$D" 2>&1)
check "staged OpenSSL remains live through host exit" "PASS: i386 staged-only" \
  "$(echo "$exit_result" | tail -1)"

echo "== session resumption =="
# Connection 1 is a full handshake; the rest should resume it. Asserted through the debug log
# rather than by timing, so the result does not depend on how fast the network happens to be.
rm -f "$LOG"
echo debug > "$T/flags.txt"
AQUATRANSPORT_DIR="$T" DYLD_INSERT_LIBRARIES="$D" "$MULTIPROBE" https://www.cloudflare.com/robots.txt 3 >/dev/null 2>&1
# Only this probe's lines: the log is shared per-uid with every other patched process.
check "first connection is a full handshake" "full"    "$(grep 'multiprobe\]' "$LOG" 2>/dev/null | grep handshake | head -1)"
check "later connections resume it"          "resumed" "$(grep 'multiprobe\]' "$LOG" 2>/dev/null | grep handshake | sed -n '2,3p')"
: > "$T/flags.txt"; rm -f "$LOG"

# The security property the cache must not break. Resumption skips the certificate message,
# so a resumed session must never become a way round a rejection: every connection to a host
# whose chain the system refuses has to fail, warm cache or not.
for h in wrong.host expired; do
  ok=$(AQUATRANSPORT_DIR="$T" DYLD_INSERT_LIBRARIES="$D" \
       "$MULTIPROBE" "https://$h.badssl.com/" 3 2>&1 | grep -c 'rc=200')
  check "$h.badssl.com rejected on every connection (warm cache)" "^0$" "$ok"
done

echo "== verified-chain cache =="
# The chain cache records successes keyed on (peer name, chain DER), so a chain already
# verified in this process is not verified again. The property it must never break is the
# same one resumption must not break: a host the system refuses has to be refused on every
# connection, however warm the cache is. Four connections rather than three, so a rejection
# has to survive past the point where a success would have been cached and reused.
for h in expired untrusted-root; do
  ok=$(AQUATRANSPORT_DIR="$T" DYLD_INSERT_LIBRARIES="$D" \
       "$MULTIPROBE" "https://$h.badssl.com/" 4 2>&1 | grep -c 'rc=200')
  check "$h.badssl.com rejected on every connection (warm chain cache)" "^0$" "$ok"
done
# And a cached success must not carry to a host it is not for: same CA, different name.
ok=$(AQUATRANSPORT_DIR="$T" DYLD_INSERT_LIBRARIES="$D" "$MULTIPROBE" https://badssl.com/ 2 2>&1 | grep -c 'rc=200')
check "valid badssl.com accepted on both connections" "^2$" "$ok"
ok=$(AQUATRANSPORT_DIR="$T" DYLD_INSERT_LIBRARIES="$D" "$MULTIPROBE" https://wrong.host.badssl.com/ 2 2>&1 | grep -c 'rc=200')
check "wrong.host rejected right after a valid host" "^0$" "$ok"

# It must also actually fire, or the assertions above prove nothing about a cache that is
# silently not caching. Six connections to one host: the first verifies, the rest hit.
rm -f "$LOG"
echo debug > "$T/flags.txt"
AQUATRANSPORT_DIR="$T" DYLD_INSERT_LIBRARIES="$D" "$MULTIPROBE" https://en.wikipedia.org/ 6 >/dev/null 2>&1
nhit=$(grep 'multiprobe\]' "$LOG" 2>/dev/null | grep -c 'verify_chain.*cached ok')
check "chain cache hits after the first verification" "^[1-9]" "$nhit"
: > "$T/flags.txt"; rm -f "$LOG"

echo "== warm connections =="
# Pooled requests reuse one connection, so the peer chain -- and therefore the trust decision --
# cannot change between them. A SecTrustEvaluate is hundreds of milliseconds on an ECDSA chain
# on 10.9 hardware, so it must happen once per connection, not once per request.
rm -f "$LOG"
echo debug > "$T/flags.txt"
AQUATRANSPORT_DIR="$T" DYLD_INSERT_LIBRARIES="$D" "$POOLPROBE" https://www.cloudflare.com/robots.txt 6 >/dev/null 2>&1
# Count only this probe's lines: the log is shared per-uid, so any other patched process on
# the machine writes into it too.
ntrust=$(grep 'poolprobe\]' "$LOG" 2>/dev/null | grep -c build_trust)
nconn=$(grep 'poolprobe\]' "$LOG" 2>/dev/null | grep -c 'handshake ok')
check "trust is evaluated per connection, not per request" "^[0-2] " "$ntrust ($nconn connections)"
: > "$T/flags.txt"; rm -f "$LOG"

echo "== uploads =="
# A request body large enough to fill the socket send buffer, which is the only thing here
# that exercises a blocked write. Every other case sends a request that fits in one record and
# one socket write, so it never reaches the write queue at all.
#
# postman-echo.com is the target because the stock stack can also reach it, which makes the
# stock result the reference: it answers 200 and echoes the body back at every size below.
# Both stream modes are run -- CFNetwork drives writes differently when the stream is scheduled
# on a run loop than when it is read from directly.
for mode in sync async; do
    for mb in 0.01 0.2 3; do
        [ "$mode" = async ] && arg=async || arg=
        check "POST ${mb} MB ($mode)" "^rc=200 " \
              "$(run "$UPLOADPROBE" https://postman-echo.com/post "$mb" $arg | sed 's/.*-> //')"
    done
done

# The sizes a direct Secure Transport caller may pass, which CFNetwork never produces: one
# SSLWrite of a megabyte, and an SSLRead buffer whose length does not fit in an int.
check "large SSLWrite, >INT_MAX SSLRead buffer" "^PASS" "$(run "$BIGBUFPROBE" postman-echo.com 3)"

# What SSLWrite answers when the transport will not take everything. Compared against the
# stock stack itself rather than against a fixture, so it stays a statement about matching
# Secure Transport rather than about numbers someone wrote down once. The byte counts are
# dropped from the comparison: they differ by record framing, which is not part of the
# contract. Everything that is -- the status, *processed, and how many times the transport was
# asked -- has to agree exactly.
cw_stock=$("$WRITECONTRACT" postman-echo.com 2>&1 | grep -E '^  ' | sed 's/ cb_took=[0-9]*//')
cw_eng=$(AQUATRANSPORT_DIR="$T" DYLD_INSERT_LIBRARIES="$D" "$WRITECONTRACT" postman-echo.com 2>&1 \
         | grep -E '^  ' | sed 's/ cb_took=[0-9]*//')
check "blocked-write contract matches stock" "^identical$" \
  "$([ -n "$cw_stock" ] && [ "$cw_stock" = "$cw_eng" ] && echo identical || echo differs)"
[ "$cw_stock" = "$cw_eng" ] || diff <(echo "$cw_stock") <(echo "$cw_eng") | sed 's/^/        /'

# The same for SSLRead: whether a short read is noErr or a would-block, and whether what is
# left over is advertised. How many transport reads it takes to assemble one record is framing
# rather than contract, so cb_calls is dropped from the comparison the way cb_took is above.
#
# The transferred byte count goes too, and for a different reason: the first case reads a live
# response, so how much of it has arrived by then is a property of the network that run, not of
# the stack -- two stock runs disagree on it. What the case is actually asking, whether the read
# came back short or full, is compared through the word the probe prints beside the count.
cr_strip='s/ cb_calls=[0-9]*//; s/processed=[0-9]* */processed=N /'
cr_stock=$("$READCONTRACT" postman-echo.com 2>&1 | grep -E '^  ' | sed "$cr_strip")
cr_eng=$(AQUATRANSPORT_DIR="$T" DYLD_INSERT_LIBRARIES="$D" "$READCONTRACT" postman-echo.com 2>&1 \
         | grep -E '^  ' | sed "$cr_strip")
check "short-read contract matches stock" "^identical$" \
  "$([ -n "$cr_stock" ] && [ "$cr_stock" = "$cr_eng" ] && echo identical || echo differs)"
[ "$cr_stock" = "$cr_eng" ] || diff <(echo "$cr_stock") <(echo "$cr_eng") | sed 's/^/        /'

# The same for SSLGetSessionState, through a handshake that pauses for server authentication.
# native-tls needs kSSLHandshake at that pause, or it will not fetch the peer trust. Nothing in
# the output depends on the network, so it is compared whole.
cs_stock=$("$STATECONTRACT" postman-echo.com 2>&1 | grep -E '^  ')
cs_eng=$(AQUATRANSPORT_DIR="$T" DYLD_INSERT_LIBRARIES="$D" "$STATECONTRACT" postman-echo.com 2>&1 | grep -E '^  ')
check "session-state contract matches stock" "^identical$" \
  "$([ -n "$cs_stock" ] && [ "$cs_stock" = "$cs_eng" ] && echo identical || echo differs)"
[ "$cs_stock" = "$cs_eng" ] || diff <(echo "$cs_stock") <(echo "$cs_eng") | sed 's/^/        /'

# The same for a context ended with CFRelease alone, as security-framework ends every context:
# the next context the allocator puts at its address must send a fresh context's ClientHello,
# as it does on the stock stack, and so must a live context while many others are released that
# way. Nothing here uses the network.
cx_stock=$("$RELEASECONTRACT" 2>&1 | grep -E '^  ')
cx_eng=$(AQUATRANSPORT_DIR="$T" DYLD_INSERT_LIBRARIES="$D" "$RELEASECONTRACT" 2>&1 | grep -E '^  ')
check "released-context contract matches stock" "^identical$" \
  "$([ -n "$cx_stock" ] && [ "$cx_stock" = "$cx_eng" ] && echo identical || echo differs)"
[ "$cx_stock" = "$cx_eng" ] || diff <(echo "$cx_stock") <(echo "$cx_eng") | sed 's/^/        /'

# The same for what SSLHandshake returns when the handshake fails: one local listener per
# refusal, each a fixed answer to the ClientHello. Callers branch on the code, as Codex does
# on -9836 to retry with its own TLS stack. Nothing here uses the network.
ce_stock=$("$ERRORCONTRACT" 2>&1 | grep -E '^  ')
ce_eng=$(AQUATRANSPORT_DIR="$T" DYLD_INSERT_LIBRARIES="$D" "$ERRORCONTRACT" 2>&1 | grep -E '^  ')
check "handshake-failure contract matches stock" "^identical$" \
  "$([ -n "$ce_stock" ] && [ "$ce_stock" = "$ce_eng" ] && echo identical || echo differs)"
[ "$ce_stock" = "$ce_eng" ] || diff <(echo "$ce_stock") <(echo "$ce_eng") | sed 's/^/        /'

echo "== client certificates =="
# Whether the certificate the client was given actually reaches the server. A client that
# sends an empty Certificate message still completes a TLS 1.3 handshake -- the client
# finishes before the server has answered -- so "HANDSHAKE OK" on this side proves nothing
# and the server has to be the one asked. mtlssrv reports what it received.
#
# The RSA-1024 identity is the case that matters. OpenSSL's security level judges the
# certificate we send by the same bar as the peer's, and at the default level it drops a
# 1024-bit key: the handshake then completes with no certificate sent and the server rejects
# the connection afterwards. That is what stopped apsd from connecting to Apple's push
# courier, whose device identity is RSA-1024, and with it iMessage. The RSA-2048 row is the
# control -- same CA, same server, same path -- and was never affected.
if "$DIR/tools/mtlstest/make.sh" >/dev/null 2>&1; then
  W="$DIR/tools/mtlstest/work"
  port=14443
  for bits in 2048 1024; do
    out="$DIR/build/mtlssrv-$bits.out"
    : > "$out"
    "$MTLSSRV" "$port" "$W/server.crt" "$W/server.key" "$W/ca.crt" > "$out" 2>/dev/null &
    srvpid=$!
    # Wait for the port rather than sleeping: the server prints LISTENING once it is accepting.
    for _ in $(seq 1 50); do grep -q LISTENING "$out" && break; sleep 0.1; done
    run "$MTLSPROBE" 127.0.0.1 "$port" "$W/client$bits.p12" test123 > /dev/null 2>&1
    wait $srvpid 2>/dev/null
    check "RSA-$bits client certificate reaches the server" "CLIENT_CERT" "$(grep CLIENT "$out")"
    rm -f "$out"
    port=$((port+1))
  done
  rm -rf "$W"
else
  echo "  skip  no /usr/bin/openssl to build the test CA"
fi

echo "== deny list =="
# Trust services intentionally use AquaTransport's modern TLS transport. Verify
# that the explicit deny list still leaves a named process on the stock stack.
cp "$PROBE" "$DIR/build/ocspd"
printf 'ocspd\n' > "$T/disabled.txt"
check "process named ocspd is skipped" "$STOCKFAIL" "$(run "$DIR/build/ocspd" https://api.twitter.com/)"
rm -f "$DIR/build/ocspd"

echo
echo "$pass passed, $fail failed"
[ "$fail" = "0" ]
