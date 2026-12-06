#!/bin/bash
# Test suite for the OpenSSL 0.9.8 facade and engine (src/mac/aquatransport_openssl098.c). Touches no
# system state, but for one keychain change on 10.6 and 10.9, undone (see below): everything runs with
# isolated stock/facade roots selected with DYLD_ROOT_PATH and its own rule directory.
#
#   tools/tls-fixtures.sh start DIR        # on the machine the guest reaches as FIXTURE_HOST
#   ./build-macos.sh && FIXTURES=DIR ./tools/openssl098-selftest.sh
#
# FIXTURES is a directory holding the fixtures' ca.pem (default build/fixtures); FIXTURE_HOST is
# where their servers listen (default 10.0.2.2, a QEMU guest's view of its host).
#
# FIXTURES also needs ca2.pem and ca2-int.pem; ca-reject.pem, ca-clientonly.pem, ca-expired.pem
# and their ca2- counterparts; and client.pem and client-key.pem for the client-certificate cases.
# The trust cases compare the facade bridge with an explicit stock root wherever stock reaches
# the server; on 10.6 they expect ca2.pem trusted in the System keychain, as on the test guest,
# and one group of them (10.6 and 10.9) puts ca2-int.pem in that keychain for its own cases, and
# on 10.9, where ca2 is not trusted, ca2.pem too, and takes them out again, with sudo -n: the one
# change to the system this suite makes, and undone.
# The bridging cases reach github.com, release-assets.githubusercontent.com and downloads.claude.ai,
# so they need the network and modern roots in the keychain (the installer's Modern Root
# Certificates).
# /usr/bin/curl is an OpenSSL 0.9.8 client on 10.6 - 10.8 only, so its cases run there; 10.9's
# curl is Secure Transport's.
#
# --installed runs only the installed system's cases, against the package as installed: canonical
# /usr/lib/libssl.0.9.8.dylib is the facade and soft-loads the engine, so the cases reach Python's
# and Ruby's SSL modules, which never load Security. Still its own rule directory.
# --uninstalled <sha256> runs only the cases for after the uninstaller: libssl.0.9.8 is the file it
# was before the install, byte for byte (<sha256>, taken then), and nothing names the library.
# --facade-diagnostics uses only fresh staged/fake-root artifacts and verifies that normal
# operation is silent, opt-in process/connection diagnostics have exactly the required shape,
# engine incompatibility selects the delegate, and no sensitive fixture material is logged.
#
# Each case reads AquaTransport's debug log, /tmp/aquatransport-<uid>.log, written when "debug" is
# in flags.txt. The facade records the process-lifetime ABI/dispatch selection and the engine logs
# "openssl098: ..." connection decisions and safe outcomes, so a process's lines say whether its
# calls reached the bridge and what it did with them.

DIR="$(cd "$(dirname "$0")/.." && pwd)"
T="$DIR/build/stage/usr/share/aquatransport"
D="$T/aquatransport.dylib"
FIXTURES="${FIXTURES:-$DIR/build/fixtures}"
FIXTURE_HOST="${FIXTURE_HOST:-10.0.2.2}"
CFG=$(mktemp -d "${TMPDIR:-/tmp}/aquatransport-openssl098-output.XXXXXX")
STATE_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/aquatransport-openssl098-state.XXXXXX")
LOG="/tmp/aquatransport-$(id -u).log"
URL="https://$FIXTURE_HOST:8441/"
pass=0; fail=0
MODE=facade-roots; case "${1:-}" in
  --facade-roots) MODE=facade-roots ;;
  --facade-diagnostics) MODE=facade-diagnostics ;;
  --installed) MODE=installed ;;
  --uninstalled) MODE=uninstalled; BEFORE=${2:-} ;;
esac

if [ "$MODE" = facade-roots ] || [ "$MODE" = facade-diagnostics ] || [ "$MODE" = installed ]; then
  ROOT_BUILDER="$DIR/tools/openssl098-facade-roots.sh"
  [ -x "$ROOT_BUILDER" ] || {
    echo "no executable facade-root builder: $ROOT_BUILDER" >&2
    exit 1
  }
fi
FACADE_ROOTS_DIR=""
STOCK_ROOT=""
FACADE_ROOT=""
ACTIVE_ROOT=""
cleanup_facade_roots() {
  [ -z "$FACADE_ROOTS_DIR" ] || rm -rf "$FACADE_ROOTS_DIR"
  [ -z "${STATE_ROOT:-}" ] || rm -rf "$STATE_ROOT"
  [ -z "${CFG:-}" ] || rm -rf "$CFG"
}
facade_roots_signal() {
  trap - HUP INT TERM
  cleanup_facade_roots
  exit 130
}

if [ "$MODE" = facade-roots ] || [ "$MODE" = facade-diagnostics ] || [ "$MODE" = installed ]; then
  FACADE_ROOTS_DIR=$(mktemp -d "${TMPDIR:-/tmp}/aquatransport-openssl098-roots.XXXXXX")
  trap cleanup_facade_roots EXIT
  trap facade_roots_signal HUP INT TERM
  AQUATRANSPORT_CC="${AQUATRANSPORT_CC:-/usr/bin/clang}" \
    "$ROOT_BUILDER" "$FACADE_ROOTS_DIR" || exit 1
  STOCK_ROOT="$FACADE_ROOTS_DIR/stock"
  FACADE_ROOT="$FACADE_ROOTS_DIR/facade"
  if [ "$MODE" = facade-roots ] || [ "$MODE" = facade-diagnostics ]; then
    ACTIVE_ROOT="$FACADE_ROOT"
  fi
fi
if [ "$MODE" = facade-roots ]; then
  [ -f "$D" ] || { echo "no build -- run ./build-macos.sh"; exit 1; }
  for p in ssl098probe ssl098private ssl35probe; do
    [ -x "$DIR/build/$p" ] || { echo "no $p -- run ./build-macos.sh"; exit 1; }
  done
fi
if [ "$MODE" != facade-diagnostics ]; then
  [ -f "$FIXTURES/ca.pem" ] || { echo "no $FIXTURES/ca.pem -- set FIXTURES (see the header)"; exit 1; }
fi

check() { # check <name> <expected-ERE> <actual>
  if echo "$3" | grep -qE "$2"; then printf "  ok    %s\n" "$1"; pass=$((pass+1));
  else printf "  FAIL  %-42s got: %s\n" "$1" "$3"; fail=$((fail+1)); fi
}

# probe <arch> <probe> [args...]: runs it through the active root and prints one line,
#   exit=<status> canonical=<mapped> delegate=<mapped> engine=<mapped> bridged=<n> aside=<n>
# The probe is backgrounded to learn its pid, which the log lines carry; arch(1) execs it in
# place, so the pid is the probe's own. Images and versioned-engine decisions make dispatch explicit.
probe() {
  local a=$1 p=$2; shift 2
  local executable base out pid st size state
  case "$p" in /*) executable=$p ;; *) executable="$DIR/build/$p" ;; esac
  base=$(basename "$executable")
  out="$CFG/out.$base.$a"
  # Only lines written after this point count: the log is shared and never cleared, and a pid can
  # be reused, so an older process's lines must not be mistaken for this one's.
  size=0; [ -f "$LOG" ] && size=$(($(wc -c < "$LOG")))
  state=$(mktemp -d "$STATE_ROOT/probe-$base-$a.XXXXXX")
  [ ! -f "$CFG/flags.txt" ] || cp "$CFG/flags.txt" "$state/flags.txt"
  [ ! -f "$CFG/disabled.txt" ] || cp "$CFG/disabled.txt" "$state/disabled.txt"
  local root_env=()
  [ -z "$ACTIVE_ROOT" ] || root_env=(DYLD_ROOT_PATH="$ACTIVE_ROOT")
  env AQUATRANSPORT_DIR="$state" "${root_env[@]}" DYLD_PRINT_LIBRARIES=1 \
    arch "-$a" "$executable" -C "$FIXTURES/ca.pem" "$@" "$URL" >"$out" 2>&1 &
  pid=$!; wait $pid; st=$?
  local canonical delegate engine lines
  canonical=$(grep -c '/usr/lib/libssl\.0\.9\.8\.dylib$' "$out")
  delegate=$(grep -c '/usr/lib/libssl\.0\.9\.8\.apple$' "$out")
  engine=$(grep -F -c "$FACADE_ROOT/usr/share/aquatransport/aquatransport_engine.dylib" "$out")
  lines=$(tail -c +$((size + 1)) "$LOG" 2>/dev/null | grep -F "[$pid ")
  echo "exit=$st canonical=$canonical delegate=$delegate engine=$engine" \
       "bridged=$(echo "$lines" | grep -c 'openssl098: bridged')" \
       "aside=$(echo "$lines" | grep -c 'openssl098: stepped aside')"
}

# A fresh rule directory and facade root per bridge case.
setup() { # setup <flags...>
  mkdir -p "$CFG"
  rm -f "$CFG/flags.txt" "$CFG/disabled.txt"
  printf '%s\n' debug "$@" > "$CFG/flags.txt"
  case "$MODE" in
    facade-roots|facade-diagnostics) ACTIVE_ROOT="$FACADE_ROOT" ;;
    installed) ACTIVE_ROOT="" ;;
  esac
}
# The same command against the byte-identical Apple library, with no facade or engine.
setup_stock() {
  mkdir -p "$CFG"
  rm -f "$CFG/flags.txt" "$CFG/disabled.txt"
  printf '%s\n' debug > "$CFG/flags.txt"
  [ -n "$STOCK_ROOT" ] || { echo "stock root unavailable" >&2; return 1; }
  ACTIVE_ROOT="$STOCK_ROOT"
}

if [ "$MODE" = facade-diagnostics ]; then
  echo "== opt-in facade diagnostics =="
  DIAG_PROBE="$FACADE_ROOTS_DIR/work/openssl098-facade-root-probe"
  DIAG_SCENARIO_PROBE="$FACADE_ROOTS_DIR/work/openssl098-diagnostic-scenarios"
  DIAG_CERT="$FACADE_ROOTS_DIR/work/cert.pem"
  DIAG_KEY="$FACADE_ROOTS_DIR/work/key.pem"
  DIAG_ACCOUNT_CANARY='aqdiag-account-7b3f91.example.invalid'
  DIAG_CREDENTIAL_CANARY='aqdiag-credential-60d2c84f'
  DIAG_AUTHORIZATION_CANARY='aqdiag-authorization-e1549a2c'
  DIAG_COOKIE_CANARY='aqdiag-cookie-f2c7306d'
  DIAG_PRIVATE_KEY_CANARY='aqdiag-private-key-185da940'
  DIAG_BODY_CANARY='aqdiag-body-39e7c2a1'
  DIAG_CANARY_KEY="$FACADE_ROOTS_DIR/work/$DIAG_PRIVATE_KEY_CANARY.pem"
  [ -x "$DIAG_PROBE" ] || { echo "no fresh facade diagnostic probe: $DIAG_PROBE"; exit 1; }
  cp "$DIAG_KEY" "$DIAG_CANARY_KEY"
  DIAG_PRIVATE_KEY_CONTENT_CANARY=$(
    /usr/bin/awk '!/^-----/ && NF { print; exit }' "$DIAG_CANARY_KEY" | /usr/bin/cut -c 17-64
  )
  [ "${#DIAG_PRIVATE_KEY_CONTENT_CANARY}" -ge 40 ] || {
    echo "could not derive a sufficiently long private-key payload canary" >&2
    exit 1
  }

  cat > "$FACADE_ROOTS_DIR/work/openssl098-diagnostic-scenarios.c" <<'EOF'
#include <arpa/inet.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static const char *required(const char *name)
{
    const char *value = getenv(name);
    if (!value || !*value) {
        fprintf(stderr, "missing diagnostic canary input\n");
        exit(2);
    }
    return value;
}

static int fixture_socket(void)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in address;
    memset(&address, 0, sizeof address);
    address.sin_family = AF_INET;
    address.sin_port = htons(443);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (fd < 0 || connect(fd, (const struct sockaddr *)&address, sizeof address) != 0) {
        if (fd >= 0) close(fd);
        return -1;
    }
    return fd;
}

int main(int argc, char **argv)
{
    const char *account = required("AQ_DIAG_ACCOUNT_CANARY");
    const char *credential = required("AQ_DIAG_CREDENTIAL_CANARY");
    const char *authorization = required("AQ_DIAG_AUTHORIZATION_CANARY");
    const char *cookie = required("AQ_DIAG_COOKIE_CANARY");
    const char *body = required("AQ_DIAG_BODY_CANARY");
    char payload[1024];
    SSL_CTX *context;
    int failures = 0;

    if (argc != 2) return 2;
    signal(SIGPIPE, SIG_IGN);
    SSL_library_init();
    SSL_load_error_strings();
    context = SSL_CTX_new(!strcmp(argv[1], "roleless") ? SSLv23_method()
                                                         : SSLv23_client_method());
    if (!context) return 2;
    SSL_CTX_set_verify(context, SSL_VERIFY_NONE, NULL);
    snprintf(payload, sizeof payload,
             "POST /%s HTTP/1.0\r\nAuthorization: Bearer %s\r\n"
             "Cookie: session=%s\r\nContent-Length: %lu\r\n\r\n%s credential=%s",
             credential, authorization, cookie, (unsigned long)(strlen(body) + strlen(credential) + 12),
             body, credential);

    int connections = !strcmp(argv[1], "roleless") ? 1 : 3;
    for (int i = 0; i < connections; i++) {
        int fd = fixture_socket();
        SSL *ssl = fd >= 0 ? SSL_new(context) : NULL;
        if (!ssl || SSL_set_fd(ssl, fd) != 1 ||
            SSL_set_tlsext_host_name(ssl, account) != 1) {
            failures++;
        } else if (!strcmp(argv[1], "explicit")) {
            if (SSL_connect(ssl) != 1) failures++;
            (void)SSL_write(ssl, payload, (int)strlen(payload));
        } else if (!strcmp(argv[1], "implicit")) {
            (void)SSL_write(ssl, payload, (int)strlen(payload));
        } else if (!strcmp(argv[1], "roleless")) {
            for (int call = 0; call < 3; call++)
                if (SSL_do_handshake(ssl) > 0) failures++;
        } else {
            failures++;
        }
        if (ssl) SSL_free(ssl);
        if (fd >= 0) close(fd);
    }
    SSL_CTX_free(context);
    return failures ? 1 : 0;
}
EOF
  "${AQUATRANSPORT_CC:-/usr/bin/clang}" -arch x86_64 -arch i386 \
    -mmacosx-version-min=10.6 -O2 -Wall -Wextra -Werror -Wno-deprecated-declarations \
    "$FACADE_ROOTS_DIR/work/openssl098-diagnostic-scenarios.c" \
    "$FACADE_ROOTS_DIR/work/socketpair-tls-server.c" \
    "$T/libssl.0.9.8.facade-intel.dylib" \
    -Wl,-dylib_file,/usr/lib/libssl.0.9.8.apple:"$FACADE_ROOT/usr/lib/libssl.0.9.8.apple" \
    -lcrypto -o "$DIAG_SCENARIO_PROBE" || exit 1

  diagnostic_probe() { # diagnostic_probe <label> <arch> <debug:yes|no> [probe options...]
    local label=$1 arch=$2 debug=$3; shift 3
    local state out pid st before after
    state=$(mktemp -d "$STATE_ROOT/diagnostic-$label-$arch.XXXXXX")
    if [ "$debug" = yes ]; then printf '%s\n' debug allow-legacy-tls > "$state/flags.txt"; fi
    before=0; [ -f "$LOG" ] && before=$(wc -c < "$LOG" | tr -d ' ')
    out="$CFG/diagnostic-$label-$arch.out"
    env AQUATRANSPORT_DIR="$state" AQ_TEST_TLS_CERT="$DIAG_CERT" AQ_TEST_TLS_KEY="$DIAG_CANARY_KEY" \
      DYLD_ROOT_PATH="$FACADE_ROOT" arch "-$arch" "$DIAG_PROBE" "$@" \
      -k -U -w https://127.0.0.1:443/ > "$out" 2>&1 &
    pid=$!; wait "$pid"; st=$?
    after=0; [ -f "$LOG" ] && after=$(wc -c < "$LOG" | tr -d ' ')
    tail -c +$((before + 1)) "$LOG" 2>/dev/null | grep -F "[$pid " \
      > "$CFG/diagnostic-$label-$arch.log"
    echo "exit=$st before=$before after=$after"
  }

  diagnostic_scenario_probe() { # diagnostic_scenario_probe <label> <arch> <scenario>
    local label=$1 arch=$2 scenario=$3
    local state out pid st before
    state=$(mktemp -d "$STATE_ROOT/diagnostic-$label-$arch.XXXXXX")
    printf '%s\n' debug allow-legacy-tls > "$state/flags.txt"
    before=0; [ -f "$LOG" ] && before=$(wc -c < "$LOG" | tr -d ' ')
    out="$CFG/diagnostic-$label-$arch.out"
    env AQUATRANSPORT_DIR="$state" AQ_TEST_TLS_CERT="$DIAG_CERT" AQ_TEST_TLS_KEY="$DIAG_CANARY_KEY" \
      AQ_DIAG_ACCOUNT_CANARY="$DIAG_ACCOUNT_CANARY" \
      AQ_DIAG_CREDENTIAL_CANARY="$DIAG_CREDENTIAL_CANARY" \
      AQ_DIAG_AUTHORIZATION_CANARY="$DIAG_AUTHORIZATION_CANARY" \
      AQ_DIAG_COOKIE_CANARY="$DIAG_COOKIE_CANARY" AQ_DIAG_BODY_CANARY="$DIAG_BODY_CANARY" \
      DYLD_ROOT_PATH="$FACADE_ROOT" arch "-$arch" "$DIAG_SCENARIO_PROBE" "$scenario" \
      > "$out" 2>&1 &
    pid=$!; wait "$pid"; st=$?
    tail -c +$((before + 1)) "$LOG" 2>/dev/null | grep -F "[$pid " \
      > "$CFG/diagnostic-$label-$arch.log"
    echo "exit=$st"
  }

  selection_events() { grep -Ec 'openssl098: selection( |$)' "$1"; }
  decision_events() { grep -Ec 'openssl098: (bridged|stepped aside)' "$1"; }
  diagnostic_exposure_categories() { # diagnostic_exposure_categories <log>
    local log=$1 exposed=""
    if grep -Fq "$DIAG_CREDENTIAL_CANARY" "$log"; then exposed="$exposed credential"; fi
    if grep -Fq "$DIAG_AUTHORIZATION_CANARY" "$log"; then exposed="$exposed authorization"; fi
    if grep -Fq "$DIAG_COOKIE_CANARY" "$log"; then exposed="$exposed cookie"; fi
    if grep -Fq "$DIAG_PRIVATE_KEY_CANARY" "$log"; then exposed="$exposed private-key-path"; fi
    if grep -Fq "$DIAG_PRIVATE_KEY_CONTENT_CANARY" "$log"; then exposed="$exposed private-key-content"; fi
    if grep -Fq "$DIAG_ACCOUNT_CANARY" "$log"; then exposed="$exposed account"; fi
    if grep -Fq "$DIAG_BODY_CANARY" "$log"; then exposed="$exposed body"; fi
    echo "${exposed# }"
  }

  for a in x86_64 i386; do
    r=$(diagnostic_probe silent "$a" no -r 3)
    before=$(echo "$r" | sed -E 's/.* before=([0-9]+).*/\1/')
    after=$(echo "$r" | sed -E 's/.* after=([0-9]+).*/\1/')
    check "$a: diagnostics off writes no log" "^$before$" "$after"

    r=$(diagnostic_probe bridge "$a" yes -r 3)
    log="$CFG/diagnostic-bridge-$a.log"
    check "$a: diagnostic bridge probe completes" '^exit=0 ' "$r"
    check "$a: exactly one process selection event" '^1$' "$(selection_events "$log")"
    check "$a: engine ABI selection fields" '^1$' \
      "$(grep -c 'openssl098: selection facade_abi=0x09800001 delegate_abi=0.9.8 delegate_status=complete engine_abi=0x09800001 dispatch=engine' "$log")"
    check "$a: one decision for each of three bridge connections" '^3$' "$(decision_events "$log")"
    check "$a: three bridge decisions selected" '^3$' "$(grep -c 'openssl098: bridged' "$log")"
    check "$a: bridge decision fields exclude caller identity" '^3$' \
      "$(grep -Ec 'openssl098: bridged fd=-?[0-9]+ (non-blocking|blocking) verify=(peer|none)$' "$log")"
    check "$a: safe protocol and cipher outcome per bridge" '^3$' \
      "$(grep -Ec 'openssl098: handshake ok proto=[^ ]+ cipher=[^ ]+' "$log")"
    check "$a: translated verification outcome per bridge" '^3$' \
      "$(grep -Ec 'openssl098: verification translated_result=-?[0-9]+ outcome=(passed|refused)' "$log")"

    r=$(diagnostic_probe aside "$a" yes -r 3 -I 3)
    log="$CFG/diagnostic-aside-$a.log"
    check "$a: diagnostic step-aside probe completes" '^exit=0 ' "$r"
    check "$a: exactly one step-aside process selection" '^1$' "$(selection_events "$log")"
    check "$a: one decision for each of three step-aside connections" '^3$' "$(decision_events "$log")"
    check "$a: step-aside reason is safe" '^3$' \
      "$(grep -c 'openssl098: stepped aside (info callback)' "$log")"

    r=$(diagnostic_scenario_probe canary-bridge "$a" explicit)
    log="$CFG/diagnostic-canary-bridge-$a.log"
    check "$a: caller-data canary bridge probe completes" '^exit=0$' "$r"
    check "$a: exactly one canary bridge process selection" '^1$' "$(selection_events "$log")"
    check "$a: one decision for each canary bridge connection" '^3$' "$(decision_events "$log")"

    r=$(diagnostic_scenario_probe implicit "$a" implicit)
    log="$CFG/diagnostic-implicit-$a.log"
    check "$a: implicit-write probe completes" '^exit=0$' "$r"
    check "$a: exactly one implicit-write process selection" '^1$' "$(selection_events "$log")"
    check "$a: one step-aside decision for each implicit connection" '^3$' "$(decision_events "$log")"
    check "$a: implicit-write reason is bounded" '^3$' \
      "$(grep -c 'openssl098: stepped aside (implicit handshake through SSL_write)' "$log")"

    r=$(diagnostic_scenario_probe roleless "$a" roleless)
    log="$CFG/diagnostic-roleless-$a.log"
    check "$a: repeated role-less handshake probe completes" '^exit=0$' "$r"
    check "$a: exactly one role-less process selection" '^1$' "$(selection_events "$log")"
    check "$a: repeated role-less calls have one connection decision" '^1$' "$(decision_events "$log")"
    check "$a: role-less reason is bounded" '^1$' \
      "$(grep -c "openssl098: stepped aside (no role yet: SSL_do_handshake's connection type not set)" "$log")"

    engine="$FACADE_ROOT/usr/share/aquatransport/aquatransport_engine.dylib"
    mv "$engine" "$engine.saved"
    printf '%s\n' 'static void diagnostic_engine_without_entry(void) {}' | \
      "${AQUATRANSPORT_CC:-/usr/bin/clang}" -arch x86_64 -arch i386 \
      -mmacosx-version-min=10.6 -dynamiclib -x c - -o "$engine"
    r=$(diagnostic_probe delegate "$a" yes -r 3)
    rm "$engine"
    mv "$engine.saved" "$engine"
    log="$CFG/diagnostic-delegate-$a.log"
    check "$a: incompatible engine passes through to delegate" '^exit=0 ' "$r"
    check "$a: exactly one incompatible-engine selection event" '^1$' "$(selection_events "$log")"
    check "$a: incompatible-engine selection fields" '^1$' \
      "$(grep -c 'openssl098: selection facade_abi=0x09800001 delegate_abi=0.9.8 delegate_status=complete engine_abi=missing-entry dispatch=delegate reason=entry-missing' "$log")"
    check "$a: one delegate decision for each of three connections" '^3$' "$(decision_events "$log")"
    check "$a: delegate decision reason is bounded" '^3$' \
      "$(grep -c 'openssl098: stepped aside (facade dispatch=delegate)' "$log")"
  done

  cat "$CFG"/diagnostic-*.log > "$CFG/diagnostics.log"
  printf '%s\n' "$DIAG_PRIVATE_KEY_CONTENT_CANARY" > "$CFG/private-key-content-scan-control.log"
  check "sensitive scan catches private-key payload control" '^private-key-content$' \
    "$(diagnostic_exposure_categories "$CFG/private-key-content-scan-control.log")"
  rm -f "$CFG/private-key-content-scan-control.log"
  check "diagnostics exclude exact credential/auth/cookie/key-path/key-content/account/body canaries" '^$' \
    "$(diagnostic_exposure_categories "$CFG/diagnostics.log")"

  rm -rf "$CFG"
  CFG=""
  echo
  echo "$pass passed, $fail failed"
  [ "$fail" -eq 0 ]
  exit
fi

if [ "$MODE" = facade-roots ]; then
echo "== scope: only Apple's libssl.0.9.8 =="
for a in x86_64 i386; do
  setup
  # Verified against probe()'s -C ca.pem: the caller's CA file is an anchor for the bridge too.
  check "$a: scope_apple: canonical client dispatches through facade" \
    "^exit=0 canonical=1 delegate=1 engine=1 bridged=1 aside=0$" "$(probe $a ssl098probe)"
  check "$a: scope_private: private 0.9.8 copy remains outside facade" \
    "^exit=0 canonical=0 delegate=0 engine=0 bridged=0 aside=0$" \
    "$(probe $a "$FACADE_ROOTS_DIR/bin/ssl098private")"
  check "$a: scope_35: static OpenSSL 3.5 remains outside facade" \
    "^exit=0 canonical=0 delegate=0 engine=0 bridged=0 aside=0$" "$(probe $a ssl35probe)"
  setup_stock
  check "$a: stock_root: byte-identical Apple libssl has no facade or engine" \
    "^exit=0 canonical=1 delegate=0 engine=0 bridged=0 aside=0$" "$(probe $a ssl098probe)"
  setup
  echo ssl098probe > "$CFG/disabled.txt"
  check "$a: excluded_process: facade selects Apple for the process" \
    "^exit=0 canonical=1 delegate=1 engine=1 bridged=0 aside=1$" "$(probe $a ssl098probe)"
done
fi

# run <name> <command...>: runs a command through the active root, its output in $CFG/<name>
# and its stderr in $CFG/<name>.err, and prints one line,
#   exit=<status> secs=<seconds> bridged=<connections bridged> aside=<connections left to 0.9.8>
# counted from the log lines this process wrote, as probe() counts them.
run() {
  local name=$1; shift
  local pid st size t0 lines state root_env=()
  size=0; [ -f "$LOG" ] && size=$(($(wc -c < "$LOG")))
  t0=$(date +%s)
  state=$(mktemp -d "$STATE_ROOT/run-$name.XXXXXX")
  [ ! -f "$CFG/flags.txt" ] || cp "$CFG/flags.txt" "$state/flags.txt"
  [ ! -f "$CFG/disabled.txt" ] || cp "$CFG/disabled.txt" "$state/disabled.txt"
  [ -z "$ACTIVE_ROOT" ] || root_env=(DYLD_ROOT_PATH="$ACTIVE_ROOT")
  env AQUATRANSPORT_DIR="$state" "${root_env[@]}" "$@" >"$CFG/$name" 2>"$CFG/$name.err" &
  pid=$!; wait $pid; st=$?
  lines=$(tail -c +$((size + 1)) "$LOG" 2>/dev/null | grep -F "[$pid ")
  echo "$lines" > "$CFG/$name.log"
  echo "exit=$st secs=$(($(date +%s) - t0)) bridged=$(echo "$lines" | grep -c 'openssl098: bridged')" \
       "aside=$(echo "$lines" | grep -c 'openssl098: stepped aside')"
}

# The lines of a probe's output a trust decision shows in: each verify callback call (-v, -V),
# the peer's subject and notBefore, the length of SSL_get_peer_cert_chain, SSL_get_verify_result,
# or the result a failed handshake left. Not the protocol or cipher, which differ by design.
# VERDICT, an ERE, picks other lines instead (the closing cases below).
verdict() { grep -E "${VERDICT:-^(cb|peer|notbefore|chain|verify|failed):}" "$1" | tr '\n' ' ' | sed 's/ $//'; }
# as_stock <name> <command...>: the command once under the stock root and once under the facade,
# and one line comparing them:
#   exit=<stock>/<bridged> bridged=<n> aside=<n> same|DIFF / <stock verdict> // <bridged verdict>
# Fixtures that stock 0.9.8 reaches (TLS 1.0 - 1.3), so the two can be held to the same answer.
as_stock() {
  local name=$1 r sx sv bx bv; shift
  setup_stock; r=$(run "$name.stock" "$@"); sx=${r%% *}; sv=$(verdict "$CFG/$name.stock")
  setup; r=$(run "$name" "$@"); bx=${r%% *}; bv=$(verdict "$CFG/$name")
  r=${r#* secs=* }
  echo "${sx}/${bx#exit=} $r $([ "$sx $sv" = "$bx $bv" ] && echo same || echo DIFF) / $sv // $bv"
}
# out_stock <name> <command...>: as as_stock, on the command's whole output.
out_stock() {
  local name=$1 r sx sv bx bv; shift
  setup_stock; r=$(run "$name.stock" "$@"); sx=${r%% *}; sv=$(tr '\n' ' ' < "$CFG/$name.stock" | sed 's/ $//')
  setup; r=$(run "$name" "$@"); bx=${r%% *}; bv=$(tr '\n' ' ' < "$CFG/$name" | sed 's/ $//')
  r=${r#* secs=* }
  echo "${sx}/${bx#exit=} $r $([ "$sx $sv" = "$bx $bv" ] && echo same || echo DIFF) / $sv // $bv"
}

# Crash reports a process named <name> has left, in both places 10.6 - 10.9 write them.
crashes() {
  local n=0 f
  for f in ~/Library/Logs/DiagnosticReports/"$1"_* /Library/Logs/DiagnosticReports/"$1"_*; do [ -e "$f" ] && n=$((n+1)); done
  echo $n
}

FH="https://$FIXTURE_HOST"
P="$DIR/build/ssl098probe"
# PROBE_ARCH=i386 runs the probe's cases under that architecture, through a wrapper that execs it
# in place, so its pid is still the one the log lines carry.
if [ -n "${PROBE_ARCH:-}" ]; then
  printf '#!/bin/sh\nexec arch -%s "%s" "$@"\n' "$PROBE_ARCH" "$P" > "$DIR/build/ssl098probe-$PROBE_ARCH"
  chmod +x "$DIR/build/ssl098probe-$PROBE_ARCH"
  P="$DIR/build/ssl098probe-$PROBE_ARCH"
  echo "== the probe's cases under $PROBE_ARCH =="
fi
CURL=(/usr/bin/curl --max-time 60 -sS)
OSV=$(sw_vers -productVersion 2>/dev/null)

# --installed / --uninstalled: the package's load command in libssl.0.9.8, and what it reaches.
LIBSSL=/usr/lib/libssl.0.9.8.dylib
LOADER=/usr/share/aquatransport/aquatransport.dylib
# The shared cache's maps say what update_dyld_shared_cache left out, and why.
MAPS="/var/db/dyld/dyld_shared_cache_x86_64.map /var/db/dyld/dyld_shared_cache_i386.map"
# The brief's two clients, and the same with a host, a CA file and a thread of their own.
PY_GET='import sys, urllib2; urllib2.urlopen(sys.argv[1]).read(1)'
PY_VERIFY='import sys, socket, ssl
s = ssl.wrap_socket(socket.socket(), cert_reqs=ssl.CERT_REQUIRED, ca_certs=sys.argv[3])
s.connect((sys.argv[1], int(sys.argv[2]))); s.write("GET / HTTP/1.0\r\n\r\n"); s.read(1)'
# A thread's exception does not reach the exit status, so the thread reports through ok.
PY_THREAD='import sys, threading
ok = []
def get():
    import urllib2
    urllib2.urlopen(sys.argv[1]).read(1); ok.append(1)
t = threading.Thread(target=get); t.start(); t.join(); sys.exit(0 if ok else 1)'
# Reading to the end of a response with no Content-Length, which a close_notify ends: Python's
# _ssl reads it as the end only when SSL_get_shutdown says one was received.
PY_EOF='import sys, socket, ssl
s = ssl.wrap_socket(socket.socket())
s.connect((sys.argv[1], int(sys.argv[2]))); s.write("GET %s HTTP/1.0\r\n\r\n" % sys.argv[3])
n = 0
while True:
    d = s.read()
    if not d: break
    n += len(d)
print n'
PY_URLEOF='import sys, urllib2; print len(urllib2.urlopen(sys.argv[1]).read())'
RB_GET='h = Net::HTTP.new(ARGV[0], ARGV[1].to_i); h.use_ssl = true
h.verify_mode = OpenSSL::SSL::VERIFY_PEER; h.ca_file = ARGV[2] if ARGV[2]; h.start { |x| x.get("/") }'
RB_THREAD="Thread.new { $RB_GET }.join"
# istock <name> <command...>: the command under the stock root, then as installed:
#   exit=<stock>/<installed> bridged=<n> aside=<n>
istock() {
  local name=$1 r sx; shift
  setup_stock; r=$(run "$name.stock" "$@"); sx=${r%% *}
  setup; r=$(run "$name" "$@")
  echo "$sx/${r#exit=}" | sed 's/ secs=[0-9]*//'
}
# F42: Ruby 2.0, 10.9's, sets an info callback on its connections, and b098_decide leaves any
# connection with one to 0.9.8. So on 10.9 the Ruby cases expect stock's outcome, stepped aside, and
# check that the info callback is why. When F42 lets those connections bridge, drop the 10.9 arm
# here: every Ruby case then expects what it expects on 10.6.
case "$OSV" in 10.9*) RB_ASIDE=1 ;; *) RB_ASIDE=0 ;; esac
rb_want() { # rb_want <exit bridged> <exit as stock>: the ERE a Ruby case's run line must match
  if [ $RB_ASIDE = 1 ]; then echo "^exit=$2 .* bridged=0 aside=1$"; else echo "^exit=$1 .* bridged=1 aside=0$"; fi
}
rb_stock_want() { # rb_stock_want <exit>: the same for an istock line, whose two exits are the same
  if [ $RB_ASIDE = 1 ]; then echo "^exit=$1/$1 bridged=0 aside=[1-9][0-9]*$"; else echo "^exit=$1/$1 bridged=1 aside=0$"; fi
}
rb_why() { # rb_why <name>: on 10.9, that case's connection was left to 0.9.8 for its info callback
  if [ $RB_ASIDE = 1 ]; then
    check "$1: left to 0.9.8 for Ruby 2.0's info callback (F42)" "^1$" \
      "$(grep -c 'stepped aside (info callback)' "$CFG/$1.log" 2>/dev/null)"
  fi
}
if [ "$MODE" = installed ] || [ "$MODE" = facade-roots ]; then
if [ "$MODE" = installed ]; then
  echo "== installed: the facade, delegate and shared cache =="
  check "load_command: facade reexports the delegate; its original, kept beside it, does not" "^[1-9] 0$" \
    "$(LC_ALL=C grep -s -a -c -F /usr/lib/libssl.0.9.8.apple "$LIBSSL") $(LC_ALL=C grep -s -a -c -F /usr/lib/libssl.0.9.8.apple "$LIBSSL.original")"
  # The rebuilt cache maps list both parts of the new canonical ABI. On 13F1911 dyld still maps
  # the facade and unsigned delegate from disk; assert the runtime result separately instead of
  # inferring it from those map files.
  for m in $MAPS; do
    check "cache map: $(basename "$m") lists the facade and delegate" "^1 1$" \
      "$(grep -c -x -F "$LIBSSL" "$m") $(grep -c -x -F /usr/lib/libssl.0.9.8.apple "$m")"
  done
  for a in x86_64 i386; do
    dyld_segments=$(DYLD_PRINT_SEGMENTS=1 arch -"$a" /usr/bin/python -c 'import ssl' 2>&1)
    check "$a: dyld maps facade and unsigned delegate from disk" "^1 1$" \
      "$(echo "$dyld_segments" | grep -c -x -F "dyld: Mapping $LIBSSL") $(echo "$dyld_segments" | grep -c -x -F 'dyld: Mapping /usr/lib/libssl.0.9.8.apple')"
  done
fi
  setup
  echo "== signed consumers: Python and Ruby, which never load Security =="
  check "python_https: urllib2, github.com" "^exit=0 .* bridged=1 aside=0$" "$(run py /usr/bin/python -c "$PY_GET" https://github.com/)"
  check "ruby_https: Net::HTTP, VERIFY_PEER, github.com" "$(rb_want 0 1)" \
    "$(run rb /usr/bin/ruby -rnet/https -e "$RB_GET" github.com 443)"
  rb_why rb
  check "python_https: i386" "^exit=0 .* bridged=1 aside=0$" \
    "$(run py32 env VERSIONER_PYTHON_PREFER_32_BIT=yes arch -i386 /usr/bin/python -c "$PY_GET" https://github.com/)"
  check "ruby_https: i386" "$(rb_want 0 1)" \
    "$(run rb32 arch -i386 /usr/bin/ruby -rnet/https -e "$RB_GET" github.com 443)"
  rb_why rb32
  # A release asset's signed URL, from the redirect, by whichever curl this system has.
  run loc "${CURL[@]}" -o /dev/null -w '%{redirect_url}' \
    https://github.com/Mavergreen/clang-22/releases/download/22.1.8-mavericks.20/SHA256SUMS >/dev/null
  check "python_assets: the redirect names a signed release-assets URL" \
    "^https://release-assets\.githubusercontent\.com/" "$(cat "$CFG/loc" 2>/dev/null)"
  check "python_assets: release-assets.githubusercontent.com" "^exit=0 .* bridged=1 aside=0$" \
    "$(run pya /usr/bin/python -c "$PY_GET" "$(cat "$CFG/loc" 2>/dev/null)")"
  check "ruby_claude: downloads.claude.ai" "$(rb_want 0 1)" \
    "$(run rbc /usr/bin/ruby -rnet/https -e "$RB_GET" downloads.claude.ai 443)"
  rb_why rbc
  # Threads. Before 10.9 a connection on a second thread bridges only with CoreFoundation already
  # loaded (b098_decide). Python links it at launch; Ruby 1.8's threads are its own, all run on the
  # main thread. The Python case imports urllib2 -- and so libssl, the library and the engine -- on
  # the thread, not the main one.
  check "python_thread: urllib2 imported and used on a second thread" "^exit=0 .* bridged=1 aside=0$" \
    "$(run pyt /usr/bin/python -c "$PY_THREAD" https://github.com/)"
  check "ruby_thread: Net::HTTP in a Ruby thread" "$(rb_want 0 1)" \
    "$(run rbt /usr/bin/ruby -rnet/https -e "$RB_THREAD" github.com 443)"
  rb_why rbt
  echo "== signed consumers: certificate checks, as stock =="
  # Ruby's VERIFY_PEER verifies, stock and bridged alike, against the caller's CA file; and refuses
  # what stock refuses. Fixtures stock 0.9.8 reaches (TLS 1.0 - 1.3).
  check "ruby_verify_valid: 8441 under ca.pem, as stock" "$(rb_stock_want 0)" \
    "$(istock rv1 /usr/bin/ruby -rnet/https -e "$RB_GET" "$FIXTURE_HOST" 8441 "$FIXTURES/ca.pem")"
  rb_why rv1
  check "ruby_verify_expired: 8442 refused, as stock" "$(rb_stock_want 1)" \
    "$(istock rv2 /usr/bin/ruby -rnet/https -e "$RB_GET" "$FIXTURE_HOST" 8442 "$FIXTURES/ca.pem")"
  rb_why rv2
  check "ruby_verify_selfsigned: 8444 refused, as stock" "$(rb_stock_want 1)" \
    "$(istock rv3 /usr/bin/ruby -rnet/https -e "$RB_GET" "$FIXTURE_HOST" 8444 "$FIXTURES/ca.pem")"
  rb_why rv3
  grep -qs 'certificate verify failed' "$CFG/rv3.err"
  check "ruby_verify_selfsigned: refused with certificate verify failed" "^0$" "$?"
  check "ruby_verify_wrong_ca: 8441 under ca2.pem refused, as stock" "$(rb_stock_want 1)" \
    "$(istock rv4 /usr/bin/ruby -rnet/https -e "$RB_GET" "$FIXTURE_HOST" 8441 "$FIXTURES/ca2.pem")"
  rb_why rv4
  # Python's ssl with CERT_REQUIRED verifies; urllib2 verifies nothing, stock or bridged.
  check "python_verify_valid: CERT_REQUIRED, 8441 under ca.pem, as stock" "^exit=0/0 bridged=1 aside=0$" \
    "$(istock pv1 /usr/bin/python -c "$PY_VERIFY" "$FIXTURE_HOST" 8441 "$FIXTURES/ca.pem")"
  check "python_verify_selfsigned: CERT_REQUIRED, 8444 refused, as stock" "^exit=1/1 bridged=1 aside=0$" \
    "$(istock pv2 /usr/bin/python -c "$PY_VERIFY" "$FIXTURE_HOST" 8444 "$FIXTURES/ca.pem")"
  check "python_urllib2_noverify: 8444 read, as stock (urllib2 checks nothing)" "^exit=0/0 bridged=1 aside=0$" \
    "$(istock pv3 /usr/bin/python -c "$PY_GET" "$FH:8444/")"
  check "python_eof: ssl.wrap_socket read to the server's close_notify, 8465, as stock" "^exit=0/0 bridged=1 aside=0$" \
    "$(istock pe1 /usr/bin/python -c "$PY_EOF" "$FIXTURE_HOST" 8465 /hello.txt)"
  check "python_urllib2_eof: urllib2 read() to the close_notify, no Content-Length, as stock" "^exit=0/0 bridged=1 aside=0$" \
    "$(istock pe2 /usr/bin/python -c "$PY_URLEOF" "$FH:8465/hello.txt")"
  if [ "$MODE" = installed ]; then case "$OSV" in 10.[678]*)
    echo "== installed: curl, through libssl's load command and Security's =="
    check "curl_github: installed" "^exit=0 .* bridged=1 aside=0$" "$(run gh "${CURL[@]}" -f -o /dev/null https://github.com/)" ;;
  esac; fi
  if [ "$MODE" = installed ]; then
  rm -rf "$CFG"; echo; echo "$pass passed, $fail failed"; [ "$fail" -eq 0 ]; exit
  fi
fi
if [ "$MODE" = uninstalled ]; then
  echo "== uninstalled: libssl.0.9.8 as it was =="
  check "uninstall_restores: libssl.0.9.8's sha256 is the one from before the install" "^${BEFORE:-none}$" \
    "$(shasum -a 256 "$LIBSSL" | cut -c1-64)"
  check "uninstall_restores: nothing names the library, no original left beside it" "^0 absent$" \
    "$(LC_ALL=C grep -a -c -F "$LOADER" "$LIBSSL") $([ -e "$LIBSSL.original" ] && echo present || echo absent)"
  for m in $MAPS; do
    check "cache: $(basename "$m") holds libssl.0.9.8 again" "^[1-9]$" "$(grep -c -x -F "$LIBSSL" "$m")"
  done
  setup
  check "python_https: refused again, as stock" "^exit=1 .* bridged=0 aside=0$" "$(run py /usr/bin/python -c "$PY_GET" https://github.com/)"
  rm -rf "$CFG"; echo; echo "$pass passed, $fail failed"; [ "$fail" -eq 0 ]; exit
fi

# OPENSSL098_LONG="endurance github assets claude" (any of them): after the scope cases, those alone,
# nothing else. Each takes minutes. endurance: 2000 requests on one SSL, and the process's resident size
# over them. github, assets, claude: a hundred /usr/bin/curl fetches from that host, where curl is
# 0.9.8's. Each failure is a defect to find, never retried; each is logged with its time, its exit
# and curl's message.
if [ -n "${OPENSSL098_LONG:-}" ]; then
  setup
  for c in $OPENSSL098_LONG; do
    case $c in
    endurance)
      echo "== endurance =="
      check "endurance: 2000 requests on one SSL, 8441" "^exit=0 .* bridged=2000 aside=0 / ok: 2000/2000$" \
        "$(run en "$P" -C "$FIXTURES/ca.pem" -r 2000 -m 200,2000 "$FH:8441/") / $(grep '^ok:' "$CFG/en")"
      r0=$(sed -n 's/^rss@200: \([0-9]*\).*/\1/p' "$CFG/en"); r1=$(sed -n 's/^rss@2000: \([0-9]*\).*/\1/p' "$CFG/en")
      echo "        rss: ${r0:-?} KB at 200, ${r1:-?} KB at 2000;" \
           "malloc in use: $(sed -n 's/^rss@200: .*heap=//p' "$CFG/en") at 200, $(sed -n 's/^rss@2000: .*heap=//p' "$CFG/en") at 2000"
      check "endurance: resident size grows under 5 MB from request 200 to 2000" "^grew=-?[0-9]+ KB under$" \
        "grew=$((${r1:-999999} - ${r0:-0})) KB $([ -n "$r0" ] && [ -n "$r1" ] && [ $((r1 - r0)) -lt 5120 ] && echo under || echo over)" ;;
    github|assets|claude)
      case "$OSV" in 10.[678]*) ;; *) echo "  skip  fetch_100: $c: /usr/bin/curl is not 0.9.8's here"; continue ;; esac
      echo "== fetch_100: /usr/bin/curl, $c =="
      SMALL=https://github.com/Mavergreen/clang-22/releases/download/22.1.8-mavericks.20/SHA256SUMS
      ok=0; i=0
      while [ $i -lt 100 ]; do
        i=$((i + 1))
        case $c in
          github) url=https://github.com/ ;;
          claude) url=https://downloads.claude.ai/claude-code-releases/latest ;;
          # A release asset's signed URL lasts an hour; a fresh one every 25 fetches.
          assets) if [ $((i % 25)) = 1 ]; then
                    lr=$(run loc "${CURL[@]}" -o /dev/null -w '%{redirect_url}' "$SMALL")
                    [ -s "$CFG/loc" ] || echo "        assets #$i at $(date -u +%H:%M:%SZ): redirect lookup failed: $lr: $(head -1 "$CFG/loc.err")"
                  fi
                  url=$(cat "$CFG/loc") ;;
        esac
        if [ -z "$url" ]; then
          echo "        $c #$i at $(date -u +%H:%M:%SZ): redirect lookup failed, no URL to fetch"; continue
        fi
        r=$(run "f_$c" "${CURL[@]}" -f -o /dev/null "$url")
        if echo "$r" | grep -qE '^exit=0 .* bridged=1 aside=0$'; then ok=$((ok + 1))
        else echo "        $c #$i at $(date -u +%H:%M:%SZ): $r: $(head -1 "$CFG/f_$c.err") / $(grep -E 'FAILED|aside' "$CFG/f_$c.log" | head -2 | tr '\n' ' ')"; fi
      done
      check "fetch_100: $c" "^ok=100/100$" "ok=$ok/100" ;;
    *) echo "OPENSSL098_LONG: no case $c"; fail=$((fail+1)) ;;
    esac
  done
  rm -rf "$CFG"
  echo
  echo "$pass passed, $fail failed"
  [ "$fail" -eq 0 ]
  exit
fi

echo "== bridging: the probe, through the engine =="
setup
for a in x86_64 i386; do
  check "$a: probe_nonblocking: -n github.com" "^exit=0 secs=[0-9]+ bridged=1 " \
    "$(run nb.$a arch -$a "$P" -n https://github.com/)"
done
check "probe_smallbuf: -b 16384" "^exit=0 .* bridged=1 " "$(run big "$P" -b 16384 https://github.com/robots.txt)"
check "probe_smallbuf: -b 7" "^exit=0 .* bridged=1 " "$(run small "$P" -b 7 https://github.com/robots.txt)"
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
# Once a caller changes the BIO topology, the bridge must not keep bypassing those BIOs merely
# because the read side still resolves to the same numeric descriptor.
check "bio_changed: split memory write BIO receives 0.9.8 output" \
  "^exit=0 .* bridged=1 aside=1 / bio-mutation: split-memory write=.* pending=[1-9][0-9]*$" \
  "$(run bm "$P" -k -B "$FH:8441/") / $(grep '^bio-mutation:' "$CFG/bm")"
check "bio_changed: split memory BIO drops the bridged transport" "^1$" \
  "$(grep -c 'openssl098: transport changed; the old connection' "$CFG/bm.log")"
check "bio_changed: socket filter drops the bridged transport" "^1$" \
  "$(run bf "$P" -k -K "$FH:8441/" >/dev/null; grep -c 'openssl098: transport changed; the old connection' "$CFG/bf.log")"
# How a connection closes, as stock: SSL_get_shutdown once the server's close_notify is read,
# SSL_shutdown's answer, and whether it writes a close_notify at all -- -w closes the socket's write
# side first, so one it writes fails, and shows.
CL='^(status|end|close):'
check "close_notify: the server's close_notify read, SSL_get_shutdown says so, as stock" \
  "^exit=0/0 bridged=1 aside=0 same / status: HTTP/1.0 200 ok end: rv=0 err=6 close: shutdown=2 rv=1 err=0 after=3 //" \
  "$(VERDICT=$CL as_stock csn "$P" -k "$FH:8465/hello.txt")"
check "close_first: SSL_shutdown before the server's, as stock" \
  "^exit=0/0 bridged=1 aside=0 same / close: shutdown=0 rv=0 err=0 after=1 //" \
  "$(VERDICT=$CL as_stock cse "$P" -k -U "$FH:8441/")"
check "close_quiet: SSL_CTX_set_quiet_shutdown, nothing written, as stock" \
  "^exit=0/0 bridged=1 aside=0 same / close: shutdown=0 rv=1 err=0 after=3 //" \
  "$(VERDICT=$CL as_stock csq "$P" -k -U -Q -w "$FH:8441/")"
check "close_sent_set: SSL_set_shutdown(SSL_SENT_SHUTDOWN) first, nothing written, as stock" \
  "^exit=0/0 bridged=1 aside=0 same / status: HTTP/1.0 200 ok end: rv=0 err=6 close: shutdown=2 rv=1 err=0 after=3 //" \
  "$(VERDICT=$CL as_stock css "$P" -k -s -w "$FH:8465/hello.txt")"
check "close_unwritable: a close_notify the socket will not take, as stock" \
  "^exit=0/0 bridged=1 aside=0 same / status: HTTP/1.0 200 ok end: rv=0 err=6 close: shutdown=2 rv=-1 err=5 after=3 //" \
  "$(VERDICT=$CL as_stock csw "$P" -k -w "$FH:8465/hello.txt")"
# Python's ssl module reads a close_notify as the end of the stream only when SSL_get_shutdown says
# one was received; otherwise it raises. urllib2 reads a response without a Content-Length that way.
check "python_eof: ssl.wrap_socket read to the server's close_notify, 8465, as stock" \
  "^exit=0/0 bridged=1 aside=0 same / [1-9][0-9]* // [1-9][0-9]*$" \
  "$(out_stock pye /usr/bin/python -c "$PY_EOF" "$FIXTURE_HOST" 8465 /hello.txt)"
check "python_urllib2_eof: urllib2 read() with no Content-Length, 8465, as stock" \
  "^exit=0/0 bridged=1 aside=0 same / [1-9][0-9]* // [1-9][0-9]*$" \
  "$(out_stock pyu /usr/bin/python -c "$PY_URLEOF" "$FH:8465/hello.txt")"
# And a handshake that failed, as stock: SSL_get_shutdown says what 0.9.8's would have said then
# (every failed case compares it too: the probe prints it after its "failed: verify:" line). 8466
# answers every ClientHello with a fatal alert, which an SSLv23 client of 0.9.8 reads without
# marking it received (0), and a TLSv1_client_method one marks (2); 8467's alert comes later,
# after the ServerHello, and is marked either way; the caller's own refusal, an alert sent, marks
# nothing.
check "failed_shutdown_hello_alert: 8466, the server's alert its first record, as stock" \
  "^exit=1/1 bridged=1 aside=0 same / failed: verify: 0 ok failed: shutdown=0 //" "$(as_stock fsh "$P" -k "$FH:8466/")"
check "failed_shutdown_hello_alert_tls1: the same through TLSv1_client_method, as stock" \
  "^exit=1/1 bridged=1 aside=0 same / failed: verify: 0 ok failed: shutdown=2 //" "$(as_stock fs1 "$P" -1 -k "$FH:8466/")"
check "failed_shutdown_later_alert: 8467, refused without a client certificate, as stock" \
  "^exit=1/1 bridged=1 aside=0 same / failed: verify: 20 [^/]* failed: shutdown=2 //" "$(as_stock fsl "$P" -k "$FH:8467/")"
check "failed_shutdown_refused: 8442 refused by the caller's check, as stock" \
  "^exit=1/1 bridged=1 aside=0 same / failed: verify: 10 certificate has expired failed: shutdown=0 //" \
  "$(as_stock fsr "$P" -C "$FIXTURES/ca.pem" "$FH:8442/")"
# A message callback (curl -v and --trace set one) watches 0.9.8's own records, and a bridged
# connection has none: it is never called, and the connection still bridges, so turning on a
# trace does not change what is traced.
setup_stock; run mcb.stock "$P" -M -k "$FH:8441/" >/dev/null; ms=$(grep '^msgcb:' "$CFG/mcb.stock"); setup
check "msg_callback: still bridged; never called (stock calls it)" "^exit=0 .* bridged=1 aside=0 / msgcb: 0 // stock msgcb: [1-9][0-9]*$" \
  "$(run mcb "$P" -M -k "$FH:8441/") / $(grep '^msgcb:' "$CFG/mcb") // stock $ms"
# An error left on 0.9.8's queue by an earlier failure (a PEM read) must not turn a non-blocking
# handshake's would-block into SSL_ERROR_SSL: SSL_connect clears the queue first, as 0.9.8's does.
check "stale_error: a leftover 0.9.8 error, then a non-blocking connect" "^exit=0 .* bridged=1 aside=0 / $" \
  "$(run se "$P" -k -n -E "$FH:8441/") / $(grep -v 'GET\|^$' "$CFG/se.err" | head -1)"
# An SSL freed inside libssl (BIO_f_ssl, BIO_CLOSE), where no hook sees it, and a new one at the
# same address: nothing of the first connection may reach the second. The allocator puts it there
# only some of the time, so the case runs until it has, up to 200 tries, every run held to the
# same answer; once it has, that run is the one checked. If it never does, the case is skipped
# (the last run still checked), not passed.
try=0
while [ $try -lt 200 ]; do          # 10.6 has no seq(1)
  try=$((try + 1))
  fa="$(run fa "$P" -k -r 2 -F "$FH:8441/" "$FH:8448/") / $(grep 'peer:' "$CFG/fa" | tr '\n' ' ' | sed 's/ $//')"
  fa="$fa / same=$(grep -c 'same address' "$CFG/fa.err")"
  case "$fa" in *"same=1") break ;; esac
  echo "$fa" | grep -qE '^exit=0 .* bridged=2 aside=0 / ' || break
done
case "$fa" in
  *"same=1") check "reuse_address: SSL freed inside libssl, new SSL at its address (try $try)" \
               "^exit=0 .* bridged=2 aside=0 / \\[0\\] peer: .*CN=valid \\[1\\] peer: .*CN=valid2 / same=1$" "$fa" ;;
  *) check "reuse_address: SSL freed inside libssl, a new SSL (try $try)" \
       "^exit=0 .* bridged=2 aside=0 / \\[0\\] peer: .*CN=valid \\[1\\] peer: .*CN=valid2 / same=0$" "$fa"
     echo "  skip  reuse_address: no new SSL landed at the freed one's address in $try tries" ;;
esac
# Both SSLs' entries went when 0.9.8 freed them: the one BIO_free freed inside libssl, past the
# SSL_free hook, and the one the probe freed itself.
check "reuse_address: both freed SSLs' entries were reclaimed" "^reclaimed=2$" \
  "reclaimed=$(grep -c 'openssl098: SSL freed; its entry goes' "$CFG/fa.log")"
case "$OSV" in
  10.[678]*) cf_want="bridged=0 aside=2" ;;
  *)         cf_want="bridged=2 aside=0" ;;
esac
check "cf_thread: second threads, no CoreFoundation loaded" "^exit=0 .* $cf_want$" \
  "$(run cf "$P" -k -j 2 "$FH:8441/")"
case "$OSV" in 10.6*)
  check "verify_on: a chain the keychain trusts (ca2, 10.6 test guest)" "^exit=0 .* bridged=1 aside=0 / verify: 0 ok$" \
    "$(run von "$P" "$FH:8448/") / $(grep '^verify:' "$CFG/von")" ;;
esac

echo "== trust: as stock 0.9.8 decides it =="
CA="$FIXTURES/ca.pem"
# A good chain: every certificate reaches the callback, root first, with the SSL in its ex_data.
check "pc_valid: 8441, callback at each depth, as stock" \
  "^exit=0/0 bridged=1 aside=0 same / cb: depth=2 ok=1 err=0 chain=3 ssl=found .*cb: depth=0 ok=1 err=0 chain=3 ssl=found .* peer: .*CN=valid notbefore: [A-Z][a-z]{2} .* chain: 2 verify: 0 ok" \
  "$(as_stock pcv "$P" -v -C "$CA" "$FH:8441/")"
check "refuse_expired: 8442, X509_V_ERR_CERT_HAS_EXPIRED, as stock" \
  "^exit=1/1 bridged=1 aside=0 same / .*cb: depth=0 ok=0 err=10 .*failed: verify: 10 " "$(as_stock pce "$P" -v -C "$CA" "$FH:8442/")"
# 0.9.8 checks no names; the caller does (curl's own check is curl_refuse_wrongname below).
check "wrongname_probe: 8443, no name check in 0.9.8, as stock" \
  "^exit=0/0 bridged=1 aside=0 same / .*verify: 0 ok" "$(as_stock pcw "$P" -v -C "$CA" "$FH:8443/")"
# 8444's keyUsage has no keyCertSign, so 0.9.8 does not count it self-signed: 20, not 18.
check "refuse_selfsigned: 8444, X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY, as stock" \
  "^exit=1/1 bridged=1 aside=0 same / cb: depth=0 ok=0 err=20 chain=1 .*failed: verify: 20 " "$(as_stock pcs "$P" -v -C "$CA" "$FH:8444/")"
check "refuse_untrusted: 8445, X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY, as stock" \
  "^exit=1/1 bridged=1 aside=0 same / cb: depth=1 ok=0 err=20 chain=2 .*failed: verify: 20 " "$(as_stock pcu "$P" -v -C "$CA" "$FH:8445/")"
check "refuse_wrong_ca: 8441 with only ca2 as the CA file, as stock" \
  "^exit=1/1 bridged=1 aside=0 same / .*failed: verify: 20 " "$(as_stock pcx "$P" -C "$FIXTURES/ca2.pem" "$FH:8441/")"
check "insecure_k: -k to 8444 completes, its result still reported, as stock" \
  "^exit=0/0 bridged=1 aside=0 same / cb: depth=0 ok=0 err=20 .*verify: 20 " "$(as_stock pck "$P" -k -v -C "$CA" "$FH:8444/")"
# Deterministic local equivalents of the former public badssl cases: a root-style self-signed
# server (18), a chain carrying its untrusted root (19), and an expired leaf without its root (20).
LOCAL_TLS_PROBE="$FACADE_ROOTS_DIR/bin/ssl098socketprobe"
ROOT_SERVER=(env AQ_TEST_TLS_SERVER="$FACADE_ROOTS_DIR/bin/openssl35-socket-server"
  AQ_TEST_TLS_CERT="$FACADE_ROOTS_DIR/work/selfsigned18.pem"
  AQ_TEST_TLS_KEY="$FACADE_ROOTS_DIR/work/selfsigned18-key.pem")
DIRECT_CHAIN="$STATE_ROOT/direct-untrusted-chain.pem"
/bin/cat "$FIXTURES/direct2.pem" "$FIXTURES/ca2.pem" > "$DIRECT_CHAIN"
DIRECT_SERVER=(env AQ_TEST_TLS_SERVER="$FACADE_ROOTS_DIR/bin/openssl35-socket-server"
  AQ_TEST_TLS_CERT="$DIRECT_CHAIN" AQ_TEST_TLS_KEY="$FIXTURES/direct2-key.pem")
check "local_self-signed: -k, X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT, as stock" \
  "^exit=0/0 bridged=1 aside=0 same / cb: depth=0 ok=0 err=18 chain=1 .*verify: 18 " \
  "$(as_stock pbs "${ROOT_SERVER[@]}" "$LOCAL_TLS_PROBE" -k -v https://127.0.0.1/)"
check "local_untrusted-root: -k, X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN, as stock" \
  "^exit=0/0 bridged=1 aside=0 same / cb: depth=1 ok=0 err=19 chain=2 .*verify: 19 " \
  "$(as_stock pbu "${DIRECT_SERVER[@]}" "$LOCAL_TLS_PROBE" -k -v -C "$CA" https://127.0.0.1/)"
# Its root is not supplied to the caller, so 0.9.8 stops at 20 before considering expiry.
check "local_expired_untrusted: refused, as stock" "^exit=1/1 bridged=1 aside=0 same / failed: verify: 20 " \
  "$(as_stock pbe "$P" "$FH:8442/")"
setup
check "local_wrong_host: no name check in 0.9.8, the probe checks none either" "^exit=0 .* bridged=1 aside=0 / verify: 0 ok$" \
  "$(run pbw "$P" -C "$CA" "$FH:8443/") / $(grep '^verify:' "$CFG/pbw")"
# A callback that says no at depth 0 fails the handshake, whatever the chain; 0.9.8 leaves the
# result at X509_V_OK, since nothing was wrong with the certificate.
check "callback_reject: -V, depth 0 refused by the callback, as stock" \
  "^exit=1/1 bridged=1 aside=0 same / cb: depth=2 .*cb: depth=1 .*cb: depth=0 ok=1 .*failed: verify: 0 " \
  "$(as_stock pcr "$P" -V -C "$CA" "$FH:8441/")"
check "verify_depth: SSL_CTX_set_verify_depth 1 cuts the chain, as stock" \
  "^exit=1/1 bridged=1 aside=0 same / cb: depth=1 ok=0 err=20 chain=2 .*failed: verify: 20 " "$(as_stock pcd "$P" -v -D 1 -C "$CA" "$FH:8441/")"
grep -q "SSL_connect failed: .*14090086" "$CFG/pcd.err"; check "verify_depth: refused with 0.9.8's certificate verify failed" "^0$" "$?"
# A callback that lets an error through sees the rest of 0.9.8's check: the certificate's own
# preverify_ok 1 call, the error still set, or the check's next error (-O lets 10, 18 and 20
# through at depth 0, and refuses depth 0 on its preverify_ok 1 call).
check "override_expired: -O, 8442: 10 let through, refused on its ok=1 call, as stock" \
  "^exit=1/1 bridged=1 aside=0 same / .*cb: depth=0 ok=0 err=10 .*cb: depth=0 ok=1 err=10 .*failed: verify: 10 " \
  "$(as_stock poe "$P" -O -C "$CA" "$FH:8442/")"
check "override_selfsigned: -O, 8444: 20 let through, then 21, as stock" \
  "^exit=1/1 bridged=1 aside=0 same / cb: depth=0 ok=0 err=20 chain=1 .*cb: depth=0 ok=0 err=21 chain=1 .*failed: verify: 21 " \
  "$(as_stock pos "$P" -O -C "$CA" "$FH:8444/")"
check "override_local_self-signed: -k -O, 18 let through, then its ok=1 call, as stock" \
  "^exit=0/0 bridged=1 aside=0 same / cb: depth=0 ok=0 err=18 .*cb: depth=0 ok=1 err=18 .*verify: 18 " \
  "$(as_stock pob "${ROOT_SERVER[@]}" "$LOCAL_TLS_PROBE" -k -O https://127.0.0.1/)"
# A root the caller's store holds ends the check, trusted for SSL servers or not: the keychain is
# never asked about it.
check "store_root_rejected: ca.pem rejecting serverAuth (TRUSTED CERTIFICATE), 8441, as stock" \
  "^exit=1/1 bridged=1 aside=0 same / cb: depth=2 ok=0 err=28 chain=3 .*failed: verify: 28 " \
  "$(as_stock prj "$P" -v -C "$FIXTURES/ca-reject.pem" "$FH:8441/")"
check "store_root_clientonly: ca.pem trusted for clientAuth only, 8441, as stock" \
  "^exit=1/1 bridged=1 aside=0 same / cb: depth=2 ok=0 err=27 chain=3 .*failed: verify: 27 " \
  "$(as_stock pco "$P" -v -C "$FIXTURES/ca-clientonly.pem" "$FH:8441/")"
# Signatures, verified link by link whatever else is wrong: -W lets every error through, so the
# whole sequence of 0.9.8's checks shows.
check "refuse_badsig: 8451, X509_V_ERR_CERT_SIGNATURE_FAILURE, as stock" \
  "^exit=1/1 bridged=1 aside=0 same / .*cb: depth=0 ok=0 err=7 chain=3 .*failed: verify: 7 " \
  "$(as_stock pbg "$P" -v -C "$CA" "$FH:8451/")"
check "badsig_all: -W, 8451, every call, as stock" "^exit=0/0 bridged=1 aside=0 same / .*cb: depth=0 ok=0 err=7 .*verify: 7 " \
  "$(as_stock pbgw "$P" -W -C "$CA" "$FH:8451/")"
check "badsig_expired: -O, 8452: 7 before the dates, refused, as stock" \
  "^exit=1/1 bridged=1 aside=0 same / .*cb: depth=0 ok=0 err=7 chain=3 [^c]*failed: verify: 7 " \
  "$(as_stock pbx "$P" -O -C "$CA" "$FH:8452/")"
check "badsig_expired_all: -W, 8452, every call, as stock" \
  "^exit=0/0 bridged=1 aside=0 same / .*cb: depth=0 ok=0 err=7 .*cb: depth=0 ok=0 err=10 .*cb: depth=0 ok=1 err=10 .*verify: 10 " \
  "$(as_stock pbxw "$P" -W -C "$CA" "$FH:8452/")"
check "badsig_int_expired: -O, 8453: the intermediate's 7, refused, as stock" \
  "^exit=1/1 bridged=1 aside=0 same / .*cb: depth=1 ok=0 err=7 chain=3 [^c]*failed: verify: 7 " \
  "$(as_stock pbi "$P" -O -C "$CA" "$FH:8453/")"
check "badsig_int_expired_all: -W, 8453, every call, as stock" \
  "^exit=0/0 bridged=1 aside=0 same / .*cb: depth=1 ok=0 err=7 .*cb: depth=0 ok=0 err=10 .*verify: 10 " \
  "$(as_stock pbiw "$P" -W -C "$CA" "$FH:8453/")"
check "md5_leaf: 8458, an MD5 signature 0.9.8 verifies, as stock" \
  "^exit=0/0 bridged=1 aside=0 same / .*cb: depth=0 ok=1 err=0 chain=3 .*verify: 0 ok" \
  "$(as_stock pmd "$P" -v -C "$CA" "$FH:8458/")"
# check_chain_extensions: a critical extension 0.9.8 does not support, on an intermediate (name
# constraints) and on a leaf, and a path length exceeded.
check "critical_nameconstraints: 8455, X509_V_ERR_UNHANDLED_CRITICAL_EXTENSION, as stock" \
  "^exit=1/1 bridged=1 aside=0 same / cb: depth=1 ok=0 err=34 chain=3 .*failed: verify: 34 " \
  "$(as_stock pnc "$P" -v -C "$CA" "$FH:8455/")"
check "critical_nameconstraints_all: -W, 8455, every call, as stock" "^exit=0/0 bridged=1 aside=0 same / cb: depth=1 ok=0 err=34 " \
  "$(as_stock pncw "$P" -W -C "$CA" "$FH:8455/")"
check "critical_unknown: 8456, X509_V_ERR_UNHANDLED_CRITICAL_EXTENSION, as stock" \
  "^exit=1/1 bridged=1 aside=0 same / cb: depth=0 ok=0 err=34 chain=3 .*failed: verify: 34 " \
  "$(as_stock pcu2 "$P" -O -C "$CA" "$FH:8456/")"
check "critical_unknown_all: -W, 8456, every call, as stock" "^exit=0/0 bridged=1 aside=0 same / cb: depth=0 ok=0 err=34 " \
  "$(as_stock pcuw "$P" -W -C "$CA" "$FH:8456/")"
check "pathlen: 8457, X509_V_ERR_PATH_LENGTH_EXCEEDED, as stock" \
  "^exit=1/1 bridged=1 aside=0 same / cb: depth=2 ok=0 err=25 chain=4 .*failed: verify: 25 " \
  "$(as_stock ppl "$P" -O -C "$CA" "$FH:8457/")"
check "pathlen_all: -W, 8457, every call, as stock" "^exit=0/0 bridged=1 aside=0 same / cb: depth=2 ok=0 err=25 " \
  "$(as_stock pplw "$P" -W -C "$CA" "$FH:8457/")"
check "pathlen_self_issued: 8459, a self-issued intermediate not counted, passes as stock" \
  "^exit=0/0 bridged=1 aside=0 same / .*cb: depth=0 ok=1 err=0 chain=4 .*verify: 0 ok" \
  "$(as_stock psi "$P" -v -C "$CA" "$FH:8459/")"
check "proxy: 8460, X509_V_ERR_PROXY_CERTIFICATES_NOT_ALLOWED, as stock" \
  "^exit=1/1 bridged=1 aside=0 same / cb: depth=0 ok=0 err=40 chain=5 .*failed: verify: 40 " \
  "$(as_stock ppx "$P" -v -C "$CA" "$FH:8460/")"
check "proxy_all: -W, 8460, each proxy refused, the upper one's own path length too, as stock" \
  "^exit=0/0 bridged=1 aside=0 same / cb: depth=0 ok=0 err=40 .*cb: depth=1 ok=0 err=40 .*cb: depth=1 ok=0 err=38 " \
  "$(as_stock ppxw "$P" -W -C "$CA" "$FH:8460/")"
check "proxy_undecodable: 8461, a proxyCertInfo that does not decode is no proxy, as stock" \
  "^exit=0/0 bridged=1 aside=0 same / .*cb: depth=0 ok=1 err=0 chain=3 .*verify: 0 ok" \
  "$(as_stock pbp "$P" -v -C "$CA" "$FH:8461/")"
check "override_all: -W, 8444, every call, as stock" "^exit=0/0 bridged=1 aside=0 same / cb: depth=0 ok=0 err=20 " \
  "$(as_stock pow "$P" -W -C "$CA" "$FH:8444/")"
# 0.9.8 clears its error queue once the chain is checked (ssl3_get_server_certificate), so what the
# check's own calls left there -- here a proxyCertInfo that does not decode -- never turns a
# non-blocking handshake's or read's would-block into SSL_ERROR_SSL.
check "check_leaves_no_error: -n, 8461 (an undecodable proxyCertInfo), non-blocking, as stock" \
  "^exit=0/0 bridged=1 aside=0 same / .*cb: depth=0 ok=1 err=0 chain=3 .*verify: 0 ok" \
  "$(as_stock pbn "$P" -n -v -C "$CA" "$FH:8461/")"
check "store_root_expired: an expired ca.pem in the CA file, 8441, as stock" \
  "^exit=1/1 bridged=1 aside=0 same / cb: depth=2 ok=0 err=10 chain=3 .*failed: verify: 10 " \
  "$(as_stock pex "$P" -v -C "$FIXTURES/ca-expired.pem" "$FH:8441/")"
# What the bridge cannot carry as stock would, it leaves to 0.9.8 before the first byte.
check "aside_appverify: SSL_CTX_set_cert_verify_callback, left to 0.9.8" "^exit=0/0 bridged=0 aside=1 same" \
  "$(as_stock paa "$P" -A -C "$CA" "$FH:8441/")"
HELLO_CAPTURE=(env AQ_TEST_TLS_SERVER="$FACADE_ROOTS_DIR/bin/clienthello-capture")
setup
check "aside_before_bytes: application verify sends only Apple's ClientHello" \
  "^exit=1 .* bridged=0 aside=1 / apple=1 modern=0$" \
  "$(run pah "${HELLO_CAPTURE[@]}" "$LOCAL_TLS_PROBE" -A -C "$CA" https://127.0.0.1/) / apple=$(grep -c 'clienthello: apple' "$CFG/pah.err") modern=$(grep -c 'clienthello: modern' "$CFG/pah.err")"
check "modern_failure_no_fallback: no Apple ClientHello follows the modern failure" \
  "^exit=1 .* bridged=1 aside=0 / modern=1 apple=0$" \
  "$(run pmh "${HELLO_CAPTURE[@]}" "$LOCAL_TLS_PROBE" -k https://127.0.0.1/) / modern=$(grep -c 'clienthello: modern' "$CFG/pmh.err") apple=$(grep -c 'clienthello: apple' "$CFG/pmh.err")"
check "aside_crlcheck: X509_V_FLAG_CRL_CHECK on the store, left to 0.9.8" "^exit=1/1 bridged=0 aside=1 same" \
  "$(as_stock pax "$P" -X -C "$CA" "$FH:8441/")"
check "aside_crlcheck_all: X509_V_FLAG_CRL_CHECK with CRL_CHECK_ALL on the store, left to 0.9.8" "^exit=1/1 bridged=0 aside=1 same" \
  "$(as_stock paz "$P" -X -Z -C "$CA" "$FH:8441/")"
# CRL_CHECK_ALL alone, as Ruby 2.0's default store sets it, checks nothing in 0.9.8: it only says how
# far CRL_CHECK reaches. So it is bridged, and the answers are stock's.
check "crlcheck_all_alone: X509_V_FLAG_CRL_CHECK_ALL alone on the store, 8441, as stock" \
  "^exit=0/0 bridged=1 aside=0 same / .*verify: 0 ok" "$(as_stock pza "$P" -Z -C "$CA" "$FH:8441/")"
check "crlcheck_all_alone: 8442, refused as stock" "^exit=1/1 bridged=1 aside=0 same / .*failed: verify: 10 " \
  "$(as_stock pze "$P" -Z -C "$CA" "$FH:8442/")"
# An SSL of the generic SSLv23_method starts as a server's, and 0.9.8's SSL_connect makes it a
# client's (SSL_set_connect_state) before anything else. Ruby 1.8 calls nothing else first.
n0=$(crashes ssl098probe)
check "generic_method: SSLv23_method, no SSL_set_connect_state, 8441, as stock" \
  "^exit=0/0 bridged=1 aside=0 same / .*verify: 0 ok" "$(as_stock pgm "$P" -G -v -C "$CA" "$FH:8441/")"
check "generic_method: 8444 refused, as stock" "^exit=1/1 bridged=1 aside=0 same / .*failed: verify: 20 " \
  "$(as_stock pgs "$P" -G -C "$CA" "$FH:8444/")"
check "generic_method: no crash report" "^0$" "$(($(crashes ssl098probe) - n0))"
# SSL_do_handshake on an SSL with no role is 0.9.8's own failure, "connection type not set": it is
# left to 0.9.8. In connect state it bridges, as SSL_connect does.
check "handshake_no_role: SSL_do_handshake, no role given, left to 0.9.8, as stock" "^exit=1/1 bridged=0 aside=1 same" \
  "$(as_stock pnr "$P" -h -C "$CA" "$FH:8441/")"
grep -q "connection type not set" "$CFG/pnr.err"; check "handshake_no_role: 0.9.8's connection type not set" "^0$" "$?"
check "handshake_connect_state: SSL_do_handshake after SSL_set_connect_state, as stock" \
  "^exit=0/0 bridged=1 aside=0 same / .*verify: 0 ok" "$(as_stock pdh "$P" -h -T -C "$CA" "$FH:8441/")"
check "aside_sslflags: X509_V_FLAG_CRL_CHECK on the SSL's own param, left to 0.9.8" "^exit=1/1 bridged=0 aside=1 same" \
  "$(as_stock pay "$P" -Y -C "$CA" "$FH:8441/")"
check "aside_purpose: SSL_CTX_set_purpose (SSL client), left to 0.9.8" "^exit=1/1 bridged=0 aside=1 same" \
  "$(as_stock pap "$P" -P -C "$CA" "$FH:8441/")"
setup
# The keychain is an anchor (stock: through TEA), unless the caller's environment disables TEA:
# then the caller's CA file is the only one, and a chain only the keychain trusts is refused.
check "keychain_anchor: github.com with an unrelated CA file" "^exit=0 .* bridged=1 aside=0 / verify: 0 ok$" \
  "$(run kg "$P" -C "$CA" https://github.com/) / $(grep '^verify:' "$CFG/kg")"
check "tea_off: github.com, OPENSSL_X509_TEA_DISABLE=1, refused" "^exit=1 .* bridged=1 aside=0 / failed: verify: 20 " \
  "$(run kgo env OPENSSL_X509_TEA_DISABLE=1 "$P" -C "$CA" https://github.com/) / $(grep '^failed:' "$CFG/kgo")"
check "tea_off: 8441 under the caller's own CA file still trusted" "^exit=0 .* bridged=1 aside=0 / verify: 0 ok$" \
  "$(run kpo env OPENSSL_X509_TEA_DISABLE=1 "$P" -C "$CA" "$FH:8441/") / $(grep '^verify:' "$CFG/kpo")"
# 0.9.8 keeps the SNI name across SSL_clear: the second request sends github.com's name to an IP
# fixture. No name goes into the trust evaluation, so it is trusted, as on stock.
check "sni_reuse: one SSL, github.com then an IP, the old name still set" "^exit=0 .* bridged=2 aside=0 / \[0\] verify: 0 ok \[1\] verify: 0 ok$" \
  "$(run sr "$P" -C "$CA" -r 2 https://github.com/ "$FH:8441/") / $(grep 'verify:' "$CFG/sr" | tr '\n' ' ' | sed 's/ $//')"
# A leaf sent alone, its issuer nowhere in the chain: 8463's is ca2 itself, 8464's ca2's intermediate.
# Its missing issuer is 0.9.8's 20, so the keychain is asked, as for any chain: the 10.6 test
# guest's trusts ca2, so 8463 passes there (10.9's does not), and 8464 fails everywhere, since
# nothing holds the intermediate. A callback that lets the 20 through sees 27 (check_trust) and
# then 21, and the keychain is not asked: the check passed.
case "$OSV" in
  10.6*) ll_want="^exit=0/0 bridged=1 aside=0 same / cb: depth=0 ok=0 err=20 chain=1 .* verify: 0 ok" ;;
  *)     ll_want="^exit=1/1 bridged=1 aside=0 same / cb: depth=0 ok=0 err=20 chain=1 .*failed: verify: 20 " ;;
esac
check "lone_leaf: 8463, a leaf under ca2 sent alone, as stock" "$ll_want" "$(as_stock ll1 "$P" -v -C "$CA" "$FH:8463/")"
check "lone_leaf_all: -W, 8463, every call, as stock" \
  "^exit=0/0 bridged=1 aside=0 same / cb: depth=0 ok=0 err=20 chain=1 .*cb: depth=0 ok=0 err=27 chain=1 .*cb: depth=0 ok=0 err=21 chain=1 .*verify: 21 " \
  "$(as_stock ll1w "$P" -W -C "$CA" "$FH:8463/")"
check "lone_leaf_override: -O, 8463: 20 let through, then 27 refused, as stock" \
  "^exit=1/1 bridged=1 aside=0 same / cb: depth=0 ok=0 err=20 chain=1 .*cb: depth=0 ok=0 err=27 chain=1 .*failed: verify: 27 " \
  "$(as_stock ll1o "$P" -O -C "$CA" "$FH:8463/")"
check "lone_leaf_no_int: 8464, valid2 without its intermediate, as stock" \
  "^exit=1/1 bridged=1 aside=0 same / cb: depth=0 ok=0 err=20 chain=1 .*failed: verify: 20 " \
  "$(as_stock ll2 "$P" -v -C "$CA" "$FH:8464/")"
case "$OSV" in 10.6*)
  # ca2 is trusted in this test guest's System keychain (Task 1's setup).
  check "cacert_tea: 8448 (ca2, in the keychain) with ca.pem, as stock" "^exit=0/0 bridged=1 aside=0 same / .*verify: 0 ok" \
    "$(as_stock ct "$P" -C "$CA" "$FH:8448/")"
  check "cacert_tea_off: the same with OPENSSL_X509_TEA_DISABLE=1, as stock" "^exit=1/1 bridged=1 aside=0 same / failed: verify: 20 " \
    "$(as_stock cto env OPENSSL_X509_TEA_DISABLE=1 "$P" -C "$CA" "$FH:8448/")"
  # 8450 sends ca2 itself: a root in the chain, trusted by this keychain's trust settings. With
  # TEA off the keychain's word must not count, even for a root the server hands over.
  check "root_in_chain: 8450, the keychain trusts the root sent, as stock" "^exit=0/0 bridged=1 aside=0 same / .*verify: 0 ok" \
    "$(as_stock rc0 "$P" -C "$CA" "$FH:8450/")"
  check "root_in_chain_tea_off: refused, X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN, as stock" "^exit=1/1 bridged=1 aside=0 same / failed: verify: 19 " \
    "$(as_stock rc1 env OPENSSL_X509_TEA_DISABLE=1 "$P" -C "$CA" "$FH:8450/")"
  # A root the caller's store holds is where the check ends, even one the keychain trusts.
  check "store_root_rejected_tea: ca2.pem rejecting serverAuth, 8448 (ca2 in the keychain), as stock" \
    "^exit=1/1 bridged=1 aside=0 same / cb: depth=2 ok=0 err=28 chain=3 .*failed: verify: 28 " \
    "$(as_stock krj "$P" -v -C "$FIXTURES/ca2-reject.pem" "$FH:8448/")"
  check "store_root_clientonly_tea: ca2.pem for clientAuth only, 8448, as stock" \
    "^exit=1/1 bridged=1 aside=0 same / cb: depth=2 ok=0 err=27 chain=3 .*failed: verify: 27 " \
    "$(as_stock kco "$P" -v -C "$FIXTURES/ca2-clientonly.pem" "$FH:8448/")"
  check "store_root_expired_tea: an expired ca2.pem in the CA file, the keychain's valid, 8448, as stock" \
    "^exit=1/1 bridged=1 aside=0 same / cb: depth=2 ok=0 err=10 chain=3 .*failed: verify: 10 " \
    "$(as_stock kex "$P" -v -C "$FIXTURES/ca2-expired.pem" "$FH:8448/")"
  # A bad signature on ca2's intermediate, under ca2 in the CA file: refused at the link, whatever
  # the keychain says of ca2.
  check "badsig_int_tea: 8454 under ca2.pem, the intermediate's 7, as stock" \
    "^exit=1/1 bridged=1 aside=0 same / .*cb: depth=1 ok=0 err=7 chain=3 .*failed: verify: 7 " \
    "$(as_stock kbi "$P" -O -C "$FIXTURES/ca2.pem" "$FH:8454/")"
  # The agent, after 0.9.8's 20, within the verify depth: 8448's chain is 3 with the keychain's root.
  check "tea_depth_2: -D 2, 8448 trusted by the keychain, as stock" \
    "^exit=0/0 bridged=1 aside=0 same / cb: depth=1 ok=0 err=20 chain=2 .*verify: 0 ok" \
    "$(as_stock kd2 "$P" -v -D 2 -C "$CA" "$FH:8448/")"
  check "tea_depth_1: -D 1, 8448 refused, as stock" \
    "^exit=1/1 bridged=1 aside=0 same / cb: depth=1 ok=0 err=20 chain=2 .*failed: verify: 20 " \
    "$(as_stock kd1 "$P" -v -D 1 -C "$CA" "$FH:8448/")"
  check "tea_override: -O, 8448: the callback's 0 at depth 1, then the keychain trusts it, as stock" \
    "^exit=0/0 bridged=1 aside=0 same / cb: depth=1 ok=0 err=20 chain=2 .*verify: 0 ok" \
    "$(as_stock kov "$P" -O -C "$CA" "$FH:8448/")"
  check "curl root_in_chain: as stock, measured now (0)" "^exit=0/0 bridged=1 aside=0 same" \
    "$(as_stock crc0 "${CURL[@]}" -o /dev/null --cacert "$CA" "$FH:8450/")"
  check "curl root_in_chain_tea_off: as stock, measured now (60)" "^exit=60/60 bridged=1 aside=0 same" \
    "$(as_stock crc1 env OPENSSL_X509_TEA_DISABLE=1 "${CURL[@]}" -o /dev/null --cacert "$CA" "$FH:8450/")" ;;
esac
# What the agent builds is not bounded by the depth; only what it is given is. With ca2's
# intermediate in the keychain as well, the leaf alone -- all that depth 1 or 0 leaves of the
# chain as sent -- is trusted, by stock and here alike, through a chain of 3 the agent built
# itself, longer than the depth allows the chain as sent. On 10.6 and 10.9 alike; 10.9's keychain
# does not trust ca2, so there ca2 is given admin-domain trust for these cases, as 10.6's test
# guest has it, only if it is not trusted already. The intermediate is put in the System keychain
# for these cases alone (sudo -n), and ca2 too where it was not trusted, and both are taken out
# again; the agent is stopped after each change, since it reads the keychain once, as it starts.
if [ "$MODE" != facade-roots ]; then
case "$OSV" in 10.6*|10.9*)
  KC=/Library/Keychains/System.keychain
  KCI=$(openssl x509 -in "$FIXTURES/ca2-int.pem" -noout -fingerprint -sha1 | sed 's/.*=//; s/://g')
  KC2=$(openssl x509 -in "$FIXTURES/ca2.pem" -noout -fingerprint -sha1 | sed 's/.*=//; s/://g')
  openssl x509 -in "$FIXTURES/ca2-int.pem" -outform DER -out "$DIR/build/ca2-int.der"
  SECURITY=${AQ_SECURITY:-security}
  ca2_trusted() { "$SECURITY" verify-cert -c "$FIXTURES/ca2.pem" 2>&1 | grep -q 'certificate verification successful'; }
  # 0 means present, 1 means a successful inventory proved absence, and 2 means the keychain could
  # not be inspected. Never turn 2 into absence: that would lose the recovery record after a
  # failed delete, or permit a new mutation while the existing state is unknown.
  cert_in_system() {
    local inventory status
    inventory=$("$SECURITY" find-certificate -a -Z "$KC" 2>/dev/null)
    status=$?
    [ $status = 0 ] || return 2
    printf '%s\n' "$inventory" | grep -q "$1"
  }
  cert_state_word() {
    cert_in_system "$1"
    case $? in 0) echo present ;; 1) echo absent ;; *) echo unknown ;; esac
  }
  # This directory is the recovery record for SIGKILL or power loss. A marker is written before
  # each mutation, and removed only after that exact certificate has been removed again. The next
  # run cleans any stale record before inspecting the keychain.
  KC_STATE="$DIR/build/openssl098-keychain-cleanup"
  cleanup_keychain_fixture() {
    local changed=0 failed=0 sha status pem_sha
    # Temporary files can only precede a mutation: the add is gated on both final marker names.
    rm -f "$KC_STATE/intermediate.sha1.tmp" "$KC_STATE/root.sha1.tmp" "$KC_STATE/root.pem.tmp"
    if [ -f "$KC_STATE/intermediate.sha1" ]; then
      sha=$(cat "$KC_STATE/intermediate.sha1")
      if ! printf '%s\n' "$sha" | grep -qE '^[0-9A-Fa-f]{40}$'; then
        echo "openssl098: invalid intermediate recovery marker retained" >&2
        failed=1
      else
        sudo -n "$SECURITY" delete-certificate -Z "$sha" "$KC" >/dev/null 2>&1 || true
        cert_in_system "$sha"; status=$?
        case $status in
          1) rm -f "$KC_STATE/intermediate.sha1"; changed=1 ;;
          0) echo "openssl098: keychain cleanup left certificate $sha installed; recovery marker retained" >&2; failed=1 ;;
          *) echo "openssl098: keychain cleanup could not inspect $KC; recovery marker retained" >&2; failed=1 ;;
        esac
      fi
    fi
    # Once one removal cannot be proved, do not make a second keychain mutation.
    if [ $failed = 0 ] && { [ -e "$KC_STATE/root.sha1" ] || [ -e "$KC_STATE/root.pem" ]; }; then
      if [ ! -f "$KC_STATE/root.sha1" ] || [ ! -f "$KC_STATE/root.pem" ]; then
        echo "openssl098: partial root recovery record retained" >&2
        failed=1
      else
        sha=$(cat "$KC_STATE/root.sha1")
        pem_sha=$(openssl x509 -in "$KC_STATE/root.pem" -noout -fingerprint -sha1 2>/dev/null | sed 's/.*=//; s/://g')
        if ! printf '%s\n' "$sha" | grep -qE '^[0-9A-Fa-f]{40}$' || [ "$pem_sha" != "$sha" ]; then
          echo "openssl098: invalid root recovery record retained" >&2
          failed=1
        elif ! sudo -n "$SECURITY" remove-trusted-cert -d "$KC_STATE/root.pem" >/dev/null 2>&1; then
          echo "openssl098: keychain cleanup could not remove admin trust for $sha; recovery record retained" >&2
          failed=1
        else
          changed=1
          sudo -n "$SECURITY" delete-certificate -Z "$sha" "$KC" >/dev/null 2>&1 || true
          cert_in_system "$sha"; status=$?
          case $status in
            1) rm -f "$KC_STATE/root.sha1" "$KC_STATE/root.pem"; changed=1 ;;
            0) echo "openssl098: keychain cleanup left certificate $sha installed; recovery marker retained" >&2; failed=1 ;;
            *) echo "openssl098: keychain cleanup could not inspect $KC; recovery marker retained" >&2; failed=1 ;;
          esac
        fi
      fi
    fi
    rmdir "$KC_STATE" >/dev/null 2>&1 || true
    [ $changed = 0 ] || launchctl stop com.apple.TrustEvaluationAgent 2>/dev/null
    [ $failed = 0 ]
  }
  prepare_root_recovery() {
    mkdir -p "$KC_STATE" || return 1
    rm -f "$KC_STATE/root.pem.tmp" "$KC_STATE/root.sha1.tmp"
    cp "$FIXTURES/ca2.pem" "$KC_STATE/root.pem.tmp" &&
      printf '%s\n' "$KC2" > "$KC_STATE/root.sha1.tmp" &&
      mv "$KC_STATE/root.pem.tmp" "$KC_STATE/root.pem" &&
      mv "$KC_STATE/root.sha1.tmp" "$KC_STATE/root.sha1"
  }
  prepare_intermediate_recovery() {
    mkdir -p "$KC_STATE" || return 1
    rm -f "$KC_STATE/intermediate.sha1.tmp"
    printf '%s\n' "$KCI" > "$KC_STATE/intermediate.sha1.tmp" &&
      mv "$KC_STATE/intermediate.sha1.tmp" "$KC_STATE/intermediate.sha1"
  }
  keychain_exit() { cleanup_keychain_fixture || true; }
  keychain_signal() { keychain_exit; exit 130; }
  keychain_ready=1
  cleanup_keychain_fixture || keychain_ready=0
  trap keychain_exit EXIT
  trap keychain_signal HUP INT TERM

  trusted_here=1; ready=$keychain_ready; preserve_root=0; intermediate_added=0
  if ! ca2_trusted; then
    trusted_here=0
    if [ $ready = 1 ]; then
      cert_in_system "$KC2"; root_state=$?
      case $root_state in
        0)
          # Its existing trust settings might include a deny. Do not replace state this test did
          # not create merely to make the fixture runnable.
          preserve_root=1; ready=0
          echo "  skip  tea_built_longer (ca2 already exists with non-trusting settings)" ;;
        1)
          if prepare_root_recovery; then
            sudo -n "$SECURITY" add-trusted-cert -d -r trustRoot -k "$KC" "$FIXTURES/ca2.pem" >/dev/null 2>&1 || ready=0
            launchctl stop com.apple.TrustEvaluationAgent 2>/dev/null
            ca2_trusted || ready=0
          else
            rm -f "$KC_STATE/root.sha1" "$KC_STATE/root.pem"
            ready=0
          fi ;;
        *)
          ready=0
          echo "  skip  tea_built_longer (System keychain could not be inspected)" ;;
      esac
    fi
  fi
  if [ $ready = 1 ]; then
    cert_in_system "$KCI"; intermediate_state=$?
    case $intermediate_state in
      0) ;;
      1)
        if prepare_intermediate_recovery; then
          if sudo -n "$SECURITY" add-certificates -k "$KC" "$DIR/build/ca2-int.der" >/dev/null 2>&1; then
            intermediate_added=1
          else
            ready=0
          fi
        else
          rm -f "$KC_STATE/intermediate.sha1"
          ready=0
        fi ;;
      *)
        ready=0
        echo "  skip  tea_built_longer (System keychain could not be inspected)" ;;
    esac
  fi
  if [ $ready = 1 ]; then
    launchctl stop com.apple.TrustEvaluationAgent 2>/dev/null
    for d in 1 0; do
      kl=$(as_stock kl$d "$P" -v -D $d -C "$CA" "$FH:8448/")
      check "tea_built_longer: -D $d, ca2's intermediate in the keychain too, 8448 trusted, as stock" \
        "^exit=0/0 bridged=1 aside=0 same / cb: depth=$d ok=0 err=20 chain=$((d + 1)) .*verify: 0 ok" "$kl"
      check "tea_built_longer: -D $d, the agent's chain longer than depth + 1" "^built=3$" \
        "$(grep -o 'openssl098: keychain trust .* built=[0-9]*' "$CFG/kl$d.log" | sed 's/.* //')"
    done
    if [ $intermediate_added = 1 ]; then
      if cleanup_keychain_fixture; then
        check "tea_built_longer: ca2's intermediate taken out of the keychain again" "^absent$" \
          "$(cert_state_word "$KCI")"
        check "tea_built_longer: -D 1, 8448 refused again without it, as stock" \
          "^exit=1/1 bridged=1 aside=0 same / cb: depth=1 ok=0 err=20 chain=2 .*failed: verify: 20 " \
          "$(as_stock kd1b "$P" -v -D 1 -C "$CA" "$FH:8448/")"
      else
        check "tea_built_longer: keychain fixture cleanup succeeded" "^clean$" "not clean"
      fi
    else
      echo "  skip  intermediate removal/refusal check (certificate pre-existed this test)"
    fi
  else
    [ $preserve_root = 1 ] ||
      check "tea_built_longer: ca2 trusted and its intermediate put in the System keychain (sudo -n)" "^added$" "not added"
  fi
  if [ $trusted_here = 0 ]; then
    if [ $preserve_root = 0 ]; then
      if cleanup_keychain_fixture; then
        check "tea_built_longer: ca2 not trusted again, as it was" "^untrusted absent$" \
          "$(ca2_trusted && echo trusted || echo untrusted) $(cert_state_word "$KC2")"
      else
        check "tea_built_longer: root fixture cleanup succeeded" "^clean$" "not clean"
      fi
    fi
  fi
  if cleanup_keychain_fixture; then
    trap - EXIT
  else
    check "tea_built_longer: final keychain cleanup succeeded" "^clean$" "not clean"
  fi
  trap - HUP INT TERM ;;
esac
else
  # This test-only shim can isolate the engine's in-process SecTrust object. Apple's stock 0.9.8
  # asks its out-of-process Trust Evaluation Agent instead, so a per-process inserted library
  # cannot change stock's anchors. Assert that boundary explicitly: stock remains refused, the
  # facade accepts only through the injected anchor/intermediate, and both refuse without the
  # intermediate. Installed mode above separately compares stock and facade through the real
  # system keychain transaction.
  ISO_ANCHOR="$STATE_ROOT/ca2.der"
  ISO_INTERMEDIATE="$STATE_ROOT/ca2-int.der"
  ISO_SHIM="$FACADE_ROOTS_DIR/bin/openssl098-trust-shim.dylib"
  /usr/bin/openssl x509 -in "$FIXTURES/ca2.pem" -outform DER -out "$ISO_ANCHOR"
  /usr/bin/openssl x509 -in "$FIXTURES/ca2-int.pem" -outform DER -out "$ISO_INTERMEDIATE"
  ISO_TRUST=(env DYLD_INSERT_LIBRARIES="$ISO_SHIM"
    AQ_SSL098_TEST_ANCHOR_DER="$ISO_ANCHOR" AQ_SSL098_TEST_INTERMEDIATE_DER="$ISO_INTERMEDIATE")
  for d in 1 0; do
    kl=$(as_stock kl$d "${ISO_TRUST[@]}" "$P" -v -D $d -C "$CA" "$FH:8448/")
    check "tea_built_longer: isolated -D $d reaches only the facade's in-process trust" \
      "^exit=1/0 bridged=1 aside=0 DIFF / .*verify: 20 .* // .*verify: 0 ok$" "$kl"
    check "tea_built_longer: isolated -D $d builds a chain longer than depth + 1" "^built=3$" \
      "$(grep -o 'openssl098: keychain trust .* built=[0-9]*' "$CFG/kl$d.log" | sed 's/.* //')"
    check "tea_built_longer: isolated -D $d inputs reach only the facade engine" "^stock=0 facade=1$" \
      "stock=$(grep -c 'trust-shim: isolated anchors-only=1 intermediate=1' "$CFG/kl$d.stock.err") facade=$(grep -c 'trust-shim: isolated anchors-only=1 intermediate=1' "$CFG/kl$d.err")"
  done
  ISO_ROOT_ONLY=(env DYLD_INSERT_LIBRARIES="$ISO_SHIM"
    AQ_SSL098_TEST_ANCHOR_DER="$ISO_ANCHOR")
  check "tea_built_longer: -D 1 refuses again without the isolated intermediate, as stock" \
    "^exit=1/1 bridged=1 aside=0 same / cb: depth=1 ok=0 err=20 chain=2 .*failed: verify: 20 " \
    "$(as_stock kd1b "${ISO_ROOT_ONLY[@]}" "$P" -v -D 1 -C "$CA" "$FH:8448/")"
  check "tea_built_longer: root-only shim reaches only the facade engine" "^stock=0 facade=1$" \
    "stock=$(grep -c 'trust-shim: isolated anchors-only=1 intermediate=0' "$CFG/kd1b.stock.err") facade=$(grep -c 'trust-shim: isolated anchors-only=1 intermediate=0' "$CFG/kd1b.err")"
fi
setup

echo "== sessions, what is reported, threads =="
# What 0.9.8 callers expect to read: TLSv1, and a cipher of 0.9.8's own -- of the caller's
# enabled ones that TLS 1.0 can use, the first that claims no more than the wire.
check "reported_version: SSL_get_version TLSv1, a 0.9.8 cipher, its bits and version" \
  "^exit=0 .* bridged=1 aside=0 / version: TLSv1 cipher: [A-Z0-9-]+ [0-9]+ TLSv1/SSLv3$" \
  "$(run rv "$P" -C "$CA" "$FH:8441/") / $(grep -E '^(version|cipher):' "$CFG/rv" | tr '\n' ' ' | sed 's/ $//')"
# What is reported never claims more than the wire: no more bits than the engine's suite, and
# forward secrecy only if it has it. Three suites: 8441's TLS 1.3 AES-256, github.com's TLS 1.3
# AES-128, and 8462's TLS 1.2 AES128-GCM-SHA256 with RSA key exchange (no forward secrecy).
# within <name> <probe args...>: exit, decisions, the wire's suite/bits/fs (the engine's, from the
# log), the reported one's (the probe's, fs by 0.9.8's names), and whether it is within the wire.
within() {
  local name=$1 r w wb wf c rb rf; shift
  r=$(run "$name" "$P" "$@"); r=$(echo "$r" | sed 's/ secs=[0-9]*//')
  w=$(grep -o 'handshake ok .*' "$CFG/$name.log" | head -1)
  wb=$(echo "$w" | sed -n 's/.* bits=\([0-9]*\).*/\1/p'); wf=$(echo "$w" | sed -n 's/.* fs=\([01]\).*/\1/p')
  c=$(sed -n 's/^cipher: //p' "$CFG/$name"); set -- $c
  rb=${2:-999}; rf=0; case ${1:-} in *EDH-*|*DHE-*|*ADH-*|*AECDH-*) rf=1 ;; esac
  echo "$r wire=$(echo "$w" | sed -n 's/.* cipher=\([^ ]*\).*/\1/p')/$wb/fs$wf reported=${1:-none}/$rb/fs$rf" \
       "$([ -n "$wb" ] && [ "$rb" -le "$wb" ] && { [ "$wf" = 1 ] || [ $rf = 0 ]; } && echo within || echo OVER)"
}
check "reported_within_wire: 8441, TLS 1.3 AES-256" "^exit=0 bridged=1 aside=0 wire=TLS_AES_256_GCM_SHA384/256/fs1 reported=[A-Z0-9-]+/[0-9]+/fs[01] within$" \
  "$(within rw1 -C "$CA" "$FH:8441/")"
check "reported_within_wire: github.com, TLS 1.3 AES-128" "^exit=0 bridged=1 aside=0 wire=TLS_AES_128_GCM_SHA256/128/fs1 reported=[A-Z0-9-]+/(40|56|64|128)/fs[01] within$" \
  "$(within rw2 https://github.com/)"
check "reported_within_wire: 8462, TLS 1.2 RSA key exchange, AES-128" "^exit=0 bridged=1 aside=0 wire=AES128-GCM-SHA256/128/fs0 reported=[A-Z0-9-]+/(40|56|64|128)/fs0 within$" \
  "$(within rw3 -C "$CA" "$FH:8462/")"
# A bridged connection has no 0.9.8 session to give (no resumption), and one handed to it is
# accepted and left unused: each connection is a full handshake, checked in full.
check "session_reuse_client: get1_session, set_session, two connections" \
  "^exit=0 .* bridged=2 aside=0 / \[0\] session: none get0: none reused: 0 \[1\] session: none get0: none reused: 0$" \
  "$(run sx "$P" -R -C "$CA" -r 2 "$FH:8441/") / $(grep 'session:' "$CFG/sx" | tr '\n' ' ' | sed 's/ $//')"
# The first connection is 0.9.8's own (an info callback), so its session is a real one; handed to
# the next two, which bridge, it is neither used nor given back as theirs.
check "session_stock_handed: 0.9.8's session handed to SSLs that bridge, ignored" \
  "^exit=0 .* bridged=2 aside=1 / \[0\] session: yes get0: yes reused: 0 \[1\] session: none get0: none reused: 0 \[2\] session: none get0: none reused: 0$" \
  "$(run ss "$P" -R -I 1 -C "$CA" -r 3 "$FH:8441/") / $(grep 'session:' "$CFG/ss" | tr '\n' ' ' | sed 's/ $//')"
# 0.9.8 resumes a session on its own (two connections with an info callback: the second has
# SSL_session_reused 1); then the SSL, not cleared but put back at the start of a client handshake
# with SSL_set_connect_state, bridges a third: that one says 0, whatever 0.9.8's flag still holds
# from the second. (Without SSL_set_connect_state the third is left to 0.9.8: not at the start.)
check "session_reused: stock resumes, then the SSL bridges without SSL_clear: reused 0" \
  "^exit=0 .* bridged=1 aside=2 / \[0\] session: yes get0: yes reused: 0 \[1\] session: yes get0: yes reused: 1 \[2\] session: none get0: none reused: 0$" \
  "$(run su "$P" -R -I 2 -N -T -C "$CA" -r 3 "$FH:8441/") / $(grep 'session:' "$CFG/su" | tr '\n' ' ' | sed 's/ $//')"
# Many threads, one SSL_CTX: its store, the side table and 0.9.8's ex_data all shared. Before
# 10.9 the engine needs CoreFoundation loaded on the main thread (cf_thread above), so there the
# probe loads it first (-L); without it, every connection is left to 0.9.8, which answers as stock.
case "$OSV" in 10.[678]*) cf=-L ;; *) cf= ;; esac
check "threads_shared_ctx: 8 threads x 50, one SSL_CTX, github.com${cf:+ (CoreFoundation loaded)}" \
  "^exit=0 .* bridged=400 aside=0 / ok: 400/400$" \
  "$(run th "$P" $cf -j 8 -r 50 https://github.com/) / $(grep '^ok:' "$CFG/th")"
case "$OSV" in 10.[678]*)
  setup_stock; r=$(run th0.stock "$P" -j 8 -r 50 https://github.com/); r="${r%% *} $(grep '^ok:' "$CFG/th0.stock")"
  setup
  check "threads_no_cf: the same without CoreFoundation, left to 0.9.8, as stock" \
    "^exit=1 .* bridged=0 aside=400 / ok: 0/400 // stock exit=1 ok: 0/400$" \
    "$(run th0 "$P" -j 8 -r 50 https://github.com/) / $(grep '^ok:' "$CFG/th0") // stock $r" ;;
esac

case "$OSV" in 10.[678]*)
echo "== trust: /usr/bin/curl, against stock's answers on this guest =="
# Each: the case's name in the stock baselines, and stock's exit there (stock-10.6.8.tsv and
# stock-10.6.8-modernroots.tsv agree on every one). The keychain holds Modern Roots and
# ca2, as for the second baseline. Bridged, every one is carried by the engine.
X=(env OPENSSL_X509_TEA_DISABLE=1)
cc() { # cc <case> <exit> <command...>
  local name=$1 want=$2; shift 2
  check "curl $name: exit $want, as stock" "^exit=$want .* bridged=1 aside=0$" "$(run "c_$name" "$@")"
}
cc refuse_expired 60 "${CURL[@]}" -o /dev/null --cacert "$CA" "$FH:8442/"
cc refuse_expired_tea_off 60 "${X[@]}" "${CURL[@]}" -o /dev/null --cacert "$CA" "$FH:8442/"
cc refuse_wrongname 51 "${CURL[@]}" -o /dev/null --cacert "$CA" "$FH:8443/"
cc refuse_selfsigned 60 "${CURL[@]}" -o /dev/null --cacert "$CA" "$FH:8444/"
cc refuse_untrusted 60 "${CURL[@]}" -o /dev/null --cacert "$CA" "$FH:8445/"
cc refuse_untrusted_tea_off 60 "${X[@]}" "${CURL[@]}" -o /dev/null --cacert "$CA" "$FH:8445/"
cc cacert_private 0 "${CURL[@]}" -o /dev/null --cacert "$CA" "$FH:8441/"
cc cacert_private_tea_off 0 "${X[@]}" "${CURL[@]}" -o /dev/null --cacert "$CA" "$FH:8441/"
cc cacert_wrong_ca 60 "${CURL[@]}" -o /dev/null --cacert "$FIXTURES/ca2.pem" "$FH:8441/"
cc fx8441_default_bundle 60 "${CURL[@]}" -o /dev/null "$FH:8441/"
cc cacert_tea 0 "${CURL[@]}" -o /dev/null --cacert "$CA" "$FH:8448/"
cc cacert_tea_off 60 "${X[@]}" "${CURL[@]}" -o /dev/null --cacert "$CA" "$FH:8448/"
cc cacert_tea_default_bundle 0 "${CURL[@]}" -o /dev/null "$FH:8448/"
cc cacert_example_com 0 "${CURL[@]}" -o /dev/null --cacert "$CA" https://example.com/
cc cacert_example_com_tea_off 60 "${X[@]}" "${CURL[@]}" -o /dev/null --cacert "$CA" https://example.com/
cc control_example_com 0 "${CURL[@]}" -o /dev/null https://example.com/
cc insecure_k_8442 0 "${CURL[@]}" -o /dev/null -k "$FH:8442/"
cc insecure_k_8443 0 "${CURL[@]}" -o /dev/null -k "$FH:8443/"
cc insecure_k_8444 0 "${CURL[@]}" -o /dev/null -k "$FH:8444/"
cc insecure_k_8445 0 "${CURL[@]}" -o /dev/null -k "$FH:8445/"
cc local_expired 60 "${CURL[@]}" -o /dev/null --cacert "$CA" "$FH:8442/"
cc local_self-signed 60 "${CURL[@]}" -o /dev/null "$FH:8444/"
cc local_untrusted-root 60 "${CURL[@]}" -o /dev/null --cacert "$CA" "$FH:8450/"
cc local_expired_k 0 "${CURL[@]}" -o /dev/null -k "$FH:8442/"
WILDCARD_PROXY=(env DYLD_INSERT_LIBRARIES="$FACADE_ROOTS_DIR/bin/proxy-connect.dylib"
  AQ_TEST_HTTPS_PROXY_SERVER="$FACADE_ROOTS_DIR/bin/openssl35-proxy-server"
  AQ_TEST_TLS_CERT="$FACADE_ROOTS_DIR/work/wildcard.pem"
  AQ_TEST_TLS_KEY="$FACADE_ROOTS_DIR/work/wildcard-key.pem")
# curl 7.19.7 accepts *.fixture.invalid for wrong.host.fixture.invalid, preserving the historical
# two-label wildcard case. The local CONNECT route
# avoids DNS and keeps the exact name check in curl itself.
check "curl local_wrong_host: historical two-label wildcard acceptance (0)" \
  "^exit=0 .* bridged=1 aside=0$" \
  "$(run c_bwh "${WILDCARD_PROXY[@]}" "${CURL[@]}" --proxy http://127.0.0.1:9 \
    -o /dev/null --cacert "$FACADE_ROOTS_DIR/work/selfsigned18.pem" \
    https://wrong.host.fixture.invalid/)"
# Stock never reaches github.com (35, TLS 1.0); bridged, a CA file of its own adds to the keychain
# unless TEA is off, as stock's cacert_example_com pair shows for a host it does reach.
check "curl cacert_github: keychain anchor, unrelated CA file (0)" "^exit=0 .* bridged=1 aside=0$" \
  "$(run c_cg "${CURL[@]}" -o /dev/null --cacert "$CA" https://github.com/)"
check "curl cacert_github_tea_off: refused (60)" "^exit=60 .* bridged=1 aside=0$" \
  "$(run c_cgo "${X[@]}" "${CURL[@]}" -o /dev/null --cacert "$CA" https://github.com/)"
check "curl lone_leaf: 8463, a leaf under ca2 sent alone, as stock (0)" "^exit=0/0 bridged=1 aside=0 same" \
  "$(as_stock cll1 "${CURL[@]}" -o /dev/null --cacert "$CA" "$FH:8463/")"
check "curl lone_leaf_no_int: 8464, valid2 without its intermediate, as stock (60)" "^exit=60/60 bridged=1 aside=0 same" \
  "$(as_stock cll2 "${CURL[@]}" -o /dev/null --cacert "$CA" "$FH:8464/")"
;; esac

case "$OSV" in 10.[678]*)
echo "== bridging: /usr/bin/curl, OpenSSL 0.9.8 on this release =="
# A Mavergreen release asset over 50 MB, and the digest its release publishes (the API's digest).
ASSET=https://github.com/Mavergreen/clang-22/releases/download/22.1.8-mavericks.20/llvm22-dev-22.1.8-mavericks.20-darwin-x86_64.tar.gz
ASSET_SHA=bb06b70a40d18f1d17500dd530a9b1ff552b1c97c88002b38c876c79437cd928
setup
check "curl_github" "^exit=0 .* bridged=1 " "$(run gh "${CURL[@]}" -f -o /dev/null https://github.com/)"
# curl -v names the cipher from SSL_get_current_cipher: one of 0.9.8's, not (NONE).
check "curl_reported_cipher: curl -v names a 0.9.8 cipher" "^exit=0 .* bridged=1 aside=0 / \* SSL connection using [A-Z0-9-]+$" \
  "$(run ghv "${CURL[@]}" -v -o /dev/null https://github.com/) / $(grep -E '^\* SSL connection using' "$CFG/ghv.err")"
check "i386_curl" "^exit=0 .* bridged=1 " "$(run gh32 arch -i386 "${CURL[@]}" -f -o /dev/null https://github.com/)"
run loc "${CURL[@]}" -o /dev/null -w '%{redirect_url}' "$ASSET" >/dev/null
check "curl_assets: release-assets.githubusercontent.com" "^exit=0 .* bridged=1 " \
  "$(run ra "${CURL[@]}" -f -o /dev/null "$(cat "$CFG/loc")")"
check "curl_claude: downloads.claude.ai" "^exit=0 .* bridged=1 " \
  "$(run cl "${CURL[@]}" -f -o /dev/null https://downloads.claude.ai/claude-code-releases/latest)"
check "curl_asset_sha: a release asset, through the redirect" "^exit=0 .* bridged=2 aside=0 / $ASSET_SHA$" \
  "$(run as "${CURL[@]}" -f -L -o "$CFG/asset" "$ASSET") / $(shasum -a 256 "$CFG/asset" 2>/dev/null | cut -d' ' -f1)"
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
  "$(run t10 "${CURL[@]}" -o /dev/null "$FH:8446/") msg=$(head -1 "$CFG/t10.err")"
setup allow-legacy-tls
check "legacy_flag: reached with allow-legacy-tls" "^exit=0 .* bridged=1 " "$(run t10l "${CURL[@]}" -k -o /dev/null "$FH:8446/")"
setup
check "step_aside_clientcert: 8441 as stock (0), left to 0.9.8" "^exit=0 .* bridged=0 aside=1$" \
  "$(run cc "${CURL[@]}" -o /dev/null --cacert "$FIXTURES/ca.pem" --cert "$FIXTURES/client.pem" --key "$FIXTURES/client-key.pem" "$FH:8441/")"
check "step_aside_clientcert: 8449 requiring one, as stock (0)" "^exit=0 .* bridged=0 aside=1$" \
  "$(run cc2 "${CURL[@]}" -o /dev/null --cacert "$FIXTURES/ca.pem" --cert "$FIXTURES/client.pem" --key "$FIXTURES/client-key.pem" "$FH:8449/")"
;; esac

rm -rf "$CFG"
CFG=""
echo
echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
