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
# Each case reads the engine's debug log, /tmp/aquatransport-<uid>.log, written when "debug" is
# in flags.txt. Every hook in the group logs "openssl098: <function>" there, so a process's
# lines say whether its calls reached the group.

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
  check "$a: scope_apple: ssl098probe reaches the hooks" "^exit=0 engine=1 hooks=[1-9]" "$(probe $a ssl098probe)"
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

rm -rf "$CFG"
echo
echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
