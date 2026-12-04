#!/bin/bash

set -eu

DIR="$(cd "$(dirname "$0")/.." && pwd)"
CC="${AQUATRANSPORT_CC:-/usr/bin/clang}"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/aquatransport-macho-test.XXXXXX")"
TMP="$(cd "$TMP" && pwd -P)"
trap 'rm -rf "$TMP"' EXIT HUP INT TERM

if [ -n "${MACHO_REWRITE_ID_BIN:-}" ]; then
  HELPER="$MACHO_REWRITE_ID_BIN"
else
  HELPER="$TMP/aquatransport-macho-rewrite-id"
  "$CC" -std=c99 -Wall -Wextra -Werror -O2 \
    "$DIR/tools/macho-rewrite-id.c" -o "$HELPER"
fi

[ -x "$HELPER" ] || { echo "FAIL: helper is not executable: $HELPER"; exit 1; }

STAGE="${AQUATRANSPORT_STAGE_DIR:-$DIR/build/stage/usr/share/aquatransport}"
PRISTINE_OVERRIDE="${AQUATRANSPORT_PRISTINE_LIBSSL:-}"
product_version=$(/usr/bin/sw_vers -productVersion)
product_build=$(/usr/bin/sw_vers -buildVersion)
if [ -n "$PRISTINE_OVERRIDE" ]; then
  PRISTINE=$("$DIR/tools/select-openssl098-pristine.sh" \
    "$STAGE/openssl098-supported-builds.tsv" "$STAGE/openssl098-macho.py" \
    "$STAGE/libssl.0.9.8.facade-intel.dylib" "$STAGE/aquatransport-macho-rewrite-id" \
    "$PRISTINE_OVERRIDE" "$PRISTINE_OVERRIDE.aq-no-recovery" \
    "$PRISTINE_OVERRIDE.aq-no-delegate" "$PRISTINE_OVERRIDE.aq-no-state" \
    "$PRISTINE_OVERRIDE.aq-no-pending" "$product_version" "$product_build")
else
  PRISTINE=$("$DIR/tools/select-openssl098-pristine.sh" \
    "$STAGE/openssl098-supported-builds.tsv" "$STAGE/openssl098-macho.py" \
    "$STAGE/libssl.0.9.8.facade-intel.dylib" "$STAGE/aquatransport-macho-rewrite-id" \
    /usr/lib/libssl.0.9.8.dylib /usr/lib/libssl.0.9.8.dylib.original \
    /usr/lib/libssl.0.9.8.apple /usr/share/aquatransport/openssl098-component.state \
    /usr/share/aquatransport/.openssl098-cache-pending "$product_version" "$product_build")
fi

"$CC" -std=c99 -Wall -Wextra -Werror -O2 \
  "$DIR/tools/macho-rewrite-id-test.c" -o "$TMP/macho-rewrite-id-test"
AQUATRANSPORT_PRISTINE_LIBSSL="$PRISTINE" \
  "$TMP/macho-rewrite-id-test" "$HELPER" "$TMP"

if [ -n "$PRISTINE" ]; then
  OUT="$TMP/libssl.0.9.8.apple"
  "$HELPER" "$PRISTINE" "$OUT" \
    /usr/lib/libssl.0.9.8.dylib /usr/lib/libssl.0.9.8.apple
  if /usr/bin/otool -l "$OUT" | /usr/bin/grep -q LC_CODE_SIGNATURE; then
    echo "FAIL: rewritten pristine image retains LC_CODE_SIGNATURE" >&2
    exit 1
  fi
  /usr/bin/nm -gU "$PRISTINE" > "$TMP/pristine.exports"
  /usr/bin/nm -gU "$OUT" > "$TMP/rewritten.exports"
  cmp "$TMP/pristine.exports" "$TMP/rewritten.exports"
  /usr/bin/otool -L "$PRISTINE" | /usr/bin/awk 'NR > 2' > "$TMP/pristine.dependencies"
  /usr/bin/otool -L "$OUT" | /usr/bin/awk 'NR > 2' > "$TMP/rewritten.dependencies"
  cmp "$TMP/pristine.dependencies" "$TMP/rewritten.dependencies"

  /usr/bin/codesign --display --verbose=4 "$OUT" > "$TMP/codesign.log" 2>&1 && {
    echo "FAIL: rewritten delegate is still signed" >&2
    exit 1
  }
  /usr/bin/grep -Fq 'code object is not signed at all' "$TMP/codesign.log" || {
    /bin/cat "$TMP/codesign.log" >&2
    echo "FAIL: codesign did not report the delegate unsigned" >&2
    exit 1
  }

  if [ "$(/usr/bin/sw_vers -buildVersion)" = 13F1911 ]; then
    FACADE="$STAGE/libssl.0.9.8.facade-intel.dylib"
    ENGINE="$STAGE/aquatransport_engine.dylib"
    [ -f "$FACADE" ] || { echo "FAIL: missing fresh staged facade: $FACADE" >&2; exit 1; }
    [ -f "$ENGINE" ] || { echo "FAIL: missing fresh staged engine: $ENGINE" >&2; exit 1; }
    FAKE_LIB="$TMP/fake-root/usr/lib"
    FAKE_AQ="$TMP/fake-root/usr/share/aquatransport"
    mkdir -p "$FAKE_LIB" "$FAKE_AQ" "$TMP/config"
    cp "$FACADE" "$FAKE_LIB/libssl.0.9.8.dylib"
    cp "$OUT" "$FAKE_LIB/libssl.0.9.8.apple"
    cp "$ENGINE" "$FAKE_AQ/aquatransport_engine.dylib"
    printf 'never-match-this-process\n' > "$TMP/config/disabled.txt"
    : > "$TMP/config/flags.txt"

    PYCODE='import socket, ssl; s=socket.socket(); w=ssl.wrap_socket(s, do_handshake_on_connect=False); print("PYTHON_SSL_OK %s" % ssl.OPENSSL_VERSION); w.close()'
    RUBYCODE='require "socket"; require "openssl"; c=OpenSSL::SSL::SSLContext.new; puts "RUBY_SSL_OK #{OpenSSL::OPENSSL_VERSION}"'
    for host in python ruby; do
      for arch in x86_64 i386; do
        log="$TMP/$host-$arch.log"
        if [ "$host" = python ]; then
          AQUATRANSPORT_DIR="$TMP/config" DYLD_LIBRARY_PATH="$FAKE_LIB:$FAKE_AQ" \
            DYLD_PRINT_LIBRARIES=1 /usr/bin/arch -"$arch" /usr/bin/python \
            -c "$PYCODE" > "$log" 2>&1 || {
              rc=$?; /bin/cat "$log" >&2
              echo "FAIL: signed Python $arch exited $rc" >&2; exit 1;
            }
        else
          AQUATRANSPORT_DIR="$TMP/config" DYLD_LIBRARY_PATH="$FAKE_LIB:$FAKE_AQ" \
            DYLD_PRINT_LIBRARIES=1 /usr/bin/arch -"$arch" /usr/bin/ruby \
            -e "$RUBYCODE" > "$log" 2>&1 || {
              rc=$?; /bin/cat "$log" >&2
              echo "FAIL: signed Ruby $arch exited $rc" >&2; exit 1;
            }
        fi
        /usr/bin/grep -Fq "dyld: loaded: $FAKE_LIB/libssl.0.9.8.dylib" "$log" || {
          echo "FAIL: $host $arch did not map the fresh facade" >&2; exit 1;
        }
        /usr/bin/grep -Fq "dyld: loaded: $FAKE_LIB/libssl.0.9.8.apple" "$log" || {
          echo "FAIL: $host $arch did not map the unsigned delegate" >&2; exit 1;
        }
        if /usr/bin/awk -v fake="$TMP/fake-root" '
          /^dyld: loaded:/ && /\/usr\/share\/aquatransport\// && index($0, fake) == 0 { found=1 }
          END { exit !found }
        ' "$log"; then
          echo "FAIL: $host $arch mapped an installed AquaTransport image" >&2
          exit 1
        fi
        marker=$(echo "$host" | /usr/bin/tr '[:lower:]' '[:upper:]')_SSL_OK
        /usr/bin/grep -q "^$marker " "$log" || {
          echo "FAIL: $host $arch did not complete SSL initialization" >&2; exit 1;
        }
        echo "PASS: signed $host $arch accepted the unsigned delegate"
      done
    done
  fi
fi

echo "PASS: Mach-O ID rewrite tests"
