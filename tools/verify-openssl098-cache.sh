#!/bin/bash
# Verify the transaction's shared-cache index postcondition. Map membership proves that the
# cache rebuild indexed the intended path set; it does not claim that dyld will map either image
# from cache at runtime. Installed runtime-mapping probes provide that separate evidence.

set -eu

fail() { echo "openssl098 cache verifier: $*" >&2; exit 1; }

[ "$#" -eq 2 ] || fail "usage: $0 install|restore i386|x86_64"
ACTION=$1
ARCH=$2
case "$ACTION" in install|restore) ;; *) fail "unknown cache action: $ACTION" ;; esac
case "$ARCH" in i386|x86_64) ;; *) fail "unsupported cache architecture: $ARCH" ;; esac
[ "${AQ_INSTALL_ROOT:-}" = / ] || fail "production cache verifier requires root /"
[ "${AQ_INSTALL_CANONICAL:-}" = /usr/lib/libssl.0.9.8.dylib ] ||
  fail "canonical cache path is not exact"
[ "${AQ_INSTALL_DELEGATE:-}" = /usr/lib/libssl.0.9.8.apple ] ||
  fail "delegate cache path is not exact"

MAP="/var/db/dyld/dyld_shared_cache_${ARCH}.map"
[ -f "$MAP" ] && [ ! -L "$MAP" ] || fail "cache map is missing or unsafe: $MAP"
canonical_count=$(/usr/bin/awk '$0 == "/usr/lib/libssl.0.9.8.dylib" { count++ } END { print count + 0 }' "$MAP")
delegate_count=$(/usr/bin/awk '$0 == "/usr/lib/libssl.0.9.8.apple" { count++ } END { print count + 0 }' "$MAP")
[ "$canonical_count" = 1 ] ||
  fail "$ARCH cache map contains canonical $canonical_count times"
if [ "$ACTION" = install ]; then
  [ "$delegate_count" = 1 ] ||
    fail "$ARCH install cache map contains delegate $delegate_count times"
else
  [ "$delegate_count" = 0 ] ||
    fail "$ARCH restore cache map still contains delegate $delegate_count times"
fi
