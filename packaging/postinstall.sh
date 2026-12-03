#!/bin/bash

set -e
# The package runs this with neither set. install-macos.sh passes them through, so a copy of
# Security and of libssl can be patched in place of the system's (docs/TECHNICAL.md).
SECURITY_BIN="${AQ_SECURITY_PATH:-/System/Library/Frameworks/Security.framework/Versions/A/Security}"
# Apple's OpenSSL 0.9.8. Python's and Ruby's SSL modules speak TLS through it without ever
# loading Security, so it names the library too.
LIBSSL_BIN="${AQ_LIBSSL_PATH:-/usr/lib/libssl.0.9.8.dylib}"
# The package carries insert_dylib beside this script, and runs it from there.
INSERT_DYLIB="${AQ_INSERT_DYLIB:-./insert_dylib}"
# A cache rebuild that fails must remain recoverable by a later installer run: once the
# binaries have .original links, they are deliberately not patched again. Keep the need for
# a rebuild beside AquaTransport's other runtime state until update_dyld_shared_cache succeeds.
CACHE_PENDING="${AQ_CACHE_PENDING:-/usr/share/aquatransport/.dyld-cache-pending}"

# Each binary is patched once; an upgrade that finds its original already saved leaves it alone.
# If a step fails partway (set -e), the exit still removes the half-made copy and, when one binary
# was already swapped, rebuilds the shared cache for it: a patched file the cache still records
# would leave the cache describing a file that is no longer there.
finish_patching() {
    rm -f "$SECURITY_BIN.new" "$LIBSSL_BIN.new"
    if [[ -e "$CACHE_PENDING" ]]
    then
        update_dyld_shared_cache
        rm -f "$CACHE_PENDING"
    fi
}
trap finish_patching EXIT
for bin in "$SECURITY_BIN" "$LIBSSL_BIN"
do
    if [[ -e "$bin.original" || ! -f "$bin" ]]
    then
        continue
    fi
    # Write the load command into a copy.
    "$INSERT_DYLIB" --weak --all-yes --strip-codesig "/usr/share/aquatransport/aquatransport.dylib" "$bin" "$bin.new"
    chown root:wheel "$bin.new"
    chmod 0755 "$bin.new"

    # Save the original (hard link), then swap atomically. If the swap fails, the original is
    # still in place, so its link goes too: a .original beside an unpatched file would read as
    # already patched next time. Record the cache work before the swap, so interruption cannot
    # leave a changed binary without a durable reason for the next install to rebuild the cache.
    : > "$CACHE_PENDING"
    ln "$bin" "$bin.original"
    mv -f "$bin.new" "$bin" || { rm -f "$bin.original"; exit 1; }
done
finish_patching
trap - EXIT
