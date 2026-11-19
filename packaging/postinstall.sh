#!/bin/bash

set -e
# The package runs this with neither set. install-macos.sh passes them through, so a copy of
# Security can be patched in place of the system's (docs/TECHNICAL.md).
SECURITY_BIN="${AQ_SECURITY_PATH:-/System/Library/Frameworks/Security.framework/Versions/A/Security}"
# The package carries insert_dylib beside this script, and runs it from there.
INSERT_DYLIB="${AQ_INSERT_DYLIB:-./insert_dylib}"

if [[ ! -e "$SECURITY_BIN.original" ]]
then
# Write the load command into a copy of Security.
"$INSERT_DYLIB" --weak --all-yes --strip-codesig "/usr/share/aquatransport/aquatransport.dylib" "$SECURITY_BIN" "$SECURITY_BIN.new"
chown root:wheel "$SECURITY_BIN.new"
chmod 0755 "$SECURITY_BIN.new"

# Save the original (hard link), then swap atomically.
ln "$SECURITY_BIN" "$SECURITY_BIN.original"
mv -f "$SECURITY_BIN.new" "$SECURITY_BIN"

update_dyld_shared_cache
fi