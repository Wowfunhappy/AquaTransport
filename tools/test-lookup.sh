#!/bin/bash
# The Lookup fixes (docs/LOOKUP.md) in a process named com.apple.lookupd, i386 and x86_64. No
# installation: each run keeps the installed engine out of itself, loads the build's, and
# sandboxes only itself. The "fixes" runs look up "apple" on Wikipedia, so they need network
# access.
set -euo pipefail
DIR="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$DIR/build/lookup-test"
ENGINE="${1:-$DIR/build/stage/usr/share/aquatransport/aquatransport_engine.dylib}"
mkdir -p "$OUT/startup" "$OUT/fixes" "$OUT/disabled"
printf 'com.apple.lookupd\n' > "$OUT/startup/disabled.txt"
for rules in fixes disabled; do
    cp "$DIR/packaging/Default Configuration/headers.txt" "$OUT/$rules/headers.txt"
    printf '*\nhttps://fr.wikipedia.org/w/\nhttps://fr.m.wikipedia.org/w/\n' > "$OUT/$rules/redirects.txt"
    : > "$OUT/$rules/disabled.txt"
done
: > "$OUT/fixes/flags.txt"
printf 'disable-lookup-fixes\n' > "$OUT/disabled/flags.txt"
clang -arch x86_64 -arch i386 -mmacosx-version-min=10.7 -Wall -Wextra -Wno-deprecated-declarations \
    "$DIR/tools/lookup-test.c" -framework CoreFoundation -framework CFNetwork -framework CoreServices \
    -o "$OUT/com.apple.lookupd"
status=0
for arch in x86_64 i386; do
    # mode:rules -- "other" runs under another name with the fixes' rules.
    for run in fixes:fixes disabled:disabled other:fixes; do
        AQUATRANSPORT_DIR="$OUT/startup" /usr/bin/arch -"$arch" \
            "$OUT/com.apple.lookupd" "$ENGINE" "$OUT/${run#*:}" "${run%%:*}" || status=1
    done
done
exit $status
