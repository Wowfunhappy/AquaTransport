#!/bin/bash

# THIS INSTALLER WAS BUILT BY THE LLM AND IS INTENDED FOR QUICK TESTING DURING DEVELOPMENT
# IT IS _NOT_ THE RECOMMENDED/OFFICIAL WAY TO INSTALL AQUATRANSPORT USE THE PKG FOR THAT!
#
#
# Installs AquaTransport on Mac OS X 10.6 - 10.9.
#
#   sudo ./install-macos.sh install
#   sudo ./install-macos.sh restore-openssl098
#   Remove using packaging/DMG Image/Uninstall.command
#
# Security.framework is given a weak load command naming the library, so every process that
# loads Security loads it too, at launch, before it can complete a handshake. Security is what
# exports SSLHandshake and the rest, so those are exactly the processes that could use Secure
# Transport. The optional Mavericks AirDrop adapter uses a socket-activated radio helper.
#
# Apple's OpenSSL 0.9.8 clients that never load Security (Python, Ruby) use a transactional
# compatibility facade at /usr/lib/libssl.0.9.8.dylib. Its signed Apple original and explicitly
# unsigned delegate are validated and managed by tools/install-openssl098-component.sh.
#
# The flip side is that a library which crashes in its constructor takes down everything that
# loads Security, loginwindow included. If that happens, boot from another volume or into
# single-user mode (Cmd-S, then `mount -uw /`) and put the original back:
#
#   ln -f /System/Library/Frameworks/Security.framework/Versions/A/Security.original \
#         /System/Library/Frameworks/Security.framework/Versions/A/Security
#   ln -f /usr/lib/libssl.0.9.8.dylib.original /usr/lib/libssl.0.9.8.dylib

set -e
DIR="$(cd "$(dirname "$0")" && pwd)"
SRC="$DIR/build/stage/usr/share/aquatransport"
DEFAULTS="$DIR/packaging/Default Configuration"
LIBDIR=/usr/share/aquatransport
CONFDIR="$LIBDIR/config"
DYLIB="$LIBDIR/aquatransport.dylib"
ENGINE="$LIBDIR/aquatransport_engine.dylib"
SEC="${AQ_SECURITY_PATH:-/System/Library/Frameworks/Security.framework/Versions/A/Security}"
BACKUP="$SEC.original"
INSERT="${AQ_INSERT_DYLIB:-$DIR/packaging/insert_dylib}"
OPENSSL098_INSTALLER="$DIR/tools/install-openssl098-component.sh"
OPENSSL098_MANIFEST="$LIBDIR/openssl098-supported-builds.tsv"
OPENSSL098_CACHE=/usr/bin/update_dyld_shared_cache
# packaging/postinstall.sh still owns the Security.framework development patch. Its historical
# libssl branch receives this deliberately nonexistent build-state path so it cannot race the
# component transaction or create the retired load-command patch.
POSTINSTALL_LIBSSL_SENTINEL="$DIR/build/.postinstall-libssl-disabled"

case "${1:-}" in
  install) MODE=install ;;
  restore-openssl098) MODE=restore ;;
  *) sed -n '2,6p' "$0" | sed 's/^# \{0,1\}//'; exit 1 ;;
esac
[ "$EUID" = 0 ] || { echo "run with sudo"; exit 1; }

if [ "$MODE" = restore ]; then
  [ -x "$OPENSSL098_INSTALLER" ] || { echo "missing component installer: $OPENSSL098_INSTALLER"; exit 1; }
  [ -x "$OPENSSL098_CACHE" ] || { echo "missing shared-cache command: $OPENSSL098_CACHE"; exit 1; }
  RESTORE_PAYLOAD="$LIBDIR"
  for component in libssl.0.9.8.facade-intel.dylib aquatransport-macho-rewrite-id \
    openssl098-macho.py \
    openssl098-supported-builds.tsv; do
    if [ ! -f "$RESTORE_PAYLOAD/$component" ]; then RESTORE_PAYLOAD="$SRC"; break; fi
  done
  "$OPENSSL098_INSTALLER" restore --root / --payload "$RESTORE_PAYLOAD" \
    --manifest "$RESTORE_PAYLOAD/openssl098-supported-builds.tsv" \
    --cache-command "$OPENSSL098_CACHE"
  exit 0
fi

[ ! -e "$POSTINSTALL_LIBSSL_SENTINEL" ] || {
  echo "development postinstall sentinel unexpectedly exists: $POSTINSTALL_LIBSSL_SENTINEL"
  exit 1
}
[ -x "$OPENSSL098_INSTALLER" ] || { echo "missing component installer: $OPENSSL098_INSTALLER"; exit 1; }
[ -x "$OPENSSL098_CACHE" ] || { echo "missing shared-cache command: $OPENSSL098_CACHE"; exit 1; }

if [ -e "$BACKUP" ]; then
  # Updating the payload needs no further framework patch. Refuse an inconsistent
  # backup/patch pair before changing anything, retaining the recovery original.
  LC_ALL=C grep -q -a -F "$DYLIB" "$SEC" ||
    { echo "Security backup exists but the AquaTransport load command is missing"; exit 1; }
fi
# Require the complete payload before replacing any library. Package installations
# can supply it in LIBDIR instead of the build stage.
for lib in aquatransport_maps.dylib aquatransport_gsa.dylib aquatransport_safari.dylib aquatransport_engine.dylib aquatransport.dylib; do
  [ -f "$SRC/$lib" ] || [ -f "$LIBDIR/$lib" ] ||
    { echo "missing $lib -- run ./build-macos.sh first"; exit 1; }
done
[ -f "$SRC/aquatransport-anisette" ] || [ -f "$LIBDIR/aquatransport-anisette" ] ||
  { echo "missing local Anisette service -- run ./build-macos.sh first"; exit 1; }
for component in libssl.0.9.8.facade-intel.dylib aquatransport-macho-rewrite-id \
  openssl098-macho.py \
  openssl098-supported-builds.tsv; do
  [ -f "$SRC/$component" ] ||
    { echo "missing staged $component -- run ./build-macos.sh first"; exit 1; }
done

# A package install has already put the library in place; a build in this tree supersedes it,
# by rename rather than in-place write, so a load in progress never sees a partial file.
# Dependencies go first. Only the loader is named by a load command, so a window in which
# the loader is present and the engine is not is a window of processes without TLS.
mkdir -p "$LIBDIR" "$CONFDIR"
for lib in aquatransport_maps.dylib aquatransport_gsa.dylib aquatransport_safari.dylib aquatransport_engine.dylib aquatransport.dylib; do
  if [ -f "$SRC/$lib" ]; then
    cp "$SRC/$lib" "$LIBDIR/$lib.new"
    chown root:wheel "$LIBDIR/$lib.new"; chmod 0644 "$LIBDIR/$lib.new"
    mv -f "$LIBDIR/$lib.new" "$LIBDIR/$lib"
  fi
done
[ -f "$DYLIB" ] || { echo "no library at $DYLIB -- run ./build-macos.sh first"; exit 1; }
[ -f "$ENGINE" ] || { echo "no engine at $ENGINE -- run ./build-macos.sh first"; exit 1; }
for component in libssl.0.9.8.facade-intel.dylib openssl098-supported-builds.tsv; do
  cp "$SRC/$component" "$LIBDIR/$component.new"
  chown root:wheel "$LIBDIR/$component.new"; chmod 0644 "$LIBDIR/$component.new"
  mv -f "$LIBDIR/$component.new" "$LIBDIR/$component"
done
for component in aquatransport-macho-rewrite-id openssl098-macho.py; do
  cp "$SRC/$component" "$LIBDIR/$component.new"
  chown root:wheel "$LIBDIR/$component.new"
  chmod 0755 "$LIBDIR/$component.new"
  mv -f "$LIBDIR/$component.new" "$LIBDIR/$component"
done
if [ -f "$SRC/aquatransport-anisette" ]; then
  install -o root -g wheel -m 755 "$SRC/aquatransport-anisette" "$LIBDIR/aquatransport-anisette.new"
  mv -f "$LIBDIR/aquatransport-anisette.new" "$LIBDIR/aquatransport-anisette"
fi
install -o root -g wheel -m 644 "$DIR/src/mac/org.aquatransport.anisette.plist" "$LIBDIR/"
if [ -f "$SRC/cloudtabs/aquatransport-cloudtabs-authorize" ]; then
  install -d -o root -g wheel -m 755 "$LIBDIR/cloudtabs"
  install -o root -g wheel -m 644 "$SRC/cloudtabs/aquatransport_cloudtabs_native.dylib" "$LIBDIR/cloudtabs/aquatransport_cloudtabs_native.dylib.new"
  mv -f "$LIBDIR/cloudtabs/aquatransport_cloudtabs_native.dylib.new" "$LIBDIR/cloudtabs/aquatransport_cloudtabs_native.dylib"
  for source in "$SRC/cloudtabs/"*.py; do
    install -o root -g wheel -m 644 "$source" "$LIBDIR/cloudtabs/"
  done
  for executable in aquatransport-cloudtabs aquatransport-cloudtabs-authorize; do
    install -o root -g wheel -m 755 "$SRC/cloudtabs/$executable" "$LIBDIR/cloudtabs/$executable.new"
    mv -f "$LIBDIR/cloudtabs/$executable.new" "$LIBDIR/cloudtabs/$executable"
  done
  install -o root -g wheel -m 644 "$SRC/cloudtabs/org.aquatransport.cloudtabs.plist" "$LIBDIR/cloudtabs/"
fi
# Seed each rule file from the shipped default when it is not already present, so a reinstall
# keeps a user's edits. flags.txt has no default and starts empty.
for f in headers.txt redirects.txt disabled.txt; do
  [ -f "$CONFDIR/$f" ] || cp "$DEFAULTS/$f" "$CONFDIR/$f"
done
[ -f "$CONFDIR/flags.txt" ] || : > "$CONFDIR/flags.txt"

# Everything stays world-readable: system.sb grants file-read* under /usr/share only for
# world-readable files, and because the load command is weak, a sandboxed process that cannot
# read the library is left unpatched in silence rather than failing. The library directory is
# root:wheel because the library loads into root daemons.
chown root:wheel "$LIBDIR" "$DYLIB" "$ENGINE"
chmod 0755 "$LIBDIR"; chmod 0644 "$DYLIB" "$ENGINE"
for lib in aquatransport_gsa.dylib aquatransport_maps.dylib aquatransport_safari.dylib; do
  if [ -f "$LIBDIR/$lib" ]; then
    chown root:wheel "$LIBDIR/$lib"; chmod 0644 "$LIBDIR/$lib"
  fi
done

# The rule files sit in their own group-writable directory so an admin can edit them in a GUI
# editor -- whose save replaces the file, needing write on the directory -- without write to the
# directory that holds the dylibs. root:admin 0775 on the directory and 0664 on the files, still
# world-readable for the sandbox; the subpath grant reaches this depth under /usr/share.
chown root:admin "$CONFDIR"; chmod 0775 "$CONFDIR"
chown root:admin "$CONFDIR"/*; chmod 0664 "$CONFDIR"/*

# Install the optional radio payload, then use the package's installation steps.
if [ -f "$SRC/aquatransport_airdrop.dylib" ]; then
  install -d -o root -g wheel -m 755 "$LIBDIR/airdrop"
  install -o root -g wheel -m 755 "$SRC/airdrop/"{ad_ble_wake,org.aquatransport.airdrop,owl} "$LIBDIR/airdrop/"
  install -o root -g wheel -m 644 "$SRC/airdrop/org.aquatransport.airdrop.plist" "$LIBDIR/airdrop/"
  install -d -o root -g wheel -m 755 "$LIBDIR/airdrop/AirDropUI.bundle/Contents/Resources"
  install -o root -g wheel -m 644 "$SRC/airdrop/AirDropUI.bundle/Contents/Info.plist" "$LIBDIR/airdrop/AirDropUI.bundle/Contents/"
  for locale in "$SRC/airdrop/AirDropUI.bundle/Contents/Resources/"*.lproj; do
    locale_dest="$LIBDIR/airdrop/AirDropUI.bundle/Contents/Resources/$(basename "$locale")"
    install -d -o root -g wheel -m 755 "$locale_dest"
    install -o root -g wheel -m 644 "$locale/Localizable.strings" "$locale_dest/"
  done
  install -o root -g wheel -m 644 "$SRC/aquatransport_airdrop.dylib" "$LIBDIR/"
fi
if [ -f "$SRC/aquatransport-bootstrap" ]; then
  install -o root -g wheel -m 755 "$SRC/aquatransport-bootstrap" "$LIBDIR/"
  install -o root -g wheel -m 644 "$DIR/build/stage/Library/LaunchDaemons/org.aquatransport.bootstrap.plist" /Library/LaunchDaemons/
fi
"$OPENSSL098_INSTALLER" install --root / --payload "$LIBDIR" \
  --manifest "$OPENSSL098_MANIFEST" --cache-command "$OPENSSL098_CACHE"
AQ_SECURITY_PATH="$SEC" AQ_LIBSSL_PATH="$POSTINSTALL_LIBSSL_SENTINEL" \
  AQ_INSERT_DYLIB="$INSERT" bash "$DIR/packaging/postinstall.sh"

# Safari's worker runs in the signed-in user's session. Setup creates its
# private state under that user's Library directory.
CLOUD_AGENT="$LIBDIR/cloudtabs/org.aquatransport.cloudtabs.plist"
if [ -f "$CLOUD_AGENT" ] && [ -x "$LIBDIR/cloudtabs/aquatransport-cloudtabs" ]; then
    cloud_uid=$(stat -f %u /dev/console)
    cloud_user=$(stat -f %Su /dev/console)
    if [ "$cloud_uid" -ge 500 ] && [ "$cloud_user" != loginwindow ]; then
        cloud_pid=$(pgrep -u "$cloud_uid" -x Finder | head -1)
        if [ -n "$cloud_pid" ]; then
            launchctl bsexec "$cloud_pid" sudo -u "$cloud_user" launchctl unload "$CLOUD_AGENT" >/dev/null 2>&1 || true
            launchctl bsexec "$cloud_pid" sudo -u "$cloud_user" "$LIBDIR/aquatransport-bootstrap" --user-features
        fi
    fi
fi

echo "Installed. Restart your computer."
