#!/bin/bash
# Builds AquaTransport for Mac OS X 10.6 - 10.9.
#
# OpenSSL is vendored. The GSA module also needs a GC-capable compiler;
# see docs/ICLOUD.md. Once the toolchain is present, builds need no network access.
#
# Output: build/stage/usr/share/aquatransport/aquatransport.dylib (fat i386 + x86_64)
#
# install-macos.sh adds a load command naming that dylib to Security.framework, so it is loaded
# into every process that loads Security. Two requirements the build verifies before finishing:
#   * both architectures present -- so it loads in i386 and x86_64 processes alike
#   * no symbols exported -- OpenSSL defines the whole SSL_*/EVP_* namespace, which must
#     not be visible to any process it is loaded into

set -e
DIR="$(cd "$(dirname "$0")" && pwd)"
OPENSSL_VERSION="${OPENSSL_VERSION:-3.5.7}"
MIN="${AQUATRANSPORT_MIN_OS:-10.6}"
ARCHS=(x86_64 i386)

if ! /usr/bin/awk -v floor="$MIN" 'BEGIN {
  if (floor !~ /^[0-9][0-9]*\.[0-9][0-9]*(\.[0-9][0-9]*)?$/)
    exit 1
  split(floor, version, ".")
  exit !((version[1] + 0) < 10 ||
         ((version[1] + 0) == 10 && (version[2] + 0) <= 6))
}'; then
  echo "AQUATRANSPORT_MIN_OS must be numeric and 10.6 or older: $MIN"
  exit 1
fi

AQ_CC="${AQUATRANSPORT_CC:-/usr/bin/clang}"
case "$AQ_CC" in
  /*) ;;
  *) echo "AQUATRANSPORT_CC must be an absolute compiler path: $AQ_CC"; exit 1 ;;
esac
[ -x "$AQ_CC" ] || { echo "AQUATRANSPORT_CC is not executable: $AQ_CC"; exit 1; }
AQ_CC_VERSION=$("$AQ_CC" --version | sed -n '1p')
[ -n "$AQ_CC_VERSION" ] || { echo "cannot identify AQUATRANSPORT_CC: $AQ_CC"; exit 1; }
echo "==> compiler: $AQ_CC ($AQ_CC_VERSION)"

# Prove the selected compiler can link every production architecture before invalidating cached
# dependencies, replacing production objects, or clearing the stage. A bad explicit compiler is
# therefore a read-only failure with respect to the last successful build.
CC_CHECK=$(mktemp -d "${TMPDIR:-/tmp}/aquatransport-cc.XXXXXX") || exit 1
trap 'rm -rf "$CC_CHECK"' EXIT HUP INT TERM
for a in "${ARCHS[@]}"; do
  if ! printf 'int main(void) { return 0; }\n' | \
      "$AQ_CC" -arch "$a" -mmacosx-version-min="$MIN" -x c - \
      -o "$CC_CHECK/link-$a" >/dev/null 2>&1; then
    echo "FATAL: compiler preflight failed for $a at $MIN: $AQ_CC"
    exit 1
  fi
  echo "    compiler preflight: $a at $MIN"
done
rm -rf "$CC_CHECK"
trap - EXIT HUP INT TERM

BUILD="$DIR/build"
mkdir -p "$BUILD"
GSA_CC="${AQUATRANSPORT_GSA_CC:-$BUILD/gsa-toolchain/bin/clang}"
[ -x "$GSA_CC" ] || {
  echo "GSA needs AQUATRANSPORT_GSA_CC to name an executable GC-capable compiler."
  exit 1
}
# Clang 3.4 still emits GC write barriers; newer Apple clang cannot. See docs/ICLOUD.md.
if ! printf '@interface AQGC @end\n@implementation AQGC @end\n' | \
    "$GSA_CC" -x objective-c -fobjc-gc -c -o "$BUILD/gsa-gc-check.o" - 2>/dev/null; then
  echo "GSA needs a GC-capable compiler. Set AQUATRANSPORT_GSA_CC (see docs/ICLOUD.md)."
  exit 1
fi
rm -f "$BUILD/gsa-gc-check.o"
LS_SRC="$BUILD/src/openssl-$OPENSSL_VERSION"
LS_OUT="$BUILD/openssl"
TARBALL="$DIR/deps/openssl-$OPENSSL_VERSION.tar.gz"
OPENSSL_OPTIONS=(no-shared no-tests no-docs no-apps no-legacy no-engine no-atexit
                 --with-rand-seed=devrandom)
OPENSSL_CONFIG_ID="version=$OPENSSL_VERSION min=$MIN cc=$AQ_CC cc_version=$AQ_CC_VERSION options=${OPENSSL_OPTIONS[*]} i386=-DBROKEN_CLANG_ATOMICS"
OPENSSL_CONFIG_STAMP="$LS_OUT/.aquatransport-config"

[ -f "$TARBALL" ] || { echo "missing vendored dependency: $TARBALL"; exit 1; }

# ---- 1. OpenSSL (cached by its complete AquaTransport configuration) -------
#
# 3.5 is the current LTS, supported to 2030-04. The engine needs a TLS library that still
# negotiates TLS 1.0, so that a legacy server stock Secure Transport can reach stays
# reachable through the engine; OpenSSL does at security level 0.
#
# OpenSSL is embedded in dylibs loaded into multithreaded host applications. Their exit()
# handlers run while other host threads may still be inside AquaTransport, so an automatic
# OPENSSL_cleanup would race live TLS work. Process exit reclaims all of these process-lifetime
# allocations; no-atexit is therefore both the safe and the useful ownership model here.
if [ ! -f "$OPENSSL_CONFIG_STAMP" ] ||
   [ "$(cat "$OPENSSL_CONFIG_STAMP" 2>/dev/null)" != "$OPENSSL_CONFIG_ID" ]; then
  # These directories contain only generated dependency output. Keeping an archive configured
  # with the old options would make a source change appear to build while shipping old code.
  rm -rf "$LS_OUT" "$BUILD/ossl-x86_64" "$BUILD/ossl-i386"
fi
if [ ! -f "$LS_OUT/lib/libssl.a" ] || [ ! -f "$LS_OUT/lib/libcrypto.a" ]; then
  echo "==> building OpenSSL $OPENSSL_VERSION (min $MIN)"
  mkdir -p "$BUILD/src"
  [ -d "$LS_SRC" ] || tar xzf "$TARBALL" -C "$BUILD/src"
  for a in "${ARCHS[@]}"; do
    if [ ! -f "$BUILD/ossl-$a/libssl.a" ]; then
      echo "    configure $a"
      mkdir -p "$BUILD/ossl-$a"
      case "$a" in
        x86_64) target=darwin64-x86_64-cc; extra="" ;;
        # i386 has no inline 8-byte atomic, and this era's clang cannot emit the libatomic
        # call either ("cannot compile this atomic library call yet" in threads_pthread.c).
        # BROKEN_CLANG_ATOMICS is OpenSSL's own escape for exactly this; it selects the
        # mutex-backed paths instead.
        i386)   target=darwin-i386-cc;    extra="-DBROKEN_CLANG_ATOMICS" ;;
      esac
      # --with-rand-seed=devrandom keeps the seeding off getentropy(), which is 10.12+ and
      # would bind lazily then kill the process on first use (see the import check below).
      ( cd "$BUILD/ossl-$a" && CC="$AQ_CC" perl "$LS_SRC/Configure" "$target" \
          "${OPENSSL_OPTIONS[@]}" \
          -mmacosx-version-min="$MIN" -O2 -fPIC $extra > configure.log 2>&1 )
      echo "    compile $a"
      ( cd "$BUILD/ossl-$a" && make -j4 CC="$AQ_CC" build_libs > build.log 2>&1 )
    fi
  done
  mkdir -p "$LS_OUT/lib" "$LS_OUT/include"
  crypto=(); ssl=()
  for a in "${ARCHS[@]}"; do crypto+=("$BUILD/ossl-$a/libcrypto.a"); ssl+=("$BUILD/ossl-$a/libssl.a"); done
  lipo -create "${crypto[@]}" -output "$LS_OUT/lib/libcrypto.a"
  lipo -create "${ssl[@]}"    -output "$LS_OUT/lib/libssl.a"
  # Headers: the shipped tree plus the per-arch generated ones (opensslconf.h and friends).
  # They agree across our two targets, so either arch's generated set will do.
  cp -R "$LS_SRC/include/"* "$LS_OUT/include/"
  cp -R "$BUILD/ossl-${ARCHS[0]}/include/"* "$LS_OUT/include/"
  printf '%s\n' "$OPENSSL_CONFIG_ID" > "$OPENSSL_CONFIG_STAMP"
  echo "    OpenSSL ready"
else
  echo "==> OpenSSL $OPENSSL_VERSION already built (cached)"
fi
for a in "${ARCHS[@]}"; do
  grep -q 'define OPENSSL_NO_ATEXIT' "$BUILD/ossl-$a/include/openssl/configuration.h" || {
    echo "FATAL: cached OpenSSL $a was not configured with no-atexit"; exit 1;
  }
done

# ---- 2. the dylib ----------------------------------------------------------
echo "==> building aquatransport.dylib (min $MIN)"
SRCS=("$DIR/src/aquatransport_engine.c" "$DIR/src/mac/aquatransport_hooks_mac.c" "$DIR/src/mac/aquatransport_config.c"
      "$DIR/src/mac/aquatransport_airdrop.c" "$DIR/src/mac/aquatransport_maps.c" "$DIR/src/mac/aquatransport_safari.c" "$DIR/src/mac/aquatransport_rewrite.c" "$DIR/src/mac/aquatransport_trust_mac.c" "$DIR/src/mac/aquatransport_cfhook.c"
      "$DIR/src/mac/aquatransport_openssl098.c"
      "$DIR/deps/fishhook/fishhook.c")
OBJDIR="$BUILD/obj"; rm -rf "$OBJDIR"; mkdir -p "$OBJDIR"
: > "$BUILD/nothing.exp"
# The engine exports exactly two symbols: the URL-rewrite hook a patched WebKit resolves by name,
# and the versioned OpenSSL 0.9.8 facade entry. Nothing else -- the OpenSSL namespace stays hidden.
printf '_AQOpenSSL098BridgeV1\n_WKExternalURLRewrite\n' > "$BUILD/engine.exp"

slices=()
loader_slices=()
gsa_slices=()
maps_slices=()
cloudtabs_native_slices=()
facade_slices=()
rewrite_id_slices=()
printf '_AQCloudTabsNativeCall\n_AQCloudTabsNativeFree\n' > "$BUILD/cloudtabs-native.exp"
for a in "${ARCHS[@]}"; do
  objs=()
  for src in "${SRCS[@]}"; do
    o="$OBJDIR/$(basename "${src%.c}")-$a.o"
    "$AQ_CC" -arch "$a" -mmacosx-version-min="$MIN" -O2 -fPIC -fvisibility=hidden \
      -Wall -Wno-deprecated-declarations -I"$LS_OUT/include" \
      -c "$src" -o "$o"
    objs+=("$o")
  done
  out="$OBJDIR/aquatransport_engine-$a.dylib"
  "$AQ_CC" -arch "$a" -mmacosx-version-min="$MIN" -dynamiclib -o "$out" \
    -install_name /usr/share/aquatransport/aquatransport_engine.dylib \
    "${objs[@]}" "$LS_OUT/lib/libssl.a" "$LS_OUT/lib/libcrypto.a" \
    -Wl,-lazy_framework,Security -Wl,-lazy_framework,CoreFoundation \
    -Wl,-exported_symbols_list,"$BUILD/engine.exp"
  slices+=("$out")

  # The loader is what Security.framework's load command names, so it is mapped into every
  # process on the system. It links nothing but libc: see the header of the source for why
  # the engine must not be reachable through a load command.
  lout="$OBJDIR/aquatransport-$a.dylib"
  "$AQ_CC" -arch "$a" -mmacosx-version-min="$MIN" -O2 -fPIC -fvisibility=hidden \
    -Wall -Wno-deprecated-declarations -dynamiclib -o "$lout" \
    -install_name /usr/share/aquatransport/aquatransport.dylib \
    "$DIR/src/mac/aquatransport_loader.c" \
    -Wl,-exported_symbols_list,"$BUILD/nothing.exp"
  loader_slices+=("$lout")

  # iCloud begins at 10.7. This separate image supports GC for System Preferences;
  # the engine stays pure C and the loader never maps it during process startup.
  gobj="$OBJDIR/aquatransport_gsa-$a.o"
  "$GSA_CC" -arch "$a" -mmacosx-version-min=10.7 -O2 -fPIC -fvisibility=hidden \
    -fobjc-gc -Wall -Wno-deprecated-declarations -I"$LS_OUT/include" \
    -c "$DIR/src/mac/aquatransport_gsa.m" -o "$gobj"
  cobj="$OBJDIR/aquatransport_gsa_crypto-$a.o"
  "$AQ_CC" -arch "$a" -mmacosx-version-min=10.7 -O2 -fPIC -fvisibility=hidden \
    -Wall -Wno-deprecated-declarations -I"$LS_OUT/include" \
    -c "$DIR/src/mac/aquatransport_gsa_crypto.c" -o "$cobj"
  gout="$OBJDIR/aquatransport_gsa-$a.dylib"
  "$AQ_CC" -arch "$a" -mmacosx-version-min=10.7 -dynamiclib -o "$gout" \
    -install_name /usr/share/aquatransport/aquatransport_gsa.dylib \
    "$gobj" "$cobj" "$OBJDIR/aquatransport_config-$a.o" "$LS_OUT/lib/libcrypto.a" \
    -framework Foundation -framework IOKit -lz -Wl,-exported_symbols_list,"$BUILD/nothing.exp"
  gsa_slices+=("$gout")
  aout="$OBJDIR/aquatransport-anisette-$a"
  "$AQ_CC" -arch "$a" -mmacosx-version-min=10.7 -O2 -fvisibility=hidden -Wall -Wno-deprecated-declarations \
    -I"$LS_OUT/include" "$DIR/src/mac/aquatransport_anisette_service.m" \
    "$LS_OUT/lib/libcrypto.a" -framework Foundation -framework IOKit -lproc \
    -Wl,-exported_symbols_list,"$BUILD/nothing.exp" -o "$aout"
  mobj="$OBJDIR/aquatransport_maps-$a.o"
  "$GSA_CC" -arch "$a" -mmacosx-version-min=10.9 -O2 -fPIC -fvisibility=hidden \
    -fobjc-gc -Wall -c "$DIR/src/mac/aquatransport_maps.m" -o "$mobj"
  mout="$OBJDIR/aquatransport_maps-$a.dylib"
  "$AQ_CC" -arch "$a" -mmacosx-version-min=10.9 -dynamiclib "$mobj" \
    -framework Foundation -install_name /usr/share/aquatransport/aquatransport_maps.dylib \
    -Wl,-exported_symbols_list,"$BUILD/nothing.exp" -o "$mout"
  maps_slices+=("$mout")
  safari_obj="$OBJDIR/aquatransport_safari-$a.o"
  "$GSA_CC" -arch "$a" -mmacosx-version-min=10.7 -O2 -fPIC -fvisibility=hidden \
    -fobjc-gc -Wall -c "$DIR/src/mac/cloudtabs/AQSafariTabs.m" -o "$safari_obj"
  "$AQ_CC" -arch "$a" -mmacosx-version-min=10.7 -dynamiclib "$safari_obj" \
    "$OBJDIR/aquatransport_config-$a.o" -framework AppKit \
    -install_name /usr/share/aquatransport/aquatransport_safari.dylib \
    -Wl,-exported_symbols_list,"$BUILD/nothing.exp" -o "$OBJDIR/aquatransport_safari-$a.dylib"
  "$AQ_CC" -arch "$a" -mmacosx-version-min=10.7 -O2 -fvisibility=hidden -Wall -Wno-deprecated-declarations \
    -I"$LS_OUT/include" "$DIR/src/mac/cloudtabs/authorize.m" "$cobj" \
    "$OBJDIR/aquatransport_config-$a.o" "$LS_OUT/lib/libcrypto.a" \
    -framework AppKit -framework IOKit -lz -Wl,-exported_symbols_list,"$BUILD/nothing.exp" \
    -o "$OBJDIR/aquatransport-cloudtabs-authorize-$a"
  nativeout="$OBJDIR/aquatransport_cloudtabs_native-$a.dylib"
  "$AQ_CC" -arch "$a" -mmacosx-version-min=10.7 -O2 -fvisibility=hidden -Wall -Wno-deprecated-declarations \
    -I"$LS_OUT/include" -dynamiclib "$DIR/src/mac/cloudtabs/native.m" "$LS_OUT/lib/libcrypto.a" \
    -framework Foundation -Wl,-exported_symbols_list,"$BUILD/cloudtabs-native.exp" \
    -install_name /usr/share/aquatransport/cloudtabs/aquatransport_cloudtabs_native.dylib -o "$nativeout"
  cloudtabs_native_slices+=("$nativeout")

  # The production facade re-exports a delegate that the installer derives from Apple's pristine
  # libssl. Build against this empty, build-only image so the output's load command is stable and
  # no local or installed delegate is required during compilation.
  delegate_stub="$OBJDIR/libssl.0.9.8.apple-stub-$a.dylib"
  printf 'static void aquatransport_openssl098_delegate_stub(void) {}\n' | \
    "$AQ_CC" -arch "$a" -mmacosx-version-min="$MIN" -O2 -fPIC -fvisibility=hidden \
      -dynamiclib -x c - -install_name /usr/lib/libssl.0.9.8.apple \
      -Wl,-exported_symbols_list,"$BUILD/nothing.exp" -o "$delegate_stub"
  facade="$OBJDIR/libssl.0.9.8.facade-$a.dylib"
  "$AQ_CC" -arch "$a" -mmacosx-version-min="$MIN" -O2 -fPIC -fvisibility=hidden \
    -Wall -Wextra -Werror -dynamiclib -I"$DIR/src/mac" \
    "$DIR/src/mac/aquatransport_openssl098_facade.c" "$OBJDIR/aquatransport_config-$a.o" \
    -Wl,-reexport_library,"$delegate_stub" \
    -install_name /usr/lib/libssl.0.9.8.dylib \
    -compatibility_version 0.9.8 -current_version 0.9.8 -o "$facade"
  facade_slices+=("$facade")

  rewrite_id="$OBJDIR/aquatransport-macho-rewrite-id-$a"
  "$AQ_CC" -arch "$a" -mmacosx-version-min=10.6 -std=c99 -O2 \
    -Wall -Wextra -Werror "$DIR/tools/macho-rewrite-id.c" -o "$rewrite_id"
  rewrite_id_slices+=("$rewrite_id")
  echo "    $a ok"
done

# The stage holds the build's output -- the loader and engine dylibs -- alongside the rule-file
# fixtures selftest.sh reads through AQUATRANSPORT_DIR. install-macos.sh copies the dylibs from
# here; the installer package is assembled separately under packaging/.
ST="$BUILD/stage/usr/share/aquatransport"

# Clear the regenerated files first, keeping only the rule files. Anything left at a path this
# build no longer writes would linger in the stage install-macos.sh copies from, so a binary
# from a retired layout could ship alongside the real one. Clearing everything the build
# regenerates -- rather than a list of names it knows about -- is what keeps that true through a
# rename: a name dropped from the list is exactly the file that would survive.
#
# The rule files are the exception: they are hand-maintained fixtures that selftest.sh reads
# through AQUATRANSPORT_DIR, and nothing regenerates them.
if [ -d "$BUILD/stage" ]; then
  find "$BUILD/stage" -type f ! -name '*.txt' -delete
fi

mkdir -p "$ST"

lipo -create "${slices[@]}" -output "$ST/aquatransport_engine.dylib"
lipo -create "${loader_slices[@]}" -output "$ST/aquatransport.dylib"
lipo -create "${gsa_slices[@]}" -output "$ST/aquatransport_gsa.dylib"
lipo -create "${maps_slices[@]}" -output "$ST/aquatransport_maps.dylib"
lipo -create "${facade_slices[@]}" -output "$ST/libssl.0.9.8.facade-intel.dylib"
lipo -create "${rewrite_id_slices[@]}" -output "$ST/aquatransport-macho-rewrite-id"
chmod 755 "$ST/aquatransport-macho-rewrite-id"
cp "$DIR/src/mac/openssl098-supported-builds.tsv" "$ST/"
cp "$DIR/tools/openssl098-macho.py" "$ST/"
chmod 755 "$ST/openssl098-macho.py"
lipo -create "$OBJDIR/aquatransport-anisette-x86_64" "$OBJDIR/aquatransport-anisette-i386" -output "$ST/aquatransport-anisette"
cp "$DIR/src/mac/org.aquatransport.anisette.plist" "$ST/"
lipo -create "$OBJDIR/aquatransport_safari-x86_64.dylib" "$OBJDIR/aquatransport_safari-i386.dylib" -output "$ST/aquatransport_safari.dylib"
mkdir -p "$ST/cloudtabs"
lipo -create "${cloudtabs_native_slices[@]}" -output "$ST/cloudtabs/aquatransport_cloudtabs_native.dylib"
lipo -create "$OBJDIR/aquatransport-cloudtabs-authorize-x86_64" "$OBJDIR/aquatransport-cloudtabs-authorize-i386" -output "$ST/cloudtabs/aquatransport-cloudtabs-authorize"
cp "$DIR/src/mac/cloudtabs/"*.py "$ST/cloudtabs/"
cp "$DIR/src/mac/cloudtabs/run.sh" "$ST/cloudtabs/aquatransport-cloudtabs"
chmod 755 "$ST/cloudtabs/aquatransport-cloudtabs"
cp "$DIR/src/mac/cloudtabs/org.aquatransport.cloudtabs.plist" "$ST/cloudtabs/"

# AirDrop is a separate Mavericks-only image, loaded after the C eligibility gate.
# It has its own nested configure/make steps and historical literal `clang` commands. A private,
# generated compiler directory makes every one resolve to AQ_CC without consulting ambient PATH.
AIR_CC_DIR="$BUILD/aq-compiler-bin"
rm -rf "$AIR_CC_DIR"
mkdir -p "$AIR_CC_DIR"
ln -s "$AQ_CC" "$AIR_CC_DIR/clang"
ln -s "$AQ_CC" "$AIR_CC_DIR/clang++"
PATH="$AIR_CC_DIR:/usr/bin:/bin:/usr/sbin:/sbin" CC="$AQ_CC" CXX="$AQ_CC" \
  bash "$DIR/tools/build-airdrop.sh"

# The OpenSSL 0.9.8 hooks' probes, for tools/openssl098-selftest.sh: one client, three OpenSSLs.
# Only the first is Apple's /usr/lib/libssl.0.9.8.dylib; the hooks must leave the other two alone.
# The private pair are this system's own 0.9.8 dylibs under @executable_path install names, so
# they are byte-for-byte the same code as Apple's and differ only in where they are found.
echo "==> building the OpenSSL 0.9.8 probes"
APPLE_SSL098=/usr/lib/libssl.0.9.8.dylib
if /usr/bin/otool -L "$APPLE_SSL098" | /usr/bin/grep -q -F /usr/lib/libssl.0.9.8.apple; then
  APPLE_SSL098=/usr/lib/libssl.0.9.8.dylib.original
  [ -f "$APPLE_SSL098" ] || {
    echo "installed OpenSSL facade has no pristine recovery image: $APPLE_SSL098" >&2
    exit 1
  }
  if /usr/bin/otool -L "$APPLE_SSL098" | /usr/bin/grep -q -F /usr/lib/libssl.0.9.8.apple; then
    echo "OpenSSL recovery image unexpectedly depends on the installed delegate: $APPLE_SSL098" >&2
    exit 1
  fi
  /usr/bin/python "$DIR/tools/openssl098-macho.py" validate pristine \
    "$DIR/src/mac/openssl098-supported-builds.tsv" \
    "$(/usr/bin/sw_vers -productVersion)" "$(/usr/bin/sw_vers -buildVersion)" "$APPLE_SSL098"
  echo "    stock probes: using manifest-validated pristine recovery from the installed component"
fi
P098="$BUILD/private098"; rm -rf "$P098"; mkdir -p "$P098"
cp "$APPLE_SSL098" "$P098/libssl.0.9.8.dylib"
cp /usr/lib/libcrypto.0.9.8.dylib "$P098/libcrypto.0.9.8.dylib"
for lib in libssl libcrypto; do
  chmod u+w "$P098/$lib.0.9.8.dylib"
  install_name_tool -id "@executable_path/private098/$lib.0.9.8.dylib" "$P098/$lib.0.9.8.dylib"
done
install_name_tool -change /usr/lib/libcrypto.0.9.8.dylib @executable_path/private098/libcrypto.0.9.8.dylib \
  "$P098/libssl.0.9.8.dylib"
PROBE_FLAGS=(-arch x86_64 -arch i386 -mmacosx-version-min="$MIN" -O2 -Wall -Wno-deprecated-declarations)
"$AQ_CC" "${PROBE_FLAGS[@]}" -o "$BUILD/ssl098probe" "$DIR/tools/ssl098probe.c" \
  "$APPLE_SSL098" /usr/lib/libcrypto.0.9.8.dylib
"$AQ_CC" "${PROBE_FLAGS[@]}" -o "$BUILD/ssl098private" "$DIR/tools/ssl098probe.c" \
  "$P098/libssl.0.9.8.dylib" "$P098/libcrypto.0.9.8.dylib"
"$AQ_CC" "${PROBE_FLAGS[@]}" -I"$LS_OUT/include" -o "$BUILD/ssl35probe" "$DIR/tools/ssl098probe.c" \
  "$LS_OUT/lib/libssl.a" "$LS_OUT/lib/libcrypto.a"


# The URL rewriter is pure C compiled into the dylib above (src/mac/aquatransport_rewrite.c),
# and has no Objective-C dependency. The GSA image is loaded at request time.

# ---- 3. verify the invariants ----------------------------------------------
# Per slice: the architecture is present; only each image's intentional interface is exported
# (OpenSSL's whole SSL_*/EVP_* namespace must not leak into host processes); and
# nothing is imported that postdates the deployment target. Post-10.6 imports bind lazily, so
# the dylib would load and then crash the process on first use -- checked per slice because
# i386 legitimately imports $UNIX2003 variants x86_64 never has.
#   Added in 10.7:  strndup strnlen getline getdelim memmem arc4random_buf
#   Added in 10.12: getentropy clock_gettime clock_gettime_nsec_np
echo "==> verifying"
for img in aquatransport.dylib aquatransport_engine.dylib aquatransport_gsa.dylib aquatransport_maps.dylib aquatransport_safari.dylib aquatransport-anisette cloudtabs/aquatransport-cloudtabs-authorize; do
have=$(lipo -info "$ST/$img" | sed 's/.*://')
echo "    $img architectures:$have"
POST106='^_(strndup|strnlen|getline|getdelim|memmem|getentropy|clock_gettime|clock_gettime_nsec_np|arc4random_buf|dispatch_activate|os_unfair_lock_lock)$'
for a in "${ARCHS[@]}"; do
  echo "$have" | grep -qw "$a" || { echo "FATAL: $img missing $a slice; $a processes would go unpatched"; exit 1; }
  exported=$(nm -arch "$a" -g "$ST/$img" 2>/dev/null | awk '/ (T|D|B|S) _/ {print $NF}' | sort)
  if [ "$img" = aquatransport_engine.dylib ]; then
    expected=$(sort "$BUILD/engine.exp")
    [ "$exported" = "$expected" ] || {
      echo "FATAL: $img $a must export exactly AQOpenSSL098BridgeV1 and WKExternalURLRewrite"
      echo "$exported" | sed 's/^/      /'
      exit 1
    }
    openssl_leak=$(echo "$exported" | grep -E '^_(SSL|X509|OPENSSL|EVP)_' || true)
    [ -z "$openssl_leak" ] || {
      echo "FATAL: $img $a exports the OpenSSL namespace:"
      echo "$openssl_leak" | sed 's/^/      /'
      exit 1
    }
  else
    [ -z "$exported" ] || {
      echo "FATAL: $img $a unexpectedly exports symbols:"
      echo "$exported" | sed 's/^/      /'
      exit 1
    }
  fi
  bad=$(nm -arch "$a" -u "$ST/$img" 2>/dev/null | tr -d ' ' | grep -E "$POST106" || true)
  [ -z "$bad" ] || { echo "FATAL: $img $a imports symbols absent on $MIN (would crash on first use):"
                     echo "$bad" | sed 's/^/      /'; exit 1; }
done
done
# Every image embedding OpenSSL must inherit the build's process-lifetime ownership. Checking
# the shipped images, rather than only a generated header, also catches a stale or foreign
# archive accidentally linked into one component. OPENSSL_cleanup may remain as unused local
# code; an atexit import is the evidence that automatic process-exit cleanup can be registered.
for img in aquatransport_engine.dylib aquatransport_gsa.dylib aquatransport-anisette cloudtabs/aquatransport-cloudtabs-authorize cloudtabs/aquatransport_cloudtabs_native.dylib; do
  for a in "${ARCHS[@]}"; do
    if nm -arch "$a" -u "$ST/$img" 2>/dev/null | tr -d ' ' | grep -qx '_atexit'; then
      echo "FATAL: $img $a imports atexit; embedded OpenSSL must be built with no-atexit"
      exit 1
    fi
  done
done
echo "    OpenSSL images: no automatic atexit cleanup"
for a in "${ARCHS[@]}"; do
  native="$ST/cloudtabs/aquatransport_cloudtabs_native.dylib"
  exported=$(nm -arch "$a" -g "$native" | awk '/ (T|D|B|S) _/ {print $NF}' | sort)
  expected=$(sort "$BUILD/cloudtabs-native.exp")
  [ "$exported" = "$expected" ] || { echo "FATAL: unexpected native CloudTabs exports ($a)"; exit 1; }
  bad=$(nm -arch "$a" -u "$native" | tr -d ' ' | grep -E "$POST106" || true)
  [ -z "$bad" ] || { echo "FATAL: unsupported native CloudTabs import ($a): $bad"; exit 1; }
done
echo "    CloudTabs: two native bridge exports; OpenSSL symbols remain private"
echo "    per slice: present, only intentional bridge exports, no OpenSSL namespace or post-$MIN imports"
for img in aquatransport_gsa.dylib aquatransport-anisette; do
  for a in "${ARCHS[@]}"; do
    target=$(otool -arch "$a" -l "$ST/$img" | awk '/LC_VERSION_MIN_MACOSX/{found=1} found && $1=="version"{print $2; exit}')
    [ "$target" = 10.7 ] || { echo "FATAL: $img $a must target Lion (found $target)"; exit 1; }
  done
done
echo "    iCloud client and local generator: both slices target 10.7"
# OS X's Objective-C collector is x86_64 only; i386 uses retain/release.
otool -arch x86_64 -ov "$ST/aquatransport_gsa.dylib" | grep -q 'OBJC_IMAGE_SUPPORTS_GC' ||
  { echo "FATAL: GSA x86_64 does not support Objective-C garbage collection"; exit 1; }
echo "    GSA: GC-compatible, deployment target 10.7"
otool -arch x86_64 -ov "$ST/aquatransport_maps.dylib" | grep -q 'OBJC_IMAGE_SUPPORTS_GC' ||
  { echo "FATAL: maps module does not support Objective-C garbage collection"; exit 1; }
echo "    Maps: GC-compatible, deployment target 10.9"

helper="$ST/aquatransport-macho-rewrite-id"
/usr/bin/python "$ST/openssl098-macho.py" validate-helper "$helper" || {
  echo "FATAL: Mach-O helper is not the expected ordered Intel executable"
  exit 1
}
for a in "${ARCHS[@]}"; do
  helper_floor=$(otool -arch "$a" -l "$helper" | awk '
    /LC_VERSION_MIN_MACOSX/{found=1}
    found && $1=="version"{print $2; exit}
  ')
  [ "$helper_floor" = 10.6 ] || {
    echo "FATAL: Mach-O helper $a deployment floor is '$helper_floor', expected 10.6"
    exit 1
  }
done
cmp "$DIR/src/mac/openssl098-supported-builds.tsv" "$ST/openssl098-supported-builds.tsv" || {
  echo "FATAL: staged OpenSSL 0.9.8 build manifest differs from source"
  exit 1
}
MACHO_REWRITE_ID_BIN="$helper" AQUATRANSPORT_STAGE_DIR="$ST" \
  AQUATRANSPORT_CC="$AQ_CC" bash "$DIR/tools/test-macho-rewrite-id.sh"
echo "    OpenSSL 0.9.8 delegate helper: universal, 10.6 floor, tested from stage"

ls -lh "$ST/aquatransport.dylib" "$ST/aquatransport_engine.dylib" | awk '{print "    "$9": "$5}'
# The loader must stay small: its whole purpose is to be harmless to map.
lsz=$(stat -f%z "$ST/aquatransport.dylib")
[ "$lsz" -lt 200000 ] || { echo "FATAL: loader is $lsz bytes; it is meant to be a stub"; exit 1; }
echo "built: loader + TLS engine + iCloud GSA module in $ST"
