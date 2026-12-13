#!/bin/bash
set -euo pipefail
DIR="$(cd "$(dirname "$0")/.." && pwd)"
for architecture in x86_64 i386; do
 bash "$DIR/tools/build-eap-methods.sh" "$architecture"
 clang -arch "$architecture" -mmacosx-version-min=10.6 -Wno-deprecated-declarations \
  -DIEEE8021X_EAPOL -DPCSC_FUNCS -DCONFIG_SIM_SIMULATOR -DCONFIG_USIM_SIMULATOR -DEAP_AKA_PRIME \
  -I"$DIR/build/src/hostapd-2.12.1/src" -I"$DIR/build/src/hostapd-2.12.1/src/utils" -I"$DIR/build/openssl/include" \
  "$DIR/tools/eap-sim-pin-test.c" "$DIR/deps/fishhook/fishhook.c" "$DIR/build/eap-methods/$architecture/libaquatransport_eap.a" \
  "$DIR/build/openssl/lib/libssl.a" "$DIR/build/openssl/lib/libcrypto.a" \
  -framework CoreFoundation -framework Security -framework PCSC -o "$DIR/build/eap-sim-pin-$architecture"
 /usr/bin/arch -"$architecture" "$DIR/build/eap-sim-pin-$architecture"
done
