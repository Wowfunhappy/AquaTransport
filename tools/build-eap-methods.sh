#!/bin/bash
# Build hostap password/shared-key EAP methods, not its Wi-Fi driver,
# network manager, RADIUS client or TLS backend. OpenSSL remains engine-private.
set -euo pipefail
DIR="$(cd "$(dirname "$0")/.." && pwd)"
architecture="$1"
minimum="${2:-10.6}"
source_root="$DIR/build/src/hostapd-2.12.1"
output="$DIR/build/eap-methods/$architecture"
archive="$DIR/deps/hostapd-2.12.1.tar.gz"
mkdir -p "$DIR/build/src" "$output"
archive_hash="$(LC_ALL=C shasum -a 256 "$archive" | awk '{print $1}')"
if [ ! -f "$source_root/.aquatransport-source" ] || [ "$(cat "$source_root/.aquatransport-source")" != "$archive_hash" ]; then
    rm -rf "$source_root"
    LC_ALL=C tar xzf "$archive" -C "$DIR/build/src"
    printf '%s\n' "$archive_hash" > "$source_root/.aquatransport-source"
fi
sources=(eap_peer/eap_sim.c eap_peer/eap_aka.c eap_common/eap_sim_common.c
 crypto/milenage.c crypto/fips_prf_openssl.c utils/pcsc_funcs.c
 eap_peer/eap_psk.c eap_peer/eap_gpsk.c eap_peer/eap_pax.c eap_peer/eap_sake.c
 eap_peer/eap_eke.c eap_peer/eap_ikev2.c eap_peer/ikev2.c
 eap_common/eap_psk_common.c eap_common/eap_gpsk_common.c eap_common/eap_pax_common.c
 eap_common/eap_sake_common.c eap_common/eap_eke_common.c eap_common/eap_ikev2_common.c
 eap_common/ikev2_common.c crypto/aes-encblock.c crypto/aes-omac1.c crypto/aes-ctr.c crypto/aes-eax.c crypto/dh_groups.c
 eap_peer/eap_pwd.c eap_common/eap_pwd_common.c eap_common/eap_common.c
 common/dragonfly.c crypto/crypto_openssl.c crypto/sha256-prf.c crypto/sha256-kdf.c
 crypto/ms_funcs.c crypto/md4-internal.c utils/os_unix.c utils/common.c
 utils/wpabuf.c utils/base64.c utils/wpa_debug.c)
objects=()
for relative in "${sources[@]}" "$DIR/src/mac/aquatransport_eap_methods.c"; do
    source="$source_root/src/$relative"
    [[ "$relative" != /* ]] || source="$relative"
    object="$output/$(basename "${source%.c}").o"
    if [ ! -f "$object" ] || [ "$source" -nt "$object" ] || [ "$0" -nt "$object" ] || [ "$DIR/src/mac/aquatransport_eap_sim_state.inc" -nt "$object" ] || [ "$DIR/src/mac/aquatransport_pcsc.h" -nt "$object" ] || [ "$DIR/src/mac/aquatransport_eap_debug.h" -nt "$object" ] || [ "$source_root/.aquatransport-source" -nt "$object" ]; then
        extra=(-DAQ_HOSTAP_BUILD=1)
        [ "$relative" != eap_peer/eap_aka.c ] || extra+=(-Dmilenage_check=aq_eap_milenage_check)
        [ "$relative" != utils/pcsc_funcs.c ] || extra+=(-include "$DIR/src/mac/aquatransport_pcsc.h")
        case "$relative" in
          eap_peer/eap_eke.c|eap_peer/eap_ikev2.c|eap_peer/ikev2.c|eap_common/eap_eke_common.c|eap_common/ikev2_common.c|crypto/crypto_openssl.c)
            extra+=(-include "$DIR/src/mac/aquatransport_eap_debug.h");;
        esac
        # EAP-pwd's optional NT hash preparation uses the internal MD4 primitive;
        # loading an OpenSSL legacy provider into host applications is unnecessary.
        [ "$relative" != crypto/crypto_openssl.c ] || extra+=(-Dmd4_vector=aq_unused_openssl_md4_vector)
        clang -arch "$architecture" -mmacosx-version-min="$minimum" -O2 -fPIC -fvisibility=hidden \
          -Wno-deprecated-declarations -Wno-attributes -Wno-gcc-compat -DIEEE8021X_EAPOL -DPCSC_FUNCS -DCONFIG_SIM_SIMULATOR -DCONFIG_USIM_SIMULATOR -DEAP_AKA_PRIME -DCONFIG_ECC -DCONFIG_EAP_PWD -DCONFIG_SHA256 -DCONFIG_SHA512 -DEAP_GPSK_SHA256 -DALL_DH_GROUPS -DCONFIG_NO_RANDOM_POOL \
          -DCONFIG_NO_STDOUT_DEBUG -DCONFIG_NO_WPA_MSG -DCONFIG_NO_RC4 \
          -I"$source_root/src" -I"$source_root/src/utils" -I"$source_root/src/eap_peer" -I"$DIR/build/openssl/include" \
          "${extra[@]}" -c "$source" -o "$object"
    fi
    objects+=("$object")
done
libtool -static -o "$output/libaquatransport_eap.a" "${objects[@]}"
