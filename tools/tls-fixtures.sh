#!/bin/bash
# Local TLS fixtures for the OpenSSL 0.9.8 bridge tests: one test server per certificate case, all
# on this host, so the refusal cases never depend on a public site staying broken in the right way.
#
#   tools/tls-fixtures.sh start DIR     # makes the CAs and certificates in DIR (once), starts the servers
#   tools/tls-fixtures.sh stop DIR      # stops the servers this script started from DIR
#   tools/tls-fixtures.sh status DIR    # lists them, and says which are running
#
# Runs on any host with OpenSSL 3.0 or later (openssl s_server). A guest under QEMU user networking
# reaches the host's loopback as 10.0.2.2, which is the address every certificate here names
# (plus 127.0.0.1 and localhost, for trying them from the host itself). Servers listen on
# 127.0.0.1 only.
#
#   port  certificate                                       protocol
#   8441  valid: issued under DIR/ca.pem                    TLS 1.0 - 1.3
#   8442  expired (2020-2021), issued under DIR/ca.pem      TLS 1.0 - 1.3
#   8443  wrong name (wrong.example only), under DIR/ca.pem TLS 1.0 - 1.3
#   8444  self-signed                                       TLS 1.0 - 1.3
#   8445  issued under a root nobody trusts (not written)   TLS 1.0 - 1.3
#   8446  valid, issued under DIR/ca.pem                    TLS 1.0 only
#   8447  valid, issued under DIR/ca.pem; GET /reneg makes  TLS 1.0 - 1.2 (1.3 has no renegotiation)
#         the server renegotiate after reading the request
#   8448  valid: issued under DIR/ca2.pem, a second CA      TLS 1.0 - 1.3
#   8449  valid, issued under DIR/ca.pem; requires a client TLS 1.0 - 1.3
#         certificate signed by DIR/ca.pem
#   8450  as 8448, but sending ca2.pem itself after its    TLS 1.0 - 1.3
#         intermediate: a root in the chain, which only a
#         keychain that trusts ca2 should accept
#   8451  as 8441, but the leaf's signature does not       TLS 1.0 - 1.3
#         verify (its last byte flipped)
#   8452  as 8442 (expired), and the leaf's signature does  TLS 1.0 - 1.3
#         not verify either
#   8453  as 8442 (expired), under a ca-int whose own      TLS 1.0 - 1.3
#         signature does not verify
#   8454  as 8448 (ca2), under a ca2-int whose own         TLS 1.0 - 1.3
#         signature does not verify
#   8455  under DIR/ca.pem, through an intermediate with a TLS 1.0 - 1.3
#         critical nameConstraints extension
#   8456  under DIR/ca.pem, a leaf with a critical         TLS 1.0 - 1.3
#         extension nobody knows (1.3.6.1.4.1.55555.1)
#   8457  under DIR/ca.pem, through two intermediates,     TLS 1.0 - 1.3
#         the upper one limited to pathlen 0
#   8458  valid, under DIR/ca.pem, its leaf signed with    TLS 1.0 - 1.3
#         MD5 (which 0.9.8 verifies)
#   8459  as 8457, the lower intermediate self-issued      TLS 1.0 - 1.3
#         (the upper one's name, its own key), which a
#         path length does not count
#   8460  a proxy certificate (its own path length          TLS 1.0 - 1.3
#         unlimited) under another limited to 0, under
#         valid, under DIR/ca.pem
#   8461  valid, under DIR/ca.pem, a leaf with a            TLS 1.0 - 1.3
#         proxyCertInfo that does not decode (not critical)
#   8462  valid, under DIR/ca.pem, AES128-GCM-SHA256 alone: TLS 1.2 only
#         RSA key exchange, no forward secrecy, 128 bits
#   8463  a leaf issued by DIR/ca2.pem itself, sent       TLS 1.0 - 1.3
#         alone: a lone leaf under a root that only a
#         keychain trusting ca2 holds
#   8464  valid2 sent alone, without its intermediate     TLS 1.0 - 1.3
#   8465  valid, under DIR/ca.pem; GET /hello.txt answers TLS 1.0 - 1.3
#         a short file (s_server -WWW): no Content-Length,
#         the body ended by the server's close_notify
#   8466  valid, under DIR/ca.pem, NULL-SHA256 alone,      TLS 1.2 only
#         which no client offers: every handshake ends
#         in the server's fatal alert
#   8467  as 8449, a client certificate required, but    TLS 1.0 - 1.2
#         no TLS 1.3: a client without one is refused
#         with the server's alert inside the handshake
#
# Every leaf a CA issues is signed by that CA's intermediate, and its server sends the leaf and
# the intermediate, as public servers do -- but for 8463 and 8464, which send a leaf alone.
# That shape matters on 10.6: Apple's OpenSSL 0.9.8 asks the keychain (its Trust Evaluation
# Agent, unless OPENSSL_X509_TEA_DISABLE is set) only when its own check fails at a missing
# issuer (X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT{,_LOCALLY}) or a self-signed root it does not
# trust. A lone leaf's missing issuer is the first of those, so the keychain is asked for it too:
# measured on 10.6.8, 8463 passes on a keychain that trusts ca2, and 8464 fails, its
# intermediate being nowhere.
#
# The servers run at OpenSSL security level 0, so a stock OpenSSL 0.9.8 client (TLS 1.0, SHA-1
# suites) reaches them and its certificate verdict can be compared with the bridge's. Every
# server but 8465 answers a GET with openssl s_server's -www status page. Each ends its answer
# with a close_notify (s_server's own shutdown), so a client reading to the end reads one.
#
# Also written to DIR: client.pem and client-key.pem, a client certificate signed by DIR/ca.pem;
# ca-int.pem and ca2-int.pem, the intermediates; and CA files that hold a root 0.9.8 finds but
# must not trust, for each of ca and ca2: <ca>-reject.pem, the root as a TRUSTED CERTIFICATE that
# rejects serverAuth; <ca>-clientonly.pem, one trusted for clientAuth alone; <ca>-expired.pem,
# the same name and key, expired (2020-2021). The untrusted root stays in DIR/untrusted/.
# Keys are RSA 2048 and signatures SHA-256 (8458's leaf: MD5), which OpenSSL 0.9.8 verifies.
# Nothing is installed or trusted anywhere: trusting a CA is the caller's step (curl --cacert, or
# the keychain).

set -euo pipefail
OPENSSL="${OPENSSL:-openssl}"
PORTS=(8441 8442 8443 8444 8445 8446 8447 8448 8449 8450 8451 8452 8453 8454 8455 8456 8457 8458 8459 8460 8461 8462 8463 8464 8465 8466 8467)

usage() { echo "usage: $0 start|stop|status DIR" >&2; exit 2; }
[ $# -eq 2 ] || usage
cmd=$1
mkdir -p "$2"
DIR="$(cd "$2" && pwd)"

ver=$("$OPENSSL" version | awk '{print $2}')
case "$ver" in
  [3-9].*) ;;
  *) echo "tls-fixtures: needs OpenSSL 3.0 or later; $OPENSSL is $ver" >&2; exit 1 ;;
esac

# A root CA (in $D, default DIR): <name>.pem and DIR/<name>-key.pem, self-signed, with the extensions 0.9.8 wants.
make_root() {
  local name=$1 cn=$2 d=${D:-$DIR}
  [ -f "$d/$name.pem" ] && return
  "$OPENSSL" req -x509 -newkey rsa:2048 -nodes -sha256 -days 3650 \
    -subj "/O=AquaTransport test fixtures/CN=$cn" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash" \
    -keyout "$d/$name-key.pem" -out "$d/$name.pem" 2>/dev/null
}

# badsig <cert> <name>: DIR/<name>.pem, <cert> with the last byte of its signature flipped, and
# <cert>'s key as its own.
badsig() {
  [ -f "$DIR/$2.pem" ] && return
  cp "$DIR/$1-key.pem" "$DIR/$2-key.pem"
  "$OPENSSL" x509 -in "$DIR/$1.pem" -outform DER |
    perl -0777 -pe 'substr($_, -1, 1) = chr(ord(substr($_, -1, 1)) ^ 1)' |
    "$OPENSSL" x509 -inform DER -out "$DIR/$2.pem"
}

# expired_root <name> <root>: DIR/<name>.pem, <root> again (its name and key) but expired.
expired_root() {
  local name=$1 root=$2
  [ -f "$DIR/$name.pem" ] && return
  local work="$DIR/.work-$name"
  rm -rf "$work"; mkdir -p "$work"
  "$OPENSSL" req -new -key "$DIR/$root-key.pem" -sha256 \
    -subj "$("$OPENSSL" x509 -in "$DIR/$root.pem" -noout -subject -nameopt compat | sed 's/^subject=//')" \
    -out "$work/req.pem" 2>/dev/null
  : > "$work/index.txt"
  od -An -tx1 -N8 /dev/urandom | tr -d ' \n' > "$work/serial"; echo >> "$work/serial"
  cat > "$work/ca.cnf" <<EOF
[ ca ]
default_ca = fixture
[ fixture ]
dir = $work
database = $work/index.txt
serial = $work/serial
new_certs_dir = $work
certificate = $DIR/$root.pem
private_key = $DIR/$root-key.pem
default_md = sha256
policy = anything
unique_subject = no
x509_extensions = ext
[ anything ]
organizationName = optional
commonName = supplied
[ ext ]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
EOF
  "$OPENSSL" ca -batch -notext -selfsign -config "$work/ca.cnf" -startdate 20200101000000Z \
    -enddate 20210101000000Z -in "$work/req.pem" -out "$DIR/$name.pem" 2>"$work/ca.log" ||
    { cat "$work/ca.log" >&2; exit 1; }
  rm -rf "$work"
}

# issue <name> <issuer> <subject CN> <extensions> [<start> <end>]: DIR/<name>.pem and
# DIR/<name>-key.pem, signed by DIR/<issuer>.pem's key. <extensions> is the body of an openssl
# x509v3 extension section. Valid 10 years from now unless <start> and <end> (openssl ca's date
# format) are given.
issue() {
  local name=$1 issuer=$2 cn=$3 ext=$4 start=${5:-} end=${6:-} d=${D:-$DIR}
  [ -f "$d/$name.pem" ] && return
  local work="$d/.work-$name"
  rm -rf "$work"; mkdir -p "$work"
  "$OPENSSL" req -newkey rsa:2048 -nodes -sha256 -subj "/O=AquaTransport test fixtures/CN=$cn" \
    -keyout "$d/$name-key.pem" -out "$work/req.pem" 2>/dev/null
  : > "$work/index.txt"
  od -An -tx1 -N8 /dev/urandom | tr -d ' \n' > "$work/serial"; echo >> "$work/serial"
  cat > "$work/ca.cnf" <<EOF
[ ca ]
default_ca = fixture
[ fixture ]
dir = $work
database = $work/index.txt
serial = $work/serial
new_certs_dir = $work
certificate = $d/$issuer.pem
private_key = $d/$issuer-key.pem
default_md = ${MD:-sha256}
default_days = 3650
policy = anything
unique_subject = no
copy_extensions = none
x509_extensions = ext
[ anything ]
organizationName = optional
commonName = supplied
[ ext ]
$ext
EOF
  local dates=()
  [ -n "$start" ] && dates=(-startdate "$start" -enddate "$end")
  "$OPENSSL" ca -batch -notext -config "$work/ca.cnf" "${dates[@]}" \
    -in "$work/req.pem" -out "$d/$name.pem" 2>"$work/ca.log" ||
    { cat "$work/ca.log" >&2; exit 1; }
  rm -rf "$work"
}

INTERMEDIATE='basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid'
leaf_ext() { # leaf_ext <extendedKeyUsage> [<subjectAltName>]
  printf 'basicConstraints = critical,CA:FALSE\nkeyUsage = critical,digitalSignature,keyEncipherment\n'
  printf 'extendedKeyUsage = %s\nauthorityKeyIdentifier = keyid\n' "$1"
  [ -z "${2:-}" ] || printf 'subjectAltName = %s\n' "$2"
}

make_all() {
  local here="IP:10.0.2.2,IP:127.0.0.1,DNS:localhost"
  make_root ca "AquaTransport fixture CA"
  issue ca-int ca "AquaTransport fixture CA intermediate" "$INTERMEDIATE"
  make_root ca2 "AquaTransport fixture CA 2"
  issue ca2-int ca2 "AquaTransport fixture CA 2 intermediate" "$INTERMEDIATE"
  # The untrusted root and its key stay in a subdirectory nobody would pass as a CA file.
  mkdir -p "$DIR/untrusted"
  D="$DIR/untrusted" make_root root "AquaTransport fixture untrusted root"
  D="$DIR/untrusted" issue root-int root "AquaTransport fixture untrusted intermediate" "$INTERMEDIATE"
  [ -f "$DIR/untrusted-int.pem" ] || {
    cp "$DIR/untrusted/root-int.pem" "$DIR/untrusted-int.pem"
    cp "$DIR/untrusted/root-int-key.pem" "$DIR/untrusted-int-key.pem"; }
  issue valid ca-int valid "$(leaf_ext serverAuth "$here")"
  issue expired ca-int expired "$(leaf_ext serverAuth "$here")" 20200101000000Z 20210101000000Z
  issue wrongname ca-int wrongname "$(leaf_ext serverAuth DNS:wrong.example)"
  issue untrustedroot untrusted-int untrustedroot "$(leaf_ext serverAuth "$here")"
  issue valid2 ca2-int valid2 "$(leaf_ext serverAuth "$here")"
  issue direct2 ca2 direct2 "$(leaf_ext serverAuth "$here")"
  issue client ca client "$(leaf_ext clientAuth)"
  cat "$DIR/ca2-int.pem" "$DIR/ca2.pem" > "$DIR/ca2-full.pem"
  # Certificates whose signatures do not verify: the last byte flipped, the same key.
  badsig valid badsig
  badsig expired badsig-expired
  badsig ca-int badsig-ca-int
  badsig ca2-int badsig-ca2-int
  # Extensions 0.9.8 checks itself (check_chain_extensions): a critical one it does not support,
  # on an intermediate and on a leaf, and a path length.
  issue nc-int ca "AquaTransport fixture name-constrained intermediate" "$INTERMEDIATE
nameConstraints = critical,permitted;IP:10.0.2.0/255.255.255.0,permitted;IP:127.0.0.0/255.0.0.0,permitted;DNS:localhost"
  issue nc-leaf nc-int nc-leaf "$(leaf_ext serverAuth "$here")"
  issue crit-leaf ca-int crit-leaf "$(leaf_ext serverAuth "$here")
1.3.6.1.4.1.55555.1 = critical,ASN1:NULL"
  issue pl-int1 ca "AquaTransport fixture pathlen-0 intermediate" "$INTERMEDIATE"
  issue pl-int2 pl-int1 "AquaTransport fixture intermediate below pathlen 0" "basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid"
  issue pl-leaf pl-int2 pl-leaf "$(leaf_ext serverAuth "$here")"
  cat "$DIR/pl-int2.pem" "$DIR/pl-int1.pem" > "$DIR/pl-chain.pem"
  MD=md5 issue md5-leaf ca-int md5-leaf "$(leaf_ext serverAuth "$here")"
  # A self-issued intermediate: pl-int1's name, its own key, signed by pl-int1.
  issue si-int pl-int1 "AquaTransport fixture pathlen-0 intermediate" "basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid"
  issue si-leaf si-int si-leaf "$(leaf_ext serverAuth "$here")"
  cat "$DIR/si-int.pem" "$DIR/pl-int1.pem" > "$DIR/si-chain.pem"
  # Proxy certificates (RFC 3820) under valid, the upper one limited to a path length of 0; and a
  # proxyCertInfo that is a NULL, which does not decode.
  local proxy='keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth'
  issue proxy1 valid "AquaTransport fixture proxy 1" "$proxy
proxyCertInfo = critical,language:id-ppl-inheritAll,pathlen:0"
  issue proxy2 proxy1 "AquaTransport fixture proxy 2" "$proxy
proxyCertInfo = critical,language:id-ppl-inheritAll"
  cat "$DIR/proxy1.pem" "$DIR/valid.pem" "$DIR/ca-int.pem" > "$DIR/proxy-chain.pem"
  issue badproxy-leaf ca-int badproxy-leaf "$(leaf_ext serverAuth "$here")
1.3.6.1.5.5.7.1.14 = ASN1:NULL"
  local r
  for r in ca ca2; do
    [ -f "$DIR/$r-reject.pem" ] ||
      "$OPENSSL" x509 -in "$DIR/$r.pem" -addreject serverAuth -trustout -out "$DIR/$r-reject.pem"
    [ -f "$DIR/$r-clientonly.pem" ] ||
      "$OPENSSL" x509 -in "$DIR/$r.pem" -addtrust clientAuth -trustout -out "$DIR/$r-clientonly.pem"
    expired_root "$r-expired" "$r"
  done
  [ -f "$DIR/selfsigned.pem" ] ||
    "$OPENSSL" req -x509 -newkey rsa:2048 -nodes -sha256 -days 3650 \
      -subj "/O=AquaTransport test fixtures/CN=selfsigned" \
      -addext "basicConstraints=critical,CA:FALSE" \
      -addext "keyUsage=critical,digitalSignature,keyEncipherment" \
      -addext "extendedKeyUsage=serverAuth" -addext "subjectAltName=$here" \
      -keyout "$DIR/selfsigned-key.pem" -out "$DIR/selfsigned.pem" 2>/dev/null
  mkdir -p "$DIR/www"
  [ -f "$DIR/www/hello.txt" ] || printf 'hello from the AquaTransport fixtures\n' > "$DIR/www/hello.txt"
}

pidfile() { echo "$DIR/run/$1.pid"; }

running() {
  local p
  p=$(cat "$(pidfile "$1")" 2>/dev/null) || return 1
  case $p in ''|*[!0-9]*) return 1 ;; esac
  kill -0 "$p" 2>/dev/null && ps -p "$p" -o args= 2>/dev/null | grep -q "s_server"
}

# serve <port> <cert name> <chain name or -> <extra s_server args...>
# WWW=-WWW serves the files under DIR/www instead of the status page.
serve() {
  local port=$1 cert=$2 chain=$3; shift 3
  [ "$chain" = - ] || set -- -cert_chain "$DIR/$chain.pem" "$@"
  running "$port" && return
  mkdir -p "$DIR/run"
  # -www answers GET / with a status page, -WWW a file from its directory; either serves one
  # connection at a time, which is all the tests need. stdin is /dev/null so the server never
  # reads commands from a terminal. exec keeps the pid the server's own.
  (cd "$DIR/www" && exec "$OPENSSL" s_server -accept "127.0.0.1:$port" "${WWW:--www}" -quiet \
    -cert "$DIR/$cert.pem" -key "$DIR/$cert-key.pem" "$@" \
    </dev/null >>"$DIR/run/$port.log" 2>&1) &
  echo $! > "$(pidfile "$port")"
}

start() {
  make_all
  local legacy=(-cipher 'DEFAULT:@SECLEVEL=0')
  local any=(-min_protocol TLSv1 -max_protocol TLSv1.3 "${legacy[@]}")
  serve 8441 valid ca-int "${any[@]}"
  serve 8442 expired ca-int "${any[@]}"
  serve 8443 wrongname ca-int "${any[@]}"
  serve 8444 selfsigned - "${any[@]}"
  serve 8445 untrustedroot untrusted-int "${any[@]}"
  serve 8446 valid ca-int -min_protocol TLSv1 -max_protocol TLSv1 "${legacy[@]}"
  serve 8447 valid ca-int -min_protocol TLSv1 -max_protocol TLSv1.2 "${legacy[@]}"
  serve 8448 valid2 ca2-int "${any[@]}"
  serve 8449 valid ca-int "${any[@]}" -Verify 1 -CAfile "$DIR/ca.pem"
  serve 8450 valid2 ca2-full "${any[@]}"
  serve 8451 badsig ca-int "${any[@]}"
  serve 8452 badsig-expired ca-int "${any[@]}"
  serve 8453 expired badsig-ca-int "${any[@]}"
  serve 8454 valid2 badsig-ca2-int "${any[@]}"
  serve 8455 nc-leaf nc-int "${any[@]}"
  serve 8456 crit-leaf ca-int "${any[@]}"
  serve 8457 pl-leaf pl-chain "${any[@]}"
  serve 8458 md5-leaf ca-int "${any[@]}"
  serve 8459 si-leaf si-chain "${any[@]}"
  serve 8460 proxy2 proxy-chain "${any[@]}"
  serve 8461 badproxy-leaf ca-int "${any[@]}"
  serve 8462 valid ca-int -min_protocol TLSv1.2 -max_protocol TLSv1.2 -cipher 'AES128-GCM-SHA256:@SECLEVEL=0'
  serve 8463 direct2 - "${any[@]}"
  serve 8464 valid2 - "${any[@]}"
  WWW=-WWW serve 8465 valid ca-int "${any[@]}"
  serve 8466 valid ca-int -min_protocol TLSv1.2 -max_protocol TLSv1.2 -cipher 'NULL-SHA256:@SECLEVEL=0'
  serve 8467 valid ca-int -min_protocol TLSv1 -max_protocol TLSv1.2 "${legacy[@]}" -Verify 1 -CAfile "$DIR/ca.pem"
  # Give each a moment to bind, then report any that did not.
  local port bad=0
  for port in "${PORTS[@]}"; do
    for _ in 1 2 3 4 5 6 7 8 9 10; do
      (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null && break
      sleep 0.2
    done
    if ! (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
      echo "tls-fixtures: port $port is not answering; see $DIR/run/$port.log" >&2; bad=1
    fi
  done
  [ $bad -eq 0 ] && echo "tls-fixtures: serving ${PORTS[*]} from $DIR"
  return $bad
}

# Waits for each server to exit, so a start straight after a stop does not race the old
# server for its port. Bounded: a server still there after 5 s is reported, and its pidfile kept.
stop() {
  local port p bad=0
  for port in "${PORTS[@]}"; do
    running "$port" && kill "$(cat "$(pidfile "$port")")" 2>/dev/null
  done
  for port in "${PORTS[@]}"; do
    for _ in $(seq 50); do running "$port" || break; sleep 0.1; done
    if running "$port"; then
      p=$(cat "$(pidfile "$port")")
      echo "tls-fixtures: port $port (pid $p) did not exit" >&2; bad=1
    else
      rm -f "$(pidfile "$port")"
    fi
  done
  return $bad
}

status() {
  local port
  for port in "${PORTS[@]}"; do
    if running "$port"; then echo "$port running (pid $(cat "$(pidfile "$port")"))"; else echo "$port stopped"; fi
  done
}

case "$cmd" in
  start) start ;;
  stop) stop ;;
  status) status ;;
  *) usage ;;
esac
