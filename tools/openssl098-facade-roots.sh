#!/bin/bash
# Build and validate isolated stock/facade roots from the exact supported pristine Apple libssl.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
CC=${AQUATRANSPORT_CC:-/usr/bin/clang}
DEFAULT_STAGE="$ROOT/build/stage/usr/share/aquatransport"
STAGE_REQUESTED=${AQUATRANSPORT_STAGE_DIR:-$DEFAULT_STAGE}
PRISTINE_OVERRIDE=${AQUATRANSPORT_PRISTINE_LIBSSL:-}
CANONICAL=/usr/lib/libssl.0.9.8.dylib
RECOVERY=/usr/lib/libssl.0.9.8.dylib.original
DELEGATE=/usr/lib/libssl.0.9.8.apple
COMPONENT_STATE=/usr/share/aquatransport/openssl098-component.state
COMPONENT_PENDING=/usr/share/aquatransport/.openssl098-cache-pending
SECURITY=/System/Library/Frameworks/Security.framework/Versions/A/Security
SECURITY_RECOVERY="$SECURITY.original"
INSTALLED_DIR=/usr/share/aquatransport
SECURITY_VALIDATOR="$ROOT/tools/validate-security-install.sh"
PRISTINE_SELECTOR="$ROOT/tools/select-openssl098-pristine.sh"

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

[ $# -eq 1 ] || fail "usage: $0 ROOTS-DIR"
case "$1" in
  /*) ROOTS=$1 ;;
  *) fail "ROOTS-DIR must be absolute" ;;
esac
case "$CC" in
  /*) ;;
  *) fail "AQUATRANSPORT_CC must be an absolute compiler path" ;;
esac
[ -x "$CC" ] || fail "compiler is not executable: $CC"
DEFAULT_STAGE_REAL=$(cd "$DEFAULT_STAGE" 2>/dev/null && pwd -P) ||
  fail "missing freshly staged build directory: $DEFAULT_STAGE"

validate_stage_dir() {
  local requested=${1%/} installed=${2%/} target target_path
  local requested_real installed_real=""
  case "$requested" in
    "$installed"|"$installed"/*)
      echo "FAIL: refusing installed AquaTransport stage directory: $requested" >&2
      return 1 ;;
  esac
  if [ -L "$requested" ]; then
    target=$(/usr/bin/readlink "$requested") || return 1
    case "$target" in
      /*) target_path=$target ;;
      *) target_path=$(/usr/bin/dirname "$requested")/$target ;;
    esac
    case "${target_path%/}" in
      "$installed"|"$installed"/*)
        echo "FAIL: refusing symlink into installed AquaTransport stage: $requested -> $target" >&2
        return 1 ;;
    esac
  fi
  requested_real=$(cd "$requested" 2>/dev/null && pwd -P) || {
    echo "FAIL: stage directory does not exist: $requested" >&2
    return 1
  }
  installed_real=$(cd "$installed" 2>/dev/null && pwd -P) || true
  if [ -n "$installed_real" ]; then
    case "$requested_real" in
      "$installed_real"|"$installed_real"/*)
        echo "FAIL: refusing installed AquaTransport stage directory: $requested -> $requested_real" >&2
        return 1 ;;
    esac
  fi
  [ "$requested_real" = "$DEFAULT_STAGE_REAL" ] || {
    echo "FAIL: stage directory is not the freshly staged build output: $requested -> $requested_real" >&2
    return 1
  }
  echo "$requested_real"
}

STAGE_REAL=$(validate_stage_dir "$STAGE_REQUESTED" /usr/share/aquatransport) || exit 1
STAGE=$STAGE_REAL
FACADE="$STAGE/libssl.0.9.8.facade-intel.dylib"
ENGINE="$STAGE/aquatransport_engine.dylib"
HELPER="$STAGE/aquatransport-macho-rewrite-id"
MANIFEST="$STAGE/openssl098-supported-builds.tsv"
[ -f "$CANONICAL" ] || fail "missing system libssl: $CANONICAL"
[ -f "$FACADE" ] || fail "missing freshly staged facade: $FACADE"
[ -f "$ENGINE" ] || fail "missing freshly staged engine: $ENGINE"
[ -x "$HELPER" ] || fail "missing freshly staged delegate helper: $HELPER"
[ -f "$MANIFEST" ] || fail "missing freshly staged manifest: $MANIFEST"
[ ! -e "$ROOTS/stock" ] || fail "stock root already exists: $ROOTS/stock"
[ ! -e "$ROOTS/facade" ] || fail "facade root already exists: $ROOTS/facade"

product_version=$(/usr/bin/sw_vers -productVersion)
product_build=$(/usr/bin/sw_vers -buildVersion)
manifest_count=$(/usr/bin/awk -F '\t' -v version="$product_version" -v build="$product_build" '
  !/^#/ && NF && $1 == "openssl098-v2" && $2 == version && $3 == build { count++ }
  END { print count + 0 }
' "$MANIFEST")
[ "$manifest_count" = 1 ] ||
  fail "manifest has $manifest_count records for $product_version/$product_build"
expected_sha=$(/usr/bin/awk -F '\t' -v version="$product_version" -v build="$product_build" '
  !/^#/ && NF && $1 == "openssl098-v2" && $2 == version && $3 == build && NF == 9 { print $4 }
' "$MANIFEST")
[ -n "$expected_sha" ] || fail "supported manifest record is malformed"
[ -x "$PRISTINE_SELECTOR" ] || fail "missing libssl pristine selector: $PRISTINE_SELECTOR"
if [ -n "$PRISTINE_OVERRIDE" ]; then
  PRISTINE=$PRISTINE_OVERRIDE
  PRISTINE=$($PRISTINE_SELECTOR "$MANIFEST" "$STAGE/openssl098-macho.py" "$FACADE" \
    "$HELPER" "$PRISTINE" "$PRISTINE.aq-no-recovery" "$PRISTINE.aq-no-delegate" \
    "$PRISTINE.aq-no-state" "$PRISTINE.aq-no-pending" "$product_version" \
    "$product_build") || exit 1
else
  PRISTINE=$($PRISTINE_SELECTOR "$MANIFEST" "$STAGE/openssl098-macho.py" "$FACADE" \
    "$HELPER" "$CANONICAL" "$RECOVERY" "$DELEGATE" "$COMPONENT_STATE" \
    "$COMPONENT_PENDING" "$product_version" "$product_build") || exit 1
fi
actual_sha=$(/usr/bin/shasum -a 256 "$PRISTINE" | /usr/bin/awk '{print $1}')
[ "$actual_sha" = "$expected_sha" ] || fail "selected pristine libssl has the wrong checksum"

# Validate the host before constructing anything a stock probe can use. A patched image is
# eligible only when its recovery is source-anchored for this OS identity, its canonical is the
# deterministic expected patch, and the installed loader/engine match this exact stage.
[ -x "$SECURITY_VALIDATOR" ] || fail "missing Security install validator: $SECURITY_VALIDATOR"
PRISTINE_SECURITY=$("$SECURITY_VALIDATOR" "$STAGE" "$SECURITY" "$SECURITY_RECOVERY" \
  "$INSTALLED_DIR") || exit 1

WORK="$ROOTS/work"
STOCK_LIB="$ROOTS/stock/usr/lib"
FACADE_LIB="$ROOTS/facade/usr/lib"
FACADE_AQ="$ROOTS/facade/usr/share/aquatransport"
ROOT_BIN="$ROOTS/bin"
mkdir -p "$WORK" "$STOCK_LIB" "$FACADE_LIB" "$FACADE_AQ" "$ROOT_BIN"

# A development host may already have AquaTransport's Security load command installed. Any
# inserted trust fixture links Security, so a libssl-only DYLD_ROOT_PATH would otherwise fall back
# to that patched system image and silently bring an installed engine into an offline comparison.
# Give both roots the exact source-anchored pristine Security image on every supported host, so
# no stock/private probe can fall through to an ambient installed AquaTransport image.
for root in "$ROOTS/stock" "$ROOTS/facade"; do
  root_security="$root/System/Library/Frameworks/Security.framework/Versions/A"
  mkdir -p "$root_security"
  cp "$PRISTINE_SECURITY" "$root_security/Security"
  cmp "$PRISTINE_SECURITY" "$root_security/Security"
done

snapshot() {
  /usr/bin/shasum -a 256 "$CANONICAL" "$PRISTINE" "$FACADE" "$ENGINE" "$HELPER" "$MANIFEST"
  /usr/bin/shasum -a 256 "$SECURITY" "$PRISTINE_SECURITY"
}
snapshot > "$WORK/sources.before"

cp "$PRISTINE" "$STOCK_LIB/libssl.0.9.8.dylib"
cmp "$PRISTINE" "$STOCK_LIB/libssl.0.9.8.dylib"

"$HELPER" "$PRISTINE" "$FACADE_LIB/libssl.0.9.8.apple" \
  /usr/lib/libssl.0.9.8.dylib /usr/lib/libssl.0.9.8.apple
"$HELPER" "$PRISTINE" "$FACADE_LIB/libssl.0.9.8.privx" \
  /usr/lib/libssl.0.9.8.dylib /usr/lib/libssl.0.9.8.privx
cp "$ENGINE" "$FACADE_AQ/aquatransport_engine.dylib"

extra_slices=()
for arch in $(/usr/bin/lipo -info "$PRISTINE" | /usr/bin/sed 's/.* are: //; s/.* architecture: //'); do
  case "$arch" in
    i386|x86_64) ;;
    *)
      thin="$WORK/apple-$arch"
      /usr/bin/lipo "$PRISTINE" -thin "$arch" -output "$thin"
      extra_slices+=("$thin")
      ;;
  esac
done
if [ ${#extra_slices[@]} -eq 0 ]; then
  cp "$FACADE" "$FACADE_LIB/libssl.0.9.8.dylib"
else
  /usr/bin/lipo -create "$FACADE" "${extra_slices[@]}" \
    -output "$FACADE_LIB/libssl.0.9.8.dylib"
fi

for arch in i386 x86_64; do
  /usr/bin/lipo "$FACADE" -thin "$arch" -output "$WORK/staged-$arch"
  /usr/bin/lipo "$FACADE_LIB/libssl.0.9.8.dylib" -thin "$arch" \
    -output "$WORK/root-$arch"
  cmp "$WORK/staged-$arch" "$WORK/root-$arch"
done
if [ ${#extra_slices[@]} -gt 0 ]; then
  for thin in "${extra_slices[@]}"; do
    arch=${thin##*-}
    /usr/bin/lipo "$FACADE_LIB/libssl.0.9.8.dylib" -thin "$arch" \
      -output "$WORK/root-extra-$arch"
    cmp "$thin" "$WORK/root-extra-$arch"
  done
fi

for arch in i386 x86_64; do
  id=$(/usr/bin/otool -arch "$arch" -D "$FACADE_LIB/libssl.0.9.8.apple" |
    /usr/bin/tail -n 1)
  [ "$id" = /usr/lib/libssl.0.9.8.apple ] ||
    fail "$arch delegate ID is '$id'"
done
if /usr/bin/otool -l "$FACADE_LIB/libssl.0.9.8.apple" |
  /usr/bin/grep -q LC_CODE_SIGNATURE; then
  fail "rewritten delegate retains LC_CODE_SIGNATURE"
fi

"$CC" -arch x86_64 -arch i386 -mmacosx-version-min=10.6 \
  -O2 -Wall -Wno-deprecated-declarations "$ROOT/tools/ssl098probe.c" \
  "$FACADE_LIB/libssl.0.9.8.privx" -lcrypto -o "$ROOT_BIN/ssl098private"
/usr/bin/otool -L "$ROOT_BIN/ssl098private" |
  /usr/bin/grep -Fq /usr/lib/libssl.0.9.8.privx ||
  fail "private probe does not bind only the isolated private libssl"

cat > "$WORK/trust-shim.c" <<'EOF'
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "fishhook.h"

typedef OSStatus (*create_trust_fn)(CFTypeRef, CFTypeRef, SecTrustRef *);
typedef OSStatus (*set_anchors_fn)(SecTrustRef, CFArrayRef);
typedef OSStatus (*set_only_fn)(SecTrustRef, Boolean);
static const char *const security_providers[] = {
    "/System/Library/Frameworks/Security.framework/Versions/A/Security", NULL
};
static create_trust_fn original;
static set_anchors_fn set_anchors;
static set_only_fn set_only;
static OSStatus aq_test_SecTrustCreateWithCertificates(CFTypeRef, CFTypeRef,
                                                       SecTrustRef *);

static void hook_engine_trust(const struct mach_header *mach_header, intptr_t slide)
{
#ifdef __LP64__
    typedef struct mach_header_64 Header;
    typedef struct segment_command_64 Segment;
    typedef struct section_64 Section;
    typedef struct nlist_64 Symbol;
    const uint32_t segment_command = LC_SEGMENT_64;
#else
    typedef struct mach_header Header;
    typedef struct segment_command Segment;
    typedef struct section Section;
    typedef struct nlist Symbol;
    const uint32_t segment_command = LC_SEGMENT;
#endif
    const char *path = NULL;
    for (uint32_t i = 0; i < _dyld_image_count(); ++i)
        if (_dyld_get_image_header(i) == mach_header) path = _dyld_get_image_name(i);
    if (!path || (!strstr(path, "/usr/share/aquatransport/aquatransport_engine.dylib") &&
                  !strstr(path, "/usr/lib/libssl.0.9.8.dylib"))) return;
    const Header *header = (const Header *)mach_header;
    const struct symtab_command *symtab = NULL;
    const struct dysymtab_command *dysymtab = NULL;
    uintptr_t linkedit = 0;
    const char *cursor = (const char *)(header + 1);
    for (uint32_t j = 0; j < header->ncmds; ++j) {
        const struct load_command *command = (const void *)cursor;
        if (command->cmd == LC_SYMTAB) symtab = (const void *)cursor;
        if (command->cmd == LC_DYSYMTAB) dysymtab = (const void *)cursor;
        if (command->cmd == segment_command) {
            const Segment *segment = (const void *)cursor;
            if (!strcmp(segment->segname, SEG_LINKEDIT))
                linkedit = (uintptr_t)slide + segment->vmaddr - segment->fileoff;
        }
        cursor += command->cmdsize;
    }
    if (!symtab || !dysymtab || !linkedit) return;
    const Symbol *symbols = (const void *)(linkedit + symtab->symoff);
    const char *strings = (const void *)(linkedit + symtab->stroff);
    const uint32_t *indices = (const void *)(linkedit + dysymtab->indirectsymoff);
    cursor = (const char *)(header + 1);
    for (uint32_t j = 0; j < header->ncmds; ++j) {
        const struct load_command *command = (const void *)cursor;
        if (command->cmd == segment_command) {
            const Segment *segment = (const void *)cursor;
            const Section *sections = (const void *)(segment + 1);
            for (uint32_t k = 0; k < segment->nsects; ++k) {
                const Section *section = sections + k;
                if ((section->flags & SECTION_TYPE) != S_LAZY_DYLIB_SYMBOL_POINTERS) continue;
                void **slots = (void **)((uintptr_t)slide + section->addr);
                for (size_t n = 0; n < section->size / sizeof(void *); ++n) {
                    uint32_t index = indices[section->reserved1 + n];
                    if (index < symtab->nsyms && !strcmp(strings + symbols[index].n_un.n_strx,
                                                         "_SecTrustCreateWithCertificates"))
                        slots[n] = (void *)aq_test_SecTrustCreateWithCertificates;
                }
            }
        }
        cursor += command->cmdsize;
    }
}

__attribute__((constructor)) static void initialize_originals(void)
{
    original = (create_trust_fn)fishhook_resolve(security_providers,
        "SecTrustCreateWithCertificates");
    set_anchors = (set_anchors_fn)fishhook_resolve(security_providers,
        "SecTrustSetAnchorCertificates");
    set_only = (set_only_fn)fishhook_resolve(security_providers,
        "SecTrustSetAnchorCertificatesOnly");
    if (original && set_anchors && set_only)
        _dyld_register_func_for_add_image(hook_engine_trust);
}

static CFDataRef data_from_file(const char *path)
{
    FILE *file;
    long length;
    unsigned char *bytes;
    CFDataRef data;
    if (!path || !(file = fopen(path, "rb"))) return NULL;
    if (fseek(file, 0, SEEK_END) != 0 || (length = ftell(file)) <= 0 ||
        fseek(file, 0, SEEK_SET) != 0) {
        fclose(file);
        return NULL;
    }
    bytes = (unsigned char *)malloc((size_t)length);
    if (!bytes || fread(bytes, 1, (size_t)length, file) != (size_t)length) {
        free(bytes);
        fclose(file);
        return NULL;
    }
    fclose(file);
    data = CFDataCreate(NULL, bytes, (CFIndex)length);
    free(bytes);
    return data;
}

static OSStatus aq_test_SecTrustCreateWithCertificates(CFTypeRef certificates,
                                                       CFTypeRef policies,
                                                       SecTrustRef *trust)
{
    OSStatus status;
    const char *anchor_path;
    const char *intermediate_path;
    CFDataRef data = NULL;
    SecCertificateRef certificate = NULL;
    CFArrayRef anchors = NULL;
    CFDataRef intermediate_data = NULL;
    SecCertificateRef intermediate = NULL;
    CFMutableArrayRef supplied = NULL;
    if (!original || !set_anchors || !set_only)
        return errSecUnimplemented;
    intermediate_path = getenv("AQ_SSL098_TEST_INTERMEDIATE_DER");
    if (intermediate_path) {
        intermediate_data = data_from_file(intermediate_path);
        if (intermediate_data)
            intermediate = SecCertificateCreateWithData(NULL, intermediate_data);
        if (intermediate) {
            if (CFGetTypeID(certificates) == CFArrayGetTypeID())
                supplied = CFArrayCreateMutableCopy(NULL, 0, (CFArrayRef)certificates);
            else {
                supplied = CFArrayCreateMutable(NULL, 2, &kCFTypeArrayCallBacks);
                if (supplied) CFArrayAppendValue(supplied, certificates);
            }
            if (supplied) CFArrayAppendValue(supplied, intermediate);
        }
    }
    status = original(supplied ? supplied : certificates, policies, trust);
    if (supplied) CFRelease(supplied);
    if (intermediate) CFRelease(intermediate);
    if (intermediate_data) CFRelease(intermediate_data);
    if (status != errSecSuccess || !trust || !*trust) return status;
    anchor_path = getenv("AQ_SSL098_TEST_ANCHOR_DER");
    if (!anchor_path) return status;
    data = data_from_file(anchor_path);
    if (data) certificate = SecCertificateCreateWithData(NULL, data);
    if (certificate) {
        const void *value = certificate;
        anchors = CFArrayCreate(NULL, &value, 1, &kCFTypeArrayCallBacks);
    }
    OSStatus anchor_status = anchors ? set_anchors(*trust, anchors) : errSecParam;
    OSStatus only_status = set_only(*trust, true);
    if (!anchors || anchor_status != errSecSuccess || only_status != errSecSuccess)
        status = errSecParam;
    else
        fprintf(stderr, "trust-shim: isolated anchors-only=1 intermediate=%d\n",
                supplied != NULL);
    if (anchors) CFRelease(anchors);
    if (certificate) CFRelease(certificate);
    if (data) CFRelease(data);
    return status;
}

EOF
"$CC" -arch x86_64 -arch i386 -mmacosx-version-min=10.6 -dynamiclib \
  -Wall -Wextra -Werror -I"$ROOT/deps/fishhook" "$WORK/trust-shim.c" \
  "$ROOT/deps/fishhook/fishhook.c" -framework Security -framework CoreFoundation \
  -o "$ROOT_BIN/openssl098-trust-shim.dylib"

cat > "$WORK/socketpair-tls-server.c" <<'EOF'
#include <errno.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

static void *serve_tls(void *argument)
{
    int fd = (int)(intptr_t)argument;
    SSL_CTX *context = SSL_CTX_new(SSLv23_server_method());
    SSL *ssl = NULL;
    const char *cert = getenv("AQ_TEST_TLS_CERT");
    const char *key = getenv("AQ_TEST_TLS_KEY");
    if (!context || !cert || !key ||
        SSL_CTX_use_certificate_file(context, cert, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_use_PrivateKey_file(context, key, SSL_FILETYPE_PEM) != 1 ||
        !(ssl = SSL_new(context)) || SSL_set_fd(ssl, fd) != 1 ||
        SSL_accept(ssl) != 1)
        fprintf(stderr, "socketpair TLS server failed\n");
    if (ssl) SSL_free(ssl);
    if (context) SSL_CTX_free(context);
    close(fd);
    return NULL;
}

int connect(int fd, const struct sockaddr *address, socklen_t length)
{
    int pair[2];
    pthread_t thread;
    const char *server = getenv("AQ_TEST_TLS_SERVER");
    (void)address;
    (void)length;
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0) return -1;
    if (dup2(pair[0], fd) < 0) {
        close(pair[0]); close(pair[1]); return -1;
    }
    close(pair[0]);
    if (server) {
        pid_t pid = fork();
        if (pid == 0) {
            char descriptor[32];
            snprintf(descriptor, sizeof descriptor, "%d", pair[1]);
            execl(server, server, descriptor, (char *)NULL);
            _exit(127);
        }
        if (pid < 0) {
            close(pair[1]); errno = ECONNREFUSED; return -1;
        }
        signal(SIGCHLD, SIG_IGN);
        close(pair[1]);
        return 0;
    }
    if (pthread_create(&thread, NULL, serve_tls, (void *)(intptr_t)pair[1]) != 0) {
        close(pair[1]); errno = ECONNREFUSED; return -1;
    }
    pthread_detach(thread);
    return 0;
}
EOF

cat > "$WORK/openssl35-socket-server.c" <<'EOF'
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    int fd;
    int count;
    char buffer[1024];
    SSL_CTX *context;
    SSL *ssl;
    const char *cert = getenv("AQ_TEST_TLS_CERT");
    const char *key = getenv("AQ_TEST_TLS_KEY");
    if (argc != 2 || !cert || !key) return 2;
    fd = atoi(argv[1]);
    context = SSL_CTX_new(TLS_server_method());
    if (!context || SSL_CTX_set_min_proto_version(context, TLS1_VERSION) != 1)
        return 1;
    SSL_CTX_set_security_level(context, 0);
    if (SSL_CTX_use_certificate_chain_file(context, cert) != 1 ||
        SSL_CTX_use_PrivateKey_file(context, key, SSL_FILETYPE_PEM) != 1 ||
        !(ssl = SSL_new(context)) || SSL_set_fd(ssl, fd) != 1 || SSL_accept(ssl) != 1) {
        ERR_print_errors_fp(stderr);
        return 1;
    }
    count = SSL_read(ssl, buffer, sizeof buffer);
    if (count > 0) {
        static const char response[] =
            "HTTP/1.0 200 ok\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        (void)SSL_write(ssl, response, sizeof response - 1);
    }
    if (SSL_shutdown(ssl) == 0) (void)SSL_shutdown(ssl);
    SSL_free(ssl);
    SSL_CTX_free(context);
    close(fd);
    return 0;
}
EOF
"$CC" -arch x86_64 -arch i386 -mmacosx-version-min=10.6 \
  -O2 -Wall -Wextra -Werror -I"$ROOT/build/openssl/include" \
  "$WORK/openssl35-socket-server.c" "$ROOT/build/openssl/lib/libssl.a" \
  "$ROOT/build/openssl/lib/libcrypto.a" -o "$ROOT_BIN/openssl35-socket-server"

cat > "$WORK/selfsigned18.conf" <<'EOF'
[req]
prompt = no
distinguished_name = subject
x509_extensions = server_root
[subject]
O = AquaTransport test fixtures
CN = selfsigned18
[server_root]
basicConstraints = critical,CA:TRUE
keyUsage = critical,digitalSignature,keyEncipherment,keyCertSign,cRLSign
extendedKeyUsage = serverAuth
subjectAltName = IP:127.0.0.1,DNS:localhost
EOF
/usr/bin/openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 1 \
  -config "$WORK/selfsigned18.conf" -keyout "$WORK/selfsigned18-key.pem" \
  -out "$WORK/selfsigned18.pem" > "$WORK/selfsigned18.log" 2>&1

cat > "$WORK/wildcard.conf" <<'EOF'
[req]
prompt = no
distinguished_name = subject
req_extensions = wildcard_server
[subject]
O = AquaTransport test fixtures
CN = *.fixture.invalid
[wildcard_server]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:*.fixture.invalid
EOF
/usr/bin/openssl req -newkey rsa:2048 -nodes -sha256 \
  -config "$WORK/wildcard.conf" -keyout "$WORK/wildcard-key.pem" \
  -out "$WORK/wildcard.csr" > "$WORK/wildcard-request.log" 2>&1
/usr/bin/openssl x509 -req -sha256 -days 1 -in "$WORK/wildcard.csr" \
  -CA "$WORK/selfsigned18.pem" -CAkey "$WORK/selfsigned18-key.pem" -CAcreateserial \
  -extfile "$WORK/wildcard.conf" -extensions wildcard_server -out "$WORK/wildcard.pem" \
  > "$WORK/wildcard-sign.log" 2>&1

cat > "$WORK/clienthello-capture.c" <<'EOF'
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

static int read_all(int fd, unsigned char *buffer, size_t length)
{
    size_t done = 0;
    while (done < length) {
        ssize_t count = read(fd, buffer + done, length - done);
        if (count <= 0) return 0;
        done += (size_t)count;
    }
    return 1;
}

static int read_hello(int fd, int late)
{
    unsigned char header[5], body[65536];
    int apple = 0, length;
    if (!read_all(fd, header, sizeof header)) return -1;
    if (header[0] & 0x80) {
        length = ((int)(header[0] & 0x7f) << 8) | header[1];
        if (length < 3 || length - 3 > (int)sizeof body || header[2] != 1 ||
            !read_all(fd, body, (size_t)(length - 3))) return -1;
        apple = 1;
    } else {
        length = ((int)header[3] << 8) | header[4];
        if (header[0] != 22 || length < 6 || length > (int)sizeof body ||
            !read_all(fd, body, (size_t)length) || body[0] != 1) return -1;
        apple = body[4] == 3 && body[5] == 1;
    }
    fprintf(stderr, "clienthello: %s%s\n", apple ? "apple" : "modern",
            late ? "-late" : "");
    return apple;
}

int main(int argc, char **argv)
{
    unsigned char alert[] = { 21, 3, 1, 0, 2, 2, 40 };
    struct timeval timeout;
    fd_set readable;
    int fd, hello;
    if (argc != 2) return 2;
    fd = atoi(argv[1]);
    if (read_hello(fd, 0) < 0) return 3;
    (void)write(fd, alert, sizeof alert);
    for (;;) {
        FD_ZERO(&readable);
        FD_SET(fd, &readable);
        timeout.tv_sec = 1;
        timeout.tv_usec = 0;
        if (select(fd + 1, &readable, NULL, NULL, &timeout) <= 0) break;
        hello = read_hello(fd, 1);
        if (hello < 0) break;
        if (hello) {
            close(fd);
            return 5;
        }
    }
    close(fd);
    return 0;
}
EOF
"$CC" -arch x86_64 -arch i386 -mmacosx-version-min=10.6 \
  -O2 -Wall -Wextra -Werror "$WORK/clienthello-capture.c" \
  -o "$ROOT_BIN/clienthello-capture"

cat > "$WORK/clienthello-control.c" <<'EOF'
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    static const unsigned char modern[] = { 22, 3, 1, 0, 6, 1, 0, 0, 2, 3, 3 };
    static const unsigned char apple[] = { 0x80, 3, 1, 3, 1 };
    unsigned char alert[7];
    int pair[2], status;
    pid_t child;
    if (argc != 2 || socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0) return 2;
    signal(SIGPIPE, SIG_IGN);
    child = fork();
    if (child < 0) return 3;
    if (child == 0) {
        char descriptor[32];
        close(pair[0]);
        snprintf(descriptor, sizeof descriptor, "%d", pair[1]);
        execl(argv[1], argv[1], descriptor, (char *)NULL);
        _exit(127);
    }
    close(pair[1]);
    if (write(pair[0], modern, sizeof modern) != (ssize_t)sizeof modern ||
        read(pair[0], alert, sizeof alert) != (ssize_t)sizeof alert ||
        write(pair[0], apple, sizeof apple) != (ssize_t)sizeof apple)
        return 4;
    close(pair[0]);
    if (waitpid(child, &status, 0) != child) return 5;
    return WIFEXITED(status) && WEXITSTATUS(status) == 5 ? 0 : 6;
}
EOF
"$CC" -arch x86_64 -arch i386 -mmacosx-version-min=10.6 \
  -O2 -Wall -Wextra -Werror "$WORK/clienthello-control.c" \
  -o "$ROOT_BIN/clienthello-control"
"$ROOT_BIN/clienthello-control" "$ROOT_BIN/clienthello-capture" \
  > "$WORK/clienthello-control.log" 2>&1 || {
    /bin/cat "$WORK/clienthello-control.log" >&2
    fail "modern-then-Apple ClientHello control was not detected"
  }
/usr/bin/grep -q '^clienthello: modern$' "$WORK/clienthello-control.log" ||
  fail "ClientHello control did not record its modern hello"
/usr/bin/grep -q '^clienthello: apple-late$' "$WORK/clienthello-control.log" ||
  fail "ClientHello control did not record its later Apple hello"

cat > "$WORK/proxy-connect.c" <<'EOF'
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

static int aq_proxy_connect(int fd, const struct sockaddr *address, socklen_t length)
{
    const char *server = getenv("AQ_TEST_HTTPS_PROXY_SERVER");
    int pair[2];
    (void)address;
    (void)length;
    if (!server || socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0) {
        errno = ECONNREFUSED;
        return -1;
    }
    if (dup2(pair[0], fd) < 0) {
        close(pair[0]); close(pair[1]); return -1;
    }
    close(pair[0]);
    pid_t child = fork();
    if (child == 0) {
        char descriptor[32];
        snprintf(descriptor, sizeof descriptor, "%d", pair[1]);
        execl(server, server, descriptor, (char *)NULL);
        _exit(127);
    }
    if (child < 0) {
        close(pair[1]); errno = ECONNREFUSED; return -1;
    }
    signal(SIGCHLD, SIG_IGN);
    close(pair[1]);
    return 0;
}

__attribute__((used)) static struct {
    const void *replacement;
    const void *replacee;
} aq_proxy_interpose __attribute__((section("__DATA,__interpose"))) = {
    (const void *)aq_proxy_connect,
    (const void *)connect
};
EOF
"$CC" -arch x86_64 -arch i386 -mmacosx-version-min=10.6 -dynamiclib \
  -O2 -Wall -Wextra -Werror "$WORK/proxy-connect.c" -o "$ROOT_BIN/proxy-connect.dylib"

cat > "$WORK/openssl35-proxy-server.c" <<'EOF'
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    static const char tunnel[] = "HTTP/1.1 200 Connection established\r\n\r\n";
    static const char response[] =
        "HTTP/1.0 200 ok\r\nContent-Length: 15\r\nConnection: close\r\n\r\nproxy route ok\n";
    char request[4096];
    const char *cert = getenv("AQ_TEST_TLS_CERT");
    const char *key = getenv("AQ_TEST_TLS_KEY");
    int fd, used = 0, count;
    SSL_CTX *context;
    SSL *ssl;
    if (argc != 2 || !cert || !key) return 2;
    fd = atoi(argv[1]);
    while (used < (int)sizeof request - 1) {
        count = (int)read(fd, request + used, sizeof request - 1 - (size_t)used);
        if (count <= 0) return 3;
        used += count;
        request[used] = 0;
        if (strstr(request, "\r\n\r\n")) break;
    }
    if (strncmp(request, "CONNECT wrong.host.fixture.invalid:", 35) != 0 ||
        write(fd, tunnel, sizeof tunnel - 1) != (ssize_t)(sizeof tunnel - 1)) return 4;
    context = SSL_CTX_new(TLS_server_method());
    if (!context || SSL_CTX_set_min_proto_version(context, TLS1_VERSION) != 1) return 5;
    SSL_CTX_set_security_level(context, 0);
    if (SSL_CTX_use_certificate_chain_file(context, cert) != 1 ||
        SSL_CTX_use_PrivateKey_file(context, key, SSL_FILETYPE_PEM) != 1 ||
        !(ssl = SSL_new(context)) || SSL_set_fd(ssl, fd) != 1 || SSL_accept(ssl) != 1) {
        ERR_print_errors_fp(stderr);
        return 6;
    }
    count = SSL_read(ssl, request, sizeof request);
    if (count > 0) (void)SSL_write(ssl, response, sizeof response - 1);
    if (SSL_shutdown(ssl) == 0) (void)SSL_shutdown(ssl);
    SSL_free(ssl);
    SSL_CTX_free(context);
    close(fd);
    return count > 0 ? 0 : 7;
}
EOF
"$CC" -arch x86_64 -arch i386 -mmacosx-version-min=10.6 \
  -O2 -Wall -Wextra -Werror -I"$ROOT/build/openssl/include" \
  "$WORK/openssl35-proxy-server.c" "$ROOT/build/openssl/lib/libssl.a" \
  "$ROOT/build/openssl/lib/libcrypto.a" -o "$ROOT_BIN/openssl35-proxy-server"

env DYLD_INSERT_LIBRARIES="$ROOT_BIN/proxy-connect.dylib" \
  AQ_TEST_HTTPS_PROXY_SERVER="$ROOT_BIN/openssl35-proxy-server" \
  AQ_TEST_TLS_CERT="$WORK/wildcard.pem" AQ_TEST_TLS_KEY="$WORK/wildcard-key.pem" \
  /usr/bin/curl --max-time 10 -sk --proxy http://127.0.0.1:9 \
  https://wrong.host.fixture.invalid/ > "$WORK/proxy-control.out" \
  2> "$WORK/proxy-control.err" || {
    /bin/cat "$WORK/proxy-control.err" >&2
    fail "deterministic HTTPS proxy route control did not complete"
  }
/usr/bin/grep -q '^proxy route ok$' "$WORK/proxy-control.out" ||
  fail "deterministic HTTPS proxy route returned the wrong body"

STOCK_PROBE="$ROOT_BIN/ssl098socketprobe"
FACADE_PROBE="$WORK/openssl098-facade-root-probe"
"$CC" -arch x86_64 -arch i386 -mmacosx-version-min=10.6 \
  -O2 -Wall -Wno-deprecated-declarations "$ROOT/tools/ssl098probe.c" \
  "$WORK/socketpair-tls-server.c" "$PRISTINE" -lcrypto -o "$STOCK_PROBE"
"$CC" -arch x86_64 -arch i386 -mmacosx-version-min=10.6 \
  -O2 -Wall -Wno-deprecated-declarations "$ROOT/tools/ssl098probe.c" \
  "$WORK/socketpair-tls-server.c" "$FACADE" \
  -Wl,-dylib_file,/usr/lib/libssl.0.9.8.apple:"$FACADE_LIB/libssl.0.9.8.apple" \
  -lcrypto -o "$FACADE_PROBE"
/usr/bin/openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$WORK/key.pem" -out "$WORK/cert.pem" -days 1 -subj /CN=localhost \
  > "$WORK/certificate.log" 2>&1

run_probe() {
  local label=$1 arch=$2 root=$3 probe=$4 excluded=$5 delegate=$6
  local cfg="$WORK/config-$label-$arch" log="$WORK/$label-$arch.log"
  mkdir -p "$cfg"
  printf '%s\n' debug > "$cfg/flags.txt"
  if [ "$excluded" = yes ]; then
    /usr/bin/basename "$probe" > "$cfg/disabled.txt"
  else
    : > "$cfg/disabled.txt"
  fi
  AQUATRANSPORT_DIR="$cfg" AQ_TEST_TLS_CERT="$WORK/cert.pem" \
  AQ_TEST_TLS_KEY="$WORK/key.pem" DYLD_ROOT_PATH="$root" \
  DYLD_PRINT_LIBRARIES=1 /usr/bin/arch -"$arch" "$probe" \
    -k -U -w https://127.0.0.1:443/ > "$log" 2>&1 || {
      /bin/cat "$log" >&2
      fail "$label $arch probe did not launch and complete"
    }
  /usr/bin/grep -Fq "$root/usr/lib/libssl.0.9.8.dylib" "$log" ||
    fail "$label $arch did not map its root libssl"
  if [ "$delegate" = yes ]; then
    /usr/bin/grep -Fq "$root/usr/lib/libssl.0.9.8.apple" "$log" ||
      fail "$label $arch did not map its root delegate"
  elif /usr/bin/grep -q 'libssl\.0\.9\.8\.apple' "$log"; then
    fail "$label $arch unexpectedly mapped a delegate"
  fi
  /usr/bin/grep -q '^ok: 1/1$' "$log" ||
    fail "$label $arch did not complete its Apple TLS handshake"
}

for arch in x86_64 i386; do
  run_probe stock "$arch" "$ROOTS/stock" "$STOCK_PROBE" no no
  if /usr/bin/grep -q 'aquatransport_engine\.dylib' "$WORK/stock-$arch.log"; then
    fail "engine-absent stock $arch probe mapped an engine"
  fi

  run_probe excluded "$arch" "$ROOTS/facade" "$FACADE_PROBE" yes yes
  /usr/bin/grep -Fq "$FACADE_AQ/aquatransport_engine.dylib" \
    "$WORK/excluded-$arch.log" ||
    fail "excluded $arch probe did not map the freshly staged engine"
  if /usr/bin/grep -q 'openssl098:' "$WORK/excluded-$arch.log"; then
    fail "excluded $arch probe entered the bridge"
  fi
done

AQUATRANSPORT_CC="$CC" bash "$ROOT/tools/test-openssl098-facade.sh" \
  > "$WORK/internal-call.log"
/usr/bin/grep -Fq 'PASS OpenSSL 0.9.8 facade:' "$WORK/internal-call.log" ||
  fail "generic internal-call fixture did not retain external=42 internal=8"

snapshot > "$WORK/sources.after"
cmp "$WORK/sources.before" "$WORK/sources.after" ||
  fail "a source, staged artifact, or system libssl changed"

reject_stage_input() {
  local label=$1 stage=$2 installed=$3 log="$WORK/reject-stage-$1.log"
  if validate_stage_dir "$stage" "$installed" > /dev/null 2> "$log"; then
    fail "$label installed/stale stage input was accepted"
  fi
  /usr/bin/grep -Eq 'refusing (symlink into )?installed AquaTransport|not the freshly staged build output' "$log" || {
    /bin/cat "$log" >&2
    fail "$label stage input was rejected only after artifact consumption"
  }
}
clean_installed="$WORK/clean-host/usr/share/aquatransport"
clean_fresh=$(validate_stage_dir "$DEFAULT_STAGE" "$clean_installed") ||
  fail "fresh explicit stage failed without a prior installation directory"
[ "$clean_fresh" = "$DEFAULT_STAGE_REAL" ] ||
  fail "fresh explicit stage resolved incorrectly without a prior installation directory"
/bin/mkdir -p "$WORK/represented-installed"
reject_stage_input represented-installed "$WORK/represented-installed" "$WORK/represented-installed"
/bin/ln -s "$WORK/represented-installed" "$WORK/represented-installed-link"
reject_stage_input symlink-represented "$WORK/represented-installed-link" "$WORK/represented-installed"
reject_stage_input direct-installed /usr/share/aquatransport /usr/share/aquatransport
/bin/ln -s /usr/share/aquatransport "$WORK/installed-stage-link"
reject_stage_input symlink-installed "$WORK/installed-stage-link" /usr/share/aquatransport
/bin/mkdir "$WORK/stale-stage"
reject_stage_input stale-copy "$WORK/stale-stage" /usr/share/aquatransport

echo "PASS OpenSSL 0.9.8 stage controls: clean-host fresh; installed, symlink, and stale rejected"
echo "PASS OpenSSL 0.9.8 roots: exact pristine stock and fresh facade on i386/x86_64"
