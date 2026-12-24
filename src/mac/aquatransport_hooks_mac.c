#include "aquatransport_airdrop.h"
// macOS hook layer for AquaTransport (10.6 - 10.9).
//
// Hooks are installed with fishhook, which matches symbol names and import providers.
// Properties this relies on:
//
//   1. Rebinding rewrites call sites instead of patching function bodies, so the
//      "function too small, clobbers adjacent memory" problem does not arise and
//      SSLClose/SSLDisposeContext are safe to hook.
//   2. Rebinding does not require the library to be present at process launch. This library
//      arrives with Security.framework, which names it in a load command, and plenty of
//      processes reach Security through a dlopen long after CFNetwork has bound and used its
//      Secure Transport imports. Measured on 10.6.8 and 10.9.5, i386 and x86_64: an image
//      loaded at that point still rebinds CFNetwork's calls into Secure Transport, after
//      those symbols have already been bound and used.
//   3. disabled.txt excludes a process from all hooks. Trust services get the TLS hooks
//      without the application's URL rewriting or other optional features.
//
// One hook is not fishhook's: a context's destructor, which no image calls by name. It is
// replaced in the class record CoreFoundation calls it through, by rebind_cf_finalizers, from
// a table shaped like kHooks. See kFinalizers, and aquatransport_cfhook.h for why.
//
// CALLING THE ORIGINAL -- READ THIS BEFORE EDITING
//
// Never call a hooked function by name from this file. fishhook rebinds the symbol in
// every image importing Secure Transport, including this one, so `SSLHandshake(c)` lands in
// my_SSLHandshake and recurse until the process dies. Always call through o_SSLHandshake.
// Resolve originals only through Security's exports; RTLD_DEFAULT/RTLD_NEXT do not
// constrain the lookup to the intended provider.
//
// The o_* pointers come from fishhook_resolve(tf_security_providers, ...), not `replaced`.
// That is deliberate. fishhook reports whatever value was sitting in the symbol slot, and
// for a lazy symbol that has not been called yet that value is dyld's stub binder helper,
// not the function. Provider-scoped dlsym resolves the exported implementation without
// confusing another library's identically named function with Secure Transport.

#include "../aquatransport.h"
#include "aquatransport_config.h"
#include "aquatransport_gsa_mail.h"
#include "aquatransport_symbols.h"
#include "aquatransport_maps.h"
void tf_safari_install(void);
#include <openssl/err.h>
#include <pthread.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <unistd.h>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include "aquatransport_cfhook.h"
// Trust services need modern TLS for HTTPS issuer/revocation downloads too. Native
// Secure Transport also calls SecTrustEvaluate; handing their TLS back to it does
// not remove a trust dependency, it only limits the available protocols/ciphers.
// Keep application URL rewriting and optional features out of these processes.
static const char *kTrustServices[] = {
    "ocspd", "securityd", "securityd_service", "trustd", 0
};

static int trust_service(void) {
    const char *pn = getprogname();
    if (pn)
        for (int i = 0; kTrustServices[i]; i++)
            if (!strcmp(pn, kTrustServices[i])) return 1;
    return 0;
}

// disabled.txt remains an escape hatch from all runtime modifications, including
// for processes hosting code which objects to having its imports rebound.
static int process_eligible(void) {
    const char *pn = getprogname();
    if (!pn) return 1;
    if (tf_name_listed("disabled.txt", pn)) return 0;
    return 1;
}

static int g_on = 0;
static pthread_once_t g_gate = PTHREAD_ONCE_INIT;

static int origs_ready(void);

static void gate_init(void) { g_on = process_eligible(); }

// Runtime gate. Lazily evaluated rather than set from the constructor because another
// inserted library's initialiser could reach a hook before ours has run. A connection
// opened by a trust evaluation uses the same modern TLS transport as any other
// connection. The trust guard controls trust-policy hooks, not transport selection.
// Also the point at which the original entry points are resolved, which is why every hook
// calls it before touching an o_* pointer: the hooks are installed unconditionally, possibly
// long before Security.framework is loaded, so resolution cannot happen at install time.
static inline int tf_on(void) {
    pthread_once(&g_gate, gate_init);
    if (!origs_ready()) return 0;      // fall through to the stub, which reports an error
    return g_on;
}

// The real Secure Transport entry points. Resolved at first use; see the header
// comment for why these exist and why they are not fishhook's `replaced` output.
static SSLContextRef (*o_SSLCreateContext)(CFAllocatorRef, SSLProtocolSide, SSLConnectionType);
static OSStatus (*o_SSLNewContext)(Boolean, SSLContextRef *);
static OSStatus (*o_SSLSetIOFuncs)(SSLContextRef, SSLReadFunc, SSLWriteFunc);
static OSStatus (*o_SSLSetConnection)(SSLContextRef, SSLConnectionRef);
static OSStatus (*o_SSLSetPeerDomainName)(SSLContextRef, const char *, size_t);
static OSStatus (*o_SSLSetPeerID)(SSLContextRef, const void *, size_t);
static OSStatus (*o_SSLSetSessionOption)(SSLContextRef, SSLSessionOption, Boolean);
static OSStatus (*o_SSLSetClientSideAuthenticate)(SSLContextRef, SSLAuthenticate);
static OSStatus (*o_SSLSetEnableCertVerify)(SSLContextRef, Boolean);
static OSStatus (*o_SSLHandshake)(SSLContextRef);
static OSStatus (*o_SSLRead)(SSLContextRef, void *, size_t, size_t *);
static OSStatus (*o_SSLWrite)(SSLContextRef, const void *, size_t, size_t *);
static OSStatus (*o_SSLClose)(SSLContextRef);
static OSStatus (*o_SSLDisposeContext)(SSLContextRef);
static OSStatus (*o_SSLGetSessionState)(SSLContextRef, SSLSessionState *);
static OSStatus (*o_SSLGetNegotiatedProtocolVersion)(SSLContextRef, SSLProtocol *);
static OSStatus (*o_SSLGetNegotiatedCipher)(SSLContextRef, SSLCipherSuite *);
static OSStatus (*o_SSLGetBufferedReadSize)(SSLContextRef, size_t *);
static OSStatus (*o_SSLCopyPeerTrust)(SSLContextRef, SecTrustRef *);
static OSStatus (*o_SSLCopyPeerCertificates)(SSLContextRef, CFArrayRef *);
static OSStatus (*o_SSLSetCertificate)(SSLContextRef, CFArrayRef);
// Not an entry point: filled by rebind_cf_finalizers, not dlsym. See kFinalizers.
static void (*o_SSLContextFinalize)(CFTypeRef);

#include "aquatransport_reporting.inc"
#include "aquatransport_eap.inc"
#include "aquatransport_eap_peap.inc"
#include "aquatransport_eap_fast.inc"
#include "aquatransport_eap_dispatch.inc"

// Which side of the handshake a context speaks is settled when it is created and never named
// again: Secure Transport on 10.6-10.9 exports no way to ask a context afterwards. So the two
// creation entry points are hooked for that single fact, and a server context is marked here
// or nowhere. my_SSLHandshake reads the mark and hands the whole connection back.
static void mark_server_side(SSLContextRef c) {
    if (!c || ensure_ready() != 1) return;
    Shadow *s = sh_create(c);
    if (s) { s->serverSide = 1; sh_release(s); }
}

// origs_ready() before the call through, in both of these, for the reason the other hooks call
// tf_on() first: it is what fills the original slot, and these two run before any other hook a
// context can reach. Its answer is not consulted -- an engine disabled for want of some other
// entry point still leaves these two forwarding to a real Secure Transport.
static SSLContextRef my_SSLCreateContext(CFAllocatorRef alloc, SSLProtocolSide side, SSLConnectionType type) {
    origs_ready();
    SSLContextRef c = o_SSLCreateContext(alloc, side, type);
    if (side == kSSLServerSide) {
        mark_server_side(c);
        if(type!=kSSLStreamType && c) { Shadow *s=sh_get(c); if(s) { s->serverBypass|=2; sh_release(s); } }
    }

    return c;
}

static OSStatus my_SSLNewContext(Boolean isServer, SSLContextRef *ctxPtr) {
    origs_ready();
    OSStatus r = o_SSLNewContext(isServer, ctxPtr);
    if (r == noErr && isServer && ctxPtr) mark_server_side(*ctxPtr);
    return r;
}

static OSStatus my_SSLSetIOFuncs(SSLContextRef c, SSLReadFunc rf, SSLWriteFunc wf) {
    if (!tf_on() || ensure_ready() != 1) return o_SSLSetIOFuncs(c, rf, wf);
    OSStatus r = o_SSLSetIOFuncs(c, rf, wf);
    Shadow *s = sh_create(c);
    if (s) {
        s->rf = rf; s->wf = wf;
        if (!s->inited && r == noErr) {
            s->eapTLS = eap_io_callbacks(rf, wf);
            if (s->eapTLS) eap_attach_context(s);
        }
        sh_release(s);
    }
    return r;
}

static OSStatus my_SSLSetConnection(SSLContextRef c, SSLConnectionRef conn) {
    if (!tf_on() || ensure_ready() != 1) return o_SSLSetConnection(c, conn);
    OSStatus r = o_SSLSetConnection(c, conn);
    Shadow *s = sh_create(c);
    if (s) { s->conn = conn; sh_release(s); }
    return r;
}

// The shadow host supplies SNI, both trust policies and the trust cache.
// Never let a truncated prefix become the identity. Keep numeric addresses
// and non-DNS service names verbatim.
static size_t peer_dns_length(const char *name, size_t len) {
    if (!name || !len) return 0;
    if (len > sizeof(((Shadow *)0)->host)) return SIZE_MAX;
    if (!name[len - 1]) --len;
    if (!len || len >= sizeof(((Shadow *)0)->host) || memchr(name, 0, len)) return SIZE_MAX;
    if (name[len - 1] != '.') return len;

    size_t label = 0;
    int numeric = 1;
    for (size_t i = 0; i < len; ++i) {
        char c = name[i];
        if (c == '.') {
            if (!label || label > 63) return SIZE_MAX;
            if (name[i - 1] == '-') return len;
            label = 0;
        } else {
            if (c < '0' || c > '9') {
                if (!(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') &&
                    !(c == '-' && label)) return len;
                numeric = 0;
            }
            ++label;
        }
    }
    if (len > 254) return SIZE_MAX;
    return numeric ? len : len - 1;
}

static OSStatus my_SSLSetPeerDomainName(SSLContextRef c, const char *name, size_t len) {
    if (!tf_on() || ensure_ready() != 1) return o_SSLSetPeerDomainName(c, name, len);
    size_t n = peer_dns_length(name, len);
    if (n == SIZE_MAX) {
        // A caller may ignore the setter error and try the previous name.
        Shadow *s = sh_create(c);
        if (s) { s->invalidPeerName = 1; sh_release(s); }
        return errSecParam;
    }
    tf_gsa_prepare_mail(name, len);
    OSStatus r = o_SSLSetPeerDomainName(c, name, len);
    Shadow *s = sh_create(c);
    if (s) {
        if (name && len) {
            s->invalidPeerName = 0;
            memcpy(s->host, name, n); s->host[n] = 0;
            // late SNI -> re-init; the cached trust goes too, since a new handshake means a
            // new peer chain, and so does everything the write side was holding for the old one.
            if (s->inited && s->state != SH_STATE_FAILED) { SSL_free(s->ssl); s->ssl = NULL; s->inited = 0; s->state = SH_STATE_NEW;
                 sh_reset_write(s);
                 if (s->trust) { CFRelease(s->trust); s->trust = NULL; } }
        }
        sh_release(s);
    }
    return r;
}

// The caller's identifier for the endpoint, and the session cache's key -- see the cache
// comment in aquatransport_engine.c. Recorded rather than interpreted: the bytes are opaque
// by contract, so all this side does is hold on to them.
static OSStatus my_SSLSetPeerID(SSLContextRef c, const void *peerID, size_t len) {
    if (!tf_on() || ensure_ready() != 1) return o_SSLSetPeerID(c, peerID, len);
    OSStatus r = o_SSLSetPeerID(c, peerID, len);
    Shadow *s = sh_create(c);
    if (s) {
        // A replacement id names a different endpoint, so an id that does not fit leaves none
        // behind rather than the previous one.
        s->peerIDLen = 0;
        if (peerID && len && len <= sizeof s->peerID) { memcpy(s->peerID, peerID, len); s->peerIDLen = len; }
        sh_release(s);
    }
    return r;
}

static OSStatus my_SSLSetClientSideAuthenticate(SSLContextRef c, SSLAuthenticate auth) {
    if(!tf_on() || ensure_ready()!=1) return o_SSLSetClientSideAuthenticate(c,auth);
    OSStatus result=o_SSLSetClientSideAuthenticate(c,auth);
    if(result==noErr && tf_on() && ensure_ready()==1) {
        Shadow *s=sh_create(c); if(s) { s->serverAuth=auth; sh_release(s); }
    }
    return result;
}
static OSStatus my_SSLSetSessionOption(SSLContextRef c, SSLSessionOption opt, Boolean val) {
    if (tf_on() && ensure_ready() == 1 && opt == kSSLSessionOptionBreakOnServerAuth) {
        Shadow *s = sh_create(c);
        if (s) { s->breakAuth = val ? 1 : 0; sh_release(s); }
    }
    OSStatus result=o_SSLSetSessionOption(c,opt,val);
    if(result==noErr && tf_on() && ensure_ready()==1 && opt==kSSLSessionOptionBreakOnClientAuth) {
        /* Preserve the native mid-handshake client-auth pause until the engine
         * supports its contract; never silently omit the application's check. */
        Shadow *s=sh_create(c); if(s) { s->serverBypass=(s->serverBypass&~1)|(val ? 1 : 0); sh_release(s); }
    }
    return result;

}

// The other half of the trust decision, alongside kSSLSessionOptionBreakOnServerAuth: this one
// hands the check to the caller outright rather than pausing for it. Recorded because the
// engine, not Secure Transport, is what evaluates the chain -- see verify_chain.
static OSStatus my_SSLSetEnableCertVerify(SSLContextRef c, Boolean enable) {
    if (!tf_on() || ensure_ready() != 1) return o_SSLSetEnableCertVerify(c, enable);
    Shadow *s = sh_create(c);
    if (s) { s->noCertVerify = enable ? 0 : 1; sh_release(s); }
    return o_SSLSetEnableCertVerify(c, enable);
}

static int server_tls_enabled(void) { return !tf_flag("disable-server-tls") && (tf_airdrop_active() || tf_flag("enable-server-tls")); }

// What the stock stack returns when a client handshake fails, by the OpenSSL reason. Callers
// act on the code: Codex's HTTP client retries with its own TLS stack on
// errSSLPeerProtocolVersion, and not on errSSLClosedAbort.
//
// tools/errorcontract.c measures every row on the stock stack. A received alert is its
// errSSLPeer* code, and an alert with none is errSSLFatalAlert. Any trust failure is
// errSSLXCertChainInvalid, expired and wrong-host certificates included. Anything else stays
// errSSLClosedAbort, which is also what stock says for a peer that hangs up mid-handshake.
// Unlisted alert descriptions remain zero, meaning errSSLFatalAlert.
static const OSStatus kAlertStatus[256] = {
    [SSL_AD_UNEXPECTED_MESSAGE] = errSSLPeerUnexpectedMsg,
    [SSL_AD_BAD_RECORD_MAC] = errSSLPeerBadRecordMac,
    [SSL_AD_DECRYPTION_FAILED] = errSSLPeerDecryptionFail,
    [SSL_AD_RECORD_OVERFLOW] = errSSLPeerRecordOverflow,
    [SSL_AD_DECOMPRESSION_FAILURE] = errSSLPeerDecompressFail,
    [SSL_AD_HANDSHAKE_FAILURE] = errSSLPeerHandshakeFail,
    [SSL_AD_NO_CERTIFICATE] = ST_ClosedAbort,   // SSL 3's own alert
    [SSL_AD_BAD_CERTIFICATE] = errSSLPeerBadCert,
    [SSL_AD_UNSUPPORTED_CERTIFICATE] = errSSLPeerUnsupportedCert,
    [SSL_AD_CERTIFICATE_REVOKED] = errSSLPeerCertRevoked,
    [SSL_AD_CERTIFICATE_EXPIRED] = errSSLPeerCertExpired,
    [SSL_AD_CERTIFICATE_UNKNOWN] = errSSLPeerCertUnknown,
    [SSL_AD_ILLEGAL_PARAMETER] = errSSLIllegalParam,
    [SSL_AD_UNKNOWN_CA] = errSSLPeerUnknownCA,
    [SSL_AD_ACCESS_DENIED] = errSSLPeerAccessDenied,
    [SSL_AD_DECODE_ERROR] = errSSLPeerDecodeError,
    [SSL_AD_DECRYPT_ERROR] = errSSLPeerDecryptError,
    [SSL_AD_EXPORT_RESTRICTION] = errSSLPeerExportRestriction,
    [SSL_AD_PROTOCOL_VERSION] = errSSLPeerProtocolVersion,
    [SSL_AD_INSUFFICIENT_SECURITY] = errSSLPeerInsufficientSecurity,
    [SSL_AD_INTERNAL_ERROR] = errSSLPeerInternalError,
    [SSL_AD_USER_CANCELLED] = errSSLPeerUserCancelled,
    [SSL_AD_NO_RENEGOTIATION] = errSSLPeerNoRenegotiation,
};

static OSStatus handshake_failure_status(unsigned long oe) {
    if (ERR_GET_LIB(oe) != ERR_LIB_SSL) return ST_ClosedAbort;
    int reason = ERR_GET_REASON(oe);
    if (reason == SSL_R_CERTIFICATE_VERIFY_FAILED) return errSSLXCertChainInvalid;
    if (reason == SSL_R_WRONG_VERSION_NUMBER)      return errSSLProtocol;    // not TLS at all
    // OpenSSL reports an alert it received as the reason SSL_AD_REASON_OFFSET + description.
    int alert = reason - SSL_AD_REASON_OFFSET;
    if (alert <= 0 || alert > 255) return ST_ClosedAbort;
    OSStatus status = kAlertStatus[alert];
    return status ? status : errSSLFatalAlert;
}

static OSStatus my_SSLHandshake(SSLContextRef c) {
    if (!tf_on()) return o_SSLHandshake(c);
    Shadow *s = sh_get(c);
    if (!s) return o_SSLHandshake(c);
    if (s->invalidPeerName) { sh_release(s); return errSecParam; }
    if(s->eapConfigurationInvalid){sh_release(s);return errSSLNegotiation;}
    if(s->eapTLS && s->state==SH_STATE_FAILED){sh_release(s);return ST_ClosedAbort;}
    // A live legacy AirDrop request must keep Mavericks' original TLS contract.
    // Decide before any OpenSSL bytes are sent, and retain the choice per context.
    if (!s->serverSide && !s->inited && tf_airdrop_native_peer(s->host)) s->clientBypass=1;
    // A bypassed connection runs on the system stack whatever an EAP profile asks of TLS,
    // such as TLSMinimumVersion or 192-bit security. This is deliberate: a connection that
    // works comes before one that satisfies a policy.
    OSStatus rv;
    if (!s->rf || !s->wf || !s->conn || s->clientBypass || (s->serverSide && (!server_tls_enabled() || s->serverBypass || !s->clientX509)) || s->state == SH_STATE_FAILED) { rv = o_SSLHandshake(c); goto done; }
    sh_unblock_write(s);   // an entry like any other; see bio_bwrite
    if (!s->inited) {
        capture_reporting(s);
        if (ossl_init(s)) { s->state = SH_STATE_FAILED; rv = s->eapTLS ? ST_Internal : o_SSLHandshake(c); goto done; }
        s->state = SH_STATE_HANDSHAKING;
    }
    if (s->state == SH_STATE_PEER_AUTH) s->approved = 1;   // app approved the server after the auth break, let it proceed
    ERR_clear_error();                    // see the note above my_SSLRead
    int ret = SSL_do_handshake(s->ssl);
    if (ret == 1) {
        if(!ossl_eap_security_policy(s)){s->state=SH_STATE_FAILED;rv=errSSLXCertChainInvalid;goto done;}
        if (tf_debug())
            { STACK_OF(X509) *pc = SSL_get_peer_cert_chain(s->ssl);
              tf_log("handshake ok  host=%s proto=%s cipher=%s %s%s chain=%d",
                   s->host[0] ? s->host : "(none)",
                   SSL_get_version(s->ssl), SSL_get_cipher(s->ssl),
                   SSL_session_reused(s->ssl) ? "resumed" : "full",
                   s->breakAuth ? " [app-verified]" : "",
                   pc ? sk_X509_num(pc) : -1); }
        // server-auth-only pinning has no client-cert pause point, so ask the app here (once) before connecting
        if (!s->serverSide && s->breakAuth && !s->approved) { s->state = SH_STATE_PEER_AUTH; rv = ST_PeerAuth; goto done; }
        if (s->eapMethod && SSL_version(s->ssl) == TLS1_3_VERSION) {
            if(eap_presented_revoked(s)){s->state=SH_STATE_FAILED;rv=errSSLXCertChainInvalid;goto done;}
            if(s->eapMethod==13){rv=eap_tls13_finish(s);goto done;}
            // Phase two starts on the next EAP request. The transport adapter
            // consumes post-handshake TLS records before invoking that parser.
        }
        s->state = SH_STATE_CONNECTED; rv = noErr; goto done;
    }
    int e = SSL_get_error(s->ssl, ret);
    // mutual TLS + pinning: cert_cb suspended us before sending our cert -> hand the server cert to the app
    if (e == SSL_ERROR_WANT_X509_LOOKUP) { s->state = SH_STATE_PEER_AUTH; rv = ST_PeerAuth; goto done; }
    if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) rv = errSSLWouldBlock;
    else {
        // The OpenSSL reason alongside the SSL_get_error class: the class says only that the
        // connection failed, while the reason names which check refused it.
        char why[192]; why[0] = 0;
        unsigned long oe = ERR_peek_last_error(), each;
        if (oe) ERR_error_string_n(oe, why, sizeof why);
        tf_log("handshake FAILED host=%s ssl_err=%d %s", s->host[0] ? s->host : "(none)", e, why);
        // A server's failures keep errSSLClosedAbort: the table is measured client side only.
        s->state = SH_STATE_FAILED; rv = s->serverSide ? ST_ClosedAbort : handshake_failure_status(oe);
        // eapolclient offers another identity only for this status.
        while ((each = ERR_get_error()))
            if (s->eapTLS && ERR_GET_LIB(each)==ERR_LIB_USER && ERR_GET_REASON(each)==TF_KEY_REFUSED) rv = errSSLCrypto;
    }
done:
    sh_release(s);
    return rv;
}

// Secure Transport's read contract, measured on the stock stack by tools/readcontract.c with
// a read callback it can starve:
//
//   anything transferred          noErr, *processed = what was transferred, short or not
//   nothing available             errSSLWouldBlock, *processed = 0
//   zero length asked             noErr, *processed = 0, transport not touched
//
// So the status says whether the call made progress, not whether it filled the buffer. A short
// read is noErr, and bytes left over are not lost to the caller: they are held here and
// SSLGetBufferedReadSize reports them, which is how the caller knows to come back rather than
// wait on a socket that has already been drained. That hook answering correctly is what makes
// a short noErr safe -- both halves are the same mechanism.
//
// ERR_clear_error() before the call, and before every other SSL_read/SSL_write/SSL_do_handshake
// in this library, is what makes the answer below trustworthy. SSL_get_error() reports
// SSL_ERROR_SSL whenever the thread's error queue is non-empty, whatever the call itself did,
// so one error left behind by an earlier operation -- on this connection, on another
// connection, on any OpenSSL call this thread made -- turns the next would-block into a
// protocol failure. Here that is not a cosmetic misreport: errSSLWouldBlock means "come back",
// errSSLClosedAbort means the stream is dead, and CFNetwork acts on the difference. Observed
// in apsd, where SSL_R_EE_KEY_TOO_SMALL from the client-certificate selection was still queued
// when the first read ran, and a connection with data on the way was reported as aborted.
//
// One record per call, which is what the stock stack returns and what `SSL_read` yields anyway.
// Filling the caller's buffer from further records would be legal -- the status says progress,
// not fullness -- but it is not what a caller measuring this stack would see, and it buys
// nothing: the bytes it would deliver early are reported by SSLGetBufferedReadSize and fetched
// by the next call, which the caller makes either way.
static OSStatus my_SSLRead(SSLContextRef c, void *data, size_t len, size_t *processed) {
    if (!tf_on()) return o_SSLRead(c, data, len, processed);
    Shadow *s = sh_get(c);
    if(s && s->eapTLS && s->state==SH_STATE_FAILED){if(processed)*processed=0;sh_release(s);return ST_ClosedAbort;}
    if (!s || s->state != SH_STATE_CONNECTED) { OSStatus r = o_SSLRead(c, data, len, processed); sh_release(s); return r; }
    eap_transport_drop_synthetic(s);
    // A read is another entry, so it is another chance for the queue to go out. One attempt,
    // never a wait: the caller's own flush is what this connection depends on, and a read must
    // not hold the thread waiting on a socket in the other direction.
    sh_unblock_write(s);
    if (sh_flush_write(s) < 0) { *processed = 0; sh_release(s); return ST_ClosedAbort; }
    size_t total = 0;
    OSStatus rv = noErr;
    if (len) {
        size_t want = len > IO_RUN_MAX ? IO_RUN_MAX : len;
        ERR_clear_error();
        int e=0;int n = sh_eap_read(s,data,want,&e);
        if (n > 0) total = (size_t)n;
        else {
            if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) rv = errSSLWouldBlock;
            else if (e == SSL_ERROR_ZERO_RETURN) rv = ST_ClosedGraceful;
            else rv = ST_ClosedAbort;
        }
    }
    if(total && (!eap_teap_read(s,data,&total,len) || !eap_fast_hold_binding(s,data,&total,len) || !eap_fast13_read(s,data,total) || !eap_fast_inner_read(s,data,&total) || !eap_peap_binding_read(s,data,total) || !eap_peap_inner_read(s,data,&total,len))){OPENSSL_cleanse(data,total);total=0;s->state=SH_STATE_FAILED;rv=ST_ClosedAbort;}
    *processed = total;
    sh_release(s);
    return rv;
}

// Never answers errSSLWouldBlock while it can avoid it: CFNetwork treats one as fatal to the
// whole stream. What the socket will not take is queued in the shadow and reported as
// written, as Secure Transport's own write queue does, and the next entry flushes it first.
// See sh_flush_write in the engine for the measurements behind that, and bio_bwrite for the
// other half -- why the caller's write callback is asked only once per entry.
// Secure Transport's write contract, which tools/writecontract.c measures on the stock stack
// by starving a write callback of its own. Four answers, and this reproduces each:
//
//   data offered, transport blocks    errSSLWouldBlock, *processed = dataLength
//   zero length, still blocked        errSSLWouldBlock, *processed = 0
//   zero length, transport free       noErr,            *processed = 0, queue drained
//   data offered, queue still full    errSSLWouldBlock, *processed = 0, data refused
//
// The first is what makes the rest work. A blocked write takes the caller's whole buffer into
// the context's own queue and says so, and errSSLWouldBlock then means "I am holding it, come
// back" rather than "I did nothing". The caller advances by *processed, which leaves nothing
// to re-present, so its retry is a zero-length call -- a pure flush. That is why a zero length
// must never reach SSL_write, which reads a zero-length write as an error.
//
// Refusing new data while the queue is still full is the backpressure. It bounds the queue at
// one call's worth, since nothing more is accepted until it has drained.
//
// dataLength is a size_t and Secure Transport documents no limit on it, so the buffer is
// consumed in runs -- SSL_write's length is an int.
static OSStatus my_SSLWrite(SSLContextRef c, const void *data, size_t len, size_t *processed) {
    if (!tf_on()) return o_SSLWrite(c, data, len, processed);
    Shadow *s = sh_get(c);
    if(s && s->eapTLS && s->state==SH_STATE_FAILED){if(processed)*processed=0;sh_release(s);return ST_ClosedAbort;}
    if (!s || s->state != SH_STATE_CONNECTED) { OSStatus r = o_SSLWrite(c, data, len, processed); sh_release(s); return r; }
    if(s->peapSuppressNativeWrite){s->peapSuppressNativeWrite=0;*processed=len;sh_release(s);return noErr;}
    *processed = 0;
    size_t original_length=len,teap_length=len;
    unsigned char *eap_data=NULL;
    int teap_changed=eap_teap_write(s,data,len,&eap_data,&teap_length);
    if(teap_changed<0){s->state=SH_STATE_FAILED;sh_release(s);return ST_ClosedAbort;}
    int fast13=teap_changed?0:eap_fast13_write(s,data,len,&eap_data);
    if(fast13<0){s->state=SH_STATE_FAILED;sh_release(s);return ST_ClosedAbort;}
    size_t eap_prefix=0;
    if(!teap_changed){
        // The native plugin sends its PAC request beside the compound binding.
        unsigned char *request=NULL;
        eap_prefix=eap_fast_pac_request(s,fast13?eap_data:data,len,&request);
        if(request){if(eap_data){OPENSSL_cleanse(eap_data,len);free(eap_data);}eap_data=request;}
    }
    if(!eap_prefix && !fast13 && !teap_changed)eap_prefix=eap_peap_binding_write(s,data,len,&eap_data);
    if(eap_prefix==(size_t)-1){if(eap_data){OPENSSL_cleanse(eap_data,len);free(eap_data);}sh_release(s);return errSecAllocate;}
    if(eap_data){data=eap_data;len=teap_changed?teap_length:len+eap_prefix;}
    unsigned char *filtered=NULL;size_t eap_removed=0;
    int filtered_result=eap_fast_remove_placeholder(s,data,len,&filtered,&eap_removed);
    if(filtered_result<0){if(eap_data){OPENSSL_cleanse(eap_data,len);free(eap_data);}s->state=SH_STATE_FAILED;sh_release(s);return ST_ClosedAbort;}
    if(filtered_result){if(eap_data){OPENSSL_cleanse(eap_data,len);free(eap_data);}eap_data=filtered;data=filtered;len-=eap_removed;}
    sh_unblock_write(s);

    OSStatus rv;
    int f = sh_flush_write(s);
    if (f < 0)  { rv = ST_ClosedAbort;    goto done; }
    if (f == 0) { rv = errSSLWouldBlock;  goto done; }   // still holding: take nothing new
    if (len == 0) { rv = noErr;           goto done; }   // pure flush, and it succeeded

    for (size_t off = 0; off < len; ) {
        size_t take = len - off;
        if (take > IO_RUN_MAX) take = IO_RUN_MAX;
        ERR_clear_error();                               // see the note above my_SSLRead
        int n = SSL_write(s->ssl, (const unsigned char *)data + off, (int)take);
        if (n > 0) { off += (size_t)n; continue; }
        int e = SSL_get_error(s->ssl, n);
        if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) { rv = ST_ClosedAbort; goto done; }
        // Blocked part-way: keep the rest, report the whole buffer as taken, and say we are
        // holding it. Nothing more is accepted until the next entry drains this.
        if (!sh_hold_write(s, (const unsigned char *)data + off, len - off)) {
            *processed = off;                            // could not take a copy; the rest is the caller's
            rv = errSSLWouldBlock;
            goto done;
        }
        *processed = len;
        rv = errSSLWouldBlock;
        goto done;
    }
    *processed = len;
    rv = noErr;
done:
    if(eap_data){
        // FAST's memory writer accepts complete records. SSL_write has partial
        // writes disabled, and this transformation is bounded to one record.
        if(s->eapMethod==25 && *processed==len){s->peapBindingUsed=1;s->peapBindingPending=0;}
        if(fast13 && *processed==len){s->fastBindingUsed=1;s->fastBindingPending=0;}
        int complete=*processed==len;
        if(teap_changed)eap_teap_write_done(s,complete);
        if(complete)*processed=original_length;
        else{*processed=0;s->state=SH_STATE_FAILED;rv=ST_ClosedAbort;}
        OPENSSL_cleanse(eap_data,len);free(eap_data);
    }
    if(*processed && s->eapMethod && SSL_version(s->ssl)==TLS1_3_VERSION)s->eapApplicationWritten=1;
    sh_release(s);
    return rv;
}

static OSStatus my_SSLClose(SSLContextRef c) {
    if (!tf_on()) return o_SSLClose(c);
    Shadow *s = sh_get(c);
    if (s && s->state == SH_STATE_CONNECTED && s->ssl) { sh_unblock_write(s); sh_flush_write(s); SSL_shutdown(s->ssl); }
    sh_release(s);
    OSStatus r = o_SSLClose(c);
    sh_free(c);
    return r;
}

// A context can reach its end without SSLClose -- a connection abandoned before the
// handshake finishes is disposed, not closed. Before 10.8 this is the only end a context has,
// so the entry goes here. From 10.8 my_SSLContextFinalize drops it too, and the second
// sh_free finds nothing: on a context with no entry it is a no-op.
static OSStatus my_SSLDisposeContext(SSLContextRef c) {
    if (!tf_on()) return o_SSLDisposeContext(c);
    sh_free(c);
    return o_SSLDisposeContext(c);
}

// The end every context reaches from 10.8, when a context became a CF object: its destructor,
// which CF calls on the last release however that release comes -- CFRelease alone,
// SSLDisposeContext, or the last release after SSLClose (each measured on 10.9.5). Hooked
// through the class rather than by name; see kFinalizers.
//
// SSLClose and SSLDisposeContext alone are not enough. Rust's security-framework, under
// native-tls, ends every stream dropped without a shutdown with CFRelease alone, and a failed
// handshake always is. CFNetwork does on some failure paths too. An entry left behind costs
// twice. The allocator hands the address to a later context, which inherits the dead
// connection's state: after a failed handshake, state -1, which sends every handshake on it to
// the native stack. And entries for dead contexts fill the table, until LRU eviction takes the
// entry of a live one.
//
// Not gated on tf_on(): an entry must go with its context whatever the gate says now. The entry
// goes before the context's memory does, since once the original has run, the address can
// belong to a new context, on another thread, with an entry of its own.
static void my_SSLContextFinalize(CFTypeRef c) {
    // An entry still here means neither SSLClose nor SSLDisposeContext ran: the case this hook
    // exists for, and otherwise invisible.
    if (tf_debug()) {
        Shadow *s = sh_get((SSLContextRef)c);
        if (s) { tf_log("released without SSLClose  host=%s state=%d", s->host[0] ? s->host : "(none)", s->state); sh_release(s); }
    }
    sh_free((SSLContextRef)c);
    o_SSLContextFinalize(c);
}

// Answer kSSLHandshake while the engine is handshaking, as the stock stack does from the first
// SSLHandshake until it connects. The native context cannot: the engine's handshake never reaches
// it, so it says kSSLIdle until the connection is up.
//
// The pause for server authentication is where it matters. Rust's security-framework, under
// native-tls, asks for the state there, and on kSSLIdle returns errSecBadReq instead of fetching
// the peer trust. tools/statecontract.c measures the stock answers.
// The public state for each shadow state, or -1 to ask the native context. A new
// ShadowState without a case here produces a -Wswitch warning.
static int sh_session_state(ShadowState state) {
    switch (state) {
        case SH_STATE_HANDSHAKING: case SH_STATE_PEER_AUTH: return ST_Handshake;
        case SH_STATE_CONNECTED:                           return ST_Connected;
        case SH_STATE_NEW: case SH_STATE_FAILED:           return -1;
    }
    return -1;
}

static OSStatus my_SSLGetSessionState(SSLContextRef c, SSLSessionState *st) {
    if (!tf_on()) return o_SSLGetSessionState(c, st);
    Shadow *s = sh_get(c);
    int answer = s ? sh_session_state(s->state) : -1;
    OSStatus rv;
    if (answer >= 0) { if (st) *st = (SSLSessionState)answer; rv = noErr; }
    else rv = o_SSLGetSessionState(c, st);
    sh_release(s);
    return rv;
}

// Present the native context's compatibility answers, never the wire version.
// For example, Qt's TLS-1.2 minimum must not see the old hardcoded TLS-1.0 answer,
// and a TLS-1.0-only client must not see the TLS 1.3 OpenSSL actually negotiated.
static OSStatus my_SSLGetNegotiatedProtocolVersion(SSLContextRef c, SSLProtocol *p) {
    if (!tf_on()) return o_SSLGetNegotiatedProtocolVersion(c, p);
    Shadow *s = sh_get(c);
    OSStatus rv;
    if(s && s->pacCallbackActive){
        int version=s->pacWireProtocol?(int)s->pacWireProtocol:SSL_version(s->ssl);
        rv=p?noErr:errSecParam;
        if(p)*p=version==TLS1_VERSION?kTLSProtocol1:version==TLS1_1_VERSION?(SSLProtocol)7:(SSLProtocol)8;
    }
    else if (s && (s->state == SH_STATE_CONNECTED || s->state == SH_STATE_PEER_AUTH)) {
        rv = p ? s->reportedProtocolStatus : errSecParam;
        if (p) *p = s->reportedProtocol;
    }
    else rv = o_SSLGetNegotiatedProtocolVersion(c, p);
    sh_release(s);
    return rv;
}

static OSStatus my_SSLGetNegotiatedCipher(SSLContextRef c, SSLCipherSuite *cipher) {
    if (!tf_on()) return o_SSLGetNegotiatedCipher(c, cipher);
    Shadow *s = sh_get(c);
    OSStatus rv;
    if(s && s->pacCallbackActive){
        const SSL_CIPHER *suite=SSL_get_pending_cipher(s->ssl);
        if(!suite)suite=SSL_get_current_cipher(s->ssl);
        rv=!cipher?errSecParam:(!suite && !s->pacWireCipher)?errSecBadReq:noErr;
        if(cipher && rv==noErr)*cipher=s->pacWireCipher?s->pacWireCipher:(SSLCipherSuite)SSL_CIPHER_get_protocol_id(suite);
    }
    else if (s && (s->state == SH_STATE_CONNECTED || s->state == SH_STATE_PEER_AUTH)) {
        rv = cipher ? s->reportedCipherStatus : errSecParam;
        if (cipher) *cipher = s->reportedCipher;
    }
    else rv = o_SSLGetNegotiatedCipher(c, cipher);
    sh_release(s);
    return rv;
}

// How much data can be had without waiting on the socket. CFNetwork drives its event loop off
// this: a zero answer means "nothing here, wait for the socket to become readable".
//
// SSL_pending() alone is the wrong answer, because it counts only decrypted application data.
// Bytes already pulled off the socket into OpenSSL's record buffer -- a partial record, or a
// record not yet processed -- are invisible to it. Reporting zero for those parks CFNetwork on
// a socket that has already been drained, so no readability event can ever arrive and the
// connection sits idle until CFNetwork times it out and reconnects. SSL_has_pending() reports
// buffered bytes of either kind, which is what this question is actually asking.
static OSStatus my_SSLGetBufferedReadSize(SSLContextRef c, size_t *sz) {
    if (!tf_on()) return o_SSLGetBufferedReadSize(c, sz);
    Shadow *s = sh_get(c);
    OSStatus rv;
    if (s && s->state == SH_STATE_CONNECTED) {
        size_t n = (size_t)SSL_pending(s->ssl);
        if (n == 0 && SSL_has_pending(s->ssl)) n = 1;   // buffered, just not decrypted yet
        if (s->eapPlainActive) n = s->eapPlainLength - s->eapPlainOffset;
        if (sz) *sz = n;
        rv = noErr;
    }
    else rv = o_SSLGetBufferedReadSize(c, sz);
    sh_release(s);
    return rv;
}

static OSStatus my_SSLCopyPeerTrust(SSLContextRef c, SecTrustRef *trust) {
    if (!tf_on()) return o_SSLCopyPeerTrust(c, trust);
    Shadow *s = sh_get(c);
    OSStatus rv;
    if (!s || (s->state != SH_STATE_CONNECTED && s->state != SH_STATE_PEER_AUTH) || !trust) rv = o_SSLCopyPeerTrust(c, trust);
    else if (sh_build_trust(s, trust)) rv = noErr;
    else { *trust = NULL; rv = errSSLXCertChainInvalid; }
    sh_release(s);
    return rv;
}

static OSStatus my_SSLCopyPeerCertificates(SSLContextRef c, CFArrayRef *certs) {
    if (!tf_on()) return o_SSLCopyPeerCertificates(c, certs);
    Shadow *s = sh_get(c);
    OSStatus rv;
    if (!s || (s->state != SH_STATE_CONNECTED && s->state != SH_STATE_PEER_AUTH) || !certs) rv = o_SSLCopyPeerCertificates(c, certs);
    else {
        *certs = sh_cert_array(s);
        rv = *certs ? noErr : errSSLXCertChainInvalid;
    }
    sh_release(s);
    return rv;
}

static OSStatus my_SSLSetCertificate(SSLContextRef c, CFArrayRef certRefs) {
    if (!tf_on() || ensure_ready() != 1) return o_SSLSetCertificate(c, certRefs);
    Shadow *s = sh_create(c);
    if (s) {
        // disable-mtls hands client-certificate connections back to the system stack:
        // SSLSetCertificate is forwarded below either way, so the system stack still holds
        // the identity and my_SSLHandshake defers the whole handshake to it. General escape
        // hatch for a client-certificate service this engine cannot carry -- one needing
        // TLS 1.3, or a key the Keychain will not sign for.
        // On a server context this is the server's own identity, which the system stack holds
        // and uses; nothing here needs it.
        if (!s->serverSide || server_tls_enabled()) {
            if (!s->serverSide && tf_flag("disable-mtls")) s->clientBypass = 1;
            else capture_identity(s, certRefs);
        }
        if (s->inited && s->state != SH_STATE_FAILED) { SSL_free(s->ssl); s->ssl = NULL; s->inited = 0; s->state = SH_STATE_NEW;
             sh_reset_write(s);
             if (s->trust) { CFRelease(s->trust); s->trust = NULL; } }   // new handshake -> new chain
        sh_release(s);
    }
    return o_SSLSetCertificate(c, certRefs);
}

// One row per hooked entry point. The original slot is filled by provider-scoped
// dlsym at the first hook call, before the hook uses its original.
//
// A row carrying an `absent` stand-in is one whose entry point is not on every system in the
// 10.6-10.9 range: SSLCreateContext arrived in 10.8. Where the symbol is missing that row alone
// is inert, rather than the whole engine going quiet for want of it. Every other row is
// required, and its absence disables the engine -- see origs_ready.
//
// Stands in for an entry point that could not be resolved, so an original slot is never
// NULL and no hook can dereference one. Declared without parameters and called through a
// pointer that has them, which is safe in the same way -- and for the same reason -- as the
// six-parameter pass-throughs in aquatransport_rewrite.c: the callee simply does not read
// what it was passed. Unreachable either way: a hook whose own entry point is missing has no
// call sites to be rebound, and the rest run only once Secure Transport is loaded, by which
// point every one of them resolves.
static OSStatus     st_unavailable(void)     { return ST_Internal; }
static SSLContextRef st_ctx_unavailable(void) { return NULL; }

static const struct {
    const char *name;
    void       *repl;
    void      **orig;
    void       *absent;
} kHooks[] = {
    { "SSLCreateContext",                (void *)my_SSLCreateContext,                (void **)&o_SSLCreateContext, (void *)st_ctx_unavailable },
    { "SSLNewContext",                   (void *)my_SSLNewContext,                   (void **)&o_SSLNewContext,    (void *)st_unavailable },
    { "SSLSetIOFuncs",                   (void *)my_SSLSetIOFuncs,                   (void **)&o_SSLSetIOFuncs },
    { "SSLSetConnection",                (void *)my_SSLSetConnection,                (void **)&o_SSLSetConnection },
    { "SSLSetPeerDomainName",            (void *)my_SSLSetPeerDomainName,            (void **)&o_SSLSetPeerDomainName },
    { "SSLSetPeerID",                    (void *)my_SSLSetPeerID,                    (void **)&o_SSLSetPeerID },
    { "SSLSetSessionOption",             (void *)my_SSLSetSessionOption,             (void **)&o_SSLSetSessionOption },
    { "SSLSetClientSideAuthenticate", (void *)my_SSLSetClientSideAuthenticate, (void **)&o_SSLSetClientSideAuthenticate },
    { "SSLSetEnableCertVerify",          (void *)my_SSLSetEnableCertVerify,          (void **)&o_SSLSetEnableCertVerify },
    { "SSLHandshake",                    (void *)my_SSLHandshake,                    (void **)&o_SSLHandshake },
    { "SSLRead",                         (void *)my_SSLRead,                         (void **)&o_SSLRead },
    { "SSLWrite",                        (void *)my_SSLWrite,                        (void **)&o_SSLWrite },
    { "SSLClose",                        (void *)my_SSLClose,                        (void **)&o_SSLClose },
    { "SSLDisposeContext",               (void *)my_SSLDisposeContext,               (void **)&o_SSLDisposeContext },
    { "SSLGetSessionState",              (void *)my_SSLGetSessionState,              (void **)&o_SSLGetSessionState },
    { "SSLGetNegotiatedProtocolVersion", (void *)my_SSLGetNegotiatedProtocolVersion, (void **)&o_SSLGetNegotiatedProtocolVersion },
    { "SSLGetNegotiatedCipher",          (void *)my_SSLGetNegotiatedCipher,          (void **)&o_SSLGetNegotiatedCipher },
    { "SSLGetBufferedReadSize",          (void *)my_SSLGetBufferedReadSize,          (void **)&o_SSLGetBufferedReadSize },
    { "SSLCopyPeerTrust",                (void *)my_SSLCopyPeerTrust,                (void **)&o_SSLCopyPeerTrust },
    { "SSLCopyPeerCertificates",         (void *)my_SSLCopyPeerCertificates,         (void **)&o_SSLCopyPeerCertificates },
    { "SSLSetCertificate",               (void *)my_SSLSetCertificate,               (void **)&o_SSLSetCertificate },
    { "SSLInternalMasterSecret", (void *)my_SSLInternalMasterSecret, (void **)&o_SSLInternalMasterSecret, (void *)st_unavailable },
    { "SSLInternalClientRandom", (void *)my_SSLInternalClientRandom, (void **)&o_SSLInternalClientRandom, (void *)st_unavailable },
    { "SSLInternalServerRandom", (void *)my_SSLInternalServerRandom, (void **)&o_SSLInternalServerRandom, (void *)st_unavailable },
    { "SSLInternal_PRF", (void *)my_SSLInternal_PRF, (void **)&o_SSLInternal_PRF, (void *)st_unavailable },
    { "SSLGetResumableSessionInfo", (void *)my_SSLGetResumableSessionInfo, (void **)&o_SSLGetResumableSessionInfo, (void *)st_unavailable },
    { "SSLGetCipherSizes", (void *)my_SSLGetCipherSizes, (void **)&o_SSLGetCipherSizes, (void *)st_unavailable },
    { "SSLSetSessionCacheTimeout", (void *)my_SSLSetSessionCacheTimeout, (void **)&o_SSLSetSessionCacheTimeout, (void *)st_unavailable },
    { "SecTrustEvaluate", (void *)eap_trust_evaluate, (void **)&o_SecTrustEvaluateEAP, (void *)st_unavailable },
    { "SSLInternalSetMasterSecretFunction", (void *)my_SSLInternalSetMasterSecretFunction, (void **)&o_SSLInternalSetMasterSecretFunction, (void *)st_unavailable },
    { "SSLInternalSetSessionTicket", (void *)my_SSLInternalSetSessionTicket, (void **)&o_SSLInternalSetSessionTicket, (void *)st_unavailable },
};
#define NHOOKS (sizeof kHooks / sizeof kHooks[0])

// One row per CF class whose destructor is hooked. A destructor is not an entry point anyone
// calls by name, so fishhook cannot reach it -- see aquatransport_cfhook.h -- but a row reads
// like one of kHooks: named by what dlsym resolves, with its replacement and original slot.
//
// A row is named by its class's type-ID function, so a class that does not exist on this
// system leaves its row inert, as an `absent` row in kHooks does. SSLContextGetTypeID arrived
// in 10.8 along with the CF type; before that, SSLDisposeContext is the only end, and is hooked.
static const struct cf_rebinding kFinalizers[] = {
    { "SSLContextGetTypeID", "SSLContext", (void *)my_SSLContextFinalize, (void **)&o_SSLContextFinalize, tf_security_providers },
};
#define NFINALIZERS (sizeof kFinalizers / sizeof kFinalizers[0])

// Resolving the originals is deferred to the first hook call rather than done here, because
// Secure Transport need not be loaded yet when this runs -- see the note on gating in the
// header. By the time any of these hooks is entered, the process is calling Secure Transport,
// so the whole framework is loaded and every one of these resolves.
//
// Only Security's exports are searched. NOLOAD preserves deferred loading; FIRST
// excludes unrelated dependencies even if they export a matching name.
static pthread_once_t g_origs_once = PTHREAD_ONCE_INIT;
static int g_origs_ok = 0;

static void resolve_origs(void) {
    native_protocol_min = (OSStatus (*)(SSLContextRef, SSLProtocol *))
        fishhook_resolve(tf_security_providers, "SSLGetProtocolVersionMin");
    native_protocol_max = (OSStatus (*)(SSLContextRef, SSLProtocol *))
        fishhook_resolve(tf_security_providers, "SSLGetProtocolVersionMax");
    int ok = 1;
    for (size_t i = 0; i < NHOOKS; i++) {
        void *real = fishhook_resolve(tf_security_providers, kHooks[i].name);
        if (!real) {
            if (kHooks[i].absent) {
                tf_log("%s absent on this system; its hook is inert", kHooks[i].name);
                *(kHooks[i].orig) = kHooks[i].absent;
                continue;
            }
            tf_log("could not resolve %s", kHooks[i].name);
            *(kHooks[i].orig) = (void *)st_unavailable;
            ok = 0;
            continue;
        }
        *(kHooks[i].orig) = real;
    }
    g_origs_ok = ok;
    tf_log(ok ? "Secure Transport resolved" : "Secure Transport incomplete; the engine stays off");
    // Here, with the originals, rather than in install_hooks: a destructor is reached
    // through its class, which exists only once Secure Transport is loaded. This is the first
    // point at which it is known to be, and it comes before any context this library sees.
    rebind_cf_finalizers(kFinalizers, NFINALIZERS);
}

// True once the original entry points are available. A hook may run its own logic only when
// this succeeds; otherwise it has no way to call through.
static int origs_ready(void) {
    pthread_once(&g_origs_once, resolve_origs);
    return g_origs_ok;
}

static void install_hooks(int tls_only) {
    struct rebinding ssl[NHOOKS];

    for (size_t i = 0; i < NHOOKS; i++) {
        ssl[i].name        = kHooks[i].name;
        ssl[i].replacement = kHooks[i].repl;
        ssl[i].replaced    = NULL;   // see header comment: fishhook's value is not the function
        ssl[i].providers   = tf_security_providers;
    }

    struct tf_hook_group groups[] = { { ssl, NHOOKS }, {0}, {0}, {0}, {0}, {0}, {0}, {0} };
    if (!tls_only) {
        groups[1] = tf_airdrop_hooks();
        groups[2] = tf_maps_hooks();
        groups[3] = tf_rewrite_hooks();
        groups[4] = tf_trust_hooks();
        groups[5] = eap_dispatch_hooks();
        groups[6] = tf_eap_client_hooks();
        groups[7] = tf_lookup_hooks();
    }
    size_t count = 0;
    for (size_t i = 0; i < sizeof groups / sizeof groups[0]; i++) count += groups[i].count;
    struct rebinding bindings[count];
    size_t offset = 0;
    // Fishhook searches the first match. Keep the former later-registration precedence.
    for (size_t i = sizeof groups / sizeof groups[0]; i-- > 0;) {
        if (!groups[i].count) continue;
        memcpy(bindings + offset, groups[i].bindings, groups[i].count * sizeof bindings[0]);
        offset += groups[i].count;
    }

    // Matching name + import ordinal needs no symbol resolution: unrelated SSLRead
    // imports are left alone. fishhook also arms a dyld add-image callback, so a
    // framework that arrives later -- including Security.framework itself -- gets rebound the
    // moment it is loaded. That is what makes installing unconditionally here correct, and it
    // is an event, not a wait: nothing anywhere has to predict when Security will show up.
    // One registration scans existing images once and retains all groups for late loads.
    if (rebind_symbols(bindings, count)) {
        tf_log("could not register hooks");
        return;
    }
    if (!tls_only) {
        tf_airdrop_install();
        tf_maps_install();
        tf_safari_install();
    }
}

__attribute__((constructor))
static void aquatransport_init(void) {
    // Denied processes get nothing installed, not even a gate.
    if (!process_eligible()) {
        // Worth a line even though nothing follows it: an exclusion that silently fails to
        // apply and one that applies but does not help look identical from outside.
        if (tf_debug()) tf_log("not installed in %s: excluded", getprogname() ? getprogname() : "?");
        return;
    }
    // Unconditionally, and deliberately not behind tf_on(): tf_on() reports false until Secure
    // Transport is loaded, so gating installation on it would mean never installing in a
    // process that loads Security later. Rebinding a symbol no loaded image imports is a
    // no-op, and fishhook rebinds the call sites when the framework does arrive.
    install_hooks(trust_service());
}
