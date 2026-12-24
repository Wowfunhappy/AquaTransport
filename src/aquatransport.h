#ifndef AQUATRANSPORT_H
#define AQUATRANSPORT_H

#include <Security/SecureTransport.h>
#include <Security/Security.h>
#include <CoreFoundation/CoreFoundation.h>
#include <openssl/ssl.h>

// Secure Transport result codes
#ifndef errSSLWouldBlock
#define errSSLWouldBlock  -9803
#endif
#define ST_ClosedGraceful -9805
#define ST_ClosedAbort    -9806
#define ST_PeerAuth       -9841
#define ST_Internal       -9838
#define ST_Handshake       1
#define ST_Connected       2
#define ST_TLS12           8

// Security.framework on OS X exports SecKeyRawSign -- verified present on both 10.6.8 and
// 10.9.5, in both slices -- but declares it only in the iOS headers, so declare it here for
// the mtls signing path.
extern OSStatus SecKeyRawSign(SecKeyRef key, SecPadding padding,
                              const uint8_t *dataToSign, size_t dataToSignLen,
                              uint8_t *sig, size_t *sigLen);

// Same story for SecKeyDecrypt, which is how the PSS path reaches a bare private-key
// operation -- see rsa_seckey_priv_enc. SecKeyRawSign cannot do it: its kSecPaddingNone
// still applies PKCS#1 v1.5 padding on OS X ("None" means no DigestInfo, not no padding),
// measured as an input cap of blocksize-11 on 10.9.5 -- tools/pssprobe.c reproduces it.
extern OSStatus SecKeyDecrypt(SecKeyRef key, SecPadding padding,
                              const uint8_t *cipherText, size_t cipherTextLen,
                              uint8_t *plainText, size_t *plainTextLen);

// Shadow session states, separate from Secure Transport's public SSLSessionState.
// NEW is zero because sh_create allocates the shadow with calloc.
typedef enum {
    SH_STATE_FAILED = -1,        // subsequent calls fall back to the native context
    SH_STATE_NEW = 0,
    SH_STATE_HANDSHAKING = 1,
    SH_STATE_CONNECTED = 2,
    SH_STATE_PEER_AUTH = 3       // waiting for the application's trust decision
} ShadowState;

typedef struct AQEAPStatus {
    unsigned char certificate[32];
    unsigned char *response;
    size_t responseLength;
    struct AQEAPStatus *next;
} AQEAPStatus;

typedef struct {
    SSLContextRef    ctx;
    SSLReadFunc      rf;
    SSLWriteFunc     wf;
    SSLConnectionRef conn;
    char             host[256];
    int              invalidPeerName;
    // The caller's SSLSetPeerID blob: opaque bytes that identify the endpoint, and the key
    // the session cache runs on. See the cache comment in aquatransport_engine.c. A peer id
    // longer than the buffer is recorded as absent (peerIDLen 0), which costs that connection
    // resumption and nothing else; CFNetwork's is 36 bytes.
    unsigned char    peerID[256];
    size_t           peerIDLen;
    int              inited;
    ShadowState      state;
    // Native-context compatibility answers, frozen at handshake start. These never
    // configure OpenSSL; its wire protocol/ciphers remain independent.
    SSLProtocol      reportedProtocol;
    SSLCipherSuite   reportedCipher;
    OSStatus         reportedProtocolStatus;
    OSStatus         reportedCipherStatus;
    int              breakAuth;
    // SSLSetEnableCertVerify(false): the caller has taken the certificate check on itself --
    // what curl's -k does on this platform. Secure Transport then completes the handshake
    // whatever the chain says, and leaves the caller to fetch it with SSLCopyPeerTrust.
    int              noCertVerify;
    int              approved;
    int              clientBypass;
    // Apple's legacy EAP framing/key schedule predates EAP-TLS 1.3 (RFC 9190).
    // Identify its memory-I/O contexts, not the process: other TLS stays 1.3.
    int              eapTLS;
    unsigned         eapMethod;
    int              eapNested, eapClientCertificateSent;
    const void      *eapOwner;
    unsigned         eapReadEpoch;
    unsigned char    eapScope[32];
    int              eapScopeValid;
    int              eapMinimum, eapMaximum, eapConfigurationInvalid, eapSecurity192, eapSuiteB128;
    int              eapKeyBridgeFailed;
    unsigned char   *eapPlain;
    size_t           eapPlainLength, eapPlainOffset;
    int              eapPlainActive, eapPeerClosed, eapSyntheticInput;
    int              eapApplicationWritten;
    int              eapAppRecordSeen;
    int              eapProtectedSuccess;
    int              eapAuthenticated;
    int              eapAnonymous;
    unsigned         peapVersion, peapInnerType;
    int              peapISKReady, peapBindingUsed, peapBindingPending;
    int              peapSuppressNativeWrite;
    unsigned char    peapISK[32], peapBindingResponse[60], peapKeys[128];
    unsigned char    fastSIMCK[40], fastNativeSIMCK[40], fastCMK[20], fastNativeCMK[20];
    unsigned char    fastISK[32], fastIMSK[32], fastKeys[128];
    unsigned char    innerMSK[64], innerEMSK[64];
    size_t           innerMSKLength, innerEMSKLength;
    unsigned         fastInnerType;
    int              fastSeedReady, fastISKReady, fastBindingPending, fastBindingUsed;
    int              fastCustomInner, fastCustomSchedule, fastSuppressPayload;
    unsigned char   *fastHeld;       // FAST message waiting for the native parser, see eap_fast_hold_binding
    size_t           fastHeldLength;
    int              fastNoInner;     // the bound tunnel ran only the placeholder
    AQEAPStatus     *eapStatus;
    unsigned char    sessionKey[32];
    size_t           sessionKeyLen;
    SSL_SESSION     *pendingSession;
    uint32_t         sessionTimeout;
    void           (*pacMaster)(SSLContextRef, const void *, void *, size_t *);
    const void      *pacArgument;
    unsigned char   *pacTicket;
    size_t           pacTicketLen;
    int              pacCallbackActive;
    unsigned         pacWireProtocol;
    SSLCipherSuite   pacWireCipher;
    // Server support is enabled separately from the existing client path.
    int              serverSide;
    int              serverAuth;
    int              serverBypass;
    X509            *clientX509;
    STACK_OF(X509)  *clientChain;
    SecKeyRef        clientKey;
    unsigned         lastUse;
    int              refcount;
    SSL             *ssl;
    // Evaluated peer trust for this connection, built once. CFNetwork asks for it on every
    // request, so it is built per connection rather than per request. See sh_build_trust.
    SecTrustRef      trust;
    // Set once the caller's write callback has reported would-block, and cleared each time
    // the caller re-enters us. See bio_bwrite: the callback must be asked at most once per
    // entry, the way Secure Transport asks it.
    int              wblocked;
    // Plaintext accepted from the caller that the socket has not taken yet -- Secure
    // Transport's write queue. See sh_flush_write.
    unsigned char   *wpend;
    size_t           wpendLen;
} Shadow;

// Nestable, thread-local guard for our own trust operations. Trust-policy hooks
// leave these evaluations alone; TLS transport remains available to connections
// opened during evaluation. pthread_specific rather than __thread because native
// thread-local storage needs a 10.7+ deployment target.
void       tf_guard_enter(void);
void       tf_guard_leave(void);
int        tf_reentrant(void);

int        ensure_ready(void);
Shadow    *sh_get(SSLContextRef c);
Shadow    *sh_create(SSLContextRef c);
void       sh_release(Shadow *s);
void       sh_free(SSLContextRef c);
int        ossl_init(Shadow *s);
void       sh_eap_session_commit(Shadow *s);
void       sh_eap_session_forget(Shadow *s);
// An OpenSSL error raised when the keychain does not sign with the key of an identity.
#define TF_KEY_REFUSED 1
int        sh_eap_collect(Shadow *s);
int        sh_eap_read(Shadow *s, void *data, size_t length, int *error);
void       sh_eap_plain_clear(Shadow *s);
void       capture_identity(Shadow *s, CFArrayRef certRefs);
int        sh_build_trust(Shadow *s, SecTrustRef *trust);
CFArrayRef sh_cert_array(Shadow *s);
void       sh_unblock_write(Shadow *s);
void       sh_reset_write(Shadow *s);
int        sh_flush_write(Shadow *s);
int        sh_hold_write(Shadow *s, const void *data, size_t len);

// The largest run of a caller's buffer handed to one SSL_read or SSL_write, whose lengths are
// ints where SSLRead's and SSLWrite's dataLength is a size_t. Anything longer is transferred
// in several runs, so a caller may pass a buffer of any size -- as it may to Secure Transport,
// which fragments internally and documents no limit. Bounds the write queue too: a blocked run
// adds at most this much to it.
#define IO_RUN_MAX      ((size_t)65536)

int ossl_eap_security_policy(Shadow *s);
int ossl_eap_suiteb_trust_policy(CFArrayRef chain);
int ossl_eap_certificate_policy(const unsigned char *der,size_t length,int *type);

#endif
