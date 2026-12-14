#include "aquatransport.h"
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/bio.h>
#include <openssl/rsa.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/bn.h>
#include <openssl/sha.h>
#include <openssl/err.h>
#include <pthread.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <dlfcn.h>
#include <sys/time.h>
#include <time.h>

extern void tf_log(const char *fmt, ...);
extern int  tf_debug(void);
extern int  tf_flag(const char *name);

// CoreFoundation and Security are linked lazily, so this library can be loaded into a process
// that has not initialised them -- which is what lets it be loaded into any process at any
// time, with no gate (see build-macos.sh and the header of aquatransport_hooks_mac.c). A
// *data* reference would defeat that: the linker refuses outright with "illegal data
// reference to _kCFTypeArrayCallBacks in lazy loaded dylib". So the one callbacks struct we
// need is looked up by name instead of referenced directly.
//
// Only ever reached from inside a hook, which means from a process that is already using
// CoreFoundation, so the lookup always succeeds there. The racing initialisation is benign:
// both threads resolve the same address.
static double tf_now_ms(void);

static const CFArrayCallBacks *cf_type_array_cb(void) {
    static const CFArrayCallBacks *cb = NULL;
    if (!cb) cb = (const CFArrayCallBacks *)dlsym(RTLD_DEFAULT, "kCFTypeArrayCallBacks");
    return cb;
}

#define MAXSH 256
static Shadow *gTab[MAXSH];
static unsigned gClock = 0;
static pthread_mutex_t gLock = PTHREAD_MUTEX_INITIALIZER;

static SSL_CTX *gCtx = NULL;          // shared client context
static BIO_METHOD *gBioMeth = NULL;   // custom BIO bridged to CFNetwork's IO funcs
static RSA_METHOD *gRsaMeth = NULL;   // custom RSA method: private op to SecKeyRawSign (mtls)
static int gRsaExIdx = -1;
static EC_KEY_METHOD *gEcMeth = NULL;
static int gEcExIdx = -1;
static int gSslExIdx = -1;

static pthread_key_t gGuardKey;
static pthread_once_t gGuardOnce = PTHREAD_ONCE_INIT;
static void guard_init(void) { pthread_key_create(&gGuardKey, NULL); }

void tf_guard_enter(void) {
    pthread_once(&gGuardOnce, guard_init);
    uintptr_t depth = (uintptr_t)pthread_getspecific(gGuardKey);
    pthread_setspecific(gGuardKey, (void *)(depth + 1));
}
void tf_guard_leave(void) {
    pthread_once(&gGuardOnce, guard_init);
    uintptr_t depth = (uintptr_t)pthread_getspecific(gGuardKey);
    if (depth) pthread_setspecific(gGuardKey, (void *)(depth - 1));
}
int tf_reentrant(void) {
    pthread_once(&gGuardOnce, guard_init);
    return pthread_getspecific(gGuardKey) != NULL;
}

// ---- client session cache --------------------------------------------------
//
// Secure Transport keeps a session cache, so the engine keeps one too: without it every
// connection pays a full handshake where the stock stack resumes, costing an extra round trip
// against a TLS 1.2 server plus the certificate chain and its signature checks. A browser
// opens a lot of connections to the same host, so this is the difference that matters most.
//
// Keyed on the caller's SSLSetPeerID blob, which is what Secure Transport keys its own cache
// on: "data, opaque to this library, which is sufficient to uniquely identify the peer of the
// current session. An example would be IP address and port" (SecureTransport.h). CFNetwork
// passes "{<address>:<port>}<hostname>", so the key separates two servers reached at the same
// hostname on different ports -- a hostname alone does not, and offering one server's session
// to the other risks resuming onto a configuration this connection never validated.
//
// A connection whose caller set no peer id is neither cached nor resumed, because the same
// header calls SSLSetPeerID "mandatory if this session is to be resumable": with nothing to
// identify the endpoint there is no key that can be trusted to name it.
//
// Connections carrying a client certificate are deliberately never cached or resumed: the
// cache key does not include the identity, so a resumed session could otherwise carry an
// identity the caller did not choose for this connection. mTLS connections are rare and a
// full handshake for them costs nothing anyone will notice.
//
// Resumption skips the certificate message, so verify_chain does not run on a resumed
// connection. That is correct and is what every TLS client does -- a session only enters this
// cache after a handshake that already verified -- and it does not weaken the app-verified
// path either: the chain lives on in the SSL_SESSION, so SSLCopyPeerTrust still hands
// CFNetwork the same certificates to evaluate, on a resumed connection as on a fresh one.
#define MAXSESS 32
typedef struct { unsigned char key[256]; size_t keyLen; SSL_SESSION *sess; unsigned lastUse; int eap; } SessEnt;
static SessEnt gSess[MAXSESS];
static unsigned gSessClock = 0;
static pthread_mutex_t gSessLock = PTHREAD_MUTEX_INITIALIZER;

// The peer id is arbitrary bytes rather than a string, so the whole blob and its length have
// to match -- a prefix of another caller's id is a different endpoint.
static int key_eq(const SessEnt *e, const unsigned char *key, size_t keyLen,int eap) {
    return e->eap==eap && e->keyLen == keyLen && !memcmp(e->key, key, keyLen);
}

static SSL_SESSION *sess_get(const unsigned char *key, size_t keyLen,int eap) {
    if (!key || !keyLen) return NULL;
    SSL_SESSION *r = NULL;
    pthread_mutex_lock(&gSessLock);
    for (int i = 0; i < MAXSESS; i++) {
        if (gSess[i].sess && key_eq(&gSess[i], key, keyLen,eap) && (!eap ||
            SSL_SESSION_get_time(gSess[i].sess) + SSL_SESSION_get_timeout(gSess[i].sess) > time(NULL))) {
            gSess[i].lastUse = ++gSessClock;
            // A resumed EAP transport also ends without TLS close_notify.
            // Never lend out the cache's mutable session object itself.
            if(eap)r=SSL_SESSION_dup(gSess[i].sess);
            else{r=gSess[i].sess;SSL_SESSION_up_ref(r);}
            break;
        }
    }
    pthread_mutex_unlock(&gSessLock);
    return r;
}

// Takes ownership of sess (the new_session_cb reference).
static void sess_put(const unsigned char *key, size_t keyLen, SSL_SESSION *sess,int eap) {
    if (!key || !keyLen || keyLen > sizeof gSess[0].key || !sess) { if (sess) SSL_SESSION_free(sess); return; }
    SSL_SESSION *drop = NULL;
    pthread_mutex_lock(&gSessLock);
    int slot = -1;
    for (int i = 0; i < MAXSESS; i++) {
        if (gSess[i].sess && key_eq(&gSess[i], key, keyLen,eap)) { slot = i; break; }
        if (!gSess[i].sess && slot < 0) slot = i;
    }
    if (slot < 0) {                                  // full: evict least recently used
        slot = 0;
        for (int i = 1; i < MAXSESS; i++) if (gSess[i].lastUse < gSess[slot].lastUse) slot = i;
    }
    drop = gSess[slot].sess;                         // replaced or evicted, freed below
    memcpy(gSess[slot].key, key, keyLen);
    gSess[slot].keyLen = keyLen;
    gSess[slot].eap=eap;
    gSess[slot].sess = sess;
    gSess[slot].lastUse = ++gSessClock;
    pthread_mutex_unlock(&gSessLock);
    if (drop) SSL_SESSION_free(drop);
}

// Returning 1 keeps the reference OpenSSL handed us; returning 0 lets it free the session.
// For TLS 1.3 this fires when the server's NewSessionTicket arrives, which is after the
// handshake -- during an SSL_read -- so it must not assume it is running inside a handshake.
static int new_session_cb(SSL *ssl, SSL_SESSION *sess) {
    Shadow *s = (Shadow *)SSL_get_ex_data(ssl, gSslExIdx);
    if (!s) return 0;
    if (s->eapTLS) {
        if (!s->sessionKeyLen || s->pacMaster || s->eapAnonymous) return 0;
        if (s->pendingSession) SSL_SESSION_free(s->pendingSession);
        s->pendingSession = sess;
        sh_eap_session_commit(s);
        return 1;
    }
    if (!s->peerIDLen || s->clientX509) return 0;
    if (tf_debug()) tf_log("session cached  host=%s", s->host);
    sess_put(s->peerID, s->peerIDLen, sess,0);
    return 1;
}

void sh_eap_session_forget(Shadow *s) {
    if (!s->ssl || !s->sessionKeyLen || !SSL_session_reused(s->ssl)) return;
    SSL_SESSION *drop = NULL;
    pthread_mutex_lock(&gSessLock);
    for (int i = 0; i < MAXSESS; i++)
        if (gSess[i].sess && key_eq(&gSess[i], s->sessionKey, s->sessionKeyLen, 1)) { drop = gSess[i].sess; gSess[i].sess = NULL; break; }
    pthread_mutex_unlock(&gSessLock);
    if (drop) SSL_SESSION_free(drop);
}

void sh_eap_session_commit(Shadow *s) {
    if (!s || !s->eapAuthenticated || !s->pendingSession || !s->sessionKeyLen ||
        s->state != SH_STATE_CONNECTED || (s->breakAuth && !s->approved)) return;
    SSL_SESSION *session = s->pendingSession;
    s->pendingSession = NULL;
    // Successful EAP ends at the EAP layer, without TLS close_notify. Keep a
    // snapshot so freeing that transport cannot invalidate the cached ticket.
    SSL_SESSION *snapshot = SSL_SESSION_dup(session);
    SSL_SESSION_free(session);
    if (!snapshot) return;
    session = snapshot;
    long timeout = s->sessionTimeout ? (long)s->sessionTimeout : 43200;
    if (timeout < SSL_SESSION_get_timeout(session)) SSL_SESSION_set_timeout(session, timeout);
    sess_put(s->sessionKey, s->sessionKeyLen, session,1);
}

static int eap_cache_key(Shadow *s) {
    // RFC 9930 forbids resuming an inner TLS method. Resume the authenticated
    // outer tunnel instead; each explicitly requested inner method runs fresh.
    if (!s->eapScopeValid || !s->peerIDLen || s->pacMaster || s->eapAnonymous || s->eapNested) return 0;
    SHA256_CTX digest;
    SHA256_Init(&digest);
    SHA256_Update(&digest, "AquaTransport EAP session", 25);
    SHA256_Update(&digest, s->eapScope, sizeof s->eapScope);
    SHA256_Update(&digest, &s->peerIDLen, sizeof s->peerIDLen);
    SHA256_Update(&digest, s->peerID, s->peerIDLen);
    unsigned char identity[32] = {0}; unsigned length = 0;
    if (s->clientX509 && (!X509_digest(s->clientX509, EVP_sha256(), identity, &length) || length != 32)) return 0;
    SHA256_Update(&digest, identity, sizeof identity);
    SHA256_Final(s->sessionKey, &digest);
    s->sessionKeyLen = sizeof s->sessionKey;
    return 1;
}

// ---- verified-chain cache --------------------------------------------------
//
// SecTrustEvaluate on this OS re-runs the whole evaluation on every call -- Security caches
// nothing, not even a repeat call on the same object -- and on the ECDSA chains most of the
// modern web now serves, one run is 200-700ms of CryptKit bignum arithmetic on 10.9-era
// hardware. (RSA-2048 chains cost 10-30ms; the split is per signature algorithm, measured
// with tools/trustbench.c.) That cost is the platform's, and the stock stack pays it too.
//
// What this cache removes is paying it *again* for a chain already verified. Keyed on the
// peer name and a SHA-256 over the chain's DER, with a short TTL, it covers the parallel
// connections a browser opens to one host and the reconnections that follow pool expiry.
//
// Only successes are cached. A chain that fails is re-examined at full price every time, so
// nothing an attacker presents is ever answered from here; the TTL bounds how long a
// newly-expired or newly-revoked certificate could ride a cached success, which is the same
// order of exposure a resumed TLS session already carries.
#define MAXCHOK 32
#define CHAIN_OK_TTL 600
typedef struct { unsigned char dg[SHA256_DIGEST_LENGTH]; time_t when; unsigned lastUse; int used; } ChainOkEnt;
static ChainOkEnt gChainOk[MAXCHOK];
static unsigned gChainOkClock = 0;
static pthread_mutex_t gChainOkLock = PTHREAD_MUTEX_INITIALIZER;

// Digest of what the trust decision depends on: the peer name the handshake was bound to
// and every certificate the server sent, in order.
static int chain_ok_digest(STACK_OF(X509) *chain, const char *host, unsigned char *out) {
    if (!chain || sk_X509_num(chain) < 1) return 0;
    SHA256_CTX c; SHA256_Init(&c);
    SHA256_Update(&c, host, strlen(host) + 1);
    for (int i = 0; i < sk_X509_num(chain); i++) {
        unsigned char *der = NULL; int dl = i2d_X509(sk_X509_value(chain, i), &der);
        if (dl <= 0 || !der) { if (der) OPENSSL_free(der); return 0; }
        SHA256_Update(&c, der, (size_t)dl);
        OPENSSL_free(der);
    }
    SHA256_Final(out, &c);
    return 1;
}

static int chain_ok_get(const unsigned char *dg) {
    time_t now = time(NULL);
    int hit = 0;
    pthread_mutex_lock(&gChainOkLock);
    for (int i = 0; i < MAXCHOK; i++) {
        if (gChainOk[i].used && !memcmp(gChainOk[i].dg, dg, SHA256_DIGEST_LENGTH)) {
            if (now - gChainOk[i].when <= CHAIN_OK_TTL) { gChainOk[i].lastUse = ++gChainOkClock; hit = 1; }
            else gChainOk[i].used = 0;               // expired: the next success re-fills it
            break;
        }
    }
    pthread_mutex_unlock(&gChainOkLock);
    return hit;
}

static void chain_ok_put(const unsigned char *dg) {
    pthread_mutex_lock(&gChainOkLock);
    int slot = -1;
    for (int i = 0; i < MAXCHOK; i++) {
        if (gChainOk[i].used && !memcmp(gChainOk[i].dg, dg, SHA256_DIGEST_LENGTH)) { slot = i; break; }
        if (!gChainOk[i].used && slot < 0) slot = i;
    }
    if (slot < 0) {
        slot = 0;
        for (int i = 1; i < MAXCHOK; i++) if (gChainOk[i].lastUse < gChainOk[slot].lastUse) slot = i;
    }
    memcpy(gChainOk[slot].dg, dg, SHA256_DIGEST_LENGTH);
    gChainOk[slot].when = time(NULL);
    gChainOk[slot].lastUse = ++gChainOkClock;
    gChainOk[slot].used = 1;
    pthread_mutex_unlock(&gChainOkLock);
}

static void sh_free_mem(Shadow *s) {
    if (!s) return;
    if (s->wpend) free(s->wpend);
    if (s->ssl) SSL_free(s->ssl);
    if (s->pendingSession) SSL_SESSION_free(s->pendingSession);
    sh_eap_plain_clear(s);
    while(s->eapStatus){AQEAPStatus*next=s->eapStatus->next;free(s->eapStatus->response);free(s->eapStatus);s->eapStatus=next;}
    if (s->pacTicket) { OPENSSL_cleanse(s->pacTicket, s->pacTicketLen); free(s->pacTicket); }
    if (s->clientX509) X509_free(s->clientX509);
    if (s->clientChain) sk_X509_pop_free(s->clientChain, X509_free);
    if (s->clientKey) CFRelease(s->clientKey);
    if (s->trust) CFRelease(s->trust);
    if(s->fastHeld){OPENSSL_cleanse(s->fastHeld,s->fastHeldLength);free(s->fastHeld);}
    OPENSSL_cleanse(s, sizeof *s);
    free(s);
}

void sh_eap_plain_clear(Shadow *s){
    if(s->eapPlain){OPENSSL_cleanse(s->eapPlain,s->eapPlainLength);free(s->eapPlain);}
    s->eapPlain=NULL;s->eapPlainLength=s->eapPlainOffset=0;s->eapPlainActive=0;
}
int sh_eap_collect(Shadow *s){
    if(s->eapPlainActive && s->eapPlainOffset<s->eapPlainLength)return 1;
    sh_eap_plain_clear(s);s->eapPlainActive=1;
    unsigned char bytes[16384];int ok=1;
    for(;;){
        ERR_clear_error();int n=SSL_read(s->ssl,bytes,sizeof bytes);
        if(n>0){
            if(s->eapMethod!=13 && SSL_session_reused(s->ssl) && !s->eapAppRecordSeen && n==1 && bytes[0]==0){
                s->eapAppRecordSeen=1;s->eapProtectedSuccess=1;continue;
            }
            s->eapAppRecordSeen=1;s->eapProtectedSuccess=0;
            if((size_t)n>128*1024-s->eapPlainLength){ok=0;break;}
            unsigned char*p=realloc(s->eapPlain,s->eapPlainLength+(size_t)n);
            if(!p){ok=0;break;}s->eapPlain=p;memcpy(p+s->eapPlainLength,bytes,(size_t)n);s->eapPlainLength+=(size_t)n;
            continue;
        }
        int error=SSL_get_error(s->ssl,n);
        if(error==SSL_ERROR_ZERO_RETURN){s->eapPeerClosed=1;break;}
        if(error!=SSL_ERROR_WANT_READ && error!=SSL_ERROR_WANT_WRITE){
            if(tf_debug()){unsigned long code;while((code=ERR_get_error())){char why[192];ERR_error_string_n(code,why,sizeof why);tf_log("EAP TLS control read failed: error=%d %s",error,why);}}
            ok=0;
        }
        break;
    }
    OPENSSL_cleanse(bytes,sizeof bytes);
    return !ok?-1:s->eapPlainLength?1:0;
}
int sh_eap_read(Shadow*s,void*data,size_t length,int*error){
    if(s->eapPlainActive){
        size_t n=s->eapPlainLength-s->eapPlainOffset;if(n>length)n=length;if(n>INT_MAX)n=INT_MAX;
        if(n){memcpy(data,s->eapPlain+s->eapPlainOffset,n);OPENSSL_cleanse(s->eapPlain+s->eapPlainOffset,n);s->eapPlainOffset+=n;*error=SSL_ERROR_NONE;return (int)n;}
        *error=SSL_ERROR_WANT_READ;return -1;
    }
    ERR_clear_error();int n=SSL_read(s->ssl,data,(int)(length>INT_MAX?INT_MAX:length));
    *error=n>0?SSL_ERROR_NONE:SSL_get_error(s->ssl,n);return n;
}
void sh_release(Shadow *s) {
    if (!s) return;
    int dead = 0;
    pthread_mutex_lock(&gLock);
    if (--s->refcount == 0) dead = 1;
    pthread_mutex_unlock(&gLock);
    if (dead) sh_free_mem(s);
}
Shadow *sh_get(SSLContextRef c) {
    if (ensure_ready() != 1) return NULL;
    Shadow *r = NULL;
    pthread_mutex_lock(&gLock);
    for (int i = 0; i < MAXSH; i++) if (gTab[i] && gTab[i]->ctx == c) { r = gTab[i]; r->lastUse = ++gClock; r->refcount++; break; }
    pthread_mutex_unlock(&gLock);
    return r;
}
Shadow *sh_create(SSLContextRef c) {
    Shadow *evicted = NULL; int freeEvicted = 0;
    const char *evictedHost = NULL; ShadowState evictedState = SH_STATE_NEW;
    pthread_mutex_lock(&gLock);
    Shadow *s = NULL;
    for (int i = 0; i < MAXSH; i++) if (gTab[i] && gTab[i]->ctx == c) { s = gTab[i]; s->lastUse = ++gClock; s->refcount++; break; }
    if (!s) {
        s = (Shadow *)calloc(1, sizeof(Shadow));
        if (s) {
            s->ctx = c; s->lastUse = ++gClock; s->refcount = 2;
            int slot = -1;
            for (int i = 0; i < MAXSH; i++) if (!gTab[i]) { slot = i; break; }
            if (slot < 0) {
                int lru = 0; for (int i = 1; i < MAXSH; i++) if (gTab[i]->lastUse < gTab[lru]->lastUse) lru = i;
                evicted = gTab[lru]; slot = lru;
                if (--evicted->refcount == 0) freeEvicted = 1;
                evictedHost = evicted->host; evictedState = evicted->state;
            }
            gTab[slot] = s;
        }
    }
    pthread_mutex_unlock(&gLock);
    if (evictedHost && tf_debug())
        tf_log("SHADOW TABLE FULL: evicted host=%s state=%d", evictedHost[0] ? evictedHost : "(none)", evictedState);
    if (freeEvicted) sh_free_mem(evicted);
    return s;
}
void sh_free(SSLContextRef c) {
    if (ensure_ready() != 1) return;
    Shadow *s = NULL; int dead = 0;
    pthread_mutex_lock(&gLock);
    for (int i = 0; i < MAXSH; i++) if (gTab[i] && gTab[i]->ctx == c) { s = gTab[i]; gTab[i] = NULL; if (--s->refcount == 0) dead = 1; break; }
    pthread_mutex_unlock(&gLock);
    if (dead) sh_free_mem(s);
}

// The caller's write callback is asked AT MOST ONCE per entry into the engine, which is what
// Secure Transport does (sslIoWrite makes exactly one ioCtx.write call and returns whatever it
// says). OpenSSL's record layer does not work that way: given a short write it loops, calling
// the BIO again immediately with the remainder.
//
// Asking again inside the same entry is not free. CFNetwork's callback reports a short write
// as errSSLWouldBlock having armed itself to be re-driven when the socket next becomes
// writable; called again before its run loop has had any chance to observe that, it makes no
// progress and the retries are pure cost against a socket that is known to be full.
//
// So a would-block latches, and every further write in the same entry answers "retry" without
// touching the callback. sh_unblock_write clears the latch at each entry, which is the point
// at which the caller has decided the socket is worth trying again.
static int bio_bwrite(BIO *b, const char *buf, int len) {
    Shadow *s = (Shadow *)BIO_get_data(b);
    BIO_clear_retry_flags(b);
    if (s->wblocked) { BIO_set_retry_write(b); return -1; }
    size_t n = (size_t)len;
    OSStatus os = s->wf(s->conn, buf, &n);
    if (os == errSSLWouldBlock) s->wblocked = 1;
    if (n > 0) return (int)n;
    if (os == errSSLWouldBlock || os == noErr) { BIO_set_retry_write(b); return -1; }
    return -1;
}

// Each entry from the caller means it has decided we are worth driving again -- for a write,
// because the socket became writable. Drop the latch so the callback is asked once more.
void sh_unblock_write(Shadow *s) { if (s) s->wblocked = 0; }

// Everything the write side knows is about one SSL object and one socket state, so a
// re-handshake invalidates all of it. Queued plaintext especially: written into the new
// connection it would be a stray fragment of the old request.
void sh_reset_write(Shadow *s) {
    if (!s) return;
    s->wblocked = 0;
    if (s->wpend) { free(s->wpend); s->wpend = NULL; }
    s->wpendLen = 0;
}

// ---- the write queue -------------------------------------------------------
//
// SSLWrite must never answer errSSLWouldBlock. CFNetwork fails the whole stream on one,
// surfacing -9803 as the stream's error whatever *processed says, and it does so in both
// stream modes -- blocking CFReadStreamRead and run-loop scheduled alike. Measured on 10.9.5
// against postman-echo.com, a host the stock stack can also reach, so the two are directly
// comparable: a POST is fine until the body outruns the socket send buffer, which puts the
// boundary between a 10 KB request and a 200 KB one.
//
// Secure Transport does not answer would-block there. It encrypts the caller's plaintext into
// a write queue of its own, reports it as written, and services that queue at the head of the
// next call. This is the same thing: what SSL_write will not take is copied here, the caller
// is told it was taken, and the next entry flushes it before anything else.
//
// The copy is also what makes the retry legal. OpenSSL requires a repeated SSL_write to
// present at least what it did before, and the caller's buffer is not ours to keep;
// SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER on the context covers the change of address.
//
// The queue and the latch above are one mechanism, not two. The latch is what keeps a single
// entry from asking a transport that has already said no; the queue is what gives the caller
// something better than "I did nothing" to act on when it has.
//
// Returns 1 when the queue is empty, 0 when the socket still will not take it, -1 on a fatal
// error.
int sh_flush_write(Shadow *s) {
    if (!s || !s->wpend) return 1;
    ERR_clear_error();                                  // see the note above my_SSLRead
    int n = SSL_write(s->ssl, s->wpend, (int)s->wpendLen);
    if (n > 0) { free(s->wpend); s->wpend = NULL; s->wpendLen = 0; return 1; }
    int e = SSL_get_error(s->ssl, n);
    if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) return 0;
    return -1;
}

// Appends to the queue. Returns 1 when the bytes were taken, 0 when they could not be, which
// leaves the caller to report a would-block and hope.
//
// Growing the buffer keeps a pending retry legal: OpenSSL's rule is that a repeated SSL_write
// may not present *less* than before, and the prefix it has already consumed is untouched
// here -- only the tail is new.
int sh_hold_write(Shadow *s, const void *data, size_t len) {
    if (!s || !len) return 0;
    unsigned char *p = (unsigned char *)realloc(s->wpend, s->wpendLen + len);
    if (!p) return 0;
    memcpy(p + s->wpendLen, data, len);
    s->wpend = p;
    s->wpendLen += len;
    return 1;
}

static int bio_bread(BIO *b, char *buf, int len) {
    Shadow *s = (Shadow *)BIO_get_data(b);
    size_t n = (size_t)len;
    OSStatus os = s->rf(s->conn, buf, &n);
    BIO_clear_retry_flags(b);
    if (n > 0) return (int)n;
    if (os == errSSLWouldBlock || os == noErr) { BIO_set_retry_read(b); return -1; }
    if (os == ST_ClosedGraceful) return 0;
    return -1;
}
static long bio_ctrl(BIO *b, int cmd, long num, void *ptr) { (void)b; (void)num; (void)ptr; return (cmd == BIO_CTRL_FLUSH) ? 1 : 0; }
static int bio_create(BIO *b) { BIO_set_init(b, 1); return 1; }
static int bio_destroy(BIO *b) { (void)b; return 1; }

// Signs with the Keychain's copy of the private key; the key itself never leaves it.
//
// Two padding modes arrive here, and both are needed. OpenSSL chooses the CertificateVerify
// algorithm from what the server offers, without consulting what this method supports, and
// rsa_pss_rsae_* sits ahead of rsa_pkcs1_* in the modern defaults; TLS 1.3 goes further and
// permits nothing but PSS. So a PKCS#1-only signer would lose the handshake against most
// current servers and every 1.3 one.
//
// SSL_set1_client_sigalgs_list could force PKCS#1 instead -- that is what the iOS original
// does -- but it trades away TLS 1.3 client certificates altogether. Signing PSS properly is
// the better side of that trade, and costs one extra branch here.
//
// PKCS#1 goes to SecKeyRawSign whole. PSS cannot: OpenSSL has already built the padded block
// (rsa_pmeth.c: RSA_padding_add_PKCS1_PSS_mgf1, then RSA_private_encrypt with RSA_NO_PADDING)
// and needs a bare m^d mod n over it, but SecKeyRawSign's kSecPaddingNone still applies PKCS#1
// v1.5 padding on OS X and rejects a full-block input outright. SecKeyDecrypt's kSecPaddingNone
// is the operation we actually want -- an RSA private decrypt with no padding is the same
// modular exponentiation as a raw sign. Measured on 10.9.5 by tools/pssprobe.c, which signs
// through this exact path and verifies the result against the public key.
//
// The key still never leaves the keychain either way.
static int rsa_seckey_priv_enc(int flen, const unsigned char *from, unsigned char *to, RSA *rsa, int padding) {
    SecKeyRef key = (SecKeyRef)RSA_get_ex_data(rsa, gRsaExIdx);
    if (!key) return -1;
    size_t blk = SecKeyGetBlockSize(key);
    if (blk == 0 || flen < 0 || (size_t)flen > blk) return -1;
    size_t tlen = blk;
    OSStatus st;
    if (padding == RSA_PKCS1_PADDING) {
        st = SecKeyRawSign(key, kSecPaddingPKCS1, from, (size_t)flen, to, &tlen);
    } else if (padding == RSA_NO_PADDING) {
        if ((size_t)flen != blk) return -1;      // a raw op takes exactly one block
        st = SecKeyDecrypt(key, kSecPaddingNone, from, (size_t)flen, to, &tlen);
    } else {
        return -1;
    }
    if (st != errSecSuccess) { ERR_raise(ERR_LIB_USER, TF_KEY_REFUSED); return -1; }
    if (tlen == 0 || tlen > blk) return -1;
    // The result is m^d mod n, so it carries a leading zero byte about one time in 256, and a
    // CSP that hands back the minimal-length integer would return a short block. OpenSSL uses
    // this return value verbatim as the signature length (rsa_pmeth.c: *siglen = ret), so a
    // short block would be an intermittent malformed signature. Right-align and zero-fill.
    if (tlen < blk) {
        memmove(to + (blk - tlen), to, tlen);
        memset(to, 0, blk - tlen);
        tlen = blk;
    }
    return (int)tlen;
}

static ECDSA_SIG *ec_seckey_sign_sig(const unsigned char *digest,int length,
                                    const BIGNUM *kinv,const BIGNUM *rp,EC_KEY *ec){
    (void)kinv;(void)rp;
    SecKeyRef key=(SecKeyRef)EC_KEY_get_ex_data(ec,gEcExIdx);
    if(!key || !digest || length<=0 || length>64)return NULL;
    unsigned char encoded[256];size_t size=sizeof encoded;
    OSStatus status=SecKeyRawSign(key,kSecPaddingNone,digest,(size_t)length,encoded,&size);
    if(status!=noErr || size>sizeof encoded){if(tf_debug())tf_log("EC keychain signature failed (%d)",(int)status);ERR_raise(ERR_LIB_USER,TF_KEY_REFUSED);return NULL;}
    const unsigned char *p=encoded;ECDSA_SIG *signature=d2i_ECDSA_SIG(NULL,&p,(long)size);
    if(signature && p!=encoded+size){ECDSA_SIG_free(signature);signature=NULL;}
    if(!signature){
        ERR_clear_error();
        // Older key providers return fixed-width r||s instead of X9.62 DER.
        size_t width=(size_t)(EC_GROUP_get_degree(EC_KEY_get0_group(ec))+7)/8;
        if(size==2*width){
            BIGNUM *r=BN_bin2bn(encoded,(int)width,NULL),*q=BN_bin2bn(encoded+width,(int)width,NULL);
            signature=ECDSA_SIG_new();
            if(!r || !q || !signature || !ECDSA_SIG_set0(signature,r,q)){
                BN_free(r);BN_free(q);ECDSA_SIG_free(signature);signature=NULL;
            }
        }
    }
    OPENSSL_cleanse(encoded,sizeof encoded);
    if(signature && ECDSA_do_verify(digest,length,signature,ec)!=1){ECDSA_SIG_free(signature);signature=NULL;}
    return signature;
}
static int ec_seckey_sign(int type,const unsigned char *digest,int length,unsigned char *out,
                          unsigned int *out_length,const BIGNUM *kinv,const BIGNUM *rp,EC_KEY *ec){
    (void)type;
    ECDSA_SIG *signature=ec_seckey_sign_sig(digest,length,kinv,rp,ec);if(!signature)return 0;
    int size=i2d_ECDSA_SIG(signature,NULL);
    if(size<=0 || size>ECDSA_size(ec)){ECDSA_SIG_free(signature);return 0;}
    unsigned char *p=out;int result=i2d_ECDSA_SIG(signature,&p);ECDSA_SIG_free(signature);
    if(result!=size)return 0;*out_length=(unsigned int)size;return 1;
}

void capture_identity(Shadow *s, CFArrayRef certRefs) {
    if (!certRefs || CFArrayGetCount(certRefs) < 1) { s->clientBypass = 1; return; }
    CFTypeRef first = CFArrayGetValueAtIndex(certRefs, 0);
    if (!first || CFGetTypeID(first) != SecIdentityGetTypeID()) { s->clientBypass = 1; return; }
    SecCertificateRef leaf = NULL; SecKeyRef key = NULL;
    if (SecIdentityCopyCertificate((SecIdentityRef)first, &leaf) != errSecSuccess || !leaf ||
        SecIdentityCopyPrivateKey((SecIdentityRef)first, &key) != errSecSuccess || !key) {
        if (leaf) CFRelease(leaf); if (key) CFRelease(key); s->clientBypass = 1; return;
    }
    X509 *x = NULL;
    CFDataRef d = SecCertificateCopyData(leaf);
    if (d) { const unsigned char *p = CFDataGetBytePtr(d); x = d2i_X509(NULL, &p, CFDataGetLength(d)); CFRelease(d); }
    CFRelease(leaf);
    if (!x) { CFRelease(key); s->clientBypass = 1; return; }
    EVP_PKEY *pub = X509_get_pubkey(x);
    int supported = pub && EVP_PKEY_base_id(pub)==EVP_PKEY_RSA;
    if (pub && EVP_PKEY_base_id(pub)==EVP_PKEY_EC) {
        EC_KEY *ec = EVP_PKEY_get1_EC_KEY(pub);
        int curve = ec ? EC_GROUP_get_curve_name(EC_KEY_get0_group(ec)) : 0;
        EC_KEY_free(ec);
        supported = curve==NID_X9_62_prime256v1 || curve==NID_secp384r1 || curve==NID_secp521r1;
    }
    if (pub) EVP_PKEY_free(pub);
    if (!supported) { X509_free(x); CFRelease(key); s->clientBypass = 1; return; }
    STACK_OF(X509) *chain = NULL;
    for (CFIndex i = 1, n = CFArrayGetCount(certRefs); i < n; i++) {
        SecCertificateRef ic = (SecCertificateRef)CFArrayGetValueAtIndex(certRefs, i);
        if (!ic || CFGetTypeID(ic) != SecCertificateGetTypeID()) continue;
        CFDataRef id = SecCertificateCopyData(ic);
        if (!id) continue;
        const unsigned char *p = CFDataGetBytePtr(id); X509 *ix = d2i_X509(NULL, &p, CFDataGetLength(id)); CFRelease(id);
        if (ix) { if (!chain) chain = sk_X509_new_null(); if (chain) sk_X509_push(chain, ix); else X509_free(ix); }
    }
    s->clientX509 = x; s->clientChain = chain; s->clientKey = key; s->clientBypass = 0;
}

// The security level judges what the peer presents -- and OpenSSL applies it to the
// certificate *we* present too, which is a different question with a different answer.
//
// Apple still issues RSA-1024 device identities: apsd's push certificate is one, and its
// issuing CA is SHA-1 signed. At the default level 2 (112 bits, no SHA-1) OpenSSL therefore
// discards our own certificate inside tls_choose_sigalg, and, having nothing to send, the
// client sends an *empty* Certificate message. The handshake then completes -- in TLS 1.3 the
// client finishes without waiting for the server -- and the courier answers with a
// certificate_required alert on the first read. Measured on 10.9.5: SSL_R_EE_KEY_TOO_SMALL
// against the 1024-bit identity, then "tlsv13 alert certificate required", every 300 ms
// forever, which is iMessage with no push connection.
//
// Refusing to use our own weak key protects nobody. The key is the service's choice, the
// stock stack uses it without complaint, and the alternative is not a stronger connection but
// no connection. So certificates this library supplied are exempt, identified by pointer --
// client_cert_cb hands OpenSSL these exact objects -- and nothing else is: the check is
// additionally required to be one OpenSSL did not mark SSL_SECOP_PEER, so no relaxation can
// reach the peer's chain even if a pointer somehow matched. Everything else is passed to the
// default callback, which is saved before this one is installed, so every other rule of the
// level applies unchanged.
static int (*g_default_sec_cb)(const SSL *, const SSL_CTX *, int, int, int, void *, void *);

static int ours_by_pointer(Shadow *s, const X509 *x) {
    if (!s || !x) return 0;
    if (x == s->clientX509) return 1;
    if (s->clientChain)
        for (int i = 0; i < sk_X509_num(s->clientChain); i++)
            if (x == sk_X509_value(s->clientChain, i)) return 1;
    return 0;
}

static int sec_cb(const SSL *ssl, const SSL_CTX *ctx, int op, int bits, int nid,
                  void *other, void *ex) {
    if (other && !(op & SSL_SECOP_PEER) && (op & SSL_SECOP_OTHER_TYPE) == SSL_SECOP_OTHER_CERT) {
        Shadow *s = (Shadow *)SSL_get_ex_data((SSL *)ssl, gSslExIdx);
        if (ours_by_pointer(s, (const X509 *)other)) return 1;
    }
    return g_default_sec_cb(ssl, ctx, op, bits, nid, other, ex);
}

static int eap_192_certificate(X509*certificate,int expected_type){
    if(!certificate)return 0;EVP_PKEY*key=X509_get_pubkey(certificate);if(!key)return 0;
    int type=EVP_PKEY_base_id(key),valid=0;
    if(type==EVP_PKEY_RSA || type==EVP_PKEY_RSA_PSS)valid=EVP_PKEY_bits(key)>=3072;
    else if(type==EVP_PKEY_EC){EC_KEY*ec=EVP_PKEY_get1_EC_KEY(key);valid=ec && EC_GROUP_get_curve_name(EC_KEY_get0_group(ec))==NID_secp384r1;EC_KEY_free(ec);}
    EVP_PKEY_free(key);if(expected_type && ((expected_type==EVP_PKEY_EC)!=(type==EVP_PKEY_EC)))valid=0;
    int digest=0,signature=0,bits=0;uint32_t flags=0;
    if(!X509_get_signature_info(certificate,&digest,&signature,&bits,&flags) || (digest!=NID_sha384 && digest!=NID_sha512))valid=0;
    return valid;
}
static int eap_192_chain(STACK_OF(X509)*chain,int type){
    for(int i=0;chain && i<sk_X509_num(chain);i++)if(!eap_192_certificate(sk_X509_value(chain,i),type))return 0;return 1;
}
int ossl_eap_certificate_policy(const unsigned char*der,size_t length,int*type){
    if(length>LONG_MAX)return 0;const unsigned char*p=der;X509*x=d2i_X509(NULL,&p,(long)length);if(!x)return 0;
    int valid=p==der+length && eap_192_certificate(x,*type);if(valid && !*type){EVP_PKEY*k=X509_get_pubkey(x);*type=k?EVP_PKEY_base_id(k):0;EVP_PKEY_free(k);}
    X509_free(x);return valid;
}
static int eap_suiteb_chain(X509*leaf,STACK_OF(X509)*certificates){
 STACK_OF(X509)*chain=sk_X509_new_null();if(!chain)return 0;int valid=leaf && sk_X509_push(chain,leaf);
 for(int i=0;valid && certificates && i<sk_X509_num(certificates);i++){X509*x=sk_X509_value(certificates,i);if(X509_cmp(x,leaf))valid=sk_X509_push(chain,x)!=0;}
 int depth=0;if(valid)valid=X509_chain_check_suiteb(&depth,NULL,chain,X509_V_FLAG_SUITEB_128_LOS)==X509_V_OK;sk_X509_free(chain);return valid;
}
int ossl_eap_suiteb_trust_policy(CFArrayRef certificates){
 if(!certificates || CFArrayGetCount(certificates)<1 || CFArrayGetCount(certificates)>32)return 0;STACK_OF(X509)*chain=sk_X509_new_null();if(!chain)return 0;int valid=1;
 for(CFIndex i=0;valid && i<CFArrayGetCount(certificates);i++){CFDataRef der=SecCertificateCopyData((SecCertificateRef)CFArrayGetValueAtIndex(certificates,i));if(!der){valid=0;break;}const unsigned char*p=CFDataGetBytePtr(der);X509*x=d2i_X509(NULL,&p,CFDataGetLength(der));CFRelease(der);if(!x || !sk_X509_push(chain,x)){X509_free(x);valid=0;}}
 int depth=0;if(valid)valid=X509_chain_check_suiteb(&depth,NULL,chain,X509_V_FLAG_SUITEB_128_LOS)==X509_V_OK;sk_X509_pop_free(chain,X509_free);return valid;
}
static int eap_suiteb_signing_digest(X509*certificate){
 EVP_PKEY*key=certificate?X509_get_pubkey(certificate):NULL;EC_KEY*ec=key?EVP_PKEY_get1_EC_KEY(key):NULL;int curve=ec?EC_GROUP_get_curve_name(EC_KEY_get0_group(ec)):0;EC_KEY_free(ec);EVP_PKEY_free(key);return curve==NID_X9_62_prime256v1?NID_sha256:curve==NID_secp384r1?NID_sha384:NID_undef;
}
int ossl_eap_security_policy(Shadow*s){
    if(s->eapSuiteB128){
        X509*peer=SSL_get1_peer_certificate(s->ssl);int valid=eap_suiteb_chain(peer,SSL_get_peer_cert_chain(s->ssl)) && eap_suiteb_chain(s->clientX509,s->clientChain);
        int bits=SSL_CIPHER_get_bits(SSL_get_current_cipher(s->ssl),NULL),group=SSL_get_negotiated_group(s->ssl);
        if((bits==128 && group!=NID_X9_62_prime256v1) || (bits==256 && group!=NID_secp384r1) || (bits!=128 && bits!=256))valid=0;
        if(!SSL_session_reused(s->ssl)){int peer_digest=0,local_digest=0;if(!SSL_get_peer_signature_nid(s->ssl,&peer_digest) || peer_digest!=eap_suiteb_signing_digest(peer) || !SSL_get_signature_nid(s->ssl,&local_digest) || local_digest!=eap_suiteb_signing_digest(s->clientX509))valid=0;}
        X509_free(peer);if(!valid)return 0;
    }
    if(!s->eapSecurity192)return 1;
    X509*peer=SSL_get1_peer_certificate(s->ssl);EVP_PKEY*key=peer?X509_get_pubkey(peer):NULL;int type=key?EVP_PKEY_base_id(key):0;
    int valid=eap_192_certificate(peer,0) && eap_192_chain(SSL_get_peer_cert_chain(s->ssl),type);
    EVP_PKEY_free(key);X509_free(peer);
    key=s->clientX509?X509_get_pubkey(s->clientX509):NULL;int client_type=key?EVP_PKEY_base_id(key):0;EVP_PKEY_free(key);
    if(!eap_192_certificate(s->clientX509,0) || !eap_192_chain(s->clientChain,client_type))valid=0;
    int group=SSL_get_negotiated_group(s->ssl);
    // A resumed session has no key exchange of its own. The session is cached under
    // this policy, so the handshake that created it passed the check below.
    if(!SSL_session_reused(s->ssl) && group!=NID_secp384r1 && group!=NID_ffdhe3072 && group!=NID_ffdhe4096 && group!=NID_ffdhe6144 && group!=NID_ffdhe8192){
        EVP_PKEY*temporary=NULL;int available=SSL_get_peer_tmp_key(s->ssl,&temporary);int kind=temporary?EVP_PKEY_base_id(temporary):0;
        if(!available || !temporary || (kind!=EVP_PKEY_DH && kind!=EVP_PKEY_DHX) || EVP_PKEY_bits(temporary)<3072)valid=0;EVP_PKEY_free(temporary);
    }
    return valid;
}

// Provides our client cert during the handshake; -1 suspends before sending it.
//
// Uses the SSL_CTX_set_client_cert_cb contract: hand back owned references in
// *px509 / *ppkey (tls_prepare_client_certificate installs the pair, then calls
// X509_free / EVP_PKEY_free on them) and return 1. Returning -1 sets
// rwstate = SSL_X509_LOOKUP, surfacing as SSL_ERROR_WANT_X509_LOOKUP, which is the
// pause point the pinning path relies on -- and which OpenSSL honours at every TLS
// version, so this one callback covers 1.0 through 1.3.
//
// SSL_set_cert_cb would be the per-SSL alternative, but it has no way to say "suspend",
// so the pinning pause could not be expressed through it.
static int client_cert_cb(SSL *ssl, X509 **px509, EVP_PKEY **ppkey) {
    Shadow *s = (Shadow *)SSL_get_ex_data(ssl, gSslExIdx);
    if (!s || !s->clientX509) return 0;          // no identity -> send no certificate
    if (!s->serverSide && s->breakAuth && !s->approved) return -1;
    if(s->eapSuiteB128 && !eap_suiteb_chain(s->clientX509,s->clientChain))return 0;
    if(s->eapSecurity192){
        EVP_PKEY*key=X509_get_pubkey(s->clientX509);int type=key?EVP_PKEY_base_id(key):0;EVP_PKEY_free(key);
        if(!eap_192_certificate(s->clientX509,0) || !eap_192_chain(s->clientChain,type))return 0;
    }
    EVP_PKEY *certpub = X509_get_pubkey(s->clientX509);
    if (!certpub) return 0;
    EVP_PKEY *pk=NULL;
    if(EVP_PKEY_base_id(certpub)==EVP_PKEY_EC){
        EC_KEY *public_ec=EVP_PKEY_get1_EC_KEY(certpub);
        EC_KEY *ec=public_ec?EC_KEY_dup(public_ec):NULL;EC_KEY_free(public_ec);EVP_PKEY_free(certpub);
        if(!ec || !gEcMeth || gEcExIdx<0 || !EC_KEY_set_method(ec,gEcMeth) || !EC_KEY_set_ex_data(ec,gEcExIdx,s->clientKey)){EC_KEY_free(ec);return 0;}
        pk=EVP_PKEY_new();if(!pk || !EVP_PKEY_assign_EC_KEY(pk,ec)){EC_KEY_free(ec);EVP_PKEY_free(pk);return 0;}
    }else{
    RSA *rpub = EVP_PKEY_get1_RSA(certpub); EVP_PKEY_free(certpub);
    if (!rpub) return 0;
    const BIGNUM *n = NULL, *e = NULL; RSA_get0_key(rpub, &n, &e, NULL);
    RSA *r = RSA_new();
    if (!r || !RSA_set0_key(r, BN_dup(n), BN_dup(e), NULL)) { RSA_free(rpub); if (r) RSA_free(r); return 0; }
    RSA_free(rpub);
    RSA_set_method(r, gRsaMeth);
    RSA_set_ex_data(r, gRsaExIdx, s->clientKey);
    pk = EVP_PKEY_new();
    if (!pk) { RSA_free(r); return 0; }
    EVP_PKEY_assign_RSA(pk, r);
    }
    if (s->clientChain)
        for (int i = 0; i < sk_X509_num(s->clientChain); i++) SSL_add1_chain_cert(ssl, sk_X509_value(s->clientChain, i));
    X509_up_ref(s->clientX509);                  // callee owns both references
    *px509 = s->clientX509;
    *ppkey = pk;
    return 1;
}

static int pac_secret_cb(SSL *ssl, void *secret, int *length,
                         STACK_OF(SSL_CIPHER) *peers, const SSL_CIPHER **cipher, void *arg) {
    (void)ssl; (void)peers; (void)cipher;
    Shadow *s = arg;
    if (!s || !s->pacMaster || *length < 48) return 0;
    size_t size = 48;
    s->pacCallbackActive = 1;
    s->pacMaster(s->ctx, s->pacArgument, secret, &size);
    s->pacCallbackActive = 0;
    if (size != 48) { OPENSSL_cleanse(secret, 48); return 0; }
    *length = 48;
    return 1;
}

static size_t eap_u24(const unsigned char *p){return ((size_t)p[0]<<16)|((size_t)p[1]<<8)|p[2];}
static void eap_status_message(int writing,int version,int content,const void *message,size_t length,SSL *ssl,void *arg){
    (void)version;Shadow*s=arg;const unsigned char*p=message;
    if(content!=22 || length<4)return;
    if(writing){
        if(!s->serverSide && p[0]==11){
            size_t offset=SSL_version(ssl)==TLS1_3_VERSION && length>=5?5+(size_t)p[4]:4;
            if(offset+3<=length && eap_u24(p+offset)>0)s->eapClientCertificateSent=1;
        }
        return;
    }
    if(s->pacMaster && p[0]==2 && length>=42 && eap_u24(p+1)==length-4){
        size_t offset=39+(size_t)p[38];
        if(offset+2<length){s->pacWireProtocol=((unsigned)p[4]<<8)|p[5];s->pacWireCipher=(SSLCipherSuite)(((unsigned)p[offset]<<8)|p[offset+1]);}
    }
    if(!s->eapMethod || p[0]!=11 || SSL_version(ssl)!=TLS1_3_VERSION)return;
    if(length>128*1024 || eap_u24(p+1)!=length-4 || length<8)return;
    size_t offset=5+(size_t)p[4];
    if(offset+3>length || eap_u24(p+offset)!=length-offset-3)return;
    offset+=3;unsigned certificates=0;
    while(offset<length){
        if(++certificates>32 || offset+3>length)return;
        size_t certlen=eap_u24(p+offset);offset+=3;
        if(!certlen || certlen>length-offset || offset+certlen+2>length)return;
        unsigned char digest[32];SHA256(p+offset,certlen,digest);offset+=certlen;
        size_t extlen=((size_t)p[offset]<<8)|p[offset+1];offset+=2;
        if(extlen>length-offset)return;
        size_t end=offset+extlen;
        while(offset<end){
            if(offset+4>end)return;
            unsigned type=((unsigned)p[offset]<<8)|p[offset+1];size_t n=((size_t)p[offset+2]<<8)|p[offset+3];offset+=4;
            if(n>end-offset)return;
            if(type==5){
                if(n<4 || p[offset]!=1 || eap_u24(p+offset+1)!=n-4)return;
                AQEAPStatus*entry=calloc(1,sizeof *entry);
                if(!entry)return;
                entry->responseLength=n-4;entry->response=malloc(n-4);
                if(!entry->response){free(entry);return;}
                memcpy(entry->certificate,digest,32);memcpy(entry->response,p+offset+4,n-4);
                entry->next=s->eapStatus;s->eapStatus=entry;
            }
            offset+=n;
        }
    }
}

int ossl_init(Shadow *s) {
    s->ssl = SSL_new(gCtx);
    if (!s->ssl) return -1;
    // EAP-TLS 1.3 changes more than TLS: the EAP peer needs new key labels and
    // framing. These OS versions implement the pre-1.3 EAP protocol. Upgrade
    // their TLS to 1.2, but never negotiate a wire contract they cannot speak.
    if(s->eapTLS){
        int minimum=s->eapMinimum?s->eapMinimum:TLS1_VERSION;
        int maximum=s->eapMaximum?s->eapMaximum:((s->eapMethod==13 || s->eapMethod==21 || s->eapMethod==25 || s->eapMethod==43 || s->eapMethod==55)?TLS1_3_VERSION:TLS1_2_VERSION);
        SSL_set_min_proto_version(s->ssl,minimum);SSL_set_max_proto_version(s->ssl,maximum);
        // Preserve existing EAP networks that the OS could authenticate with
        // TLS 1.0/1.1. Provisioned minimum versions override that compatibility.
        if(minimum<TLS1_2_VERSION)SSL_set_security_level(s->ssl,0);
    }
    if(s->eapSuiteB128){
        SSL_set_security_level(s->ssl,2);
        if(!SSL_set_cipher_list(s->ssl,"ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384") || !SSL_set_ciphersuites(s->ssl,"TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384") || !SSL_set1_groups_list(s->ssl,"P-256:P-384") || !SSL_set1_sigalgs_list(s->ssl,"ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384"))return -1;
    }
    if(s->eapSuiteB128 && s->clientX509){int digest=eap_suiteb_signing_digest(s->clientX509);if(digest==NID_undef || !SSL_set1_client_sigalgs_list(s->ssl,digest==NID_sha256?"ecdsa_secp256r1_sha256":"ecdsa_secp384r1_sha384"))return -1;}
    if(s->eapSecurity192){
        SSL_set_security_level(s->ssl,3);
        if(!SSL_set_cipher_list(s->ssl,"ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:DHE-RSA-AES256-GCM-SHA384") ||
           !SSL_set_ciphersuites(s->ssl,"TLS_AES_256_GCM_SHA384") ||
           !SSL_set1_groups_list(s->ssl,"P-384:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192") ||
           !SSL_set1_sigalgs_list(s->ssl,"ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pss_pss_sha384:rsa_pkcs1_sha384:rsa_pss_rsae_sha512:rsa_pss_pss_sha512:rsa_pkcs1_sha512"))return -1;
    }
    if(s->eapTLS || s->pacMaster){SSL_set_msg_callback(s->ssl,eap_status_message);SSL_set_msg_callback_arg(s->ssl,s);}
    // "allow-legacy-tls" reaches back to what a 10.6-era server can speak: TLS 1.0 and 1.1, and the
    // old cipher suites. Security level 0 is required alongside the list, because the level is
    // what decides whether a suite may be *used* once selected, while the list decides what is
    // offered; either alone leaves the handshake failing, on cipher overlap or on the crypto.
    //
    // Set on the connection rather than the context so the flag applies to connections opened
    // after the file changes, without restarting the application holding them.
    if (tf_flag("allow-legacy-tls") && !s->eapTLS) {
        SSL_set_security_level(s->ssl, 0);
        SSL_set_min_proto_version(s->ssl, TLS1_VERSION);
        // "ALL" would also offer the anonymous suites, which carry no certificate: a server
        // answering with AECDH gets an encrypted connection that authenticates nobody, and
        // there is no chain for the trust evaluation to reject. Excluded in every mode.
        SSL_set_cipher_list(s->ssl, "ALL:!aNULL:!eNULL");
    }
    if (s->eapMethod == 43) {
        // EAP-FAST's deployed TLS-1.2 key-block extension uses SHA-256.
        // Negotiate those suites explicitly instead of a SHA-384 PRF that
        // older FAST servers cannot use for their compound MAC. AES-256 and
        // DHE come last, for servers that allow nothing else.
        SSL_set_cipher_list(s->ssl,
            "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES128-GCM-SHA256:"
            "ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-CHACHA20-POLY1305:"
            "ECDHE-RSA-AES128-SHA256:ECDHE-RSA-AES128-SHA:AES128-SHA256:AES128-SHA:"
            "ECDHE-ECDSA-AES128-SHA256:ECDHE-ECDSA-AES128-SHA:AES128-GCM-SHA256:"
            "ECDHE-RSA-AES256-SHA:ECDHE-ECDSA-AES256-SHA:AES256-SHA256:AES256-SHA:"
            "DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES128-SHA256:DHE-RSA-AES128-SHA:"
            "DHE-RSA-AES256-SHA256:DHE-RSA-AES256-SHA");
        size_t count = 0;
        SSLCipherSuite cipher = 0;
        if (SSLGetNumberEnabledCiphers(s->ctx, &count) == noErr && count == 1 &&
            SSLGetEnabledCiphers(s->ctx, &cipher, &count) == noErr && cipher == 0x0034) {
            // Only Apple's explicit EAP-FAST anonymous-PAC provisioning request
            // may use this suite. Other TLS clients never offer anonymous TLS.
            s->eapAnonymous = 1;
            SSL_set_max_proto_version(s->ssl,TLS1_2_VERSION);
            SSL_set_security_level(s->ssl, 0);
            SSL_set_cipher_list(s->ssl, "ADH-AES128-SHA");
            SSL_set_verify(s->ssl, SSL_VERIFY_NONE, NULL);
        }
    }
    if (s->pacMaster) {
        SSL_set_max_proto_version(s->ssl, TLS1_2_VERSION);
        SSL_set_session_secret_cb(s->ssl, pac_secret_cb, s);
    }
    if (s->pacTicketLen && !SSL_set_session_ticket_ext(s->ssl, s->pacTicket, (int)s->pacTicketLen)) {
        SSL_free(s->ssl); s->ssl = NULL; return -1;
    }
    SSL_set_ex_data(s->ssl, gSslExIdx, s);
    BIO *bio = BIO_new(gBioMeth);
    if (!bio) { SSL_free(s->ssl); s->ssl = NULL; return -1; }
    BIO_set_data(bio, s);
    BIO_set_init(bio, 1);
    SSL_set_bio(s->ssl, bio, bio);
    if (s->serverSide) {
        X509 *certificate=NULL; EVP_PKEY *key=NULL;
        if(client_cert_cb(s->ssl,&certificate,&key)!=1) goto server_failed;
        int installed=SSL_use_certificate(s->ssl,certificate)==1 && SSL_use_PrivateKey(s->ssl,key)==1 && SSL_check_private_key(s->ssl)==1;
        X509_free(certificate); EVP_PKEY_free(key);
        if(!installed || !SSL_set_cipher_list(s->ssl,"ECDHE+AESGCM:ECDHE+CHACHA20")) goto server_failed;
        /* The SecKey adapter signs; it does not provide RSA key exchange. */
        SSL_set_options(s->ssl,SSL_OP_NO_TICKET|SSL_OP_NO_RENEGOTIATION);
        int verify=s->serverAuth==kNeverAuthenticate ? SSL_VERIFY_NONE : SSL_VERIFY_PEER;
        if(s->serverAuth==kAlwaysAuthenticate) verify|=SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
        SSL_set_verify(s->ssl,verify,NULL);
        SSL_set_accept_state(s->ssl);
        s->inited=1; return 0;
server_failed:
        SSL_free(s->ssl); s->ssl=NULL; return -1;
    }
    if (s->host[0]) { SSL_set_tlsext_host_name(s->ssl, s->host); SSL_set1_host(s->ssl, s->host); }
    // Ask the server to staple its OCSP response into the handshake. A server that does not
    // support this ignores the extension. See attach_stapled_ocsp for what the response saves.
    SSL_set_tlsext_status_type(s->ssl, TLSEXT_STATUSTYPE_ocsp);
    // Offer a cached session for this endpoint, if we have one and this connection is not
    // presenting a client certificate (see the cache comment). OpenSSL checks the session's
    // own validity and falls back to a full handshake if it has expired or the server
    // declines it, so nothing here has to reason about lifetime.
    if ((!s->clientX509 && !s->eapTLS && s->peerIDLen) || (s->eapTLS && eap_cache_key(s))) {
        SSL_SESSION *cached = s->eapTLS ? sess_get(s->sessionKey, s->sessionKeyLen,1) : sess_get(s->peerID, s->peerIDLen,0);
        if (tf_debug()) tf_log("session %s   host=%s", cached ? "offered" : "MISS   ", s->host);
        if (cached) {
            SSL_set_session(s->ssl, cached);
            SSL_SESSION_free(cached);
        }
    }
    SSL_set_connect_state(s->ssl);
    // Client-certificate connections need no version cap. Both halves TLS 1.3 requires are
    // in place: rsa_seckey_priv_enc produces the RSA-PSS signature it mandates, and OpenSSL
    // drives the client certificate from tls_prepare_client_certificate(), which is version
    // agnostic -- it calls client_cert_cb for 1.3 as well, and honours the same -1 ->
    // SSL_X509_LOOKUP suspend the pinning pause depends on. tools/mtlsprobe.c covers this
    // against a tls1_3-only server requiring a client certificate.
    s->inited = 1;
    return 0;
}

// Hands Security the OCSP response the server stapled into the handshake, before it evaluates.
//
// Trust evaluation on OS X checks revocation, and with nothing stapled it asks ocspd, which
// fetches from the CA over the network -- a synchronous round trip sitting on the connection's
// critical path, paid on every chain it has not seen before. Requesting the staple and passing
// it here answers the same question without leaving the machine.
//
// Resolved by name because the deployment range reaches back to 10.6; where it is absent the
// evaluation simply proceeds as it did before.
// Returns the size of the response attached, or 0 if the server stapled nothing.
static long attach_stapled_ocsp(Shadow *s, SecTrustRef t) {
    static OSStatus (*setResp)(SecTrustRef, CFTypeRef);
    static int resolved;
    if (!resolved) {
        resolved = 1;
        setResp = (OSStatus (*)(SecTrustRef, CFTypeRef))dlsym(RTLD_DEFAULT, "SecTrustSetOCSPResponse");
    }
    if (!setResp || !s || !s->ssl) return 0;
    const unsigned char *resp = NULL;
    long n = SSL_get_tlsext_status_ocsp_resp(s->ssl, &resp);
    if (n <= 0 || !resp) return 0;
    CFDataRef d = CFDataCreate(NULL, resp, (CFIndex)n);
    if (!d) return 0;
    setResp(t, d);
    CFRelease(d);
    return n;
}

// verification: the device's own system trust store
static int verify_chain(X509_STORE_CTX *sctx, void *arg) {
    (void)arg;
    SSL *ssl = (SSL *)X509_STORE_CTX_get_ex_data(sctx, SSL_get_ex_data_X509_STORE_CTX_idx());
    Shadow *s = ssl ? (Shadow *)SSL_get_ex_data(ssl, gSslExIdx) : NULL;
    if (s && ((!s->serverSide && s->breakAuth) || s->noCertVerify)) return 1;
    STACK_OF(X509) *chain = X509_STORE_CTX_get0_untrusted(sctx);
    if (!chain || sk_X509_num(chain) < 1) return 0;
    unsigned char dg[SHA256_DIGEST_LENGTH];
    int haveDg = !(s && s->serverSide) && chain_ok_digest(chain, s && s->host[0] ? s->host : "", dg);
    if (haveDg && chain_ok_get(dg)) {
        if (tf_debug()) tf_log("verify_chain host=%s cached ok", s && s->host[0] ? s->host : "?");
        return 1;
    }
    double vt0 = tf_debug() ? tf_now_ms() : 0;
    CFMutableArrayRef arr = CFArrayCreateMutable(NULL, 0, cf_type_array_cb());
    for (int i = 0; i < sk_X509_num(chain); i++) {
        unsigned char *der = NULL; int dl = i2d_X509(sk_X509_value(chain, i), &der);
        if (dl > 0 && der) {
            CFDataRef d = CFDataCreate(NULL, der, dl);
            SecCertificateRef sc = d ? SecCertificateCreateWithData(NULL, d) : NULL;
            if (sc) { CFArrayAppendValue(arr, sc); CFRelease(sc); }
            if (d) CFRelease(d);
        }
        if (der) OPENSSL_free(der);
    }
    CFStringRef host = (s && s->host[0]) ? CFStringCreateWithCString(NULL, s->host, kCFStringEncodingUTF8) : NULL;
    // Nested HTTPS issuer/revocation fetches may use OpenSSL on this same thread.
    // Keep their error queues from changing the outcome of the outer handshake.
    int error_mark = ERR_set_mark();
    tf_guard_enter();
    SecPolicyRef pol = SecPolicyCreateSSL(!(s && s->serverSide), host);
    SecTrustRef t = NULL; int ok = 0;
    if (SecTrustCreateWithCertificates(arr, pol, &t) == errSecSuccess && t) {
        attach_stapled_ocsp(s, t);
        SecTrustResultType rr = kSecTrustResultInvalid;
        if (SecTrustEvaluate(t, &rr) == errSecSuccess && (rr == kSecTrustResultProceed || rr == kSecTrustResultUnspecified)) ok = 1;
        CFRelease(t);
    }
    if (pol) CFRelease(pol);
    tf_guard_leave();
    if (error_mark) ERR_pop_to_mark();
    else ERR_clear_error();
    if (ok && haveDg) chain_ok_put(dg);
    if (tf_debug()) tf_log("verify_chain host=%s took %.0f ms certs=%ld ok=%d",
                           s && s->host[0] ? s->host : "?", tf_now_ms() - vt0,
                           (long)CFArrayGetCount(arr), ok);
    if (host) CFRelease(host);
    CFRelease(arr);
    return ok;
}

// peer chain handed back to the app
CFArrayRef sh_cert_array(Shadow *s) {
    STACK_OF(X509) *chain=SSL_get_peer_cert_chain(s->ssl);
    X509 *leaf=SSL_get0_peer_certificate(s->ssl);
    if(!leaf) return NULL;
    CFMutableArrayRef arr=CFArrayCreateMutable(NULL,0,cf_type_array_cb());
    if(!arr) return NULL;
    int count=chain ? sk_X509_num(chain) : 0;
    for(int i=-1;i<count;i++) {
        X509 *certificate=i<0 ? leaf : sk_X509_value(chain,i);
        if(i>=0 && X509_cmp(certificate,leaf)==0) continue;
        unsigned char *der=NULL; int length=i2d_X509(certificate,&der);
        if(length>0 && der) {
            CFDataRef data=CFDataCreate(NULL,der,length);
            SecCertificateRef native=data ? SecCertificateCreateWithData(NULL,data) : NULL;
            if(native) { CFArrayAppendValue(arr,native); CFRelease(native); }
            if(data) CFRelease(data);
        }
        OPENSSL_free(der);
    }
    return arr;
}
static double tf_now_ms(void){struct timeval t;gettimeofday(&t,NULL);return t.tv_sec*1000.0+t.tv_usec/1000.0;}

// Builds the peer trust CFNetwork evaluates, once per connection.
//
// CFNetwork calls SSLCopyPeerTrust for every *request*, and each fresh SecTrustRef costs a
// fresh SecTrustEvaluate: ~335ms on this hardware, effectively all of it in
// Security.framework's CryptKit bignum routines verifying the chain's signatures. Caching per
// connection is what keeps that off the per-request path, and the system's own caching cannot
// stand in for it, because every call hands it newly created certificates.
//
// Once per connection is also what the stock stack does. Measured, native CPU on 10.9.5,
// same host: one connection serving 6 requests costs 0.595s and 12 requests 0.644s, so
// requests are free; six connections serving one request each cost 2.164s, about 314ms per
// connection. It evaluates per connection and does not carry the result between connections.
//
// The peer chain cannot change within a connection, so the decision cannot either. Each caller
// gets its own reference, because SSLCopyPeerTrust has copy semantics and CFNetwork releases
// what it is given. The cache is dropped whenever the SSL object is re-initialised, since that
// means a new handshake and a new chain.
int sh_build_trust(Shadow *s, SecTrustRef *trust) {
    if (s->trust) { CFRetain(s->trust); *trust = s->trust; return 1; }
    double t0 = tf_debug() ? tf_now_ms() : 0;
    CFArrayRef arr = sh_cert_array(s);
    if (!arr) return 0;
    long ncerts = (long)CFArrayGetCount(arr);
    CFStringRef hostStr = s->host[0] ? CFStringCreateWithCString(NULL, s->host, kCFStringEncodingUTF8) : NULL;
    SecPolicyRef pol = SecPolicyCreateSSL(!s->serverSide, hostStr);
    if (hostStr) CFRelease(hostStr);
    SecTrustRef t = NULL;
    tf_guard_enter();
    OSStatus r = SecTrustCreateWithCertificates(arr, pol, &t);
    if (pol) CFRelease(pol);
    CFRelease(arr);
    if (r != errSecSuccess) { tf_guard_leave(); return 0; }
    long stapled = attach_stapled_ocsp(s, t);
    // Handed back unevaluated, deliberately, so a chain is evaluated exactly once per
    // connection: by verify_chain on the plain path, or by CFNetwork itself on the
    // app-verified path, which is the one CFNetwork takes on nearly every connection.
    //
    // Evaluating here as well would cost a second full evaluation of the same chain on the
    // connection's critical path -- hundreds of milliseconds at best, seconds when it goes
    // to the network -- and buy nothing. The result is not the security decision, so
    // nothing reads it; and CFNetwork calls SecTrustSetKeychains on the object immediately
    // before evaluating, which would discard any result recorded here anyway.
    //
    // Nothing needs the object pre-settled: Security evaluates on demand. Measured on
    // 10.9.5 by tools/trustbench.c, SecTrustCopyExceptions and SecTrustGetCertificateCount
    // both succeed on a trust that has never been evaluated.
    tf_guard_leave();
    if (tf_debug()) tf_log("build_trust host=%s took %.0f ms stapled=%ld certs=%ld resumed=%d", s->host, tf_now_ms() - t0, stapled, ncerts, SSL_session_reused(s->ssl));
    s->trust = t;                 // connection's copy, released with the Shadow
    CFRetain(t);                  // caller's copy: SSLCopyPeerTrust hands out a reference
    *trust = t;
    return 1;
}

static int g_state = 0;                          // 0 unchecked, 1 active, -1 setup failed
static pthread_once_t g_once = PTHREAD_ONCE_INIT;
static void do_ready(void) {
    // This image is owned by the host process and remains loaded for its lifetime. exit() runs
    // atexit handlers while other host threads can still be inside our Secure Transport hooks,
    // so OPENSSL_cleanup cannot safely run there. The build also configures no-atexit for every
    // embedded OpenSSL copy; the explicit option preserves the contract if that ever changes.
    if (OPENSSL_init_ssl(OPENSSL_INIT_NO_ATEXIT, NULL) != 1) { g_state = -1; return; }
    gRsaExIdx = RSA_get_ex_new_index(0, NULL, NULL, NULL, NULL);
    gRsaMeth = RSA_meth_dup(RSA_get_default_method());
    if (gRsaMeth) { RSA_meth_set1_name(gRsaMeth, "aquatransport-seckey"); RSA_meth_set_priv_enc(gRsaMeth, rsa_seckey_priv_enc); }
    gEcExIdx=EC_KEY_get_ex_new_index(0,NULL,NULL,NULL,NULL);
    gEcMeth=EC_KEY_METHOD_new(EC_KEY_OpenSSL());
    if(gEcMeth)EC_KEY_METHOD_set_sign(gEcMeth,ec_seckey_sign,NULL,ec_seckey_sign_sig);
    gCtx = SSL_CTX_new(TLS_method());
    if (gCtx) {
        // TLS 1.2 and 1.3 only, at OpenSSL's own default security level and cipher list. That
        // list excludes the legacy suites -- RC4, export grades, single DES -- so nothing weak
        // is offered and a server cannot select one.
        //
        // The "allow-legacy-tls" flag lifts both, per connection, in ossl_init below.
        SSL_CTX_set_min_proto_version(gCtx, TLS1_2_VERSION);
        SSL_CTX_set_max_proto_version(gCtx, TLS1_3_VERSION);
        SSL_CTX_set_verify(gCtx, SSL_VERIFY_PEER, NULL);
        // Connect to servers that do not offer RFC 5746 secure renegotiation, which OpenSSL 3
        // otherwise refuses outright -- "unsafe legacy renegotiation disabled", before a single
        // byte of application data. That describes every server predating 2010, this system's
        // own Secure Transport included, which is squarely the range of peers this engine
        // exists to reach; a browser makes the same allowance.
        //
        // The renegotiation attack the extension answers needs a renegotiation to carry it, and
        // SSL_OP_ALLOW_UNSAFE_LEGACY_RENEGOTIATION -- the option that would permit one against
        // such a server -- is deliberately not set. So an unpatched server can be reached, and
        // still cannot be renegotiated with.
        SSL_CTX_set_options(gCtx, SSL_OP_LEGACY_SERVER_CONNECT);
        gSslExIdx = SSL_get_ex_new_index(0, NULL, NULL, NULL, NULL);
        SSL_CTX_set_cert_verify_callback(gCtx, verify_chain, NULL);
        // Client session cache. OpenSSL's own store is server-side only, so the sessions are
        // kept by new_session_cb above; NO_INTERNAL_STORE says so explicitly rather than
        // relying on that. Without CACHE_CLIENT the callback is never invoked at all.
        SSL_CTX_set_session_cache_mode(gCtx, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL_STORE);
        SSL_CTX_sess_set_new_cb(gCtx, new_session_cb);
        // Frees the 34KB of read/write buffers an idle connection would otherwise hold. A
        // browser keeps many connections open and mostly idle, so this is the difference
        // between tens of KB and a megabyte or two of dirty pages per process.
        //
        // ACCEPT_MOVING_WRITE_BUFFER is required by sh_flush_write: a blocked SSL_write is
        // retried from our own copy of the plaintext rather than from the caller's buffer,
        // which OpenSSL otherwise refuses as SSL_R_BAD_WRITE_RETRY. Only the address moves --
        // the length and the contents are identical, which is what the mode is for.
        SSL_CTX_set_mode(gCtx, SSL_MODE_RELEASE_BUFFERS | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
        // Per-context rather than per-SSL. Harmless on connections without a client
        // identity: the callback returns 0 for "no cert".
        SSL_CTX_set_client_cert_cb(gCtx, client_cert_cb);
        // Saved before ours is installed, so sec_cb can defer to it for every check that is
        // not about a certificate this library supplied. See sec_cb.
        g_default_sec_cb = SSL_CTX_get_security_callback(gCtx);
        if (g_default_sec_cb) SSL_CTX_set_security_callback(gCtx, sec_cb);
    }
    gBioMeth = BIO_meth_new(BIO_get_new_index() | BIO_TYPE_SOURCE_SINK, "cfnetwork");
    if (gBioMeth) {
        BIO_meth_set_write(gBioMeth, bio_bwrite);
        BIO_meth_set_read(gBioMeth, bio_bread);
        BIO_meth_set_ctrl(gBioMeth, bio_ctrl);
        BIO_meth_set_create(gBioMeth, bio_create);
        BIO_meth_set_destroy(gBioMeth, bio_destroy);
    }
    g_state = (gCtx && gBioMeth) ? 1 : -1;
}
int ensure_ready(void) { pthread_once(&g_once, do_ready); return g_state; }
