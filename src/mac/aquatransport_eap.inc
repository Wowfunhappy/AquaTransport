// Apple EAP8021X consumes these private Secure Transport APIs after the TLS
// handshake to derive the MSK/EMSK. They must use the actual OpenSSL session,
// including its PRF digest, rather than the native compatibility-reporting view.
#include <openssl/kdf.h>
#include <limits.h>

static OSStatus (*o_SSLInternalMasterSecret)(SSLContextRef, void *, size_t *);
static OSStatus (*o_SSLInternalClientRandom)(SSLContextRef, void *, size_t *);
static OSStatus (*o_SSLInternalServerRandom)(SSLContextRef, void *, size_t *);
static OSStatus (*o_SSLInternal_PRF)(SSLContextRef, const void *, size_t, const void *, size_t,
                                    const void *, size_t, void *, size_t);
static OSStatus (*o_SSLGetResumableSessionInfo)(SSLContextRef, Boolean *, void *, size_t *);
static OSStatus (*o_SSLGetCipherSizes)(SSLContextRef, size_t *, size_t *, size_t *);
static OSStatus (*o_SSLSetSessionCacheTimeout)(SSLContextRef, uint32_t);
static OSStatus (*o_SecTrustEvaluateEAP)(SecTrustRef, SecTrustResultType *);
typedef void (*AQMasterSecretFunction)(SSLContextRef, const void *, void *, size_t *);
static OSStatus (*o_SSLInternalSetMasterSecretFunction)(SSLContextRef, AQMasterSecretFunction, const void *);
static OSStatus (*o_SSLInternalSetSessionTicket)(SSLContextRef, const void *, size_t);
static int eap_key_bridge_context(Shadow *);
static int eap_fast13_seed(Shadow *);
static OSStatus my_SSLGetCipherSizes(SSLContextRef,size_t *,size_t *,size_t *);

// The old tunneled-method code can only ask for master/random/PRF. For TLS 1.3
// it receives a context-bound compatibility token, usable only by the known
// EAP key-derivation labels below. It is never represented as a TLS 1.3 master
// secret to a caller outside the active native EAP method.
static int eap_key_token(Shadow*s,unsigned char token[48]){
    const unsigned char type=(unsigned char)s->eapMethod;
    const char *label="EXPORTER-AquaTransport-EAP-compatibility";
    return SSL_export_keying_material(s->ssl,token,48,label,strlen(label),&type,1,1)==1;
}

static int eap_io_callbacks(SSLReadFunc read_func, SSLWriteFunc write_func) {
    Dl_info rd, wr;
    if (!read_func || !write_func ||
        !dladdr((const void *)read_func, &rd) || !dladdr((const void *)write_func, &wr) ||
        rd.dli_fbase != wr.dli_fbase || !rd.dli_fname) return 0;
    const char *name = strrchr(rd.dli_fname, '/');
    return name && !strcmp(name + 1, "EAP8021X") &&
           strstr(rd.dli_fname, "/EAP8021X.framework/") != NULL;
}

// A native/bypassed context keeps native behavior. Once OpenSSL owns the
// handshake, never silently read unrelated secrets from its native shell.
static Shadow *eap_shadow(SSLContextRef c) {
    Shadow *s = sh_get(c);
    if (s && !s->clientBypass && (s->inited || (s->eapTLS && !s->serverSide))) return s;
    sh_release(s);
    return NULL;
}

static int eap_keys_ready(Shadow *s) {
    return s->ssl && s->state == SH_STATE_CONNECTED && SSL_is_init_finished(s->ssl) &&
           SSL_version(s->ssl) >= TLS1_VERSION && SSL_version(s->ssl) <= TLS1_2_VERSION;
}

static OSStatus eap_copy_material(Shadow *s, void *out, size_t *length, int which) {
    if (!out || !length) return errSecParam;
    int bridge=eap_key_bridge_context(s);
    if (!eap_keys_ready(s) && !(which && s->pacCallbackActive) && !bridge) return errSecBadReq;
    size_t needed = which == 0 ? 48 : 32;
    if (*length < needed) return errSecParam;
    size_t copied;
    if(which==0 && bridge){
        if(!eap_key_token(s,out)){s->eapKeyBridgeFailed=1;s->state=SH_STATE_FAILED;return ST_Internal;}
        copied=48;
    }
    else if (which == 0)
        copied = SSL_SESSION_get_master_key(SSL_get_session(s->ssl), out, needed);
    else if (which == 1) copied = SSL_get_client_random(s->ssl, out, needed);
    else copied = SSL_get_server_random(s->ssl, out, needed);
    if (copied != needed) { OPENSSL_cleanse(out, needed); return ST_Internal; }
    *length = copied;
    return noErr;
}

#define AQ_EAP_GETTER(name, which) \
static OSStatus my_##name(SSLContextRef c, void *out, size_t *length) { \
    if (!tf_on()) return o_##name(c, out, length); \
    Shadow *s = eap_shadow(c); \
    if (!s) return o_##name(c, out, length); \
    OSStatus result = eap_copy_material(s, out, length, which); \
    sh_release(s); return result; \
}
AQ_EAP_GETTER(SSLInternalMasterSecret, 0)
AQ_EAP_GETTER(SSLInternalClientRandom, 1)
AQ_EAP_GETTER(SSLInternalServerRandom, 2)
#undef AQ_EAP_GETTER

static OSStatus my_SSLInternal_PRF(SSLContextRef c, const void *secret, size_t secret_len,
                                  const void *label, size_t label_len, const void *seed,
                                  size_t seed_len, void *out, size_t out_len) {
    if (!tf_on()) return o_SSLInternal_PRF(c, secret, secret_len, label, label_len,
                                         seed, seed_len, out, out_len);
    Shadow *s = eap_shadow(c);
    if (!s) return o_SSLInternal_PRF(c, secret, secret_len, label, label_len,
                                   seed, seed_len, out, out_len);
    OSStatus result = errSecParam;
    if (!out || (!secret && secret_len) || (!label && label_len) || (!seed && seed_len) ||
        secret_len > INT_MAX || label_len > INT_MAX || seed_len > INT_MAX) goto done;
    if(eap_key_bridge_context(s)){
        unsigned char token[48],random[64],material[128];
        result=errSecParam;
        if(secret_len==48 && seed_len==64 && eap_key_token(s,token) &&
            SSL_get_client_random(s->ssl,random+((s->eapMethod==43 || s->eapMethod==55)?32:0),32)==32 && SSL_get_server_random(s->ssl,random+((s->eapMethod==43 || s->eapMethod==55)?0:32),32)==32 &&
            !CRYPTO_memcmp(secret,token,48) && !CRYPTO_memcmp(seed,random,64)){
            const unsigned char type=(unsigned char)s->eapMethod;
            int key_label=(s->eapMethod==25 && label_len==21 && !memcmp(label,"client EAP encryption",21)) ||
                (s->eapMethod==21 && label_len==20 && !memcmp(label,"ttls keying material",20));
            if(key_label && out_len<=sizeof material){
                const char *name="EXPORTER_EAP_TLS_Key_Material";
                if(SSL_export_keying_material(s->ssl,material,sizeof material,name,strlen(name),&type,1,1)==1){memcpy(out,material,out_len);result=noErr;}
                else result=ST_Internal;
            }else if(s->eapMethod==21 && label_len==14 && !memcmp(label,"ttls challenge",14) && (out_len==9 || out_len==17)){
                result=SSL_export_keying_material(s->ssl,out,out_len,"ttls challenge",14,NULL,0,0)==1?noErr:ST_Internal;
            }else if((s->eapMethod==43 || s->eapMethod==55) && label_len==13 && !memcmp(label,"key expansion",13)){
                size_t mac=0,key=0,iv=0;
                if(my_SSLGetCipherSizes(c,&mac,&key,&iv)==noErr && out_len==2*(mac+key+iv)+72 && eap_fast13_seed(s)){
                    memset(out,0,out_len);if(s->eapMethod!=55)memcpy((unsigned char*)out+2*(mac+key+iv),s->fastSIMCK,40);result=noErr;
                }
            }
        }
        OPENSSL_cleanse(token,sizeof token);OPENSSL_cleanse(random,sizeof random);OPENSSL_cleanse(material,sizeof material);
        if(result!=noErr){s->eapKeyBridgeFailed=1;s->state=SH_STATE_FAILED;}
        goto done;
    }
    result = errSecBadReq;
    if (!eap_keys_ready(s)) goto done;
    const EVP_MD *digest = SSL_version(s->ssl) < TLS1_2_VERSION ? EVP_md5_sha1() :
                           SSL_CIPHER_get_handshake_digest(SSL_get_current_cipher(s->ssl));
    // Older cipher definitions carry the pre-1.2 "default" MD5/SHA-1 marker.
    // TLS 1.2 replaces that default with SHA-256 even for AES-CBC/SHA-1 suites.
    if (SSL_version(s->ssl) == TLS1_2_VERSION && digest && EVP_MD_type(digest) == NID_md5_sha1)
        digest = EVP_sha256();
    result = ST_Internal;
    if (!digest) goto done;
    if (!out_len) { result = noErr; goto done; }
    EVP_PKEY_CTX *prf = EVP_PKEY_CTX_new_id(EVP_PKEY_TLS1_PRF, NULL);
    if (!prf) goto done;
    size_t size = out_len;
    if (EVP_PKEY_derive_init(prf) > 0 && EVP_PKEY_CTX_set_tls1_prf_md(prf, digest) > 0 &&
        EVP_PKEY_CTX_set1_tls1_prf_secret(prf, secret, (int)secret_len) > 0 &&
        (!label_len || EVP_PKEY_CTX_add1_tls1_prf_seed(prf, label, (int)label_len) > 0) &&
        (!seed_len || EVP_PKEY_CTX_add1_tls1_prf_seed(prf, seed, (int)seed_len) > 0) &&
        EVP_PKEY_derive(prf, out, &size) > 0 && size == out_len) result = noErr;
    else OPENSSL_cleanse(out, out_len);
    EVP_PKEY_CTX_free(prf);
    if(result==noErr && s->eapMethod==43 && label_len==13 && !memcmp(label,"key expansion",13)){
        size_t mac=0,key=0,iv=0;
        if(my_SSLGetCipherSizes(c,&mac,&key,&iv)==noErr && out_len==2*(mac+key+iv)+72){
            memcpy(s->fastSIMCK,(unsigned char*)out+2*(mac+key+iv),40);
            memcpy(s->fastNativeSIMCK,s->fastSIMCK,40);s->fastSeedReady=1;
        }
    }
done:
    sh_release(s);
    return result;
}

static OSStatus my_SSLGetResumableSessionInfo(SSLContextRef c, Boolean *resumed,
                                            void *session_id, size_t *length) {
    if (!tf_on()) return o_SSLGetResumableSessionInfo(c, resumed, session_id, length);
    Shadow *s = eap_shadow(c);
    if (!s) return o_SSLGetResumableSessionInfo(c, resumed, session_id, length);
    OSStatus result = errSecParam;
    if (!resumed || !session_id || !length || *length < 32) goto done;
    result = errSecBadReq;
    // Session IDs/resumption status remain meaningful for ordinary TLS 1.3
    // callers too; only the legacy master-secret/PRF APIs stop at TLS 1.2.
    if (!s->ssl || s->state != SH_STATE_CONNECTED || !SSL_is_init_finished(s->ssl)) goto done;
    *resumed = SSL_session_reused(s->ssl) ? true : false;
    *length = 0;
    if (*resumed) {
        unsigned size = 0;
        const unsigned char *id = SSL_SESSION_get_id(SSL_get_session(s->ssl), &size);
        if (size > 32) { result = ST_Internal; goto done; }
        if (size) memcpy(session_id, id, size);
        *length = size;
    }
    result = noErr;
done:
    sh_release(s); return result;
}

static OSStatus my_SSLGetCipherSizes(SSLContextRef c, size_t *mac, size_t *key, size_t *iv) {
    if (!tf_on()) return o_SSLGetCipherSizes(c, mac, key, iv);
    Shadow *s = eap_shadow(c);
    if (!s) return o_SSLGetCipherSizes(c, mac, key, iv);
    OSStatus result = errSecParam;
    if (!mac || !key || !iv) goto done;
    result = errSecBadReq;
    if (!eap_keys_ready(s) && !s->pacCallbackActive && !eap_key_bridge_context(s)) goto done;
    const SSL_CIPHER *suite = SSL_get_current_cipher(s->ssl);
    if (!suite) suite = SSL_get_pending_cipher(s->ssl);
    if (!suite) goto done;
    const EVP_CIPHER *cipher = EVP_get_cipherbynid(SSL_CIPHER_get_cipher_nid(suite));
    int digest_id = SSL_CIPHER_get_digest_nid(suite);
    const EVP_MD *digest = digest_id == NID_undef ? NULL : EVP_get_digestbynid(digest_id);
    result = ST_Internal;
    if (!cipher || (digest_id != NID_undef && !digest)) goto done;
    int mode = EVP_CIPHER_mode(cipher);
    *mac = digest ? (size_t)EVP_MD_size(digest) : 0;
    *key = (size_t)EVP_CIPHER_key_length(cipher);
    *iv = mode == EVP_CIPH_GCM_MODE || mode == EVP_CIPH_CCM_MODE ? 4 : (size_t)EVP_CIPHER_iv_length(cipher);
    if (tf_debug()) tf_log("EAP cipher sizes: %s mac=%zu key=%zu iv=%zu", SSL_CIPHER_get_name(suite), *mac, *key, *iv);
    result = noErr;
done:
    sh_release(s); return result;
}

static OSStatus my_SSLSetSessionCacheTimeout(SSLContextRef c, uint32_t timeout) {
    if (!tf_on() || ensure_ready() != 1) return o_SSLSetSessionCacheTimeout(c, timeout);
    OSStatus result = o_SSLSetSessionCacheTimeout(c, timeout);
    if (result == noErr) {
        Shadow *s = sh_create(c);
        if (s) { s->sessionTimeout = timeout; sh_release(s); }
    }
    return result;
}

// Preserve the caller's PAC callback/ticket in the OpenSSL context. There is
// no native fallback: the callback reads the same randoms used on the wire.
static OSStatus my_SSLInternalSetMasterSecretFunction(SSLContextRef c,
                                 AQMasterSecretFunction function, const void *arg) {
    if (!tf_on() || ensure_ready() != 1) return o_SSLInternalSetMasterSecretFunction(c, function, arg);
    if (!c) return errSecParam;
    Shadow *s = sh_create(c);
    if (!s) return errSecAllocate;
    OSStatus result = errSecBadReq;
    if (!s->inited) {
        result = o_SSLInternalSetMasterSecretFunction(c, function, arg);
        if (result == noErr) { s->pacMaster = function; s->pacArgument = arg; }
    }
    sh_release(s); return result;
}
static OSStatus my_SSLInternalSetSessionTicket(SSLContextRef c, const void *ticket, size_t length) {
    if (!tf_on() || ensure_ready() != 1) return o_SSLInternalSetSessionTicket(c, ticket, length);
    if (!c || (!ticket && length) || length > 65535) return errSecParam;
    Shadow *s = sh_create(c);
    if (!s) return errSecAllocate;
    OSStatus result = errSecBadReq;
    if (!s->inited) {
        result = o_SSLInternalSetSessionTicket(c, ticket, length);
        if (result == noErr) {
            unsigned char *copy = length ? malloc(length) : NULL;
            if (length && !copy) result = errSecAllocate;
            else {
                if (length) memcpy(copy, ticket, length);
                if (s->pacTicket) { OPENSSL_cleanse(s->pacTicket, s->pacTicketLen); free(s->pacTicket); }
                s->pacTicket = copy; s->pacTicketLen = length;
            }
        }
    }
    sh_release(s); return result;
}

// The old EAP-TLS plugin already handles fragmentation and certificate trust.
// Hold its handshake at would-block while receiving TLS 1.3 post-handshake
// records; the dispatch adapter ACKs the protected success indication and
// supplies exporter-derived keys through the EAP module API.
static OSStatus eap_tls13_finish(Shadow *s) {
    ++s->eapReadEpoch;
    if (s->eapProtectedSuccess) return errSSLWouldBlock;
    int success=0;
    for(;;){
        ERR_clear_error();                // see the note above my_SSLRead
        unsigned char byte[2];int count=SSL_read(s->ssl,byte,sizeof byte);
        if(count==1 && byte[0]==0 && !success){success=1;continue;}
        if(count<=0){
            int error=SSL_get_error(s->ssl,count);
            if(error==SSL_ERROR_WANT_READ || error==SSL_ERROR_WANT_WRITE){
                s->eapProtectedSuccess=success;
                s->state=success?SH_STATE_CONNECTED:SH_STATE_HANDSHAKING;
                return errSSLWouldBlock;
            }
        }
        break;
    }
    s->state = SH_STATE_FAILED;
    return ST_ClosedAbort;
}

// Legacy Apple's authenticated PAC request omits the Request-Action TLV.
// Standards-conforming servers ignore the bare PAC-Type request. Add the
// missing action only to that exact FAST request, outside the compound-MAC TLV.
static size_t eap_fast_pac_request(const Shadow *s,const void *data,size_t length,unsigned char **out){
    *out=NULL;
    if(s->eapMethod!=43 || !data || length>16378)return 0;
    const unsigned char *bytes=data;size_t offset=0;int request=0,action=0;
    while(offset+4<=length){
        unsigned type=(((unsigned)bytes[offset]<<8)|bytes[offset+1])&0x3fff;
        size_t n=((size_t)bytes[offset+2]<<8)|bytes[offset+3];
        if(n>length-offset-4)return 0;
        if(type==19)action=1;
        if(type==11 && n==6 && bytes[offset+4]==0 && bytes[offset+5]==10 &&
           bytes[offset+6]==0 && bytes[offset+7]==2 && bytes[offset+8]==0 && bytes[offset+9]==1)request=1;
        offset+=4+n;
    }
    if(offset!=length || !request || action)return 0;
    unsigned char *copy=malloc(length+6);if(!copy)return (size_t)-1;
    const unsigned char process_tlv[]={0x80,19,0,2,0,1};
    memcpy(copy,process_tlv,6);memcpy(copy+6,data,length);*out=copy;return 6;
}
