// Adapt the exported EAP module boundary, retaining Apple's packet parser,
// inner methods, certificate policies, and user-interaction machinery.
#include "aquatransport_eap_abi.h"
static void*eap_key_hook(void*,AQEAPPlugin*,int*,int);
#include <openssl/sha.h>
#include <openssl/ocsp.h>
#include <time.h>
extern void *aq_eap_pwd_introspect(const char *);
extern void *aq_eap_pwd_key(AQEAPPlugin *,int *,int,int);
extern int aq_eap_pwd_emsk(AQEAPPlugin *,unsigned char [64]);
int aq_eap_pwd_inner_active(AQEAPPlugin *);

// The engine links CoreFoundation lazily; runtime strings avoid introducing
// constant-string class/data imports into every Security client at startup.
static CFTypeRef eap_property(CFDictionaryRef properties, const char *name) {
    if (!properties) return NULL;
    CFStringRef key=CFStringCreateWithCString(NULL,name,kCFStringEncodingUTF8);
    if (!key) return NULL;
    CFTypeRef value=CFDictionaryGetValue(properties,key);CFRelease(key);return value;
}
static int eap_string_is(CFTypeRef value,const char *text) {
    if(!value || CFGetTypeID(value)!=CFStringGetTypeID())return 0;
    CFStringRef expected=CFStringCreateWithCString(NULL,text,kCFStringEncodingUTF8);
    int equal=expected && CFEqual(value,expected);if(expected)CFRelease(expected);return equal;
}
static int eap_boolean_true(CFTypeRef value){
    return value && CFGetTypeID(value)==CFBooleanGetTypeID() && CFBooleanGetValue(value);
}
static void eap_set_property(CFMutableDictionaryRef properties,const char *name,CFTypeRef value){
    CFStringRef key=CFStringCreateWithCString(NULL,name,kCFStringEncodingUTF8);
    if(key){CFDictionarySetValue(properties,key,value);CFRelease(key);}
}

static const char *const eap_providers[] = {
    "/System/Library/PrivateFrameworks/EAP8021X.framework/Versions/A/EAP8021X", NULL
};
static int32_t (*eap_init_original)(void *, AQEAPPlugin *, CFArrayRef *, int32_t *);
static uint32_t (*eap_process_original)(void *, AQEAPPlugin *, const AQEAPPacket *, AQEAPPacket **, int32_t *, int32_t *);
static void (*eap_free_original)(void *, AQEAPPlugin *);
static void *(*eap_session_key_original)(void *, AQEAPPlugin *, int *);
static void *(*eap_server_key_original)(void *, AQEAPPlugin *, int *);
static uint32_t (*eap_type_original)(void *);
static void *(*eap_lookup_original)(uint32_t);
static void (*eap_free_packet_original)(void *, AQEAPPlugin *, AQEAPPacket *);
static CFArrayRef (*eap_required_original)(void *, AQEAPPlugin *);
static CFDictionaryRef (*eap_publish_original)(void *, AQEAPPlugin *);
typedef void *(*AQEAPIntrospect)(const char *);
static AQEAPIntrospect eap_introspect_original[256];
extern AQEAPIntrospect aq_eap_extra_introspect(unsigned);
static int eap_extra_owned(unsigned type){
    AQEAPIntrospect method=aq_eap_extra_introspect(type);
    return type<256 && method && eap_introspect_original[type]==method;
}
static uint32_t (*eap_add_original)(AQEAPIntrospect);
static pthread_once_t eap_original_once = PTHREAD_ONCE_INIT;
static void eap_resolve(void) {
    eap_init_original = fishhook_resolve(eap_providers, "EAPClientModulePluginInit");
    eap_process_original = fishhook_resolve(eap_providers, "EAPClientModulePluginProcess");
    eap_free_original = fishhook_resolve(eap_providers, "EAPClientModulePluginFree");
    eap_session_key_original = fishhook_resolve(eap_providers, "EAPClientModulePluginSessionKey");
    eap_server_key_original = fishhook_resolve(eap_providers, "EAPClientModulePluginServerKey");
    eap_type_original = fishhook_resolve(eap_providers, "EAPClientModulePluginEAPType");
    eap_lookup_original = fishhook_resolve(eap_providers, "EAPClientModuleLookup");
    eap_free_packet_original = fishhook_resolve(eap_providers, "EAPClientModulePluginFreePacket");
    eap_required_original = fishhook_resolve(eap_providers, "EAPClientModulePluginRequireProperties");
    eap_publish_original = fishhook_resolve(eap_providers, "EAPClientModulePluginPublishProperties");
    eap_add_original = fishhook_resolve(eap_providers, "EAPClientModuleAddBuiltinModule");
}

typedef struct AQTEAP AQTEAP;
typedef struct AQEAPState {
    AQEAPPlugin *plugin;
    SecIdentityRef identity_hold;
    unsigned method, references, peap_version;
    SSLContextRef context;
    unsigned char keys[128], request_hash[32];
    int keys_ready, authenticated, failed;
    AQEAPPacket *response;
    size_t response_size;
    uint32_t response_state, response_generation;
    int32_t response_status, response_error;
    int ttls_eap, inner_success;
    int peap_custom, inner_initialized;
    int32_t inner_status, inner_error;
    int native_pending, native_resume_handshake;
    unsigned empty_prompts;
    uint32_t native_generation;
    uint8_t current_identifier;
    AQEAPPacket *pending_inner;
    uint32_t pending_generation;
    unsigned inner_type;
    void *inner_module;
    AQEAPPlugin inner_plugin;
    CFArrayRef inner_required;
    CFMutableDictionaryRef inner_properties;
    uint32_t inner_generation;
    unsigned char *avps, *inner_packet, *cipher_output;
    size_t avps_size, inner_packet_size, cipher_size, cipher_offset;
    unsigned char *transport_wire,*transport_output;
    size_t transport_size,transport_expected,transport_output_size;
    AQTEAP *teap;
    struct AQEAPState *parent;
    struct AQEAPState *next;
} AQEAPState;
static int eap_peap_inner_step(AQEAPState *,Shadow *,const AQEAPPacket *,int32_t *,int32_t *);
static Shadow *eap_state_shadow(AQEAPState *);
static void *eap_teap_introspect(const char *);
static AQEAPPlugin *eap_method_source(AQEAPState *);
static int eap_teap_append_control(AQEAPState *,Shadow *);
static void eap_teap_hold_control(AQEAPState *,int);
// Whether the client can answer EAP-TLS. The default settings list that type even when the
// user has only a name and password, and the server may offer it before a password method.
static int eap_has_certificate(const AQEAPPlugin *p){
    return p->sec_identity || eap_property(p->properties,"TLSIdentityHandle");
}
static int eap_teap_queue_payload(AQEAPState *,const void *,size_t);
static int eap_teap_update_source(AQEAPState *);
static int eap_credentials_refused(AQEAPState *,Shadow *);
static int32_t eap_init_hook(void *,AQEAPPlugin *,CFArrayRef *,int32_t *);
static void eap_free_hook(void *,AQEAPPlugin *);
static uint32_t eap_process_hook(void *,AQEAPPlugin *,const AQEAPPacket *,AQEAPPacket **,int32_t *,int32_t *);
#include "aquatransport_eap_ttls.inc"
#include "aquatransport_eap_transport.inc"
static AQEAPState *eap_states;
static pthread_mutex_t eap_states_lock = PTHREAD_MUTEX_INITIALIZER;
typedef struct { AQEAPState *state; AQEAPPlugin *plugin; unsigned depth; } AQEAPFrame;
static pthread_key_t eap_frame_key;
static pthread_once_t eap_frame_once = PTHREAD_ONCE_INIT;
static void eap_frame_init(void) { pthread_key_create(&eap_frame_key, NULL); }
static int eap_key_bridge_context(Shadow*s){
    if(!s || !s->ssl || (s->eapMethod!=21 && s->eapMethod!=25 && s->eapMethod!=43 && s->eapMethod!=55) ||
       (SSL_version(s->ssl)!=TLS1_3_VERSION && s->eapMethod!=55) ||
       s->state!=SH_STATE_CONNECTED || !SSL_is_init_finished(s->ssl) || (s->breakAuth && !s->approved))return 0;
    pthread_once(&eap_frame_once,eap_frame_init);AQEAPFrame*frame=pthread_getspecific(eap_frame_key);
    return frame && frame->plugin==s->eapOwner;
}

static AQEAPState *eap_state_get(AQEAPPlugin *plugin) {
    pthread_mutex_lock(&eap_states_lock);
    AQEAPState *s = eap_states;
    while (s && s->plugin != plugin) s = s->next;
    if (s) ++s->references;
    pthread_mutex_unlock(&eap_states_lock);
    return s;
}
static void eap_state_release(AQEAPState *s) {
    if (!s) return;
    pthread_mutex_lock(&eap_states_lock);
    int dead = --s->references == 0;
    pthread_mutex_unlock(&eap_states_lock);
    if (dead) {
        eap_ttls_clear(s);
        if(s->identity_hold)CFRelease(s->identity_hold);
        free(s->response); OPENSSL_cleanse(s, sizeof *s); free(s);
    }
}
static AQEAPFrame *eap_frame_enter(AQEAPFrame *frame) {
    pthread_once(&eap_frame_once, eap_frame_init);
    AQEAPFrame *previous = pthread_getspecific(eap_frame_key);
    frame->depth=previous?previous->depth+1:1;
    pthread_setspecific(eap_frame_key, frame);
    return previous;
}
static void eap_hash_field(SHA256_CTX *hash, const void *bytes, size_t length) {
    SHA256_Update(hash, &length, sizeof length);
    if (length) SHA256_Update(hash, bytes, length);
}
static int eap_scope_key_order(const void *a,const void *b){
    return (int)CFStringCompare(*(const CFStringRef*)a,*(const CFStringRef*)b,0);
}
static int eap_scope_value(SHA256_CTX *hash,CFTypeRef value,unsigned depth){
    if(!value || depth>32)return 0;
    CFTypeID type=CFGetTypeID(value);
    if(type==CFDictionaryGetTypeID()){
        CFIndex count=CFDictionaryGetCount(value);unsigned char tag=1;
        if(count<0 || count>65535)return 0;
        eap_hash_field(hash,&tag,1);eap_hash_field(hash,&count,sizeof count);
        const void **keys=count?malloc((size_t)count*sizeof *keys):NULL;
        if(count && !keys)return 0;
        CFDictionaryGetKeysAndValues(value,keys,NULL);int ok=1;
        for(CFIndex i=0;i<count;i++)if(CFGetTypeID(keys[i])!=CFStringGetTypeID()){ok=0;break;}
        if(ok){
            qsort(keys,(size_t)count,sizeof *keys,eap_scope_key_order);
            for(CFIndex i=0;i<count;i++)if(!eap_scope_value(hash,keys[i],depth+1) ||
                !eap_scope_value(hash,CFDictionaryGetValue(value,keys[i]),depth+1)){ok=0;break;}
        }
        free(keys);return ok;
    }
    if(type==CFArrayGetTypeID()){
        CFIndex count=CFArrayGetCount(value);unsigned char tag=2;
        if(count<0 || count>65535)return 0;
        eap_hash_field(hash,&tag,1);eap_hash_field(hash,&count,sizeof count);
        for(CFIndex i=0;i<count;i++)if(!eap_scope_value(hash,CFArrayGetValueAtIndex(value,i),depth+1))return 0;
        return 1;
    }
    // Scalar property-list encodings are deterministic. Dictionaries are
    // sorted above because binary plists retain their hash-table iteration
    // order, which can change after a harmless insertion/removal.
    CFDataRef encoded=CFPropertyListCreateData(NULL,value,kCFPropertyListBinaryFormat_v1_0,0,NULL);
    if(!encoded)return 0;
    unsigned char tag=3;eap_hash_field(hash,&tag,1);
    eap_hash_field(hash,CFDataGetBytePtr(encoded),(size_t)CFDataGetLength(encoded));CFRelease(encoded);return 1;
}
// Stands in for a password that the native TTLS plugin demands and nothing uses.
static const uint8_t eap_stand_in_password[]="x";
static int eap_scope_hash(AQEAPPlugin *p, unsigned method, unsigned char out[32]) {
    if ((!p->unique_id && p->unique_id_length) || (!p->username && p->username_length) ||
        (!p->password && p->password_length)) return 0;
    SHA256_CTX hash;
    SHA256_Init(&hash);
    eap_hash_field(&hash, &method, sizeof method);
    uid_t uid = geteuid(); eap_hash_field(&hash, &uid, sizeof uid);
    eap_hash_field(&hash, &p->system_mode, sizeof p->system_mode);
    eap_hash_field(&hash, p->unique_id, p->unique_id_length);
    eap_hash_field(&hash, p->username, p->username_length);
    eap_hash_field(&hash, p->password, p->password==eap_stand_in_password ? 0 : p->password_length);
    if(p->sec_identity){
        SecCertificateRef certificate=NULL;
        if(SecIdentityCopyCertificate(p->sec_identity,&certificate)!=noErr || !certificate){OPENSSL_cleanse(&hash,sizeof hash);return 0;}
        CFDataRef encoded=SecCertificateCopyData(certificate);CFRelease(certificate);
        if(!encoded){OPENSSL_cleanse(&hash,sizeof hash);return 0;}
        eap_hash_field(&hash,CFDataGetBytePtr(encoded),(size_t)CFDataGetLength(encoded));CFRelease(encoded);
    }
    if(p->properties && !eap_scope_value(&hash,p->properties,0)){OPENSSL_cleanse(&hash,sizeof hash);return 0;}
    SHA256_Final(out, &hash);
    return 1;
}
static int eap_version_property(CFDictionaryRef properties,const char *name,int fallback){
    CFTypeRef value=eap_property(properties,name);if(!value)return fallback;
    if(eap_string_is(value,"1.0"))return TLS1_VERSION;
    if(eap_string_is(value,"1.1"))return TLS1_1_VERSION;
    if(eap_string_is(value,"1.2"))return TLS1_2_VERSION;
    if(eap_string_is(value,"1.3"))return TLS1_3_VERSION;
    return -1;
}
static int eap_state_scope(AQEAPState *state,unsigned char out[32],unsigned depth){
    if(depth>4 || !eap_scope_hash(state->plugin,state->method,out))return 0;
    if(state->parent){
        unsigned char parent[32],certificate[32]={0};unsigned length=0;
        if(!eap_state_scope(state->parent,parent,depth+1))return 0;
        Shadow *outer=eap_state_shadow(state->parent);
        if(outer && outer->clientX509 && (!X509_digest(outer->clientX509,EVP_sha256(),certificate,&length) || length!=32)){sh_release(outer);return 0;}
        sh_release(outer);SHA256_CTX hash;SHA256_Init(&hash);
        SHA256_Update(&hash,"nested EAP",10);SHA256_Update(&hash,parent,32);SHA256_Update(&hash,certificate,32);SHA256_Update(&hash,out,32);SHA256_Final(out,&hash);
        OPENSSL_cleanse(parent,sizeof parent);
    }
    return 1;
}
static void eap_attach_context(Shadow *s) {
    pthread_once(&eap_frame_once, eap_frame_init);
    AQEAPFrame *frame = pthread_getspecific(eap_frame_key);
    if (!frame || !frame->state) return;
    AQEAPState *state = frame->state;
    AQEAPPlugin *p = state->plugin;
    s->eapMethod = state->method;
    s->eapNested = state->parent!=NULL;
    s->eapOwner = p;
    s->peapVersion=state->peap_version;
    s->eapMinimum=eap_version_property(p->properties,"TLSMinimumVersion",s->eapMethod==55?TLS1_2_VERSION:TLS1_VERSION);
    if(s->eapMethod==55 && s->eapMinimum>0 && s->eapMinimum<TLS1_2_VERSION)s->eapMinimum=TLS1_2_VERSION;
    s->eapMaximum=eap_version_property(p->properties,"TLSMaximumVersion",TLS1_3_VERSION);
    if(s->eapMethod==43 && eap_boolean_true(eap_property(p->properties,"EAPFASTUsePAC")) &&
       eap_boolean_true(eap_property(p->properties,"EAPFASTProvisionPAC")) && s->eapMaximum>TLS1_2_VERSION)
        s->eapMaximum=TLS1_2_VERSION;
    s->eapSecurity192=eap_boolean_true(eap_property(p->properties,"TLSRequire192BitSecurity"));
    s->eapSuiteB128=eap_boolean_true(eap_property(p->properties,"TLSRequireSuiteB128BitSecurity"));
    if((s->eapSecurity192 || s->eapSuiteB128) && s->eapMinimum>0 && s->eapMinimum<TLS1_2_VERSION)s->eapMinimum=TLS1_2_VERSION;
    s->eapConfigurationInvalid=((s->eapSecurity192 || s->eapSuiteB128) && s->eapMethod!=13) || s->eapMinimum<0 || s->eapMaximum<0 || s->eapMinimum>s->eapMaximum;
    state->context = s->ctx;
    state->keys_ready = state->authenticated = 0;
    state->failed=0;state->native_pending=state->native_resume_handshake=0;state->empty_prompts=0;
    eap_ttls_clear(state);
    OPENSSL_cleanse(state->keys, sizeof state->keys);
    free(state->response); state->response = NULL; state->response_size = 0;
    s->eapScopeValid = eap_state_scope(state,s->eapScope,0);
}

static Shadow *eap_state_shadow(AQEAPState *state) {
    Shadow *s = state && state->context ? sh_get(state->context) : NULL;
    if (s && s->eapOwner != state->plugin) { sh_release(s); s = NULL; }
    return s;
}

// Whether the server supplied a status, signed for this certificate's issuer, that
// says it is revoked. The status is optional: most authentication servers send none,
// and a missing, stale or unverifiable one says nothing about the certificate.
static int eap_certificate_revoked(Shadow*s,X509*certificate,X509*issuer,STACK_OF(X509)*chain){
    unsigned char digest[32];unsigned length=0;
    if(!X509_digest(certificate,EVP_sha256(),digest,&length) || length!=32)return 0;
    AQEAPStatus*entry=s->eapStatus;
    while(entry && CRYPTO_memcmp(entry->certificate,digest,32))entry=entry->next;
    if(!entry)return 0;
    const unsigned char *p=entry->response;
    OCSP_RESPONSE *response=d2i_OCSP_RESPONSE(NULL,&p,(long)entry->responseLength);
    OCSP_BASICRESP *basic=NULL;X509_STORE *store=NULL;int revoked=0;
    if(!response || OCSP_response_status(response)!=OCSP_RESPONSE_STATUS_SUCCESSFUL)goto done;
    basic=OCSP_response_get1_basic(response);store=X509_STORE_new();
    if(!basic || !store || !X509_STORE_add_cert(store,issuer) ||
        !X509_STORE_set_flags(store,X509_V_FLAG_PARTIAL_CHAIN) || OCSP_basic_verify(basic,chain,store,0)!=1){if(tf_debug())tf_log("EAP OCSP: response signature/issuer validation failed");goto done;}
    for(int i=0;i<OCSP_resp_count(basic) && !revoked;i++){
        OCSP_SINGLERESP *single=OCSP_resp_get0(basic,i);
        const OCSP_CERTID *id=OCSP_SINGLERESP_get0_id(single);ASN1_OBJECT *algorithm=NULL;
        if(!OCSP_id_get0_info(NULL,&algorithm,NULL,NULL,(OCSP_CERTID*)id))continue;
        const EVP_MD *md=EVP_get_digestbynid(OBJ_obj2nid(algorithm));if(!md)continue;
        OCSP_CERTID *expected=OCSP_cert_to_id(md,certificate,issuer);
        int match=expected && OCSP_id_cmp(expected,id)==0;OCSP_CERTID_free(expected);
        revoked=match && OCSP_single_get0_status(single,NULL,NULL,NULL,NULL)==V_OCSP_CERTSTATUS_REVOKED;
    }
done:
    ERR_clear_error();
    X509_STORE_free(store);OCSP_BASICRESP_free(basic);OCSP_RESPONSE_free(response);return revoked;
}
static int eap_chain_revoked(Shadow*s,STACK_OF(X509)*chain){
    for(int i=0;chain && i<sk_X509_num(chain);i++){
        X509*certificate=sk_X509_value(chain,i);
        for(int j=0;j<sk_X509_num(chain);j++){
            X509*issuer=sk_X509_value(chain,j);
            if(i!=j && X509_check_issued(issuer,certificate)==X509_V_OK && eap_certificate_revoked(s,certificate,issuer,chain))return 1;
        }
    }
    return 0;
}
// The presented chain, for a server that the user approved without a trusted path.
static int eap_presented_revoked(Shadow*s){
    return s->eapStatus && eap_chain_revoked(s,SSL_get_peer_cert_chain(s->ssl));
}
// The path that Security verified, which includes an anchor the server need not send.
static int eap_path_revoked(Shadow*s,SecTrustRef trust){
    if(!s->eapStatus)return 0;
    CFArrayRef verified=NULL;SecTrustResultType trust_result;
    CSSM_TP_APPLE_EVIDENCE_INFO *evidence=NULL;
    // SecTrustGetCertificateAtIndex arrived in 10.7; GetResult supplies the
    // evaluated path on every supported OS, including Snow Leopard.
    if(SecTrustGetResult(trust,&trust_result,&verified,&evidence)!=noErr || !verified)return 0;
    STACK_OF(X509)*chain=sk_X509_new_null();int revoked=0;
    for(CFIndex i=0;chain && i<CFArrayGetCount(verified) && i<32;i++){
        SecCertificateRef cert=(SecCertificateRef)CFArrayGetValueAtIndex(verified,i);
        CFDataRef der=cert?SecCertificateCopyData(cert):NULL;if(!der)continue;
        const unsigned char*p=CFDataGetBytePtr(der);X509*x=d2i_X509(NULL,&p,CFDataGetLength(der));CFRelease(der);
        if(x && !sk_X509_push(chain,x))X509_free(x);
    }
    if(chain){revoked=eap_chain_revoked(s,chain);sk_X509_pop_free(chain,X509_free);}
    CFRelease(verified);return revoked;
}
static OSStatus eap_trust_evaluate(SecTrustRef trust,SecTrustResultType *result){
    if(!tf_on())return o_SecTrustEvaluateEAP(trust,result);
    OSStatus status=o_SecTrustEvaluateEAP(trust,result);
    if(status || !result || tf_reentrant() || (*result!=kSecTrustResultUnspecified && *result!=kSecTrustResultProceed))return status;
    pthread_once(&eap_frame_once,eap_frame_init);AQEAPFrame*frame=pthread_getspecific(eap_frame_key);
    Shadow*s=frame?eap_state_shadow(frame->state):NULL;
    if(s && !s->clientBypass && (s->eapSecurity192 || s->eapSuiteB128)){
        CFArrayRef chain=NULL;SecTrustResultType native_result;CSSM_TP_APPLE_EVIDENCE_INFO*evidence=NULL;
        int valid=SecTrustGetResult(trust,&native_result,&chain,&evidence)==noErr && chain && CFArrayGetCount(chain)>0 && CFArrayGetCount(chain)<=32,type=0;
        if(valid && s->eapSuiteB128)valid=ossl_eap_suiteb_trust_policy(chain);
        for(CFIndex i=0;valid && s->eapSecurity192 && i<CFArrayGetCount(chain);i++){
            CFDataRef der=SecCertificateCopyData((SecCertificateRef)CFArrayGetValueAtIndex(chain,i));
            valid=der && ossl_eap_certificate_policy(CFDataGetBytePtr(der),(size_t)CFDataGetLength(der),&type);if(der)CFRelease(der);
        }
        if(chain)CFRelease(chain);if(!valid)*result=kSecTrustResultFatalTrustFailure;
    }
    if(s && s->ssl && s->state==SH_STATE_PEER_AUTH && s->eapMethod && SSL_version(s->ssl)==TLS1_3_VERSION && eap_path_revoked(s,trust)){
        *result=kSecTrustResultFatalTrustFailure;
        tf_log("EAP: the server's certificate is revoked");
    }
    sh_release(s);return status;
}

static int32_t eap_init_hook(void *module, AQEAPPlugin *plugin, CFArrayRef *required, int32_t *error) {
    pthread_once(&eap_original_once, eap_resolve);
    if (!eap_init_original || !eap_type_original) return 8;
    if (!plugin) return eap_init_original(module, plugin, required, error);
    unsigned method=eap_type_original(module);
    if(method==55 && eap_introspect_original[55]!=eap_teap_introspect)return eap_init_original(module,plugin,required,error);
    if(method!=13 && method!=21 && method!=25 && method!=43 && method!=55)return eap_init_original(module,plugin,required,error);
    pthread_once(&eap_frame_once,eap_frame_init);AQEAPFrame *parent=pthread_getspecific(eap_frame_key);
    if(parent && parent->depth>=4){if(error)*error=0;return 5;}
    AQEAPState *state = calloc(1, sizeof *state);
    if (!state) return 2;
    state->plugin = plugin; state->method = method; state->references = 1;
    if(plugin->sec_identity)state->identity_hold=(SecIdentityRef)CFRetain(plugin->sec_identity);
    if(parent && parent->plugin!=plugin)state->parent=parent->state;
    CFTypeRef inner = eap_property(plugin->properties,"TTLSInnerAuthentication");
    state->ttls_eap = state->method == 21 && eap_string_is(inner,"EAP");
    AQEAPFrame frame = {state,plugin,0}, *previous = eap_frame_enter(&frame);
    int32_t result = eap_init_original(module, plugin, required, error);
    pthread_setspecific(eap_frame_key, previous);
    // The client keeps a method only once it has started. One that needs input starts
    // again after the user has answered, without being freed.
    if (result) { eap_state_release(state); return result; }
    pthread_mutex_lock(&eap_states_lock);
    state->next = eap_states; eap_states = state;
    pthread_mutex_unlock(&eap_states_lock);
    return result;
}

// Delivers a message held back by eap_fast_hold_binding, once the native plugin
// has answered the placeholder. The plugin processes its tunnel again when a
// packet repeats the last identifier.
static uint32_t eap_fast_replay(void *module,AQEAPPlugin *plugin,AQEAPState *state,const AQEAPPacket *input,
                                uint32_t result,AQEAPPacket **output,int32_t *status,int32_t *error){
    Shadow *s=eap_state_shadow(state);
    if(!s || !s->fastHeld || result==2 || *status || !input || input->code!=1){sh_release(s);return result;}
    if(*output)eap_free_packet_original(module,plugin,*output);
    *output=NULL;
    AQEAPMemory *io=(AQEAPMemory*)s->conn;
    if(!io || !io->write || io->write->data || s->fastSuppressPayload || !s->fastInnerType){*status=17;sh_release(s);return 2;}
    sh_eap_plain_clear(s);
    s->eapPlain=s->fastHeld;s->eapPlainLength=s->fastHeldLength;s->eapPlainActive=1;
    s->fastHeld=NULL;s->fastHeldLength=0;
    unsigned char request[7]={1,input->identifier,0,7,43,1,0};
    result=eap_process_original(module,plugin,(const AQEAPPacket*)request,output,status,error);
    sh_release(s);return result;
}

static void eap_fail(AQEAPState *state,Shadow *s,int32_t *status,int32_t *error){
    // The native plugin sees a failed inner method only as a failed read. Report
    // wrong credentials as such, so that the client asks for others.
    if(state->peap_custom && state->inner_status==1){*status=1;*error=state->inner_error;}
    // Status 1 also discards what the user typed. Report an invalid configuration
    // instead when that was not the problem, and a protocol error when nothing is known.
    if(*status==1 && !eap_credentials_refused(state,s))*status=4;
    if(!*status)*status=17;
    state->failed=1;if(s)s->state=SH_STATE_FAILED;
}

static uint32_t eap_process_packet(void *module, AQEAPPlugin *plugin, const AQEAPPacket *input,
                                  AQEAPPacket **output, int32_t *status, int32_t *error) {
    pthread_once(&eap_original_once, eap_resolve);
    if (!eap_process_original) return 2;
    AQEAPState *state = eap_state_get(plugin);
    if (!state) return eap_process_original(module, plugin, input, output, status, error);
    Shadow *before = eap_state_shadow(state);
    unsigned epoch = before ? before->eapReadEpoch : 0;
    int tls13 = before && before->ssl && state->method == 13 && SSL_version(before->ssl) == TLS1_3_VERSION;
    size_t size = input ? aq_eap_packet_length(input) : 0;
    if(state->method==13 && state->parent && before && before->inited && input && input->code==1 && size>=6 &&
       ((const unsigned char*)input)[4]==13 && (((const unsigned char*)input)[5]&0x20)){
        // A chained authentication may run TLS twice with different identities.
        // Reinitialize through the public plugin interface so native cached
        // certificate chains cannot cross the identity boundary.
        AQEAPPlugin *source=eap_method_source(state->parent);plugin->sec_identity=source->sec_identity;
        sh_release(before);eap_state_release(state);eap_free_hook(module,plugin);
        CFArrayRef required=NULL;int32_t initialized=eap_init_hook(module,plugin,&required,error);
        if(required)CFRelease(required);
        if(initialized){*output=NULL;*status=initialized;return initialized==3?0:2;}
        return eap_process_hook(module,plugin,input,output,status,error);
    }
    unsigned char acknowledgement[6];
    if(input && input->code==1 && size==10 && ((const unsigned char*)input)[4]==state->method && (((const unsigned char*)input)[5]&0xe0)==0x80 &&
       !memcmp((const unsigned char*)input+6,"\0\0\0\0",4)){
        // A length of zero means an acknowledgement, which normally has no length at all.
        memcpy(acknowledgement,input,6);acknowledgement[2]=0;acknowledgement[3]=6;acknowledgement[5]&=0x7f;
        input=(const AQEAPPacket*)acknowledgement;size=6;
    }
    int invalid_frame=input && size<4;
    if(input && input->code==1 && size>=5 && ((const unsigned char*)input)[4]==state->method){
        const unsigned char *bytes=(const unsigned char*)input;
        if(size<6)invalid_frame=1;
        else if((bytes[5]&0x80) && !(bytes[5]&0x20)){
            if(size<10)invalid_frame=1;
            else{uint32_t declared;memcpy(&declared,bytes+6,4);declared=ntohl(declared);
                // Old Cisco PEAP servers set the flag on a whole message without adding a
                // length. The native plugin recognizes that by the impossible value.
                int omitted=state->method==25 && !(bytes[5]&0x40) && declared>AQ_EAP_TUNNEL_LIMIT;
                if(!omitted && (!declared || declared>AQ_EAP_TUNNEL_LIMIT || size-10>declared))invalid_frame=1;}
        }
    }
    if(invalid_frame){
        *output=NULL;*status=17;*error=0;state->failed=1;state->keys_ready=state->authenticated=0;
        OPENSSL_cleanse(state->keys,sizeof state->keys);if(before)before->state=SH_STATE_FAILED;
        sh_release(before);eap_state_release(state);return 2;
    }
    if(input)state->current_identifier=input->identifier;
    if(state->method==25 && input && input->code==1 && size>=6 && ((const unsigned char*)input)[4]==25 && (((const unsigned char*)input)[5]&0x20)){
        unsigned version=((const unsigned char*)input)[5]&7;state->peap_version=version>1?1:version;
    }
    if(state->failed){
        const unsigned char *p=(const unsigned char*)input;
        if(input && size>=6 && input->code==1 && p[4]==state->method && (p[5]&0x20))state->failed=0;
        else{*output=NULL;*status=17;*error=0;sh_release(before);eap_state_release(state);return 2;}
    }
    unsigned char hash[32] = {0};
    if (input && size >= 4) SHA256((const unsigned char *)input, size, hash);
    if(input && input->code==1 && state->native_pending && plugin->generation==state->native_generation &&
       !CRYPTO_memcmp(hash,state->request_hash,32)){
        *output=NULL;*status=3;*error=state->inner_error;sh_release(before);eap_state_release(state);return 0;
    }
    if(input && input->code==1 && state->pending_inner && plugin->generation==state->pending_generation &&
       !CRYPTO_memcmp(hash,state->request_hash,32)){
        *output=NULL;*status=3;*error=state->inner_error;sh_release(before);eap_state_release(state);return 0;
    }
    if(input && input->code==1 && state->pending_inner && plugin->generation!=state->pending_generation &&
        !CRYPTO_memcmp(hash,state->request_hash,32) && before && before->state==SH_STATE_CONNECTED){
        AQEAPMemory *io=(AQEAPMemory*)before->conn;
        if(!io || !io->write){*output=NULL;*status=8;*error=0;sh_release(before);eap_state_release(state);return 2;}
        free(io->write->data);memset(io->write,0,sizeof *io->write);
        AQEAPFrame frame={state,plugin,0},*previous=eap_frame_enter(&frame);
        if(state->method==55 && !eap_teap_update_source(state)){
            pthread_setspecific(eap_frame_key,previous);*output=NULL;*status=17;*error=0;state->failed=1;before->state=SH_STATE_FAILED;
            sh_release(before);eap_state_release(state);return 2;
        }
        int ok=state->peap_custom?eap_peap_inner_step(state,before,state->pending_inner,status,error):
            eap_ttls_inner(state,before,state->pending_inner,status,error);
        before->fastSuppressPayload=0;
        if(ok && state->method==55 && *status!=3){eap_teap_hold_control(state,0);ok=eap_teap_append_control(state,before);}
        pthread_setspecific(eap_frame_key,previous);
        state->inner_status=*status;state->inner_error=*error;
        if(!ok){*output=NULL;eap_fail(state,before,status,error);sh_release(before);eap_state_release(state);return 2;}
        if(io->write->length){
            state->cipher_output=io->write->data;state->cipher_size=io->write->length;state->cipher_offset=0;
            memset(io->write,0,sizeof *io->write);*output=eap_ttls_fragment(state,input->identifier);
        }else{
            *output=eap_transport_ack(state,input->identifier);
        }
        if(*status==3){free(*output);*output=NULL;free(state->response);state->response=NULL;state->response_size=0;memcpy(state->request_hash,hash,32);sh_release(before);eap_state_release(state);return 0;}
        if(*output){
            free(state->response);state->response_size=aq_eap_packet_length(*output);state->response=malloc(state->response_size);
            if(state->response)memcpy(state->response,*output,state->response_size);memcpy(state->request_hash,hash,32);
            state->response_state=0;state->response_status=*status;state->response_error=*error;state->response_generation=plugin->generation;
        }else *status=2;
        sh_release(before);eap_state_release(state);return *output?0:2;
    }
    if (input && input->code == 1 && state->response &&
        plugin->generation == state->response_generation &&
        !CRYPTO_memcmp(hash, state->request_hash, 32)) {
        *output = malloc(state->response_size);
        if (*output) memcpy(*output, state->response, state->response_size);
        *status = *output ? state->response_status : 2;
        *error = *output ? state->response_error : 0;
        uint32_t result = *output ? state->response_state : 2;
        sh_release(before); eap_state_release(state); return result;
    }
    if (tls13 && input && input->code == 1 && before->eapProtectedSuccess && !(size>=6 && (((const unsigned char*)input)[5]&0x20))) {
        *output = NULL; *status = 17; *error = 0;
        state->authenticated = state->keys_ready = 0;
        state->failed=1;before->state=SH_STATE_FAILED;
        OPENSSL_cleanse(state->keys, sizeof state->keys);
        sh_release(before); eap_state_release(state); return 2;
    }
    if(before && before->eapMethod==25 && before->peapVersion==0 && before->peapBindingUsed && input && input->code==1 && SSL_version(before->ssl)!=TLS1_3_VERSION &&
        !(size>=6 && (((const unsigned char*)input)[5]&0x20))){
        *output=NULL;*status=17;*error=0;state->failed=1;before->state=SH_STATE_FAILED;
        sh_release(before);eap_state_release(state);return 2;
    }
    if (tls13 && input && input->code == 3 && !before->eapProtectedSuccess) {
        *output = NULL; *status = 17; *error = 0;
        state->failed=1;before->state=SH_STATE_FAILED;
        sh_release(before); eap_state_release(state); return 2;
    }
    if (input && input->code == 1 && state->cipher_output && size>=6 &&
        ((const unsigned char*)input)[4]==state->method && (((const unsigned char*)input)[5]&0x20)) {
        // A Start abandons the flight being sent. The native state machine
        // opens a new TLS session for it.
        free(state->cipher_output);state->cipher_output=NULL;state->cipher_size=state->cipher_offset=0;
    }
    if (input && input->code == 1 && state->cipher_output) {
        if (size != 6) { *output=NULL; *status=17; *error=0;state->failed=1;if(before)before->state=SH_STATE_FAILED;sh_release(before);eap_state_release(state);return 2; }
        *output=eap_ttls_fragment(state,input->identifier);
        *status=*output?0:2; *error=0;
        if (*output) {
            free(state->response); state->response_size=aq_eap_packet_length(*output);
            state->response=malloc(state->response_size);
            if(state->response)memcpy(state->response,*output,state->response_size);
            memcpy(state->request_hash,hash,32);state->response_state=0;
            state->response_status=0;state->response_error=0;state->response_generation=plugin->generation;
        }
        sh_release(before); eap_state_release(state); return *output?0:2;
    }
    if ((state->ttls_eap || state->peap_custom) && input && input->code == 3 && !state->inner_success && state->inner_module) {
        // TTLS servers may convey the inner result with the outer EAP-Success.
        // Let the native method check its authenticated state (MSCHAPv2 only
        // succeeds here after verifying the server's authenticator response).
        AQEAPPacket *inner_response=NULL;
        state->inner_success=(state->peap_custom?eap_process_hook(state->inner_module,&state->inner_plugin,
            input,&inner_response,status,error):eap_process_original(state->inner_module,&state->inner_plugin,
            input,&inner_response,status,error))==1;
        if(inner_response)eap_free_packet_original(state->inner_module,&state->inner_plugin,inner_response);
    }
    if ((state->ttls_eap || state->peap_custom) && input && input->code == 3 && !state->inner_success &&
        !(before && before->ssl && SSL_session_reused(before->ssl) && !state->inner_module)) {
        *output=NULL;*status=17;*error=0;state->failed=1;if(before)before->state=SH_STATE_FAILED;sh_release(before);eap_state_release(state);return 2;
    }
    AQEAPPacket *synthetic=NULL;
    // The user has answered the prompt of a native method. Ask again only if it does.
    if(state->native_pending && input && input->code==1 && plugin->generation!=state->native_generation)
        state->inner_status=state->inner_error=0;
    int native_retry=before && before->state==SH_STATE_CONNECTED && state->native_pending &&
        input && input->code==1 && size>=6 && plugin->generation!=state->native_generation &&
        !CRYPTO_memcmp(hash,state->request_hash,32);
    if(native_retry){
        unsigned char *request=calloc(1,7);
        if(!request){*output=NULL;*status=2;*error=0;sh_release(before);eap_state_release(state);return 2;}
        memcpy(request,input,6);request[2]=0;request[3]=7;request[5]&=7;synthetic=(AQEAPPacket*)request;
        before->eapSyntheticInput=1;
        state->native_resume_handshake=state->method==21 && !before->eapApplicationWritten;
        state->native_pending=0;
    }
    int transport=before && !native_retry && !state->native_resume_handshake?eap_transport_prepare(state,before,input,&synthetic,output):0;
    if(tf_debug())tf_log("EAP transport method=%u code=%u size=%zu state=%d result=%d",state->method,input?input->code:0,size,before?(int)before->state:0,transport);
    if(transport<0){*output=NULL;*status=17;*error=0;state->failed=1;if(before)before->state=SH_STATE_FAILED;sh_release(before);eap_state_release(state);return 2;}
    if(transport==1){
        *status=state->inner_status==3?3:0;*error=0;
        if(*output){free(state->response);state->response_size=aq_eap_packet_length(*output);state->response=malloc(state->response_size);if(state->response)memcpy(state->response,*output,state->response_size);memcpy(state->request_hash,hash,32);state->response_state=0;state->response_status=*status;state->response_error=0;state->response_generation=plugin->generation;}
        sh_release(before);eap_state_release(state);return 0;
    }
    int resumed_success=before && before->ssl && state->method!=13 &&
        SSL_version(before->ssl)==TLS1_3_VERSION && SSL_session_reused(before->ssl) &&
        before->eapProtectedSuccess && input && input->code==3;
    if(before && before->ssl && (state->method==55 || (state->method==43 && SSL_version(before->ssl)==TLS1_3_VERSION)) &&
       input && input->code==3 && !before->fastBindingUsed && !resumed_success){
        *output=NULL;*status=17;*error=0;state->failed=1;before->state=SH_STATE_FAILED;
        sh_release(before);eap_state_release(state);return 2;
    }
    AQEAPFrame frame = {state,plugin,0}, *previous = eap_frame_enter(&frame);
    uint32_t result;
    if(resumed_success){result=1;*output=NULL;*status=0;*error=0;}
    else{
        // With an inner EAP method the native TTLS plugin sends only the user name. It must
        // not ask for a password that nothing uses. Inner methods run after this call and
        // never see the stand-in, which a SIM method would take for a PIN.
        int stand_in=eap_ttls_passwordless(state);
        if(stand_in){plugin->password=eap_stand_in_password;plugin->password_length=1;}
        result=eap_process_original(module, plugin, synthetic?synthetic:input, output, status, error);
        if(stand_in){plugin->password=NULL;plugin->password_length=0;}
        result=eap_fast_replay(module,plugin,state,input,result,output,status,error);
    }
    free(synthetic);
    pthread_setspecific(eap_frame_key, previous);
    Shadow *s = eap_state_shadow(state);
    if(s)eap_transport_drop_synthetic(s);
    if(*status!=3)state->native_pending=0;
    if(s && s->eapApplicationWritten)state->native_resume_handshake=0;
    if(s && s->eapKeyBridgeFailed){result=2;*status=8;}
    if(state->peap_custom && state->inner_status==3 && result!=2){*status=3;*error=state->inner_error;}
    if(s && state->method==25 && *output && aq_eap_packet_length(*output)>=6 && ((unsigned char*)*output)[4]==25){
        state->peap_version=((unsigned char*)*output)[5]&7;s->peapVersion=state->peap_version;
    }
    if(s && s->peapBindingUsed && state->peap_custom && state->inner_module){
        AQEAPState *inner=eap_state_get(&state->inner_plugin);Shadow *child=eap_state_shadow(inner);
        // Some PEAP servers omit the inner TLS-1.3 zero byte because the outer
        // method supplies its own protected result. Its verified compound MAC
        // binds both TLS sessions and serves as authenticated inner completion.
        // Candidate inner exporters are never exposed before this proof.
        if(child && child->ssl && SSL_version(child->ssl)==TLS1_3_VERSION &&
            SSL_is_init_finished(child->ssl) && child->approved && inner->keys_ready){
            child->eapProtectedSuccess=1;child->state=SH_STATE_CONNECTED;
        }
        sh_release(child);eap_state_release(inner);
    }
    if (state->ttls_eap && result != 2 && input && input->code == 1 && s && s->state == SH_STATE_CONNECTED) {
        AQEAPFrame inner_frame={state,plugin,0},*inner_previous=eap_frame_enter(&inner_frame);
        if (!eap_ttls_process(state,s,input,output,status,error)) {result=2;state->inner_status=*status;}
        pthread_setspecific(eap_frame_key,inner_previous);
    }
    if (s && s->ssl && state->method == 13 && SSL_version(s->ssl) == TLS1_3_VERSION) {
        if (result != 2 && input && input->code == 1 && !*output && s->eapReadEpoch != epoch) {
            unsigned char *ack = calloc(1, 6);
            if (ack) { ack[0]=2; ack[1]=input->identifier; ack[3]=6; ack[4]=13; *output=(AQEAPPacket *)ack; }
            else { result=2; *status=2; }
        }
        if (result != 2 && s->eapProtectedSuccess && !state->keys_ready) {
            const unsigned char context = 13;
            const char *label = "EXPORTER_EAP_TLS_Key_Material";
            state->keys_ready = SSL_export_keying_material(s->ssl, state->keys, sizeof state->keys,
                label, strlen(label), &context, 1, 1) == 1;
            if (!state->keys_ready) { result=2; *status=8; }
        }
    }
    if(s && !eap_transport_finish(state,s,input,output)){if(tf_debug())tf_log("EAP transport: unconsumed plaintext=%zu",s->eapPlainLength-s->eapPlainOffset);result=2;*status=17;}
    if(s && s->ssl && state->method!=13 && SSL_version(s->ssl)==TLS1_3_VERSION &&
        result!=2 && input && input->code==1 && !*output && s->eapReadEpoch!=epoch){
        unsigned char *ack=calloc(1,6);
        if(ack){ack[0]=2;ack[1]=input->identifier;ack[3]=6;ack[4]=(uint8_t)state->method;if(state->method==25)ack[5]=(uint8_t)state->peap_version;*output=(AQEAPPacket*)ack;}
        else{result=2;*status=2;}
    }
    if (result != 2 && input && input->code == 1 && *output) {
        free(state->response); state->response_size = aq_eap_packet_length(*output);
        state->response = malloc(state->response_size);
        if (state->response) memcpy(state->response, *output, state->response_size);
        memcpy(state->request_hash, hash, sizeof hash);
        state->response_state = result; state->response_status = *status;
        state->response_error = *error; state->response_generation = plugin->generation;
    }
    if(result!=2 && input && input->code==1 && *status==3){
        free(*output);*output=NULL;
        free(state->response);state->response=NULL;state->response_size=0;
        memcpy(state->request_hash,hash,32);state->inner_status=*status;state->inner_error=*error;
        state->native_pending=state->pending_inner==NULL;state->native_generation=plugin->generation;
    }
    if (result == 1) {
        state->authenticated = 1;
        if(s){
        if(input && input->code==3)s->eapAuthenticated=1;
        unsigned char current_scope[32];
        if (!eap_state_scope(state,current_scope,0) ||
            CRYPTO_memcmp(current_scope, s->eapScope, sizeof current_scope)) s->sessionKeyLen=0;
        OPENSSL_cleanse(current_scope, sizeof current_scope);
        sh_eap_session_commit(s);
        }
    } else if (result == 2) {
        // The native plugin closes a connection that failed, which leaves only `before`.
        eap_fail(state,s?s:before,status,error);
        state->keys_ready = state->authenticated = 0;
        OPENSSL_cleanse(state->keys, sizeof state->keys);
        if (s && s->pendingSession) { SSL_SESSION_free(s->pendingSession); s->pendingSession=NULL; }
    }
    sh_release(s); sh_release(before); eap_state_release(state);
    return result;
}

static uint32_t eap_process_hook(void *module, AQEAPPlugin *plugin, const AQEAPPacket *input,
                                AQEAPPacket **output, int32_t *status, int32_t *error) {
    // The native plugin closes a connection that failed. Keep its record until then.
    AQEAPState *earlier=eap_state_get(plugin);Shadow *before=eap_state_shadow(earlier);eap_state_release(earlier);
    uint32_t result=eap_process_packet(module,plugin,input,output,status,error);
    if(result==2 || (input && input->code==4)){
        // A server can resume a TLS session and still refuse the login. Forget the
        // session, so that the next attempt logs in from the start. The native PEAP
        // plugin does not report every EAP-Failure as one.
        AQEAPState *state=eap_state_get(plugin);Shadow *s=eap_state_shadow(state);
        if(s || before)sh_eap_session_forget(s?s:before);
        sh_release(s);eap_state_release(state);
    }
    sh_release(before);return result;
}

static void eap_free_hook(void *module, AQEAPPlugin *plugin) {
    pthread_once(&eap_original_once, eap_resolve);
    pthread_mutex_lock(&eap_states_lock);
    AQEAPState **link = &eap_states;
    while (*link && (*link)->plugin != plugin) link=&(*link)->next;
    AQEAPState *state = *link;
    if (state) *link=state->next;
    pthread_mutex_unlock(&eap_states_lock);
    AQEAPFrame frame={state,plugin,0},*previous=eap_frame_enter(&frame);
    if (eap_free_original) eap_free_original(module, plugin);
    pthread_setspecific(eap_frame_key,previous);
    eap_state_release(state);
}
static void *eap_key_hook(void *module, AQEAPPlugin *plugin, int *length, int server) {
    pthread_once(&eap_original_once, eap_resolve);
    if(module && eap_type_original && eap_extra_owned(eap_type_original(module)))
        return aq_eap_pwd_key(plugin,length,server,aq_eap_pwd_inner_active(plugin));
    AQEAPState *state = eap_state_get(plugin);
    Shadow *s = eap_state_shadow(state);
    int tls13 = s && s->ssl && state->method == 13 && SSL_version(s->ssl) == TLS1_3_VERSION;
    void *key = NULL;
    AQEAPFrame frame={state,plugin,0},*previous=eap_frame_enter(&frame);
    if(state && (state->failed || (!state->parent && !state->authenticated))){if(length)*length=0;}
    else if(s && s->ssl && (s->eapMethod==55 || (s->eapMethod==43 && (SSL_version(s->ssl)==TLS1_3_VERSION || s->fastCustomSchedule)))){
        if(length)*length=0;
        if(length && state->authenticated && (s->fastBindingUsed || s->eapProtectedSuccess)){*length=32;key=s->fastKeys+(server?32:0);}
    }
    else if(s && s->peapBindingUsed){
        if(length)*length=0;
        if(length && state->authenticated){*length=32;key=s->peapKeys+(server?32:0);}
    }
    else if (tls13) {
        if (length) *length=0;
        if (length && state->keys_ready && s->eapProtectedSuccess) { *length=32; key=state->keys+(server?32:0); }
    } else if (server && eap_server_key_original) key=eap_server_key_original(module,plugin,length);
    else if (!server && eap_session_key_original) key=eap_session_key_original(module,plugin,length);
    pthread_setspecific(eap_frame_key,previous);
    sh_release(s); eap_state_release(state); return key;
}
static void *eap_session_key_hook(void *m, AQEAPPlugin *p, int *n) { return eap_key_hook(m,p,n,0); }
static void *eap_server_key_hook(void *m, AQEAPPlugin *p, int *n) { return eap_key_hook(m,p,n,1); }
static CFArrayRef eap_required_hook(void *module, AQEAPPlugin *plugin) {
    pthread_once(&eap_original_once,eap_resolve);
    AQEAPState *state=eap_state_get(plugin);
    AQEAPFrame frame={state,plugin,0},*previous=eap_frame_enter(&frame);
    CFArrayRef result=NULL;
    if(state && state->inner_required)result=CFRetain(state->inner_required);
    else if(eap_required_original)result=eap_required_original(module,plugin);
    pthread_setspecific(eap_frame_key,previous);eap_state_release(state);return result;
}
static CFDictionaryRef eap_publish_hook(void *module, AQEAPPlugin *plugin) {
    pthread_once(&eap_original_once,eap_resolve);
    AQEAPState *state=eap_state_get(plugin);
    AQEAPFrame frame={state,plugin,0},*previous=eap_frame_enter(&frame);
    CFDictionaryRef original=eap_publish_original?eap_publish_original(module,plugin):NULL;
    pthread_setspecific(eap_frame_key,previous);
    Shadow*s=eap_state_shadow(state);
    if(!s || !s->ssl || s->state!=SH_STATE_CONNECTED){sh_release(s);eap_state_release(state);return original;}
    CFMutableDictionaryRef result=original?CFDictionaryCreateMutableCopy(NULL,0,original):
        CFDictionaryCreateMutable(NULL,0,
            fishhook_resolve(tf_corefoundation_providers,"kCFTypeDictionaryKeyCallBacks"),
            fishhook_resolve(tf_corefoundation_providers,"kCFTypeDictionaryValueCallBacks"));
    if(original)CFRelease(original);
    if(result){
        CFBooleanRef *resumed=fishhook_resolve(tf_corefoundation_providers,
            SSL_session_reused(s->ssl)?"kCFBooleanTrue":"kCFBooleanFalse");
        if(resumed)eap_set_property(result,"TLSSessionWasResumed",*resumed);
        if(s->peapBindingUsed){CFBooleanRef*yes=fishhook_resolve(tf_corefoundation_providers,"kCFBooleanTrue");if(yes)eap_set_property(result,"PEAPCryptoBindingUsed",*yes);}
        if(s->fastBindingUsed){CFBooleanRef*yes=fishhook_resolve(tf_corefoundation_providers,"kCFBooleanTrue");if(yes)eap_set_property(result,s->eapMethod==55?"TEAPCryptoBindingUsed":"FASTCryptoBindingUsed",*yes);}
        CFStringRef version=CFStringCreateWithCString(NULL,SSL_get_version(s->ssl),kCFStringEncodingUTF8);
        if(version){eap_set_property(result,"TLSNegotiatedVersion",version);CFRelease(version);}
        if(state->inner_module){
            int type=(int)state->inner_type;CFNumberRef n=CFNumberCreate(NULL,kCFNumberIntType,&type);
            if(n){eap_set_property(result,"InnerEAPType",n);CFRelease(n);}
            AQEAPState *inner=eap_state_get(&state->inner_plugin);Shadow*child=eap_state_shadow(inner);
            if(child && child->ssl){int version=SSL_version(child->ssl);n=CFNumberCreate(NULL,kCFNumberIntType,&version);if(n){eap_set_property(result,"InnerTLSVersion",n);CFRelease(n);}}
            sh_release(child);eap_state_release(inner);
        }
        if(SSL_version(s->ssl)==TLS1_3_VERSION && state->authenticated){
            unsigned char id[65]={0};id[0]=(unsigned char)s->eapMethod;const char*label="EXPORTER_EAP_TLS_Method-Id";
            if(SSL_export_keying_material(s->ssl,id+1,64,label,strlen(label),id,1,1)==1){
                CFDataRef data=CFDataCreate(NULL,id,sizeof id);
                if(data){eap_set_property(result,"EAPSessionID",data);CFRelease(data);}
            }
            OPENSSL_cleanse(id,sizeof id);
        }
    }
    sh_release(s);eap_state_release(state);return result;
}

// The framework calls inner methods through its registered vtables, without
// imported call sites. Wrap those registration entries too: this preserves
// nested TLS ownership and exposes inner MSKs for PEAP crypto-binding without
// relying on any private plugin-context layout.
static pthread_mutex_t eap_registration_lock=PTHREAD_MUTEX_INITIALIZER;
static AQEAPFrame *eap_current_frame(void){pthread_once(&eap_frame_once,eap_frame_init);return pthread_getspecific(eap_frame_key);}
int aq_eap_pwd_inner_active(AQEAPPlugin *plugin){
    AQEAPFrame *frame=eap_current_frame();
    return frame && frame->state && frame->plugin!=plugin &&
        (frame->state->method==21 || frame->state->method==25 || frame->state->method==43 || frame->state->method==55);
}
static int eap_frame_matches(AQEAPPlugin*p){AQEAPFrame*f=eap_current_frame();return f && f->plugin==p;}
static void eap_capture_inner(AQEAPFrame *parent,unsigned type,AQEAPPlugin *plugin,void *module){
    if(!parent || !parent->state || (parent->state->method!=25 && parent->state->method!=43 && parent->state->method!=55) || parent->plugin==plugin)return;
    Shadow*s=eap_state_shadow(parent->state);if(!s)return;
    if(parent->state->method==43 || parent->state->method==55){
        if(s->fastCustomInner && plugin!=&parent->state->inner_plugin && type==6){sh_release(s);return;}
        if(s->fastInnerType!=type){OPENSSL_cleanse(s->fastISK,sizeof s->fastISK);OPENSSL_cleanse(s->fastIMSK,sizeof s->fastIMSK);s->fastISKReady=0;}
        s->fastInnerType=type;
        if(eap_introspect_original[type]){
            void*(*getter)(AQEAPPlugin*,int*)=eap_introspect_original[type]("session_key");
            int length=0;void*key=(type==13 || eap_extra_owned(type))?eap_key_hook(module?module:eap_lookup_original(type),plugin,&length,0):getter?getter(plugin,&length):NULL;
            if(key && length>=32){
                memcpy(s->fastISK,key,32);memcpy(s->innerMSK,key,32);s->innerMSKLength=32;s->innerEMSKLength=0;s->fastISKReady=1;
                if(type==13){
                    AQEAPState*inner=eap_state_get(plugin);Shadow*child=eap_state_shadow(inner);unsigned char material[128];int ok=0;
                    if(child && child->ssl && SSL_is_init_finished(child->ssl)){
                        const unsigned char method=13;int tls13=SSL_version(child->ssl)==TLS1_3_VERSION;
                        const char*label=tls13?"EXPORTER_EAP_TLS_Key_Material":"client EAP encryption";
                        ok=SSL_export_keying_material(child->ssl,material,128,label,strlen(label),tls13?&method:NULL,tls13?1:0,tls13)==1;
                        if(ok){memcpy(s->innerMSK,material,64);memcpy(s->innerEMSK,material+64,64);s->innerMSKLength=s->innerEMSKLength=64;}
                    }else{
                        // An opaque third-party method can still expose its
                        // public MSK through the version-1 plugin interface.
                        int n=0;void*second=eap_key_hook(module?module:eap_lookup_original(type),plugin,&n,1);
                        if(second && n==32){memcpy(s->innerMSK+32,second,32);s->innerMSKLength=64;ok=1;}
                    }
                    OPENSSL_cleanse(material,sizeof material);sh_release(child);eap_state_release(inner);s->fastISKReady=ok;
                }else if(eap_extra_owned(type)){
                    int n=0;void*second=aq_eap_pwd_key(plugin,&n,1,1);
                    if(second && n==32 && aq_eap_pwd_emsk(plugin,s->innerEMSK)){memcpy(s->innerMSK+32,second,32);s->innerMSKLength=s->innerEMSKLength=64;}
                    else s->fastISKReady=0;
                }
                if(s->fastISKReady && s->ssl && SSL_version(s->ssl)==TLS1_3_VERSION)
                    s->fastISKReady=eap_fast13_export(s,"TEAPbindkey@ietf.org",s->innerEMSKLength?s->innerEMSK:s->innerMSK,
                        s->innerEMSKLength?s->innerEMSKLength:s->innerMSKLength,s->fastIMSK,32);
            }else if(type==4 || type==6){
                memset(s->fastISK,0,32);memset(s->fastIMSK,0,32);s->innerMSKLength=s->innerEMSKLength=0;s->fastISKReady=1;
            }
        }
        sh_release(s);return;
    }
    if(s->peapInnerType!=type){OPENSSL_cleanse(s->peapISK,sizeof s->peapISK);s->peapISKReady=0;}
    s->peapInnerType=type;int length=0;void*key=NULL;
    AQEAPState *candidate=NULL;Shadow *candidate_tls=NULL;
    if(type==13){
        key=eap_key_hook(module,plugin,&length,0);
        if(!key){
            candidate=eap_state_get(plugin);candidate_tls=eap_state_shadow(candidate);
            if(candidate_tls && candidate_tls->ssl && SSL_version(candidate_tls->ssl)==TLS1_3_VERSION &&
                SSL_is_init_finished(candidate_tls->ssl) && candidate_tls->approved){
                const unsigned char context=13;const char*label="EXPORTER_EAP_TLS_Key_Material";
                candidate->keys_ready=SSL_export_keying_material(candidate_tls->ssl,candidate->keys,sizeof candidate->keys,label,strlen(label),&context,1,1)==1;
                if(candidate->keys_ready){key=candidate->keys;length=32;}
            }
        }
    }
    else if(eap_extra_owned(type))key=eap_key_hook(module?module:eap_lookup_original(type),plugin,&length,0);
    else if(eap_introspect_original[type]){
        void *(*getter)(AQEAPPlugin*,int*)=eap_introspect_original[type]("session_key");
        if(getter)key=getter(plugin,&length);
    }
    if(key && length>=32){
        // Apple's inner MSCHAPv2 exposes the FAST send/receive ordering.
        // PEAP uses the standard MSCHAPv2 ISK ordering (RFC 5422, 3.2.3).
        if(type==26){memcpy(s->peapISK,(unsigned char*)key+16,16);memcpy(s->peapISK+16,key,16);}
        else memcpy(s->peapISK,key,32);
        s->peapISKReady=1;
    }
    else if(type==4 || type==6){memset(s->peapISK,0,32);s->peapISKReady=1;}
    sh_release(candidate_tls);eap_state_release(candidate);sh_release(s);
}
#define AQ_EAP_VTABLE(T) \
static int32_t eap_vt_init_##T(AQEAPPlugin*p,CFArrayRef*r,int32_t*e){ \
    int32_t(*raw)(AQEAPPlugin*,CFArrayRef*,int32_t*)=eap_introspect_original[T]("init"); \
    if(eap_frame_matches(p))return raw(p,r,e); \
    AQEAPFrame*parent=eap_current_frame();AQEAPPlugin*source=parent && parent->state?eap_method_source(parent->state):parent?parent->plugin:NULL;if(source && !p->sec_identity)p->sec_identity=source->sec_identity; \
    return eap_init_hook(eap_lookup_original(T),p,r,e); } \
static uint32_t eap_vt_process_##T(AQEAPPlugin*p,const AQEAPPacket*i,AQEAPPacket**o,int32_t*s,int32_t*e){ \
    uint32_t(*raw)(AQEAPPlugin*,const AQEAPPacket*,AQEAPPacket**,int32_t*,int32_t*)=eap_introspect_original[T]("process"); \
    AQEAPFrame*parent=eap_current_frame();if(eap_frame_matches(p))return raw(p,i,o,s,e); \
    void*m=eap_lookup_original(T);uint32_t result=eap_process_hook(m,p,i,o,s,e);if(result!=2)eap_capture_inner(parent,T,p,m);return result; } \
static void eap_vt_free_##T(AQEAPPlugin*p){void(*raw)(AQEAPPlugin*)=eap_introspect_original[T]("free");if(eap_frame_matches(p))raw(p);else eap_free_hook(eap_lookup_original(T),p);} \
static void*eap_vt_session_##T(AQEAPPlugin*p,int*n){void*(*raw)(AQEAPPlugin*,int*)=eap_introspect_original[T]("session_key");return eap_frame_matches(p)?raw(p,n):eap_key_hook(eap_lookup_original(T),p,n,0);} \
static void*eap_vt_server_##T(AQEAPPlugin*p,int*n){void*(*raw)(AQEAPPlugin*,int*)=eap_introspect_original[T]("server_key");return eap_frame_matches(p)?raw(p,n):eap_key_hook(eap_lookup_original(T),p,n,1);} \
static CFArrayRef eap_vt_required_##T(AQEAPPlugin*p){CFArrayRef(*raw)(AQEAPPlugin*)=eap_introspect_original[T]("require_properties");return eap_frame_matches(p)?raw(p):eap_required_hook(eap_lookup_original(T),p);} \
static CFDictionaryRef eap_vt_publish_##T(AQEAPPlugin*p){CFDictionaryRef(*raw)(AQEAPPlugin*)=eap_introspect_original[T]("publish_properties");return eap_frame_matches(p)?raw(p):eap_publish_hook(eap_lookup_original(T),p);} \
static void*eap_vt_introspect_##T(const char*name){ \
    void*raw=eap_introspect_original[T](name);if(!raw)return NULL; \
    if(!strcmp(name,"init"))return (void*)eap_vt_init_##T; \
    if(!strcmp(name,"process"))return (void*)eap_vt_process_##T; \
    if(!strcmp(name,"free"))return (void*)eap_vt_free_##T; \
    if(!strcmp(name,"session_key"))return (void*)eap_vt_session_##T; \
    if(!strcmp(name,"server_key"))return (void*)eap_vt_server_##T; \
    if(!strcmp(name,"require_properties"))return (void*)eap_vt_required_##T; \
    if(!strcmp(name,"publish_properties"))return (void*)eap_vt_publish_##T; \
    return raw; }
AQ_EAP_VTABLE(13)
AQ_EAP_VTABLE(21)
AQ_EAP_VTABLE(25)
AQ_EAP_VTABLE(43)
AQ_EAP_VTABLE(55)
#undef AQ_EAP_VTABLE
#define AQ_EAP_INNER(T) \
static uint32_t eap_inner_process_##T(AQEAPPlugin*p,const AQEAPPacket*i,AQEAPPacket**o,int32_t*s,int32_t*e){ \
    uint32_t(*raw)(AQEAPPlugin*,const AQEAPPacket*,AQEAPPacket**,int32_t*,int32_t*)=eap_introspect_original[T]("process"); \
    AQEAPFrame*parent=eap_current_frame();uint32_t result=raw(p,i,o,s,e);if(result!=2)eap_capture_inner(parent,T,p,NULL);return result; } \
static void*eap_inner_introspect_##T(const char*name){return !strcmp(name,"process")?(void*)eap_inner_process_##T:eap_introspect_original[T](name);}
AQ_EAP_INNER(26)
AQ_EAP_INNER(4)
AQ_EAP_INNER(18)
AQ_EAP_INNER(23)
AQ_EAP_INNER(50)
AQ_EAP_INNER(46)
AQ_EAP_INNER(47)
AQ_EAP_INNER(48)
AQ_EAP_INNER(49)
AQ_EAP_INNER(51)
AQ_EAP_INNER(52)
AQ_EAP_INNER(53)
#undef AQ_EAP_INNER
// Whether GTC is answering a placeholder request, whose reply is never sent: 1 in
// place of a custom inner method, 2 in place of no inner method. Both use dummy
// credentials, so that the user is not asked for a password nothing needs.
static int eap_gtc_placeholder(AQEAPPlugin*p){
    AQEAPFrame*frame=eap_current_frame();if(!frame || !frame->state || p==&frame->state->inner_plugin)return 0;
    Shadow*s=eap_state_shadow(frame->state);int placeholder=!s?0:s->fastCustomInner?1:s->fastHeld?2:0;sh_release(s);return placeholder;
}
static int32_t eap_inner_init_6(AQEAPPlugin*p,CFArrayRef*r,int32_t*e){
    int32_t(*raw)(AQEAPPlugin*,CFArrayRef*,int32_t*)=eap_introspect_original[6]("init");
    const uint8_t*password=p->password,*username=p->username;uint32_t length=p->password_length,user_length=p->username_length;int placeholder=eap_gtc_placeholder(p);
    if(placeholder){p->password=(const uint8_t*)"x";p->password_length=1;p->username=(const uint8_t*)"_";p->username_length=1;}
    int32_t result=raw(p,r,e);p->password=password;p->password_length=length;p->username=username;p->username_length=user_length;return result;
}
static uint32_t eap_inner_process_6(AQEAPPlugin*p,const AQEAPPacket*i,AQEAPPacket**o,int32_t*s,int32_t*e){
    uint32_t(*raw)(AQEAPPlugin*,const AQEAPPacket*,AQEAPPacket**,int32_t*,int32_t*)=eap_introspect_original[6]("process");
    const uint8_t*password=p->password,*username=p->username;uint32_t length=p->password_length,user_length=p->username_length;int placeholder=eap_gtc_placeholder(p);
    if(placeholder){p->password=(const uint8_t*)"x";p->password_length=1;p->username=(const uint8_t*)"_";p->username_length=1;}
    uint32_t result=raw(p,i,o,s,e);p->password=password;p->password_length=length;p->username=username;p->username_length=user_length;
    if(result!=2 && placeholder!=1)eap_capture_inner(eap_current_frame(),6,p,NULL);return result;
}
static void*eap_inner_introspect_6(const char*name){
    if(!strcmp(name,"init"))return (void*)eap_inner_init_6;
    if(!strcmp(name,"process"))return (void*)eap_inner_process_6;
    return eap_introspect_original[6](name);
}
static uint32_t eap_add_hook(AQEAPIntrospect introspect){
    pthread_once(&eap_original_once,eap_resolve);if(!eap_add_original || !introspect)return 4;
    uint32_t(*get_type)(void)=introspect("eap_type");if(!get_type)return eap_add_original(introspect);
    unsigned type=get_type();AQEAPIntrospect wrapper=NULL;
    switch(type){case 13:wrapper=eap_vt_introspect_13;break;case 21:wrapper=eap_vt_introspect_21;break;
        case 25:wrapper=eap_vt_introspect_25;break;case 43:wrapper=eap_vt_introspect_43;break;
        case 26:wrapper=eap_inner_introspect_26;break;case 6:wrapper=eap_inner_introspect_6;break;case 4:wrapper=eap_inner_introspect_4;break;}
    pthread_mutex_lock(&eap_registration_lock);
    if(wrapper && !eap_lookup_original(type)){eap_introspect_original[type]=introspect;}
    else wrapper=NULL;
    // Native eapolclient registers SIM/AKA after its TLS modules. Our modern
    // versions already occupy those slots; acknowledge only these owned
    // replacements instead of reporting a fatal duplicate-module error.
    uint32_t result=((type==18 || type==23 || type==50) && eap_introspect_original[type]==aq_eap_extra_introspect(type) && eap_lookup_original(type))?0:eap_add_original(wrapper?wrapper:introspect);
    static const unsigned extra_types[]={18,23,50,46,47,48,49,51,52,53};
    for(unsigned i=0;i<sizeof extra_types/sizeof extra_types[0];i++){
        unsigned extra=extra_types[i];if(eap_lookup_original(extra))continue;
        AQEAPIntrospect wrapped=NULL;
        switch(extra){case 18:wrapped=eap_inner_introspect_18;break;case 23:wrapped=eap_inner_introspect_23;break;case 50:wrapped=eap_inner_introspect_50;break;case 46:wrapped=eap_inner_introspect_46;break;case 47:wrapped=eap_inner_introspect_47;break;
            case 48:wrapped=eap_inner_introspect_48;break;case 49:wrapped=eap_inner_introspect_49;break;case 51:wrapped=eap_inner_introspect_51;break;
            case 52:wrapped=eap_inner_introspect_52;break;case 53:wrapped=eap_inner_introspect_53;break;}
        eap_introspect_original[extra]=aq_eap_extra_introspect(extra);(void)eap_add_original(wrapped);
    }
    if(eap_introspect_original[43] && !eap_lookup_original(55)){
        eap_introspect_original[55]=eap_teap_introspect;
        (void)eap_add_original(eap_vt_introspect_55);
    }
    pthread_mutex_unlock(&eap_registration_lock);return result;
}

static int eap_peap_inner_step(AQEAPState *state,Shadow *outer,const AQEAPPacket *packet,int32_t *status,int32_t *error){
    AQEAPPlugin*source=eap_method_source(state);
    unsigned type=packet->code==1 && aq_eap_packet_length(packet)>=5?((const unsigned char*)packet)[4]:state->inner_type;
    if(type!=13 && !eap_extra_owned(type))return 0;
    if(state->inner_module && state->inner_type!=type){eap_free_hook(state->inner_module,&state->inner_plugin);state->inner_module=NULL;state->inner_initialized=0;}
    state->peap_custom=1;state->inner_type=type;
    if(packet->code==1 && aq_eap_packet_length(packet)>=6 && (((const unsigned char*)packet)[5]&0x20)){
        OPENSSL_cleanse(outer->peapISK,sizeof outer->peapISK);outer->peapISKReady=0;state->inner_success=0;
    }
    if(!state->inner_properties || state->inner_generation!=source->generation){
        CFMutableDictionaryRef properties=CFDictionaryCreateMutableCopy(NULL,0,source->properties);
        if(!properties){*status=2;return 0;}
        if(source->sec_identity){CFBooleanRef *yes=fishhook_resolve(tf_corefoundation_providers,"kCFBooleanTrue");if(yes)eap_set_property(properties,"TLSCertificateIsRequired",*yes);}
        if(state->inner_properties)CFRelease(state->inner_properties);
        state->inner_properties=properties;state->inner_generation=source->generation;
    }
    if(!state->inner_initialized){
        if(state->inner_module)eap_free_hook(state->inner_module,&state->inner_plugin);
        state->inner_module=eap_lookup_original(type);if(!state->inner_module){*status=5;return 0;}
        state->inner_plugin=*source;state->inner_plugin.private_data=NULL;
        state->inner_plugin.properties=state->inner_properties;
        if(state->inner_required)CFRelease(state->inner_required);state->inner_required=NULL;
        *status=eap_init_hook(state->inner_module,&state->inner_plugin,&state->inner_required,error);
        if(*status)return *status==3 && eap_save_pending(state,packet);
        state->inner_initialized=1;
    }
    state->inner_plugin.properties=state->inner_properties;state->inner_plugin.generation=source->generation;
    state->inner_plugin.username=source->username;state->inner_plugin.username_length=source->username_length;
    state->inner_plugin.password=source->password;state->inner_plugin.password_length=source->password_length;
    state->inner_plugin.sec_identity=source->sec_identity;
    AQEAPPacket *response=NULL;
    uint32_t result=eap_process_hook(state->inner_module,&state->inner_plugin,packet,&response,status,error);
    if(state->inner_required)CFRelease(state->inner_required);
    state->inner_required=eap_required_hook(state->inner_module,&state->inner_plugin);
    int ok=result!=2;
    if(response){
        size_t length=aq_eap_packet_length(response),skip=state->peap_version==0 && length>=5 && ((unsigned char*)response)[4]!=33?4:0;
        if(length<4 || length-skip>INT_MAX)ok=0;
        else if(outer->eapMethod==43 || outer->eapMethod==55){
            if(length>65535)ok=0;
            else{unsigned char *tlv=malloc(length+4);if(!tlv)ok=0;
                else{tlv[0]=0x80;tlv[1]=9;tlv[2]=(unsigned char)(length>>8);tlv[3]=(unsigned char)length;memcpy(tlv+4,response,length);
                    if(outer->eapMethod==55){if(!eap_teap_queue_payload(state,tlv,length+4))ok=0;}
                    else{ERR_clear_error();sh_unblock_write(outer);if(SSL_write(outer->ssl,tlv,(int)length+4)!=(int)length+4)ok=0;}
                    OPENSSL_cleanse(tlv,length+4);free(tlv);}}
        }else{ERR_clear_error();sh_unblock_write(outer);if(SSL_write(outer->ssl,(unsigned char*)response+skip,(int)(length-skip))!=(int)(length-skip))ok=0;}
        eap_free_packet_original(state->inner_module,&state->inner_plugin,response);
    }
    if(result==1)state->inner_success=1;
    if(*status==3){if(!eap_save_pending(state,packet))ok=0;}
    else eap_save_pending(state,NULL);
    if(ok)eap_capture_inner(eap_current_frame(),type,&state->inner_plugin,state->inner_module);
    return ok;
}

static int eap_type_listed(CFDictionaryRef properties,const char *name,unsigned type){
    CFArrayRef types=eap_property(properties,name);
    if(!types || CFGetTypeID(types)!=CFArrayGetTypeID())return 0;
    for(CFIndex i=0;i<CFArrayGetCount(types);i++){
        CFTypeRef item=CFArrayGetValueAtIndex(types,i);int value=0;
        if(CFGetTypeID(item)==CFNumberGetTypeID() && CFNumberGetValue(item,kCFNumberIntType,&value) && value==(int)type)return 1;
    }
    return 0;
}
// InnerAcceptEAPTypes is the native key for methods inside PEAP and FAST. A type
// in AcceptEAPTypes is allowed there too. TEAP has its own list of inner types.
static int eap_inner_allowed(AQEAPState *state,unsigned type){
    CFDictionaryRef properties=eap_method_source(state)->properties;
    return eap_type_listed(properties,"AcceptEAPTypes",type) ||
        (state->method!=55 && eap_type_listed(properties,"InnerAcceptEAPTypes",type));
}
static int eap_peap_inner_read(Shadow*s,void *data,size_t *length,size_t capacity){
    if(s->eapMethod!=25 || !data || !*length)return 1;
    AQEAPFrame *frame=eap_current_frame();
    if(!frame || !frame->state || frame->state->context!=s->ctx)return 1;
    AQEAPState *state=frame->state;
    const unsigned char *bytes=data;AQEAPPacket *packet=NULL;size_t n=*length;
    // The native password-method parser handles negotiation for methods that
    // were not provisioned. Do not offer a certificate merely because a server
    // requests TLS inside a password-only PEAP profile.
    unsigned requested=state->peap_version==0?bytes[0]:n>=5?bytes[4]:0;
    if(requested!=13 && !eap_extra_owned(requested))return 1;
    if(!eap_inner_allowed(state,requested) || (requested==13 && !eap_has_certificate(state->plugin)))return 1;
    if(state->peap_version==0){
        if(n>65531)return 0;packet=malloc(n+4);if(!packet)return 0;
        packet->code=1;packet->identifier=state->current_identifier;packet->length[0]=(uint8_t)((n+4)>>8);packet->length[1]=(uint8_t)(n+4);
        memcpy((unsigned char*)packet+4,bytes,n);
    }else{
        if(aq_eap_packet_length((const AQEAPPacket*)bytes)!=n)return 0;
        packet=malloc(n);if(!packet)return 0;memcpy(packet,bytes,n);
    }
    int ok=eap_peap_inner_step(state,s,packet,&state->inner_status,&state->inner_error);free(packet);
    if(!ok)return 0;
    // The native PEAP parser's whitelist predates tunneled TLS. Give it a
    // harmless Identity request, suppress that synthetic reply, and let its
    // existing outer TLS-fragment writer carry the real inner response above.
    size_t substitute=state->peap_version==0?1:5;if(capacity<substitute)return 0;
    memset(data,0,substitute);bytes=data;((unsigned char*)data)[0]=1;
    if(substitute==5){((unsigned char*)data)[1]=state->current_identifier;((unsigned char*)data)[3]=5;((unsigned char*)data)[4]=1;}
    *length=substitute;s->peapSuppressNativeWrite=1;return 1;
}
static int eap_fast_inner_read(Shadow*s,void *data,size_t *length){
    if((s->eapMethod!=43 && s->eapMethod!=55) || s->eapAnonymous)return 1;
    AQEAPFrame*frame=eap_current_frame();if(!frame || !frame->state || frame->state->context!=s->ctx)return 1;
    AQEAPState*state=frame->state;unsigned char*p=data;
    for(size_t offset=0;offset<*length;){
        if(*length-offset<4)return 0;
        unsigned type=(((unsigned)p[offset]<<8)|p[offset+1])&0x3fff;
        size_t size=((size_t)p[offset+2]<<8)|p[offset+3];if(size>*length-offset-4)return 0;
        if(type==9 && size>=5 && p[offset+4]==1){
            unsigned method=p[offset+8];
            if(!s->fastHeld)s->fastNoInner=0;
            // The native parser accepts EAP-TLS and then fails for want of a certificate. It
            // declines a type that it does not know, and asks for a password method.
            if(s->eapMethod==43 && method==13 && !eap_has_certificate(state->plugin))p[offset+8]=255;
            if(!eap_extra_owned(method)){s->fastCustomInner=0;offset+=4+size;continue;}
            if(!eap_inner_allowed(state,method))return 1;
            AQEAPPacket*packet=(AQEAPPacket*)(p+offset+4);if(aq_eap_packet_length(packet)!=size)return 0;
            s->fastCustomInner=s->fastCustomSchedule=1;
            if(!eap_peap_inner_step(state,s,packet,&state->inner_status,&state->inner_error))return 0;
            // What is sent while the user is being asked gets discarded.
            if(state->inner_status==3)eap_teap_hold_control(state,1);
            uint8_t identifier=packet->identifier;
            memmove(p+offset+9,p+offset+4+size,*length-offset-4-size);
            p[offset+2]=0;p[offset+3]=5;p[offset+4]=1;p[offset+5]=identifier;p[offset+6]=0;p[offset+7]=5;p[offset+8]=6;
            *length-=size-5;s->fastSuppressPayload=1;return 1;
        }
        offset+=4+size;
    }
    return 1;
}
#include "aquatransport_eap_teap.inc"

static struct tf_hook_group eap_dispatch_hooks(void) {
    static const struct rebinding hooks[] = {
        {"EAPClientModulePluginInit", (void *)eap_init_hook, NULL, eap_providers},
        {"EAPClientModulePluginProcess", (void *)eap_process_hook, NULL, eap_providers},
        {"EAPClientModulePluginFree", (void *)eap_free_hook, NULL, eap_providers},
        {"EAPClientModulePluginSessionKey", (void *)eap_session_key_hook, NULL, eap_providers},
        {"EAPClientModulePluginServerKey", (void *)eap_server_key_hook, NULL, eap_providers}
        ,{"EAPClientModulePluginRequireProperties", (void *)eap_required_hook, NULL, eap_providers}
        ,{"EAPClientModulePluginPublishProperties", (void *)eap_publish_hook, NULL, eap_providers}
        ,{"EAPClientModuleAddBuiltinModule", (void *)eap_add_hook, NULL, eap_providers}
    };
    struct tf_hook_group group = {hooks, sizeof hooks / sizeof hooks[0]}; return group;
}
