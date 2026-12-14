// Native Apple EAP plugin adapter for upstream password/shared-key methods.
// Packet cryptography is upstream code; this adapter owns credentials, replay
// handling and the point at which the native supplicant may obtain link keys.
#include "aquatransport_eap_abi.h"
#include "includes.h"
#include "common.h"
#include "eap_peer/eap_i.h"
#include "eap_peer/eap_methods.h"
#include "eap_peer/eap_config.h"
#include "utils/pcsc_funcs.h"
#include <openssl/crypto.h>
#include <openssl/sha.h>
#include <pthread.h>
#include <dlfcn.h>
#include <stdarg.h>
#include "aquatransport_eap_sim_state.inc"

struct aq_eap_peer {
    struct eap_sm sm; // First member: upstream SIM/AKA accesses the public peer state.
    struct eap_peer_config config;
    char *reader, *pin, *milenage;
    unsigned char *sim_identity,*outer_identity;size_t sim_identity_length,outer_identity_length;
    AQEAPPlugin *plugin;
    void *peer;
    struct eap_method *method;
    unsigned type;
    char *options;
    uint32_t generation;
    int confirmed, authenticated, failed, failure, pin_required, input_rejected;
    unsigned char keys[64], emsk[64];
    unsigned char credentials[32];
    unsigned char *request, *response;
    size_t request_size, response_size;
};
static struct eap_method *extra_methods[256];
static pthread_once_t pwd_once=PTHREAD_ONCE_INIT;
extern int eap_peer_pwd_register(void);
extern int eap_peer_sim_register(void);
extern int eap_peer_aka_register(void);
extern int eap_peer_aka_prime_register(void);
extern int eap_peer_psk_register(void);
extern int eap_peer_gpsk_register(void);
extern int eap_peer_pax_register(void);
extern int eap_peer_sake_register(void);
extern int eap_peer_eke_register(void);
extern int eap_peer_ikev2_register(void);
extern int aq_eap_pwd_inner_active(AQEAPPlugin *);
extern void tf_log(const char *,...);
extern int tf_debug(void);
void aq_eap_library_log(int level,const char *format,...){
    if(level<MSG_DEBUG || !tf_debug())return;
    char message[512];va_list args;va_start(args,format);vsnprintf(message,sizeof message,format,args);va_end(args);
    tf_log("EAP peer: %s",message);
}

static CFTypeRef extra_property(AQEAPPlugin*p,const char*name){
    if(!p->properties)return NULL;CFStringRef key=CFStringCreateWithCString(NULL,name,kCFStringEncodingUTF8);
    if(!key)return NULL;CFTypeRef value=CFDictionaryGetValue(p->properties,key);CFRelease(key);return value;
}
static const unsigned char *extra_password(AQEAPPlugin*p,size_t*length){
    CFTypeRef data=extra_property(p,"EAPSharedSecret");
    if(data){if(CFGetTypeID(data)!=CFDataGetTypeID()){*length=0;return NULL;}*length=(size_t)CFDataGetLength(data);return CFDataGetBytePtr(data);}
    *length=p->password_length;return p->password;
}
static void pwd_credentials(AQEAPPlugin *p,unsigned char out[32]){
    SHA256_CTX hash;SHA256_Init(&hash);size_t length=0;const unsigned char*secret=extra_password(p,&length);
    struct aq_eap_peer*s=p->private_data;const unsigned char*identity=p->username;size_t identity_length=p->username_length;CFDataRef configured_identity=NULL;
    if(s && (s->type==18 || s->type==23 || s->type==50)){
        CFTypeRef name=extra_property(p,"UserName");if(name && CFGetTypeID(name)==CFStringGetTypeID())configured_identity=CFStringCreateExternalRepresentation(NULL,name,kCFStringEncodingUTF8,0);
        if(configured_identity){identity=CFDataGetBytePtr(configured_identity);identity_length=(size_t)CFDataGetLength(configured_identity);}
        else if(s->sim_identity){identity=s->sim_identity;identity_length=s->sim_identity_length;}
    }
    SHA256_Update(&hash,&identity_length,sizeof identity_length);if(identity_length)SHA256_Update(&hash,identity,identity_length);if(configured_identity)CFRelease(configured_identity);
    SHA256_Update(&hash,&length,sizeof length);if(length && secret)SHA256_Update(&hash,secret,length);
    CFTypeRef options=extra_property(p,"EAPMethodOptions");
    if(options && CFGetTypeID(options)==CFStringGetTypeID()){
        CFDataRef bytes=CFStringCreateExternalRepresentation(NULL,options,kCFStringEncodingUTF8,0);
        if(bytes){SHA256_Update(&hash,CFDataGetBytePtr(bytes),(size_t)CFDataGetLength(bytes));CFRelease(bytes);}
    }
    const char*properties[]={"EAPSIMReader","EAPSIMPin","EAPSIMMilenage","EAPSIMIMSI","OuterIdentity"};
    for(unsigned i=0;i<5;i++){
        CFTypeRef v=extra_property(p,properties[i]);if(v && CFGetTypeID(v)==CFStringGetTypeID()){
            CFDataRef bytes=CFStringCreateExternalRepresentation(NULL,v,kCFStringEncodingUTF8,0);
            if(bytes){CFIndex n=CFDataGetLength(bytes);SHA256_Update(&hash,&n,sizeof n);SHA256_Update(&hash,CFDataGetBytePtr(bytes),n);CFRelease(bytes);}
        }
    }
    SHA256_Final(out,&hash);
}

struct eap_method *eap_peer_method_alloc(int version,int vendor,enum eap_type type,const char *name){
    struct eap_method *m=calloc(1,sizeof *m);
    if(m){m->version=version;m->vendor=vendor;m->method=type;m->name=name;}
    return m;
}
int eap_peer_method_register(struct eap_method *method){
    if(!method || method->vendor!=EAP_VENDOR_IETF || (unsigned)method->method>=256 || extra_methods[method->method]){free(method);return -1;}
    extra_methods[method->method]=method;return 0;
}
static void pwd_register(void){
    (void)eap_peer_sim_register();(void)eap_peer_aka_register();(void)eap_peer_aka_prime_register();
    (void)eap_peer_pwd_register();(void)eap_peer_psk_register();(void)eap_peer_gpsk_register();
    (void)eap_peer_pax_register();(void)eap_peer_sake_register();(void)eap_peer_eke_register();(void)eap_peer_ikev2_register();
}
const u8 *eap_get_config_identity(struct eap_sm *sm,size_t *length){
    struct aq_eap_peer*s=(struct aq_eap_peer*)sm;AQEAPPlugin*p=s->plugin;if(s->sim_identity){*length=s->sim_identity_length;return s->sim_identity;}*length=p->username_length;return p->username;
}
const u8 *eap_get_config_password2(struct eap_sm *sm,size_t *length,int *hash){
    AQEAPPlugin *p=((struct aq_eap_peer*)sm)->plugin;*hash=0;return extra_password(p,length);
}
const u8 *eap_get_config_password(struct eap_sm*sm,size_t*length){return extra_password(((struct aq_eap_peer*)sm)->plugin,length);}
const char *eap_get_config_phase1(struct eap_sm *sm){struct aq_eap_peer*s=(struct aq_eap_peer*)sm;return s->options?s->options:s->type==52?"eap_pwd_groups=19,20,21":NULL;}
int eap_get_config_fragment_size(struct eap_sm *sm){
    // IKEv2 adds a checksum to each fragment without counting it.
    struct aq_eap_peer *s=(struct aq_eap_peer*)sm;return (int)s->plugin->mtu-5-(s->type==49?16:0);
}

static int extra_sim(unsigned type){return type==18 || type==23 || type==50;}
static CFStringRef extra_user_name(unsigned,CFDictionaryRef);
static char *extra_utf8(CFTypeRef v){
    if(!v || CFGetTypeID(v)!=CFStringGetTypeID())return NULL;
    CFIndex n=CFStringGetMaximumSizeForEncoding(CFStringGetLength(v),kCFStringEncodingUTF8)+1;
    if(n<1 || n>4096)return NULL;char*r=malloc((size_t)n);
    if(r && !CFStringGetCString(v,r,n,kCFStringEncodingUTF8)){free(r);r=NULL;}return r;
}
static char *extra_string(AQEAPPlugin*p,const char*name){return extra_utf8(extra_property(p,name));}
static void extra_sim_clear(struct aq_eap_peer*s){
    s->pin_required=0;
    if(s->sm.scard_ctx)scard_deinit(s->sm.scard_ctx);s->sm.scard_ctx=NULL;
    if(s->pin)bin_clear_free(s->pin,strlen(s->pin));s->pin=NULL;
    if(s->milenage)bin_clear_free(s->milenage,strlen(s->milenage));s->milenage=NULL;
    free(s->reader);s->reader=NULL;bin_clear_free(s->sim_identity,s->sim_identity_length);s->sim_identity=NULL;s->sim_identity_length=0;bin_clear_free(s->outer_identity,s->outer_identity_length);s->outer_identity=NULL;s->outer_identity_length=0;bin_clear_free(s->config.anonymous_identity,s->config.anonymous_identity_len);
    memset(&s->config,0,sizeof s->config);memset(&s->sm,0,sizeof s->sm);
}
struct eap_peer_config *eap_get_config(struct eap_sm*sm){return &((struct aq_eap_peer*)sm)->config;}
void eap_set_anon_id(struct eap_sm*sm,const u8*id,size_t length){
    struct aq_eap_peer*s=(struct aq_eap_peer*)sm;free(s->config.anonymous_identity);
    s->config.anonymous_identity=length?os_memdup(id,length):NULL;
    s->config.anonymous_identity_len=s->config.anonymous_identity?length:0;
}
int eap_allowed_method(struct eap_sm*sm,int vendor,u32 method){
    if(vendor!=EAP_VENDOR_IETF)return 0;struct aq_eap_peer*s=(struct aq_eap_peer*)sm;if(method==s->type)return 1;
    CFTypeRef types=extra_property(s->plugin,"AcceptEAPTypes");if(!types || CFGetTypeID(types)!=CFArrayGetTypeID())return 0;
    for(CFIndex i=0;i<CFArrayGetCount(types);i++){CFTypeRef v=CFArrayGetValueAtIndex(types,i);int n=0;if(CFGetTypeID(v)==CFNumberGetTypeID() && CFNumberGetValue(v,kCFNumberIntType,&n) && n==(int)method)return 1;}
    return 0;
}
void eap_sm_request_identity(struct eap_sm*sm){(void)sm;}
void eap_sm_request_sim(struct eap_sm*sm,const char*request){(void)sm;(void)request;}
static CFArrayRef pwd_required(AQEAPPlugin *p){
    CFStringRef names[2];CFIndex n=0;
    if(!p->username)names[n++]=CFStringCreateWithCString(NULL,"UserName",kCFStringEncodingUTF8);
    struct aq_eap_peer*s=p->private_data;size_t secret_length=0;
    if(s && extra_sim(s->type)){if(!extra_property(p,"EAPSIMReader") && !extra_property(p,"EAPSIMMilenage"))names[n++]=CFStringCreateWithCString(NULL,"EAPSIMReader",kCFStringEncodingUTF8);else if(s->pin_required)names[n++]=CFStringCreateWithCString(NULL,"UserPassword",kCFStringEncodingUTF8);}
    else if(!extra_password(p,&secret_length))names[n++]=CFStringCreateWithCString(NULL,"UserPassword",kCFStringEncodingUTF8);
    if(!n)return NULL;
    const CFArrayCallBacks *callbacks=dlsym(RTLD_DEFAULT,"kCFTypeArrayCallBacks");
    CFArrayRef result=callbacks?CFArrayCreate(NULL,(const void**)names,n,callbacks):NULL;
    for(CFIndex i=0;i<n;i++)if(names[i])CFRelease(names[i]);return result;
}
// Whether the client sends OuterIdentity in its EAP-Response/Identity. The native client
// does so when every accepted type is a tunnel. aquatransport_eap_client.c does so when the
// list also holds TEAP or a SIM method, and any other type makes the real name go out.
int aq_eap_outer_identity_sent(CFDictionaryRef properties){
    AQEAPPlugin plugin;memset(&plugin,0,sizeof plugin);plugin.properties=properties;
    CFTypeRef types=extra_property(&plugin,"AcceptEAPTypes"),identity=extra_property(&plugin,"OuterIdentity");
    if(!types || CFGetTypeID(types)!=CFArrayGetTypeID() || !identity || CFGetTypeID(identity)!=CFStringGetTypeID() || !CFStringGetLength(identity))return 0;
    // A longer name does not fit in RADIUS, and the client does not send it either.
    char name[254];
    if(!CFStringGetCString(identity,name,sizeof name,kCFStringEncodingUTF8)){tf_log("EAP: OuterIdentity is longer than 253 bytes, so the real name is sent");return 0;}
    CFIndex count=CFArrayGetCount(types);
    for(CFIndex i=0;i<count;i++){
        CFTypeRef value=CFArrayGetValueAtIndex(types,i);int type=0;
        if(CFGetTypeID(value)!=CFNumberGetTypeID() || !CFNumberGetValue(value,kCFNumberIntType,&type))return 0;
        if(type!=21 && type!=25 && type!=43 && type!=55 && !extra_sim((unsigned)type))return 0;
    }
    return count>0;
}
// The outer name, when it is what the server received. The SIM methods derive their keys
// from that name. Inside a tunnel the server receives the real one.
static char *extra_outer_identity(AQEAPPlugin *p){
    return !aq_eap_pwd_inner_active(p) && aq_eap_outer_identity_sent(p->properties)?extra_string(p,"OuterIdentity"):NULL;
}
// Remembers the PINs that a card refused while this client runs, which covers repeated
// logins on one connection. Each refusal uses up one of a few attempts.
static int extra_pin_refused(const struct aq_eap_peer *s,int record){
    static pthread_mutex_t lock=PTHREAD_MUTEX_INITIALIZER;static unsigned char list[8][32];static unsigned count;
    unsigned char digest[32];SHA256_CTX hash;SHA256_Init(&hash);SHA256_Update(&hash,s->reader,strlen(s->reader)+1);
    SHA256_Update(&hash,s->pin,strlen(s->pin));SHA256_Final(digest,&hash);OPENSSL_cleanse(&hash,sizeof hash);
    pthread_mutex_lock(&lock);
    if(record)memcpy(list[count++%8],digest,32);
    int refused=0;for(unsigned i=0;i<count && i<8;i++)if(!CRYPTO_memcmp(list[i],digest,32))refused=1;
    pthread_mutex_unlock(&lock);OPENSSL_cleanse(digest,sizeof digest);return refused;
}
// Unlocks the card with the PIN of the profile, or with a typed one if there is none or
// the card has refused it.
static int extra_unlock(struct aq_eap_peer *s){
    AQEAPPlugin *p=s->plugin;int typed=!s->pin;s->pin_required=0;
    // Never consume a final PIN attempt, and do not ask for a PIN that cannot be used.
    int left=scard_get_pin_retry_counter(s->sm.scard_ctx);if(left<=1)return 17;
    for(;;){
        if(typed){
            if(!p->password || !p->password_length){s->pin_required=1;return 3;}
            if(s->pin)bin_clear_free(s->pin,strlen(s->pin));
            s->pin=calloc(1,(size_t)p->password_length+1);if(!s->pin)return 2;
            memcpy(s->pin,p->password,p->password_length);
            size_t n=strlen(s->pin);int valid=n==p->password_length && n>=4 && n<=8;
            for(size_t i=0;i<n;i++)if(s->pin[i]<'0' || s->pin[i]>'9')valid=0;
            if(!valid){s->input_rejected=1;return 1;}
        }
        if(!extra_pin_refused(s,0)){
            // The client runs anew for each attempt to join, so only the card can tell that
            // a PIN was refused before. A card starts with three attempts.
            if(!typed && left<3){typed=1;continue;}
            if(!scard_set_pin(s->sm.scard_ctx,s->pin))return 0;
            // A card that still has as many attempts did not judge the PIN.
            int now=scard_get_pin_retry_counter(s->sm.scard_ctx);if(now<0 || now>=left)return 17;
            extra_pin_refused(s,1);
            if(!typed){s->pin_required=1;return 3;}
        }
        if(typed){s->input_rejected=1;return 1;}
        typed=1;
    }
}
static int pwd_start(struct aq_eap_peer *s){
    AQEAPPlugin *p=s->plugin;
    size_t secret_length=0;const unsigned char*secret=extra_password(p,&secret_length);
    CFTypeRef configured_secret=extra_property(p,"EAPSharedSecret");
    if(configured_secret && (CFGetTypeID(configured_secret)!=CFDataGetTypeID() || !secret_length))return 17;
    if(!p->username || (!extra_sim(s->type) && !secret))return 3;
    if(p->mtu<64 || p->mtu>65535 || p->username_length>65530 || secret_length>65535)return 17;
    if(((s->type==46 || s->type==47) && secret_length!=16) || (s->type==48 && secret_length!=32) || (s->type==51 && secret_length<16)){
        if(configured_secret)return 17;
        s->input_rejected=1;return 1;   // Typed, so let the user try again.
    }
    CFTypeRef option=extra_property(p,"EAPMethodOptions");
    free(s->options);s->options=NULL;
    if(option){
        if(CFGetTypeID(option)!=CFStringGetTypeID())return 17;
        CFIndex length=CFStringGetMaximumSizeForEncoding(CFStringGetLength(option),kCFStringEncodingUTF8)+1;
        if(length<1 || length>4096)return 17;s->options=malloc((size_t)length);
        if(!s->options || !CFStringGetCString(option,s->options,length,kCFStringEncodingUTF8))return 17;
    }
    if(extra_sim(s->type)){
        extra_sim_clear(s);
        s->reader=extra_string(p,"EAPSIMReader");s->pin=extra_string(p,"EAPSIMPin");s->milenage=extra_string(p,"EAPSIMMilenage");
        if(!s->reader && !s->milenage)return extra_property(p,"EAPSIMReader") || extra_property(p,"EAPSIMMilenage")?17:3;
        if(s->reader && s->milenage)return 17;
        CFTypeRef configured_pin=extra_property(p,"EAPSIMPin");
        if(configured_pin){
            if(CFGetTypeID(configured_pin)!=CFStringGetTypeID())return 17;
            CFIndex n=CFStringGetLength(configured_pin);if(n<4 || n>8)return 17;
            for(CFIndex i=0;i<n;i++){UniChar c=CFStringGetCharacterAtIndex(configured_pin,i);if(c<'0' || c>'9')return 17;}
        }
        s->config.phase1=s->options;
        // The client's own user name may be a temporary one that an earlier login received.
        char*permanent=extra_string(p,"UserName");
        if(!permanent){CFStringRef name=extra_user_name(s->type,p->properties);permanent=extra_utf8(name);if(name)CFRelease(name);}
        const u8*identity=permanent?(u8*)permanent:p->username;size_t identity_length=permanent?strlen(permanent):p->username_length;
        s->sim_identity=os_memdup(identity,identity_length);s->sim_identity_length=identity_length;free(permanent);if(!s->sim_identity)return 2;
        s->config.identity=s->sim_identity;s->config.identity_len=s->sim_identity_length;
        char*outer=extra_outer_identity(p);const u8*wire_identity=outer?(u8*)outer:p->username;size_t wire_length=outer?strlen(outer):p->username_length;
        s->outer_identity=os_memdup(wire_identity,wire_length);s->outer_identity_length=wire_length;free(outer);if(!s->outer_identity)return 2;
        s->sm.identity=s->outer_identity;s->sm.identity_len=s->outer_identity_length;s->sm.init_phase2=aq_eap_pwd_inner_active(p);
        if(s->reader){
            s->config.pcsc=s->reader;s->sm.scard_ctx=scard_init(s->reader);
            if(!s->sm.scard_ctx)return 8;
            // A NULL PIN only queries the selected card's cached PIN-required
            // state; it does not send a VERIFY command or consume an attempt.
            if(scard_set_pin(s->sm.scard_ctx,NULL)){int status=extra_unlock(s);if(status)return status;}
            if(s->type!=18 && !scard_supports_umts(s->sm.scard_ctx))return 17;
        }else{
            size_t n=strlen(s->milenage);if(n!=(s->type==18?65:78))return 17;
            for(size_t i=0;i<n;i++){if(i==32 || i==65){if(s->milenage[i]!=':')return 17;}else if(!isxdigit((unsigned char)s->milenage[i]))return 17;}
            s->config.password=(u8*)s->milenage;s->config.password_len=n;
        }
    }
    s->sm.init_phase2=aq_eap_pwd_inner_active(p);
    s->peer=s->method->init((struct eap_sm*)s);s->generation=p->generation;
    if(s->peer)pwd_credentials(p,s->credentials);
    return s->peer?0:8;
}
// Discards the exchange, so that the next message starts a new one.
static void pwd_reset(struct aq_eap_peer *s){
    if(s->peer && extra_sim(s->type) && !s->failed && s->method->has_reauth_data && s->method->init_for_reauth && s->method->has_reauth_data((struct eap_sm*)s,s->peer)){
        if(s->method->deinit_for_reauth)s->method->deinit_for_reauth((struct eap_sm*)s,s->peer);
        s->peer=s->method->init_for_reauth((struct eap_sm*)s,s->peer);
    }else{if(s->peer)s->method->deinit((struct eap_sm*)s,s->peer);s->peer=NULL;}
    free(s->request);free(s->response);s->request=s->response=NULL;s->request_size=s->response_size=0;
    s->confirmed=s->authenticated=s->failed=0;OPENSSL_cleanse(s->keys,sizeof s->keys);OPENSSL_cleanse(s->emsk,sizeof s->emsk);
}
// Whether a message opens a new exchange while another is under way. An access point
// or server that starts over does not say so, and the upstream methods ignore or reject
// an opening message that arrives late. The SIM methods accept one at any time.
static int pwd_restarts(const struct aq_eap_peer *s,const unsigned char *message,size_t length){
    const unsigned char *last=s->request;if(!last || (s->request_size<6 && s->type!=49) || length<6)return 0;
    if(s->request_size==length && !memcmp(last,message,length))return 0;
    switch(s->type){
        case 46:case 51:case 53:return message[5]==1;                 // PAX_STD-1, GPSK-1, EKE-ID
        case 47:return !(message[5]&0xc0);                            // PSK message 1
        case 48:return length>=8 && s->request_size>=8 && message[6]!=last[6]; // SAKE session
        case 49:{                                                     // IKE_SA_INIT without a responder SPI
            size_t header=message[5]&0x80?10:6;static const unsigned char zero[8];
            return length>=header+28 && message[header+18]==34 && !memcmp(message+header+8,zero,8);
        }
        case 52:return (message[5]&0x3f)==1 &&                        // PWD-ID, unless it continues a fragmented one
            !((last[5]&0x3f)==1 && (last[5]&0x40) && !(message[5]&0x80));
    }
    return 0;
}
// Whether a message repeats a step that has been answered. Upstream PWD and EKE give up
// the login when one arrives, where the other methods ignore it.
static int pwd_repeats(const struct aq_eap_peer *s,const unsigned char *message,size_t length){
    const unsigned char *last=s->request;if(!last || s->request_size<6 || length<6)return 0;
    if(s->type==53)return message[5]<=last[5];
    // The fragments of one PWD message, and their acknowledgements, share its step.
    return s->type==52 && (message[5]&0x3f)<=(last[5]&0x3f) && !(last[5]&0x40) &&
        !(s->response && s->response_size>=6 && (s->response[5]&0x40));
}
static int32_t extra_init(AQEAPPlugin *p,unsigned type,CFArrayRef *required,int32_t *error){
    if(required)*required=NULL;if(error)*error=0;
    pthread_once(&pwd_once,pwd_register);if(!p || type>=256 || !extra_methods[type])return 8;
    struct aq_eap_peer *s=calloc(1,sizeof *s);if(!s)return 2;
    s->plugin=p;s->type=type;s->method=extra_methods[type];p->private_data=s;int status=pwd_start(s);
    // The client forgets a wrong PIN or key only when a running method reports it, so
    // start and let pwd_process do that.
    if(s->input_rejected)return 0;
    if(status==3 && required)*required=pwd_required(p);
    if(status){extra_sim_clear(s);free(s->options);OPENSSL_cleanse(s,sizeof *s);free(s);p->private_data=NULL;}
    return status;
}
static void pwd_free(AQEAPPlugin *p){
    struct aq_eap_peer *s=p?p->private_data:NULL;if(!s)return;
    if(s->peer)s->method->deinit((struct eap_sm*)s,s->peer);
    if(s->request){OPENSSL_cleanse(s->request,s->request_size);free(s->request);}
    if(s->response){OPENSSL_cleanse(s->response,s->response_size);free(s->response);}
    extra_sim_clear(s);free(s->options);OPENSSL_cleanse(s,sizeof *s);free(s);p->private_data=NULL;
}
static uint32_t pwd_process(AQEAPPlugin *p,const AQEAPPacket *input,AQEAPPacket **output,int32_t *status,int32_t *error){
    *output=NULL;*status=0;*error=0;
    struct aq_eap_peer *s=p?p->private_data:NULL;
    if(!s || !input){*status=17;return 2;}
    if(s->input_rejected){*status=1;return 2;}   // The client frees the method after this.
    size_t length=aq_eap_packet_length(input);
    if(((s->confirmed && extra_sim(s->type)) || s->failed) && input->code==1 && length>=6 && ((const unsigned char*)input)[4]==s->type &&
       (s->type!=52 || (((const unsigned char*)input)[5]&0x3f)==1) &&
       !(s->request && s->request_size==length && !memcmp(s->request,input,length)))pwd_reset(s);
    else if(input->code==1 && length>=6 && ((const unsigned char*)input)[4]==s->type && pwd_restarts(s,(const unsigned char*)input,length))pwd_reset(s);
    // Status 1 makes the client discard the typed password and ask again. That cannot
    // replace a shared secret, and for a SIM it is the PIN, which the card has accepted.
    // Anything but a refusal is a protocol error.
    int refused=extra_sim(s->type) || extra_property(p,"EAPSharedSecret")?4:1,failure=17;
    AQEAPPacket *last=NULL;
    if(s->failed){*status=s->failure;return 2;}
    if(length<4)goto failed;
    if(input->code==4){failure=refused;goto failed;}
    if(input->code==3){
        if(length!=4 || !s->confirmed)goto failed;
        s->authenticated=1;return 1;
    }
    if(input->code==1 && length>=5 && ((const unsigned char*)input)[4]!=s->type)return 0;
    if(input->code!=1 || length<(s->type==49?5u:6u))goto failed;
    if(!s->peer){*status=pwd_start(s);if(*status)return *status==3?0:2;}
    if(p->generation!=s->generation){
        size_t secret_length=0;if(!p->username || (!extra_sim(s->type) && !extra_password(p,&secret_length)))goto failed;
        unsigned char credentials[32];pwd_credentials(p,credentials);
        int changed=CRYPTO_memcmp(credentials,s->credentials,32);OPENSSL_cleanse(credentials,sizeof credentials);
        if(changed){
            if(s->request_size || s->confirmed)goto failed;
            s->method->deinit((struct eap_sm*)s,s->peer);s->peer=NULL;
            *status=pwd_start(s);if(*status)return *status==3?0:2;
        }else s->generation=p->generation;
    }
    if(s->request_size==length && s->request && !memcmp(s->request,input,length)){
        if(s->response_size){*output=malloc(s->response_size);if(!*output)goto failed;memcpy(*output,s->response,s->response_size);}
        return 0;
    }
    // Neither a retransmission nor a new login, so it does not belong here.
    if(s->confirmed || pwd_repeats(s,(const unsigned char*)input,length))return 0;
    // IKEv2 acknowledges a fragment with a message that has no content. Upstream gives
    // up the login when one arrives that does not follow a fragment.
    if(length==5 && !(s->response && s->response_size>=6 && (s->response[5]&0x40)))return 0;
    struct wpabuf *request=wpabuf_alloc_copy(input,length);if(!request)goto failed;
    struct eap_method_ret ret;memset(&ret,0,sizeof ret);
    struct wpabuf *response=s->method->process((struct eap_sm*)s,s->peer,&ret,request);
    wpabuf_free(request);
    // The method did not expect this message. It is not part of the login.
    if(ret.ignore){wpabuf_clear_free(response);return 0;}
    if((ret.methodState==METHOD_DONE || (!response && !ret.ignore)) && ret.decision==DECISION_FAIL){
        // The opening message only offers parameters. No credential has been used yet.
        if(s->request)failure=refused;
        // Some methods tell the server why they give up, so that it does not wait.
        size_t count=response?wpabuf_len(response):0;
        if(count>=4 && count<=p->mtu && (last=malloc(count)))memcpy(last,wpabuf_head(response),count);
        wpabuf_clear_free(response);goto failed;
    }
    if(response){
        size_t count=wpabuf_len(response);
        if(count<4 || count>p->mtu || count>65535){wpabuf_clear_free(response);goto failed;}
        *output=malloc(count);if(!*output){wpabuf_clear_free(response);goto failed;}
        memcpy(*output,wpabuf_head(response),count);wpabuf_clear_free(response);
    }
    if(s->method->isKeyAvailable((struct eap_sm*)s,s->peer) && ret.decision!=DECISION_FAIL){
        size_t count=0;unsigned char *key=s->method->getKey((struct eap_sm*)s,s->peer,&count);
        if(!key || count!=64){if(key)bin_clear_free(key,count);goto failed;}
        memcpy(s->keys,key,64);bin_clear_free(key,count);
        key=s->method->get_emsk((struct eap_sm*)s,s->peer,&count);
        if(!key || count!=64){if(key)bin_clear_free(key,count);goto failed;}
        memcpy(s->emsk,key,64);bin_clear_free(key,count);s->confirmed=1;
    }
    free(s->request);free(s->response);s->request=malloc(length);s->response=NULL;s->response_size=0;
    if(!s->request)goto failed;memcpy(s->request,input,length);s->request_size=length;
    if(*output){s->response_size=aq_eap_packet_length(*output);s->response=malloc(s->response_size);if(!s->response)goto failed;memcpy(s->response,*output,s->response_size);}
    return 0;
failed:
    tf_log("EAP method %u rejected packet: code=%u type=%u length=%zu generation=%u/%u confirmed=%d",s->type,input->code,length>=5?((const unsigned char*)input)[4]:0,length,p->generation,s->generation,s->confirmed);
    free(*output);*output=last;s->failed=1;s->failure=failure;s->authenticated=s->confirmed=0;
    OPENSSL_cleanse(s->keys,sizeof s->keys);OPENSSL_cleanse(s->emsk,sizeof s->emsk);*status=failure;return 2;
}
void *aq_eap_pwd_key(AQEAPPlugin *p,int *length,int server,int inner){
    struct aq_eap_peer *s=p?p->private_data:NULL;if(length)*length=0;
    if(!length || !s || s->failed || !s->confirmed || (!s->authenticated && !inner))return NULL;
    *length=32;return s->keys+(server?32:0);
}
int aq_eap_pwd_emsk(AQEAPPlugin *p,unsigned char out[64]){
    struct aq_eap_peer *s=p?p->private_data:NULL;if(!s || !s->confirmed || s->failed)return 0;
    memcpy(out,s->emsk,64);return 1;
}
static void *pwd_session_key(AQEAPPlugin *p,int *n){return aq_eap_pwd_key(p,n,0,aq_eap_pwd_inner_active(p));}
static void *pwd_server_key(AQEAPPlugin *p,int *n){return aq_eap_pwd_key(p,n,1,aq_eap_pwd_inner_active(p));}
static CFDictionaryRef pwd_publish(AQEAPPlugin *p){
    struct aq_eap_peer *s=p?p->private_data:NULL;if(!s || !s->authenticated || s->failed)return NULL;
    size_t length=0;unsigned char *identifier=s->method->getSessionId((struct eap_sm*)s,s->peer,&length);
    if(!identifier)return NULL;
    CFStringRef key=CFStringCreateWithCString(NULL,"EAPSessionID",kCFStringEncodingUTF8);
    CFDataRef value=CFDataCreate(NULL,identifier,(CFIndex)length);bin_clear_free(identifier,length);
    const CFDictionaryKeyCallBacks *keys=dlsym(RTLD_DEFAULT,"kCFTypeDictionaryKeyCallBacks");
    const CFDictionaryValueCallBacks *values=dlsym(RTLD_DEFAULT,"kCFTypeDictionaryValueCallBacks");
    CFDictionaryRef result=key && value && keys && values?CFDictionaryCreate(NULL,(const void**)&key,(const void**)&value,1,keys,values):NULL;
    if(key)CFRelease(key);if(value)CFRelease(value);return result;
}
static CFStringRef extra_user_name(unsigned type,CFDictionaryRef properties){
    if(!extra_sim(type))return NULL;AQEAPPlugin plugin;memset(&plugin,0,sizeof plugin);plugin.properties=properties;
    char*imsi=extra_string(&plugin,"EAPSIMIMSI");if(!imsi)return NULL;size_t n=strlen(imsi);if(n<6 || n>15){free(imsi);return NULL;}
    for(size_t i=0;i<n;i++)if(imsi[i]<'0' || imsi[i]>'9'){free(imsi);return NULL;}
    int digits=0;CFTypeRef v=extra_property(&plugin,"EAPSIMMNCLength");if(v && (CFGetTypeID(v)!=CFNumberGetTypeID() || !CFNumberGetValue(v,kCFNumberIntType,&digits) || (digits!=2 && digits!=3))){free(imsi);return NULL;}
    char identity[128];unsigned prefix=type==18?1:type==23?0:6;
    if(digits){char mcc[4]={0},mnc[4]={0};memcpy(mcc,imsi,3);memcpy(mnc,imsi+3,digits);snprintf(identity,sizeof identity,"%u%s@wlan.mnc%03u.mcc%03u.3gppnetwork.org",prefix,imsi,(unsigned)atoi(mnc),(unsigned)atoi(mcc));}
    else snprintf(identity,sizeof identity,"%u%s",prefix,imsi);
    bin_clear_free(imsi,n);return CFStringCreateWithCString(NULL,identity,kCFStringEncodingUTF8);
}
static CFStringRef extra_copy_identity(AQEAPPlugin*p){
    struct aq_eap_peer*s=p?p->private_data:NULL;if(!s || !extra_sim(s->type))return NULL;
    unsigned char current[32];pwd_credentials(p,current);int changed=CRYPTO_memcmp(current,s->credentials,32);OPENSSL_cleanse(current,sizeof current);if(changed)return NULL;
    size_t n=0;const u8*identity=s->peer && s->method->get_identity?s->method->get_identity((struct eap_sm*)s,s->peer,&n):NULL;
    if(!identity){identity=s->sim_identity;n=s->sim_identity_length;}if(!identity || !n)return NULL;
    CFStringRef result=CFStringCreateWithBytes(NULL,identity,n,kCFStringEncodingUTF8,false);if(!result)return NULL;
    char*outer=extra_outer_identity(p);const u8*wire=outer?(u8*)outer:identity;size_t length=outer?strlen(outer):n;
    u8*copy=os_memdup(wire,length);free(outer);if(!copy){CFRelease(result);return NULL;}
    bin_clear_free(s->outer_identity,s->outer_identity_length);s->outer_identity=copy;s->outer_identity_length=length;s->sm.identity=copy;s->sm.identity_len=length;return result;
}
static void pwd_free_packet(AQEAPPlugin *p,AQEAPPacket *packet){(void)p;free(packet);}
static uint32_t pwd_version(void){return 1;}
typedef void *(*extra_introspect_fn)(const char*);
#define EXTRA_METHOD(T,NAME) \
static uint32_t extra_type_##T(void){return T;} \
static const char*extra_name_##T(void){return NAME;} \
static int32_t extra_init_##T(AQEAPPlugin*p,CFArrayRef*r,int32_t*e){return extra_init(p,T,r,e);} \
static CFStringRef extra_user_name_##T(CFDictionaryRef p){return extra_user_name(T,p);} \
static void*extra_introspect_##T(const char*name){ \
    if(!strcmp(name,"version"))return (void*)pwd_version; \
    if(!strcmp(name,"eap_type"))return (void*)extra_type_##T; \
    if(!strcmp(name,"eap_name"))return (void*)extra_name_##T; \
    if(!strcmp(name,"init"))return (void*)extra_init_##T; \
    if(!strcmp(name,"free"))return (void*)pwd_free; \
    if(!strcmp(name,"process"))return (void*)pwd_process; \
    if(!strcmp(name,"free_packet"))return (void*)pwd_free_packet; \
    if(!strcmp(name,"session_key"))return (void*)pwd_session_key; \
    if(!strcmp(name,"server_key"))return (void*)pwd_server_key; \
    if(!strcmp(name,"require_properties"))return (void*)pwd_required; \
    if(!strcmp(name,"publish_properties"))return (void*)pwd_publish; \
    if(!strcmp(name,"copy_identity"))return (void*)extra_copy_identity; \
    if(!strcmp(name,"user_name"))return (void*)extra_user_name_##T; \
    return NULL; }
EXTRA_METHOD(18,"EAP-SIM")
EXTRA_METHOD(23,"EAP-AKA")
EXTRA_METHOD(50,"EAP-AKA-prime")
EXTRA_METHOD(46,"EAP-PAX")
EXTRA_METHOD(47,"EAP-PSK")
EXTRA_METHOD(48,"EAP-SAKE")
EXTRA_METHOD(49,"EAP-IKEv2")
EXTRA_METHOD(51,"EAP-GPSK")
EXTRA_METHOD(52,"EAP-PWD")
EXTRA_METHOD(53,"EAP-EKE")
#undef EXTRA_METHOD
void*aq_eap_pwd_introspect(const char*name){return extra_introspect_52(name);}
extra_introspect_fn aq_eap_extra_introspect(unsigned type){
    switch(type){case 18:return extra_introspect_18;case 23:return extra_introspect_23;case 50:return extra_introspect_50;case 46:return extra_introspect_46;case 47:return extra_introspect_47;case 48:return extra_introspect_48;
        case 49:return extra_introspect_49;case 51:return extra_introspect_51;case 52:return aq_eap_pwd_introspect;case 53:return extra_introspect_53;default:return NULL;}
}
