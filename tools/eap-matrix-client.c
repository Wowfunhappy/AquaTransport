// Full native Apple EAP plugin driver. stdin/stdout are private framed pipes to
// test-eap-radius.py; key material is compared there and never printed.
#include "../src/mac/aquatransport_eap_abi.h"
#include "../src/mac/aquatransport_symbols.h"
#include <Security/SecImportExport.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>
#include <arpa/inet.h>

extern uint32_t EAPClientModuleAddBuiltinModule(void *);
extern void *EAPClientModuleLookup(uint32_t);
extern int32_t EAPClientModulePluginInit(void *,AQEAPPlugin *,CFArrayRef *,int32_t *);
extern uint32_t EAPClientModulePluginProcess(void *,AQEAPPlugin *,const AQEAPPacket *,AQEAPPacket **,int32_t *,int32_t *);
extern void EAPClientModulePluginFree(void *,AQEAPPlugin *);
extern void EAPClientModulePluginFreePacket(void *,AQEAPPlugin *,AQEAPPacket *);
extern void *EAPClientModulePluginSessionKey(void *,AQEAPPlugin *,int *);
extern void *EAPClientModulePluginServerKey(void *,AQEAPPlugin *,int *);
extern CFStringRef EAPClientModulePluginCopyIdentity(void *,AQEAPPlugin *);
extern CFDictionaryRef EAPClientModulePluginPublishProperties(void *,AQEAPPlugin *);
#define CHECK(x) do { if(!(x)){fprintf(stderr,"FAIL %d: %s\n",__LINE__,#x);exit(1);} } while(0)
static SecKeychainRef scratch;
static CFMutableDictionaryRef pac_preferences;
static SecIdentityRef identity;
static SecIdentityRef alternate_identity, untrusted_identity, ec_identities[3];
static CFDataRef anchor;
static char keychain_path[1024];
static void cleanup(void){ for(int i=0;i<3;i++)if(ec_identities[i])CFRelease(ec_identities[i]); if(identity)CFRelease(identity);if(alternate_identity)CFRelease(alternate_identity);if(untrusted_identity)CFRelease(untrusted_identity);if(scratch){SecKeychainDelete(scratch);CFRelease(scratch);} }
static CFPropertyListRef (*copy_pref)(CFStringRef,CFStringRef,CFStringRef,CFStringRef);
static void (*set_pref)(CFStringRef,CFPropertyListRef,CFStringRef,CFStringRef,CFStringRef);
static Boolean (*sync_pref)(CFStringRef);
static int pac_domain(CFStringRef d){return d && CFEqual(d,CFSTR("com.apple.network.eapclient.eapfast"));}
static CFPropertyListRef pref_copy(CFStringRef k,CFStringRef d,CFStringRef u,CFStringRef h){
    if(!pac_domain(d))return copy_pref(k,d,u,h);
    CFTypeRef v=CFDictionaryGetValue(pac_preferences,k);return v?CFRetain(v):NULL;
}
static void pref_set(CFStringRef k,CFPropertyListRef v,CFStringRef d,CFStringRef u,CFStringRef h){
    if(!pac_domain(d)){set_pref(k,v,d,u,h);return;}
    if(v)CFDictionarySetValue(pac_preferences,k,v);else CFDictionaryRemoveValue(pac_preferences,k);
}
static Boolean pref_sync(CFStringRef d){return pac_domain(d)?true:sync_pref(d);}
static OSStatus (*find_password)(CFTypeRef,UInt32,const char*,UInt32,const char*,UInt32*,void**,SecKeychainItemRef*);
static OSStatus password_find(CFTypeRef k,UInt32 sl,const char*s,UInt32 al,const char*a,UInt32*pl,void**p,SecKeychainItemRef*i){
    return find_password(k?k:scratch,sl,s,al,a,pl,p,i);
}
static OSStatus (*create_item)(SecItemClass,SecKeychainAttributeList*,UInt32,const void*,SecKeychainRef,SecAccessRef,SecKeychainItemRef*);
static OSStatus item_create(SecItemClass c,SecKeychainAttributeList*a,UInt32 n,const void*p,SecKeychainRef k,SecAccessRef access,SecKeychainItemRef*i){
    (void)access; return create_item(c,a,n,p,k?k:scratch,NULL,i);
}
static CFDataRef file_data(const char *path){
    FILE*f=fopen(path,"rb");CHECK(f);CHECK(!fseek(f,0,SEEK_END));long n=ftell(f);CHECK(n>=0);rewind(f);
    unsigned char*b=malloc((size_t)n);CHECK(b);CHECK(fread(b,1,(size_t)n,f)==(size_t)n);fclose(f);
    CFDataRef d=CFDataCreate(NULL,b,n);free(b);return d;
}
static SecIdentityRef import_identity(const char *path){
    CFDataRef p12=file_data(path);
    const void *keys[]={kSecImportExportPassphrase,kSecImportExportKeychain};const void *values[]={CFSTR("aquatransport-test"),scratch};
    CFDictionaryRef options=CFDictionaryCreate(NULL,keys,values,2,&kCFTypeDictionaryKeyCallBacks,&kCFTypeDictionaryValueCallBacks);
    CFArrayRef items=NULL;CHECK(SecPKCS12Import(p12,options,&items)==noErr);
    SecIdentityRef result=(SecIdentityRef)CFRetain(CFDictionaryGetValue(CFArrayGetValueAtIndex(items,0),kSecImportItemIdentity));
    CFRelease(items);CFRelease(options);CFRelease(p12);return result;
}
static int read_full(void *p,size_t n){size_t off=0;while(off<n){size_t r=fread((char*)p+off,1,n-off,stdin);if(!r)return 0;off+=r;}return 1;}
static void reply(uint32_t state,int32_t status,int32_t error,AQEAPPacket *packet,const void *keys,size_t keylen,unsigned flags){
    uint32_t n=packet?(uint32_t)aq_eap_packet_length(packet):0;
    uint32_t h[]={htonl(state),htonl((uint32_t)status),htonl((uint32_t)error),htonl(n),htonl((uint32_t)keylen),htonl(flags)};
    CHECK(fwrite(h,1,sizeof h,stdout)==sizeof h);
    if(n)CHECK(fwrite(packet,1,n,stdout)==n);
    if(keylen)CHECK(fwrite(keys,1,keylen,stdout)==keylen);
    fflush(stdout);
}
static char *string_value(CFDictionaryRef p,CFStringRef key,const char *fallback){
    CFStringRef s=CFDictionaryGetValue(p,key);if(!s)return strdup(fallback);
    CHECK(CFGetTypeID(s)==CFStringGetTypeID());CFIndex n=CFStringGetMaximumSizeForEncoding(CFStringGetLength(s),kCFStringEncodingUTF8)+1;
    char*b=malloc((size_t)n);CHECK(b && CFStringGetCString(s,b,n,kCFStringEncodingUTF8));return b;
}
extern CFTypeRef EAPSecIdentityHandleCreate(SecIdentityRef);
int main(int argc,char **argv){
    CHECK(argc==6);atexit(cleanup);
    snprintf(keychain_path,sizeof keychain_path,"%s/eap-matrix-%d.keychain",argv[2],getpid());
    CHECK(SecKeychainCreate(keychain_path,4,"test",false,NULL,&scratch)==noErr);
    CHECK(setenv("AQ_EAP_TEST_KEYCHAIN",keychain_path,1)==0);
    CHECK(dlsym(RTLD_DEFAULT,"aq_eap_fixture_identity_isolation"));
    identity=import_identity(argv[3]);
    const char *slash=strrchr(argv[3],'/');CHECK(slash);
    char path[1024];CHECK(snprintf(path,sizeof path,"%.*s/client2.p12",(int)(slash-argv[3]),argv[3])<(int)sizeof path);
    alternate_identity=import_identity(path);
    CHECK(snprintf(path,sizeof path,"%.*s/client-untrusted.p12",(int)(slash-argv[3]),argv[3])<(int)sizeof path);
    untrusted_identity=import_identity(path);anchor=file_data(argv[4]);
    for(int i=0;i<3;i++){CHECK(snprintf(path,sizeof path,"%.*s/client-ec%d.p12",(int)(slash-argv[3]),argv[3],i)<(int)sizeof path);if(!access(path,R_OK))ec_identities[i]=import_identity(path);}
    pac_preferences=CFDictionaryCreateMutable(NULL,0,&kCFTypeDictionaryKeyCallBacks,&kCFTypeDictionaryValueCallBacks);
    copy_pref=fishhook_resolve(tf_corefoundation_providers,"CFPreferencesCopyValue");
    set_pref=fishhook_resolve(tf_corefoundation_providers,"CFPreferencesSetValue");
    sync_pref=fishhook_resolve(tf_corefoundation_providers,"CFPreferencesAppSynchronize");
    find_password=fishhook_resolve(tf_security_providers,"SecKeychainFindGenericPassword");
    create_item=fishhook_resolve(tf_security_providers,"SecKeychainItemCreateFromContent");
    struct rebinding isolated[]={
      {"CFPreferencesCopyValue",(void*)pref_copy,NULL,tf_corefoundation_providers},
      {"CFPreferencesSetValue",(void*)pref_set,NULL,tf_corefoundation_providers},
      {"CFPreferencesAppSynchronize",(void*)pref_sync,NULL,tf_corefoundation_providers},
      {"SecKeychainFindGenericPassword",(void*)password_find,NULL,tf_security_providers},
      {"SecKeychainItemCreateFromContent",(void*)item_create,NULL,tf_security_providers}};
    CHECK(rebind_symbols(isolated,sizeof isolated/sizeof isolated[0])==0);
    CHECK(setenv("AQUATRANSPORT_DIR",argv[5],1)==0);
    CHECK(dlopen(argv[1],RTLD_NOW|RTLD_LOCAL));
    void*eap=dlopen("/System/Library/PrivateFrameworks/EAP8021X.framework/EAP8021X",RTLD_NOW|RTLD_LOCAL);CHECK(eap);
    const char*names[]={"eaptls_introspect","peap_introspect","eapttls_introspect","eapfast_introspect","eapmschapv2_introspect","eapgtc_introspect","md5_introspect","leap_introspect","eapsim_introspect","eapaka_introspect",NULL};
    for(int i=0;names[i];i++){void*f=dlsym(eap,names[i]);CHECK(f);uint32_t r=EAPClientModuleAddBuiltinModule(f);CHECK(r==0);}
    // eapolclient keeps a method only once it has started. One that needs input is started
    // again, without being freed, after the user has answered.
    AQEAPPlugin plugin;memset(&plugin,0,sizeof plugin);void*module=NULL;int waiting=0;
    CFMutableDictionaryRef props=NULL;char *username=NULL,*password=NULL;
    uint32_t size;
    while(read_full(&size,4)){
        size=ntohl(size);
        if(size==0xfffffffdU){
            CHECK(module);CFStringRef identity=EAPClientModulePluginCopyIdentity(module,&plugin);CHECK(identity);CFDataRef bytes=CFStringCreateExternalRepresentation(NULL,identity,kCFStringEncodingUTF8,0);CFRelease(identity);CHECK(bytes && CFDataGetLength(bytes)<65000);
            size_t n=(size_t)CFDataGetLength(bytes);unsigned char*packet=calloc(1,n+5);CHECK(packet);packet[0]=2;packet[2]=(n+5)>>8;packet[3]=(n+5)&255;packet[4]=1;memcpy(packet+5,CFDataGetBytePtr(bytes),n);CFRelease(bytes);reply(0,0,0,(AQEAPPacket*)packet,NULL,0,0);free(packet);continue;
        }
        if(size==0xfffffffeU){
            CHECK(module && props);CHECK(read_full(&size,4));size=ntohl(size);CHECK(size && size<1024*1024);
            unsigned char*buf=malloc(size);CHECK(buf && read_full(buf,size));CFDataRef data=CFDataCreate(NULL,buf,size);free(buf);
            CFDictionaryRef update=CFPropertyListCreateWithData(NULL,data,kCFPropertyListImmutable,NULL,NULL);CFRelease(data);
            CHECK(update && CFGetTypeID(update)==CFDictionaryGetTypeID());
            CFStringRef value=CFDictionaryGetValue(update,CFSTR("UserPassword"));CHECK(value && CFGetTypeID(value)==CFStringGetTypeID());
            CFDictionarySetValue(props,CFSTR("UserPassword"),value);free(password);password=string_value(props,CFSTR("UserPassword"),"");
            plugin.password=(const uint8_t*)password;plugin.password_length=(uint32_t)strlen(password);plugin.generation++;
            CFRelease(update);reply(0,0,0,NULL,NULL,0,0);continue;
        }
        if(size==0){
            if(module && !waiting)EAPClientModulePluginFree(module,&plugin);module=NULL;waiting=0;
            if(props)CFRelease(props);free(username);free(password);
            CHECK(read_full(&size,4));size=ntohl(size);CHECK(size && size<1024*1024);
            unsigned char *buf=malloc(size);CHECK(buf && read_full(buf,size));
            CFDataRef data=CFDataCreate(NULL,buf,size);free(buf);
            CFPropertyListRef config=CFPropertyListCreateWithData(NULL,data,kCFPropertyListMutableContainersAndLeaves,NULL,NULL);CFRelease(data);
            CHECK(config && CFGetTypeID(config)==CFDictionaryGetTypeID());props=(CFMutableDictionaryRef)config;
            if(CFDictionaryGetValue(props,CFSTR("ResetPACs"))==kCFBooleanTrue)CFDictionaryRemoveAllValues(pac_preferences);
            CFDictionaryRemoveValue(props,CFSTR("ResetPACs"));
            CFTypeRef which_identity=CFDictionaryGetValue(props,CFSTR("TestIdentity"));
            SecIdentityRef chosen_identity=which_identity==kCFBooleanTrue?alternate_identity:
                (which_identity && CFEqual(which_identity,CFSTR("untrusted"))?untrusted_identity:identity);
            if(which_identity && CFGetTypeID(which_identity)==CFStringGetTypeID()){
                for(int i=0;i<3;i++){char name[8];snprintf(name,sizeof name,"ec%d",i);CFStringRef value=CFStringCreateWithCString(NULL,name,kCFStringEncodingUTF8);if(CFEqual(which_identity,value)){CHECK(ec_identities[i]);chosen_identity=ec_identities[i];}CFRelease(value);}
            }
            CFDictionaryRemoveValue(props,CFSTR("TestIdentity"));
            int method=13;CFNumberRef type=CFDictionaryGetValue(props,CFSTR("Method"));CHECK(type && CFNumberGetValue(type,kCFNumberIntType,&method));
            const void *root=anchor;CFArrayRef roots=CFArrayCreate(NULL,&root,1,&kCFTypeArrayCallBacks);
            if(!CFDictionaryContainsKey(props,CFSTR("NoAnchor")))CFDictionarySetValue(props,CFSTR("TLSTrustedCertificates"),roots);CFRelease(roots);
            CFDictionarySetValue(props,CFSTR("TLSAllowTrustExceptions"),kCFBooleanFalse);
            // Legacy macOS applies explicitly provisioned anchors only when
            // the authentication properties identify a provisioned profile.
            CFDictionarySetValue(props,CFSTR("ProfileID"),CFSTR("org.aquatransport.matrix-test"));
            CFDictionarySetValue(props,CFSTR("TLSAllowTrustDecisions"),kCFBooleanFalse);
            CFDictionarySetValue(props,CFSTR("TLSEnableSessionResumption"),kCFBooleanTrue);
            username=string_value(props,CFSTR("UserName"),"aq-test");password=string_value(props,CFSTR("UserPassword"),"aq-test-password");
            int test_mtu=800;CFNumberRef test_mtu_value=CFDictionaryGetValue(props,CFSTR("TestMTU"));if(test_mtu_value)CHECK(CFNumberGetValue(test_mtu_value,kCFNumberIntType,&test_mtu));CFDictionaryRemoveValue(props,CFSTR("TestMTU"));
            if(CFDictionaryGetValue(props,CFSTR("NoPassword"))==kCFBooleanTrue){free(password);password=NULL;CFDictionaryRemoveValue(props,CFSTR("UserPassword"));}
            CFDictionaryRemoveValue(props,CFSTR("NoPassword"));
            memset(&plugin,0,sizeof plugin);plugin.mtu=(uint32_t)test_mtu;plugin.unique_id="aq-matrix";plugin.unique_id_length=9;
            plugin.username=(const uint8_t*)username;plugin.username_length=(uint32_t)strlen(username);
            plugin.password=(const uint8_t*)password;plugin.password_length=password?(uint32_t)strlen(password):0;plugin.properties=props;
            if(method==13 || CFDictionaryGetValue(props,CFSTR("ClientCertificate"))==kCFBooleanTrue)plugin.sec_identity=chosen_identity;
            if(CFDictionaryGetValue(props,CFSTR("TestIdentityHandle"))==kCFBooleanTrue){
                // Name the certificate in the settings, without resolving it for the plugin.
                CFTypeRef handle=EAPSecIdentityHandleCreate(chosen_identity);CHECK(handle);CFDictionarySetValue(props,CFSTR("TLSIdentityHandle"),handle);CFRelease(handle);plugin.sec_identity=NULL;
            }
            CFDictionaryRemoveValue(props,CFSTR("TestIdentityHandle"));
            if(CFDictionaryGetValue(props,CFSTR("TestDenyKey"))==kCFBooleanTrue)setenv("AQ_EAP_TEST_DENY_KEY","1",1);else unsetenv("AQ_EAP_TEST_DENY_KEY");
            CFDictionaryRemoveValue(props,CFSTR("TestDenyKey"));
            plugin.generation=1;module=EAPClientModuleLookup((uint32_t)method);CHECK(module);
            CFArrayRef required=NULL;int32_t error=0;
            int32_t result=EAPClientModulePluginInit(module,&plugin,&required,&error);if(required)CFRelease(required);waiting=result!=0;
            reply(0,result,error,NULL,NULL,0,0);continue;
        }
        CHECK(module && size>=4 && size<=65535);
        AQEAPPacket*input=malloc(size);CHECK(input && read_full(input,size));CHECK(aq_eap_packet_length(input)==size);
        AQEAPPacket*out=NULL;int32_t status=0,error=0;
        if(waiting){
            CFArrayRef required=NULL;plugin.private_data=NULL;int32_t result=EAPClientModulePluginInit(module,&plugin,&required,&error);if(required)CFRelease(required);
            if(result){free(input);reply(0,result,error,NULL,NULL,0,0);continue;}
            waiting=0;
        }
        uint32_t state=EAPClientModulePluginProcess(module,&plugin,input,&out,&status,&error);
        free(input);unsigned char keys[64];size_t keylen=0;unsigned flags=0;
        if(state==1){int n=0;void*k=EAPClientModulePluginSessionKey(module,&plugin,&n);if(k && n==32){memcpy(keys,k,32);k=EAPClientModulePluginServerKey(module,&plugin,&n);if(k&&n==32){memcpy(keys+32,k,32);keylen=64;}}}
        if(state==2){int n=0;CHECK(EAPClientModulePluginSessionKey(module,&plugin,&n)==NULL && n==0);CHECK(EAPClientModulePluginServerKey(module,&plugin,&n)==NULL && n==0);}
        CFDictionaryRef published=EAPClientModulePluginPublishProperties(module,&plugin);
        if(published){
            CFTypeRef version=CFDictionaryGetValue(published,CFSTR("TLSNegotiatedVersion"));if(version){flags|=32;if(CFEqual(version,CFSTR("TLSv1.3")))flags|=64;else if(CFEqual(version,CFSTR("TLSv1.2")))flags|=128;else if(CFEqual(version,CFSTR("TLSv1.1")))flags|=256;else if(CFEqual(version,CFSTR("TLSv1")))flags|=512;}
            CFNumberRef phase_value=CFDictionaryGetValue(published,CFSTR("TEAPCurrentPhase")),done_value=CFDictionaryGetValue(published,CFSTR("TEAPCompletedPhases"));int phase=0,done=0;
            if(phase_value && done_value && CFNumberGetValue(phase_value,kCFNumberIntType,&phase) && CFNumberGetValue(done_value,kCFNumberIntType,&done) && done>0 && phase>done)flags|=8;
            if(CFDictionaryGetValue(published,CFSTR("TEAPCryptoBindingUsed"))==kCFBooleanTrue)flags|=4;
            if(CFDictionaryGetValue(published,CFSTR("FASTCryptoBindingUsed"))==kCFBooleanTrue)flags|=4;if(CFDictionaryGetValue(published,CFSTR("PEAPCryptoBindingUsed"))==kCFBooleanTrue)flags|=4;if(CFDictionaryGetValue(published,CFSTR("TLSSessionWasResumed"))==kCFBooleanTrue)flags|=1;if(CFDictionaryGetValue(published,CFSTR("EAPFASTPACWasProvisioned"))==kCFBooleanTrue)flags|=2;CFRelease(published);}
        reply(state,status,error,out,keys,keylen,flags);memset(keys,0,sizeof keys);
        if(out)EAPClientModulePluginFreePacket(module,&plugin,out);
    }
    if(module && !waiting)EAPClientModulePluginFree(module,&plugin);
    if(props)CFRelease(props);free(username);free(password);CFRelease(anchor);CFRelease(pac_preferences);
    return 0;
}
