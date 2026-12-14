// Test-process-only dyld interposition also reaches lazy-framework imports.
// It confines identity enumeration to the disposable test keychain, and lets
// certificate chains find the test authority there, where a profile would
// install it on a real system.
#include <Security/Security.h>
#include <CoreFoundation/CoreFoundation.h>
#include <stdlib.h>
int aq_eap_fixture_identity_isolation(void){return 1;}
static OSStatus fixture_matching(CFDictionaryRef query,CFTypeRef *result){
    const char *path=getenv("AQ_EAP_TEST_KEYCHAIN");
    CFTypeRef item_class=CFDictionaryGetValue(query,kSecClass);
    if(!path || !item_class || !CFEqual(item_class,kSecClassIdentity))return SecItemCopyMatching(query,result);
    SecKeychainRef keychain=NULL;OSStatus status=SecKeychainOpen(path,&keychain);if(status!=noErr)return status;
    CFMutableDictionaryRef scoped=CFDictionaryCreateMutableCopy(NULL,0,query);
    const void *item=keychain;CFArrayRef list=CFArrayCreate(NULL,&item,1,&kCFTypeArrayCallBacks);
    CFDictionarySetValue(scoped,kSecMatchSearchList,list);
    status=SecItemCopyMatching(scoped,result);
    CFRelease(list);CFRelease(scoped);CFRelease(keychain);return status;
}
static OSStatus fixture_trust(CFTypeRef certificates,CFTypeRef policies,SecTrustRef *trust){
    OSStatus status=SecTrustCreateWithCertificates(certificates,policies,trust);
    const char *path=getenv("AQ_EAP_TEST_KEYCHAIN");SecKeychainRef keychain=NULL;CFArrayRef search=NULL;
    if(status!=noErr || !path || SecKeychainOpen(path,&keychain)!=noErr)return status;
    if(SecKeychainCopySearchList(&search)==noErr){
        CFMutableArrayRef list=CFArrayCreateMutableCopy(NULL,0,search);CFArrayAppendValue(list,keychain);
        SecTrustSetKeychains(*trust,list);CFRelease(list);CFRelease(search);
    }
    CFRelease(keychain);return status;
}
static OSStatus fixture_identity(CFTypeRef search,SecCertificateRef certificate,SecIdentityRef *identity){
    const char *path=getenv("AQ_EAP_TEST_KEYCHAIN");SecKeychainRef keychain=NULL;
    if(search || !path || SecKeychainOpen(path,&keychain)!=noErr)return SecIdentityCreateWithCertificate(search,certificate,identity);
    OSStatus status=SecIdentityCreateWithCertificate(keychain,certificate,identity);CFRelease(keychain);return status;
}
// A user who denies access to the key of an identity.
extern OSStatus SecKeyRawSign(SecKeyRef,SecPadding,const uint8_t*,size_t,uint8_t*,size_t*);
extern OSStatus SecKeyDecrypt(SecKeyRef,SecPadding,const uint8_t*,size_t,uint8_t*,size_t*);
static OSStatus fixture_sign(SecKeyRef key,SecPadding padding,const uint8_t *data,size_t length,uint8_t *signature,size_t *size){
    return getenv("AQ_EAP_TEST_DENY_KEY")?errSecAuthFailed:SecKeyRawSign(key,padding,data,length,signature,size);
}
static OSStatus fixture_decrypt(SecKeyRef key,SecPadding padding,const uint8_t *data,size_t length,uint8_t *plain,size_t *size){
    return getenv("AQ_EAP_TEST_DENY_KEY")?errSecAuthFailed:SecKeyDecrypt(key,padding,data,length,plain,size);
}
__attribute__((used,section("__DATA,__interpose")))
static const struct { const void *replacement,*original; } identity_interpose[]={
    {(const void*)fixture_matching,(const void*)SecItemCopyMatching},
    {(const void*)fixture_trust,(const void*)SecTrustCreateWithCertificates},
    {(const void*)fixture_identity,(const void*)SecIdentityCreateWithCertificate},
    {(const void*)fixture_sign,(const void*)SecKeyRawSign},
    {(const void*)fixture_decrypt,(const void*)SecKeyDecrypt}
};
