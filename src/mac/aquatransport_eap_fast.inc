// RFC 9427 FAST key schedule. The native plugin still handles EAP methods,
// prompts and TLVs. Its old T-PRF binding is translated only after the actual
// TLS-1.3 exporter binding has been verified; native keys never reach Wi-Fi.
static int eap_fast13_export(Shadow *s, const char *label, const void *context,
                             size_t context_length, void *out, size_t length) {
    return SSL_export_keying_material(s->ssl,out,length,label,strlen(label),
        context,context_length,1)==1;
}
static int eap_fast13_seed(Shadow *s) {
    if(s->fastSeedReady)return 1;
    const unsigned char type=(unsigned char)s->eapMethod;
    const char*label="EXPORTER: teap session key seed";int modern=SSL_version(s->ssl)==TLS1_3_VERSION;
    if(SSL_export_keying_material(s->ssl,s->fastSIMCK,40,label,strlen(label),modern?&type:NULL,modern?1:0,modern)!=1)return 0;
    memcpy(s->fastNativeSIMCK,s->fastSIMCK,40);s->fastSeedReady=1;return 1;
}
static int eap_fast_tprf_key(const unsigned char key[40],const char *label,const void *seed,size_t seed_length,unsigned char *out,size_t length) {
    unsigned char previous[20]={0},input[192];size_t previous_length=0,offset=0;
    if(!length || length>128 || strlen(label)+seed_length+24>sizeof input)return 0;
    for(unsigned counter=1;offset<length;counter++){
        size_t n=0;unsigned produced=0;
        if(previous_length){memcpy(input,previous,20);n=20;}
        memcpy(input+n,label,strlen(label)+1);n+=strlen(label)+1;
        if(seed_length){memcpy(input+n,seed,seed_length);n+=seed_length;}
        input[n++]=(unsigned char)(length>>8);input[n++]=(unsigned char)length;input[n++]=(unsigned char)counter;
        if(!HMAC(EVP_sha1(),key,40,input,n,previous,&produced) || produced!=20){
            OPENSSL_cleanse(previous,sizeof previous);OPENSSL_cleanse(input,sizeof input);return 0;
        }
        size_t count=length-offset;if(count>20)count=20;memcpy(out+offset,previous,count);offset+=count;previous_length=20;
    }
    OPENSSL_cleanse(previous,sizeof previous);OPENSSL_cleanse(input,sizeof input);return 1;
}
static int eap_fast_tprf(const unsigned char key[40],const unsigned char seed[32],unsigned char out[60]) {
    return eap_fast_tprf_key(key,"Inner Methods Compound Keys",seed,32,out,60);
}
// A server that already trusts the client may bind the tunnel without running an
// inner method. The native plugin then asks an unloaded inner module for its key
// and crashes. Hold the server's message back and present a GTC request instead.
// GTC loads a module and has no key, so the inner key becomes the 32 zero bytes
// that this case requires. eap_fast_replay then delivers the held message.
// An anonymous tunnel has not authenticated the server and needs an inner method.
static int eap_fast_hold_binding(Shadow *s,void *bytes,size_t *length,size_t capacity) {
    if(s->eapMethod!=43 || s->fastInnerType || s->fastCustomInner || s->eapAnonymous)return 1;
    const unsigned char *p=bytes;int binding=0;
    for(size_t offset=0;offset<*length;){
        if(*length-offset<4)return 0;
        unsigned type=(((unsigned)p[offset]<<8)|p[offset+1])&0x3fff;
        size_t size=((size_t)p[offset+2]<<8)|p[offset+3];if(size>*length-offset-4)return 0;
        if(type==12)binding=1;
        offset+=4+size;
    }
    if(!binding)return 1;
    static const unsigned char placeholder[]={0x80,9,0,5,1,1,0,5,6};
    if(s->fastHeld || capacity<sizeof placeholder)return 0;
    unsigned char *copy=malloc(*length);if(!copy)return 0;
    memcpy(copy,bytes,*length);s->fastHeld=copy;s->fastHeldLength=*length;
    OPENSSL_cleanse(bytes,*length);memcpy(bytes,placeholder,sizeof placeholder);
    *length=sizeof placeholder;s->fastSuppressPayload=1;s->fastNoInner=1;return 1;
}
static int eap_fast13_read(Shadow *s,void *bytes,size_t length) {
    if(s->eapMethod!=43)return 1;
    unsigned char *p=bytes;int binding_seen=0;
    for(size_t offset=0;offset<length;){
        if(length-offset<4)return 0;
        unsigned type=(((unsigned)p[offset]<<8)|p[offset+1])&0x3fff;
        size_t size=((size_t)p[offset+2]<<8)|p[offset+3];
        if(size>length-offset-4)return 0;
        if(type==11 && SSL_version(s->ssl)==TLS1_3_VERSION)return 0; // PACs are not used with TLS 1.3.
        if(type==12){
            unsigned char *binding=p+offset;
            if(binding_seen++ || size!=56 || binding[4] || binding[5]!=1 || binding[6]!=1 ||
                binding[7]!=0 || (binding[39]&1) || !s->fastISKReady || !s->fastSeedReady)return 0;
            unsigned char context[72],imck[60],native[60],input[60],mac[20];unsigned mac_length=0;
            int ok=0;memcpy(context,s->fastSIMCK,40);
            memcpy(context+40,s->fastIMSK,32);
            int modern=SSL_version(s->ssl)==TLS1_3_VERSION;
            unsigned char zero[32]={0};
            if(!(modern?eap_fast13_export(s,"EXPORTER: Inner Methods Compound Keys",context,sizeof context,imck,60):
                    eap_fast_tprf(s->fastSIMCK,s->fastISK,imck)) ||
                !eap_fast_tprf(s->fastNativeSIMCK,s->fastCustomInner?zero:s->fastISK,native))goto finish;
            memcpy(input,binding,60);memset(input+40,0,20);
            if(!HMAC(EVP_sha1(),imck+40,20,input,60,mac,&mac_length) || mac_length!=20 ||
                CRYPTO_memcmp(mac,binding+40,20))goto finish;
            if(!HMAC(EVP_sha1(),native+40,20,input,60,binding+40,&mac_length) || mac_length!=20)goto finish;
            memcpy(s->fastSIMCK,imck,40);memcpy(s->fastCMK,imck+40,20);
            memcpy(s->fastNativeSIMCK,native,40);memcpy(s->fastNativeCMK,native+40,20);
            if(modern){
                if(!eap_fast13_export(s,"EXPORTER: Session Key Generating Function",s->fastSIMCK,40,s->fastKeys,64) ||
                    !eap_fast13_export(s,"EXPORTER: Extended Session Key Generating Function",s->fastSIMCK,40,s->fastKeys+64,64))goto finish;
            }else if(!eap_fast_tprf_key(s->fastSIMCK,"Session Key Generating Function",NULL,0,s->fastKeys,64) ||
                !eap_fast_tprf_key(s->fastSIMCK,"Extended Session Key Generating Function",NULL,0,s->fastKeys+64,64))goto finish;
            s->fastBindingPending=1;ok=1;
finish:
            OPENSSL_cleanse(context,sizeof context);OPENSSL_cleanse(imck,sizeof imck);
            OPENSSL_cleanse(native,sizeof native);OPENSSL_cleanse(input,sizeof input);OPENSSL_cleanse(mac,sizeof mac);
            if(!ok)return 0;
        }
        offset+=4+size;
    }
    return 1;
}
static int eap_fast13_write(Shadow *s,const void *bytes,size_t length,unsigned char **out) {
    if(s->eapMethod!=43 || !length)return 0;
    const unsigned char *p=bytes;unsigned char *copy=NULL;int seen=0;
    for(size_t offset=0;offset<length;){
        if(length-offset<4)goto failed;
        unsigned type=(((unsigned)p[offset]<<8)|p[offset+1])&0x3fff;
        size_t size=((size_t)p[offset+2]<<8)|p[offset+3];
        if(size>length-offset-4 || (type==11 && SSL_version(s->ssl)==TLS1_3_VERSION))goto failed;
        if(type==12){
            if(seen++ || size!=56 || !s->fastBindingPending || p[offset+7]!=1 || !(p[offset+39]&1))goto failed;
            copy=malloc(length);if(!copy)goto failed;memcpy(copy,bytes,length);
            unsigned char input[60],mac[20];unsigned n=0;memcpy(input,p+offset,60);memset(input+40,0,20);
            int valid=HMAC(EVP_sha1(),s->fastNativeCMK,20,input,60,mac,&n) && n==20 && !CRYPTO_memcmp(mac,p+offset+40,20);
            if(valid)valid=HMAC(EVP_sha1(),s->fastCMK,20,input,60,copy+offset+40,&n) && n==20;
            OPENSSL_cleanse(input,sizeof input);OPENSSL_cleanse(mac,sizeof mac);if(!valid)goto failed;
        }
        offset+=4+size;
    }
    *out=copy;return copy?1:0;
failed:
    if(copy){OPENSSL_cleanse(copy,length);free(copy);}return -1;
}

// The native FAST parser negotiates only its original inner-method list. A
// placeholder GTC exchange advances that parser while the custom inner method
// supplies the actual wire response. Remove only the placeholder payload;
// preserve any result or crypto-binding TLVs in the same write.
static int eap_fast_remove_placeholder(Shadow*s,const void*bytes,size_t length,unsigned char**out,size_t*removed){
    *out=NULL;*removed=0;if(!s->fastSuppressPayload || !length)return 0;
    const unsigned char*p=bytes;size_t start=0,count=0;
    for(size_t offset=0;offset<length;){
        if(length-offset<4)return -1;
        unsigned type=(((unsigned)p[offset]<<8)|p[offset+1])&0x3fff;
        size_t size=((size_t)p[offset+2]<<8)|p[offset+3];if(size>length-offset-4)return -1;
        if(type==9 && size>=5 && p[offset+4]==2 && p[offset+8]==(s->fastSuppressPayload==2?1:6)){if(count)return -1;start=offset;count=size+4;}
        offset+=4+size;
    }
    if(!count)return -1;
    unsigned char*copy=calloc(1,length-count?length-count:1);if(!copy)return -1;
    memcpy(copy,bytes,start);memcpy(copy+start,p+start+count,length-start-count);
    *out=copy;*removed=count;s->fastSuppressPayload=0;return 1;
}
