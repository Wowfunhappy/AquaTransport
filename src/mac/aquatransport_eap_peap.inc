#include <openssl/hmac.h>

static int eap_peap_prf(unsigned version,const void *key,size_t keylen,const char *label,
                        const void *seed,size_t seedlen,unsigned char *out,size_t length){
    unsigned char previous[20]={0};size_t previous_length=0,offset=0;
    if(keylen>INT_MAX || length>255*20)return 0;
    HMAC_CTX *h=HMAC_CTX_new();if(!h)return 0;int ok=1;
    for(unsigned counter=1;offset<length;counter++){
        unsigned char suffix[3];size_t suffix_length;
        if(!version){suffix[0]=(unsigned char)counter;suffix[1]=suffix[2]=0;suffix_length=3;}
        else{suffix[0]=(unsigned char)length;suffix[1]=(unsigned char)counter;suffix_length=2;}
        unsigned n=0;
        if(!HMAC_Init_ex(h,key,(int)keylen,EVP_sha1(),NULL) ||
           (previous_length && !HMAC_Update(h,previous,previous_length)) ||
           !HMAC_Update(h,(const unsigned char*)label,strlen(label)) ||
           (seedlen && !HMAC_Update(h,seed,seedlen)) || !HMAC_Update(h,suffix,suffix_length) ||
           !HMAC_Final(h,previous,&n) || n!=20){ok=0;break;}
        size_t take=length-offset;if(take>20)take=20;memcpy(out+offset,previous,take);offset+=take;previous_length=20;
    }
    HMAC_CTX_free(h);OPENSSL_cleanse(previous,sizeof previous);return ok;
}

static int eap_peap_binding_read(Shadow*s,const void *data,size_t length){
    if(s->eapMethod!=25 || !data || length<5)return 1;
    const unsigned char *packet=data;
    if(packet[0]!=1 || packet[4]!=33)return 1;
    if((((size_t)packet[2]<<8)|packet[3])!=length)return 1; // PEAPv0 can carry a headerless Identity prompt
    const unsigned char *binding=NULL;int success=0;
    size_t offset=5;
    while(offset<length){
        if(offset+4>length)return 0;
        unsigned type=(((unsigned)packet[offset]<<8)|packet[offset+1])&0x3fff;
        size_t n=((size_t)packet[offset+2]<<8)|packet[offset+3];
        if(n>length-offset-4)return 0;
        if(type==3){if(n!=2)return 0;success=packet[offset+4]==0 && packet[offset+5]==1;}
        if(type==12){if(binding || n!=56)return 0;binding=packet+offset;}
        offset+=4+n;
    }
    if(!binding)return 1;
    if(tf_debug())tf_log("PEAP binding: version=%u/%u expected=%u inner=%u key-ready=%d resumed=%d",binding[5],binding[6],s->peapVersion,s->peapInnerType,s->peapISKReady,SSL_session_reused(s->ssl));
    if(!success || binding[4]!=0 || binding[5]!=s->peapVersion || binding[6]!=s->peapVersion || binding[7]!=0)return 0;
    unsigned char tunnel[60],compound[60],input[61],mac[20];unsigned n=0;int valid=0;
    const char *label="client EAP encryption";
    int tls13=SSL_version(s->ssl)==TLS1_3_VERSION,verified=0;
    if(!SSL_session_reused(s->ssl) && !s->peapInnerType)goto done;
    if(s->peapInnerType && s->peapInnerType!=4 && s->peapInnerType!=6 && !s->peapISKReady)goto done;
    memcpy(input,binding,60);memset(input+40,0,20);input[60]=25;
    for(unsigned attempt=0;attempt<(tls13?2u:1u);attempt++){
        if(tls13){
            unsigned char material[128],type=25;const char *name="EXPORTER_EAP_TLS_Key_Material";
            // RFC 9427 derives 128 bytes. Existing hostapd servers instead
            // request 64 for PEAP's compound key. Accept that variant only
            // when its authenticated compound MAC verifies; never skip binding.
            size_t count=attempt?64:128;
            int ok=SSL_export_keying_material(s->ssl,material,count,name,strlen(name),&type,1,1)==1;
            if(ok)memcpy(tunnel,material,sizeof tunnel);
            OPENSSL_cleanse(material,sizeof material);if(!ok)goto done;
        }else if(SSL_export_keying_material(s->ssl,tunnel,sizeof tunnel,label,strlen(label),NULL,0,0)!=1)goto done;
        if(SSL_session_reused(s->ssl) && !s->peapInnerType)memcpy(compound,tunnel,sizeof compound);
        else if(!eap_peap_prf(s->peapVersion,tunnel,40,"Inner Methods Compound Keys",s->peapISK,32,compound,sizeof compound))goto done;
        if(HMAC(EVP_sha1(),compound+40,20,input,sizeof input,mac,&n) && n==20 && !CRYPTO_memcmp(mac,binding+40,20)){
            verified=1;break;
        }
    }
    if(!verified){if(tf_debug())tf_log("PEAP binding: compound MAC mismatch");goto done;}
    memcpy(s->peapBindingResponse,binding,60);s->peapBindingResponse[0]=0;s->peapBindingResponse[1]=12;
    s->peapBindingResponse[7]=1;memset(s->peapBindingResponse+40,0,20);
    memcpy(input,s->peapBindingResponse,60);input[60]=25;
    if(!HMAC(EVP_sha1(),compound+40,20,input,sizeof input,s->peapBindingResponse+40,&n) || n!=20)goto done;
    unsigned char zero=0;
    if(!eap_peap_prf(s->peapVersion,compound,40,"Session Key Generating Function",&zero,1,s->peapKeys,sizeof s->peapKeys))goto done;
    s->peapBindingPending=1;valid=1;
done:
    OPENSSL_cleanse(tunnel,sizeof tunnel);OPENSSL_cleanse(compound,sizeof compound);
    OPENSSL_cleanse(input,sizeof input);OPENSSL_cleanse(mac,sizeof mac);return valid;
}

static size_t eap_peap_binding_write(Shadow*s,const void *data,size_t length,unsigned char **out){
    *out=NULL;if(s->eapMethod!=25 || !s->peapBindingPending || !data || length<5 || length>16324)return 0;
    const unsigned char *packet=data;
    if(packet[0]!=2 || packet[4]!=33 || (((size_t)packet[2]<<8)|packet[3])!=length)return 0;
    unsigned char *copy=malloc(length+60);if(!copy)return (size_t)-1;
    memcpy(copy,packet,length);memcpy(copy+length,s->peapBindingResponse,60);
    copy[2]=(unsigned char)((length+60)>>8);copy[3]=(unsigned char)(length+60);*out=copy;return 60;
}
