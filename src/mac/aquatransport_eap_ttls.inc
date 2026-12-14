// Fill the legacy TTLS plugin's EAP-inner-method gap. Its original code sends
// EAP-Identity but then ACKs incoming tunneled EAP without processing it.
// Use the exported native inner plugins and the public memory-I/O layout;
// never read or modify Apple's private TTLS plugin structure.
#include <arpa/inet.h>
typedef struct { void *data; size_t length, offset; bool complete; } AQEAPBuffer;
typedef struct { bool debug; AQEAPBuffer *read, *write; } AQEAPMemory;
#define AQ_EAP_TUNNEL_LIMIT (128u * 1024u)
static int eap_save_pending(AQEAPState *state,const AQEAPPacket *packet){
    AQEAPPacket *copy=NULL;
    if(packet){size_t n=aq_eap_packet_length(packet);if(n<4 || n>65535)return 0;copy=malloc(n);if(!copy)return 0;memcpy(copy,packet,n);}
    free(state->pending_inner);state->pending_inner=copy;state->pending_generation=state->plugin->generation;return 1;
}
static void eap_ttls_clear(AQEAPState *state) {
    if(state->inner_module && eap_free_original)eap_free_original(state->inner_module,&state->inner_plugin);
    state->inner_module=NULL;state->inner_type=0;state->inner_success=0;
    state->peap_custom=state->inner_initialized=0;state->inner_status=state->inner_error=0;
    free(state->pending_inner);state->pending_inner=NULL;
    if(state->inner_required)CFRelease(state->inner_required);state->inner_required=NULL;
    if(state->inner_properties)CFRelease(state->inner_properties);state->inner_properties=NULL;
    if(state->avps){OPENSSL_cleanse(state->avps,state->avps_size);free(state->avps);}
    if(state->inner_packet){OPENSSL_cleanse(state->inner_packet,state->inner_packet_size);free(state->inner_packet);}
    free(state->cipher_output);state->avps=state->inner_packet=state->cipher_output=NULL;
    state->avps_size=state->inner_packet_size=state->cipher_size=state->cipher_offset=0;
    free(state->transport_wire);free(state->transport_output);state->transport_wire=state->transport_output=NULL;
    state->transport_size=state->transport_expected=state->transport_output_size=0;
}
static int eap_ttls_append(unsigned char **buffer,size_t *size,const void *bytes,size_t length){
    if(length>AQ_EAP_TUNNEL_LIMIT-*size)return 0;
    unsigned char *p=realloc(*buffer,*size+length);if(!p && length)return 0;
    *buffer=p;if(length)memcpy(p+*size,bytes,length);*size+=length;return 1;
}
static AQEAPPacket *eap_ttls_fragment(AQEAPState *state,uint8_t identifier){
    size_t mtu=state->plugin->mtu;if(mtu<14 || mtu>65535)return NULL;
    size_t left=state->cipher_size-state->cipher_offset;
    int first=state->cipher_offset==0,more=left>mtu-6;
    size_t header=first && more?10:6,chunk=left>mtu-header?mtu-header:left;
    unsigned char *packet=calloc(1,header+chunk);if(!packet)return NULL;
    packet[0]=2;packet[1]=identifier;packet[2]=(uint8_t)((header+chunk)>>8);packet[3]=(uint8_t)(header+chunk);packet[4]=(uint8_t)state->method;
    if(state->method==25)packet[5]=(uint8_t)state->peap_version;
    else if(state->method==43 || state->method==55)packet[5]=1;
    if(left>chunk)packet[5]|=0x40;
    if(header==10){uint32_t length=htonl((uint32_t)state->cipher_size);packet[5]|=0x80;memcpy(packet+6,&length,4);}
    memcpy(packet+header,state->cipher_output+state->cipher_offset,chunk);state->cipher_offset+=chunk;
    if(state->cipher_offset==state->cipher_size){free(state->cipher_output);state->cipher_output=NULL;state->cipher_size=state->cipher_offset=0;}
    return (AQEAPPacket*)packet;
}
static int eap_ttls_write(Shadow *s,const AQEAPPacket *packet){
    size_t n=aq_eap_packet_length(packet),length=8+n,padded=(length+3)&~(size_t)3;
    if(n<4 || n>65535)return 0;
    unsigned char *avp=calloc(1,padded);if(!avp)return 0;
    avp[3]=79;avp[4]=0x40;avp[5]=(uint8_t)(length>>16);avp[6]=(uint8_t)(length>>8);avp[7]=(uint8_t)length;
    memcpy(avp+8,packet,n);sh_unblock_write(s);
    int result=SSL_write(s->ssl,avp,(int)padded);OPENSSL_cleanse(avp,padded);free(avp);
    return result==(int)padded;
}
// Whether no inner method that the profile allows uses a password. The native plugin asks
// for one before any inner method has been chosen.
static int eap_ttls_passwordless(AQEAPState *state){
    if(!state->ttls_eap || state->plugin->password)return 0;
    CFArrayRef types=eap_property(state->plugin->properties,"TTLSInnerEAPTypes");
    if(!types || CFGetTypeID(types)!=CFArrayGetTypeID() || !CFArrayGetCount(types))return 0;
    int shared=eap_property(state->plugin->properties,"EAPSharedSecret")!=NULL;
    for(CFIndex i=0;i<CFArrayGetCount(types);i++){
        CFTypeRef item=CFArrayGetValueAtIndex(types,i);int type=0;
        if(CFGetTypeID(item)!=CFNumberGetTypeID() || !CFNumberGetValue(item,kCFNumberIntType,&type))return 0;
        if(type!=13 && type!=18 && type!=23 && type!=50 && !(shared && type>=46 && type<=53))return 0;
    }
    return 1;
}
static int eap_ttls_inner(AQEAPState *state,Shadow *s,const AQEAPPacket *packet,int32_t *status,int32_t *error){
    size_t length=aq_eap_packet_length(packet);
    if(length<4)return 0;
    const unsigned char *raw=(const unsigned char*)packet;
    AQEAPPacket *response=NULL;
    if(packet->code==1){
        if(length<5)return 0;
        unsigned type=raw[4];
        if(type==1){
            size_t n=state->plugin->username_length;
            if(n>65530)return 0;
            unsigned char *p=calloc(1,5+n);if(!p)return 0;
            p[0]=2;p[1]=packet->identifier;p[2]=(uint8_t)((5+n)>>8);p[3]=(uint8_t)(5+n);p[4]=1;
            if(n)memcpy(p+5,state->plugin->username,n);int ok=eap_ttls_write(s,(AQEAPPacket*)p);free(p);return ok;
        }
        if(type==2){
            // A Notification belongs to no method and is acknowledged at any point.
            unsigned char reply[5]={2,packet->identifier,0,5,2};return eap_ttls_write(s,(AQEAPPacket*)reply);
        }
        // Password methods are the default. Certificate authentication must
        // be explicitly provisioned; never offer an unconfigured identity.
        unsigned char allowed[12]={26,6,4,17,13,52};size_t count=3;
        CFArrayRef configured=eap_property(state->plugin->properties,"TTLSInnerEAPTypes");
        if(configured && CFGetTypeID(configured)==CFArrayGetTypeID()){
            count=0;
            for(CFIndex i=0;i<CFArrayGetCount(configured)&&count<12;i++){
                CFTypeRef item=CFArrayGetValueAtIndex(configured,i);int v=0;
                if(CFGetTypeID(item)==CFNumberGetTypeID() && CFNumberGetValue(item,kCFNumberIntType,&v) && (v==26||v==6||v==4||v==17||(v==13&&eap_has_certificate(state->plugin))||eap_extra_owned((unsigned)v)))allowed[count++]=(unsigned char)v;
            }
        }
        int accepted=0;for(size_t i=0;i<count;i++)if(type==allowed[i])accepted=1;
        if(!accepted){
            unsigned char nak[17]={2,packet->identifier,0,0,3};nak[3]=(unsigned char)(5+count);
            memcpy(nak+5,allowed,count);return count && eap_ttls_write(s,(AQEAPPacket*)nak);
        }
        if(!state->inner_module || state->inner_type!=type || !state->inner_initialized){
            if(state->inner_module)eap_free_original(state->inner_module,&state->inner_plugin);
            state->inner_module=eap_lookup_original?eap_lookup_original(type):NULL;
            if(!state->inner_module)return 0;
            state->inner_type=type;state->inner_plugin=*state->plugin;state->inner_plugin.private_data=NULL;
            if(state->inner_required)CFRelease(state->inner_required);state->inner_required=NULL;
            int32_t result=type==13?eap_init_hook(state->inner_module,&state->inner_plugin,&state->inner_required,error):
                eap_init_original(state->inner_module,&state->inner_plugin,&state->inner_required,error);
            if(result){*status=result;return result==3 && eap_save_pending(state,packet);}
            state->inner_initialized=1;
        }
    }
    if(!state->inner_module)return 0;
    state->inner_plugin.username=state->plugin->username;state->inner_plugin.username_length=state->plugin->username_length;
    state->inner_plugin.password=state->plugin->password;state->inner_plugin.password_length=state->plugin->password_length;
    state->inner_plugin.properties=state->plugin->properties;state->inner_plugin.generation=state->plugin->generation;
    uint32_t result=state->inner_type==13?eap_process_hook(state->inner_module,&state->inner_plugin,packet,&response,status,error):
        eap_process_original(state->inner_module,&state->inner_plugin,packet,&response,status,error);
    if(tf_debug())tf_log("TTLS inner method=%u code=%u result=%u status=%d",state->inner_type,packet->code,result,(int)*status);
    if(state->inner_required)CFRelease(state->inner_required);
    state->inner_required=eap_required_original?eap_required_original(state->inner_module,&state->inner_plugin):NULL;
    int ok=result!=2;
    if(response){ok=eap_ttls_write(s,response)&&ok;eap_free_packet_original(state->inner_module,&state->inner_plugin,response);}
    if(result==1)state->inner_success=1;
    if(*status==3){if(!eap_save_pending(state,packet))ok=0;}else eap_save_pending(state,NULL);
    return ok;
}
static int eap_ttls_process(AQEAPState *state,Shadow *s,const AQEAPPacket *input,AQEAPPacket **output,int32_t *status,int32_t *error){
    AQEAPMemory *io=(AQEAPMemory*)s->conn;
    if(!io || !io->read || !io->write)return 0;
    // Don't consume a partially reassembled outer TLS message.
    if(io->read->data && !io->read->complete)return 1;
    size_t old_output=io->write->length;
    unsigned char plain[16384];
    for(;;){
        int e=0;int n=sh_eap_read(s,plain,sizeof plain,&e);
        if(n>0){if(!eap_ttls_append(&state->avps,&state->avps_size,plain,(size_t)n)){OPENSSL_cleanse(plain,sizeof plain);return 0;}continue;}
        if(e!=SSL_ERROR_WANT_READ && e!=SSL_ERROR_WANT_WRITE){OPENSSL_cleanse(plain,sizeof plain);return 0;}
        break;
    }
    OPENSSL_cleanse(plain,sizeof plain);
    size_t consumed=0;
    while(state->avps_size-consumed>=8){
        unsigned char *a=state->avps+consumed;
        uint32_t code;memcpy(&code,a,4);code=ntohl(code);
        size_t length=((size_t)a[5]<<16)|((size_t)a[6]<<8)|a[7],header=(a[4]&0x80)?12:8,padded=(length+3)&~(size_t)3;
        if(length<header || length>AQ_EAP_TUNNEL_LIMIT)return 0;
        if(padded>state->avps_size-consumed)break;
        if(code==79 && !(a[4]&0x80)){
            if(!eap_ttls_append(&state->inner_packet,&state->inner_packet_size,a+header,length-header))return 0;
            while(state->inner_packet_size>=4){
                AQEAPPacket *packet=(AQEAPPacket*)state->inner_packet;size_t n=aq_eap_packet_length(packet);
                if(n<4)return 0;if(n>state->inner_packet_size)break;
                if(!eap_ttls_inner(state,s,packet,status,error))return 0;
                size_t left=state->inner_packet_size-n;
                memmove(state->inner_packet,state->inner_packet+n,left);
                OPENSSL_cleanse(state->inner_packet+left,n);state->inner_packet_size=left;
            }
        }else if(a[4]&0x40)return 0;
        consumed+=padded;
    }
    if(consumed){size_t left=state->avps_size-consumed;memmove(state->avps,state->avps+consumed,left);OPENSSL_cleanse(state->avps+left,consumed);state->avps_size=left;}
    if(io->write->length>old_output){
        if(state->cipher_output)return 0;
        state->cipher_output=io->write->data;state->cipher_size=io->write->length;state->cipher_offset=0;
        memset(io->write,0,sizeof *io->write);
        free(*output);*output=eap_ttls_fragment(state,input->identifier);
        if(!*output)return 0;
    }
    return 1;
}
