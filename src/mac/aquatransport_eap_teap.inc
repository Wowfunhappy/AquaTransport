// TEAP retains Apple's FAST transport/parser through a private plugin instance.
// Only protocol framing and binding formats are adapted. Every server binding
// is verified with TEAP keys before the native parser receives its equivalent.
struct AQTEAP {
    AQEAPPlugin native;
    CFMutableDictionaryRef properties;
    uint32_t root_generation;
    unsigned server_version, role, primary_role, certificate_role;
    unsigned char *server_outer;
    size_t server_outer_length;
    unsigned char peer_outer[6];
    size_t peer_outer_length;
    int outer_certificate, peer_outer_sent, outer_only, intermediate_reply;
    int result_received, result_sent, write_result;
    unsigned char *control;size_t control_length;
    int control_binding, control_result, control_in_write, defer_write;unsigned control_phase;
    unsigned char *payload;size_t payload_length;
    unsigned char binding_response[80], last_nonce[32];
    unsigned binding_count, phase, binding_phase, completed_phase;
    int identity_reply, basic_pending, write_binding, phase_started;
    char *machine_user, *machine_password, *user_name, *user_password;
    SecIdentityRef user_identity, machine_identity;
};
static AQEAPPlugin *eap_method_source(AQEAPState *state){
    return state->teap?&state->teap->native:state->plugin;
}
static unsigned teap_u16(const unsigned char*p){return ((unsigned)p[0]<<8)|p[1];}
static void teap_put16(unsigned char*p,unsigned n){p[0]=(unsigned char)(n>>8);p[1]=(unsigned char)n;}
static CFMutableDictionaryRef teap_properties(CFDictionaryRef original){
    if(original)return CFDictionaryCreateMutableCopy(NULL,0,original);
    return CFDictionaryCreateMutable(NULL,0,fishhook_resolve(tf_corefoundation_providers,"kCFTypeDictionaryKeyCallBacks"),
        fishhook_resolve(tf_corefoundation_providers,"kCFTypeDictionaryValueCallBacks"));
}
static char *teap_string(CFTypeRef value){
    if(!value || CFGetTypeID(value)!=CFStringGetTypeID())return NULL;
    CFIndex size=CFStringGetMaximumSizeForEncoding(CFStringGetLength(value),kCFStringEncodingUTF8)+1;
    if(size<1 || size>65536)return NULL;
    char *s=malloc((size_t)size);if(!s)return NULL;
    if(!CFStringGetCString(value,s,size,kCFStringEncodingUTF8)){free(s);return NULL;}return s;
}
static void teap_clear_string(char **value){if(*value){OPENSSL_cleanse(*value,strlen(*value));free(*value);*value=NULL;}}
static CFTypeRef teap_security_constant(const char*name){
    CFTypeRef*value=fishhook_resolve(tf_security_providers,name);return value?*value:NULL;
}
// Fails only for a malformed fingerprint. A certificate that cannot be found, such as one
// in a user's keychain at the login window, leaves its role without one.
static int teap_find_identity(CFTypeRef fingerprint,SecIdentityRef*identity){
    *identity=NULL;if(!fingerprint)return 1;
    if(CFGetTypeID(fingerprint)!=CFDataGetTypeID() || CFDataGetLength(fingerprint)!=32)return 0;
    CFTypeRef keys[]={teap_security_constant("kSecClass"),teap_security_constant("kSecReturnRef"),teap_security_constant("kSecMatchLimit")};
    CFBooleanRef*yes=fishhook_resolve(tf_corefoundation_providers,"kCFBooleanTrue");
    CFTypeRef values[]={teap_security_constant("kSecClassIdentity"),yes?*yes:NULL,teap_security_constant("kSecMatchLimitAll")};
    for(unsigned i=0;i<3;i++)if(!keys[i] || !values[i])return 0;
    CFDictionaryRef query=CFDictionaryCreate(NULL,(const void**)keys,(const void**)values,3,
        fishhook_resolve(tf_corefoundation_providers,"kCFTypeDictionaryKeyCallBacks"),
        fishhook_resolve(tf_corefoundation_providers,"kCFTypeDictionaryValueCallBacks"));
    if(!query)return 0;CFTypeRef matches=NULL;OSStatus result=SecItemCopyMatching(query,&matches);CFRelease(query);
    if(result!=noErr || !matches)return 1;
    CFIndex count=CFGetTypeID(matches)==CFArrayGetTypeID()?CFArrayGetCount(matches):1;
    for(CFIndex i=0;i<count;i++){
        CFTypeRef item=CFGetTypeID(matches)==CFArrayGetTypeID()?CFArrayGetValueAtIndex(matches,i):matches;
        if(CFGetTypeID(item)!=SecIdentityGetTypeID())continue;
        SecCertificateRef certificate=NULL;if(SecIdentityCopyCertificate((SecIdentityRef)item,&certificate)!=noErr || !certificate)continue;
        CFDataRef data=SecCertificateCopyData(certificate);CFRelease(certificate);if(!data)continue;
        unsigned char digest[32];SHA256(CFDataGetBytePtr(data),(size_t)CFDataGetLength(data),digest);CFRelease(data);
        int equal=!CRYPTO_memcmp(digest,CFDataGetBytePtr(fingerprint),32);OPENSSL_cleanse(digest,sizeof digest);
        if(equal){*identity=(SecIdentityRef)CFRetain(item);break;}
    }
    CFRelease(matches);return 1;
}
static void teap_optional_property(CFMutableDictionaryRef properties,const char*name,CFTypeRef value){
    if(value){eap_set_property(properties,name,value);return;}
    CFStringRef key=CFStringCreateWithCString(NULL,name,kCFStringEncodingUTF8);if(key){CFDictionaryRemoveValue(properties,key);CFRelease(key);}
}
// The certificate supplied for other uses, which a role may use unless it names its own.
static int teap_uses_supplied(const AQTEAP*m,const AQEAPPlugin*p,unsigned role){
    return role==m->certificate_role && !eap_property(p->properties,role==1?"TEAPUserCertificateSHA256":"TEAPMachineCertificateSHA256");
}
// Whether an inner method is configured and a role has the credential for it. Only the
// primary role can prompt, so another one needs a secret of its own. The SIM settings
// name one subscriber, who is the primary role.
static int teap_role_allows(const AQTEAP*m,const AQEAPPlugin*p,unsigned role,unsigned method){
    int listed=0;CFArrayRef types=eap_property(m->properties,"AcceptEAPTypes");
    for(CFIndex i=0;types && i<CFArrayGetCount(types);i++){
        CFTypeRef item=CFArrayGetValueAtIndex(types,i);int type=0;
        if(CFNumberGetValue(item,kCFNumberIntType,&type) && type==(int)method)listed=1;
    }
    if(!listed)return 0;
    if(method==13)return (role==1?m->user_identity:m->machine_identity) ||
        (teap_uses_supplied(m,p,role) && (p->sec_identity || eap_property(p->properties,"TLSIdentityHandle")));
    if(role==m->primary_role)return 1;
    if(method==18 || method==23 || method==50)return 0;
    if(role==2?m->machine_password:m->user_password)return 1;
    return method>=46 && method<=53 && eap_property(p->properties,role==2?"TEAPMachineSharedSecret":"TEAPUserSharedSecret");
}
static int teap_allowed(const AQTEAP*m,const AQEAPPlugin*p,unsigned method){
    return method==1 || method==2 || teap_role_allows(m,p,m->role,method);
}
// Whether the profile can authenticate a role: with an inner method, or with the password
// that a server may request without one.
static int teap_has_identity(const AQTEAP*m,const AQEAPPlugin*p,unsigned role){
    if(role==m->primary_role || !(role==2?m->machine_user:m->user_name))return role==m->primary_role;
    for(unsigned method=3;method<256;method++)if(teap_role_allows(m,p,role,method))return 1;
    CFTypeRef basic=eap_property(p->properties,"TEAPAllowBasicPassword");
    return (role==2?m->machine_password:m->user_password) && (!basic || eap_boolean_true(basic));
}
// The certificate for the outer handshake, which belongs to one role.
static SecIdentityRef teap_outer_identity(const AQTEAP*m,const AQEAPPlugin*p){
    SecIdentityRef own=m->certificate_role==1?m->user_identity:m->machine_identity;
    return own?own:teap_uses_supplied(m,p,m->certificate_role)?p->sec_identity:NULL;
}
static int teap_select_identity(AQTEAP*m,AQEAPPlugin*p){
    m->native.username=p->username;m->native.username_length=p->username_length;
    m->native.password=p->password;m->native.password_length=p->password_length;
    m->native.sec_identity=m->role==1?m->user_identity:m->machine_identity;
    if(!m->native.sec_identity && teap_uses_supplied(m,p,m->role))m->native.sec_identity=p->sec_identity;
    if(m->role==2 && m->primary_role!=2){
        if(!m->machine_user)return 0;
        m->native.username=(const uint8_t*)m->machine_user;m->native.username_length=(uint32_t)strlen(m->machine_user);
        m->native.password=(const uint8_t*)m->machine_password;m->native.password_length=m->machine_password?(uint32_t)strlen(m->machine_password):0;
    }else if(m->role==1 && m->primary_role!=1){
        if(!m->user_name)return 0;
        m->native.username=(const uint8_t*)m->user_name;m->native.username_length=(uint32_t)strlen(m->user_name);
        m->native.password=(const uint8_t*)m->user_password;m->native.password_length=m->user_password?(uint32_t)strlen(m->user_password):0;
    }
    const char*secret=m->role==m->primary_role?"EAPSharedSecret":m->role==2?"TEAPMachineSharedSecret":"TEAPUserSharedSecret";
    const char*options=m->role==m->primary_role?"EAPMethodOptions":m->role==2?"TEAPMachineMethodOptions":"TEAPUserMethodOptions";
    teap_optional_property(m->properties,"EAPSharedSecret",eap_property(p->properties,secret));
    teap_optional_property(m->properties,"EAPMethodOptions",eap_property(p->properties,options));
    return 1;
}
static int teap_refresh(AQTEAP*m,AQEAPPlugin*p){
    if(!m->properties || m->root_generation!=p->generation){
        CFMutableDictionaryRef properties=teap_properties(p->properties);if(!properties)return 0;
        CFArrayRef configured=eap_property(p->properties,"TEAPInnerEAPTypes");
        CFArrayRef types=NULL;
        if(configured){
            if(CFGetTypeID(configured)!=CFArrayGetTypeID() || CFArrayGetCount(configured)<1 || CFArrayGetCount(configured)>8){CFRelease(properties);return 0;}
            for(CFIndex i=0;i<CFArrayGetCount(configured);i++){
                CFTypeRef item=CFArrayGetValueAtIndex(configured,i);int type=0;
                if(CFGetTypeID(item)!=CFNumberGetTypeID() || !CFNumberGetValue(item,kCFNumberIntType,&type) ||
                   (type!=13 && type!=26 && !eap_extra_owned((unsigned)type) && type!=4 && type!=6)){CFRelease(properties);return 0;}
            }
            types=CFRetain(configured);
        }else{
            int values[]={26,13,52,6,4};CFNumberRef numbers[5];
            for(unsigned i=0;i<5;i++)numbers[i]=CFNumberCreate(NULL,kCFNumberIntType,&values[i]);
            types=CFArrayCreate(NULL,(const void**)numbers,5,fishhook_resolve(tf_corefoundation_providers,"kCFTypeArrayCallBacks"));
            for(unsigned i=0;i<5;i++)if(numbers[i])CFRelease(numbers[i]);
        }
        if(!types){CFRelease(properties);return 0;}
        eap_set_property(properties,"AcceptEAPTypes",types);CFRelease(types);
        CFBooleanRef *no=fishhook_resolve(tf_corefoundation_providers,"kCFBooleanFalse");
        if(!no){CFRelease(properties);return 0;}
        eap_set_property(properties,"EAPFASTUsePAC",*no);eap_set_property(properties,"EAPFASTProvisionPAC",*no);
        eap_set_property(properties,"EAPFASTProvisionPACAnonymously",*no);
        if(m->properties)CFRelease(m->properties);m->properties=properties;m->native.properties=properties;
        teap_clear_string(&m->machine_user);teap_clear_string(&m->machine_password);
        m->machine_user=teap_string(eap_property(p->properties,"TEAPMachineUserName"));
        m->machine_password=teap_string(eap_property(p->properties,"TEAPMachinePassword"));
        teap_clear_string(&m->user_name);teap_clear_string(&m->user_password);
        m->user_name=teap_string(eap_property(p->properties,"TEAPUserName"));m->user_password=teap_string(eap_property(p->properties,"TEAPUserPassword"));
        SecIdentityRef user=NULL,machine=NULL;
        if(!teap_find_identity(eap_property(p->properties,"TEAPUserCertificateSHA256"),&user) ||
           !teap_find_identity(eap_property(p->properties,"TEAPMachineCertificateSHA256"),&machine)){
            if(user)CFRelease(user);if(machine)CFRelease(machine);return 0;
        }
        if(m->user_identity)CFRelease(m->user_identity);if(m->machine_identity)CFRelease(m->machine_identity);
        m->user_identity=user;m->machine_identity=machine;
        // A role that names its certificate by fingerprint uses no other, and the native
        // plugin would look this one up by itself.
        if(!teap_uses_supplied(m,p,m->certificate_role))teap_optional_property(properties,"TLSIdentityHandle",NULL);
        m->native.properties=properties;m->native.generation++;m->root_generation=p->generation;
    }
    return teap_select_identity(m,p);
}
static const EVP_MD *teap_digest(Shadow*s){
    const EVP_MD *digest=SSL_CIPHER_get_handshake_digest(SSL_get_current_cipher(s->ssl));
    if(digest && EVP_MD_type(digest)==NID_md5_sha1)digest=EVP_sha256();
    return digest;
}
static int teap_prf(Shadow*s,const void*secret,size_t secret_length,const char*label,
                    const void*seed,size_t seed_length,void*out,size_t length){
    if(secret_length>INT_MAX || seed_length>INT_MAX)return 0;
    EVP_PKEY_CTX*ctx=EVP_PKEY_CTX_new_id(EVP_PKEY_TLS1_PRF,NULL);if(!ctx)return 0;
    const EVP_MD*digest=teap_digest(s);size_t n=length;
    int ok=digest && EVP_PKEY_derive_init(ctx)>0 && EVP_PKEY_CTX_set_tls1_prf_md(ctx,digest)>0 &&
        EVP_PKEY_CTX_set1_tls1_prf_secret(ctx,secret,(int)secret_length)>0 &&
        EVP_PKEY_CTX_add1_tls1_prf_seed(ctx,(const unsigned char*)label,(int)strlen(label))>0 &&
        (!seed_length || EVP_PKEY_CTX_add1_tls1_prf_seed(ctx,seed,(int)seed_length)>0) &&
        EVP_PKEY_derive(ctx,out,&n)>0 && n==length;
    EVP_PKEY_CTX_free(ctx);return ok;
}
static int teap_imck(Shadow*s,int emsk,unsigned char out[60]){
    unsigned char imsk[64]={0},context[72];int modern=SSL_version(s->ssl)==TLS1_3_VERSION,ok=0;
    const void*secret=emsk?s->innerEMSK:s->innerMSK;size_t length=emsk?s->innerEMSKLength:s->innerMSKLength;
    if(emsk && !length)goto done;
    if(modern){
        if(length && !eap_fast13_export(s,"TEAPbindkey@ietf.org",secret,length,imsk,32))goto done;
        memcpy(context,s->fastSIMCK,40);memcpy(context+40,imsk,32);
        ok=eap_fast13_export(s,"EXPORTER: Inner Methods Compound Keys",context,sizeof context,out,60);
    }else{
        if(emsk){const unsigned char seed[]={0,0,64};if(!teap_prf(s,secret,length,"TEAPbindkey@ietf.org",seed,sizeof seed,imsk,64))goto done;}
        else if(length){if(length>32)length=32;memcpy(imsk,secret,length);}
        ok=teap_prf(s,s->fastSIMCK,40,"Inner Methods Compound Keys",imsk,32,out,60);
    }
done:
    OPENSSL_cleanse(imsk,sizeof imsk);OPENSSL_cleanse(context,sizeof context);return ok;
}
static int teap_mac(Shadow*s,AQTEAP*m,const unsigned char binding[80],const unsigned char key[20],unsigned char out[20]){
    unsigned char copy[80],digest[EVP_MAX_MD_SIZE],type=55;unsigned length=0;
    memcpy(copy,binding,80);memset(copy+40,0,40);
    HMAC_CTX*ctx=HMAC_CTX_new();const EVP_MD*md=teap_digest(s);
    int ok=ctx && md && HMAC_Init_ex(ctx,key,20,md,NULL) && HMAC_Update(ctx,copy,80) && HMAC_Update(ctx,&type,1) &&
        (!m->server_outer_length || HMAC_Update(ctx,m->server_outer,m->server_outer_length)) &&
        (!m->peer_outer_length || HMAC_Update(ctx,m->peer_outer,m->peer_outer_length)) && HMAC_Final(ctx,digest,&length) && length>=20;
    if(ok)memcpy(out,digest,20);HMAC_CTX_free(ctx);OPENSSL_cleanse(copy,sizeof copy);OPENSSL_cleanse(digest,sizeof digest);return ok;
}
// Each stage is bound with the key of its own inner method.
static void teap_next_stage(Shadow*s,AQTEAP*m){
    m->phase++;s->fastInnerType=0;s->fastISKReady=0;s->innerMSKLength=s->innerEMSKLength=0;
    OPENSSL_cleanse(s->fastISK,sizeof s->fastISK);OPENSSL_cleanse(s->fastIMSK,sizeof s->fastIMSK);
    OPENSSL_cleanse(s->innerMSK,sizeof s->innerMSK);OPENSSL_cleanse(s->innerEMSK,sizeof s->innerEMSK);
}
static int teap_binding(Shadow*s,AQTEAP*m,const unsigned char*binding){
    unsigned flags=binding[7]>>4;
    if(!m->binding_count){s->fastSeedReady=0;if(!eap_fast13_seed(s))return 0;}
    // Without an inner method its key is zero. A resumed session stands for an earlier
    // login that completed; otherwise the profile must allow this.
    // A request for the identity alone does not start one.
    if(!m->binding_count && !s->fastInnerType && !s->fastISKReady &&
       (SSL_session_reused(s->ssl) || (s->eapClientCertificateSent && eap_boolean_true(eap_property(m->properties,"TEAPAllowOuterCertificateOnly"))) ||
        eap_boolean_true(eap_property(m->properties,"TEAPAllowUnauthenticatedClient")))){
        memset(s->fastISK,0,32);s->innerMSKLength=s->innerEMSKLength=0;s->fastISKReady=1;
        m->outer_only=1;m->phase_started=1;m->phase=1;
    }
    if(binding[4] || binding[5]!=1 || binding[6]!=1 || (binding[7]&15) || flags<1 || flags>3 ||
       (binding[39]&1) || !s->fastSeedReady || !s->fastISKReady ||
       (m->binding_count && !CRYPTO_memcmp(m->last_nonce,binding+8,32)))return 0;
    unsigned char msk[60],emsk[60],mac[20];int ok=0,emsk_valid=0;
    if(!teap_imck(s,0,msk))goto done;
    if(flags&2){if(!teap_mac(s,m,binding,msk+40,mac) || CRYPTO_memcmp(mac,binding+60,20))goto done;}
    if((flags&1) && s->innerEMSKLength && teap_imck(s,1,emsk) && teap_mac(s,m,binding,emsk+40,mac))
        emsk_valid=!CRYPTO_memcmp(mac,binding+40,20);
    if(flags==1 && !emsk_valid)goto done;
    int require_emsk=eap_boolean_true(eap_property(m->properties,"TEAPRequireEMSK"));
    int prefer_emsk=eap_boolean_true(eap_property(m->properties,"TEAPUseEMSK"));
    // A session resumed without an inner method has no EMSK. The login that created it did.
    if(m->outer_only && SSL_session_reused(s->ssl))require_emsk=0;
    if((require_emsk && !emsk_valid) || (prefer_emsk && s->innerEMSKLength && (flags&1) && !emsk_valid))goto done;
    // RFC 9930 documents deployed servers with incompatible EMSK chaining.
    // Prefer the authenticated MSK path unless EMSK is required or requested.
    int use_emsk=emsk_valid && (flags==1 || require_emsk || prefer_emsk);
    const unsigned char *selected=use_emsk?emsk:msk;
    memcpy(s->fastSIMCK,selected,40);memcpy(s->fastCMK,selected+40,20);
    memset(m->binding_response,0,80);teap_put16(m->binding_response,0x800c);teap_put16(m->binding_response+2,76);
    m->binding_response[5]=1;m->binding_response[6]=(unsigned char)m->server_version;
    m->binding_response[7]=(unsigned char)((use_emsk?1:2)<<4)|1;
    memcpy(m->binding_response+8,binding+8,32);m->binding_response[39]|=1;
    if(!teap_mac(s,m,m->binding_response,s->fastCMK,m->binding_response+(use_emsk?40:60)))goto done;
    if(SSL_version(s->ssl)==TLS1_3_VERSION){
        if(!eap_fast13_export(s,"EXPORTER: Session Key Generating Function",s->fastSIMCK,40,s->fastKeys,64) ||
           !eap_fast13_export(s,"EXPORTER: Extended Session Key Generating Function",s->fastSIMCK,40,s->fastKeys+64,64))goto done;
    }else if(!teap_prf(s,s->fastSIMCK,40,"Session Key Generating Function",NULL,0,s->fastKeys,64) ||
             !teap_prf(s,s->fastSIMCK,40,"Extended Session Key Generating Function",NULL,0,s->fastKeys+64,64))goto done;
    memcpy(m->last_nonce,binding+8,32);m->binding_count++;m->binding_phase=m->phase;s->fastBindingPending=1;ok=1;
done:
    OPENSSL_cleanse(msk,sizeof msk);OPENSSL_cleanse(emsk,sizeof emsk);OPENSSL_cleanse(mac,sizeof mac);return ok;
}
// Whether a refused login can be blamed on what the user typed or chose. The client then
// discards it and asks again. It must not when the server refused something else, or when
// the profile supplies the credential and an answer would go unused.
static int eap_credentials_refused(AQEAPState*state,Shadow*s){
    AQTEAP*m=state->teap;int resumed=s && s->ssl && SSL_session_reused(s->ssl);
    if(state->method==13)return !resumed;
    // A bound TEAP stage was accepted, and only the primary role takes typed credentials.
    if(m && (m->role!=m->primary_role || (m->phase && m->binding_phase==m->phase)))return 0;
    // The inner method of the current stage, or 0 if none has started.
    unsigned type=!s || s->fastNoInner?0:state->method==43 || state->method==55?s->fastInnerType:
        state->peap_custom || state->ttls_eap?state->inner_type:state->method==25?s->peapInnerType:0;
    // A method that fails by itself knows what was wrong, such as a PIN.
    if(state->inner_status==1)return 1;
    // Without one, a resumed session or an earlier stage was refused. Otherwise it was the
    // user name, or the password that TTLS sends without an EAP method.
    if(!type)return !resumed && !(m && m->binding_count);
    if(type==18 || type==23 || type==50)return 0;
    if(type==13 && m && !teap_uses_supplied(m,state->plugin,m->role))return 0;
    return !(type>=46 && type<=53 && eap_property(eap_method_source(state)->properties,"EAPSharedSecret"));
}
static int eap_teap_read(Shadow*s,void*bytes,size_t*length,size_t capacity){
    if(s->eapMethod!=55)return 1;
    AQEAPState*state=eap_state_get((AQEAPPlugin*)s->eapOwner);AQTEAP*m=state?state->teap:NULL;
    if(!m){eap_state_release(state);return 0;}
    const unsigned char*p=bytes;unsigned char*out=NULL;size_t out_length=0;int ok=0;
    int binding_seen=0;unsigned inspected_type=0;unsigned char *control=NULL;size_t control_length=0;int control_result=0;
    // TLV order does not change the meaning of a binding followed by the next
    // inner method. Verify the completed method before selecting a new role.
    for(size_t offset=0;offset<*length;){
        if(*length-offset<4)goto done;
        unsigned type=teap_u16(p+offset)&0x3fff;size_t size=teap_u16(p+offset+2);
        if(size>*length-offset-4)goto done;
        if(type==12){inspected_type=12;if(binding_seen++ || size!=76 || !teap_binding(s,m,p+offset))goto done;
            if(!eap_ttls_append(&control,&control_length,m->binding_response,80))goto done;}
        offset+=4+size;
    }
    int identity_seen=0;
    for(size_t offset=0;offset<*length;){
        unsigned type=teap_u16(p+offset)&0x3fff;size_t size=teap_u16(p+offset+2);
        if(type==2){
            inspected_type=2;
            if(identity_seen++ || size!=2 || (teap_u16(p+offset+4)!=1 && teap_u16(p+offset+4)!=2))goto done;
            unsigned role=teap_u16(p+offset+4);
            // Without the requested identity, answer with the type in use and let
            // the server decide whether to accept it.
            if(role!=m->role && teap_has_identity(m,state->plugin,role)){if(m->phase_started && m->binding_phase!=m->phase && m->completed_phase!=m->phase)goto done;m->role=role;m->native.generation++;}
            if(!teap_select_identity(m,state->plugin))goto done;m->identity_reply=1;
        }
        offset+=4+size;
    }
    for(size_t offset=0;offset<*length;){
        if(*length-offset<4)goto done;
        unsigned raw_type=teap_u16(p+offset),type=raw_type&0x3fff;inspected_type=type;size_t size=teap_u16(p+offset+2);
        if(size>*length-offset-4)goto done;
        if(type==2){
            // Identity selection was performed before processing method TLVs.
        }else if(type==12){
            // Already verified; the response is emitted by the TEAP adapter.
        }else if((type==10 || type==3) && size==2 && teap_u16(p+offset+4)==2){
            // The server refuses the login. The native parser acknowledges that and
            // reports it as wrong credentials, for which the client asks again.
            m->result_received=m->result_sent=0;
            if(!eap_ttls_append(&out,&out_length,p+offset,4+size))goto done;
        }else if(type==10 || type==3){
            if(size!=2 || teap_u16(p+offset+4)!=1)goto done;
            if(type==3){m->result_received=1;control_result=1;}
            if(!eap_ttls_append(&control,&control_length,p+offset,4+size))goto done;
        }else if(type==13){
            CFTypeRef allow=eap_property(state->plugin->properties,"TEAPAllowBasicPassword");
            if((allow && !eap_boolean_true(allow)) || (m->role!=m->primary_role && !m->native.password))goto done;
            unsigned char request[]={0x80,9,0,5,1,state->current_identifier,0,5,6};
            if(!eap_ttls_append(&out,&out_length,request,sizeof request))goto done;
            m->basic_pending=1;m->outer_only=0;m->result_received=m->result_sent=0;if(!m->phase_started)m->phase=1;else if(m->binding_phase==m->phase)teap_next_stage(s,m);m->phase_started=1;s->fastBindingUsed=0;
        }else if(type==11){
            if(raw_type&0x8000)goto done; // Ignore optional deprecated PACs; never install them.
        }else if(type==9 && size>=5 && p[offset+4]==1){
            unsigned method=p[offset+8];
            if(method!=2 && method!=3){
                if(!m->phase_started){m->phase=1;m->result_received=m->result_sent=0;}
                else if(m->binding_phase==m->phase){teap_next_stage(s,m);m->result_received=m->result_sent=0;}
                m->outer_only=0;m->phase_started=1;s->fastBindingUsed=m->completed_phase==m->phase;
            }
            if(method==1)m->identity_reply=1;
            if(!teap_allowed(m,state->plugin,method)){
                unsigned char nak[17]={0x80,9,0,0,2,p[offset+5],0,0,3};size_t count=0;
                CFArrayRef allowed=eap_property(m->properties,"AcceptEAPTypes");
                for(CFIndex i=0;allowed && i<CFArrayGetCount(allowed) && count<8;i++){
                    CFTypeRef value=CFArrayGetValueAtIndex(allowed,i);int v=0;
                    if(CFNumberGetValue(value,kCFNumberIntType,&v) && teap_allowed(m,state->plugin,(unsigned)v))nak[9+count++]=(unsigned char)v;
                }
                if(!count)nak[9+count++]=0;
                teap_put16(nak+2,(unsigned)(5+count));teap_put16(nak+6,(unsigned)(5+count));
                if(!eap_ttls_append(&m->payload,&m->payload_length,nak,9+count))goto done;
                unsigned char prompt[]={0x80,9,0,5,1,p[offset+5],0,5,1};
                if(!eap_ttls_append(&out,&out_length,prompt,sizeof prompt))goto done;s->fastSuppressPayload=2;
            }else if(!eap_ttls_append(&out,&out_length,p+offset,4+size))goto done;
        }else if(!eap_ttls_append(&out,&out_length,p+offset,4+size))goto done;
        offset+=4+size;
    }
    if(control_length){
        if(!eap_ttls_append(&m->control,&m->control_length,control,control_length))goto done;
        if(binding_seen){m->control_binding=1;m->control_phase=m->binding_phase;}
        if(control_result)m->control_result=1;
    }
    if(!out_length){
        unsigned char prompt[]={0x80,9,0,5,1,state->current_identifier,0,5,1};
        if(!eap_ttls_append(&out,&out_length,prompt,sizeof prompt))goto done;
        s->fastSuppressPayload=2;
    }
    if(out_length>capacity)goto done;
    memcpy(bytes,out,out_length);*length=out_length;ok=1;
done:
    if(!ok && tf_debug())tf_log("TEAP rejected TLV type=%u phase=%u bound=%u complete=%u role=%u inner=%u ready=%d",inspected_type,m->phase,m->binding_phase,m->completed_phase,m->role,s->fastInnerType,s->fastISKReady);
    if(control){OPENSSL_cleanse(control,control_length);free(control);}if(out){OPENSSL_cleanse(out,out_length);free(out);}eap_state_release(state);return ok;
}
// Keeps the replies to a message queued until its inner method has its input.
static void eap_teap_hold_control(AQEAPState*state,int hold){if(state->teap)state->teap->defer_write=hold;}
static int eap_teap_write(Shadow*s,const void*bytes,size_t length,unsigned char**out,size_t*out_length){
    *out=NULL;*out_length=length;if(s->eapMethod!=55 || !length)return 0;
    AQEAPState*state=eap_state_get((AQEAPPlugin*)s->eapOwner);AQTEAP*m=state?state->teap:NULL;
    if(!m){eap_state_release(state);return -1;}
    const unsigned char*p=bytes;unsigned char*result=NULL;size_t count=0;int ok=0;m->write_binding=m->write_result=0;
    if(m->defer_write){m->control_in_write=0;result=calloc(1,1);if(!result)goto done;*out=result;*out_length=0;result=NULL;ok=1;goto done;}
    if(m->control_length && !eap_ttls_append(&result,&count,m->control,m->control_length))goto done;
    if(m->payload_length && !eap_ttls_append(&result,&count,m->payload,m->payload_length))goto done;
    m->control_in_write=m->control_length || m->payload_length;
    if(m->intermediate_reply){unsigned char intermediate[]={0x80,10,0,2,0,1};if(!eap_ttls_append(&result,&count,intermediate,sizeof intermediate))goto done;}
    if(m->identity_reply){unsigned char identity[]={0x80,2,0,2,0,(unsigned char)m->role};if(!eap_ttls_append(&result,&count,identity,sizeof identity))goto done;}
    for(size_t offset=0;offset<length;){
        if(length-offset<4)goto done;
        unsigned type=teap_u16(p+offset)&0x3fff;size_t size=teap_u16(p+offset+2);if(size>length-offset-4)goto done;
        if(type==12){goto done;
        }else if(type==9 && m->basic_pending && size>=5 && p[offset+4]==2 && p[offset+8]==6){
            size_t user=m->native.username_length,password=size-5;
            if(user>255 || password>255 || (!m->native.username && user))goto done;
            unsigned char header[5]={0x80,14,0,0,(unsigned char)user};teap_put16(header+2,(unsigned)(user+password+2));
            unsigned char password_length=(unsigned char)password;
            if(!eap_ttls_append(&result,&count,header,5) || !eap_ttls_append(&result,&count,m->native.username,user) ||
               !eap_ttls_append(&result,&count,&password_length,1) || !eap_ttls_append(&result,&count,p+offset+9,password))goto done;
            m->basic_pending=0;
        }else if(type==11 || type==19)goto done;
        else{
            if(type==3 && size==2 && teap_u16(p+offset+4)==1)m->write_result=1;
            if(!eap_ttls_append(&result,&count,p+offset,4+size))goto done;
        }
        offset+=4+size;
    }
    m->identity_reply=m->intermediate_reply=0;*out=result;*out_length=count;result=NULL;ok=1;
done:
    if(result){OPENSSL_cleanse(result,count);free(result);}eap_state_release(state);return ok?1:-1;
}
static void teap_control_committed(AQTEAP*m,Shadow*s){
    if(m->control){OPENSSL_cleanse(m->control,m->control_length);free(m->control);m->control=NULL;m->control_length=0;}
    if(m->payload){OPENSSL_cleanse(m->payload,m->payload_length);free(m->payload);m->payload=NULL;m->payload_length=0;}
    if(m->control_binding){m->completed_phase=m->control_phase;s->fastBindingUsed=m->completed_phase==m->phase;s->fastBindingPending=0;m->control_binding=0;}
    if(m->control_result && m->result_received)m->result_sent=1;m->control_result=m->control_in_write=0;
}
static void eap_teap_write_done(Shadow*s,int complete){
    if(s->eapMethod!=55)return;
    AQEAPState*state=eap_state_get((AQEAPPlugin*)s->eapOwner);AQTEAP*m=state?state->teap:NULL;
    if(m && m->control_in_write && complete)teap_control_committed(m,s);
    eap_state_release(state);
}
static int eap_teap_queue_payload(AQEAPState*state,const void*bytes,size_t length){
    return state->teap && eap_ttls_append(&state->teap->payload,&state->teap->payload_length,bytes,length);
}
static int eap_teap_append_control(AQEAPState*state,Shadow*s){
    AQTEAP*m=state->teap;if(!m || (!m->control_length && !m->payload_length && !m->identity_reply))return 1;
    unsigned char*plain=NULL;size_t length=0;unsigned char identity[]={0x80,2,0,2,0,(unsigned char)m->role};
    if(!eap_ttls_append(&plain,&length,m->control,m->control_length) || !eap_ttls_append(&plain,&length,m->payload,m->payload_length) ||
        (m->identity_reply && !eap_ttls_append(&plain,&length,identity,sizeof identity))){if(plain){OPENSSL_cleanse(plain,length);free(plain);}return 0;}
    ERR_clear_error();sh_unblock_write(s);int count=SSL_write(s->ssl,plain,(int)length);
    OPENSSL_cleanse(plain,length);free(plain);if(count!=(int)length)return 0;
    m->identity_reply=0;teap_control_committed(m,s);return 1;
}
static int eap_teap_update_source(AQEAPState*state){return state->teap && teap_refresh(state->teap,state->plugin);}
static uint32_t teap_type(void){return 55;}
static uint32_t teap_version(void){return 1;}
static const char *teap_name(void){return "TEAP";}
static void teap_destroy(AQTEAP*m){
    if(!m)return;
    if(m->native.private_data){void(*release)(AQEAPPlugin*)=eap_introspect_original[43]("free");release(&m->native);}
    if(m->properties)CFRelease(m->properties);free(m->server_outer);
    if(m->control){OPENSSL_cleanse(m->control,m->control_length);free(m->control);}
    if(m->payload){OPENSSL_cleanse(m->payload,m->payload_length);free(m->payload);}
    teap_clear_string(&m->machine_user);teap_clear_string(&m->machine_password);teap_clear_string(&m->user_name);teap_clear_string(&m->user_password);
    if(m->user_identity)CFRelease(m->user_identity);if(m->machine_identity)CFRelease(m->machine_identity);
    OPENSSL_cleanse(m,sizeof *m);free(m);
}
static int32_t teap_init(AQEAPPlugin*p,CFArrayRef*required,int32_t*error){
    AQEAPFrame*frame=eap_current_frame();if(!frame || !frame->state)return 8;
    AQTEAP*m=calloc(1,sizeof *m);if(!m)return 2;
    m->native=*p;m->native.private_data=NULL;m->server_version=1;m->primary_role=p->system_mode?2:1;
    CFTypeRef type=eap_property(p->properties,"TEAPIdentityType");int role=0;
    if(type && (CFGetTypeID(type)!=CFNumberGetTypeID() || !CFNumberGetValue(type,kCFNumberIntType,&role) || (role!=1 && role!=2))){free(m);return 17;}
    if(role)m->primary_role=(unsigned)role;m->role=m->primary_role;m->certificate_role=m->primary_role;
    type=eap_property(p->properties,"TEAPCertificateIdentityType");role=0;
    if(type && (CFGetTypeID(type)!=CFNumberGetTypeID() || !CFNumberGetValue(type,kCFNumberIntType,&role) || (role!=1 && role!=2))){free(m);return 17;}
    if(role)m->certificate_role=(unsigned)role;
    m->outer_certificate=eap_boolean_true(eap_property(p->properties,"TEAPOuterClientCertificate"));
    if(m->outer_certificate){
        if(p->mtu<74){free(m);return 17;}m->native.mtu=p->mtu-10;
    }
    if(!teap_refresh(m,p)){teap_destroy(m);return 17;}
    // Log in without an outer certificate when the one that the profile names is missing.
    int outer=m->outer_certificate && (teap_outer_identity(m,p) || teap_uses_supplied(m,p,m->certificate_role));
    if(outer){unsigned char type[]={0,2,0,2,0,(unsigned char)m->certificate_role};memcpy(m->peer_outer,type,6);m->peer_outer_length=6;}
    CFMutableDictionaryRef initial=teap_properties(m->properties);if(!initial){teap_destroy(m);return 2;}
    CFBooleanRef*required_cert=fishhook_resolve(tf_corefoundation_providers,outer?"kCFBooleanTrue":"kCFBooleanFalse");if(required_cert)eap_set_property(initial,"TLSCertificateIsRequired",*required_cert);
    if(m->outer_certificate)m->native.sec_identity=teap_outer_identity(m,p);
    m->native.properties=initial;
    int32_t(*initialize)(AQEAPPlugin*,CFArrayRef*,int32_t*)=eap_introspect_original[43]("init");
    int32_t status=initialize(&m->native,required,error);m->native.properties=m->properties;CFRelease(initial);
    if(status && status!=3){teap_destroy(m);return status;}
    p->private_data=m;frame->state->teap=m;return status;
}
static uint32_t teap_process(AQEAPPlugin*p,const AQEAPPacket*input,AQEAPPacket**output,int32_t*status,int32_t*error){
    AQTEAP*m=p->private_data;*output=NULL;*status=0;*error=0;
    if(!m || !input || !teap_refresh(m,p)){*status=17;return 2;}
    size_t length=aq_eap_packet_length(input);const unsigned char*bytes=(const unsigned char*)input;
    AQEAPFrame*frame=eap_current_frame();AQEAPState*state=frame?frame->state:NULL;
    if(input->code==3){
        Shadow*s=eap_state_shadow(state);int accepted=s && s->state==SH_STATE_CONNECTED && s->fastBindingUsed && m->result_sent;
        sh_release(s);if(!accepted)*status=17;return accepted?1:2;
    }
    unsigned char *copy=NULL;
    if(input->code==1 && length>=6 && bytes[4]==55){
        if(bytes[5]&0x20){
            m->binding_count=m->phase=m->binding_phase=m->completed_phase=0;m->phase_started=m->write_binding=m->basic_pending=m->identity_reply=m->peer_outer_sent=m->outer_only=m->intermediate_reply=m->result_received=m->result_sent=m->write_result=0;
            if(m->control){OPENSSL_cleanse(m->control,m->control_length);free(m->control);m->control=NULL;m->control_length=0;}
            if(m->payload){OPENSSL_cleanse(m->payload,m->payload_length);free(m->payload);m->payload=NULL;m->payload_length=0;}
            m->control_binding=m->control_result=m->control_in_write=m->defer_write=0;
            m->role=m->primary_role;if(!teap_select_identity(m,p)){*status=17;return 2;}if(m->outer_certificate)m->native.sec_identity=teap_outer_identity(m,p);
            m->server_version=bytes[5]&7;if(!m->server_version || (bytes[5]&0xc0)){*status=17;return 2;}
            const unsigned char*aid=NULL;size_t aid_length=0;
            free(m->server_outer);m->server_outer=NULL;m->server_outer_length=0;
            if(bytes[5]&0x10){
                if(length<10){*status=17;return 2;}
                uint32_t count;memcpy(&count,bytes+6,4);count=ntohl(count);
                if(count!=length-10 || !eap_ttls_append(&m->server_outer,&m->server_outer_length,bytes+10,count)){*status=17;return 2;}
                for(size_t offset=0;offset<count;){
                    if(count-offset<4){*status=17;return 2;}
                    unsigned type=teap_u16(m->server_outer+offset);size_t n=teap_u16(m->server_outer+offset+2);
                    if((type&0x8000) || n>count-offset-4){*status=17;return 2;}
                    if((type&0x3fff)==1){if(aid || !n || n>1024){*status=17;return 2;}aid=m->server_outer+offset+4;aid_length=n;}
                    offset+=4+n;
                }
            }else if(length!=6){*status=17;return 2;}
            unsigned char fallback=0;if(!aid){aid=&fallback;aid_length=1;}
            size_t n=10+aid_length;copy=calloc(1,n);if(!copy){*status=2;return 2;}
            copy[0]=1;copy[1]=input->identifier;teap_put16(copy+2,(unsigned)n);copy[4]=43;copy[5]=0x21;
            teap_put16(copy+6,4);teap_put16(copy+8,(unsigned)aid_length);memcpy(copy+10,aid,aid_length);
        }else{
            if((bytes[5]&0x10) || (bytes[5]&7)!=1){*status=17;return 2;}
            copy=malloc(length);if(!copy){*status=2;return 2;}memcpy(copy,input,length);copy[4]=43;
        }
    }
    uint32_t(*process)(AQEAPPlugin*,const AQEAPPacket*,AQEAPPacket**,int32_t*,int32_t*)=eap_introspect_original[43]("process");
    uint32_t result=process(&m->native,copy?(AQEAPPacket*)copy:input,output,status,error);free(copy);
    if(result!=2 && *status!=3 && !m->defer_write && (m->control_length || m->payload_length)){
        Shadow*s=eap_state_shadow(state);AQEAPMemory*io=s?(AQEAPMemory*)s->conn:NULL;
        if(!s || !io || !io->write || state->cipher_output || !eap_teap_append_control(state,s)){sh_release(s);*status=17;return 2;}
        state->cipher_output=io->write->data;state->cipher_size=io->write->length;state->cipher_offset=0;memset(io->write,0,sizeof *io->write);
        free(*output);*output=eap_ttls_fragment(state,input->identifier);sh_release(s);
        if(!*output){*status=2;return 2;}
    }
    if(*output && aq_eap_packet_length(*output)>=6 && ((unsigned char*)*output)[4]==43){
        unsigned char *packet=(unsigned char*)*output;packet[4]=55;
        if(!m->peer_outer_sent && m->peer_outer_length){
            size_t size=aq_eap_packet_length(*output),header=(packet[5]&0x80)?10:6,extra=4+m->peer_outer_length;
            if(size<header || size+extra>p->mtu || size+extra>65535){free(*output);*output=NULL;*status=17;return 2;}
            unsigned char *joined=malloc(size+extra);if(!joined){free(*output);*output=NULL;*status=2;return 2;}
            memcpy(joined,packet,header);teap_put16(joined+2,(unsigned)(size+extra));joined[5]|=0x10;
            if(header==10){uint32_t total;memcpy(&total,joined+6,4);total=htonl(ntohl(total)+(uint32_t)extra);memcpy(joined+6,&total,4);}
            uint32_t count=htonl((uint32_t)m->peer_outer_length);memcpy(joined+header,&count,4);
            memcpy(joined+header+4,packet+header,size-header);memcpy(joined+size+4,m->peer_outer,m->peer_outer_length);
            free(*output);*output=(AQEAPPacket*)joined;m->peer_outer_sent=1;
        }
    }
    return input->code==1 && result==1?0:result;
}
static void teap_free(AQEAPPlugin*p){
    AQTEAP*m=p?p->private_data:NULL;if(!m)return;
    teap_destroy(m);p->private_data=NULL;
    AQEAPFrame*frame=eap_current_frame();if(frame && frame->state && frame->plugin==p)frame->state->teap=NULL;
}
static void teap_free_packet(AQEAPPlugin*p,AQEAPPacket*packet){(void)p;free(packet);}
static CFArrayRef teap_required(AQEAPPlugin*p){AQTEAP*m=p->private_data;CFArrayRef(*get)(AQEAPPlugin*)=eap_introspect_original[43]("require_properties");return m && get?get(&m->native):NULL;}
static CFDictionaryRef teap_publish(AQEAPPlugin*p){
    AQTEAP*m=p->private_data;if(!m)return NULL;
    CFDictionaryRef(*get)(AQEAPPlugin*)=eap_introspect_original[43]("publish_properties");CFDictionaryRef original=get?get(&m->native):NULL;
    CFMutableDictionaryRef result=teap_properties(original);if(original)CFRelease(original);if(!result)return NULL;
    int values[]={(int)m->phase,(int)m->completed_phase,(int)m->role};
    const char*names[]={"TEAPCurrentPhase","TEAPCompletedPhases","TEAPIdentityType"};
    for(unsigned i=0;i<3;i++){CFNumberRef value=CFNumberCreate(NULL,kCFNumberIntType,&values[i]);if(value){eap_set_property(result,names[i],value);CFRelease(value);}}
    return result;
}
static void *teap_session(AQEAPPlugin*p,int*n){return eap_key_hook(eap_lookup_original(55),p,n,0);}
static void *teap_server(AQEAPPlugin*p,int*n){return eap_key_hook(eap_lookup_original(55),p,n,1);}
static void *eap_teap_introspect(const char*name){
    if(!strcmp(name,"version"))return (void*)teap_version;
    if(!strcmp(name,"eap_type"))return (void*)teap_type;
    if(!strcmp(name,"eap_name"))return (void*)teap_name;
    if(!strcmp(name,"init"))return (void*)teap_init;
    if(!strcmp(name,"process"))return (void*)teap_process;
    if(!strcmp(name,"free"))return (void*)teap_free;
    if(!strcmp(name,"free_packet"))return (void*)teap_free_packet;
    if(!strcmp(name,"require_properties"))return (void*)teap_required;
    if(!strcmp(name,"publish_properties"))return (void*)teap_publish;
    if(!strcmp(name,"session_key"))return (void*)teap_session;
    if(!strcmp(name,"server_key"))return (void*)teap_server;
    return NULL;
}
