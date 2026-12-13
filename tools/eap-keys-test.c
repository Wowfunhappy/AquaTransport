// Exercise Apple's real EAP8021X memory callbacks and key derivation against
// an independent OpenSSL server. No network or user keychain changes.
#include <Security/Security.h>
#include <Security/SecureTransport.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr,"FAIL %d: %s\n",__LINE__,#x); exit(1); } } while (0)
extern OSStatus SSLInternalMasterSecret(SSLContextRef, void *, size_t *);
extern OSStatus SSLInternalClientRandom(SSLContextRef, void *, size_t *);
extern OSStatus SSLInternalServerRandom(SSLContextRef, void *, size_t *);
extern OSStatus SSLInternal_PRF(SSLContextRef, const void *, size_t, const void *, size_t,
                              const void *, size_t, void *, size_t);
extern OSStatus SSLGetResumableSessionInfo(SSLContextRef, Boolean *, void *, size_t *);
extern OSStatus SSLInternalSetSessionTicket(SSLContextRef, const void *, size_t);
typedef void (*MasterSecretFunction)(SSLContextRef, const void *, void *, size_t *);
extern OSStatus SSLInternalSetMasterSecretFunction(SSLContextRef, MasterSecretFunction, const void *);
typedef struct { void *data; size_t length, offset; bool complete; } MemoryBuffer;
typedef struct { bool debug; MemoryBuffer *read, *write; } MemoryIO;
static SSLReadFunc eap_read;
static SSLWriteFunc eap_write;
static OSStatus (*compute_keys)(SSLContextRef, const void *, int, void *, int);
static SSL *pac_server;
static int pac_calls;
static void test_pac_secret(SSLContextRef c, const void *arg, void *secret, size_t *length) {
    (void)arg;unsigned char actual[32],expected[32];size_t n=32;
    CHECK(SSLInternalClientRandom(c,actual,&n)==noErr && n==32);
    CHECK(SSL_get_client_random(pac_server,expected,32)==32 && !memcmp(actual,expected,32));
    n=32;CHECK(SSLInternalServerRandom(c,actual,&n)==noErr && n==32);
    CHECK(SSL_get_server_random(pac_server,expected,32)==32 && !memcmp(actual,expected,32));
    SSLProtocol protocol;SSLCipherSuite suite;
    CHECK(SSLGetNegotiatedProtocolVersion(c,&protocol)==noErr && protocol==(SSLProtocol)8);
    CHECK(SSLGetNegotiatedCipher(c,&suite)==noErr && suite==0x002f);
    CHECK(*length>=48);memset(secret,0x42,48);*length=48;++pac_calls;
}
static int server_pac_secret(SSL *ssl,void *secret,int *length,STACK_OF(SSL_CIPHER)*peers,const SSL_CIPHER **selected,void *arg){
    (void)ssl;(void)arg;CHECK(*length>=48);
    for(int i=0;peers && i<sk_SSL_CIPHER_num(peers);i++){
        const SSL_CIPHER*c=sk_SSL_CIPHER_value(peers,i);
        if(SSL_CIPHER_get_protocol_id(c)==0x002f){*selected=c;memset(secret,0x42,48);*length=48;return 1;}
    }
    return 0;
}
static int server_pac_ticket(SSL *ssl,const unsigned char *ticket,int length,void *arg){
    (void)ssl;(void)arg;return length==3 && ticket[0]==1 && ticket[1]==2 && ticket[2]==3;
}

// An ordinary TLS caller using the same transport must still negotiate TLS 1.3.
static OSStatus plain_read(SSLConnectionRef c, void *p, size_t *n) { return eap_read(c,p,n); }
static OSStatus plain_write(SSLConnectionRef c, const void *p, size_t *n) { return eap_write(c,p,n); }
static void append(MemoryBuffer *b, const void *p, size_t n) {
    size_t left=b->length-b->offset;
    void *next=malloc(left+n); CHECK(next);
    if(left) memcpy(next,(char *)b->data+b->offset,left);
    memcpy((char *)next+left,p,n); free(b->data);
    b->data=next; b->length=left+n; b->offset=0;
}

static void run(const char *certificate, const char *private_key, int version,
                const char *cipher, int ordinary, int reject, int native_pac) {
    SSL_CTX *server_ctx=SSL_CTX_new(TLS_server_method()); CHECK(server_ctx);
    SSL_CTX_set_security_level(server_ctx,0);
    CHECK(SSL_CTX_set_min_proto_version(server_ctx,version)==1);
    CHECK(SSL_CTX_set_max_proto_version(server_ctx,version)==1);
    CHECK(SSL_CTX_set_cipher_list(server_ctx,cipher)==1);
    CHECK(SSL_CTX_use_certificate_file(server_ctx,certificate,SSL_FILETYPE_PEM)==1);
    CHECK(SSL_CTX_use_PrivateKey_file(server_ctx,private_key,SSL_FILETYPE_PEM)==1);
    SSL *server=SSL_new(server_ctx); CHECK(server);
    pac_calls=0;
    if(native_pac==2){pac_server=server;CHECK(SSL_set_session_secret_cb(server,server_pac_secret,NULL)==1);CHECK(SSL_set_session_ticket_ext_cb(server,server_pac_ticket,NULL)==1);}
    BIO *incoming=BIO_new(BIO_s_mem()), *outgoing=BIO_new(BIO_s_mem()); CHECK(incoming && outgoing);
    SSL_set_bio(server,incoming,outgoing); SSL_set_accept_state(server);
    MemoryBuffer input={NULL,0,0,false},output={NULL,0,0,false}; MemoryIO io={false,&input,&output};
    SSLContextRef client=NULL;
    CHECK(SSLNewContext(false,&client)==noErr);
    CHECK(SSLSetIOFuncs(client,ordinary ? plain_read : eap_read,ordinary ? plain_write : eap_write)==noErr);
    CHECK(SSLSetConnection(client,&io)==noErr);
    CHECK(SSLSetProtocolVersion(client,kTLSProtocol1Only)==noErr);
    SSLCipherSuite advertised=0x002f; // native view differs from the actual GCM cipher
    CHECK(SSLSetEnabledCiphers(client,&advertised,1)==noErr);
    CHECK(SSLSetEnableCertVerify(client,false)==noErr); // fixture certificate only
    if(native_pac == 1) {
        const unsigned char ticket[]={1,2,3};
        CHECK(SSLInternalSetSessionTicket(client,ticket,sizeof ticket)==noErr);
    } else if(native_pac == 2) {
        const unsigned char ticket[]={1,2,3};
        CHECK(SSLInternalSetSessionTicket(client,ticket,sizeof ticket)==noErr);
        CHECK(SSLInternalSetMasterSecretFunction(client,test_pac_secret,NULL)==noErr);
    } else if(!ordinary) {
        unsigned char sentinel[48]; memset(sentinel,0xa5,sizeof sentinel); size_t n=sizeof sentinel;
        CHECK(SSLInternalMasterSecret(client,sentinel,&n)!=noErr);
        CHECK(sentinel[0]==0xa5 && sentinel[47]==0xa5);
    }
    OSStatus status=errSSLWouldBlock;
    int server_done=0,failed=0;
    for(int step=0;step<1000 && !(status==noErr && server_done);step++) {
        if(status!=noErr) status=SSLHandshake(client);
        if(output.length) {
            CHECK(BIO_write(incoming,output.data,(int)output.length)==(int)output.length);
            free(output.data); memset(&output,0,sizeof output);
        }
        if(status!=noErr && status!=errSSLWouldBlock) { failed=1; break; }
        if(!server_done) {
            int result=SSL_do_handshake(server);
            if(result==1) server_done=1;
            else {
                int error=SSL_get_error(server,result);
                if(error!=SSL_ERROR_WANT_READ && error!=SSL_ERROR_WANT_WRITE) { failed=1; break; }
            }
        }
        unsigned char transfer[16384]; int n;
        while((n=BIO_read(outgoing,transfer,sizeof transfer))>0) append(&input,transfer,(size_t)n);
    }
    if(reject) {
        CHECK(failed);
        unsigned char secret[48]; size_t n=sizeof secret;
        if (!native_pac) CHECK(SSLInternalMasterSecret(client,secret,&n)!=noErr);
        puts(native_pac ? "PASS PAC context keeps native TLS instead of silently losing its ticket" :
             "PASS legacy EAP rejects TLS 1.3 without exporting invalid key material");
    } else {
        if(failed) { fprintf(stderr,"TLS status=%d version=%x\n",(int)status,version); ERR_print_errors_fp(stderr); }
        CHECK(!failed && status==noErr && server_done);
        CHECK(SSL_version(server)==version);
        if(ordinary) {
            unsigned char secret[48]; size_t n=sizeof secret;
            CHECK(SSLInternalMasterSecret(client,secret,&n)!=noErr);
            Boolean resumed=true; n=32;
            CHECK(SSLGetResumableSessionInfo(client,&resumed,secret,&n)==noErr && !resumed && n==0);
            puts("PASS ordinary caller retains TLS 1.3; legacy master-secret API fails closed");
        } else {
            const char label[]="client EAP encryption";
            unsigned char actual[128],expected[128];
            CHECK(compute_keys(client,label,(int)strlen(label),actual,sizeof actual)==noErr);
            CHECK(SSL_export_keying_material(server,expected,sizeof expected,label,strlen(label),NULL,0,0)==1);
            CHECK(!memcmp(actual,expected,sizeof actual));
            unsigned char client_random[32],server_random[32],secret[48],peer[48]; size_t n;
            n=sizeof secret; CHECK(SSLInternalMasterSecret(client,secret,&n)==noErr && n==48);
            CHECK(SSL_SESSION_get_master_key(SSL_get_session(server),peer,sizeof peer)==48);
            CHECK(!memcmp(secret,peer,48));
            n=sizeof client_random; CHECK(SSLInternalClientRandom(client,client_random,&n)==noErr && n==32);
            CHECK(SSL_get_client_random(server,peer,sizeof peer)==32 && !memcmp(client_random,peer,32));
            n=sizeof server_random; CHECK(SSLInternalServerRandom(client,server_random,&n)==noErr && n==32);
            CHECK(SSL_get_server_random(server,peer,sizeof peer)==32 && !memcmp(server_random,peer,32));
            if(!native_pac) {
                memset(peer,0xa5,sizeof peer); n=47;
                CHECK(SSLInternalMasterSecret(client,peer,&n)==errSecParam && n==47);
                CHECK(peer[0]==0xa5 && peer[47]==0xa5);
                n=31; CHECK(SSLInternalClientRandom(client,peer,&n)==errSecParam && n==31);
                CHECK(SSLInternalMasterSecret(client,NULL,&n)==errSecParam);
                CHECK(SSLInternalServerRandom(client,peer,NULL)==errSecParam);
                unsigned char seed[64]; memcpy(seed,client_random,32); memcpy(seed+32,server_random,32);
                const char binary_label[]="test\0label";
                CHECK(SSLInternal_PRF(client,secret,48,binary_label,sizeof binary_label,seed,64,actual,64)==noErr);
                CHECK(SSL_export_keying_material(server,expected,64,binary_label,sizeof binary_label,NULL,0,0)==1);
                CHECK(!memcmp(actual,expected,64));
                CHECK(SSLInternal_PRF(client,NULL,48,label,strlen(label),seed,64,actual,64)==errSecParam);
                CHECK(SSLInternal_PRF(client,secret,(size_t)INT_MAX+1,label,strlen(label),seed,64,actual,64)==errSecParam);
                CHECK(SSLInternal_PRF(client,secret,48,label,strlen(label),seed,64,actual,0)==noErr);
                CHECK(SSLInternalSetSessionTicket(client,"x",1)==errSecBadReq);
                CHECK(SSLInternalSetMasterSecretFunction(client,test_pac_secret,NULL)==errSecBadReq);
            }
            Boolean resumed=true; n=32;
            CHECK(SSLGetResumableSessionInfo(client,&resumed,peer,&n)==noErr && resumed==(SSL_session_reused(server)?true:false) && n<=32);
            if(!resumed)CHECK(n==0);
            if(native_pac==2)CHECK(pac_calls>0 && resumed);
            if(!native_pac) {
                n=31; CHECK(SSLGetResumableSessionInfo(client,&resumed,peer,&n)==errSecParam && n==31);
                CHECK(SSLGetResumableSessionInfo(client,NULL,peer,&n)==errSecParam);
            }
            SSLProtocol reported; CHECK(SSLGetNegotiatedProtocolVersion(client,&reported)==noErr && reported==kTLSProtocol1);
            OPENSSL_cleanse(secret,sizeof secret); OPENSSL_cleanse(peer,sizeof peer);
            OPENSSL_cleanse(actual,sizeof actual); OPENSSL_cleanse(expected,sizeof expected);
            printf("PASS %s: %s / %s, real Apple EAP MSK+EMSK match server exporter\n",
                   native_pac ? "OpenSSL PAC/ticket context" : "AquaTransport",SSL_get_version(server),SSL_get_cipher(server));
        }
    }
    SSLClose(client); SSLDisposeContext(client);
    free(input.data); free(output.data); SSL_free(server); SSL_CTX_free(server_ctx);
}

int main(int argc,char **argv) {
    CHECK(argc==5);
    CHECK(setenv("AQUATRANSPORT_DIR",argv[2],1)==0);
    CHECK(dlopen(argv[1],RTLD_NOW|RTLD_LOCAL));
    void *eap=dlopen("/System/Library/PrivateFrameworks/EAP8021X.framework/EAP8021X",RTLD_NOW|RTLD_LOCAL);
    CHECK(eap);
    eap_read=(SSLReadFunc)dlsym(eap,"EAPSSLMemoryIORead");
    eap_write=(SSLWriteFunc)dlsym(eap,"EAPSSLMemoryIOWrite");
    compute_keys=(void *)dlsym(eap,"EAPTLSComputeKeyData"); CHECK(eap_read && eap_write && compute_keys);
    run(argv[3],argv[4],TLS1_2_VERSION,"ECDHE-RSA-AES128-GCM-SHA256",0,0,0);
    run(argv[3],argv[4],TLS1_2_VERSION,"ECDHE-RSA-AES256-GCM-SHA384",0,0,0);
    run(argv[3],argv[4],TLS1_2_VERSION,"ECDHE-RSA-AES128-SHA",0,0,0);
    run(argv[3],argv[4],TLS1_VERSION,"ECDHE-RSA-AES128-SHA",0,0,0);
    run(argv[3],argv[4],TLS1_1_VERSION,"ECDHE-RSA-AES128-SHA",0,0,0);
    run(argv[3],argv[4],TLS1_3_VERSION,"DEFAULT",0,1,0);
    run(argv[3],argv[4],TLS1_3_VERSION,"DEFAULT",1,0,0);
    run(argv[3],argv[4],TLS1_2_VERSION,"AES128-SHA",0,0,1);
    run(argv[3],argv[4],TLS1_2_VERSION,"AES128-SHA",0,0,2);
    return 0;
}
