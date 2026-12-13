#include <assert.h>
#define scard_init test_scard_init
#define scard_deinit test_scard_deinit
#define scard_set_pin test_scard_set_pin
#define scard_get_pin_retry_counter test_scard_get_pin_retry_counter
#define scard_supports_umts test_scard_supports_umts
#include "../src/mac/aquatransport_eap_methods.c"
#undef scard_init
#undef scard_deinit
#undef scard_set_pin
#undef scard_get_pin_retry_counter
#undef scard_supports_umts
static int needs_pin=1,retries=3,attempts,card_open;
struct scard_data*test_scard_init(const char*reader){assert(!strcmp(reader,"synthetic-reader"));card_open++;return (struct scard_data*)1;}
void test_scard_deinit(struct scard_data*card){assert(card==(void*)1);card_open--;}
int test_scard_set_pin(struct scard_data*card,const char*pin){assert(card==(void*)1);if(!needs_pin)return 0;if(!pin)return -1;attempts++;return strcmp(pin,"1234")?-1:0;}
int test_scard_get_pin_retry_counter(struct scard_data*card){assert(card==(void*)1);return retries;}
int test_scard_supports_umts(struct scard_data*card){assert(card==(void*)1);return 1;}
int aq_eap_pwd_inner_active(AQEAPPlugin*p){(void)p;return 0;}
int tf_debug(void){return 0;}
void tf_log(const char*format,...){(void)format;}
const char*tf_dir(void){return "/private/tmp/aq-unused-pin-test";}
static void*peer_init(struct eap_sm*sm){(void)sm;return (void*)2;}
static void peer_deinit(struct eap_sm*sm,void*peer){(void)sm;assert(peer==(void*)2);}
static void clear(struct aq_eap_peer*s){if(s->peer){peer_deinit((struct eap_sm*)s,s->peer);s->peer=NULL;}extra_sim_clear(s);assert(!card_open);}
int main(void){
 CFMutableDictionaryRef properties=CFDictionaryCreateMutable(NULL,0,&kCFTypeDictionaryKeyCallBacks,&kCFTypeDictionaryValueCallBacks);CFDictionarySetValue(properties,CFSTR("EAPSIMReader"),CFSTR("synthetic-reader"));
 AQEAPPlugin p={0};p.username=(const u8*)"0001010000000001";p.username_length=strlen((const char*)p.username);p.mtu=1400;p.properties=properties;
 struct eap_method method={0};method.init=peer_init;method.deinit=peer_deinit;struct aq_eap_peer s={0};s.plugin=&p;s.type=23;s.method=&method;p.private_data=&s;
 assert(pwd_start(&s)==3 && s.pin_required && !attempts);CFArrayRef required=pwd_required(&p);assert(required && CFArrayGetCount(required)==1 && CFEqual(CFArrayGetValueAtIndex(required,0),CFSTR("UserPassword")));CFRelease(required);clear(&s);puts("PASS protected SIM requests native UserPassword without consuming a PIN attempt");
 p.password=(const u8*)"1234";p.password_length=4;assert(!pwd_start(&s) && attempts==1 && !s.pin_required);clear(&s);puts("PASS native password response unlocks the card and initializes the EAP peer");
 retries=1;assert(pwd_start(&s)==17 && attempts==1);clear(&s);retries=-1;assert(pwd_start(&s)==17 && attempts==1);clear(&s);retries=3;puts("PASS final or unknown PIN retry count never sends VERIFY");
 p.password=(const u8*)"12x4";assert(pwd_start(&s)==17 && attempts==1);clear(&s);p.password=(const u8*)"12\0x";assert(pwd_start(&s)==17 && attempts==1);clear(&s);puts("PASS malformed PIN rejected before accessing card credentials");
 p.password=(const u8*)"9999";assert(pwd_start(&s)==17 && attempts==2);clear(&s);puts("PASS incorrect PIN stops the attempt");
 needs_pin=0;assert(!pwd_start(&s) && attempts==2);clear(&s);puts("PASS unlocked card does not verify an unnecessary stored password");
 needs_pin=1;p.password=NULL;p.password_length=0;CFDictionarySetValue(properties,CFSTR("EAPSIMPin"),CFSTR("1234"));assert(!pwd_start(&s) && attempts==3);clear(&s);puts("PASS explicitly provisioned PIN remains supported");
 CFRelease(properties);return 0;
}
