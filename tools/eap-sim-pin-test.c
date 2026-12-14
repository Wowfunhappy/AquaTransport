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
static int needs_pin=1,retries=3,attempts,card_open,broken;
struct scard_data*test_scard_init(const char*reader){assert(!strcmp(reader,"synthetic-reader"));card_open++;return (struct scard_data*)1;}
void test_scard_deinit(struct scard_data*card){assert(card==(void*)1);card_open--;}
int test_scard_set_pin(struct scard_data*card,const char*pin){assert(card==(void*)1);if(!needs_pin)return 0;if(!pin)return -1;attempts++;if(broken)return -1;if(strcmp(pin,"1234")){retries--;return -1;}retries=3;return 0;}
int test_scard_get_pin_retry_counter(struct scard_data*card){assert(card==(void*)1);return retries;}
int test_scard_supports_umts(struct scard_data*card){assert(card==(void*)1);return 1;}
int aq_eap_pwd_inner_active(AQEAPPlugin*p){(void)p;return 0;}
int tf_debug(void){return 0;}
void tf_log(const char*format,...){(void)format;}
const char*tf_dir(void){return "/private/tmp/aq-unused-pin-test";}
static void*peer_init(struct eap_sm*sm){(void)sm;return (void*)2;}
static void peer_deinit(struct eap_sm*sm,void*peer){(void)sm;assert(peer==(void*)2);}
static void clear(struct aq_eap_peer*s){s->input_rejected=0;if(s->peer){peer_deinit((struct eap_sm*)s,s->peer);s->peer=NULL;}extra_sim_clear(s);assert(!card_open);}
int main(void){
 CFMutableDictionaryRef properties=CFDictionaryCreateMutable(NULL,0,&kCFTypeDictionaryKeyCallBacks,&kCFTypeDictionaryValueCallBacks);CFDictionarySetValue(properties,CFSTR("EAPSIMReader"),CFSTR("synthetic-reader"));
 AQEAPPlugin p={0};p.username=(const u8*)"0001010000000001";p.username_length=strlen((const char*)p.username);p.mtu=1400;p.properties=properties;
 struct eap_method method={0};method.init=peer_init;method.deinit=peer_deinit;struct aq_eap_peer s={0};s.plugin=&p;s.type=23;s.method=&method;p.private_data=&s;
 assert(pwd_start(&s)==3 && s.pin_required && !attempts);CFArrayRef required=pwd_required(&p);assert(required && CFArrayGetCount(required)==1 && CFEqual(CFArrayGetValueAtIndex(required,0),CFSTR("UserPassword")));CFRelease(required);clear(&s);puts("PASS protected SIM requests native UserPassword without consuming a PIN attempt");
 p.password=(const u8*)"1234";p.password_length=4;assert(!pwd_start(&s) && attempts==1 && !s.pin_required);clear(&s);puts("PASS native password response unlocks the card and initializes the EAP peer");
 retries=1;assert(pwd_start(&s)==17 && attempts==1);clear(&s);retries=-1;assert(pwd_start(&s)==17 && attempts==1);clear(&s);retries=3;puts("PASS final or unknown PIN retry count never sends VERIFY");
 p.password=(const u8*)"12x4";assert(pwd_start(&s)==1 && attempts==1);clear(&s);p.password=(const u8*)"12\0x";assert(pwd_start(&s)==1 && attempts==1);clear(&s);puts("PASS malformed PIN rejected before accessing card credentials");
 p.password=(const u8*)"9999";assert(pwd_start(&s)==1 && attempts==2);clear(&s);puts("PASS incorrect PIN stops the attempt");
 assert(pwd_start(&s)==1 && attempts==2);clear(&s);puts("PASS rejected PIN is not sent to the card again");
 // eapolclient clears a wrong PIN only if the method starts and then reports status 1.
 AQEAPPlugin q=p;q.private_data=NULL;extra_methods[23]=&method;int32_t status=0,error=0;AQEAPPacket*output=NULL;unsigned char request[8]={1,1,0,8,23,5,0,0};
 assert(extra_init(&q,23,NULL,&error)==0 && q.private_data && attempts==2);assert(pwd_process(&q,(AQEAPPacket*)request,&output,&status,&error)==2 && status==1 && !output && attempts==2);
 request[1]=2;assert(pwd_process(&q,(AQEAPPacket*)request,&output,&status,&error)==2 && status==1 && attempts==2);pwd_free(&q);assert(!card_open);puts("PASS rejected PIN is reported as a wrong password");
 p.password=(const u8*)"1234";assert(!pwd_start(&s) && attempts==3);clear(&s);puts("PASS a different PIN is tried");
 attempts=4;retries=3;broken=1;p.password=(const u8*)"1234";assert(pwd_start(&s)!=0 && attempts==5 && retries==3);clear(&s);broken=0;assert(!pwd_start(&s) && attempts==6);clear(&s);puts("PASS a card error does not condemn the PIN");
 // A typed PIN replaces one from the profile that the card has refused.
 CFDictionarySetValue(properties,CFSTR("EAPSIMPin"),CFSTR("8888"));p.password=NULL;p.password_length=0;
 assert(pwd_start(&s)==3 && s.pin_required && attempts==7);clear(&s);assert(pwd_start(&s)==3 && attempts==7);clear(&s);
 p.password=(const u8*)"1234";p.password_length=4;assert(!pwd_start(&s) && attempts==8);clear(&s);assert(!pwd_start(&s) && attempts==9 && retries==3);clear(&s);p.password=(const u8*)"7777";assert(pwd_start(&s)==1 && attempts==10 && retries==2);clear(&s);p.password=(const u8*)"1234";assert(!pwd_start(&s) && attempts==11 && retries==3);clear(&s);CFDictionaryRemoveValue(properties,CFSTR("EAPSIMPin"));puts("PASS a typed PIN replaces a refused profile PIN");
 // eapolclient runs anew for each attempt to join, and only the card remembers a refusal.
 CFDictionarySetValue(properties,CFSTR("EAPSIMPin"),CFSTR("5555"));p.password=NULL;p.password_length=0;retries=2;int sent=attempts;
 assert(pwd_start(&s)==3 && attempts==sent);clear(&s);p.password=(const u8*)"1234";p.password_length=4;assert(!pwd_start(&s) && attempts==sent+1 && retries==3);clear(&s);
 CFDictionaryRemoveValue(properties,CFSTR("EAPSIMPin"));puts("PASS a profile PIN is sent only to a card with all its attempts");
 // A PIN that could not be sent is not asked for.
 p.password=NULL;p.password_length=0;retries=1;sent=attempts;assert(pwd_start(&s)==17 && attempts==sent);clear(&s);retries=0;assert(pwd_start(&s)==17 && attempts==sent);clear(&s);retries=3;puts("PASS no prompt for a PIN that cannot be used");
 p.password=(const u8*)"1234";p.password_length=4;
 // Once the card is unlocked, a refused login says nothing about the PIN.
 AQEAPPlugin u=p;u.private_data=NULL;assert(extra_init(&u,23,NULL,&error)==0);unsigned char bad[5]={4,9,0,5,23};
 assert(pwd_process(&u,(AQEAPPacket*)bad,&output,&status,&error)==2 && status==4);pwd_free(&u);puts("PASS a refused login keeps an accepted PIN");
 // Credentials that change before the first request are judged like those at the start.
 AQEAPPlugin v=p;v.private_data=NULL;v.generation=1;assert(extra_init(&v,23,NULL,&error)==0);unsigned char first[8]={1,1,0,8,23,5,0,0};
 v.generation=2;v.password=(const u8*)"6666";assert(pwd_process(&v,(AQEAPPacket*)first,&output,&status,&error)==2 && status==1);pwd_free(&v);
 v.private_data=NULL;v.generation=1;v.password=(const u8*)"1234";assert(extra_init(&v,23,NULL,&error)==0);v.generation=2;v.password=NULL;v.password_length=0;
 assert(pwd_process(&v,(AQEAPPacket*)first,&output,&status,&error)==0 && status==3);pwd_free(&v);puts("PASS credentials changed before the first request");
 // The client does not free a method that needs input before it starts.
 v.private_data=NULL;CFArrayRef needed=NULL;assert(extra_init(&v,23,&needed,&error)==3 && needed && !v.private_data && !card_open);CFRelease(needed);puts("PASS a prompt leaves no card connection open");
 attempts=2;retries=3;
 needs_pin=0;assert(!pwd_start(&s) && attempts==2);clear(&s);puts("PASS unlocked card does not verify an unnecessary stored password");
 needs_pin=1;p.password=NULL;p.password_length=0;CFDictionarySetValue(properties,CFSTR("EAPSIMPin"),CFSTR("1234"));assert(!pwd_start(&s) && attempts==3);clear(&s);puts("PASS explicitly provisioned PIN remains supported");
 CFRelease(properties);return 0;
}
