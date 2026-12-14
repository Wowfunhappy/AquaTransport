// Additions to the operating system's EAP client, eapolclient.
#include "aquatransport_symbols.h"
#include <CoreFoundation/CoreFoundation.h>
#include <mach-o/dyld.h>
#include <crt_externs.h>
#include <sys/stat.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
static const char*const eap_client_providers[]={"/System/Library/PrivateFrameworks/EAP8021X.framework/Versions/A/EAP8021X",NULL};
static CFTypeRef property(CFDictionaryRef dictionary,const char*name){if(!dictionary)return NULL;CFStringRef key=CFStringCreateWithCString(NULL,name,kCFStringEncodingUTF8);if(!key)return NULL;CFTypeRef value=CFDictionaryGetValue(dictionary,key);CFRelease(key);return value;}
// The native client sends OuterIdentity only for PEAP, TTLS and FAST. Send it for
// TEAP and the SIM methods as well, whose real identity is also private.
static char outer_identity[254];
static void*(*native_attach)(const char*,void(*)(void*,Boolean,void*),void*,CFDictionaryRef*,int*);
static int(*native_config)(void*,CFDictionaryRef*);
static CFDictionaryRef(*native_profile_properties)(CFTypeRef),(*native_default_properties)(CFTypeRef);
static void*(*native_packet)(const void*,int,uint8_t,int,int,const void*,int,int*);
extern int aq_eap_outer_identity_sent(CFDictionaryRef);
static void note_properties(CFTypeRef properties){
 outer_identity[0]=0;
 if(!properties || CFGetTypeID(properties)!=CFDictionaryGetTypeID())return;
 if(aq_eap_outer_identity_sent(properties) && !CFStringGetCString(property(properties,"OuterIdentity"),outer_identity,sizeof outer_identity,kCFStringEncodingUTF8))outer_identity[0]=0;
}
// A configuration that names a profile or the default settings carries only the user's
// credentials, and the hooks below see the settings themselves. Otherwise the settings are
// its EAPClientConfiguration, or the configuration itself when it has none.
static void note_control(CFDictionaryRef dictionary){
 CFTypeRef configuration=property(dictionary,"Configuration");
 if(!configuration || CFGetTypeID(configuration)!=CFDictionaryGetTypeID() || property(configuration,"ClientItemID"))return;
 CFTypeRef settings=property(configuration,"EAPClientConfiguration");
 note_properties(settings && CFGetTypeID(settings)==CFDictionaryGetTypeID()?settings:configuration);
}
static CFDictionaryRef identity_profile_properties(CFTypeRef profile){CFDictionaryRef properties=native_profile_properties(profile);note_properties(properties);return properties;}
static CFDictionaryRef identity_default_properties(CFTypeRef configuration){CFDictionaryRef properties=native_default_properties(configuration);note_properties(properties);return properties;}
static void*identity_packet(const void*buffer,int size,uint8_t code,int identifier,int type,const void*data,int length,int*result){
 if(code==2 && type==1 && outer_identity[0]){data=outer_identity;length=(int)strlen(outer_identity);}return native_packet(buffer,size,code,identifier,type,data,length,result);
}
static void*identity_attach(const char*name,void(*callback)(void*,Boolean,void*),void*context,CFDictionaryRef*out,int*error){void*client=native_attach(name,callback,context,out,error);if(client && out)note_control(*out);return client;}
static int identity_config(void*client,CFDictionaryRef*out){int result=native_config(client,out);if(!result && out)note_control(*out);return result;}
// The native controller starts eapolclient as root, then eapolclient drops
// to -u before loading EAP modules. Prepare that user's private replay-state
// directory while privileged; no helper, UI or driver is required afterward.
static int eap_state_directory(const char*path,uid_t owner,mode_t mode){
 int created=mkdir(path,mode)==0;if(!created && errno!=EEXIST)return 0;
 int fd=open(path,O_RDONLY|O_NOFOLLOW);if(fd<0)return 0;struct stat st;int ok=!fstat(fd,&st) && S_ISDIR(st.st_mode);
 if(ok && created)ok=!fchmod(fd,mode) && !fchown(fd,owner,0);
 if(ok)ok=!fstat(fd,&st) && st.st_uid==owner && (st.st_mode&0777)==mode;
 close(fd);return ok;
}
static void eap_prepare_user_state(void){
 if(geteuid())return;int count=*_NSGetArgc();char**args=*_NSGetArgv();uid_t user=0;
 for(int i=1;i<count;i++){const char*value=NULL;if(!strcmp(args[i],"-u") && i+1<count)value=args[++i];else if(!strncmp(args[i],"-u",2) && args[i][2])value=args[i]+2;if(value){char*end;errno=0;unsigned long number=strtoul(value,&end,10);if(errno || !*value || *end || !number || number>INT_MAX)return;user=(uid_t)number;}}
 if(!user)return;struct stat st;if(lstat("/usr/share/aquatransport",&st) || !S_ISDIR(st.st_mode) || st.st_uid || (st.st_mode&022))return;
 if(!eap_state_directory("/usr/share/aquatransport/user-state",0,0711))return;char directory[160];snprintf(directory,sizeof directory,"/usr/share/aquatransport/user-state/%u",user);(void)eap_state_directory(directory,user,0700);
}
struct tf_hook_group tf_eap_client_hooks(void){
 char executable[1024];uint32_t size=sizeof executable;if(_NSGetExecutablePath(executable,&size) || strcmp(executable,"/System/Library/SystemConfiguration/EAPOLController.bundle/Contents/Resources/eapolclient"))return (struct tf_hook_group){NULL,0};
 eap_prepare_user_state();
 native_attach=fishhook_resolve(eap_client_providers,"EAPOLClientAttach");native_config=fishhook_resolve(eap_client_providers,"EAPOLClientGetConfig");native_profile_properties=fishhook_resolve(eap_client_providers,"EAPOLClientProfileGetAuthenticationProperties");native_packet=fishhook_resolve(eap_client_providers,"EAPPacketCreate");
 native_default_properties=fishhook_resolve(eap_client_providers,"EAPOLClientConfigurationGetDefaultAuthenticationProperties");
 if(!native_packet)return (struct tf_hook_group){NULL,0};
 // Not every system has profiles and default settings. Hook what this one has.
 static struct rebinding bindings[5];size_t count=0;
#define HOOK(name,replacement,original) if(original)bindings[count++]=(struct rebinding){name,(void*)replacement,NULL,eap_client_providers}
 HOOK("EAPPacketCreate",identity_packet,native_packet);
 HOOK("EAPOLClientAttach",identity_attach,native_attach);
 HOOK("EAPOLClientGetConfig",identity_config,native_config);
 HOOK("EAPOLClientProfileGetAuthenticationProperties",identity_profile_properties,native_profile_properties);
 HOOK("EAPOLClientConfigurationGetDefaultAuthenticationProperties",identity_default_properties,native_default_properties);
#undef HOOK
 return (struct tf_hook_group){bindings,count};
}
