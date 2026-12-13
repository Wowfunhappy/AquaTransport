// Load the system smartcard service only when a SIM profile requests it.
#include <PCSC/winscard.h>
#include <dlfcn.h>
#include <pthread.h>
#include <sys/stat.h>
#include <mach-o/dyld.h>
#include "aquatransport_symbols.h"
static void *aq_pcsc_image;
static pthread_once_t aq_pcsc_once=PTHREAD_ONCE_INIT;
static int(*aq_pcsc_close_original)(int);
static void*aq_pcsc_unload;
// Apple's legacy PCSC client closes its shared-memory file on a failed
// daemon connection but leaves that descriptor in its unload handler. Once
// reused, the stale close can kill the host (EXC_GUARD) or close another file.
// Restrict this check to that public unload function, in that framework only.
static int aq_pcsc_close(int fd){
 Dl_info caller;
 if(aq_pcsc_unload && dladdr(__builtin_return_address(0),&caller) && caller.dli_saddr==aq_pcsc_unload){
  struct stat actual,expected;
  if(fstat(fd,&actual) || stat("/var/run/pcscd.pub",&expected) || actual.st_dev!=expected.st_dev || actual.st_ino!=expected.st_ino)return 0;
 }
 return aq_pcsc_close_original(fd);
}
static void aq_pcsc_load(void){
 aq_pcsc_image=dlopen("/System/Library/Frameworks/PCSC.framework/PCSC",RTLD_LOCAL|RTLD_LAZY);if(!aq_pcsc_image)return;
 aq_pcsc_unload=dlsym(aq_pcsc_image,"SCardUnload");aq_pcsc_close_original=fishhook_resolve(tf_socket_providers,"close");
 Dl_info image;if(!aq_pcsc_unload || !aq_pcsc_close_original || !dladdr(aq_pcsc_unload,&image))return;
 struct rebinding hooks[]={{"close",aq_pcsc_close,NULL,tf_socket_providers},{"close$UNIX2003",aq_pcsc_close,NULL,tf_socket_providers}};
 for(uint32_t i=0;i<_dyld_image_count();i++)if(_dyld_get_image_header(i)==image.dli_fbase){
  if(rebind_symbols_image(image.dli_fbase,_dyld_get_image_vmaddr_slide(i),hooks,2))aq_pcsc_image=NULL;
  break;
 }
}
#define AQ_PCSC(NAME,ARGS,CALL) \
static int32_t aq_##NAME ARGS {pthread_once(&aq_pcsc_once,aq_pcsc_load); \
 __typeof__(&NAME) fn=aq_pcsc_image?dlsym(aq_pcsc_image,#NAME):NULL; \
 return fn?fn CALL:SCARD_E_NO_SERVICE;}
AQ_PCSC(SCardEstablishContext,(uint32_t a,const void*b,const void*c,LPSCARDCONTEXT d),(a,b,c,d))
AQ_PCSC(SCardReleaseContext,(SCARDCONTEXT a),(a))
AQ_PCSC(SCardListReaders,(SCARDCONTEXT a,const char*b,char*c,uint32_t*d),(a,b,c,d))
AQ_PCSC(SCardConnect,(SCARDCONTEXT a,const char*b,uint32_t c,uint32_t d,LPSCARDHANDLE e,uint32_t*f),(a,b,c,d,e,f))
AQ_PCSC(SCardDisconnect,(SCARDHANDLE a,uint32_t b),(a,b))
AQ_PCSC(SCardBeginTransaction,(SCARDHANDLE a),(a))
AQ_PCSC(SCardEndTransaction,(SCARDHANDLE a,uint32_t b),(a,b))
AQ_PCSC(SCardTransmit,(SCARDHANDLE a,LPCSCARD_IO_REQUEST b,const unsigned char*c,uint32_t d,LPSCARD_IO_REQUEST e,unsigned char*f,uint32_t*g),(a,b,c,d,e,f,g))
#undef AQ_PCSC
#define SCardEstablishContext aq_SCardEstablishContext
#define SCardReleaseContext aq_SCardReleaseContext
#define SCardListReaders aq_SCardListReaders
#define SCardConnect aq_SCardConnect
#define SCardDisconnect aq_SCardDisconnect
#define SCardBeginTransaction aq_SCardBeginTransaction
#define SCardEndTransaction aq_SCardEndTransaction
#define SCardTransmit aq_SCardTransmit
static const SCARD_IO_REQUEST aq_pcsc_t0={SCARD_PROTOCOL_T0,sizeof(SCARD_IO_REQUEST)};
static const SCARD_IO_REQUEST aq_pcsc_t1={SCARD_PROTOCOL_T1,sizeof(SCARD_IO_REQUEST)};
#undef SCARD_PCI_T0
#undef SCARD_PCI_T1
#define SCARD_PCI_T0 (&aq_pcsc_t0)
#define SCARD_PCI_T1 (&aq_pcsc_t1)
