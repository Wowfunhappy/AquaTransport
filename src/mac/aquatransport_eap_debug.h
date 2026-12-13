// Route status messages from the additional peers through the existing debug
// logger. Upstream packet/key hexdumps remain compiled out.
#include "includes.h"
#include "common.h"
void aq_eap_library_log(int level,const char *format,...);
#undef wpa_printf
#define wpa_printf aq_eap_library_log
