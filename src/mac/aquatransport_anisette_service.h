#ifndef AQUATRANSPORT_ANISETTE_SERVICE_H
#define AQUATRANSPORT_ANISETTE_SERVICE_H
#define AQ_ANISETTE_JOB "/usr/share/aquatransport/org.aquatransport.anisette.plist"
#define AQ_ANISETTE_EXECUTABLE "/usr/share/aquatransport/aquatransport-anisette"
#define AQ_ANISETTE_SOCKET "/var/run/org.aquatransport.anisette.sock"
#include <stdint.h>
struct aq_pending_peer_claim {
    uint32_t pid;
    uint32_t descriptor;
};
#endif
