#ifndef AQUATRANSPORT_EAP_ABI_H
#define AQUATRANSPORT_EAP_ABI_H
// The version-1 EAPClientPlugin ABI used by Apple's 10.6-10.9 framework.
// Public interoperability declarations; no private plugin structures are read.
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <stdint.h>
#include <stdbool.h>
typedef struct {
    void *private_data;
    bool log_enabled;
    uint32_t log_level, mtu, generation;
    const void *unique_id;
    uint32_t unique_id_length;
    const uint8_t *username;
    uint32_t username_length;
    const uint8_t *password;
    uint32_t password_length;
    CFDictionaryRef properties;
    bool system_mode;
    SecIdentityRef sec_identity;
    const void *reserved[6];
} AQEAPPlugin;
typedef struct { uint8_t code, identifier, length[2]; } AQEAPPacket;
static inline size_t aq_eap_packet_length(const AQEAPPacket *p) {
    return ((size_t)p->length[0] << 8) | p->length[1];
}
#endif
