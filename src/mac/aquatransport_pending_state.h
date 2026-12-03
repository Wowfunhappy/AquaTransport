#ifndef AQUATRANSPORT_PENDING_STATE_H
#define AQUATRANSPORT_PENDING_STATE_H

#include <sys/types.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define AQ_PENDING_KEY_LENGTH 32
#define AQ_PENDING_MAX_PAYLOAD (128 * 1024)
#define AQ_PENDING_MAX_RECORDS 64
#define AQ_PENDING_MAX_PER_USER 32
#define AQ_PENDING_LIFETIME 300.0

struct aq_pending_identity {
    uid_t uid;
    dev_t executable_device;
    ino_t executable_inode;
};

struct aq_pending_record {
    struct aq_pending_identity identity;
    unsigned char key[AQ_PENDING_KEY_LENGTH];
    unsigned char *payload;
    uint32_t length;
    double expires;
};

struct aq_pending_state {
    struct aq_pending_record records[AQ_PENDING_MAX_RECORDS];
};

#ifdef AQ_PENDING_STATE_IMPLEMENTATION
static void aq_pending_wipe(void *bytes, size_t length) {
    volatile unsigned char *p = (volatile unsigned char *)bytes;
    while (length--) *p++ = 0;
}

static int aq_pending_identity_equal(const struct aq_pending_identity *a,
                                     const struct aq_pending_identity *b) {
    return a->uid == b->uid && a->executable_device == b->executable_device &&
        a->executable_inode == b->executable_inode;
}

static void aq_pending_clear_record(struct aq_pending_record *record) {
    if (record->payload) {
        aq_pending_wipe(record->payload, record->length);
        free(record->payload);
    }
    aq_pending_wipe(record, sizeof *record);
}

static void aq_pending_expire(struct aq_pending_state *state, double now) {
    unsigned i;
    for (i = 0; i < AQ_PENDING_MAX_RECORDS; i++)
        if (state->records[i].payload && state->records[i].expires <= now)
            aq_pending_clear_record(&state->records[i]);
}

static struct aq_pending_record *aq_pending_find(struct aq_pending_state *state,
        const struct aq_pending_identity *identity,
        const unsigned char key[AQ_PENDING_KEY_LENGTH], double now) {
    unsigned i;
    aq_pending_expire(state, now);
    for (i = 0; i < AQ_PENDING_MAX_RECORDS; i++)
        if (state->records[i].payload &&
            aq_pending_identity_equal(&state->records[i].identity, identity) &&
            !memcmp(state->records[i].key, key, AQ_PENDING_KEY_LENGTH))
            return &state->records[i];
    return NULL;
}

static int aq_pending_put(struct aq_pending_state *state,
        const struct aq_pending_identity *identity,
        const unsigned char key[AQ_PENDING_KEY_LENGTH],
        const void *payload, size_t length, double now) {
    struct aq_pending_record *record, *empty = NULL;
    unsigned char *copy;
    unsigned i, per_user = 0;
    if (!payload || !length || length > AQ_PENDING_MAX_PAYLOAD) return 0;
    record = aq_pending_find(state, identity, key, now);
    for (i = 0; i < AQ_PENDING_MAX_RECORDS; i++) {
        if (!state->records[i].payload && !empty) empty = &state->records[i];
        if (state->records[i].payload && state->records[i].identity.uid == identity->uid)
            per_user++;
    }
    if (!record && (!empty || per_user >= AQ_PENDING_MAX_PER_USER)) return 0;
    copy = malloc(length);
    if (!copy) return 0;
    memcpy(copy, payload, length);
    if (!record) record = empty;
    else aq_pending_clear_record(record);
    record->identity = *identity;
    memcpy(record->key, key, AQ_PENDING_KEY_LENGTH);
    record->payload = copy;
    record->length = (uint32_t)length;
    record->expires = now + AQ_PENDING_LIFETIME;
    return 1;
}

static const struct aq_pending_record *aq_pending_get(struct aq_pending_state *state,
        const struct aq_pending_identity *identity,
        const unsigned char key[AQ_PENDING_KEY_LENGTH], double now) {
    return aq_pending_find(state, identity, key, now);
}

static int aq_pending_remove(struct aq_pending_state *state,
        const struct aq_pending_identity *identity,
        const unsigned char key[AQ_PENDING_KEY_LENGTH], double now) {
    struct aq_pending_record *record = aq_pending_find(state, identity, key, now);
    if (!record) return 1;
    aq_pending_clear_record(record);
    return 1;
}

static int aq_pending_active(struct aq_pending_state *state, double now) {
    unsigned i;
    aq_pending_expire(state, now);
    for (i = 0; i < AQ_PENDING_MAX_RECORDS; i++)
        if (state->records[i].payload) return 1;
    return 0;
}

static void aq_pending_clear(struct aq_pending_state *state) {
    unsigned i;
    for (i = 0; i < AQ_PENDING_MAX_RECORDS; i++)
        aq_pending_clear_record(&state->records[i]);
}
#endif

#endif
