#define AQ_PENDING_STATE_IMPLEMENTATION 1
#include "../src/mac/aquatransport_pending_state.h"
#include <assert.h>
#include <stdio.h>

static void key(unsigned char out[AQ_PENDING_KEY_LENGTH], unsigned value) {
    unsigned i;
    for (i = 0; i < AQ_PENDING_KEY_LENGTH; i++) out[i] = (unsigned char)(value + i);
}

int main(void) {
    struct aq_pending_state state = {0};
    struct aq_pending_identity first = {501, 10, 20};
    struct aq_pending_identity other_user = {502, 10, 20};
    struct aq_pending_identity other_image = {501, 10, 21};
    unsigned char k[AQ_PENDING_KEY_LENGTH], payload[] = "verified-session";
    const struct aq_pending_record *record;
    unsigned i;

    key(k, 1);
    assert(aq_pending_put(&state, &first, k, payload, sizeof payload, 100));
    record = aq_pending_get(&state, &first, k, 101);
    assert(record && record->length == sizeof payload && !memcmp(record->payload, payload, sizeof payload));
    assert(!aq_pending_get(&state, &other_user, k, 101));
    assert(!aq_pending_get(&state, &other_image, k, 101));
    assert(aq_pending_active(&state, 399.9));
    assert(!aq_pending_get(&state, &first, k, 400));
    assert(!aq_pending_active(&state, 400));

    for (i = 0; i < AQ_PENDING_MAX_PER_USER; i++) {
        key(k, i);
        assert(aq_pending_put(&state, &first, k, payload, sizeof payload, 500));
    }
    key(k, AQ_PENDING_MAX_PER_USER);
    assert(!aq_pending_put(&state, &first, k, payload, sizeof payload, 500));
    assert(aq_pending_put(&state, &other_user, k, payload, sizeof payload, 500));
    key(k, 0);
    assert(aq_pending_remove(&state, &first, k, 501));
    assert(!aq_pending_get(&state, &first, k, 501));
    key(k, 99);
    assert(!aq_pending_put(&state, &first, k, payload, AQ_PENDING_MAX_PAYLOAD + 1, 501));

    aq_pending_clear(&state);
    assert(!aq_pending_active(&state, 501));

    /* The global bound is independent of the per-user bound. */
    for (i = 0; i < AQ_PENDING_MAX_RECORDS; i++) {
        struct aq_pending_identity identity = { i < AQ_PENDING_MAX_PER_USER ? 501 : 502, 10, 20 };
        key(k, 100 + i);
        assert(aq_pending_put(&state, &identity, k, payload, sizeof payload, 1000));
    }
    struct aq_pending_identity third_user = {503, 10, 20};
    key(k, 200);
    assert(!aq_pending_put(&state, &third_user, k, payload, sizeof payload, 1000));
    key(k, 100);
    assert(aq_pending_remove(&state, &first, k, 1001));
    key(k, 200);
    assert(aq_pending_put(&state, &third_user, k, payload, sizeof payload, 1001));
    key(k, 201);
    assert(aq_pending_put(&state, &third_user, k, payload, sizeof payload, 1300));

    aq_pending_clear(&state);
    assert(!aq_pending_active(&state, 1300));
    puts("PASS: pending 2FA state is bounded, expiring, removable and isolated by user and executable");
    return 0;
}
