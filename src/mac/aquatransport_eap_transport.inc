// The legacy tunnel parsers expect application data in every TLS flight.
// TLS 1.3 also sends ticket and key-update flights. Consume those in the TLS
// engine and call the native phase-two parser only when plaintext is ready.
static void eap_transport_buffer_clear(AQEAPBuffer *buffer) {
    if (!buffer) return;
    free(buffer->data);
    memset(buffer, 0, sizeof *buffer);
}

static void eap_transport_drop_synthetic(Shadow *s) {
    if (!s->eapSyntheticInput) return;
    AQEAPMemory *io = (AQEAPMemory *)s->conn;
    if (io) eap_transport_buffer_clear(io->read);
    s->eapSyntheticInput = 0;
}

static AQEAPPacket *eap_transport_ack(AQEAPState *state, uint8_t identifier) {
    unsigned char *p = calloc(1, 6);
    if (!p) return NULL;
    p[0] = 2; p[1] = identifier; p[3] = 6;
    p[4] = (uint8_t)state->method;
    if (state->method == 25) p[5] = (uint8_t)state->peap_version;
    if (state->method == 43 || state->method == 55) p[5] = 1;
    return (AQEAPPacket *)p;
}

static int eap_transport_prepare(AQEAPState *state, Shadow *s,
    const AQEAPPacket *input, AQEAPPacket **synthetic, AQEAPPacket **output) {
    if (!input || input->code != 1 || !s->ssl ||
        s->state != SH_STATE_CONNECTED || SSL_version(s->ssl) != TLS1_3_VERSION ||
        (state->method != 21 && state->method != 25 && state->method != 43 && state->method != 55)) return 0;
    size_t length = aq_eap_packet_length(input);
    const unsigned char *p = (const unsigned char *)input;
    if (length < 6 || p[4] != state->method) return -1;
    if (p[5] & 0x20) return 0; // A new Start belongs to the native state machine.
    if (length == 6 && !state->transport_size) {
        // Phase-two data travels with our TLS Finished. A server without a
        // ticket to send then has only an empty message, which the native
        // parser mistakes for a fragment acknowledgement. Answer it, so that
        // the server reads the data it already holds.
        const unsigned char *last = (const unsigned char *)state->response;
        if (state->method != 21 || (p[5] & 0xe0) || !s->eapApplicationWritten ||
            !last || state->response_size < 6 || (last[5] & 0x40) || state->empty_prompts++ >= 4) return 0;
        *output = eap_transport_ack(state, input->identifier);
        return *output ? 1 : -1;
    }
    size_t header = (p[5] & 0x80) ? 10 : 6;
    if (length < header) return -1;
    if (state->response && state->response_size >= 6 &&
        (((unsigned char *)state->response)[5] & 0x40)) return -1;
    if (p[5] & 0x80) {
        uint32_t total; memcpy(&total, p + 6, 4); total = ntohl(total);
        // Some servers repeat the total length on every fragment.
        if (state->transport_size ? total != state->transport_expected : !total || total > AQ_EAP_TUNNEL_LIMIT) return -1;
        state->transport_expected = total;
    } else if ((p[5] & 0x40) && !state->transport_expected) return -1;
    if (!eap_ttls_append(&state->transport_wire, &state->transport_size,
                        p + header, length - header)) return -1;
    if (state->transport_expected && state->transport_size > state->transport_expected) return -1;
    if (p[5] & 0x40) {
        if (state->transport_size >= state->transport_expected) return -1;
        *output = eap_transport_ack(state, input->identifier);
        return *output ? 1 : -1;
    }
    if (state->transport_expected && state->transport_size != state->transport_expected) return -1;
    AQEAPMemory *io = (AQEAPMemory *)s->conn;
    if (!io || !io->read || !io->write) return -1;
    if (io->read->data) {
        // A resumed handshake can finish before consuming the trailing records
        // in its EAP flight. Preserve those bytes ahead of the next flight.
        if (!io->read->complete || io->read->offset > io->read->length) return -1;
        unsigned char *joined = NULL; size_t joined_size = 0;
        if (!eap_ttls_append(&joined, &joined_size,
                (unsigned char *)io->read->data + io->read->offset,
                io->read->length - io->read->offset) ||
            !eap_ttls_append(&joined, &joined_size, state->transport_wire, state->transport_size)) {
            free(joined); return -1;
        }
        eap_transport_buffer_clear(io->read);
        free(state->transport_wire); state->transport_wire = joined;
        state->transport_size = joined_size;
    }
    eap_transport_buffer_clear(io->write);
    io->read->data = state->transport_wire;
    io->read->length = state->transport_size;
    io->read->offset = 0; io->read->complete = true;
    state->transport_wire = NULL;
    state->transport_size = state->transport_expected = 0;
    sh_unblock_write(s);
    int result = sh_eap_collect(s);
    if(tf_debug())tf_log("EAP transport collected method=%u result=%d plain=%zu closed=%d unread=%zu",state->method,result,s->eapPlainLength,s->eapPeerClosed,io->read->length-io->read->offset);
    if (result < 0 || s->eapPeerClosed || io->read->data) return -1;
    state->transport_output = io->write->data;
    state->transport_output_size = io->write->length;
    memset(io->write, 0, sizeof *io->write);
    if (SSL_session_reused(s->ssl) && s->eapProtectedSuccess && !result) {
        if((state->method==43 || state->method==55) && (!eap_fast13_seed(s) ||
            !eap_fast13_export(s,"EXPORTER: Session Key Generating Function",s->fastSIMCK,40,s->fastKeys,64) ||
            !eap_fast13_export(s,"EXPORTER: Extended Session Key Generating Function",s->fastSIMCK,40,s->fastKeys+64,64)))return -1;
        result=0;
    } else if(result>0) {
        // A peer may choose to run inner authentication after resuming TLS.
        // Its inner method must then finish; the earlier zero is insufficient.
        s->eapProtectedSuccess=0;
    }
    if (!result) {
        sh_eap_plain_clear(s);
        if (state->transport_output_size) {
            state->cipher_output = state->transport_output;
            state->cipher_size = state->transport_output_size; state->cipher_offset = 0;
            state->transport_output = NULL; state->transport_output_size = 0;
            *output = eap_ttls_fragment(state, input->identifier);
        } else *output = eap_transport_ack(state, input->identifier);
        return *output ? 1 : -1;
    }
    if (s->peapBindingUsed) return -1;
    unsigned char *request = calloc(1, 7);
    if (!request) return -1;
    memcpy(request, p, 6); request[2] = 0; request[3] = 7; request[5] &= 7;
    *synthetic = (AQEAPPacket *)request;
    s->eapSyntheticInput = 1;
    return 2;
}

static int eap_transport_finish(AQEAPState *state, Shadow *s,
    const AQEAPPacket *input, AQEAPPacket **output) {
    eap_transport_drop_synthetic(s);
    if (s->eapPlainActive) {
        size_t left = s->eapPlainLength - s->eapPlainOffset;
        // The native TTLS MSCHAP parser leaves the AVP alignment padding.
        if (left && (state->method != 21 || left > 3)) return 0;
        for (size_t i = s->eapPlainOffset; i < s->eapPlainLength; ++i)
            if (s->eapPlain[i]) return 0;
        sh_eap_plain_clear(s);
    }
    if (!state->transport_output_size) return 1;
    AQEAPMemory *io = (AQEAPMemory *)s->conn;
    if (!input || !io || !io->write) return 0;
    const void *bytes = NULL; size_t length = 0;
    if (state->cipher_output) {
        bytes = state->cipher_output; length = state->cipher_size;
    } else if (io->write->data) {
        bytes = io->write->data; length = io->write->length;
    } else if (*output) {
        const unsigned char *p = (const unsigned char *)*output;
        size_t n = aq_eap_packet_length(*output), header = n >= 6 && (p[5] & 0x80) ? 10 : 6;
        if (n < header || (p[5] & 0x40)) return 0;
        bytes = p + header; length = n - header;
    }
    if (!eap_ttls_append(&state->transport_output, &state->transport_output_size, bytes, length)) return 0;
    free(state->cipher_output);
    eap_transport_buffer_clear(io->write);
    state->cipher_output = state->transport_output;
    state->cipher_size = state->transport_output_size; state->cipher_offset = 0;
    state->transport_output = NULL; state->transport_output_size = 0;
    free(*output); *output = eap_ttls_fragment(state, input->identifier);
    return *output != NULL;
}
