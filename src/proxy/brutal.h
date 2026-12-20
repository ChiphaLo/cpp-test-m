// Hysteria2 Brutal sender. All rates are bytes per second and time is in ns.
#pragma once

#include <ngtcp2/ngtcp2.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct ms_brutal_slot {
    uint64_t second, acked, lost;
} ms_brutal_slot;

typedef struct ms_brutal_state {
    ms_brutal_slot slots[5];
    uint64_t target_rate;
    double rate, budget;
    ngtcp2_tstamp last_sent;
} ms_brutal_state;

// The caller owns the state via ngtcp2_path.user_data for the entire session.
// Only install after Hysteria2 authentication negotiates a nonzero send rate.
void ms_brutal_enable(ngtcp2_conn *conn, uint64_t bytes_per_second);
void ms_quic_update_tx_time(ngtcp2_conn *conn, ngtcp2_tstamp now);
// Once the handshake has completed: send base-sized packets from now on and,
// with pmtud, let DPLPMTUD probe up to max (quic-go's packet sizing; the
// handshake itself runs with size shaping off at base, so the Initial is
// padded to base rather than ngtcp2's fixed 1200 bytes).
void ms_quic_set_packet_sizes(ngtcp2_conn *conn, size_t base, size_t max, int pmtud);
// Send the ClientHello in plain CRYPTO frames, as quic-go does, instead of
// ngtcp2's split, reordered and PING-interleaved Initial.
void ms_quic_plain_initial_crypto(ngtcp2_conn *conn);

// Deterministic controller operations shared by the callbacks and unit tests.
void ms_brutal_init(ms_brutal_state *state, uint64_t bytes_per_second);
void ms_brutal_record(ms_brutal_state *state, ngtcp2_tstamp now, int lost);
uint64_t ms_brutal_cwnd(const ms_brutal_state *state, ngtcp2_duration srtt, size_t mtu);
ngtcp2_duration ms_brutal_sent(ms_brutal_state *state, ngtcp2_tstamp now, size_t bytes, size_t mtu);

#ifdef __cplusplus
}
#endif
