// Hysteria2 Brutal, following the controller and pacer used by mihomo's
// sing-quic/hysteria2/congestion. The ngtcp2 binding is isolated below.
#include "brutal.h"

#include <math.h>

#include "ngtcp2_conn.h"
#include "ngtcp2_macro.h"

void ms_brutal_init(ms_brutal_state *state, uint64_t bytes_per_second) {
    *state = (ms_brutal_state){
        .target_rate = bytes_per_second,
        .rate = (double)bytes_per_second,
        .last_sent = UINT64_MAX,
    };
}

void ms_brutal_record(ms_brutal_state *state, ngtcp2_tstamp now, int lost) {
    const uint64_t second = now / NGTCP2_SECONDS;
    const size_t count = ngtcp2_arraylen(state->slots);
    ms_brutal_slot *slot = &state->slots[second % count];
    uint64_t acked = 0, total = 0;
    double ratio;

    if (slot->second != second) *slot = (ms_brutal_slot){.second = second};
    if (lost) ++slot->lost;
    else ++slot->acked;

    // Count packets, not bytes. Once there are 50 observations in the
    // rolling five seconds, compensate for loss up to 25% above target.
    for (size_t i = 0; i < count; ++i) {
        const ms_brutal_slot *s = &state->slots[i];
        if (second - s->second >= count) continue;
        acked += s->acked;
        total += s->acked + s->lost;
    }
    ratio = total < 50 ? 1.0 : (double)acked / (double)total;
    state->rate = (double)state->target_rate / (ratio < 0.8 ? 0.8 : ratio);
}

uint64_t ms_brutal_cwnd(const ms_brutal_state *state, ngtcp2_duration srtt, size_t mtu) {
    const double window = 2.0 * state->rate * (double)srtt / (double)NGTCP2_SECONDS;
    if (!srtt) return 10240;
    if (window >= (double)UINT64_MAX) return UINT64_MAX;
    return window < (double)mtu ? mtu : (uint64_t)window;
}

ngtcp2_duration ms_brutal_sent(ms_brutal_state *state, ngtcp2_tstamp now, size_t bytes, size_t mtu) {
    // Bucket capacity is 4 ms of bandwidth or 10 packets, whichever is
    // larger. Keep fractional bytes of credit even at low configured rates.
    const double capacity = fmax(state->rate * 0.004, 10.0 * (double)mtu);
    double budget = capacity, delay;
    if (state->last_sent != UINT64_MAX) {
        const double elapsed = (double)(now - state->last_sent) / (double)NGTCP2_SECONDS;
        budget = fmin(capacity, state->budget + elapsed * state->rate);
    }
    state->last_sent = now;
    state->budget = fmax(0.0, budget - (double)bytes);
    if (state->budget >= (double)mtu) return 0;
    delay = ((double)mtu - state->budget) * (double)NGTCP2_SECONDS / state->rate;
    return delay < (double)NGTCP2_MILLISECONDS ? NGTCP2_MILLISECONDS : (ngtcp2_duration)ceil(delay);
}

// All three packet-number spaces hold a pointer to conn->cc. Replace the
// callbacks in place, retaining ngtcp2's RTT, in-flight bytes and recovery.
static ms_brutal_state *state_of(ngtcp2_cc *cc) {
    ngtcp2_conn *conn = ngtcp2_struct_of(cc, ngtcp2_conn, cc);
    return ngtcp2_conn_get_path2(conn)->user_data;
}

static void update_window(ms_brutal_state *state, ngtcp2_conn_stat *stats) {
    const ngtcp2_duration srtt = stats->first_rtt_sample_ts == UINT64_MAX ? 0 : stats->smoothed_rtt;
    const uint64_t window = ms_brutal_cwnd(state, srtt, stats->max_tx_udp_payload_size);
    // Brutal allows sending at equality. ngtcp2 stops at >= instead.
    // In particular a one-MTU window must allow a second packet for delayed ACKs.
    stats->cwnd = window == UINT64_MAX ? window : window + 1;
}

static void acked(ngtcp2_cc *cc, ngtcp2_conn_stat *stats, const ngtcp2_cc_pkt *pkt, ngtcp2_tstamp ts) {
    ms_brutal_state *state = state_of(cc);
    (void)pkt;
    ms_brutal_record(state, ts, 0);
    update_window(state, stats);
}

static void lost(ngtcp2_cc *cc, ngtcp2_conn_stat *stats, const ngtcp2_cc_pkt *pkt, ngtcp2_tstamp ts) {
    ms_brutal_state *state = state_of(cc);
    (void)pkt;
    ms_brutal_record(state, ts, 1);
    update_window(state, stats);
}

static void reset(ngtcp2_cc *cc, ngtcp2_conn_stat *stats, ngtcp2_tstamp ts) {
    ms_brutal_state *state = state_of(cc);
    (void)ts;
    ms_brutal_init(state, state->target_rate);
    stats->ssthresh = 0;
    stats->congestion_recovery_start_ts = UINT64_MAX;
    stats->pacing_interval_m = 0;
    stats->send_quantum = stats->max_tx_udp_payload_size;
    update_window(state, stats);
}

void ms_brutal_enable(ngtcp2_conn *conn, uint64_t bytes_per_second) {
    ms_brutal_state *state;
    if (!bytes_per_second) return;
    state = state_of(&conn->cc);
    state->target_rate = bytes_per_second;
    conn->cc = (ngtcp2_cc){
        .log = &conn->log,
        .on_pkt_acked = acked,
        .on_pkt_lost = lost,
        .reset = reset,
    };
    reset(&conn->cc, &conn->cstat, 0);
    conn->tx.pacing.next_ts = UINT64_MAX;
    conn->tx.pacing.compensation = 0;
}

void ms_quic_update_tx_time(ngtcp2_conn *conn, ngtcp2_tstamp now) {
    const size_t bytes = conn->tx.pacing.pktlen;
    ngtcp2_duration wait;
    ngtcp2_conn_update_pkt_tx_time(conn, now);
    // Keep native timing for the built-in controllers and preserve the
    // active timer for unpaced ACK-only writes. Retransmits count too.
    if (!bytes || conn->cc.on_pkt_acked != acked) return;
    wait = ms_brutal_sent(state_of(&conn->cc), now, bytes, conn->cstat.max_tx_udp_payload_size);
    conn->tx.pacing.next_ts = wait ? now + wait : UINT64_MAX;
    conn->tx.pacing.compensation = 0;
}

void ms_quic_set_packet_sizes(ngtcp2_conn *conn, size_t base, size_t max, int pmtud) {
    const ngtcp2_transport_params *remote = conn->remote.transport_params;
    if (remote && remote->max_udp_payload_size < base) base = (size_t)remote->max_udp_payload_size;
    if (base < NGTCP2_MAX_UDP_PAYLOAD_SIZE) base = NGTCP2_MAX_UDP_PAYLOAD_SIZE;
    conn->local.settings.no_tx_udp_payload_size_shaping = 0;
    conn->local.settings.max_tx_udp_payload_size = pmtud && max > base ? max : base;
    conn->dcid.current.max_udp_payload_size = base;
    conn->cstat.max_tx_udp_payload_size = base;
    if (!pmtud || max <= base) return;
    conn->local.settings.no_pmtud = 0;
    // The client starts PMTUD itself when it enters the post-handshake state;
    // only start it here if that transition has already happened.
    if (conn->state == NGTCP2_CS_POST_HANDSHAKE && !conn->pmtud) ngtcp2_conn_start_pmtud(conn);
}

void ms_quic_plain_initial_crypto(ngtcp2_conn *conn) {
    conn->flags &= ~(uint32_t)NGTCP2_CONN_FLAG_CRUMBLE_INITIAL_CRYPTO;
}
