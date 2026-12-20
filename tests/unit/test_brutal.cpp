#include <gtest/gtest.h>

#include "proxy/brutal.h"

namespace {
constexpr auto kMs = NGTCP2_MILLISECONDS;
constexpr auto kSecond = NGTCP2_SECONDS;
constexpr size_t kMtu = 1200;

TEST(Hysteria2Brutal, LossRaisesWindowAndPacingRateAfterFiftySamples) {
    ms_brutal_state state;
    ms_brutal_init(&state, 900000);
    for (int i = 0; i < 45; ++i) ms_brutal_record(&state, 0, false);
    for (int i = 0; i < 4; ++i) ms_brutal_record(&state, kSecond, true);
    EXPECT_DOUBLE_EQ(state.rate, 900000);
    EXPECT_EQ(ms_brutal_cwnd(&state, 100 * kMs, kMtu), 180000);

    ms_brutal_record(&state, kSecond, true);
    EXPECT_DOUBLE_EQ(state.rate, 1000000);
    EXPECT_EQ(ms_brutal_cwnd(&state, 100 * kMs, kMtu), 200000);
    EXPECT_EQ(ms_brutal_sent(&state, kSecond, 10 * kMtu, kMtu), 1200000);
    for (int i = 0; i < 50; ++i) ms_brutal_record(&state, 2 * kSecond, true);
    EXPECT_DOUBLE_EQ(state.rate, 1125000);
    EXPECT_EQ(ms_brutal_cwnd(&state, 100 * kMs, kMtu), 225000);
}

TEST(Hysteria2Brutal, SlotsExpireEvenAfterIdle) {
    ms_brutal_state state;
    ms_brutal_init(&state, 800000);
    for (int i = 0; i < 50; ++i) ms_brutal_record(&state, 2 * kSecond, true);
    ms_brutal_record(&state, 7 * kSecond - 1, false);
    EXPECT_DOUBLE_EQ(state.rate, 1000000);
    ms_brutal_record(&state, 7 * kSecond, false);
    EXPECT_DOUBLE_EQ(state.rate, 800000);
    for (int i = 0; i < 50; ++i) ms_brutal_record(&state, 8 * kSecond, true);
    ms_brutal_record(&state, 20 * kSecond, false);
    EXPECT_DOUBLE_EQ(state.rate, 800000);
}

TEST(Hysteria2Brutal, WindowTracksRttAndDatagramSize) {
    ms_brutal_state state;
    ms_brutal_init(&state, 125000);
    EXPECT_EQ(ms_brutal_cwnd(&state, 0, kMtu), 10240);
    EXPECT_EQ(ms_brutal_cwnd(&state, kMs, kMtu), kMtu);
    EXPECT_EQ(ms_brutal_cwnd(&state, kMs, 1400), 1400);
    EXPECT_EQ(ms_brutal_cwnd(&state, 80 * kMs, kMtu), 20000);
    ms_brutal_init(&state, UINT64_MAX);
    EXPECT_EQ(ms_brutal_cwnd(&state, kSecond, kMtu), UINT64_MAX);
}

TEST(Hysteria2Brutal, BurstCreditRefillsAtNegotiatedRateAndIsCapped) {
    ms_brutal_state state;
    ms_brutal_init(&state, 120000);
    for (int i = 0; i < 9; ++i) EXPECT_EQ(ms_brutal_sent(&state, 0, kMtu, kMtu), 0);
    EXPECT_EQ(ms_brutal_sent(&state, 0, kMtu, kMtu), 10 * kMs);
    EXPECT_EQ(ms_brutal_sent(&state, 10 * kMs, kMtu / 2, kMtu), 5 * kMs);
    EXPECT_EQ(ms_brutal_sent(&state, 10 * kSecond, 10 * kMtu, kMtu), 10 * kMs);

    // At high rates 4 ms of credit exceeds 10 packets. Pacing sleeps
    // at least 1 ms when the bucket cannot fit another full packet.
    ms_brutal_init(&state, 12000000);
    EXPECT_EQ(ms_brutal_sent(&state, 0, 39 * kMtu, kMtu), 0);
    EXPECT_EQ(ms_brutal_sent(&state, 0, kMtu, kMtu), kMs);
    EXPECT_EQ(ms_brutal_sent(&state, kMs, 10 * kMtu, kMtu), kMs);
}
}  // namespace
