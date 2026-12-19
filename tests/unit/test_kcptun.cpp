// kcptun's Reed-Solomon code against vectors from klauspost/reedsolomon
// (the library kcp-go uses), and recovery of lost data shards.
#include <gtest/gtest.h>

#include "proxy/crypto.hpp"
#include "proxy/plugins.hpp"

namespace {
std::vector<std::string> data_shards(int d) {
    std::vector<std::string> s(static_cast<std::size_t>(d), std::string(8, '\0'));
    for (int i = 0; i < d; ++i)
        for (int k = 0; k < 8; ++k) s[static_cast<std::size_t>(i)][static_cast<std::size_t>(k)] = static_cast<char>(i * 37 + k * 11 + 1);
    return s;
}
}  // namespace

TEST(Kcptun, ReedSolomonMatchesKlauspost) {
    // Parity from reedsolomon.New(d, p).Encode on the same shards.
    const struct {
        int d, p;
        const char* parity;
    } cases[] = {{10, 3, "fa994ac7309bb6e5ed56f921f4aa7ddf9bb1decaf6bec998"},
                 {5, 2, "fafd12a4e134848f3f7af34c4f4cb9f4"},
                 {3, 1, "6c6b4a0908e7a6a5"}};
    for (const auto& c : cases) {
        std::string got;
        for (const auto& s : ms::proxy::detail::kcptun_rs_encode(c.d, c.p, data_shards(c.d))) got += s;
        EXPECT_EQ(ms::proxy::crypto::hex(got), c.parity) << c.d << "+" << c.p;
    }
}

TEST(Kcptun, ReedSolomonRecoversLostShards) {
    const int d = 10, p = 3;
    auto shards = data_shards(d);
    const auto parity = ms::proxy::detail::kcptun_rs_encode(d, p, shards);
    std::vector<std::string> all = shards;
    all.insert(all.end(), parity.begin(), parity.end());
    // Lose three data shards: the three parity shards stand in for them.
    std::vector<bool> present(13, true);
    for (int lost : {0, 4, 9}) {
        present[static_cast<std::size_t>(lost)] = false;
        all[static_cast<std::size_t>(lost)].clear();
    }
    ASSERT_TRUE(ms::proxy::detail::kcptun_rs_reconstruct(d, p, all, present));
    for (int i = 0; i < d; ++i) EXPECT_EQ(all[static_cast<std::size_t>(i)], shards[static_cast<std::size_t>(i)]) << i;
    // One shard too many lost.
    present.assign(13, true);
    for (int lost : {1, 2, 3, 5}) present[static_cast<std::size_t>(lost)] = false;
    EXPECT_FALSE(ms::proxy::detail::kcptun_rs_reconstruct(d, p, all, present));
}
