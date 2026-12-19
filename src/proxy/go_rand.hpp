// Go's math/rand generator, for wire formats derived from it.
#pragma once

#include <cstdint>
#include <utility>
#include <vector>

namespace ms::proxy {

class GoRand {
public:
    explicit GoRand(std::int64_t seed);
    std::uint64_t uint64();
    std::int64_t int63();
    std::uint32_t uint32();
    std::int32_t int31();
    std::int64_t int63n(std::int64_t n);
    int intn(int n);  // Rand.Intn
    // Rand.Shuffle (Fisher-Yates with Lemire's bounded draws).
    template <typename Swap>
    void shuffle(int n, Swap swap) {
        for (int i = n - 1; i > 0; --i) swap(i, static_cast<int>(int31n(static_cast<std::int32_t>(i + 1))));
    }

private:
    std::int32_t int31n(std::int32_t n);         // Rand.int31n (Lemire)
    std::int32_t int31n_legacy(std::int32_t n);  // Rand.Int31n
    std::vector<std::uint64_t> vec_;
    int tap_ = 0, feed_ = 0;
};

}  // namespace ms::proxy
