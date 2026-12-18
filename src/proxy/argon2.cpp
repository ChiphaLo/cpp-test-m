// BLAKE2b (RFC 7693) with a variable digest length, and Argon2id
// (RFC 9106, version 0x13). OpenSSL only gained Argon2 in 3.2 and its
// BLAKE2b-512 has a fixed length before 3.2, so both are implemented here.
// Snell derives its per-session keys with argon2.IDKey(psk, salt, 3, 8, 1, 32).
#include <array>
#include <cstring>
#include <stdexcept>
#include <vector>

#include "proxy/crypto.hpp"

namespace ms::proxy::crypto {

namespace {

constexpr std::array<std::uint64_t, 8> kIv = {
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
    0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL};

constexpr unsigned char kSigma[12][16] = {
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}, {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
    {11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4}, {7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
    {9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13}, {2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
    {12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11}, {13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
    {6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5}, {10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}, {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3}};

inline std::uint64_t rotr(std::uint64_t x, int n) { return (x >> n) | (x << (64 - n)); }

inline std::uint64_t load64(const unsigned char* p) {
    std::uint64_t v = 0;
    for (int i = 7; i >= 0; --i) v = (v << 8) | p[i];
    return v;
}

inline void store64(unsigned char* p, std::uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = static_cast<unsigned char>(v >> (8 * i));
}

inline void store32(std::string& s, std::uint32_t v) {
    for (int i = 0; i < 4; ++i) s.push_back(static_cast<char>(v >> (8 * i)));
}

class Blake2b {
public:
    explicit Blake2b(std::size_t outlen) : outlen_(outlen) {
        if (outlen == 0 || outlen > 64) throw std::invalid_argument("blake2b: bad output length");
        h_ = kIv;
        h_[0] ^= 0x01010000ULL ^ outlen;
    }

    void update(std::string_view d) {
        const auto* p = reinterpret_cast<const unsigned char*>(d.data());
        std::size_t n = d.size();
        while (n > 0) {
            if (buflen_ == 128) {
                t_ += 128;
                compress(buf_, false);
                buflen_ = 0;
            }
            const std::size_t k = std::min(n, 128 - buflen_);
            std::memcpy(buf_ + buflen_, p, k);
            buflen_ += k;
            p += k;
            n -= k;
        }
    }

    Bytes final() {
        t_ += buflen_;
        std::memset(buf_ + buflen_, 0, 128 - buflen_);
        compress(buf_, true);
        unsigned char out[64];
        for (int i = 0; i < 8; ++i) store64(out + 8 * i, h_[i]);
        return Bytes(reinterpret_cast<char*>(out), outlen_);
    }

private:
    void compress(const unsigned char* block, bool last) {
        std::uint64_t m[16], v[16];
        for (int i = 0; i < 16; ++i) m[i] = load64(block + 8 * i);
        for (int i = 0; i < 8; ++i) {
            v[i] = h_[i];
            v[i + 8] = kIv[i];
        }
        v[12] ^= t_;  // inputs here never exceed 2^64 bytes
        if (last) v[14] = ~v[14];
        auto g = [&](int a, int b, int c, int d, std::uint64_t x, std::uint64_t y) {
            v[a] = v[a] + v[b] + x;
            v[d] = rotr(v[d] ^ v[a], 32);
            v[c] = v[c] + v[d];
            v[b] = rotr(v[b] ^ v[c], 24);
            v[a] = v[a] + v[b] + y;
            v[d] = rotr(v[d] ^ v[a], 16);
            v[c] = v[c] + v[d];
            v[b] = rotr(v[b] ^ v[c], 63);
        };
        for (const auto& s : kSigma) {
            g(0, 4, 8, 12, m[s[0]], m[s[1]]);
            g(1, 5, 9, 13, m[s[2]], m[s[3]]);
            g(2, 6, 10, 14, m[s[4]], m[s[5]]);
            g(3, 7, 11, 15, m[s[6]], m[s[7]]);
            g(0, 5, 10, 15, m[s[8]], m[s[9]]);
            g(1, 6, 11, 12, m[s[10]], m[s[11]]);
            g(2, 7, 8, 13, m[s[12]], m[s[13]]);
            g(3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        for (int i = 0; i < 8; ++i) h_[i] ^= v[i] ^ v[i + 8];
    }

    std::array<std::uint64_t, 8> h_{};
    unsigned char buf_[128]{};
    std::size_t buflen_ = 0;
    std::uint64_t t_ = 0;
    std::size_t outlen_;
};

// H' of RFC 9106 section 3.3: a variable-length hash built from BLAKE2b.
Bytes hprime(std::string_view in, std::size_t len) {
    std::string prefix;
    store32(prefix, static_cast<std::uint32_t>(len));
    if (len <= 64) {
        Blake2b b(len);
        b.update(prefix);
        b.update(in);
        return b.final();
    }
    Blake2b first(64);
    first.update(prefix);
    first.update(in);
    Bytes v = first.final();
    Bytes out = v.substr(0, 32);
    std::size_t remaining = len - 32;
    while (remaining > 64) {
        Blake2b b(64);
        b.update(v);
        v = b.final();
        out += v.substr(0, 32);
        remaining -= 32;
    }
    Blake2b last(remaining);
    last.update(v);
    out += last.final();
    return out;
}

using Block = std::array<std::uint64_t, 128>;

inline std::uint64_t fbla(std::uint64_t a, std::uint64_t b) {
    return a + b + 2 * static_cast<std::uint64_t>(static_cast<std::uint32_t>(a)) * static_cast<std::uint32_t>(b);
}

inline void gb(std::uint64_t& a, std::uint64_t& b, std::uint64_t& c, std::uint64_t& d) {
    a = fbla(a, b);
    d = rotr(d ^ a, 32);
    c = fbla(c, d);
    b = rotr(b ^ c, 24);
    a = fbla(a, b);
    d = rotr(d ^ a, 16);
    c = fbla(c, d);
    b = rotr(b ^ c, 63);
}

// The permutation P over sixteen 64-bit words.
inline void permute(std::uint64_t* v[16]) {
    gb(*v[0], *v[4], *v[8], *v[12]);
    gb(*v[1], *v[5], *v[9], *v[13]);
    gb(*v[2], *v[6], *v[10], *v[14]);
    gb(*v[3], *v[7], *v[11], *v[15]);
    gb(*v[0], *v[5], *v[10], *v[15]);
    gb(*v[1], *v[6], *v[11], *v[12]);
    gb(*v[2], *v[7], *v[8], *v[13]);
    gb(*v[3], *v[4], *v[9], *v[14]);
}

// The compression function G: out = P(x ^ y) ^ x ^ y, optionally XORed into out.
void fill(const Block& x, const Block& y, Block& out, bool xor_out) {
    Block r, q;
    for (int i = 0; i < 128; ++i) r[i] = q[i] = x[i] ^ y[i];
    for (int row = 0; row < 8; ++row) {
        std::uint64_t* v[16];
        for (int i = 0; i < 16; ++i) v[i] = &q[16 * row + i];
        permute(v);
    }
    for (int col = 0; col < 8; ++col) {
        std::uint64_t* v[16];
        for (int i = 0; i < 8; ++i) {
            v[2 * i] = &q[16 * i + 2 * col];
            v[2 * i + 1] = &q[16 * i + 2 * col + 1];
        }
        permute(v);
    }
    for (int i = 0; i < 128; ++i) out[i] = (xor_out ? out[i] : 0) ^ q[i] ^ r[i];
}

Block block_from(const Bytes& b) {
    Block out;
    for (int i = 0; i < 128; ++i) out[i] = load64(reinterpret_cast<const unsigned char*>(b.data()) + 8 * i);
    return out;
}

}  // namespace

Bytes blake2b(std::string_view data, std::size_t len, std::string_view key) {
    if (!key.empty()) throw std::invalid_argument("blake2b: keyed mode is not implemented");
    Blake2b b(len);
    b.update(data);
    return b.final();
}

Bytes argon2id(std::string_view password, std::string_view salt, std::uint32_t time, std::uint32_t memory_kib,
               std::uint32_t lanes, std::size_t len, std::string_view secret, std::string_view ad) {
    if (time < 1 || lanes < 1 || len < 4) throw std::invalid_argument("argon2id: bad parameters");
    // Memory is rounded down to a multiple of 4 * lanes, at least 8 * lanes blocks.
    std::uint32_t m = std::max(memory_kib, 8 * lanes);
    m -= m % (4 * lanes);
    const std::uint32_t lane_len = m / lanes, seg_len = lane_len / 4;

    std::string h0in;
    store32(h0in, lanes);
    store32(h0in, static_cast<std::uint32_t>(len));
    store32(h0in, memory_kib);
    store32(h0in, time);
    store32(h0in, 0x13);  // version
    store32(h0in, 2);     // type: Argon2id
    store32(h0in, static_cast<std::uint32_t>(password.size()));
    h0in.append(password);
    store32(h0in, static_cast<std::uint32_t>(salt.size()));
    h0in.append(salt);
    store32(h0in, static_cast<std::uint32_t>(secret.size()));
    h0in.append(secret);
    store32(h0in, static_cast<std::uint32_t>(ad.size()));
    h0in.append(ad);
    const Bytes h0 = blake2b(h0in, 64);

    std::vector<Block> mem(m);
    for (std::uint32_t l = 0; l < lanes; ++l) {
        for (std::uint32_t j = 0; j < 2; ++j) {
            std::string in = h0;
            store32(in, j);
            store32(in, l);
            mem[l * lane_len + j] = block_from(hprime(in, 1024));
        }
    }

    const Block zero{};
    for (std::uint32_t pass = 0; pass < time; ++pass) {
        for (std::uint32_t slice = 0; slice < 4; ++slice) {
            // Lanes within one slice are independent; process them in order.
            for (std::uint32_t lane = 0; lane < lanes; ++lane) {
                const bool data_independent = pass == 0 && slice < 2;
                Block addr{}, input{};
                if (data_independent) {
                    input[0] = pass;
                    input[1] = lane;
                    input[2] = slice;
                    input[3] = m;
                    input[4] = time;
                    input[5] = 2;
                }
                std::uint32_t start = 0;
                if (pass == 0 && slice == 0) {
                    start = 2;
                    if (data_independent) {
                        ++input[6];
                        Block tmp{};
                        fill(zero, input, tmp, false);
                        fill(zero, tmp, addr, false);
                    }
                }
                for (std::uint32_t idx = start; idx < seg_len; ++idx) {
                    const std::uint32_t cur = lane * lane_len + slice * seg_len + idx;
                    const std::uint32_t prev = (cur % lane_len == 0) ? cur + lane_len - 1 : cur - 1;
                    std::uint64_t rnd;
                    if (data_independent) {
                        if (idx % 128 == 0) {
                            ++input[6];
                            Block tmp{};
                            fill(zero, input, tmp, false);
                            fill(zero, tmp, addr, false);
                        }
                        rnd = addr[idx % 128];
                    } else {
                        rnd = mem[prev][0];
                    }
                    const std::uint32_t j1 = static_cast<std::uint32_t>(rnd);
                    std::uint32_t ref_lane = static_cast<std::uint32_t>(rnd >> 32) % lanes;
                    if (pass == 0 && slice == 0) ref_lane = lane;
                    // The reference area of RFC 9106 section 3.4.1.2.
                    std::uint64_t area;
                    const bool same = ref_lane == lane;
                    if (pass == 0) {
                        if (same) area = slice * seg_len + idx - 1;
                        else area = slice * seg_len - (idx == 0 ? 1 : 0);
                    } else {
                        if (same) area = lane_len - seg_len + idx - 1;
                        else area = lane_len - seg_len - (idx == 0 ? 1 : 0);
                    }
                    std::uint64_t x = (static_cast<std::uint64_t>(j1) * j1) >> 32;
                    x = area - 1 - ((area * x) >> 32);
                    const std::uint64_t base = pass == 0 ? 0 : ((slice + 1) % 4) * seg_len;
                    const std::uint32_t ref_index = static_cast<std::uint32_t>((base + x) % lane_len);
                    fill(mem[prev], mem[ref_lane * lane_len + ref_index], mem[cur], pass > 0);
                }
            }
        }
    }

    Block final = mem[lane_len - 1];
    for (std::uint32_t l = 1; l < lanes; ++l)
        for (int i = 0; i < 128; ++i) final[i] ^= mem[l * lane_len + lane_len - 1][i];
    unsigned char raw[1024];
    for (int i = 0; i < 128; ++i) store64(raw + 8 * i, final[i]);
    return hprime(std::string_view(reinterpret_cast<char*>(raw), sizeof raw), len);
}

}  // namespace ms::proxy::crypto
