// kcptun (mihomo's transport/kcptun, the Shadowsocks "kcptun" plugin): a
// kcp-go client session over UDP (KCP ARQ, Reed-Solomon FEC with kcp-go's
// packet layout, the per-packet ciphers selected by `crypt`), snappy
// framing unless `nocomp`, and smux on top. Each dial opens its own KCP
// session with one smux stream; mihomo's `conn` / `autoexpire` session
// pool is not reproduced.
#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <openssl/provider.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <condition_variable>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <map>
#include <mutex>
#include <thread>

#include "net/dns.hpp"
#include "proxy/crypto.hpp"
#include "proxy/mux.hpp"
#include "proxy/plugins.hpp"

namespace ms::proxy {
namespace {

using Bytes = std::string;
using net::Clock;
using net::NetError;

[[noreturn]] void kfail(const std::string& what) { throw NetError(NetError::Kind::Protocol, "kcptun: " + what); }

std::uint32_t now_ms() {
    static const auto start = Clock::now();
    return static_cast<std::uint32_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - start).count());
}
std::int32_t tdiff(std::uint32_t later, std::uint32_t earlier) { return static_cast<std::int32_t>(later - earlier); }

void put16(char* p, std::uint16_t v) {
    p[0] = static_cast<char>(v);
    p[1] = static_cast<char>(v >> 8);
}
void put32(char* p, std::uint32_t v) {
    for (int i = 0; i < 4; ++i) p[i] = static_cast<char>(v >> (8 * i));
}
std::uint16_t get16(const char* p) {
    return static_cast<std::uint16_t>(static_cast<unsigned char>(p[0]) | static_cast<unsigned char>(p[1]) << 8);
}
std::uint32_t get32(const char* p) {
    std::uint32_t v = 0;
    for (int i = 0; i < 4; ++i) v |= static_cast<std::uint32_t>(static_cast<unsigned char>(p[i])) << (8 * i);
    return v;
}
std::uint32_t be32(const unsigned char* p) {
    return static_cast<std::uint32_t>(p[0]) << 24 | static_cast<std::uint32_t>(p[1]) << 16 |
           static_cast<std::uint32_t>(p[2]) << 8 | p[3];
}
void put_be32(unsigned char* p, std::uint32_t v) {
    p[0] = static_cast<unsigned char>(v >> 24);
    p[1] = static_cast<unsigned char>(v >> 16);
    p[2] = static_cast<unsigned char>(v >> 8);
    p[3] = static_cast<unsigned char>(v);
}
std::uint32_t rotl(std::uint32_t v, int n) { return (v << n) | (v >> (32 - n)); }

// ============================================================ block ciphers
// The ciphers OpenSSL lacks, as golang.org/x/crypto implements them (only
// the encryption direction: kcp-go runs every cipher in CFB mode).
class Block {
public:
    virtual ~Block() = default;
    virtual std::size_t size() const = 0;
    virtual void encrypt(const unsigned char* in, unsigned char* out) const = 0;
};

class Tea final : public Block {  // tea.NewCipherWithRounds(key, 16)
public:
    explicit Tea(std::string_view key) {
        for (int i = 0; i < 4; ++i) k_[i] = be32(reinterpret_cast<const unsigned char*>(key.data()) + 4 * i);
    }
    std::size_t size() const override { return 8; }
    void encrypt(const unsigned char* in, unsigned char* out) const override {
        std::uint32_t v0 = be32(in), v1 = be32(in + 4), sum = 0;
        for (int i = 0; i < 16 / 2; ++i) {
            sum += 0x9e3779b9;
            v0 += ((v1 << 4) + k_[0]) ^ (v1 + sum) ^ ((v1 >> 5) + k_[1]);
            v1 += ((v0 << 4) + k_[2]) ^ (v0 + sum) ^ ((v0 >> 5) + k_[3]);
        }
        put_be32(out, v0);
        put_be32(out + 4, v1);
    }

private:
    std::uint32_t k_[4];
};

class Xtea final : public Block {
public:
    explicit Xtea(std::string_view key) {
        std::uint32_t k[4];
        for (int i = 0; i < 4; ++i) k[i] = be32(reinterpret_cast<const unsigned char*>(key.data()) + 4 * i);
        std::uint32_t sum = 0;
        for (int i = 0; i < 64;) {
            table_[i++] = sum + k[sum & 3];
            sum += 0x9e3779b9;
            table_[i++] = sum + k[(sum >> 11) & 3];
        }
    }
    std::size_t size() const override { return 8; }
    void encrypt(const unsigned char* in, unsigned char* out) const override {
        std::uint32_t v0 = be32(in), v1 = be32(in + 4);
        for (int i = 0; i < 64;) {
            v0 += (((v1 << 4) ^ (v1 >> 5)) + v1) ^ table_[i++];
            v1 += (((v0 << 4) ^ (v0 >> 5)) + v0) ^ table_[i++];
        }
        put_be32(out, v0);
        put_be32(out + 4, v1);
    }

private:
    std::uint32_t table_[64];
};

#include "proxy/twofish_tables.inc"

class Twofish final : public Block {
public:
    explicit Twofish(std::string_view keyv) {
        const auto* key = reinterpret_cast<const unsigned char*>(keyv.data());
        const int k = static_cast<int>(keyv.size() / 8);
        static const unsigned char rs[4][8] = {{0x01, 0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E},
                                               {0xA4, 0x56, 0x82, 0xF3, 0x1E, 0xC6, 0x68, 0xE5},
                                               {0x02, 0xA1, 0xFC, 0xC1, 0x47, 0xAE, 0x3D, 0x19},
                                               {0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E, 0x03}};
        unsigned char S[16] = {0};
        for (int i = 0; i < k; ++i)
            for (int j = 0; j < 4; ++j)
                for (int c = 0; c < 8; ++c) S[4 * i + j] ^= gf_mult(key[8 * i + c], rs[j][c], 0x14d);
        for (int i = 0; i < 20; ++i) {
            unsigned char tmp[4];
            std::memset(tmp, 2 * i, 4);
            const std::uint32_t A = h(tmp, key, k, 0);
            std::memset(tmp, 2 * i + 1, 4);
            const std::uint32_t B = rotl(h(tmp, key, k, 1), 8);
            k_[2 * i] = A + B;
            k_[2 * i + 1] = rotl(2 * B + A, 9);
        }
        const auto& q = kTwofishQ;
        for (int i = 0; i < 256; ++i) {
            const auto b = static_cast<unsigned char>(i);
            if (k == 2) {
                s_[0][i] = mds(q[1][q[0][q[0][b] ^ S[0]] ^ S[4]], 0);
                s_[1][i] = mds(q[0][q[0][q[1][b] ^ S[1]] ^ S[5]], 1);
                s_[2][i] = mds(q[1][q[1][q[0][b] ^ S[2]] ^ S[6]], 2);
                s_[3][i] = mds(q[0][q[1][q[1][b] ^ S[3]] ^ S[7]], 3);
            } else if (k == 3) {
                s_[0][i] = mds(q[1][q[0][q[0][q[1][b] ^ S[0]] ^ S[4]] ^ S[8]], 0);
                s_[1][i] = mds(q[0][q[0][q[1][q[1][b] ^ S[1]] ^ S[5]] ^ S[9]], 1);
                s_[2][i] = mds(q[1][q[1][q[0][q[0][b] ^ S[2]] ^ S[6]] ^ S[10]], 2);
                s_[3][i] = mds(q[0][q[1][q[1][q[0][b] ^ S[3]] ^ S[7]] ^ S[11]], 3);
            } else {
                s_[0][i] = mds(q[1][q[0][q[0][q[1][q[1][b] ^ S[0]] ^ S[4]] ^ S[8]] ^ S[12]], 0);
                s_[1][i] = mds(q[0][q[0][q[1][q[1][q[0][b] ^ S[1]] ^ S[5]] ^ S[9]] ^ S[13]], 1);
                s_[2][i] = mds(q[1][q[1][q[0][q[0][q[0][b] ^ S[2]] ^ S[6]] ^ S[10]] ^ S[14]], 2);
                s_[3][i] = mds(q[0][q[1][q[1][q[0][q[1][b] ^ S[3]] ^ S[7]] ^ S[11]] ^ S[15]], 3);
            }
        }
    }
    std::size_t size() const override { return 16; }
    void encrypt(const unsigned char* in, unsigned char* out) const override {
        auto l32 = [](const unsigned char* p) {
            return static_cast<std::uint32_t>(p[0]) | static_cast<std::uint32_t>(p[1]) << 8 |
                   static_cast<std::uint32_t>(p[2]) << 16 | static_cast<std::uint32_t>(p[3]) << 24;
        };
        auto s32 = [](unsigned char* p, std::uint32_t v) {
            for (int i = 0; i < 4; ++i) p[i] = static_cast<unsigned char>(v >> (8 * i));
        };
        const auto &S1 = s_[0], &S2 = s_[1], &S3 = s_[2], &S4 = s_[3];
        auto byte = [](std::uint32_t v, int n) { return static_cast<unsigned char>(v >> (8 * n)); };
        std::uint32_t ia = l32(in) ^ k_[0], ib = l32(in + 4) ^ k_[1], ic = l32(in + 8) ^ k_[2],
                      id = l32(in + 12) ^ k_[3];
        for (int i = 0; i < 8; ++i) {
            const std::uint32_t* k = k_ + 8 + i * 4;
            std::uint32_t t2 = S2[byte(ib, 0)] ^ S3[byte(ib, 1)] ^ S4[byte(ib, 2)] ^ S1[byte(ib, 3)];
            std::uint32_t t1 = (S1[byte(ia, 0)] ^ S2[byte(ia, 1)] ^ S3[byte(ia, 2)] ^ S4[byte(ia, 3)]) + t2;
            ic = rotl(ic ^ (t1 + k[0]), 31);
            id = rotl(id, 1) ^ (t2 + t1 + k[1]);
            t2 = S2[byte(id, 0)] ^ S3[byte(id, 1)] ^ S4[byte(id, 2)] ^ S1[byte(id, 3)];
            t1 = (S1[byte(ic, 0)] ^ S2[byte(ic, 1)] ^ S3[byte(ic, 2)] ^ S4[byte(ic, 3)]) + t2;
            ia = rotl(ia ^ (t1 + k[2]), 31);
            ib = rotl(ib, 1) ^ (t2 + t1 + k[3]);
        }
        s32(out, ic ^ k_[4]);
        s32(out + 4, id ^ k_[5]);
        s32(out + 8, ia ^ k_[6]);
        s32(out + 12, ib ^ k_[7]);
    }

private:
    static unsigned char gf_mult(unsigned char a, unsigned char b, std::uint32_t p) {
        std::uint32_t B[2] = {0, b}, P[2] = {0, p}, result = 0;
        for (int i = 0; i < 7; ++i) {
            result ^= B[a & 1];
            a >>= 1;
            B[1] = P[B[1] >> 7] ^ (B[1] << 1);
        }
        result ^= B[a & 1];
        return static_cast<unsigned char>(result);
    }
    static std::uint32_t mds(unsigned char in, int col) {
        const std::uint32_t m01 = in, m5B = gf_mult(in, 0x5B, 0x169), mEF = gf_mult(in, 0xEF, 0x169);
        switch (col) {
        case 0: return m01 | m5B << 8 | mEF << 16 | mEF << 24;
        case 1: return mEF | mEF << 8 | m5B << 16 | m01 << 24;
        case 2: return m5B | mEF << 8 | m01 << 16 | mEF << 24;
        default: return m5B | m01 << 8 | mEF << 16 | m5B << 24;
        }
    }
    static std::uint32_t h(const unsigned char* in, const unsigned char* key, int k, int off) {
        const auto& q = kTwofishQ;
        unsigned char y[4] = {in[0], in[1], in[2], in[3]};
        if (k == 4) {
            y[0] = q[1][y[0]] ^ key[4 * (6 + off) + 0];
            y[1] = q[0][y[1]] ^ key[4 * (6 + off) + 1];
            y[2] = q[0][y[2]] ^ key[4 * (6 + off) + 2];
            y[3] = q[1][y[3]] ^ key[4 * (6 + off) + 3];
        }
        if (k >= 3) {
            y[0] = q[1][y[0]] ^ key[4 * (4 + off) + 0];
            y[1] = q[1][y[1]] ^ key[4 * (4 + off) + 1];
            y[2] = q[0][y[2]] ^ key[4 * (4 + off) + 2];
            y[3] = q[0][y[3]] ^ key[4 * (4 + off) + 3];
        }
        y[0] = q[1][q[0][q[0][y[0]] ^ key[4 * (2 + off) + 0]] ^ key[4 * (0 + off) + 0]];
        y[1] = q[0][q[0][q[1][y[1]] ^ key[4 * (2 + off) + 1]] ^ key[4 * (0 + off) + 1]];
        y[2] = q[1][q[1][q[0][y[2]] ^ key[4 * (2 + off) + 2]] ^ key[4 * (0 + off) + 2]];
        y[3] = q[0][q[1][q[1][y[3]] ^ key[4 * (2 + off) + 3]] ^ key[4 * (0 + off) + 3]];
        std::uint32_t r = 0;
        for (int i = 0; i < 4; ++i) r ^= mds(y[i], i);
        return r;
    }
    std::uint32_t s_[4][256];
    std::uint32_t k_[40];
};

// kcp-go's fixed CFB initial vector.
const unsigned char kInitialVector[16] = {167, 115, 79, 156, 18, 172, 27, 1, 164, 21, 242, 193, 252, 120, 230, 107};

// Blowfish and CAST5 live in OpenSSL's legacy provider. Loaded once and
// unloaded at exit, before OpenSSL's own cleanup (registered earlier, so
// it runs later), which otherwise leaves the provider's context allocated.
OSSL_PROVIDER* g_default_provider = nullptr;
OSSL_PROVIDER* g_legacy_provider = nullptr;

bool load_legacy_provider() {
    static const bool ok = [] {
        g_default_provider = OSSL_PROVIDER_load(nullptr, "default");
        g_legacy_provider = OSSL_PROVIDER_load(nullptr, "legacy");
        std::atexit([] {
            if (g_legacy_provider) OSSL_PROVIDER_unload(g_legacy_provider);
            if (g_default_provider) OSSL_PROVIDER_unload(g_default_provider);
            g_legacy_provider = g_default_provider = nullptr;
        });
        return g_legacy_provider != nullptr;
    }();
    return ok;
}

// =========================================================== packet crypt
class PacketCrypt {
public:
    virtual ~PacketCrypt() = default;
    virtual std::size_t header() const = 0;  // bytes in front of the payload
    virtual std::size_t overhead() const { return 0; }
    virtual void seal(Bytes& pkt) = 0;  // pkt starts with header() spare bytes
    virtual bool open(Bytes& pkt) = 0;  // removes the header
};

constexpr std::size_t kNonce = 16, kCrc = 4, kCryptHeader = kNonce + kCrc;

// The ciphers kcp-go applies to the whole datagram (nonce and CRC32 included).
class WholePacketCrypt : public PacketCrypt {
public:
    std::size_t header() const override { return kCryptHeader; }
    void seal(Bytes& pkt) override {
        const Bytes nonce = crypto::random_bytes(kNonce);
        std::memcpy(pkt.data(), nonce.data(), kNonce);
        put32(pkt.data() + kNonce, crypto::crc32(std::string_view(pkt).substr(kCryptHeader)));
        transform(pkt, true);
    }
    bool open(Bytes& pkt) override {
        if (pkt.size() < kCryptHeader) return false;
        transform(pkt, false);
        if (crypto::crc32(std::string_view(pkt).substr(kCryptHeader)) != get32(pkt.data() + kNonce)) return false;
        pkt.erase(0, kCryptHeader);
        return true;
    }

protected:
    virtual void transform(Bytes& pkt, bool encrypt) = 0;
};

// CFB with kcp-go's fixed IV through OpenSSL (AES, 3DES, Blowfish, CAST5).
class EvpCfb final : public WholePacketCrypt {
public:
    EvpCfb(const char* name, std::string_view key) {
        cipher_ = EVP_CIPHER_fetch(nullptr, name, nullptr);
        if (!cipher_) kfail(std::string("cipher ") + name + " is not available");
        for (int i = 0; i < 2; ++i) {
            ctx_[i] = EVP_CIPHER_CTX_new();
            if (!ctx_[i] || EVP_CipherInit_ex(ctx_[i], cipher_, nullptr, nullptr, nullptr, i == 0) != 1 ||
                EVP_CIPHER_CTX_set_key_length(ctx_[i], static_cast<int>(key.size())) != 1 ||
                EVP_CipherInit_ex(ctx_[i], nullptr, nullptr, reinterpret_cast<const unsigned char*>(key.data()),
                                  kInitialVector, i == 0) != 1)
                kfail(std::string("cannot set up ") + name);
        }
    }
    ~EvpCfb() override {
        for (auto* c : ctx_) EVP_CIPHER_CTX_free(c);
        EVP_CIPHER_free(cipher_);
    }

private:
    void transform(Bytes& pkt, bool encrypt) override {
        EVP_CIPHER_CTX* c = ctx_[encrypt ? 0 : 1];
        int len = 0;
        auto* p = reinterpret_cast<unsigned char*>(pkt.data());
        if (EVP_CipherInit_ex(c, nullptr, nullptr, nullptr, kInitialVector, encrypt) != 1 ||
            EVP_CipherUpdate(c, p, &len, p, static_cast<int>(pkt.size())) != 1)
            kfail("packet encryption failed");
    }
    EVP_CIPHER* cipher_ = nullptr;
    EVP_CIPHER_CTX* ctx_[2] = {nullptr, nullptr};
};

// CFB over one of the ciphers above.
class BlockCfb final : public WholePacketCrypt {
public:
    explicit BlockCfb(std::unique_ptr<Block> b) : b_(std::move(b)) {}

private:
    void transform(Bytes& pkt, bool encrypt) override {
        const std::size_t bs = b_->size();
        unsigned char tbl[16], next[16];
        b_->encrypt(kInitialVector, tbl);
        auto* p = reinterpret_cast<unsigned char*>(pkt.data());
        std::size_t off = 0;
        for (; off + bs <= pkt.size(); off += bs) {
            if (encrypt) {
                for (std::size_t i = 0; i < bs; ++i) p[off + i] ^= tbl[i];
                b_->encrypt(p + off, tbl);
            } else {
                b_->encrypt(p + off, next);
                for (std::size_t i = 0; i < bs; ++i) p[off + i] ^= tbl[i];
                std::memcpy(tbl, next, bs);
            }
        }
        for (std::size_t i = 0; off + i < pkt.size(); ++i) p[off + i] ^= tbl[i];
    }
    std::unique_ptr<Block> b_;
};

class XorCrypt final : public WholePacketCrypt {
public:
    explicit XorCrypt(std::string_view key) {
        table_.resize(1500);
        PKCS5_PBKDF2_HMAC_SHA1(key.data(), static_cast<int>(key.size()),
                               reinterpret_cast<const unsigned char*>("sH3CIVoF#rWLtJo6"), 16, 32, 1500,
                               reinterpret_cast<unsigned char*>(table_.data()));
    }

private:
    void transform(Bytes& pkt, bool) override {
        for (std::size_t i = 0; i < pkt.size() && i < table_.size(); ++i) pkt[i] ^= table_[i];
    }
    Bytes table_;
};

class NoneCrypt final : public WholePacketCrypt {
    void transform(Bytes&, bool) override {}
};

// Salsa20 keyed by the first 8 bytes of the packet, which stay as they are.
class Salsa20Crypt final : public WholePacketCrypt {
public:
    explicit Salsa20Crypt(std::string_view key) : key_(key) {}

private:
    void transform(Bytes& pkt, bool) override {
        auto c = crypto::make_stream_cipher("salsa20", key_, std::string_view(pkt).substr(0, 8), true);
        c->process(pkt.data() + 8, pkt.size() - 8);
    }
    Bytes key_;
};

class GcmCrypt final : public PacketCrypt {
public:
    explicit GcmCrypt(std::string_view key) : aead_(crypto::make_aead("aes-128-gcm", key)) {}
    std::size_t header() const override { return 12; }
    std::size_t overhead() const override { return 16; }
    void seal(Bytes& pkt) override {
        const Bytes nonce = crypto::random_bytes(12);
        pkt = nonce + aead_->seal(nonce, std::string_view(pkt).substr(12), {});
    }
    bool open(Bytes& pkt) override {
        if (pkt.size() < 12 + 16) return false;
        Bytes plain;
        if (!aead_->open(std::string_view(pkt).substr(0, 12), std::string_view(pkt).substr(12), plain, {}))
            return false;
        pkt = std::move(plain);
        return true;
    }

private:
    crypto::AeadPtr aead_;
};

// kcptun's Config.NewBlock. Returns null for "null".
std::unique_ptr<PacketCrypt> make_crypt(const std::string& name, const std::string& key) {
    Bytes pass(32, '\0');
    PKCS5_PBKDF2_HMAC_SHA1(key.data(), static_cast<int>(key.size()), reinterpret_cast<const unsigned char*>("kcp-go"),
                           6, 4096, 32, reinterpret_cast<unsigned char*>(pass.data()));
    const std::string_view p(pass);
    auto legacy = [&](const char* evp, std::string_view k) -> std::unique_ptr<PacketCrypt> {
        if (!load_legacy_provider()) kfail(name + " needs OpenSSL's legacy provider");
        return std::make_unique<EvpCfb>(evp, k);
    };
    if (name == "null") return nullptr;
    if (name == "tea") return std::make_unique<BlockCfb>(std::make_unique<Tea>(p.substr(0, 16)));
    if (name == "xor") return std::make_unique<XorCrypt>(p);
    if (name == "none") return std::make_unique<NoneCrypt>();
    if (name == "aes-128") return std::make_unique<EvpCfb>("AES-128-CFB", p.substr(0, 16));
    if (name == "aes-192") return std::make_unique<EvpCfb>("AES-192-CFB", p.substr(0, 24));
    if (name == "blowfish") return legacy("BF-CFB", p);
    if (name == "twofish") return std::make_unique<BlockCfb>(std::make_unique<Twofish>(p));
    if (name == "cast5") return legacy("CAST5-CFB", p.substr(0, 16));
    if (name == "3des") return std::make_unique<EvpCfb>("DES-EDE3-CFB", p.substr(0, 24));
    if (name == "xtea") return std::make_unique<BlockCfb>(std::make_unique<Xtea>(p.substr(0, 16)));
    if (name == "salsa20") return std::make_unique<Salsa20Crypt>(p);
    if (name == "aes-128-gcm") return std::make_unique<GcmCrypt>(p.substr(0, 16));
    return std::make_unique<EvpCfb>("AES-256-CFB", p);  // "aes" and anything unknown
}

// ===================================================== Reed-Solomon (GF(2^8))
// klauspost/reedsolomon's default code: a Vandermonde matrix multiplied by
// the inverse of its top square, over x^8+x^4+x^3+x^2+1.
struct Gf {
    unsigned char exp[512], log[256];
    Gf() {
        int x = 1;
        for (int i = 0; i < 255; ++i) {
            exp[i] = static_cast<unsigned char>(x);
            log[x] = static_cast<unsigned char>(i);
            x <<= 1;
            if (x & 0x100) x ^= 0x11d;
        }
        for (int i = 255; i < 512; ++i) exp[i] = exp[i - 255];
        log[0] = 0;
    }
    unsigned char mul(unsigned char a, unsigned char b) const { return a && b ? exp[log[a] + log[b]] : 0; }
    unsigned char inv(unsigned char a) const { return exp[255 - log[a]]; }
    unsigned char pow(unsigned char a, int n) const {
        if (n == 0) return 1;
        if (a == 0) return 0;
        return exp[(log[a] * n) % 255];
    }
};
const Gf& gf() {
    static const Gf g;
    return g;
}

using Matrix = std::vector<std::vector<unsigned char>>;

bool invert(Matrix m, Matrix& out) {
    const std::size_t n = m.size();
    const auto& g = gf();
    out.assign(n, std::vector<unsigned char>(n, 0));
    for (std::size_t i = 0; i < n; ++i) out[i][i] = 1;
    for (std::size_t c = 0; c < n; ++c) {
        std::size_t r = c;
        while (r < n && m[r][c] == 0) ++r;
        if (r == n) return false;
        std::swap(m[r], m[c]);
        std::swap(out[r], out[c]);
        const unsigned char f = g.inv(m[c][c]);
        for (std::size_t k = 0; k < n; ++k) {
            m[c][k] = g.mul(m[c][k], f);
            out[c][k] = g.mul(out[c][k], f);
        }
        for (std::size_t r2 = 0; r2 < n; ++r2) {
            if (r2 == c || m[r2][c] == 0) continue;
            const unsigned char e = m[r2][c];
            for (std::size_t k = 0; k < n; ++k) {
                m[r2][k] ^= g.mul(e, m[c][k]);
                out[r2][k] ^= g.mul(e, out[c][k]);
            }
        }
    }
    return true;
}

class ReedSolomon {
public:
    ReedSolomon(int data, int parity) : d_(data), p_(parity) {
        const auto& g = gf();
        const int total = data + parity;
        Matrix vm(static_cast<std::size_t>(total), std::vector<unsigned char>(static_cast<std::size_t>(data)));
        for (int r = 0; r < total; ++r)
            for (int c = 0; c < data; ++c) vm[r][c] = g.pow(static_cast<unsigned char>(r), c);
        Matrix top(vm.begin(), vm.begin() + data), inv;
        if (!invert(top, inv)) kfail("cannot build the FEC matrix");
        m_.assign(static_cast<std::size_t>(total), std::vector<unsigned char>(static_cast<std::size_t>(data), 0));
        for (int r = 0; r < total; ++r)
            for (int c = 0; c < data; ++c) {
                unsigned char v = 0;
                for (int k = 0; k < data; ++k) v ^= g.mul(vm[r][k], inv[k][c]);
                m_[r][c] = v;
            }
    }
    // shards[0..d) data, shards[d..d+p) receive the parity; all of length len.
    void encode(std::vector<Bytes>& shards, std::size_t len) const {
        const auto& g = gf();
        for (int i = 0; i < p_; ++i) {
            Bytes& out = shards[static_cast<std::size_t>(d_ + i)];
            out.assign(len, '\0');
            for (int j = 0; j < d_; ++j) {
                const unsigned char c = m_[static_cast<std::size_t>(d_ + i)][static_cast<std::size_t>(j)];
                if (!c) continue;
                const auto* in = reinterpret_cast<const unsigned char*>(shards[static_cast<std::size_t>(j)].data());
                for (std::size_t k = 0; k < len; ++k) out[k] = static_cast<char>(out[k] ^ g.mul(c, in[k]));
            }
        }
    }
    // Fills the missing data shards from any d present shards of length len.
    bool reconstruct(std::vector<Bytes>& shards, const std::vector<bool>& present, std::size_t len) const {
        const auto& g = gf();
        std::vector<int> rows;
        for (int i = 0; i < d_ + p_ && static_cast<int>(rows.size()) < d_; ++i)
            if (present[static_cast<std::size_t>(i)]) rows.push_back(i);
        if (static_cast<int>(rows.size()) < d_) return false;
        Matrix sub, inv;
        for (int r : rows) sub.push_back(m_[static_cast<std::size_t>(r)]);
        if (!invert(sub, inv)) return false;
        for (int j = 0; j < d_; ++j) {
            if (present[static_cast<std::size_t>(j)]) continue;
            Bytes out(len, '\0');
            for (int i = 0; i < d_; ++i) {
                const unsigned char c = inv[static_cast<std::size_t>(j)][static_cast<std::size_t>(i)];
                if (!c) continue;
                const auto* in = reinterpret_cast<const unsigned char*>(shards[static_cast<std::size_t>(rows[i])].data());
                for (std::size_t k = 0; k < len; ++k) out[k] = static_cast<char>(out[k] ^ g.mul(c, in[k]));
            }
            shards[static_cast<std::size_t>(j)] = std::move(out);
        }
        return true;
    }

private:
    int d_, p_;
    Matrix m_;
};

// ================================================================= FEC
// | FEC SEQID (4) | TYPE (2) | SIZE (2) | KCP data |, after the crypt header.
constexpr std::size_t kFecHeader = 6, kFecHeaderPlus2 = 8;
constexpr std::uint16_t kTypeData = 0xf1, kTypeParity = 0xf2;

class FecEncoder {
public:
    FecEncoder(int data, int parity, std::size_t offset)
        : d_(data), p_(parity), total_(data + parity), offset_(offset), rs_(data, parity) {
        paws_ = 0xffffffffu / static_cast<std::uint32_t>(total_) * static_cast<std::uint32_t>(total_);
        cache_.resize(static_cast<std::size_t>(total_));
    }
    // Seals a data packet in place; returns the parity packets when a group
    // of data shards is complete (each with `offset` spare bytes in front).
    std::vector<Bytes> encode(Bytes& pkt, std::uint32_t rto) {
        put32(pkt.data() + offset_, next_);
        put16(pkt.data() + offset_ + 4, kTypeData);
        next_ = (next_ + 1) % paws_;
        put16(pkt.data() + offset_ + kFecHeader, static_cast<std::uint16_t>(pkt.size() - offset_ - kFecHeader));
        cache_[static_cast<std::size_t>(count_++)] = pkt.substr(offset_ + kFecHeader);
        max_ = std::max(max_, pkt.size());
        std::vector<Bytes> out;
        const auto now = now_ms();
        if (count_ == d_) {
            if (static_cast<std::int64_t>(now) - static_cast<std::int64_t>(last_) < static_cast<std::int64_t>(rto)) {
                const std::size_t len = max_ - offset_ - kFecHeader;
                for (int i = 0; i < d_; ++i) cache_[static_cast<std::size_t>(i)].resize(len, '\0');
                rs_.encode(cache_, len);
                for (int i = 0; i < p_; ++i) {
                    Bytes ps(offset_ + kFecHeader, '\0');
                    put32(ps.data() + offset_, next_);
                    put16(ps.data() + offset_ + 4, kTypeParity);
                    next_ = (next_ + 1) % paws_;
                    ps += cache_[static_cast<std::size_t>(d_ + i)];
                    out.push_back(std::move(ps));
                }
            } else {
                next_ = (next_ + static_cast<std::uint32_t>(p_)) % paws_;  // not continuous: no parity
            }
            count_ = 0;
            max_ = 0;
        }
        last_ = now;
        return out;
    }

private:
    int d_, p_, total_;
    std::size_t offset_;
    ReedSolomon rs_;
    std::uint32_t paws_, next_ = 0, last_ = 0;
    int count_ = 0;
    std::size_t max_ = 0;
    std::vector<Bytes> cache_;
};

class FecDecoder {
public:
    FecDecoder(int data, int parity) : d_(data), p_(parity), total_(data + parity), rs_(data, parity) {
        paws_ = 0xffffffffu / static_cast<std::uint32_t>(total_) * static_cast<std::uint32_t>(total_);
    }
    // `pkt` starts at the FEC header. Returns recovered data shards, each
    // starting with its 2-byte size.
    std::vector<Bytes> decode(std::string_view pkt) {
        std::vector<Bytes> recovered;
        const std::uint32_t seq = get32(pkt.data());
        const bool is_data = get16(pkt.data() + 4) == kTypeData;
        if (seq >= paws_) return recovered;
        const std::uint32_t shard_id = seq / static_cast<std::uint32_t>(total_);
        auto& set = sets_[shard_id];
        if (set.count(seq)) return recovered;
        set[seq] = {is_data, Bytes(pkt.substr(kFecHeader))};
        if (static_cast<int>(set.size()) >= d_) {
            std::vector<Bytes> shards(static_cast<std::size_t>(total_));
            std::vector<bool> present(static_cast<std::size_t>(total_), false);
            int ndata = 0;
            std::size_t maxlen = 0;
            for (auto& [s, e] : set) {
                const auto idx = static_cast<std::size_t>(s % static_cast<std::uint32_t>(total_));
                shards[idx] = std::move(e.second);
                present[idx] = true;
                if (e.first) ++ndata;
                maxlen = std::max(maxlen, shards[idx].size());
            }
            set.clear();
            if (ndata < d_) {
                for (std::size_t i = 0; i < shards.size(); ++i)
                    if (present[i]) shards[i].resize(maxlen, '\0');
                if (rs_.reconstruct(shards, present, maxlen))
                    for (int i = 0; i < d_; ++i)
                        if (!present[static_cast<std::size_t>(i)]) recovered.push_back(shards[static_cast<std::size_t>(i)]);
            }
        }
        if (tdiff(shard_id * static_cast<std::uint32_t>(total_), newest_ * static_cast<std::uint32_t>(total_)) > 0)
            newest_ = shard_id;
        for (auto it = sets_.begin(); it != sets_.end();) {
            if (tdiff(newest_ * static_cast<std::uint32_t>(total_), it->first * static_cast<std::uint32_t>(total_)) >
                3 * total_)
                it = sets_.erase(it);
            else
                ++it;
        }
        return recovered;
    }

private:
    int d_, p_, total_;
    ReedSolomon rs_;
    std::uint32_t paws_, newest_ = 0;
    std::map<std::uint32_t, std::map<std::uint32_t, std::pair<bool, Bytes>>> sets_;
};

// ================================================================= KCP
// kcp-go's KCP (the ikcp algorithm with its fast/early retransmit rules).
constexpr std::uint32_t kRtoNdl = 30, kRtoMin = 100, kRtoDef = 200, kRtoMax = 60000;
constexpr std::uint8_t kCmdPush = 81, kCmdAck = 82, kCmdWask = 83, kCmdWins = 84;
constexpr std::uint32_t kAskSend = 1, kAskTell = 2;
constexpr std::uint32_t kOverhead = 24, kDeadLink = 20, kThreshInit = 2, kThreshMin = 2;
constexpr std::uint32_t kProbeInit = 500, kProbeLimit = 120000;

class Kcp {
public:
    using Output = std::function<void(const char*, std::size_t)>;
    Kcp(std::uint32_t conv, Output out) : conv_(conv), output_(std::move(out)) { set_mtu(1400); }

    int set_mtu(int mtu) {
        if (mtu < 50 || mtu < static_cast<int>(kOverhead)) return -1;
        mtu_ = static_cast<std::uint32_t>(mtu);
        mss_ = mtu_ - kOverhead;
        buffer_.resize(mtu_);
        return 0;
    }
    void nodelay(int nd, int interval, int resend, int nc) {
        if (nd >= 0) {
            nodelay_ = static_cast<std::uint32_t>(nd);
            rx_minrto_ = nd ? kRtoNdl : kRtoMin;
        }
        if (interval >= 0) interval_ = static_cast<std::uint32_t>(std::clamp(interval, 10, 5000));
        if (resend >= 0) fastresend_ = resend;
        if (nc >= 0) nocwnd_ = nc;
    }
    void wnd_size(int snd, int rcv) {
        if (snd > 0) snd_wnd_ = static_cast<std::uint32_t>(snd);
        if (rcv > 0) rcv_wnd_ = static_cast<std::uint32_t>(rcv);
    }
    std::uint32_t mss() const { return mss_; }
    std::uint32_t snd_wnd() const { return snd_wnd_; }
    std::uint32_t rto() const { return rx_rto_; }
    bool dead() const { return state_ == 0xffffffffu; }
    std::size_t wait_snd() const { return snd_buf_.size() + snd_queue_.size(); }

    int peek_size() const {
        if (rcv_queue_.empty()) return -1;
        const auto& seg = rcv_queue_.front();
        if (seg.frg == 0) return static_cast<int>(seg.data.size());
        if (rcv_queue_.size() < static_cast<std::size_t>(seg.frg) + 1) return -1;
        int len = 0;
        for (const auto& s : rcv_queue_) {
            len += static_cast<int>(s.data.size());
            if (s.frg == 0) break;
        }
        return len;
    }

    // Appends one message (stream mode: whatever is queued) to `out`.
    int recv(Bytes& out) {
        if (peek_size() < 0) return -1;
        const bool fast_recover = rcv_queue_.size() >= rcv_wnd_;
        while (!rcv_queue_.empty()) {
            Segment seg = std::move(rcv_queue_.front());
            rcv_queue_.pop_front();
            out += seg.data;
            if (seg.frg == 0) break;
        }
        move_ready();
        if (rcv_queue_.size() < rcv_wnd_ && fast_recover) probe_ |= kAskTell;
        return 0;
    }

    // Stream mode only (kcptun sets it).
    void send(const char* p, std::size_t n) {
        if (!snd_queue_.empty()) {
            auto& last = snd_queue_.back();
            if (last.data.size() < mss_) {
                const std::size_t extend = std::min<std::size_t>(n, mss_ - last.data.size());
                last.data.append(p, extend);
                p += extend;
                n -= extend;
            }
        }
        while (n > 0) {
            const std::size_t k = std::min<std::size_t>(n, mss_);
            Segment seg;
            seg.data.assign(p, k);
            snd_queue_.push_back(std::move(seg));
            p += k;
            n -= k;
        }
    }

    int input(const char* data, std::size_t size, bool regular, bool ack_nodelay) {
        const std::uint32_t prev_una = snd_una_;
        if (size < kOverhead) return -1;
        std::uint32_t latest = 0;
        bool update_rtt = false, flush_segments = false;
        while (size >= kOverhead) {
            const std::uint32_t conv = get32(data);
            if (conv != conv_) return -1;
            const auto cmd = static_cast<std::uint8_t>(data[4]);
            const auto frg = static_cast<std::uint8_t>(data[5]);
            const std::uint16_t wnd = get16(data + 6);
            const std::uint32_t ts = get32(data + 8), sn = get32(data + 12), una = get32(data + 16),
                                len = get32(data + 20);
            data += kOverhead;
            size -= kOverhead;
            if (size < len) return -2;
            if (cmd != kCmdPush && cmd != kCmdAck && cmd != kCmdWask && cmd != kCmdWins) return -3;
            if (regular) rmt_wnd_ = wnd;
            if (parse_una(una) > 0) flush_segments = true;
            shrink_buf();
            if (cmd == kCmdAck) {
                parse_ack(sn);
                if (parse_fastack(sn, ts)) flush_segments = true;
                update_rtt = true;
                latest = ts;
            } else if (cmd == kCmdPush) {
                if (tdiff(sn, rcv_nxt_ + rcv_wnd_) < 0) {
                    acklist_.push_back({sn, ts});
                    if (tdiff(sn, rcv_nxt_) >= 0) {
                        Segment seg;
                        seg.frg = frg;
                        seg.sn = sn;
                        seg.data.assign(data, len);
                        parse_data(std::move(seg));
                    }
                }
            } else if (cmd == kCmdWask) {
                probe_ |= kAskTell;
            }
            data += len;
            size -= len;
        }
        if (update_rtt && regular) {
            const std::uint32_t current = now_ms();
            if (tdiff(current, latest) >= 0) update_ack(tdiff(current, latest));
        }
        if (nocwnd_ == 0 && tdiff(snd_una_, prev_una) > 0 && cwnd_ < rmt_wnd_) {
            const std::uint32_t mss = mss_;
            if (cwnd_ < ssthresh_) {
                ++cwnd_;
                incr_ += mss;
            } else {
                if (incr_ < mss) incr_ = mss;
                incr_ += (mss * mss) / incr_ + (mss / 16);
                if ((cwnd_ + 1) * mss <= incr_) cwnd_ = mss > 0 ? (incr_ + mss - 1) / mss : incr_ + mss - 1;
            }
            if (cwnd_ > rmt_wnd_) {
                cwnd_ = rmt_wnd_;
                incr_ = rmt_wnd_ * mss;
            }
        }
        if (flush_segments) flush(true);
        else if (acklist_.size() >= mtu_ / kOverhead) flush(false);
        else if (ack_nodelay && !acklist_.empty()) flush(false);
        return 0;
    }

    // Returns the milliseconds until the next flush is due.
    std::uint32_t flush(bool full) {
        std::size_t used = 0;
        auto make_space = [&](std::size_t space) {
            if (used + space > mtu_) {
                output_(buffer_.data(), used);
                used = 0;
            }
        };
        auto encode = [&](const Segment& s, std::uint8_t cmd, std::uint16_t wnd, std::uint32_t una) {
            char* p = buffer_.data() + used;
            put32(p, conv_);
            p[4] = static_cast<char>(cmd);
            p[5] = static_cast<char>(s.frg);
            put16(p + 6, wnd);
            put32(p + 8, s.ts);
            put32(p + 12, s.sn);
            put32(p + 16, una);
            put32(p + 20, static_cast<std::uint32_t>(s.data.size()));
            used += kOverhead;
        };
        const std::uint16_t wnd = wnd_unused();
        for (std::size_t i = 0; i < acklist_.size(); ++i) {
            make_space(kOverhead);
            const auto& a = acklist_[i];
            if (tdiff(a.sn, rcv_nxt_) >= 0 || i + 1 == acklist_.size()) {
                Segment s;
                s.sn = a.sn;
                s.ts = a.ts;
                encode(s, kCmdAck, wnd, rcv_nxt_);
            }
        }
        acklist_.clear();

        if (rmt_wnd_ == 0) {
            const std::uint32_t current = now_ms();
            if (probe_wait_ == 0) {
                probe_wait_ = kProbeInit;
                ts_probe_ = current + probe_wait_;
            } else if (tdiff(current, ts_probe_) >= 0) {
                if (probe_wait_ < kProbeInit) probe_wait_ = kProbeInit;
                probe_wait_ += probe_wait_ / 2;
                if (probe_wait_ > kProbeLimit) probe_wait_ = kProbeLimit;
                ts_probe_ = current + probe_wait_;
                probe_ |= kAskSend;
            }
        } else {
            ts_probe_ = 0;
            probe_wait_ = 0;
        }
        if (probe_ & kAskSend) {
            make_space(kOverhead);
            encode(Segment{}, kCmdWask, wnd, rcv_nxt_);
        }
        if (probe_ & kAskTell) {
            make_space(kOverhead);
            encode(Segment{}, kCmdWins, wnd, rcv_nxt_);
        }
        probe_ = 0;

        std::uint32_t cwnd = std::min(snd_wnd_, rmt_wnd_);
        if (nocwnd_ == 0) cwnd = std::min(cwnd_, cwnd);
        int new_segs = 0;
        while (tdiff(snd_nxt_, snd_una_ + cwnd) < 0 && !snd_queue_.empty()) {
            Segment seg = std::move(snd_queue_.front());
            snd_queue_.pop_front();
            seg.sn = snd_nxt_++;
            snd_buf_.push_back(std::move(seg));
            ++new_segs;
        }
        const std::uint32_t resent = fastresend_ <= 0 ? 0xffffffffu : static_cast<std::uint32_t>(fastresend_);
        std::uint32_t current = now_ms();
        std::uint32_t next_update = interval_;
        std::uint64_t change = 0, lost = 0;
        if (full) {
            for (auto& seg : snd_buf_) {
                if (seg.acked) continue;
                bool needsend = false;
                if (seg.xmit == 0) {
                    needsend = true;
                    seg.rto = rx_rto_;
                    seg.resendts = current + seg.rto;
                } else if (seg.fastack >= resent && seg.fastack != 0xffffffffu) {
                    needsend = true;
                    seg.fastack = 0xffffffffu;
                    seg.rto = rx_rto_;
                    seg.resendts = current + seg.rto;
                    ++change;
                } else if (seg.fastack > 0 && seg.fastack != 0xffffffffu && new_segs == 0) {
                    needsend = true;
                    seg.fastack = 0xffffffffu;
                    seg.rto = rx_rto_;
                    seg.resendts = current + seg.rto;
                    ++change;
                } else if (tdiff(current, seg.resendts) >= 0) {
                    needsend = true;
                    seg.rto += nodelay_ == 0 ? rx_rto_ : rx_rto_ / 2;
                    seg.fastack = 0;
                    seg.resendts = current + seg.rto;
                    ++lost;
                }
                if (needsend) {
                    current = now_ms();
                    ++seg.xmit;
                    seg.ts = current;
                    make_space(kOverhead + seg.data.size());
                    encode(seg, kCmdPush, wnd, rcv_nxt_);
                    std::memcpy(buffer_.data() + used, seg.data.data(), seg.data.size());
                    used += seg.data.size();
                    if (seg.xmit >= kDeadLink) state_ = 0xffffffffu;
                }
                const std::int32_t rto = tdiff(seg.resendts, current);
                if (rto > 0 && static_cast<std::uint32_t>(rto) < next_update) next_update = static_cast<std::uint32_t>(rto);
            }
        }
        if (used) output_(buffer_.data(), used);
        if (nocwnd_ == 0) {
            if (change > 0) {
                const std::uint32_t inflight = snd_nxt_ - snd_una_;
                ssthresh_ = std::max(inflight / 2, kThreshMin);
                cwnd_ = ssthresh_ + resent;
                incr_ = cwnd_ * mss_;
            }
            if (lost > 0) {
                ssthresh_ = std::max(cwnd / 2, kThreshMin);
                cwnd_ = 1;
                incr_ = mss_;
            }
            if (cwnd_ < 1) {
                cwnd_ = 1;
                incr_ = mss_;
            }
        }
        return next_update;
    }

private:
    struct Segment {
        std::uint8_t frg = 0;
        std::uint32_t ts = 0, sn = 0, rto = 0, xmit = 0, resendts = 0, fastack = 0;
        bool acked = false;
        Bytes data;
    };
    struct Ack {
        std::uint32_t sn, ts;
    };

    std::uint16_t wnd_unused() const {
        return rcv_queue_.size() < rcv_wnd_ ? static_cast<std::uint16_t>(rcv_wnd_ - rcv_queue_.size()) : 0;
    }
    void update_ack(std::int32_t rtt) {
        if (rx_srtt_ == 0) {
            rx_srtt_ = rtt;
            rx_rttvar_ = rtt >> 1;
        } else {
            std::int32_t delta = rtt - rx_srtt_;
            rx_srtt_ += delta >> 3;
            if (delta < 0) delta = -delta;
            if (rtt < rx_srtt_ - rx_rttvar_) rx_rttvar_ += (delta - rx_rttvar_) >> 5;
            else rx_rttvar_ += (delta - rx_rttvar_) >> 2;
        }
        const std::uint32_t rto =
            static_cast<std::uint32_t>(rx_srtt_) + std::max(interval_, static_cast<std::uint32_t>(rx_rttvar_) << 2);
        rx_rto_ = std::clamp(rto, rx_minrto_, kRtoMax);
    }
    void shrink_buf() { snd_una_ = snd_buf_.empty() ? snd_nxt_ : snd_buf_.front().sn; }
    void parse_ack(std::uint32_t sn) {
        if (tdiff(sn, snd_una_) < 0 || tdiff(sn, snd_nxt_) >= 0) return;
        for (auto& seg : snd_buf_) {
            if (sn == seg.sn) {
                seg.acked = true;
                seg.data.clear();
                seg.data.shrink_to_fit();
                break;
            }
            if (tdiff(sn, seg.sn) < 0) break;
        }
    }
    bool parse_fastack(std::uint32_t sn, std::uint32_t ts) {
        bool should = false;
        if (tdiff(sn, snd_una_) < 0 || tdiff(sn, snd_nxt_) >= 0) return false;
        for (auto& seg : snd_buf_) {
            if (tdiff(sn, seg.sn) < 0) break;
            if (sn != seg.sn && tdiff(seg.ts, ts) <= 0 && seg.fastack != 0xffffffffu) {
                ++seg.fastack;
                if (seg.fastack >= static_cast<std::uint32_t>(fastresend_)) should = true;
            }
        }
        return should;
    }
    int parse_una(std::uint32_t una) {
        int count = 0;
        while (!snd_buf_.empty() && tdiff(una, snd_buf_.front().sn) > 0) {
            snd_buf_.pop_front();
            ++count;
        }
        return count;
    }
    void move_ready() {
        while (!rcv_buf_.empty()) {
            auto it = rcv_buf_.begin();
            if (it->first == rcv_nxt_ && rcv_queue_.size() < rcv_wnd_) {
                rcv_queue_.push_back(std::move(it->second));
                rcv_buf_.erase(it);
                ++rcv_nxt_;
            } else {
                break;
            }
        }
    }
    void parse_data(Segment seg) {
        const std::uint32_t sn = seg.sn;
        if (tdiff(sn, rcv_nxt_ + rcv_wnd_) >= 0 || tdiff(sn, rcv_nxt_) < 0) return;
        rcv_buf_.emplace(sn, std::move(seg));  // ignored if already there
        move_ready();
    }

    // rcv_buf_ ordered by sequence number relative to rcv_nxt_.
    struct SnLess {
        const Kcp* k;
        bool operator()(std::uint32_t a, std::uint32_t b) const { return tdiff(a, b) < 0; }
    };

    std::uint32_t conv_, mtu_ = 1400, mss_ = 1376, state_ = 0;
    std::uint32_t snd_una_ = 0, snd_nxt_ = 0, rcv_nxt_ = 0, ssthresh_ = kThreshInit;
    std::int32_t rx_rttvar_ = 0, rx_srtt_ = 0;
    std::uint32_t rx_rto_ = kRtoDef, rx_minrto_ = kRtoMin;
    std::uint32_t snd_wnd_ = 32, rcv_wnd_ = 32, rmt_wnd_ = 32, cwnd_ = 0, probe_ = 0;
    std::uint32_t interval_ = 100, nodelay_ = 0, ts_probe_ = 0, probe_wait_ = 0, incr_ = 0;
    int fastresend_ = 0, nocwnd_ = 0;
    std::deque<Segment> snd_queue_, rcv_queue_, snd_buf_;
    std::map<std::uint32_t, Segment, SnLess> rcv_buf_{SnLess{this}};
    std::vector<Ack> acklist_;
    Bytes buffer_;
    Output output_;
};

// ============================================================== session
struct Settings {
    std::string crypt, key;
    int mtu, sndwnd, rcvwnd, datashard, parityshard, dscp, sockbuf, ratelimit;
    bool acknodelay;
    int nodelay, interval, resend, nc;
};

class Session {
public:
    Session(const Settings& s, const std::string& host, std::uint16_t port, const std::string& iface, Deadline dl)
        : crypt_(make_crypt(s.crypt, s.key)), ack_nodelay_(s.acknodelay), rate_(s.ratelimit) {
        open_socket(host, port, iface, s, dl);
        header_ = crypt_ ? crypt_->header() : 0;
        if (s.datashard > 0 && s.parityshard > 0 && s.datashard + s.parityshard <= 256) {
            fec_enc_ = std::make_unique<FecEncoder>(s.datashard, s.parityshard, header_);
            fec_dec_ = std::make_unique<FecDecoder>(s.datashard, s.parityshard);
            header_ += kFecHeaderPlus2;
        }
        const auto conv = static_cast<std::uint32_t>(crypto::random_u64());
        kcp_ = std::make_unique<Kcp>(conv, [this](const char* p, std::size_t n) { output(p, n); });
        int mtu = std::min(s.mtu, 1500) - static_cast<int>(header_) - static_cast<int>(crypt_ ? crypt_->overhead() : 0);
        if (kcp_->set_mtu(mtu) != 0) kfail("mtu too small");
        kcp_->nodelay(s.nodelay, s.interval, s.resend, s.nc);
        kcp_->wnd_size(s.sndwnd, s.rcvwnd);
        thread_ = std::thread([this] { loop(); });
    }
    ~Session() {
        {
            std::lock_guard lk(mu_);
            closed_ = true;
        }
        cv_.notify_all();
        if (thread_.joinable()) thread_.join();
        if (fd_ >= 0) ::close(fd_);
    }

    std::size_t read_some(void* buf, std::size_t n, Deadline dl) {
        std::unique_lock lk(mu_);
        for (;;) {
            if (pending_pos_ < pending_.size()) {
                const std::size_t k = std::min(n, pending_.size() - pending_pos_);
                std::memcpy(buf, pending_.data() + pending_pos_, k);
                pending_pos_ += k;
                return k;
            }
            if (kcp_->peek_size() > 0) {
                pending_.clear();
                pending_pos_ = 0;
                kcp_->recv(pending_);
                continue;
            }
            check_alive();
            if (cv_.wait_until(lk, dl) == std::cv_status::timeout && kcp_->peek_size() <= 0)
                throw NetError(NetError::Kind::Timeout, "kcptun: read timeout");
        }
    }

    void write_all(const void* buf, std::size_t n, Deadline dl) {
        std::unique_lock lk(mu_);
        const char* p = static_cast<const char*>(buf);
        while (n > 0) {
            check_alive();
            if (kcp_->wait_snd() < kcp_->snd_wnd()) {
                kcp_->send(p, n);
                kcp_->flush(true);
                return;
            }
            if (cv_.wait_until(lk, dl) == std::cv_status::timeout && kcp_->wait_snd() >= kcp_->snd_wnd())
                throw NetError(NetError::Kind::Timeout, "kcptun: write timeout");
        }
    }

    void close() {
        std::lock_guard lk(mu_);
        closed_ = true;
        cv_.notify_all();
    }

private:
    void check_alive() {
        if (closed_) throw NetError(NetError::Kind::Closed, "kcptun: session closed");
        if (!error_.empty()) throw NetError(NetError::Kind::Other, "kcptun: " + error_);
        if (kcp_->dead()) throw NetError(NetError::Kind::Timeout, "kcptun: the server stopped answering");
    }

    void open_socket(const std::string& host, std::uint16_t port, const std::string& iface, const Settings& s,
                     Deadline dl) {
        const auto ips = net::resolve_system(host, net::Network::Tcp, dl);
        for (const auto& ip : ips) {
            sockaddr_storage ss{};
            socklen_t len = 0;
            auto* a4 = reinterpret_cast<sockaddr_in*>(&ss);
            auto* a6 = reinterpret_cast<sockaddr_in6*>(&ss);
            if (inet_pton(AF_INET, ip.c_str(), &a4->sin_addr) == 1) {
                a4->sin_family = AF_INET;
                a4->sin_port = htons(port);
                len = sizeof(sockaddr_in);
            } else if (inet_pton(AF_INET6, ip.c_str(), &a6->sin6_addr) == 1) {
                a6->sin6_family = AF_INET6;
                a6->sin6_port = htons(port);
                len = sizeof(sockaddr_in6);
            } else {
                continue;
            }
            fd_ = ::socket(ss.ss_family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
            if (fd_ < 0) kfail("cannot open a UDP socket");
            const int buf = s.sockbuf > 0 ? s.sockbuf : 4 << 20;
            ::setsockopt(fd_, SOL_SOCKET, SO_RCVBUF, &buf, sizeof buf);
            ::setsockopt(fd_, SOL_SOCKET, SO_SNDBUF, &buf, sizeof buf);
            if (s.dscp > 0) {
                const int tos = s.dscp << 2;
                if (ss.ss_family == AF_INET) ::setsockopt(fd_, IPPROTO_IP, IP_TOS, &tos, sizeof tos);
                else ::setsockopt(fd_, IPPROTO_IPV6, IPV6_TCLASS, &tos, sizeof tos);
            }
            if (!iface.empty())
                ::setsockopt(fd_, SOL_SOCKET, SO_BINDTODEVICE, iface.c_str(), static_cast<socklen_t>(iface.size()));
            if (::connect(fd_, reinterpret_cast<sockaddr*>(&ss), len) != 0) {
                ::close(fd_);
                fd_ = -1;
                continue;
            }
            return;
        }
        throw NetError(NetError::Kind::Resolve, "kcptun: cannot resolve " + host);
    }

    // Called by the KCP flush (under mu_) with one datagram's KCP data.
    void output(const char* p, std::size_t n) {
        if (n < kOverhead) return;
        Bytes pkt(header_, '\0');
        pkt.append(p, n);
        std::vector<Bytes> parity;
        if (fec_enc_) parity = fec_enc_->encode(pkt, kcp_->rto());
        if (crypt_) {
            crypt_->seal(pkt);
            for (auto& ps : parity) crypt_->seal(ps);
        }
        transmit(std::move(pkt));
        for (auto& ps : parity) transmit(std::move(ps));
    }

    // `ratelimit` is bytes per second (golang.org/x/time/rate with a burst
    // of one second); datagrams over it wait in a queue.
    void transmit(Bytes pkt) {
        if (rate_ > 0 && (!outq_.empty() || !take_tokens(pkt.size()))) {
            outq_.push_back(std::move(pkt));
            return;
        }
        ::send(fd_, pkt.data(), pkt.size(), MSG_DONTWAIT);
    }
    bool take_tokens(std::size_t n) {
        const auto now = Clock::now();
        tokens_ = std::min<double>(rate_, tokens_ + rate_ * std::chrono::duration<double>(now - refill_).count());
        refill_ = now;
        if (tokens_ < static_cast<double>(n) && tokens_ < rate_) return false;
        tokens_ -= static_cast<double>(n);
        return true;
    }

    void input(Bytes pkt) {
        if (crypt_ && !crypt_->open(pkt)) return;
        if (pkt.size() < kFecHeaderPlus2) return;
        const std::uint16_t flag = get16(pkt.data() + 4);
        if (flag == kTypeData || flag == kTypeParity) {
            if (flag == kTypeData)
                kcp_->input(pkt.data() + kFecHeaderPlus2, pkt.size() - kFecHeaderPlus2, true, ack_nodelay_);
            if (fec_dec_)
                for (const auto& r : fec_dec_->decode(pkt)) {
                    if (r.size() < 2) continue;
                    const std::uint16_t sz = get16(r.data());
                    if (sz >= 2 && sz <= r.size()) kcp_->input(r.data() + 2, sz - 2u, false, ack_nodelay_);
                }
        } else {
            kcp_->input(pkt.data(), pkt.size(), true, ack_nodelay_);
        }
    }

    void loop() {
        Bytes buf(65536, '\0');
        auto next_flush = Clock::now();
        for (;;) {
            {
                std::lock_guard lk(mu_);
                if (closed_) return;
            }
            const auto wait = std::chrono::duration_cast<std::chrono::milliseconds>(next_flush - Clock::now()).count();
            pollfd pfd{fd_, POLLIN, 0};
            const int timeout = static_cast<int>(std::clamp<long long>(wait, 0, outq_empty() ? 50 : 5));
            const int r = ::poll(&pfd, 1, timeout);
            std::lock_guard lk(mu_);
            if (closed_) return;
            bool notify = false;
            if (r > 0 && (pfd.revents & POLLIN)) {
                for (int burst = 0; burst < 512; ++burst) {
                    const ssize_t got = ::recv(fd_, buf.data(), buf.size(), MSG_DONTWAIT);
                    if (got < 0) {
                        if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR && errno != ECONNREFUSED)
                            error_ = std::string("udp: ") + std::strerror(errno);
                        break;
                    }
                    input(Bytes(buf.data(), static_cast<std::size_t>(got)));
                }
                notify = true;
            }
            while (!outq_.empty() && take_tokens(outq_.front().size())) {
                ::send(fd_, outq_.front().data(), outq_.front().size(), MSG_DONTWAIT);
                outq_.pop_front();
            }
            if (Clock::now() >= next_flush) {
                const std::uint32_t interval = kcp_->flush(true);
                next_flush = Clock::now() + std::chrono::milliseconds(interval);
                notify = true;
            }
            if (notify) cv_.notify_all();
        }
    }
    bool outq_empty() {
        std::lock_guard lk(mu_);
        return outq_.empty();
    }

    std::unique_ptr<PacketCrypt> crypt_;
    std::unique_ptr<FecEncoder> fec_enc_;
    std::unique_ptr<FecDecoder> fec_dec_;
    std::unique_ptr<Kcp> kcp_;
    std::size_t header_ = 0;
    bool ack_nodelay_;
    double rate_;
    double tokens_ = 0;
    Clock::time_point refill_ = Clock::now();
    std::deque<Bytes> outq_;
    int fd_ = -1;
    std::mutex mu_;
    std::condition_variable cv_;
    bool closed_ = false;
    std::string error_;
    Bytes pending_;
    std::size_t pending_pos_ = 0;
    std::thread thread_;
};

class KcpStream final : public net::Stream {
public:
    explicit KcpStream(std::unique_ptr<Session> s, std::string remote) : s_(std::move(s)), remote_(std::move(remote)) {}
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override { return s_->read_some(buf, n, dl); }
    void write_all(const void* buf, std::size_t n, Deadline dl) override { s_->write_all(buf, n, dl); }
    void close() override { s_->close(); }
    std::string remote_address() const override { return remote_; }

private:
    std::unique_ptr<Session> s_;
    std::string remote_;
};

// ============================================================== snappy
// The snappy framing format (github.com/golang/snappy's Reader and
// Writer). What we send goes out as uncompressed chunks, which every
// reader accepts; what we receive may be compressed or not.
std::uint32_t crc32c(const char* p, std::size_t n) {
    static const auto table = [] {
        std::array<std::uint32_t, 256> t{};
        for (std::uint32_t i = 0; i < 256; ++i) {
            std::uint32_t c = i;
            for (int k = 0; k < 8; ++k) c = c & 1 ? (c >> 1) ^ 0x82f63b78u : c >> 1;
            t[i] = c;
        }
        return t;
    }();
    std::uint32_t c = 0xffffffffu;
    for (std::size_t i = 0; i < n; ++i) c = table[(c ^ static_cast<unsigned char>(p[i])) & 0xff] ^ (c >> 8);
    return c ^ 0xffffffffu;
}
std::uint32_t masked_crc(const char* p, std::size_t n) {
    const std::uint32_t c = crc32c(p, n);
    return ((c >> 15) | (c << 17)) + 0xa282ead8u;
}

bool snappy_decode(std::string_view in, Bytes& out) {
    std::size_t i = 0;
    std::uint64_t n = 0;
    for (int shift = 0;; shift += 7) {
        if (i >= in.size() || shift > 32) return false;
        const auto b = static_cast<unsigned char>(in[i++]);
        n |= static_cast<std::uint64_t>(b & 0x7f) << shift;
        if (!(b & 0x80)) break;
    }
    if (n > (1u << 24)) return false;
    out.clear();
    out.reserve(n);
    while (i < in.size()) {
        const auto tag = static_cast<unsigned char>(in[i++]);
        std::size_t len = 0, off = 0;
        switch (tag & 3) {
        case 0: {
            len = tag >> 2;
            if (len >= 60) {
                const std::size_t extra = len - 59;
                if (i + extra > in.size()) return false;
                len = 0;
                for (std::size_t k = 0; k < extra; ++k) len |= static_cast<std::size_t>(static_cast<unsigned char>(in[i + k])) << (8 * k);
                i += extra;
            }
            ++len;
            if (i + len > in.size()) return false;
            out.append(in.substr(i, len));
            i += len;
            continue;
        }
        case 1:
            if (i >= in.size()) return false;
            len = 4 + ((tag >> 2) & 7);
            off = (static_cast<std::size_t>(tag >> 5) << 8) | static_cast<unsigned char>(in[i++]);
            break;
        case 2:
            if (i + 2 > in.size()) return false;
            len = 1 + (tag >> 2);
            off = get16(in.data() + i);
            i += 2;
            break;
        default:
            if (i + 4 > in.size()) return false;
            len = 1 + (tag >> 2);
            off = get32(in.data() + i);
            i += 4;
            break;
        }
        if (off == 0 || off > out.size()) return false;
        const std::size_t start = out.size() - off;
        for (std::size_t k = 0; k < len; ++k) out.push_back(out[start + k]);
    }
    return out.size() == n;
}

class SnappyStream final : public net::Stream {
public:
    explicit SnappyStream(StreamPtr s) : s_(std::move(s)) {}
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        while (pos_ >= in_.size()) {
            in_.clear();
            pos_ = 0;
            char h[4];
            std::size_t got = 0;
            while (got < 4) {
                const std::size_t k = s_->read_some(h + got, 4 - got, dl);
                if (k == 0) {
                    if (got == 0) return 0;
                    kfail("snappy: truncated chunk");
                }
                got += k;
            }
            const auto type = static_cast<unsigned char>(h[0]);
            const std::size_t len = static_cast<unsigned char>(h[1]) | static_cast<unsigned char>(h[2]) << 8 |
                                    static_cast<std::size_t>(static_cast<unsigned char>(h[3])) << 16;
            Bytes body(len, '\0');
            if (len) s_->read_exact(body.data(), len, dl);
            if (type == 0xff) {
                if (body != "sNaPpY") kfail("snappy: bad stream identifier");
            } else if (type == 0x00 || type == 0x01) {
                if (len < 4) kfail("snappy: short chunk");
                const std::uint32_t crc = get32(body.data());
                if (type == 0x01) {
                    in_ = body.substr(4);
                } else if (!snappy_decode(std::string_view(body).substr(4), in_)) {
                    kfail("snappy: corrupt input");
                }
                if (masked_crc(in_.data(), in_.size()) != crc) kfail("snappy: checksum mismatch");
            } else if (type < 0x80) {
                kfail("snappy: unsupported chunk type");
            }  // 0x80..0xfe: skippable
        }
        const std::size_t k = std::min(n, in_.size() - pos_);
        std::memcpy(buf, in_.data() + pos_, k);
        pos_ += k;
        return k;
    }
    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        Bytes out;
        if (!sent_header_) {
            out.assign("\xff\x06\x00\x00sNaPpY", 10);
            sent_header_ = true;
        }
        const char* p = static_cast<const char*>(buf);
        while (n > 0) {
            const std::size_t k = std::min<std::size_t>(n, 65536);
            const std::size_t len = k + 4;
            out.push_back('\x01');
            out.push_back(static_cast<char>(len));
            out.push_back(static_cast<char>(len >> 8));
            out.push_back(static_cast<char>(len >> 16));
            char crc[4];
            put32(crc, masked_crc(p, k));
            out.append(crc, 4);
            out.append(p, k);
            p += k;
            n -= k;
        }
        s_->write_all(out.data(), out.size(), dl);
    }
    void close() override { s_->close(); }
    std::string remote_address() const override { return s_->remote_address(); }

private:
    StreamPtr s_;
    Bytes in_;
    std::size_t pos_ = 0;
    bool sent_header_ = false;
};

// Serialises writes and sends smux NOP frames every `keepalive` seconds,
// as smux's client does, so the server does not time the session out.
class KeepaliveStream final : public net::Stream {
public:
    KeepaliveStream(StreamPtr s, int version, int seconds) : s_(std::move(s)) {
        if (seconds <= 0) return;
        nop_ = Bytes{static_cast<char>(version), 3, 0, 0, 0, 0, 0, 0};
        thread_ = std::thread([this, seconds] {
            std::unique_lock lk(stop_mu_);
            while (!stop_cv_.wait_for(lk, std::chrono::seconds(seconds), [this] { return stop_; })) {
                lk.unlock();
                try {
                    std::lock_guard w(write_mu_);
                    s_->write_all(nop_.data(), nop_.size(), net::after_ms(5000));
                } catch (...) {
                }
                lk.lock();
            }
        });
    }
    ~KeepaliveStream() override { stop(); }
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override { return s_->read_some(buf, n, dl); }
    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        std::lock_guard w(write_mu_);
        s_->write_all(buf, n, dl);
    }
    void close() override {
        stop();
        s_->close();
    }
    std::string remote_address() const override { return s_->remote_address(); }

private:
    void stop() {
        {
            std::lock_guard lk(stop_mu_);
            stop_ = true;
        }
        stop_cv_.notify_all();
        if (thread_.joinable() && thread_.get_id() != std::this_thread::get_id()) thread_.join();
    }
    StreamPtr s_;
    Bytes nop_;
    std::mutex write_mu_, stop_mu_;
    std::condition_variable stop_cv_;
    bool stop_ = false;
    std::thread thread_;
};

}  // namespace

namespace detail {
std::vector<std::string> kcptun_rs_encode(int data, int parity, std::vector<std::string> shards) {
    const std::size_t len = shards.empty() ? 0 : shards[0].size();
    shards.resize(static_cast<std::size_t>(data + parity));
    ReedSolomon(data, parity).encode(shards, len);
    return {shards.begin() + data, shards.end()};
}
bool kcptun_rs_reconstruct(int data, int parity, std::vector<std::string>& shards, const std::vector<bool>& present) {
    std::size_t len = 0;
    for (std::size_t i = 0; i < shards.size(); ++i)
        if (present[i]) len = shards[i].size();
    return ReedSolomon(data, parity).reconstruct(shards, present, len);
}
}  // namespace detail

StreamPtr kcptun_dial(const KcptunOptions& o, const std::string& server, std::uint16_t port, const Opts& dial,
                      Deadline dl) {
    Settings s;
    s.key = o.key.empty() ? "it's a secrect" : o.key;
    s.crypt = o.crypt.empty() ? "aes" : o.crypt;
    s.mtu = o.mtu ? o.mtu : 1350;
    s.sndwnd = o.sndwnd ? o.sndwnd : 128;
    s.rcvwnd = o.rcvwnd ? o.rcvwnd : 512;
    s.datashard = o.datashard ? o.datashard : 10;
    s.parityshard = o.parityshard ? o.parityshard : 3;
    s.dscp = o.dscp;
    s.sockbuf = o.sockbuf ? o.sockbuf : 4194304;
    s.ratelimit = o.ratelimit;
    s.acknodelay = o.acknodelay;
    s.nodelay = o.nodelay;
    s.interval = o.interval ? o.interval : 50;
    s.resend = o.resend;
    s.nc = o.nc;
    const std::string mode = o.mode.empty() ? "fast" : o.mode;
    // kcptun's FillDefaults: the named modes set these four.
    if (mode == "normal") s.nodelay = 0, s.interval = 40, s.resend = 2, s.nc = 1;
    else if (mode == "fast") s.nodelay = 0, s.interval = 30, s.resend = 2, s.nc = 1;
    else if (mode == "fast2") s.nodelay = 1, s.interval = 20, s.resend = 2, s.nc = 1;
    else if (mode == "fast3") s.nodelay = 1, s.interval = 10, s.resend = 2, s.nc = 1;
    const int smuxver = std::min(o.smuxver ? o.smuxver : 1, 2);
    const int framesize = o.framesize ? o.framesize : 8192;
    const int streambuf = o.streambuf ? o.streambuf : 2097152;
    const int keepalive = o.keepalive ? o.keepalive : 10;
    if (framesize <= 0 || framesize > 65535) kfail("max frame size must not be larger than 65535");
    if (streambuf <= 0) kfail("max stream buffer must be positive");

    auto session = std::make_unique<Session>(s, server, port, dial.str("interface-name"), dl);
    StreamPtr st = std::make_unique<KcpStream>(std::move(session), server + ":" + std::to_string(port));
    if (!o.nocomp) st = std::make_unique<SnappyStream>(std::move(st));
    st = std::make_unique<KeepaliveStream>(std::move(st), smuxver, keepalive);
    SmuxOptions so;
    so.max_frame = static_cast<std::size_t>(framesize);
    so.window = static_cast<std::uint32_t>(streambuf);
    return smux_client(std::move(st), smuxver, dl, so);
}

}  // namespace ms::proxy
