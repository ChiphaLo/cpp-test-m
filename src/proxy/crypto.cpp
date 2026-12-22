#include "proxy/crypto.hpp"

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>

#include <zlib.h>

#include <algorithm>
#include <cstring>
#include <stdexcept>

#include "blake3.h"

namespace ms::proxy::crypto {

namespace {

const unsigned char* u8(std::string_view s) { return reinterpret_cast<const unsigned char*>(s.data()); }
unsigned char* u8(Bytes& s) { return reinterpret_cast<unsigned char*>(s.data()); }

std::uint32_t load32(const unsigned char* p) {
    return std::uint32_t(p[0]) | (std::uint32_t(p[1]) << 8) | (std::uint32_t(p[2]) << 16) | (std::uint32_t(p[3]) << 24);
}
void store32(unsigned char* p, std::uint32_t v) {
    p[0] = static_cast<unsigned char>(v);
    p[1] = static_cast<unsigned char>(v >> 8);
    p[2] = static_cast<unsigned char>(v >> 16);
    p[3] = static_cast<unsigned char>(v >> 24);
}
std::uint32_t rotl(std::uint32_t v, int c) { return (v << c) | (v >> (32 - c)); }

Bytes digest(const EVP_MD* md, std::string_view data) {
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int n = 0;
    if (EVP_Digest(data.data(), data.size(), out, &n, md, nullptr) != 1) throw std::runtime_error("digest failed");
    return Bytes(reinterpret_cast<char*>(out), n);
}

// ------------------------------------------------------------- ChaCha core

void chacha_block(const std::uint32_t in[16], unsigned char out[64], int rounds) {
    std::uint32_t x[16];
    std::memcpy(x, in, sizeof x);
#define QR(a, b, c, d)                \
    x[a] += x[b]; x[d] = rotl(x[d] ^ x[a], 16); \
    x[c] += x[d]; x[b] = rotl(x[b] ^ x[c], 12); \
    x[a] += x[b]; x[d] = rotl(x[d] ^ x[a], 8);  \
    x[c] += x[d]; x[b] = rotl(x[b] ^ x[c], 7);
    for (int i = 0; i < rounds; i += 2) {
        QR(0, 4, 8, 12) QR(1, 5, 9, 13) QR(2, 6, 10, 14) QR(3, 7, 11, 15)
        QR(0, 5, 10, 15) QR(1, 6, 11, 12) QR(2, 7, 8, 13) QR(3, 4, 9, 14)
    }
#undef QR
    for (int i = 0; i < 16; ++i) store32(out + 4 * i, x[i] + in[i]);
}

void chacha_init(std::uint32_t s[16], const unsigned char key[32]) {
    s[0] = 0x61707865;
    s[1] = 0x3320646e;
    s[2] = 0x79622d32;
    s[3] = 0x6b206574;
    for (int i = 0; i < 8; ++i) s[4 + i] = load32(key + 4 * i);
}

// ChaCha keystream. Variants: 12-byte nonce (32-bit counter), 8-byte nonce
// (64-bit counter) and 24-byte XChaCha (HChaCha subkey + 8-byte nonce).
class ChaCha final : public StreamCipher {
public:
    ChaCha(std::string_view key, std::string_view nonce, int rounds, std::uint64_t counter = 0) : rounds_(rounds) {
        unsigned char k[32];
        std::memcpy(k, key.data(), 32);
        std::string_view n = nonce;
        unsigned char sub[32];
        if (nonce.size() == 24) {
            hchacha_rounds(k, u8(nonce), sub, 20);  // XChaCha/r always derives with HChaCha20
            std::memcpy(k, sub, 32);
            n = nonce.substr(16);
        }
        chacha_init(s_, k);
        if (n.size() == 12) {
            ietf_ = true;
            s_[12] = static_cast<std::uint32_t>(counter);
            s_[13] = load32(u8(n));
            s_[14] = load32(u8(n) + 4);
            s_[15] = load32(u8(n) + 8);
        } else {
            s_[12] = static_cast<std::uint32_t>(counter);
            s_[13] = static_cast<std::uint32_t>(counter >> 32);
            s_[14] = load32(u8(n));
            s_[15] = load32(u8(n) + 4);
        }
    }
    void process(char* data, std::size_t n) override {
        for (std::size_t i = 0; i < n; ++i) {
            if (pos_ == 64) refill();
            data[i] ^= static_cast<char>(ks_[pos_++]);
        }
    }
    static void hchacha_rounds(const unsigned char key[32], const unsigned char nonce[16], unsigned char out[32], int rounds) {
        std::uint32_t x[16];
        chacha_init(x, key);
        for (int i = 0; i < 4; ++i) x[12 + i] = load32(nonce + 4 * i);
#define QR(a, b, c, d)                \
    x[a] += x[b]; x[d] = rotl(x[d] ^ x[a], 16); \
    x[c] += x[d]; x[b] = rotl(x[b] ^ x[c], 12); \
    x[a] += x[b]; x[d] = rotl(x[d] ^ x[a], 8);  \
    x[c] += x[d]; x[b] = rotl(x[b] ^ x[c], 7);
        for (int i = 0; i < rounds; i += 2) {
            QR(0, 4, 8, 12) QR(1, 5, 9, 13) QR(2, 6, 10, 14) QR(3, 7, 11, 15)
            QR(0, 5, 10, 15) QR(1, 6, 11, 12) QR(2, 7, 8, 13) QR(3, 4, 9, 14)
        }
#undef QR
        for (int i = 0; i < 4; ++i) store32(out + 4 * i, x[i]);
        for (int i = 0; i < 4; ++i) store32(out + 16 + 4 * i, x[12 + i]);
    }
    // First 32 bytes of block 0 (the Poly1305 key in RFC 8439 AEADs).
    void block0(unsigned char out[64]) {
        chacha_block(s_, out, rounds_);
    }
    void set_counter(std::uint64_t c) {
        s_[12] = static_cast<std::uint32_t>(c);
        if (!ietf_) s_[13] = static_cast<std::uint32_t>(c >> 32);
        pos_ = 64;
    }

private:
    void refill() {
        chacha_block(s_, ks_, rounds_);
        if (++s_[12] == 0 && !ietf_) ++s_[13];
        pos_ = 0;
    }
    std::uint32_t s_[16];
    unsigned char ks_[64];
    std::size_t pos_ = 64;
    int rounds_;
    bool ietf_ = false;
};

// ---------------------------------------------------------------- Salsa20
class Salsa20 final : public StreamCipher {
public:
    Salsa20(std::string_view key, std::string_view nonce) {
        const unsigned char* k = u8(key);
        s_[0] = 0x61707865;
        s_[5] = 0x3320646e;
        s_[10] = 0x79622d32;
        s_[15] = 0x6b206574;
        for (int i = 0; i < 4; ++i) s_[1 + i] = load32(k + 4 * i);
        for (int i = 0; i < 4; ++i) s_[11 + i] = load32(k + 16 + 4 * i);
        s_[6] = load32(u8(nonce));
        s_[7] = load32(u8(nonce) + 4);
        s_[8] = 0;
        s_[9] = 0;
    }
    void process(char* data, std::size_t n) override {
        for (std::size_t i = 0; i < n; ++i) {
            if (pos_ == 64) refill();
            data[i] ^= static_cast<char>(ks_[pos_++]);
        }
    }

private:
    void refill() {
        std::uint32_t x[16];
        std::memcpy(x, s_, sizeof x);
        for (int i = 0; i < 20; i += 2) {
            x[4] ^= rotl(x[0] + x[12], 7);  x[8] ^= rotl(x[4] + x[0], 9);
            x[12] ^= rotl(x[8] + x[4], 13); x[0] ^= rotl(x[12] + x[8], 18);
            x[9] ^= rotl(x[5] + x[1], 7);   x[13] ^= rotl(x[9] + x[5], 9);
            x[1] ^= rotl(x[13] + x[9], 13); x[5] ^= rotl(x[1] + x[13], 18);
            x[14] ^= rotl(x[10] + x[6], 7); x[2] ^= rotl(x[14] + x[10], 9);
            x[6] ^= rotl(x[2] + x[14], 13); x[10] ^= rotl(x[6] + x[2], 18);
            x[3] ^= rotl(x[15] + x[11], 7); x[7] ^= rotl(x[3] + x[15], 9);
            x[11] ^= rotl(x[7] + x[3], 13); x[15] ^= rotl(x[11] + x[7], 18);
            x[1] ^= rotl(x[0] + x[3], 7);   x[2] ^= rotl(x[1] + x[0], 9);
            x[3] ^= rotl(x[2] + x[1], 13);  x[0] ^= rotl(x[3] + x[2], 18);
            x[6] ^= rotl(x[5] + x[4], 7);   x[7] ^= rotl(x[6] + x[5], 9);
            x[4] ^= rotl(x[7] + x[6], 13);  x[5] ^= rotl(x[4] + x[7], 18);
            x[11] ^= rotl(x[10] + x[9], 7); x[8] ^= rotl(x[11] + x[10], 9);
            x[9] ^= rotl(x[8] + x[11], 13); x[10] ^= rotl(x[9] + x[8], 18);
            x[12] ^= rotl(x[15] + x[14], 7); x[13] ^= rotl(x[12] + x[15], 9);
            x[14] ^= rotl(x[13] + x[12], 13); x[15] ^= rotl(x[14] + x[13], 18);
        }
        for (int i = 0; i < 16; ++i) store32(ks_ + 4 * i, x[i] + s_[i]);
        if (++s_[8] == 0) ++s_[9];
        pos_ = 0;
    }
    std::uint32_t s_[16];
    unsigned char ks_[64];
    std::size_t pos_ = 64;
};

// -------------------------------------------------------------------- RC4
class Rc4 final : public StreamCipher {
public:
    explicit Rc4(std::string_view key) {
        for (int k = 0; k < 256; ++k) s_[k] = static_cast<unsigned char>(k);
        unsigned char j = 0;
        for (int k = 0; k < 256; ++k) {
            j = static_cast<unsigned char>(j + s_[k] + static_cast<unsigned char>(key[k % key.size()]));
            std::swap(s_[k], s_[j]);
        }
    }
    void process(char* data, std::size_t n) override {
        for (std::size_t k = 0; k < n; ++k) {
            i_ = static_cast<unsigned char>(i_ + 1);
            j_ = static_cast<unsigned char>(j_ + s_[i_]);
            std::swap(s_[i_], s_[j_]);
            data[k] ^= static_cast<char>(s_[static_cast<unsigned char>(s_[i_] + s_[j_])]);
        }
    }

private:
    unsigned char s_[256];
    unsigned char i_ = 0, j_ = 0;
};

// ---------------------------------------------------------- EVP streaming
class EvpStream final : public StreamCipher {
public:
    EvpStream(EVP_CIPHER* c, std::string_view key, std::string_view iv, bool enc) {
        ctx_ = EVP_CIPHER_CTX_new();
        if (EVP_CipherInit_ex2(ctx_, c, u8(key), iv.empty() ? nullptr : u8(iv), enc ? 1 : 0, nullptr) != 1) {
            EVP_CIPHER_CTX_free(ctx_);
            EVP_CIPHER_free(c);
            throw std::runtime_error("cipher init failed");
        }
        EVP_CIPHER_CTX_set_padding(ctx_, 0);
        EVP_CIPHER_free(c);
    }
    ~EvpStream() override { EVP_CIPHER_CTX_free(ctx_); }
    void process(char* data, std::size_t n) override {
        int out = 0;
        std::size_t done = 0;
        while (done < n) {
            const int chunk = static_cast<int>(std::min<std::size_t>(n - done, 1 << 30));
            EVP_CipherUpdate(ctx_, reinterpret_cast<unsigned char*>(data + done), &out,
                             reinterpret_cast<unsigned char*>(data + done), chunk);
            done += static_cast<std::size_t>(chunk);
        }
    }

private:
    EVP_CIPHER_CTX* ctx_;
};

const char* evp_stream_name(std::string_view name) {
    static const std::pair<const char*, const char*> map[] = {
        {"aes-128-ctr", "AES-128-CTR"},   {"aes-192-ctr", "AES-192-CTR"},   {"aes-256-ctr", "AES-256-CTR"},
        {"aes-128-cfb", "AES-128-CFB"},   {"aes-192-cfb", "AES-192-CFB"},   {"aes-256-cfb", "AES-256-CFB"},
        {"aes-128-cfb8", "AES-128-CFB8"}, {"aes-192-cfb8", "AES-192-CFB8"}, {"aes-256-cfb8", "AES-256-CFB8"},
        {"aes-128-ofb", "AES-128-OFB"},   {"aes-192-ofb", "AES-192-OFB"},   {"aes-256-ofb", "AES-256-OFB"},
        {"camellia-128-cfb", "CAMELLIA-128-CFB"}, {"camellia-192-cfb", "CAMELLIA-192-CFB"},
        {"camellia-256-cfb", "CAMELLIA-256-CFB"}, {"bf-cfb", "BF-CFB"}, {"cast5-cfb", "CAST5-CFB"},
        {"des-cfb", "DES-CFB"}, {"idea-cfb", "IDEA-CFB"}, {"rc2-cfb", "RC2-CFB"}, {"seed-cfb", "SEED-CFB"},
    };
    for (const auto& [k, v] : map)
        if (name == k) return v;
    return nullptr;
}

// --------------------------------------------------------------- Poly1305
class Poly1305 {
public:
    explicit Poly1305(const unsigned char key[32]) {
        r_[0] = (load32(key + 0)) & 0x3ffffff;
        r_[1] = (load32(key + 3) >> 2) & 0x3ffff03;
        r_[2] = (load32(key + 6) >> 4) & 0x3ffc0ff;
        r_[3] = (load32(key + 9) >> 6) & 0x3f03fff;
        r_[4] = (load32(key + 12) >> 8) & 0x00fffff;
        for (int i = 0; i < 4; ++i) pad_[i] = load32(key + 16 + 4 * i);
    }
    void update(const unsigned char* m, std::size_t n) {
        if (left_) {
            std::size_t want = std::min<std::size_t>(16 - left_, n);
            std::memcpy(buf_ + left_, m, want);
            left_ += want;
            m += want;
            n -= want;
            if (left_ < 16) return;
            blocks(buf_, 16, false);
            left_ = 0;
        }
        if (n >= 16) {
            std::size_t full = n & ~std::size_t(15);
            blocks(m, full, false);
            m += full;
            n -= full;
        }
        if (n) {
            std::memcpy(buf_, m, n);
            left_ = n;
        }
    }
    void pad16() {
        if (left_) {
            std::memset(buf_ + left_, 0, 16 - left_);
            blocks(buf_, 16, false);
            left_ = 0;
        }
    }
    void finish(unsigned char mac[16]) {
        if (left_) {
            buf_[left_] = 1;
            for (std::size_t i = left_ + 1; i < 16; ++i) buf_[i] = 0;
            blocks(buf_, 16, true);
        }
        std::uint32_t h0 = h_[0], h1 = h_[1], h2 = h_[2], h3 = h_[3], h4 = h_[4], c;
        c = h1 >> 26; h1 &= 0x3ffffff; h2 += c;
        c = h2 >> 26; h2 &= 0x3ffffff; h3 += c;
        c = h3 >> 26; h3 &= 0x3ffffff; h4 += c;
        c = h4 >> 26; h4 &= 0x3ffffff; h0 += c * 5;
        c = h0 >> 26; h0 &= 0x3ffffff; h1 += c;
        std::uint32_t g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3ffffff;
        std::uint32_t g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffff;
        std::uint32_t g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffff;
        std::uint32_t g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffff;
        std::uint32_t g4 = h4 + c - (1u << 26);
        std::uint32_t mask = (g4 >> 31) - 1;
        g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
        mask = ~mask;
        h0 = (h0 & mask) | g0; h1 = (h1 & mask) | g1; h2 = (h2 & mask) | g2;
        h3 = (h3 & mask) | g3; h4 = (h4 & mask) | g4;
        h0 = (h0 | (h1 << 26)) & 0xffffffff;
        h1 = ((h1 >> 6) | (h2 << 20)) & 0xffffffff;
        h2 = ((h2 >> 12) | (h3 << 14)) & 0xffffffff;
        h3 = ((h3 >> 18) | (h4 << 8)) & 0xffffffff;
        std::uint64_t f;
        f = std::uint64_t(h0) + pad_[0]; h0 = static_cast<std::uint32_t>(f);
        f = std::uint64_t(h1) + pad_[1] + (f >> 32); h1 = static_cast<std::uint32_t>(f);
        f = std::uint64_t(h2) + pad_[2] + (f >> 32); h2 = static_cast<std::uint32_t>(f);
        f = std::uint64_t(h3) + pad_[3] + (f >> 32); h3 = static_cast<std::uint32_t>(f);
        store32(mac + 0, h0); store32(mac + 4, h1); store32(mac + 8, h2); store32(mac + 12, h3);
    }

private:
    void blocks(const unsigned char* m, std::size_t n, bool final_block) {
        const std::uint32_t hibit = final_block ? 0 : (1u << 24);
        const std::uint32_t r0 = r_[0], r1 = r_[1], r2 = r_[2], r3 = r_[3], r4 = r_[4];
        const std::uint32_t s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
        std::uint32_t h0 = h_[0], h1 = h_[1], h2 = h_[2], h3 = h_[3], h4 = h_[4];
        while (n >= 16) {
            h0 += (load32(m + 0)) & 0x3ffffff;
            h1 += (load32(m + 3) >> 2) & 0x3ffffff;
            h2 += (load32(m + 6) >> 4) & 0x3ffffff;
            h3 += (load32(m + 9) >> 6) & 0x3ffffff;
            h4 += (load32(m + 12) >> 8) | hibit;
            std::uint64_t d0 = std::uint64_t(h0) * r0 + std::uint64_t(h1) * s4 + std::uint64_t(h2) * s3 + std::uint64_t(h3) * s2 + std::uint64_t(h4) * s1;
            std::uint64_t d1 = std::uint64_t(h0) * r1 + std::uint64_t(h1) * r0 + std::uint64_t(h2) * s4 + std::uint64_t(h3) * s3 + std::uint64_t(h4) * s2;
            std::uint64_t d2 = std::uint64_t(h0) * r2 + std::uint64_t(h1) * r1 + std::uint64_t(h2) * r0 + std::uint64_t(h3) * s4 + std::uint64_t(h4) * s3;
            std::uint64_t d3 = std::uint64_t(h0) * r3 + std::uint64_t(h1) * r2 + std::uint64_t(h2) * r1 + std::uint64_t(h3) * r0 + std::uint64_t(h4) * s4;
            std::uint64_t d4 = std::uint64_t(h0) * r4 + std::uint64_t(h1) * r3 + std::uint64_t(h2) * r2 + std::uint64_t(h3) * r1 + std::uint64_t(h4) * r0;
            std::uint32_t c = static_cast<std::uint32_t>(d0 >> 26); h0 = static_cast<std::uint32_t>(d0) & 0x3ffffff;
            d1 += c; c = static_cast<std::uint32_t>(d1 >> 26); h1 = static_cast<std::uint32_t>(d1) & 0x3ffffff;
            d2 += c; c = static_cast<std::uint32_t>(d2 >> 26); h2 = static_cast<std::uint32_t>(d2) & 0x3ffffff;
            d3 += c; c = static_cast<std::uint32_t>(d3 >> 26); h3 = static_cast<std::uint32_t>(d3) & 0x3ffffff;
            d4 += c; c = static_cast<std::uint32_t>(d4 >> 26); h4 = static_cast<std::uint32_t>(d4) & 0x3ffffff;
            h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffff;
            h1 += c;
            m += 16;
            n -= 16;
        }
        h_[0] = h0; h_[1] = h1; h_[2] = h2; h_[3] = h3; h_[4] = h4;
    }
    std::uint32_t r_[5];
    std::uint32_t h_[5] = {0, 0, 0, 0, 0};
    std::uint32_t pad_[4];
    unsigned char buf_[16];
    std::size_t left_ = 0;
};

bool ct_equal(const unsigned char* a, const unsigned char* b, std::size_t n) {
    unsigned char d = 0;
    for (std::size_t i = 0; i < n; ++i) d |= a[i] ^ b[i];
    return d == 0;
}

// RFC 8439 construction over our own ChaCha (8/20 rounds, IETF or X nonce).
class ChaChaPolyGeneric final : public Aead {
public:
    ChaChaPolyGeneric(std::string_view key, int rounds, bool x) : key_(key), rounds_(rounds), x_(x) {}
    std::size_t nonce_size() const override { return x_ ? 24 : 12; }
    Bytes seal(std::string_view nonce, std::string_view pt, std::string_view aad) const override {
        ChaCha c(key_, nonce, rounds_, 0);
        unsigned char b0[64];
        c.block0(b0);
        c.set_counter(1);
        Bytes out(pt);
        c.process(out.data(), out.size());
        unsigned char tag[16];
        mac(b0, aad, out, tag);
        out.append(reinterpret_cast<char*>(tag), 16);
        return out;
    }
    bool open(std::string_view nonce, std::string_view ct, Bytes& pt, std::string_view aad) const override {
        if (ct.size() < 16) return false;
        ChaCha c(key_, nonce, rounds_, 0);
        unsigned char b0[64];
        c.block0(b0);
        std::string_view body = ct.substr(0, ct.size() - 16);
        unsigned char tag[16];
        mac(b0, aad, body, tag);
        if (!ct_equal(tag, u8(ct) + body.size(), 16)) return false;
        c.set_counter(1);
        pt.assign(body);
        c.process(pt.data(), pt.size());
        return true;
    }

private:
    static void mac(const unsigned char* b0, std::string_view aad, std::string_view ct, unsigned char tag[16]) {
        Poly1305 p(b0);
        p.update(u8(aad), aad.size());
        p.pad16();
        p.update(u8(ct), ct.size());
        p.pad16();
        unsigned char lens[16];
        std::uint64_t a = aad.size(), c = ct.size();
        for (int i = 0; i < 8; ++i) lens[i] = static_cast<unsigned char>(a >> (8 * i));
        for (int i = 0; i < 8; ++i) lens[8 + i] = static_cast<unsigned char>(c >> (8 * i));
        p.update(lens, 16);
        p.finish(tag);
    }
    Bytes key_;
    int rounds_;
    bool x_;
};

class EvpAead final : public Aead {
public:
    EvpAead(const char* name, std::string_view key, bool ccm, bool records = false) : key_(key), ccm_(ccm) {
        if (records) {
            record_.reset(EVP_CIPHER_CTX_new());
            if (!record_) throw std::bad_alloc();
        }
        cipher_ = EVP_CIPHER_fetch(nullptr, name, nullptr);
        if (!cipher_) throw std::runtime_error(std::string("cipher unavailable: ") + name);
    }
    ~EvpAead() override { record_.reset(); EVP_CIPHER_free(cipher_); }
    void seal_to(char* out, std::string_view nonce, std::string_view pt) const override {
        auto* dst = reinterpret_cast<unsigned char*>(out);
        if (!run(true, nonce, pt, {}, dst, dst + pt.size())) throw std::runtime_error("aead seal failed");
    }
    std::size_t nonce_size() const override { return 12; }
    Bytes seal(std::string_view nonce, std::string_view pt, std::string_view aad) const override {
        Bytes out(pt.size() + 16, '\0');
        if (!run(true, nonce, pt, aad, u8(out), u8(out) + pt.size())) throw std::runtime_error("aead seal failed");
        return out;
    }
    bool open(std::string_view nonce, std::string_view ct, Bytes& pt, std::string_view aad) const override {
        if (ct.size() < 16) return false;
        const std::size_t n = ct.size() - 16;
        pt.assign(n, '\0');
        unsigned char tag[16];
        std::memcpy(tag, ct.data() + n, 16);
        if (run(false, nonce, ct.substr(0, n), aad, u8(pt), tag)) return true;
        pt.clear();
        return false;
    }
    bool open_to(char* out, std::string_view nonce, std::string_view ct) const override {
        if (ct.size() < 16) return false;
        const std::size_t n = ct.size() - 16;
        unsigned char tag[16];
        std::memcpy(tag, ct.data() + n, 16);
        if (run(false, nonce, ct.substr(0, n), {}, reinterpret_cast<unsigned char*>(out), tag)) return true;
        OPENSSL_cleanse(out, n);
        return false;
    }

private:
    bool run(bool enc, std::string_view nonce, std::string_view in, std::string_view aad, unsigned char* out,
             unsigned char* tag) const {
        // Only the private per-direction Shadowsocks record objects reuse
        // provider state. Every record supplies a fresh nonce and verifies
        // its own tag. The shared/stateless API and CCM retain fresh contexts.
        EVP_CIPHER_CTX* ctx = record_ ? record_.get() : EVP_CIPHER_CTX_new();
        if (!ctx) throw std::bad_alloc();
        bool ok = false;
        int len = 0;
        do {
            if (record_) {
                if (nonce.size() != nonce_size()) break;
                const bool init = !ready_ || encrypting_ != enc;
                if (EVP_CipherInit_ex(ctx, init ? cipher_ : nullptr, nullptr, init ? u8(key_) : nullptr,
                                      u8(nonce), enc) != 1) break;
                if (!enc && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, tag) != 1) break;
            } else {
                if (EVP_CipherInit_ex(ctx, cipher_, nullptr, nullptr, nullptr, enc) != 1) break;
                if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, static_cast<int>(nonce.size()), nullptr) != 1) break;
                if (ccm_ && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, enc ? nullptr : tag) != 1) break;
                if (!ccm_ && !enc && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, tag) != 1) break;
                if (EVP_CipherInit_ex(ctx, nullptr, nullptr, u8(key_), u8(nonce), enc) != 1) break;
                if (ccm_ && EVP_CipherUpdate(ctx, nullptr, &len, nullptr, static_cast<int>(in.size())) != 1) break;
            }
            if (!aad.empty() && EVP_CipherUpdate(ctx, nullptr, &len, u8(aad), static_cast<int>(aad.size())) != 1) break;
            if (EVP_CipherUpdate(ctx, out, &len, u8(in), static_cast<int>(in.size())) != 1) break;
            if (!ccm_) {
                int fl = 0;
                if (EVP_CipherFinal_ex(ctx, out + len, &fl) != 1) break;
            }
            if (enc && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag) != 1) break;
            ok = true;
        } while (false);
        if (record_) {
            ready_ = ok;
            encrypting_ = enc;
            if (!ok) EVP_CIPHER_CTX_reset(ctx);
        } else {
            EVP_CIPHER_CTX_free(ctx);
        }
        return ok;
    }
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> record_{nullptr, EVP_CIPHER_CTX_free};
    mutable bool ready_ = false, encrypting_ = false;
    Bytes key_;
    bool ccm_;
    EVP_CIPHER* cipher_ = nullptr;
};

// ------------------------------------------------------------ AES-GCM-SIV
// RFC 8452. POLYVAL is computed with a straightforward bitwise GF(2^128)
// multiply; it only runs on the rare gcm-siv Shadowsocks methods.
class AesGcmSiv final : public Aead {
public:
    explicit AesGcmSiv(std::string_view key) : key_(key) {}
    std::size_t nonce_size() const override { return 12; }
    Bytes seal(std::string_view nonce, std::string_view pt, std::string_view aad) const override {
        Bytes auth_key, enc_key;
        derive(nonce, auth_key, enc_key);
        unsigned char s[16];
        polyval(auth_key, aad, pt, s);
        for (int i = 0; i < 12; ++i) s[i] ^= static_cast<unsigned char>(nonce[i]);
        s[15] &= 0x7f;
        Bytes tag = aes_ecb_encrypt(enc_key, std::string_view(reinterpret_cast<char*>(s), 16));
        Bytes out = ctr(enc_key, tag, pt);
        return out + tag;
    }
    bool open(std::string_view nonce, std::string_view ct, Bytes& pt, std::string_view aad) const override {
        if (ct.size() < 16) return false;
        Bytes auth_key, enc_key;
        derive(nonce, auth_key, enc_key);
        std::string_view tag = ct.substr(ct.size() - 16);
        Bytes plain = ctr(enc_key, Bytes(tag), ct.substr(0, ct.size() - 16));
        unsigned char s[16];
        polyval(auth_key, aad, plain, s);
        for (int i = 0; i < 12; ++i) s[i] ^= static_cast<unsigned char>(nonce[i]);
        s[15] &= 0x7f;
        Bytes expect = aes_ecb_encrypt(enc_key, std::string_view(reinterpret_cast<char*>(s), 16));
        if (!ct_equal(u8(expect), u8(tag), 16)) return false;
        pt = std::move(plain);
        return true;
    }

private:
    void derive(std::string_view nonce, Bytes& auth_key, Bytes& enc_key) const {
        auto blk = [&](std::uint32_t i) {
            unsigned char b[16] = {};
            store32(b, i);
            std::memcpy(b + 4, nonce.data(), 12);
            return aes_ecb_encrypt(key_, std::string_view(reinterpret_cast<char*>(b), 16)).substr(0, 8);
        };
        auth_key = blk(0) + blk(1);
        enc_key = blk(2) + blk(3);
        if (key_.size() == 32) enc_key += blk(4) + blk(5);
    }
    static Bytes ctr(const Bytes& key, Bytes ctr_block, std::string_view in) {
        ctr_block[15] = static_cast<char>(static_cast<unsigned char>(ctr_block[15]) | 0x80);
        Bytes out(in);
        for (std::size_t off = 0; off < out.size(); off += 16) {
            Bytes ks = aes_ecb_encrypt(key, ctr_block);
            for (std::size_t i = 0; i < 16 && off + i < out.size(); ++i) out[off + i] ^= ks[i];
            std::uint32_t c = load32(u8(ctr_block)) + 1;
            store32(reinterpret_cast<unsigned char*>(ctr_block.data()), c);
        }
        return out;
    }
    // GF(2^128) multiplication in POLYVAL's field (little-endian bit order),
    // dot(a, b) = a * b * x^-128.
    static void gf_mul(const unsigned char a[16], const unsigned char b[16], unsigned char out[16]) {
        // Convert POLYVAL to GHASH by byte-reversal and use the GHASH multiply
        // with the mulX adjustment: POLYVAL(H, X) = rev(GHASH(mulX_GHASH(rev(H)), rev(X))).
        unsigned char z[16] = {}, v[16];
        std::memcpy(v, b, 16);
        for (int i = 0; i < 128; ++i) {
            if (a[i / 8] & (0x80 >> (i % 8))) for (int k = 0; k < 16; ++k) z[k] ^= v[k];
            const bool lsb = v[15] & 1;
            for (int k = 15; k > 0; --k) v[k] = static_cast<unsigned char>((v[k] >> 1) | (v[k - 1] << 7));
            v[0] >>= 1;
            if (lsb) v[0] ^= 0xe1;
        }
        std::memcpy(out, z, 16);
    }
    static void polyval(const Bytes& key, std::string_view aad, std::string_view pt, unsigned char out[16]) {
        unsigned char h[16];
        for (int i = 0; i < 16; ++i) h[i] = static_cast<unsigned char>(key[15 - i]);
        // mulX_GHASH
        const bool lsb = h[15] & 1;
        for (int k = 15; k > 0; --k) h[k] = static_cast<unsigned char>((h[k] >> 1) | (h[k - 1] << 7));
        h[0] >>= 1;
        if (lsb) h[0] ^= 0xe1;
        unsigned char y[16] = {};
        auto absorb = [&](std::string_view d) {
            for (std::size_t off = 0; off < d.size(); off += 16) {
                unsigned char blk[16] = {};
                std::memcpy(blk, d.data() + off, std::min<std::size_t>(16, d.size() - off));
                for (int i = 0; i < 16; ++i) y[i] ^= blk[15 - i];
                gf_mul(y, h, y);
            }
        };
        absorb(aad);
        absorb(pt);
        unsigned char lens[16];
        std::uint64_t a = std::uint64_t(aad.size()) * 8, c = std::uint64_t(pt.size()) * 8;
        for (int i = 0; i < 8; ++i) lens[i] = static_cast<unsigned char>(a >> (8 * i));
        for (int i = 0; i < 8; ++i) lens[8 + i] = static_cast<unsigned char>(c >> (8 * i));
        for (int i = 0; i < 16; ++i) y[i] ^= lens[15 - i];
        gf_mul(y, h, y);
        for (int i = 0; i < 16; ++i) out[i] = y[15 - i];
    }
    Bytes key_;
};

Bytes evp_simple(const char* name, bool enc, std::string_view key, std::string_view iv, std::string_view data,
                 bool padding) {
    EVP_CIPHER* c = EVP_CIPHER_fetch(nullptr, name, nullptr);
    if (!c) throw std::runtime_error(std::string("cipher unavailable: ") + name);
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    Bytes out(data.size() + 32, '\0');
    int n1 = 0, n2 = 0;
    bool ok = EVP_CipherInit_ex2(ctx, c, u8(key), iv.empty() ? nullptr : u8(iv), enc ? 1 : 0, nullptr) == 1;
    if (ok) EVP_CIPHER_CTX_set_padding(ctx, padding ? 1 : 0);
    ok = ok && EVP_CipherUpdate(ctx, u8(out), &n1, u8(data), static_cast<int>(data.size())) == 1;
    ok = ok && EVP_CipherFinal_ex(ctx, u8(out) + n1, &n2) == 1;
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(c);
    if (!ok) throw std::runtime_error(std::string("cipher failed: ") + name);
    out.resize(static_cast<std::size_t>(n1 + n2));
    return out;
}

const char* aes_name(std::size_t key_len, const char* mode) {
    static thread_local char buf[32];
    std::snprintf(buf, sizeof buf, "AES-%zu-%s", key_len * 8, mode);
    return buf;
}

EVP_PKEY* raw_key(int type, std::string_view k, bool priv) {
    return priv ? EVP_PKEY_new_raw_private_key(type, nullptr, u8(k), k.size())
                : EVP_PKEY_new_raw_public_key(type, nullptr, u8(k), k.size());
}

}  // namespace

// ================================================================ public

Bytes random_bytes(std::size_t n) {
    Bytes s(n, '\0');
    if (n && RAND_bytes(u8(s), static_cast<int>(n)) != 1) throw std::runtime_error("RAND_bytes failed");
    return s;
}

std::uint64_t random_u64() {
    std::uint64_t v = 0;
    RAND_bytes(reinterpret_cast<unsigned char*>(&v), sizeof v);
    return v;
}

Bytes md5(std::string_view d) { return digest(EVP_md5(), d); }
Bytes sha1(std::string_view d) { return digest(EVP_sha1(), d); }
Bytes sha224(std::string_view d) { return digest(EVP_sha224(), d); }
Bytes sha256(std::string_view d) { return digest(EVP_sha256(), d); }
Bytes sha512(std::string_view d) { return digest(EVP_sha512(), d); }
Bytes blake2s256(std::string_view d) { return digest(EVP_blake2s256(), d); }

Bytes hmac(const char* md, std::string_view key, std::string_view data) {
    const EVP_MD* m = EVP_get_digestbyname(md);
    if (!m) throw std::runtime_error(std::string("unknown digest ") + md);
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int n = 0;
    HMAC(m, key.data(), static_cast<int>(key.size()), u8(data), data.size(), out, &n);
    return Bytes(reinterpret_cast<char*>(out), n);
}

namespace {
Bytes hkdf_mode(int mode, const char* md, std::string_view key, std::string_view salt, std::string_view info,
                std::size_t len) {
    const EVP_MD* m = EVP_get_digestbyname(md);
    if (!m) throw std::runtime_error(std::string("unknown digest ") + md);
    if (mode == EVP_PKEY_HKDEF_MODE_EXTRACT_ONLY) len = static_cast<std::size_t>(EVP_MD_get_size(m));
    Bytes out(len, '\0');
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr);
    std::size_t outlen = len;
    bool ok = ctx && EVP_PKEY_derive_init(ctx) > 0 && EVP_PKEY_CTX_set_hkdf_mode(ctx, mode) > 0 &&
              EVP_PKEY_CTX_set_hkdf_md(ctx, m) > 0 &&
              EVP_PKEY_CTX_set1_hkdf_key(ctx, u8(key), static_cast<int>(key.size())) > 0;
    if (ok && mode != EVP_PKEY_HKDEF_MODE_EXPAND_ONLY)
        ok = EVP_PKEY_CTX_set1_hkdf_salt(ctx, u8(salt), static_cast<int>(salt.size())) > 0;
    if (ok && mode != EVP_PKEY_HKDEF_MODE_EXTRACT_ONLY)
        ok = EVP_PKEY_CTX_add1_hkdf_info(ctx, u8(info), static_cast<int>(info.size())) > 0;
    ok = ok && EVP_PKEY_derive(ctx, u8(out), &outlen) > 0;
    EVP_PKEY_CTX_free(ctx);
    if (!ok) throw std::runtime_error("hkdf failed");
    out.resize(outlen);
    return out;
}
}  // namespace

Bytes hkdf(const char* md, std::string_view key, std::string_view salt, std::string_view info, std::size_t len) {
    return hkdf_mode(EVP_PKEY_HKDEF_MODE_EXTRACT_AND_EXPAND, md, key, salt, info, len);
}
Bytes hkdf_expand(const char* md, std::string_view prk, std::string_view info, std::size_t len) {
    return hkdf_mode(EVP_PKEY_HKDEF_MODE_EXPAND_ONLY, md, prk, {}, info, len);
}
Bytes hkdf_extract(const char* md, std::string_view salt, std::string_view ikm) {
    if (salt.empty()) {
        const EVP_MD* m = EVP_get_digestbyname(md);
        Bytes zero(static_cast<std::size_t>(EVP_MD_get_size(m)), '\0');
        return hkdf_mode(EVP_PKEY_HKDEF_MODE_EXTRACT_ONLY, md, ikm, zero, {}, 0);
    }
    return hkdf_mode(EVP_PKEY_HKDEF_MODE_EXTRACT_ONLY, md, ikm, salt, {}, 0);
}

Bytes blake3_derive_key(std::string_view context, std::string_view material, std::size_t len) {
    blake3_hasher h;
    const std::string ctx(context);
    blake3_hasher_init_derive_key(&h, ctx.c_str());
    blake3_hasher_update(&h, material.data(), material.size());
    Bytes out(len, '\0');
    blake3_hasher_finalize(&h, u8(out), len);
    return out;
}

Bytes blake3_hash(std::string_view data, std::size_t len) {
    blake3_hasher h;
    blake3_hasher_init(&h);
    blake3_hasher_update(&h, data.data(), data.size());
    Bytes out(len, '\0');
    blake3_hasher_finalize(&h, u8(out), len);
    return out;
}

Bytes blake3_keyed(std::string_view key, std::string_view data, std::size_t len) {
    if (key.size() != BLAKE3_KEY_LEN) throw std::invalid_argument("blake3: key must be 32 bytes");
    blake3_hasher h;
    blake3_hasher_init_keyed(&h, reinterpret_cast<const std::uint8_t*>(key.data()));
    blake3_hasher_update(&h, data.data(), data.size());
    Bytes out(len, '\0');
    blake3_hasher_finalize(&h, reinterpret_cast<std::uint8_t*>(out.data()), len);
    return out;
}

std::uint32_t crc32(std::string_view d) {
    return static_cast<std::uint32_t>(::crc32(0L, u8(d), static_cast<uInt>(d.size())));
}

std::uint32_t fnv1a32(std::string_view d) {
    std::uint32_t h = 2166136261u;
    for (unsigned char c : d) {
        h ^= c;
        h *= 16777619u;
    }
    return h;
}

std::string hex(std::string_view d) {
    static const char* digits = "0123456789abcdef";
    std::string out;
    out.reserve(d.size() * 2);
    for (unsigned char c : d) {
        out.push_back(digits[c >> 4]);
        out.push_back(digits[c & 15]);
    }
    return out;
}

bool unhex(std::string_view t, Bytes& out) {
    if (t.size() % 2) return false;
    out.clear();
    auto v = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (std::size_t i = 0; i < t.size(); i += 2) {
        int a = v(t[i]), b = v(t[i + 1]);
        if (a < 0 || b < 0) return false;
        out.push_back(static_cast<char>(a * 16 + b));
    }
    return true;
}

Bytes evp_bytes_to_key(std::string_view password, std::size_t key_len) {
    Bytes out, prev;
    while (out.size() < key_len) {
        prev = md5(prev + Bytes(password));
        out += prev;
    }
    out.resize(key_len);
    return out;
}

std::size_t aead_key_size(std::string_view n) {
    if (n == "aes-128-gcm" || n == "aes-128-ccm" || n == "aes-128-gcm-siv") return 16;
    if (n == "aes-192-gcm" || n == "aes-192-ccm") return 24;
    if (n == "aes-256-gcm" || n == "aes-256-ccm" || n == "aes-256-gcm-siv" || n == "chacha20-poly1305" ||
        n == "xchacha20-poly1305" || n == "chacha8-poly1305" || n == "xchacha8-poly1305")
        return 32;
    return 0;
}

AeadPtr make_aead(std::string_view n, std::string_view key) {
    const std::size_t ks = aead_key_size(n);
    if (ks == 0 || key.size() != ks) return nullptr;
    if (n == "aes-128-gcm" || n == "aes-192-gcm" || n == "aes-256-gcm")
        return std::make_unique<EvpAead>(aes_name(ks, "GCM"), key, false);
    if (n == "aes-128-ccm" || n == "aes-192-ccm" || n == "aes-256-ccm")
        return std::make_unique<EvpAead>(aes_name(ks, "CCM"), key, true);
    if (n == "chacha20-poly1305") return std::make_unique<EvpAead>("ChaCha20-Poly1305", key, false);
    if (n == "xchacha20-poly1305") return std::make_unique<ChaChaPolyGeneric>(key, 20, true);
    if (n == "chacha8-poly1305") return std::make_unique<ChaChaPolyGeneric>(key, 8, false);
    if (n == "xchacha8-poly1305") return std::make_unique<ChaChaPolyGeneric>(key, 8, true);
    if (n == "aes-128-gcm-siv" || n == "aes-256-gcm-siv") return std::make_unique<AesGcmSiv>(key);
    return nullptr;
}

AeadPtr make_record_aead(std::string_view n, std::string_view key) {
    if (aead_key_size(n) != key.size()) return nullptr;
    if (n == "aes-128-gcm" || n == "aes-192-gcm" || n == "aes-256-gcm")
        return std::make_unique<EvpAead>(aes_name(key.size(), "GCM"), key, false, true);
    if (n == "chacha20-poly1305") return std::make_unique<EvpAead>("ChaCha20-Poly1305", key, false, true);
    return make_aead(n, key);
}

bool stream_cipher_sizes(std::string_view n, std::size_t& key_len, std::size_t& iv_len) {
    if (n == "rc4-md5") { key_len = 16; iv_len = 16; return true; }
    if (n == "rc4") { key_len = 16; iv_len = 0; return true; }
    if (n == "chacha20") { key_len = 32; iv_len = 8; return true; }
    if (n == "chacha20-ietf") { key_len = 32; iv_len = 12; return true; }
    if (n == "xchacha20") { key_len = 32; iv_len = 24; return true; }
    if (n == "salsa20") { key_len = 32; iv_len = 8; return true; }
    if (const char* evp = evp_stream_name(n)) {
        EVP_CIPHER* c = EVP_CIPHER_fetch(nullptr, evp, nullptr);
        if (!c) return false;
        key_len = static_cast<std::size_t>(EVP_CIPHER_get_key_length(c));
        iv_len = static_cast<std::size_t>(EVP_CIPHER_get_iv_length(c));
        EVP_CIPHER_free(c);
        return true;
    }
    return false;
}

StreamCipherPtr make_stream_cipher(std::string_view n, std::string_view key, std::string_view iv, bool encrypt) {
    if (n == "rc4-md5") return std::make_unique<Rc4>(md5(Bytes(key) + Bytes(iv)));
    if (n == "rc4") return std::make_unique<Rc4>(key);
    if (n == "chacha20" || n == "chacha20-ietf" || n == "xchacha20") return std::make_unique<ChaCha>(key, iv, 20);
    if (n == "salsa20") return std::make_unique<Salsa20>(key, iv);
    if (const char* evp = evp_stream_name(n)) {
        EVP_CIPHER* c = EVP_CIPHER_fetch(nullptr, evp, nullptr);
        if (!c) return nullptr;
        return std::make_unique<EvpStream>(c, key, iv, encrypt);
    }
    return nullptr;
}

void hchacha20(const unsigned char key[32], const unsigned char nonce[16], unsigned char out[32]) {
    ChaCha::hchacha_rounds(key, nonce, out, 20);
}

Bytes aes_ecb_encrypt(std::string_view key, std::string_view b) {
    return evp_simple(aes_name(key.size(), "ECB"), true, key, {}, b, false);
}
Bytes aes_ecb_decrypt(std::string_view key, std::string_view b) {
    return evp_simple(aes_name(key.size(), "ECB"), false, key, {}, b, false);
}
Bytes aes_cfb(bool enc, std::string_view key, std::string_view iv, std::string_view d) {
    return evp_simple(aes_name(key.size(), "CFB"), enc, key, iv, d, false);
}
Bytes aes_cbc(bool enc, std::string_view key, std::string_view iv, std::string_view d, bool padding) {
    return evp_simple(aes_name(key.size(), "CBC"), enc, key, iv, d, padding);
}
Bytes aes_ctr(std::string_view key, std::string_view iv, std::string_view d) {
    return evp_simple(aes_name(key.size(), "CTR"), true, key, iv, d, false);
}

KeyPair x25519_generate() {
    KeyPair kp;
    kp.priv = random_bytes(32);
    kp.pub = x25519_public(kp.priv);
    return kp;
}

Bytes x25519_public(std::string_view priv) {
    EVP_PKEY* k = raw_key(EVP_PKEY_X25519, priv, true);
    if (!k) throw std::runtime_error("bad x25519 key");
    Bytes pub(32, '\0');
    std::size_t n = 32;
    EVP_PKEY_get_raw_public_key(k, u8(pub), &n);
    EVP_PKEY_free(k);
    return pub;
}

Bytes x25519_shared(std::string_view priv, std::string_view peer) {
    if (priv.size() != 32 || peer.size() != 32) return {};
    EVP_PKEY* a = raw_key(EVP_PKEY_X25519, priv, true);
    EVP_PKEY* b = raw_key(EVP_PKEY_X25519, peer, false);
    Bytes out(32, '\0');
    std::size_t n = 32;
    EVP_PKEY_CTX* ctx = a ? EVP_PKEY_CTX_new(a, nullptr) : nullptr;
    bool ok = ctx && b && EVP_PKEY_derive_init(ctx) > 0 && EVP_PKEY_derive_set_peer(ctx, b) > 0 &&
              EVP_PKEY_derive(ctx, u8(out), &n) > 0;
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(a);
    EVP_PKEY_free(b);
    if (!ok) return {};
    return out;
}

bool ed25519_verify(std::string_view pub, std::string_view msg, std::string_view sig) {
    EVP_PKEY* k = raw_key(EVP_PKEY_ED25519, pub, false);
    if (!k) return false;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    bool ok = EVP_DigestVerifyInit(ctx, nullptr, nullptr, nullptr, k) == 1 &&
              EVP_DigestVerify(ctx, u8(sig), sig.size(), u8(msg), msg.size()) == 1;
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(k);
    return ok;
}

}  // namespace ms::proxy::crypto
