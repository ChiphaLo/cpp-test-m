// Native SSH outbound (mihomo adapter/outbound/ssh.go): an SSH-2 client
// (RFC 4253/4252/4254) that opens a direct-tcpip channel per dial.
//
// mihomo keeps one ssh.Client per outbound and multiplexes channels over
// it. Streams in this port are blocking and driven by their caller, so each
// dial runs its own SSH connection instead; the wire protocol the server
// sees is the same.
//
// Algorithms follow golang.org/x/crypto/ssh (which mihomo's metacubex/ssh
// forks): curve25519 / ECDH / DH-group14/16 key exchange, ed25519, ECDSA
// and RSA host keys, AES-GCM, chacha20-poly1305@openssh.com and AES-CTR
// with HMAC-SHA1/SHA2 (plain and -etm), strict KEX, server-initiated
// rekeying, and publickey/password authentication.
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>

#include "proxy/base.hpp"
#include "proxy/crypto.hpp"
#include "proxy/protocols.hpp"
#include "proxy/ssh_keys.hpp"

namespace ms::proxy {
namespace {

using namespace ssh;

enum : std::uint8_t {
    kDisconnect = 1,
    kIgnore = 2,
    kUnimplemented = 3,
    kDebug = 4,
    kServiceRequest = 5,
    kServiceAccept = 6,
    kExtInfo = 7,
    kKexInit = 20,
    kNewKeys = 21,
    kKexReply = 31,
    kKexInitMsg = 30,
    kUserauthRequest = 50,
    kUserauthFailure = 51,
    kUserauthSuccess = 52,
    kUserauthBanner = 53,
    kGlobalRequest = 80,
    kRequestFailure = 82,
    kChannelOpen = 90,
    kChannelOpenConfirmation = 91,
    kChannelOpenFailure = 92,
    kChannelWindowAdjust = 93,
    kChannelData = 94,
    kChannelExtendedData = 95,
    kChannelEof = 96,
    kChannelClose = 97,
    kChannelRequest = 98,
    kChannelFailure = 100,
};

constexpr std::uint32_t kWindow = 2 * 1024 * 1024;  // x/crypto channelWindowSize
constexpr std::uint32_t kMaxPacket = 32768;
constexpr std::size_t kMaxPacketLength = 256 * 1024;

[[noreturn]] void proto(const std::string& what) { throw NetError(NetError::Kind::Protocol, "ssh: " + what); }

const unsigned char* uc(std::string_view s) { return reinterpret_cast<const unsigned char*>(s.data()); }

// ----------------------------------------------------------- algorithms

const std::vector<std::string> kKexAlgos = {
    "curve25519-sha256",          "curve25519-sha256@libssh.org",  "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384",         "ecdh-sha2-nistp521",            "diffie-hellman-group14-sha256",
    "diffie-hellman-group16-sha512", "diffie-hellman-group14-sha1"};
const std::vector<std::string> kCiphers = {"aes128-gcm@openssh.com", "aes256-gcm@openssh.com",
                                           "chacha20-poly1305@openssh.com", "aes128-ctr", "aes192-ctr",
                                           "aes256-ctr"};
const std::vector<std::string> kMacs = {"hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com",
                                        "hmac-sha2-256", "hmac-sha2-512", "hmac-sha1", "hmac-sha1-96"};

// RFC 3526 MODP groups 14 and 16.
const char* kGroup14 =
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD"
    "3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F"
    "24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552"
    "BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF0"
    "6F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF";
const char* kGroup16 =
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD"
    "3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F"
    "24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552"
    "BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF0"
    "6F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64EC"
    "FB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A"
    "0864D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D1"
    "20A92108011A723C12A787E6D788719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8DBBBC2DB04DE8EF9"
    "2E8EFC141FBECAA6287C59474E6BC05D99B2964FA090C3A2233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127D5"
    "B05AA993B4EA988D8FDDC186FFB7DC90A6C08F4DF435C934063199FFFFFFFFFFFFFFFF";

const EVP_MD* kex_md(const std::string& kex) {
    if (kex == "ecdh-sha2-nistp384") return EVP_sha384();
    if (kex == "ecdh-sha2-nistp521" || kex == "diffie-hellman-group16-sha512") return EVP_sha512();
    if (kex == "diffie-hellman-group14-sha1") return EVP_sha1();
    return EVP_sha256();
}

Bytes digest(const EVP_MD* md, std::string_view data) {
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned len = 0;
    EVP_Digest(data.data(), data.size(), out, &len, md, nullptr);
    return Bytes(reinterpret_cast<char*>(out), len);
}

std::string choose(const std::vector<std::string>& client, const std::vector<std::string>& server,
                   const char* what) {
    for (const auto& c : client)
        if (std::find(server.begin(), server.end(), c) != server.end()) return c;
    proto(std::string("no common algorithm for ") + what);
}

// ---------------------------------------------------------- packet ciphers

// One direction of the binary packet protocol (RFC 4253 section 6).
class PacketCipher {
public:
    virtual ~PacketCipher() = default;
    // Builds the wire form of a packet carrying `payload`.
    virtual Bytes seal(std::uint32_t seq, std::string_view payload) = 0;
    // Receiving: first_len() bytes decide the packet length; length()
    // returns the packet_length field; open() checks and decrypts the
    // whole packet (those bytes included) and returns its payload.
    virtual std::size_t first_len() const = 0;
    virtual std::uint32_t length(std::uint32_t seq, std::string_view first) = 0;
    virtual std::size_t mac_len() const = 0;
    virtual bool open(std::uint32_t seq, std::string_view packet, Bytes& payload) = 0;
};
using PacketCipherPtr = std::unique_ptr<PacketCipher>;

// padding_length || payload || padding, aligned to `block` (counting the
// 4-byte length field when `count_length`).
Bytes padded_body(std::string_view payload, std::size_t block, bool count_length) {
    const std::size_t base = (count_length ? 5 : 1) + payload.size();
    std::size_t pad = block - base % block;
    if (pad < 4) pad += block;
    Bytes b;
    b.reserve(1 + payload.size() + pad);
    b.push_back(static_cast<char>(pad));
    b.append(payload);
    b += crypto::random_bytes(pad);
    return b;
}

bool unpad(std::string_view body, Bytes& payload) {
    if (body.empty()) return false;
    const std::size_t pad = static_cast<unsigned char>(body[0]);
    if (pad < 4 || pad + 1 > body.size()) return false;
    payload.assign(body.substr(1, body.size() - 1 - pad));
    return true;
}

Bytes be32s(std::uint32_t v) {
    Bytes b;
    put_u32(b, v);
    return b;
}

class NoneCipher final : public PacketCipher {
public:
    Bytes seal(std::uint32_t, std::string_view payload) override {
        Bytes body = padded_body(payload, 8, true);
        Bytes out = be32s(static_cast<std::uint32_t>(body.size()));
        return out + body;
    }
    std::size_t first_len() const override { return 4; }
    std::uint32_t length(std::uint32_t, std::string_view first) override { return be32(first.data()); }
    std::size_t mac_len() const override { return 0; }
    bool open(std::uint32_t, std::string_view packet, Bytes& payload) override {
        return unpad(packet.substr(4), payload);
    }
};

struct CtxFree {
    void operator()(EVP_CIPHER_CTX* c) const { EVP_CIPHER_CTX_free(c); }
};

class CtrCipher final : public PacketCipher {
public:
    CtrCipher(const std::string& cipher, std::string_view key, std::string_view iv, const std::string& mac,
              std::string_view mac_key, bool encrypt)
        : ctx_(EVP_CIPHER_CTX_new()), mac_key_(mac_key) {
        const EVP_CIPHER* c = cipher == "aes128-ctr" ? EVP_aes_128_ctr()
                              : cipher == "aes192-ctr" ? EVP_aes_192_ctr()
                                                       : EVP_aes_256_ctr();
        EVP_CipherInit_ex(ctx_.get(), c, nullptr, uc(key), uc(iv), encrypt ? 1 : 0);
        etm_ = mac.find("-etm@openssh.com") != std::string::npos;
        const std::string base = etm_ ? mac.substr(0, mac.find("-etm")) : mac;
        md_ = base == "hmac-sha2-512" ? "SHA512" : base.rfind("hmac-sha1", 0) == 0 ? "SHA1" : "SHA256";
        mac_len_ = base == "hmac-sha2-512" ? 64 : base == "hmac-sha2-256" ? 32 : base == "hmac-sha1-96" ? 12 : 20;
    }

    Bytes seal(std::uint32_t seq, std::string_view payload) override {
        Bytes body = padded_body(payload, 16, !etm_);
        const Bytes len = be32s(static_cast<std::uint32_t>(body.size()));
        if (etm_) {
            Bytes out = len + xform(body);
            out += mac(seq, out);
            return out;
        }
        const Bytes plain = len + body;
        Bytes out = xform(plain);
        out += mac(seq, plain);
        return out;
    }
    std::size_t first_len() const override { return etm_ ? 4 : 16; }
    std::uint32_t length(std::uint32_t, std::string_view first) override {
        if (etm_) return be32(first.data());
        first_plain_ = xform(first);
        return be32(first_plain_.data());
    }
    std::size_t mac_len() const override { return mac_len_; }
    bool open(std::uint32_t seq, std::string_view packet, Bytes& payload) override {
        const std::string_view tag = packet.substr(packet.size() - mac_len_);
        const std::string_view data = packet.substr(0, packet.size() - mac_len_);
        if (etm_) {
            if (CRYPTO_memcmp(mac(seq, data).data(), tag.data(), mac_len_) != 0) return false;
            if ((data.size() - 4) % 16 != 0) return false;
            return unpad(xform(data.substr(4)), payload);
        }
        if (data.size() % 16 != 0) return false;
        const Bytes plain = first_plain_ + xform(data.substr(16));
        if (CRYPTO_memcmp(mac(seq, plain).data(), tag.data(), mac_len_) != 0) return false;
        return unpad(std::string_view(plain).substr(4), payload);
    }

private:
    Bytes xform(std::string_view in) {
        Bytes out(in.size(), '\0');
        int n = 0;
        EVP_CipherUpdate(ctx_.get(), reinterpret_cast<unsigned char*>(out.data()), &n, uc(in),
                         static_cast<int>(in.size()));
        return out;
    }
    Bytes mac(std::uint32_t seq, std::string_view data) const {
        Bytes m = crypto::hmac(md_, mac_key_, be32s(seq) + std::string(data));
        m.resize(mac_len_);
        return m;
    }

    std::unique_ptr<EVP_CIPHER_CTX, CtxFree> ctx_;
    Bytes mac_key_;
    const char* md_ = "SHA256";
    std::size_t mac_len_ = 32;
    bool etm_ = false;
    Bytes first_plain_;
};

// aes*-gcm@openssh.com (RFC 5647 with OpenSSH's naming).
class GcmCipher final : public PacketCipher {
public:
    GcmCipher(const std::string& cipher, std::string_view key, std::string_view iv)
        : aead_(crypto::make_aead(cipher == "aes128-gcm@openssh.com" ? "aes-128-gcm" : "aes-256-gcm", key)),
          iv_(iv) {}

    Bytes seal(std::uint32_t, std::string_view payload) override {
        const Bytes body = padded_body(payload, 16, false);
        const Bytes len = be32s(static_cast<std::uint32_t>(body.size()));
        Bytes out = len + aead_->seal(iv_, body, len);
        bump();
        return out;
    }
    std::size_t first_len() const override { return 4; }
    std::uint32_t length(std::uint32_t, std::string_view first) override { return be32(first.data()); }
    std::size_t mac_len() const override { return 16; }
    bool open(std::uint32_t, std::string_view packet, Bytes& payload) override {
        Bytes body;
        if ((packet.size() - 4 - 16) % 16 != 0) return false;
        const bool ok = aead_->open(iv_, packet.substr(4), body, packet.substr(0, 4));
        bump();
        return ok && unpad(body, payload);
    }

private:
    void bump() {
        for (int i = 11; i >= 4; --i)
            if (++reinterpret_cast<unsigned char&>(iv_[i]) != 0) break;
    }
    crypto::AeadPtr aead_;
    Bytes iv_;
};

// chacha20-poly1305@openssh.com (OpenSSH PROTOCOL.chacha20poly1305).
class ChachaCipher final : public PacketCipher {
public:
    explicit ChachaCipher(std::string_view key) : main_(key.substr(0, 32)), header_(key.substr(32, 32)) {}

    Bytes seal(std::uint32_t seq, std::string_view payload) override {
        const Bytes body = padded_body(payload, 8, false);
        Bytes out = chacha(header_, seq, 0, be32s(static_cast<std::uint32_t>(body.size())));
        out += chacha(main_, seq, 1, body);
        out += poly(seq, out);
        return out;
    }
    std::size_t first_len() const override { return 4; }
    std::uint32_t length(std::uint32_t seq, std::string_view first) override {
        return be32(chacha(header_, seq, 0, first).data());
    }
    std::size_t mac_len() const override { return 16; }
    bool open(std::uint32_t seq, std::string_view packet, Bytes& payload) override {
        const std::string_view data = packet.substr(0, packet.size() - 16);
        if (CRYPTO_memcmp(poly(seq, data).data(), packet.data() + data.size(), 16) != 0) return false;
        if ((data.size() - 4) % 8 != 0) return false;
        return unpad(chacha(main_, seq, 1, data.substr(4)), payload);
    }

private:
    static Bytes chacha(std::string_view key, std::uint32_t seq, std::uint64_t counter, std::string_view in) {
        unsigned char iv[16];
        for (int i = 0; i < 8; ++i) iv[i] = static_cast<unsigned char>(counter >> (8 * i));
        std::memset(iv + 8, 0, 4);
        iv[12] = static_cast<unsigned char>(seq >> 24);
        iv[13] = static_cast<unsigned char>(seq >> 16);
        iv[14] = static_cast<unsigned char>(seq >> 8);
        iv[15] = static_cast<unsigned char>(seq);
        Bytes out(in.size(), '\0');
        EVP_CIPHER_CTX* c = EVP_CIPHER_CTX_new();
        int n = 0;
        EVP_EncryptInit_ex(c, EVP_chacha20(), nullptr, uc(key), iv);
        EVP_EncryptUpdate(c, reinterpret_cast<unsigned char*>(out.data()), &n, uc(in), static_cast<int>(in.size()));
        EVP_CIPHER_CTX_free(c);
        return out;
    }
    Bytes poly(std::uint32_t seq, std::string_view data) const {
        const Bytes key = chacha(main_, seq, 0, Bytes(32, '\0'));
        EVP_MAC* mac = EVP_MAC_fetch(nullptr, "POLY1305", nullptr);
        EVP_MAC_CTX* ctx = EVP_MAC_CTX_new(mac);
        unsigned char out[16];
        std::size_t len = 0;
        EVP_MAC_init(ctx, uc(key), key.size(), nullptr);
        EVP_MAC_update(ctx, uc(data), data.size());
        EVP_MAC_final(ctx, out, &len, sizeof out);
        EVP_MAC_CTX_free(ctx);
        EVP_MAC_free(mac);
        return Bytes(reinterpret_cast<char*>(out), 16);
    }
    Bytes main_, header_;
};

void cipher_sizes(const std::string& c, std::size_t& key, std::size_t& iv) {
    if (c == "chacha20-poly1305@openssh.com") key = 64, iv = 0;
    else if (c == "aes128-gcm@openssh.com") key = 16, iv = 12;
    else if (c == "aes256-gcm@openssh.com") key = 32, iv = 12;
    else key = c == "aes128-ctr" ? 16 : c == "aes192-ctr" ? 24 : 32, iv = 16;
}

bool is_aead(const std::string& c) { return c.find("gcm") != std::string::npos || c.find("chacha") != std::string::npos; }

std::size_t mac_key_size(const std::string& m) {
    if (m.rfind("hmac-sha2-512", 0) == 0) return 64;
    if (m.rfind("hmac-sha2-256", 0) == 0) return 32;
    return 20;
}

// ----------------------------------------------------------- key exchange

struct KexResult {
    Bytes K;  // mpint-encoded shared secret
    Bytes H;
};

class Ecdh {
public:
    virtual ~Ecdh() = default;
    virtual Bytes public_value() = 0;
    // Returns the shared secret magnitude, empty on a bad peer value.
    virtual Bytes shared(std::string_view peer) = 0;
    // DH sends mpints instead of strings.
    virtual bool mpint_values() const { return false; }
};

class X25519 final : public Ecdh {
public:
    X25519() : kp_(crypto::x25519_generate()) {}
    Bytes public_value() override { return kp_.pub; }
    Bytes shared(std::string_view peer) override {
        if (peer.size() != 32) return {};
        return crypto::x25519_shared(kp_.priv, peer);
    }

private:
    crypto::KeyPair kp_;
};

class NistEcdh final : public Ecdh {
public:
    explicit NistEcdh(const char* group) : group_(group) {
        key_ = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", group);
    }
    ~NistEcdh() override { EVP_PKEY_free(key_); }
    Bytes public_value() override {
        unsigned char buf[160];
        std::size_t len = 0;
        EVP_PKEY_get_octet_string_param(key_, OSSL_PKEY_PARAM_PUB_KEY, buf, sizeof buf, &len);
        return Bytes(reinterpret_cast<char*>(buf), len);
    }
    Bytes shared(std::string_view peer) override {
        OSSL_PARAM_BLD* bld = OSSL_PARAM_BLD_new();
        OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, group_, 0);
        OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, peer.data(), peer.size());
        OSSL_PARAM* params = OSSL_PARAM_BLD_to_param(bld);
        EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
        EVP_PKEY* pk = nullptr;
        Bytes out;
        if (EVP_PKEY_fromdata_init(pctx) == 1 && EVP_PKEY_fromdata(pctx, &pk, EVP_PKEY_PUBLIC_KEY, params) == 1) {
            EVP_PKEY_CTX* dctx = EVP_PKEY_CTX_new(key_, nullptr);
            std::size_t len = 0;
            if (EVP_PKEY_derive_init(dctx) == 1 && EVP_PKEY_derive_set_peer(dctx, pk) == 1 &&
                EVP_PKEY_derive(dctx, nullptr, &len) == 1) {
                out.resize(len);
                if (EVP_PKEY_derive(dctx, reinterpret_cast<unsigned char*>(out.data()), &len) == 1) out.resize(len);
                else out.clear();
            }
            EVP_PKEY_CTX_free(dctx);
        }
        EVP_PKEY_free(pk);
        EVP_PKEY_CTX_free(pctx);
        OSSL_PARAM_free(params);
        OSSL_PARAM_BLD_free(bld);
        return out;
    }

private:
    const char* group_;
    EVP_PKEY* key_ = nullptr;
};

class ModpDh final : public Ecdh {
public:
    explicit ModpDh(const char* prime_hex) : p_(nullptr), x_(BN_new()), ctx_(BN_CTX_new()) {
        BN_hex2bn(&p_, prime_hex);
        BN_rand(x_, BN_num_bits(p_) - 1, BN_RAND_TOP_ANY, BN_RAND_BOTTOM_ANY);
    }
    ~ModpDh() override {
        BN_free(p_);
        BN_clear_free(x_);
        BN_CTX_free(ctx_);
    }
    bool mpint_values() const override { return true; }
    Bytes public_value() override {
        BIGNUM* g = BN_new();
        BIGNUM* e = BN_new();
        BN_set_word(g, 2);
        BN_mod_exp(e, g, x_, p_, ctx_);
        Bytes out = mag(e);
        BN_free(g);
        BN_free(e);
        return out;
    }
    Bytes shared(std::string_view peer) override {
        BIGNUM* f = BN_bin2bn(uc(peer), static_cast<int>(peer.size()), nullptr);
        BIGNUM* pm1 = BN_dup(p_);
        BN_sub_word(pm1, 1);
        Bytes out;
        if (BN_cmp(f, BN_value_one()) > 0 && BN_cmp(f, pm1) < 0) {
            BIGNUM* k = BN_new();
            BN_mod_exp(k, f, x_, p_, ctx_);
            out = mag(k);
            BN_clear_free(k);
        }
        BN_free(f);
        BN_free(pm1);
        return out;
    }

private:
    static Bytes mag(const BIGNUM* b) {
        Bytes out(static_cast<std::size_t>(BN_num_bytes(b)), '\0');
        BN_bn2bin(b, reinterpret_cast<unsigned char*>(out.data()));
        return out;
    }
    BIGNUM* p_;
    BIGNUM* x_;
    BN_CTX* ctx_;
};

std::unique_ptr<Ecdh> make_kex(const std::string& name) {
    if (name.rfind("curve25519", 0) == 0) return std::make_unique<X25519>();
    if (name == "ecdh-sha2-nistp256") return std::make_unique<NistEcdh>("P-256");
    if (name == "ecdh-sha2-nistp384") return std::make_unique<NistEcdh>("P-384");
    if (name == "ecdh-sha2-nistp521") return std::make_unique<NistEcdh>("P-521");
    if (name == "diffie-hellman-group16-sha512") return std::make_unique<ModpDh>(kGroup16);
    return std::make_unique<ModpDh>(kGroup14);
}

// --------------------------------------------------------------- config

struct Config {
    std::string user;
    std::string password;
    PrivateKeyPtr key;
    std::vector<Bytes> host_keys;  // pinned host key blobs (empty: accept any)
    std::vector<std::string> host_key_algos;
    std::vector<std::string> kex = kKexAlgos;
    std::vector<std::string> ciphers = kCiphers;
    std::vector<std::string> macs = kMacs;
};

// ------------------------------------------------------------ transport

class Transport {
public:
    Transport(StreamPtr s, const Config& cfg) : s_(std::move(s)), cfg_(cfg) {
        send_ = std::make_unique<NoneCipher>();
        recv_ = std::make_unique<NoneCipher>();
    }

    void handshake(Deadline dl) {
        // mihomo picks a plausible OpenSSH version string per outbound.
        const std::uint64_t r = crypto::random_u64();
        const bool eight = r & 1;
        v_c_ = "SSH-2.0-OpenSSH_" + std::string(eight ? "8." : "7.") + std::to_string((r >> 1) % (eight ? 9 : 10));
        my_kexinit_ = make_kexinit(true);
        Bytes first = v_c_ + "\r\n";
        first += send_->seal(send_seq_++, my_kexinit_);
        s_->write_all(first, dl);
        read_version(dl);
        Bytes server_kexinit = recv_packet(dl);
        while (!server_kexinit.empty() && static_cast<std::uint8_t>(server_kexinit[0]) == kIgnore && !strict_)
            server_kexinit = recv_packet(dl);
        if (server_kexinit.empty() || static_cast<std::uint8_t>(server_kexinit[0]) != kKexInit)
            proto("expected KEXINIT");
        kex(server_kexinit, dl, true);
    }

    // Next message for the layers above; transport messages and rekeying
    // are handled here.
    Bytes next(Deadline dl) {
        for (;;) {
            Bytes m = recv_packet(dl);
            if (m.empty()) proto("empty packet");
            switch (static_cast<std::uint8_t>(m[0])) {
                case kIgnore:
                case kDebug:
                case kUnimplemented:
                    continue;
                case kDisconnect: {
                    Reader r(m);
                    r.u8();
                    r.u32();
                    throw NetError(NetError::Kind::Closed, "ssh: disconnect: " + std::string(r.str()));
                }
                case kKexInit:
                    my_kexinit_ = make_kexinit(false);
                    send(my_kexinit_, dl);
                    kex(m, dl, false);
                    continue;
                default:
                    return m;
            }
        }
    }

    void send(std::string_view payload, Deadline dl) { s_->write_all(send_->seal(send_seq_++, payload), dl); }
    void close() { s_->close(); }
    std::string remote_address() const { return s_->remote_address(); }
    const Bytes& session_id() const { return session_id_; }
    const std::vector<std::string>& server_sig_algs() const { return server_sig_algs_; }
    bool has_server_sig_algs() const { return has_sig_algs_; }
    void note_ext_info(std::string_view m) {
        Reader r(m);
        r.u8();
        const std::uint32_t n = r.u32();
        for (std::uint32_t i = 0; i < n && r.ok; ++i) {
            const std::string_view name = r.str(), value = r.str();
            if (name == "server-sig-algs") {
                has_sig_algs_ = true;
                Bytes tmp;
                put_str(tmp, value);
                Reader v(tmp);
                server_sig_algs_ = v.name_list();
            }
        }
    }

private:
    Bytes make_kexinit(bool first) const {
        Bytes b;
        put_u8(b, kKexInit);
        b += crypto::random_bytes(16);
        auto kex = cfg_.kex;
        if (first) {
            kex.push_back("ext-info-c");
            kex.push_back("kex-strict-c-v00@openssh.com");
        }
        put_name_list(b, kex);
        put_name_list(b, cfg_.host_key_algos);
        put_name_list(b, cfg_.ciphers);
        put_name_list(b, cfg_.ciphers);
        put_name_list(b, cfg_.macs);
        put_name_list(b, cfg_.macs);
        put_name_list(b, {"none"});
        put_name_list(b, {"none"});
        put_name_list(b, {});
        put_name_list(b, {});
        put_bool(b, false);
        put_u32(b, 0);
        return b;
    }

    void read_version(Deadline dl) {
        for (int lines = 0; lines < 64; ++lines) {
            std::string line;
            for (;;) {
                if (in_.empty()) fill(dl);
                const auto nl = in_.find('\n');
                if (nl == std::string::npos) {
                    line += in_;
                    in_.clear();
                    if (line.size() > 8192) proto("version line too long");
                    continue;
                }
                line += in_.substr(0, nl);
                in_.erase(0, nl + 1);
                break;
            }
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (line.rfind("SSH-", 0) == 0) {
                if (line.rfind("SSH-2.0-", 0) != 0 && line.rfind("SSH-1.99-", 0) != 0)
                    proto("unsupported protocol version " + line);
                v_s_ = line;
                return;
            }
        }
        proto("no version line from server");
    }

    void fill(Deadline dl) {
        char buf[16384];
        const std::size_t n = s_->read_some(buf, sizeof buf, dl);
        if (n == 0) throw NetError(NetError::Kind::Closed, "ssh: connection closed");
        in_.append(buf, n);
    }
    void need(std::size_t n, Deadline dl) {
        while (in_.size() < n) fill(dl);
    }

    Bytes recv_packet(Deadline dl) {
        const std::size_t fl = recv_->first_len();
        need(fl, dl);
        const std::uint32_t len = recv_->length(recv_seq_, std::string_view(in_).substr(0, fl));
        if (len < 5 || len > kMaxPacketLength) proto("invalid packet length");
        const std::size_t total = 4 + len + recv_->mac_len();
        if (total < fl) proto("invalid packet length");
        need(total, dl);
        Bytes payload;
        if (!recv_->open(recv_seq_, std::string_view(in_).substr(0, total), payload)) proto("packet authentication failed");
        in_.erase(0, total);
        ++recv_seq_;
        return payload;
    }

    void kex(const Bytes& server_kexinit, Deadline dl, bool first) {
        Reader r(server_kexinit);
        r.u8();
        r.bytes(16);
        const auto s_kex = r.name_list(), s_hk = r.name_list(), s_c2s = r.name_list(), s_s2c = r.name_list(),
                   s_m_c2s = r.name_list(), s_m_s2c = r.name_list(), s_z_c2s = r.name_list(), s_z_s2c = r.name_list();
        r.name_list();
        r.name_list();
        const bool follows = r.boolean();
        if (!r.ok) proto("malformed KEXINIT");
        if (first) strict_ = std::find(s_kex.begin(), s_kex.end(), "kex-strict-s-v00@openssh.com") != s_kex.end();
        const std::string kex_alg = choose(cfg_.kex, s_kex, "key exchange");
        const std::string hk_alg = choose(cfg_.host_key_algos, s_hk, "host key");
        const std::string c2s = choose(cfg_.ciphers, s_c2s, "client to server cipher");
        const std::string s2c = choose(cfg_.ciphers, s_s2c, "server to client cipher");
        const std::string m_c2s = is_aead(c2s) ? std::string() : choose(cfg_.macs, s_m_c2s, "client to server MAC");
        const std::string m_s2c = is_aead(s2c) ? std::string() : choose(cfg_.macs, s_m_s2c, "server to client MAC");
        choose({"none"}, s_z_c2s, "compression");
        choose({"none"}, s_z_s2c, "compression");
        if (follows && !s_kex.empty() && s_kex[0] != kex_alg) recv_packet(dl);  // wrong guess, discard

        auto ecdh = make_kex(kex_alg);
        const Bytes q_c = ecdh->public_value();
        Bytes init;
        put_u8(init, kKexInitMsg);
        if (ecdh->mpint_values()) put_mpint(init, q_c);
        else put_str(init, q_c);
        send(init, dl);

        Bytes reply = next_kex_packet(dl);
        Reader rr(reply);
        if (rr.u8() != kKexReply) proto("expected KEX reply");
        const Bytes host_key(rr.str());
        const Bytes q_s = ecdh->mpint_values() ? rr.mpint() : Bytes(rr.str());
        const Bytes sig(rr.str());
        if (!rr.ok) proto("malformed KEX reply");
        const Bytes secret = ecdh->shared(q_s);
        if (secret.empty()) proto("key exchange failed");

        Bytes K;
        put_mpint(K, secret);
        Bytes hin;
        put_str(hin, v_c_);
        put_str(hin, v_s_);
        put_str(hin, my_kexinit_);
        put_str(hin, server_kexinit);
        put_str(hin, host_key);
        if (ecdh->mpint_values()) {
            put_mpint(hin, q_c);
            put_mpint(hin, q_s);
        } else {
            put_str(hin, q_c);
            put_str(hin, q_s);
        }
        hin += K;
        const EVP_MD* md = kex_md(kex_alg);
        const Bytes H = digest(md, hin);

        if (!verify(host_key, hk_alg, H, sig)) proto("host key signature verification failed");
        if (first) {
            if (!cfg_.host_keys.empty() &&
                std::find(cfg_.host_keys.begin(), cfg_.host_keys.end(), host_key) == cfg_.host_keys.end())
                proto("host key mismatch, server send :" + blob_type(host_key));
            host_key_ = host_key;
            session_id_ = H;
        } else if (host_key != host_key_) {
            proto("host key changed during rekey");
        }

        Bytes nk;
        put_u8(nk, kNewKeys);
        send(nk, dl);
        if (strict_) send_seq_ = 0;
        send_ = make_cipher(md, K, H, c2s, m_c2s, 'A', 'C', 'E', true);
        Bytes m = next_kex_packet(dl);
        if (m.size() != 1 || static_cast<std::uint8_t>(m[0]) != kNewKeys) proto("expected NEWKEYS");
        recv_ = make_cipher(md, K, H, s2c, m_s2c, 'B', 'D', 'F', false);
        if (strict_) recv_seq_ = 0;
    }

    // During key exchange only kex messages may arrive (and, without strict
    // KEX, IGNORE/DEBUG).
    Bytes next_kex_packet(Deadline dl) {
        for (;;) {
            Bytes m = recv_packet(dl);
            if (m.empty()) proto("empty packet");
            const auto t = static_cast<std::uint8_t>(m[0]);
            if (!strict_ && (t == kIgnore || t == kDebug)) continue;
            if (t == kDisconnect) throw NetError(NetError::Kind::Closed, "ssh: disconnected during key exchange");
            return m;
        }
    }

    Bytes derive(const EVP_MD* md, const Bytes& K, const Bytes& H, char letter, std::size_t len) const {
        Bytes out = digest(md, K + H + std::string(1, letter) + session_id_or(H));
        while (out.size() < len) out += digest(md, K + H + out);
        out.resize(len);
        return out;
    }
    const Bytes& session_id_or(const Bytes& H) const { return session_id_.empty() ? H : session_id_; }

    PacketCipherPtr make_cipher(const EVP_MD* md, const Bytes& K, const Bytes& H, const std::string& cipher,
                                const std::string& mac, char iv_l, char key_l, char mac_l, bool encrypt) const {
        std::size_t kl = 0, ivl = 0;
        cipher_sizes(cipher, kl, ivl);
        const Bytes key = derive(md, K, H, key_l, kl);
        const Bytes iv = ivl ? derive(md, K, H, iv_l, ivl) : Bytes();
        if (cipher.rfind("chacha20", 0) == 0) return std::make_unique<ChachaCipher>(key);
        if (cipher.find("gcm") != std::string::npos) return std::make_unique<GcmCipher>(cipher, key, iv);
        return std::make_unique<CtrCipher>(cipher, key, iv, mac, derive(md, K, H, mac_l, mac_key_size(mac)), encrypt);
    }

    StreamPtr s_;
    const Config& cfg_;
    PacketCipherPtr send_, recv_;
    std::uint32_t send_seq_ = 0, recv_seq_ = 0;
    std::string in_;
    std::string v_c_, v_s_;
    Bytes my_kexinit_;
    Bytes session_id_, host_key_;
    bool strict_ = false;
    bool has_sig_algs_ = false;
    std::vector<std::string> server_sig_algs_;
};

// --------------------------------------------------------------- channel

class SshChannel final : public net::Stream {
public:
    SshChannel(std::unique_ptr<Transport> t, std::unique_ptr<Config> cfg, std::uint32_t remote_id,
               std::uint32_t remote_window, std::uint32_t remote_max)
        : cfg_(std::move(cfg)),
          t_(std::move(t)),
          remote_id_(remote_id),
          remote_window_(remote_window),
          remote_max_(std::max<std::uint32_t>(1, std::min(remote_max, kMaxPacket))) {}
    ~SshChannel() override { close(); }

    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        while (pos_ == buf_.size()) {
            if (eof_) return 0;
            pump(dl);
        }
        const std::size_t k = std::min(n, buf_.size() - pos_);
        std::memcpy(buf, buf_.data() + pos_, k);
        pos_ += k;
        if (pos_ == buf_.size()) buf_.clear(), pos_ = 0;
        consumed_ += k;
        if (consumed_ >= kWindow / 2 && !closed_) {
            Bytes m;
            put_u8(m, kChannelWindowAdjust);
            put_u32(m, remote_id_);
            put_u32(m, static_cast<std::uint32_t>(consumed_));
            local_window_ += consumed_;
            consumed_ = 0;
            t_->send(m, dl);
        }
        return k;
    }

    void write_all(const void* data, std::size_t n, Deadline dl) override {
        const char* p = static_cast<const char*>(data);
        while (n > 0) {
            while (remote_window_ == 0) {
                if (closed_ || eof_sent_) throw NetError(NetError::Kind::Closed, "ssh: channel closed");
                pump(dl);
            }
            if (closed_) throw NetError(NetError::Kind::Closed, "ssh: channel closed");
            const std::size_t k = std::min<std::size_t>({n, remote_window_, remote_max_});
            Bytes m;
            m.reserve(9 + k);
            put_u8(m, kChannelData);
            put_u32(m, remote_id_);
            put_str(m, std::string_view(p, k));
            t_->send(m, dl);
            remote_window_ -= static_cast<std::uint32_t>(k);
            p += k;
            n -= k;
        }
    }

    void close() override {
        if (done_) return;
        done_ = true;
        if (!close_sent_) {
            try {
                Bytes m;
                put_u8(m, kChannelClose);
                put_u32(m, remote_id_);
                t_->send(m, net::after_ms(500));
            } catch (const std::exception&) {
            }
        }
        t_->close();
    }

    std::string remote_address() const override { return t_->remote_address(); }

private:
    void pump(Deadline dl) {
        if (closed_) {
            eof_ = true;
            return;
        }
        Bytes m = t_->next(dl);
        Reader r(m);
        const auto type = r.u8();
        switch (type) {
            case kChannelData: {
                r.u32();
                const std::string_view d = r.str();
                if (!r.ok) proto("malformed channel data");
                if (d.size() > local_window_) proto("remote side wrote too much");
                local_window_ -= static_cast<std::uint32_t>(d.size());
                buf_.append(d);
                break;
            }
            case kChannelExtendedData: {
                r.u32();
                r.u32();
                const std::string_view d = r.str();
                if (d.size() > local_window_) proto("remote side wrote too much");
                local_window_ -= static_cast<std::uint32_t>(d.size());
                consumed_ += d.size();  // discarded, but the window still has to move
                break;
            }
            case kChannelWindowAdjust: {
                r.u32();
                const std::uint64_t w = std::uint64_t{remote_window_} + r.u32();
                remote_window_ = static_cast<std::uint32_t>(std::min<std::uint64_t>(w, 0xffffffffu));
                break;
            }
            case kChannelEof:
                eof_ = true;
                break;
            case kChannelClose:
                eof_ = true;
                closed_ = true;
                if (!close_sent_) {
                    close_sent_ = true;
                    Bytes c;
                    put_u8(c, kChannelClose);
                    put_u32(c, remote_id_);
                    try {
                        t_->send(c, dl);
                    } catch (const std::exception&) {
                    }
                }
                break;
            case kChannelRequest: {
                r.u32();
                r.str();
                if (r.boolean()) {
                    Bytes f;
                    put_u8(f, kChannelFailure);
                    put_u32(f, remote_id_);
                    t_->send(f, dl);
                }
                break;
            }
            case kGlobalRequest: {
                r.str();
                if (r.boolean()) {
                    Bytes f;
                    put_u8(f, kRequestFailure);
                    t_->send(f, dl);
                }
                break;
            }
            default:
                break;  // EXT_INFO, keepalive replies, other channels
        }
    }

    std::unique_ptr<Config> cfg_;  // the transport refers to it
    std::unique_ptr<Transport> t_;
    std::uint32_t remote_id_;
    std::uint32_t remote_window_;
    std::uint32_t remote_max_;
    std::uint32_t local_window_ = kWindow;
    std::size_t consumed_ = 0;
    std::string buf_;
    std::size_t pos_ = 0;
    bool eof_ = false, closed_ = false, close_sent_ = false, eof_sent_ = false, done_ = false;
};

// ----------------------------------------------------------- user auth

Bytes wait_auth_reply(Transport& t, Deadline dl) {
    for (;;) {
        Bytes m = t.next(dl);
        const auto type = static_cast<std::uint8_t>(m[0]);
        if (type == kUserauthBanner) continue;
        if (type == kExtInfo) {
            t.note_ext_info(m);
            continue;
        }
        if (type == kGlobalRequest) continue;
        return m;
    }
}

void authenticate(Transport& t, const Config& cfg, Deadline dl) {
    Bytes req;
    put_u8(req, kServiceRequest);
    put_str(req, "ssh-userauth");
    t.send(req, dl);
    for (;;) {
        Bytes m = t.next(dl);
        if (static_cast<std::uint8_t>(m[0]) == kExtInfo) {
            t.note_ext_info(m);
            continue;
        }
        if (static_cast<std::uint8_t>(m[0]) != kServiceAccept) proto("userauth service refused");
        break;
    }

    std::vector<std::string> allowed;  // methods the server still accepts
    auto attempt = [&](const Bytes& request) {
        t.send(request, dl);
        Bytes m = wait_auth_reply(t, dl);
        const auto type = static_cast<std::uint8_t>(m[0]);
        if (type == kUserauthSuccess) return true;
        if (type != kUserauthFailure) proto("unexpected message during authentication");
        Reader r(m);
        r.u8();
        allowed = r.name_list();
        return false;
    };
    auto header = [&](const char* method) {
        Bytes b;
        put_u8(b, kUserauthRequest);
        put_str(b, cfg.user);
        put_str(b, "ssh-connection");
        put_str(b, method);
        return b;
    };
    auto allows = [&](const char* method) {
        return allowed.empty() || std::find(allowed.begin(), allowed.end(), method) != allowed.end();
    };

    // Like x/crypto: an initial "none" request learns the methods.
    if (attempt(header("none"))) return;
    if (cfg.key && allows("publickey")) {
        const Bytes blob = cfg.key->public_blob();
        std::vector<std::string> algs = algorithms_for(cfg.key->type());
        if (t.has_server_sig_algs()) {
            std::vector<std::string> ok;
            for (const auto& a : algs)
                if (std::find(t.server_sig_algs().begin(), t.server_sig_algs().end(), a) !=
                    t.server_sig_algs().end())
                    ok.push_back(a);
            if (!ok.empty()) algs = ok;
        }
        for (const auto& alg : algs) {
            if (!allows("publickey")) break;
            Bytes b = header("publickey");
            put_bool(b, true);
            put_str(b, alg);
            put_str(b, blob);
            Bytes signed_data;
            put_str(signed_data, t.session_id());
            signed_data += b;
            put_str(b, cfg.key->sign(alg, signed_data));
            if (attempt(b)) return;
        }
    }
    if (!cfg.password.empty() && allows("password")) {
        Bytes b = header("password");
        put_bool(b, false);
        put_str(b, cfg.password);
        if (attempt(b)) return;
    }
    std::string list;
    for (const auto& a : allowed) list += (list.empty() ? "" : " ") + a;
    throw NetError(NetError::Kind::Refused,
                   "ssh: handshake failed: ssh: unable to authenticate, attempted methods [none" +
                       std::string(cfg.key ? " publickey" : "") + (cfg.password.empty() ? "" : " password") +
                       "], no supported methods remain (server allows: " + list + ")");
}

// -------------------------------------------------------------- outbound

class SshOutbound final : public Outbound {
public:
    std::string type_name() const override { return "Ssh"; }

    StreamPtr dial(const std::string& host, std::uint16_t p, Deadline dl) override {
        auto cfg = std::make_unique<Config>(cfg_);
        auto t = std::make_unique<Transport>(dial_server(server, port, dl, opts), *cfg);
        t->handshake(dl);
        authenticate(*t, *cfg, dl);

        Bytes open;
        put_u8(open, kChannelOpen);
        put_str(open, "direct-tcpip");
        put_u32(open, 0);
        put_u32(open, kWindow);
        put_u32(open, kMaxPacket);
        put_str(open, host);
        put_u32(open, p);
        put_str(open, "0.0.0.0");
        put_u32(open, 0);
        t->send(open, dl);
        for (;;) {
            Bytes m = t->next(dl);
            Reader r(m);
            const auto type = r.u8();
            if (type == kChannelOpenConfirmation) {
                r.u32();
                const std::uint32_t remote = r.u32(), window = r.u32(), max = r.u32();
                if (!r.ok) proto("malformed channel confirmation");
                return std::make_unique<SshChannel>(std::move(t), std::move(cfg), remote, window, max);
            }
            if (type == kChannelOpenFailure) {
                r.u32();
                const std::uint32_t reason = r.u32();
                const std::string msg(r.str());
                throw NetError(NetError::Kind::Refused, "ssh: rejected: " + std::string(reason == 2 ? "connect failed" : "administratively prohibited") + " (" + msg + ")");
            }
            if (type == kGlobalRequest) {
                r.str();
                if (r.boolean()) {
                    Bytes f;
                    put_u8(f, kRequestFailure);
                    t->send(f, dl);
                }
            }
        }
    }

    Opts opts;
    Config cfg_;
};

// mihomo reads a private-key that is not inline from a file, but only
// inside its home directory or SAFE_PATHS. The port has no home directory
// of its own, so only SAFE_PATHS entries are readable.
bool read_safe_file(const std::string& path, std::string& out, std::string& err) {
    const char* env = std::getenv("SAFE_PATHS");
    std::string resolved;
    if (char* r = ::realpath(path.c_str(), nullptr)) {
        resolved = r;
        std::free(r);
    }
    bool safe = false;
    if (env && !resolved.empty()) {
        std::string list = env;
        std::size_t start = 0;
        while (start <= list.size()) {
            const auto end = std::min(list.find(':', start), list.size());
            std::string dir = list.substr(start, end - start);
            if (!dir.empty()) {
                if (char* r = ::realpath(dir.c_str(), nullptr)) {
                    std::string d = r;
                    std::free(r);
                    if (resolved == d || resolved.rfind(d + "/", 0) == 0) safe = true;
                }
            }
            start = end + 1;
        }
    }
    if (!safe) {
        err = "path is not subpath of home directory or SAFE_PATHS: " + path;
        return false;
    }
    std::ifstream f(resolved, std::ios::binary);
    if (!f) {
        err = "open " + path + ": no such file or directory";
        return false;
    }
    std::stringstream ss;
    ss << f.rdbuf();
    out = ss.str();
    return true;
}

}  // namespace

OutboundPtr make_ssh(const Opts& o, std::string& err) {
    auto ob = std::make_unique<SshOutbound>();
    fill_common(*ob, o);
    ob->opts = o;
    Config& c = ob->cfg_;
    c.user = o.str("username");
    c.password = o.str("password");

    const std::string pk = o.str("private-key");
    if (!pk.empty()) {
        std::string text = pk;
        if (pk.find("PRIVATE KEY") == std::string::npos && !read_safe_file(pk, text, err)) return nullptr;
        c.key = ssh::parse_private_key(text, o.str("private-key-passphrase"), err);
        if (!c.key) return nullptr;
    }

    std::vector<std::string> pinned_types;
    for (const auto& line : o.list("host-key")) {
        ssh::Bytes blob;
        if (!ssh::parse_authorized_key(line, blob)) {
            err = "parse host key :" + line;
            return nullptr;
        }
        pinned_types.push_back(ssh::blob_type(blob));
        c.host_keys.push_back(std::move(blob));
    }

    const auto& supported = ssh::host_key_algorithms();
    std::vector<std::string> algos = o.list("host-key-algorithms");
    if (algos.empty()) {
        // x/crypto offers every algorithm; with pinned keys, offering only
        // their types keeps a server with several host keys from picking
        // one that cannot match.
        for (const auto& a : supported) {
            if (pinned_types.empty()) {
                algos.push_back(a);
                continue;
            }
            for (const auto& t : pinned_types) {
                const auto fit = ssh::algorithms_for(t);
                if (std::find(fit.begin(), fit.end(), a) != fit.end()) {
                    algos.push_back(a);
                    break;
                }
            }
        }
    } else {
        for (const auto& a : algos)
            if (std::find(supported.begin(), supported.end(), a) == supported.end()) {
                err = "ssh: unsupported host key algorithm " + a;
                return nullptr;
            }
    }
    c.host_key_algos = algos;
    return ob;
}

}  // namespace ms::proxy
