// WireGuard (mihomo's "wireguard" proxy type): Noise_IKpsk2 handshakes and
// transport data over UDP, with a userspace TCP/IP stack (lwIP, see
// netstack.hpp) carrying the TCP and UDP connections inside the tunnel.
//
// Covered: one peer (top-level server/port/public-key) or several (`peers`
// with allowed-ips), pre-shared keys, `reserved` header bytes (Cloudflare
// WARP), mtu, persistent-keepalive, rekeying, cookie replies, and DNS
// through the tunnel (remote-dns-resolve with `dns`).
//
// AmneziaWG (`amnezia-wg-option`, amneziawg-go's device_v1 as mihomo uses
// it for every version but 3): junk packets before each handshake (jc,
// jmin, jmax), random padding in front of each message (s1..s4), magic
// message types or type ranges (h1..h4), and tag-built signature packets
// (i1..i5, j1..j3, itime). Version 3 (amneziawg-go's v3 device): the same
// junk, paddings and type ranges, header protection (ChaCha20 over each
// message's header, keyed by header-protection-key with the first 12
// padding bytes as nonce), content padding, random trailers, its own tag
// set for i1..i5 and the timing options.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/core_names.h>
#include <openssl/evp.h>

#include <array>
#include <cctype>
#include <climits>
#include <deque>
#include <atomic>
#include <condition_variable>
#include <cstring>
#include <mutex>
#include <thread>
#include <algorithm>

#include "net/dns.hpp"
#include "proxy/crypto.hpp"
#include "proxy/encoding.hpp"
#include "proxy/netstack.hpp"
#include "proxy/protocols.hpp"

namespace ms::proxy {
namespace {

using net::Clock;
using net::NetError;
using std::chrono::seconds;
using Bytes = std::string;

constexpr char kConstruction[] = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
constexpr char kIdentifier[] = "WireGuard v1 zx2c4 Jason@zx2c4.com";
constexpr char kLabelMac1[] = "mac1----";
constexpr char kLabelCookie[] = "cookie--";

constexpr std::uint8_t kInitiation = 1, kResponse = 2, kCookieReply = 3, kData = 4;
constexpr std::size_t kInitiationSize = 148, kResponseSize = 92, kCookieReplySize = 64;
constexpr std::size_t kDataHeader = 16, kTag = 16;

constexpr auto kRekeyAfterTime = seconds(120);
constexpr auto kRejectAfterTime = seconds(180);
constexpr auto kRekeyAttemptTime = seconds(90);
constexpr auto kRekeyTimeout = seconds(5);
constexpr auto kKeepaliveTimeout = seconds(10);
constexpr auto kCookieLifetime = seconds(120);
constexpr std::uint64_t kRejectAfterMessages = (1ull << 60) - (1ull << 13) - 1;
constexpr std::uint64_t kRekeyAfterMessages = 1ull << 60;

[[noreturn]] void wg_fail(const std::string& what) { throw NetError(NetError::Kind::Protocol, "wireguard: " + what); }

// ------------------------------------------------------------- primitives
Bytes hash(std::initializer_list<std::string_view> parts) {
    Bytes all;
    for (auto p : parts) all.append(p);
    return crypto::blake2s256(all);
}

// Keyed BLAKE2s with a 16-byte output (MAC in the paper).
Bytes mac16(std::string_view key, std::string_view data) {
    EVP_MAC* m = EVP_MAC_fetch(nullptr, "BLAKE2SMAC", nullptr);
    EVP_MAC_CTX* ctx = m ? EVP_MAC_CTX_new(m) : nullptr;
    std::size_t size = 16, out_len = 0;
    OSSL_PARAM params[] = {OSSL_PARAM_construct_size_t(OSSL_MAC_PARAM_SIZE, &size), OSSL_PARAM_construct_end()};
    unsigned char out[32];
    const bool ok = ctx &&
                    EVP_MAC_init(ctx, reinterpret_cast<const unsigned char*>(key.data()), key.size(), params) == 1 &&
                    EVP_MAC_update(ctx, reinterpret_cast<const unsigned char*>(data.data()), data.size()) == 1 &&
                    EVP_MAC_final(ctx, out, &out_len, sizeof out) == 1 && out_len == 16;
    EVP_MAC_CTX_free(ctx);
    EVP_MAC_free(m);
    if (!ok) throw std::runtime_error("wireguard: BLAKE2s MAC unavailable");
    return Bytes(reinterpret_cast<char*>(out), 16);
}

Bytes hmac(std::string_view key, std::string_view data) { return crypto::hmac("BLAKE2S-256", key, data); }

// KDF_n from the WireGuard paper (HKDF over HMAC-BLAKE2s).
std::array<Bytes, 3> kdf(std::string_view key, std::string_view input, int n) {
    std::array<Bytes, 3> out;
    const Bytes prk = hmac(key, input);
    Bytes prev;
    for (int i = 0; i < n; ++i) {
        prev = hmac(prk, prev + static_cast<char>(i + 1));
        out[static_cast<std::size_t>(i)] = prev;
    }
    return out;
}

Bytes nonce12(std::uint64_t counter) {
    Bytes n(12, '\0');
    for (int i = 0; i < 8; ++i) n[4 + i] = static_cast<char>(counter >> (8 * i));
    return n;
}

Bytes aead_seal(std::string_view key, std::uint64_t counter, std::string_view plain, std::string_view aad) {
    auto a = crypto::make_aead("chacha20-poly1305", key);
    return a->seal(nonce12(counter), plain, aad);
}

bool aead_open(std::string_view key, std::uint64_t counter, std::string_view sealed, std::string_view aad,
               Bytes& plain) {
    auto a = crypto::make_aead("chacha20-poly1305", key);
    return a->open(nonce12(counter), sealed, plain, aad);
}

Bytes dh(std::string_view priv, std::string_view pub) {
    Bytes s = crypto::x25519_shared(priv, pub);
    if (s.size() != 32) wg_fail("invalid public key");
    return s;
}

Bytes tai64n() {
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    const auto secs = std::chrono::duration_cast<std::chrono::seconds>(now);
    const auto nanos = std::chrono::duration_cast<std::chrono::nanoseconds>(now - secs).count();
    Bytes t(12, '\0');
    const std::uint64_t label = 0x400000000000000aull + static_cast<std::uint64_t>(secs.count());
    for (int i = 0; i < 8; ++i) t[i] = static_cast<char>(label >> (56 - 8 * i));
    for (int i = 0; i < 4; ++i) t[8 + i] = static_cast<char>(static_cast<std::uint32_t>(nanos) >> (24 - 8 * i));
    return t;
}

void put_le32(char* p, std::uint32_t v) {
    for (int i = 0; i < 4; ++i) p[i] = static_cast<char>(v >> (8 * i));
}
std::uint32_t le32(const char* p) {
    std::uint32_t v = 0;
    for (int i = 0; i < 4; ++i) v |= static_cast<std::uint32_t>(static_cast<unsigned char>(p[i])) << (8 * i);
    return v;
}
std::uint64_t le64(const char* p) {
    std::uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<std::uint64_t>(static_cast<unsigned char>(p[i])) << (8 * i);
    return v;
}

// ChaCha20-Poly1305 for transport data, reusing one OpenSSL context.
class DataCipher {
public:
    DataCipher(std::string_view key, bool encrypt) : enc_(encrypt) {
        ctx_ = EVP_CIPHER_CTX_new();
        if (!ctx_ || EVP_CipherInit_ex(ctx_, EVP_chacha20_poly1305(), nullptr,
                                       reinterpret_cast<const unsigned char*>(key.data()), nullptr, enc_ ? 1 : 0) != 1)
            throw std::runtime_error("wireguard: ChaCha20-Poly1305 unavailable");
    }
    ~DataCipher() { EVP_CIPHER_CTX_free(ctx_); }
    DataCipher(const DataCipher&) = delete;
    DataCipher& operator=(const DataCipher&) = delete;

    // Writes n bytes and the tag at out.
    void seal(std::uint64_t counter, const char* in, std::size_t n, char* out) {
        const Bytes nonce = nonce12(counter);
        int len = 0;
        auto* o = reinterpret_cast<unsigned char*>(out);
        if (EVP_CipherInit_ex(ctx_, nullptr, nullptr, nullptr, reinterpret_cast<const unsigned char*>(nonce.data()),
                              1) != 1 ||
            (n && EVP_CipherUpdate(ctx_, o, &len, reinterpret_cast<const unsigned char*>(in), static_cast<int>(n)) != 1) ||
            EVP_CipherFinal_ex(ctx_, o + len, &len) != 1 ||
            EVP_CIPHER_CTX_ctrl(ctx_, EVP_CTRL_AEAD_GET_TAG, static_cast<int>(kTag), o + n) != 1)
            throw std::runtime_error("wireguard: encryption failed");
    }
    // in holds n bytes of ciphertext followed by the tag.
    bool open(std::uint64_t counter, const char* in, std::size_t n, char* out) {
        const Bytes nonce = nonce12(counter);
        int len = 0;
        auto* o = reinterpret_cast<unsigned char*>(out);
        Bytes tag(in + n, kTag);
        return EVP_CipherInit_ex(ctx_, nullptr, nullptr, nullptr,
                                 reinterpret_cast<const unsigned char*>(nonce.data()), 0) == 1 &&
               (!n || EVP_CipherUpdate(ctx_, o, &len, reinterpret_cast<const unsigned char*>(in), static_cast<int>(n)) == 1) &&
               EVP_CIPHER_CTX_ctrl(ctx_, EVP_CTRL_AEAD_SET_TAG, static_cast<int>(kTag), tag.data()) == 1 &&
               EVP_CipherFinal_ex(ctx_, o + len, &len) == 1;
    }

private:
    EVP_CIPHER_CTX* ctx_ = nullptr;
    bool enc_;
};

// A sliding anti-replay window of 2048 counters (RFC 6479).
class ReplayFilter {
public:
    bool accept(std::uint64_t c) {
        if (c >= kRejectAfterMessages) return false;
        const std::uint64_t block = c >> 6;
        if (c > last_) {
            const std::uint64_t current = last_ >> 6;
            const std::uint64_t diff = std::min<std::uint64_t>(block - current, kBlocks);
            for (std::uint64_t i = 1; i <= diff; ++i) ring_[(current + i) % kBlocks] = 0;
            last_ = c;
        } else if (last_ - c > (kBlocks - 1) * 64) {
            return false;
        }
        auto& word = ring_[block % kBlocks];
        const std::uint64_t bit = 1ull << (c & 63);
        if (word & bit) return false;
        word |= bit;
        return true;
    }

private:
    static constexpr std::uint64_t kBlocks = 32;
    std::uint64_t last_ = 0;
    std::array<std::uint64_t, kBlocks> ring_{};
};

// ---------------------------------------------------------------- config
struct Prefix {
    bool v6 = false;
    std::array<unsigned char, 16> addr{};
    int bits = 0;

    bool contains(bool is_v6, const unsigned char* ip) const {
        if (is_v6 != v6) return false;
        int left = bits;
        for (int i = 0; left > 0; ++i, left -= 8) {
            const unsigned char mask = left >= 8 ? 0xff : static_cast<unsigned char>(0xff << (8 - left));
            if ((ip[i] & mask) != (addr[static_cast<std::size_t>(i)] & mask)) return false;
        }
        return true;
    }
};

Prefix parse_prefix(const std::string& text) {
    Prefix p;
    const auto slash = text.find('/');
    const std::string ip = text.substr(0, slash);
    if (inet_pton(AF_INET, ip.c_str(), p.addr.data()) == 1) {
        p.bits = 32;
    } else if (inet_pton(AF_INET6, ip.c_str(), p.addr.data()) == 1) {
        p.v6 = true;
        p.bits = 128;
    } else {
        wg_fail("invalid allowed-ips entry: " + text);
    }
    if (slash != std::string::npos) {
        const int bits = std::atoi(text.c_str() + slash + 1);
        if (bits < 0 || bits > p.bits || text.size() == slash + 1) wg_fail("invalid allowed-ips entry: " + text);
        p.bits = bits;
    }
    return p;
}

Bytes decode_key(const std::string& text, const char* what) {
    Bytes k = base64_decode_any(text);
    if (k.size() != 32) {
        Bytes raw;
        if (crypto::unhex(text, raw) && raw.size() == 32) return raw;
        wg_fail(std::string("invalid ") + what);
    }
    return k;
}

struct PeerConfig {
    std::string server;
    std::uint16_t port = 0;
    Bytes public_key;
    Bytes psk = Bytes(32, '\0');
    std::array<char, 3> reserved{};
    std::vector<Prefix> allowed;
};

std::array<char, 3> parse_reserved(const Opts& o) {
    std::array<char, 3> r{};
    if (!o.has("reserved")) return r;
    const auto& node = o.node()["reserved"];
    if (node.IsScalar()) {
        const Bytes b = base64_decode_any(node.as<std::string>());
        if (b.size() != 3) wg_fail("reserved must be three bytes");
        std::memcpy(r.data(), b.data(), 3);
        return r;
    }
    const auto list = o.list("reserved");
    if (list.size() != 3) wg_fail("reserved must be three bytes");
    for (std::size_t i = 0; i < 3; ++i) {
        const int v = std::atoi(list[i].c_str());
        if (v < 0 || v > 255) wg_fail("reserved must be three bytes");
        r[i] = static_cast<char>(v);
    }
    return r;
}

PeerConfig parse_peer(const Opts& o, bool single) {
    PeerConfig p;
    p.server = o.str("server");
    const auto port = o.integer("port");
    if (p.server.empty() || port <= 0 || port > 65535) wg_fail("missing peer server or port");
    p.port = static_cast<std::uint16_t>(port);
    p.public_key = decode_key(o.str("public-key"), "public-key");
    if (!o.str("pre-shared-key").empty()) p.psk = decode_key(o.str("pre-shared-key"), "pre-shared-key");
    p.reserved = parse_reserved(o);
    for (const auto& a : o.list("allowed-ips")) p.allowed.push_back(parse_prefix(a));
    if (p.allowed.empty()) {
        if (!single) wg_fail("a peer needs allowed-ips");
        p.allowed.push_back(parse_prefix("0.0.0.0/0"));
        p.allowed.push_back(parse_prefix("::/0"));
    }
    return p;
}


// ------------------------------------------------------------ AmneziaWG
std::uint32_t random_in(std::uint32_t min, std::uint32_t max) {
    // amneziawg-go's RandomSizeInRange: [min, max) unless min == max.
    if (min >= max) return min;
    return min + static_cast<std::uint32_t>(crypto::random_u64() % (max - min));
}

struct MagicRange {
    std::uint32_t min = 0, max = 0;
    bool contains(std::uint32_t v) const { return min <= v && v <= max; }
};

// One tag of an i1..i5 / j1..j3 signature packet.
struct Tag {
    enum Kind { Static, Counter, Timestamp, Random, RandomChars, RandomDigits, Wait } kind = Static;
    Bytes value;
    int size = 0;  // bytes for the random tags, milliseconds for Wait
};
struct TagPacket {
    std::string name;  // "i1", "j2", ...
    std::vector<Tag> tags;
};

struct Awg {
    bool enabled = false;  // amnezia-wg-option given: also turns `reserved` off
    int jc = 0, jmin = 0, jmax = 0;
    std::array<int, 4> pad{};  // s1..s4: initiation, response, cookie reply, transport
    std::array<MagicRange, 4> type{{{1, 1}, {2, 2}, {3, 3}, {4, 4}}};
    std::vector<TagPacket> special, controlled;  // i1..i5, j1..j3
    std::int64_t itime = 0;                      // seconds

    // Version 3.
    bool v3 = false;
    Bytes header_key;  // 32 bytes, or empty
    MagicRange content_padding, rekey_after, rekey_timeout, reject_after, keepalive, max_attempts;  // {0,0}: unset
    bool random_trailers = false;
    std::vector<std::vector<Tag>> ipackets;  // i1..i5, v3 tags
};

bool is_set(const MagicRange& r) { return r.min || r.max; }

// v3's UintRange.PickOne: [min, max].
std::uint32_t pick(const MagicRange& r) {
    const std::uint64_t span = static_cast<std::uint64_t>(r.max) - r.min + 1;
    return r.min + static_cast<std::uint32_t>(crypto::random_u64() % span);
}

[[noreturn]] void awg_fail(const std::string& what) { wg_fail("amnezia-wg-option: " + what); }

int awg_int(const Opts& o, const char* key) {
    const std::string v = o.str(key);
    if (v.empty()) return 0;
    char* end = nullptr;
    const long long n = std::strtoll(v.c_str(), &end, 10);
    if (*end || n < INT32_MIN || n > INT32_MAX) awg_fail(std::string("invalid ") + key + ": " + v);
    return static_cast<int>(n);
}

std::uint32_t parse_u32(const std::string& key, const std::string& v) {
    char* end = nullptr;
    if (v.empty() || v[0] == '-' || v[0] == '+') awg_fail("invalid " + key + ": " + v);
    const unsigned long long n = std::strtoull(v.c_str(), &end, 10);
    if (*end || n > UINT32_MAX) awg_fail("invalid " + key + ": " + v);
    return static_cast<std::uint32_t>(n);
}

// amneziawg-go's ParseMagicHeader: "N" or "MIN-MAX".
MagicRange parse_magic(const std::string& key, const std::string& v) {
    const auto dash = v.find('-');
    if (dash == std::string::npos) {
        const auto n = parse_u32(key, v);
        return {n, n};
    }
    const std::string lo = v.substr(0, dash), hi = v.substr(dash + 1);
    if (lo.empty() || hi.empty()) awg_fail("invalid value for " + key + ": " + v + "; expected format: min-max");
    const MagicRange r{parse_u32(key, lo), parse_u32(key, hi)};
    if (r.min > r.max) awg_fail(key + ": min (" + std::to_string(r.min) + ") cannot be greater than max (" +
                                std::to_string(r.max) + ")");
    return r;
}

// amneziawg-go's ParseTagJunkGenerator.
TagPacket parse_tags(const std::string& key, const std::string& input) {
    TagPacket p;
    p.name = key;
    std::vector<std::string> parts;
    std::size_t start = 0;
    for (;;) {
        const auto lt = input.find('<', start);
        parts.push_back(input.substr(start, lt == std::string::npos ? std::string::npos : lt - start));
        if (lt == std::string::npos) break;
        start = lt + 1;
    }
    if (parts.size() <= 1) awg_fail("invalid " + key + ": empty input: " + input);
    bool counter = false, timestamp = false;
    for (std::size_t i = 1; i < parts.size(); ++i) {
        const std::string& part = parts[i];
        if (part.size() <= 1) awg_fail("invalid " + key + ": empty tag in input");
        if (std::count(part.begin(), part.end(), '>') != 1) awg_fail("invalid " + key + ": ill formated input: " + input);
        std::size_t k = 0;
        while (k < part.size() && std::isalpha(static_cast<unsigned char>(part[k]))) ++k;
        const std::string name = part.substr(0, k);
        std::string param;
        const auto gt = part.find('>');
        if (k < gt && std::isspace(static_cast<unsigned char>(part[k]))) {
            param = part.substr(k, gt - k);
            const auto a = param.find_first_not_of(" \t\r\n"), b = param.find_last_not_of(" \t\r\n");
            param = a == std::string::npos ? std::string() : param.substr(a, b - a + 1);
        } else if (k != gt) {
            awg_fail("invalid " + key + ": invalid tag: " + name);
        }
        Tag t;
        auto size_param = [&](const char* what) {
            char* end = nullptr;
            const long n = std::strtol(param.c_str(), &end, 10);
            if (param.empty() || *end) awg_fail("invalid " + key + ": " + what + ": parse int: " + param);
            return n;
        };
        if (name == "b") {
            if (param.rfind("0x", 0) != 0 && param.rfind("0X", 0) != 0)
                awg_fail("invalid " + key + ": gen: not correct hex: " + param);
            std::string hex = param.substr(2);
            if (hex.size() % 2) hex = "0" + hex;
            if (!crypto::unhex(hex, t.value)) awg_fail("invalid " + key + ": gen: hexToBytes: " + param);
            t.kind = Tag::Static;
        } else if (name == "c" || name == "t") {
            if (!param.empty()) awg_fail("invalid " + key + ": gen: " + name + " param needs to be empty: " + param);
            bool& seen = name == "c" ? counter : timestamp;
            if (seen) awg_fail("invalid " + key + ": tag " + name + " needs to be unique");
            seen = true;
            t.kind = name == "c" ? Tag::Counter : Tag::Timestamp;
        } else if (name == "r" || name == "rc" || name == "rd") {
            const long n = size_param("gen");
            if (n > 1000) awg_fail("invalid " + key + ": gen: size must be less than 1000");
            if (n < 0) awg_fail("invalid " + key + ": gen: negative size");
            t.kind = name == "r" ? Tag::Random : name == "rc" ? Tag::RandomChars : Tag::RandomDigits;
            t.size = static_cast<int>(n);
        } else if (name == "wt") {
            const long n = size_param("gen: timeout");
            if (n > 5000) awg_fail("invalid " + key + ": gen: timeout must be less than 5000ms");
            t.kind = Tag::Wait;
            t.size = static_cast<int>(std::max(0L, n));
        } else {
            awg_fail("invalid " + key + ": invalid tag: " + name);
        }
        p.tags.push_back(std::move(t));
    }
    return p;
}


// v3's UintRange.FromString: "N" or "LO-HI".
MagicRange parse_range_v3(const std::string& key, const std::string& v) {
    std::vector<std::string> parts;
    std::size_t start = 0;
    for (;;) {
        const auto dash = v.find('-', start);
        parts.push_back(v.substr(start, dash == std::string::npos ? std::string::npos : dash - start));
        if (dash == std::string::npos) break;
        start = dash + 1;
    }
    if (parts.size() > 2) awg_fail("failed to parse " + key + ": wrong format");
    MagicRange r;
    r.min = r.max = parse_u32(key, parts[0]);
    if (parts.size() == 2) r.max = parse_u32(key, parts[1]);
    if (r.max < r.min) awg_fail("failed to parse " + key + ": wrong range specified");
    return r;
}

// v3's newObfChain: b, t, r, rc, rd, d, ds, dz.
std::vector<Tag> parse_tags_v3(const std::string& key, const std::string& spec) {
    std::vector<Tag> out;
    std::vector<std::string> errs;
    std::size_t pos = 0;
    for (;;) {
        const auto lt = spec.find('<', pos);
        if (lt == std::string::npos) break;
        const auto gt = spec.find('>', lt);
        if (gt == std::string::npos) awg_fail("failed to parse " + key + ": missing enclosing >");
        std::vector<std::string> fields;
        {
            std::string f;
            for (std::size_t i = lt + 1; i < gt; ++i) {
                if (std::isspace(static_cast<unsigned char>(spec[i]))) {
                    if (!f.empty()) fields.push_back(std::move(f)), f.clear();
                } else {
                    f += spec[i];
                }
            }
            if (!f.empty()) fields.push_back(std::move(f));
        }
        pos = gt + 1;
        if (fields.empty()) {
            errs.push_back("empty tag");
            continue;
        }
        const std::string& name = fields[0];
        const std::string val = fields.size() > 1 ? fields[1] : std::string();
        auto length = [&](Tag& t) {
            char* end = nullptr;
            const long n = std::strtol(val.c_str(), &end, 10);
            if (val.empty() || *end || n < 0 || n > 65535) {
                errs.push_back("failed to build <" + name + ">: invalid length " + val);
                return false;
            }
            t.size = static_cast<int>(n);
            return true;
        };
        Tag t;
        if (name == "b") {
            std::string hex = val.rfind("0x", 0) == 0 ? val.substr(2) : val;
            if (hex.empty()) errs.push_back("failed to build <b>: empty argument");
            else if (hex.size() % 2) errs.push_back("failed to build <b>: odd amount of symbols");
            else if (!crypto::unhex(hex, t.value)) errs.push_back("failed to build <b>: invalid hex " + val);
            else out.push_back(std::move(t));
        } else if (name == "t") {
            t.kind = Tag::Timestamp;
            out.push_back(t);
        } else if (name == "r" || name == "rc" || name == "rd") {
            t.kind = name == "r" ? Tag::Random : name == "rc" ? Tag::RandomChars : Tag::RandomDigits;
            if (length(t)) out.push_back(t);
        } else if (name == "d" || name == "ds") {
            // The packet's data: an i-packet has none.
        } else if (name == "dz") {
            t.kind = Tag::Counter;  // the data's length, big-endian in `size` bytes: zeros here
            if (length(t)) out.push_back(t);
        } else {
            errs.push_back("unknown tag <" + name + ">");
        }
    }
    if (!errs.empty()) {
        std::string all;
        for (const auto& e : errs) all += (all.empty() ? "" : "; ") + e;
        awg_fail("failed to parse " + key + ": " + all);
    }
    return out;
}

Awg parse_awg_v3(const Opts& o) {
    Awg a;
    a.enabled = a.v3 = true;
    for (const char* k : {"j1", "j2", "j3", "itime"})
        if (!o.str(k).empty() && o.str(k) != "0") awg_fail(std::string(k) + " is not used by version 3");
    auto u32 = [&](const char* k) { return o.str(k).empty() ? 0u : parse_u32(k, o.str(k)); };
    a.jc = static_cast<int>(u32("jc"));
    a.jmin = static_cast<int>(u32("jmin"));
    a.jmax = static_cast<int>(u32("jmax"));
    if (a.jc > 0 && a.jmax < a.jmin)
        awg_fail("maxSize: " + std::to_string(a.jmax) + "; should be greater than minSize: " + std::to_string(a.jmin));
    const char* pads[] = {"s1", "s2", "s3", "s4"};
    for (int i = 0; i < 4; ++i) {
        const auto v = u32(pads[i]);
        if (v > 65535) awg_fail(std::string("failed to parse ") + pads[i] + ": value out of range");
        a.pad[static_cast<std::size_t>(i)] = static_cast<int>(v);
    }
    const char* heads[] = {"h1", "h2", "h3", "h4"};
    for (int i = 0; i < 4; ++i)
        if (!o.str(heads[i]).empty()) a.type[static_cast<std::size_t>(i)] = parse_range_v3(heads[i], o.str(heads[i]));
    for (int i = 0; i < 4; ++i)
        for (int j = i + 1; j < 4; ++j) {
            const auto &l = a.type[static_cast<std::size_t>(i)], &r = a.type[static_cast<std::size_t>(j)];
            if (l.min <= r.max && r.min <= l.max) awg_fail("headers must not overlap");
        }
    const std::string key = o.str("header-protection-key");
    if (!key.empty()) {
        a.header_key = base64_decode_any(key);
        if (a.header_key.empty()) awg_fail("decode header protection key");
        if (a.header_key.size() != 32)
            awg_fail("failed to set header_protection_key: hex string does not fit the slice");
        if (a.header_key == Bytes(32, '\0')) a.header_key.clear();  // a zero key is no key
    }
    if (!a.header_key.empty())
        for (int i = 0; i < 4; ++i)
            if (a.pad[static_cast<std::size_t>(i)] < 12)
                awg_fail("S" + std::to_string(i + 1) + " must be at least 12 to use header protection");
    auto range = [&](const char* yaml, MagicRange& r) {
        if (!o.str(yaml).empty()) r = parse_range_v3(yaml, o.str(yaml));
    };
    range("content-padding-addition", a.content_padding);
    range("rekey-after-time", a.rekey_after);
    range("rekey-timeout", a.rekey_timeout);
    range("reject-after-time", a.reject_after);
    range("keepalive-timeout", a.keepalive);
    range("max-handshake-attempts", a.max_attempts);
    a.random_trailers = o.boolean("random-trailers");
    for (const char* k : {"i1", "i2", "i3", "i4", "i5"}) {
        const std::string v = o.str(k);
        if (v.empty()) continue;
        auto tags = parse_tags_v3(k, v);
        if (!tags.empty()) a.ipackets.push_back(std::move(tags));
    }
    return a;
}

Awg parse_awg(const Opts& root) {
    const Opts o = root.sub("amnezia-wg-option");
    if (o.integer("version") == 3) return parse_awg_v3(o);
    for (const char* k : {"header-protection-key", "content-padding-addition", "rekey-after-time", "rekey-timeout",
                          "reject-after-time", "keepalive-timeout", "max-handshake-attempts"})
        if (!o.str(k).empty()) awg_fail(std::string(k) + " requires version 3");
    for (const char* k : {"random-trailers", "disable-cookies"})
        if (o.boolean(k)) awg_fail(std::string(k) + " requires version 3");
    Awg a;
    a.enabled = true;
    a.jc = awg_int(o, "jc");
    a.jmin = awg_int(o, "jmin");
    a.jmax = awg_int(o, "jmax");
    const char* pads[] = {"s1", "s2", "s3", "s4"};
    for (int i = 0; i < 4; ++i) {
        a.pad[i] = awg_int(o, pads[i]);
        if (a.pad[i] < 0) awg_fail(std::string(pads[i]) + " should be non negative");
    }
    if (a.jc < 0) awg_fail("JunkPacketCount should be non negative");
    if (a.jc > 0 && a.jmax == a.jmin) ++a.jmax;  // as amneziawg-go does, for the random size
    constexpr int kMaxSegment = 65535;
    if (a.jmax >= kMaxSegment)
        awg_fail("JunkPacketMaxSize: " + std::to_string(a.jmax) + "; should be smaller than maxSegmentSize: 65535");
    if (a.jmax < a.jmin)
        awg_fail("maxSize: " + std::to_string(a.jmax) + "; should be greater than minSize: " + std::to_string(a.jmin));
    const char* heads[] = {"h1", "h2", "h3", "h4"};
    for (int i = 0; i < 4; ++i) {
        const std::string v = o.str(heads[i]);
        if (v.empty()) continue;
        const MagicRange r = parse_magic(heads[i], v);
        if (r.min > 4) a.type[i] = r;  // 0..4 keep the WireGuard type
    }
    auto sorted = a.type;
    std::sort(sorted.begin(), sorted.end(), [](const MagicRange& x, const MagicRange& y) { return x.min < y.min; });
    for (int i = 0; i < 3; ++i) {
        if (sorted[i].min == sorted[i + 1].min) awg_fail("magic headers should differ");
        if (sorted[i].max >= sorted[i + 1].min)
            awg_fail("magic headers shouldn't overlap; " + std::to_string(sorted[i].max) + " > " +
                     std::to_string(sorted[i + 1].min));
    }
    const std::size_t base[] = {kInitiationSize, kResponseSize, kCookieReplySize, kDataHeader + kTag};
    const char* names[] = {"init", "response", "cookie", "trans"};
    std::string sizes;
    for (int i = 0; i < 4; ++i) {
        const std::size_t total = base[i] + static_cast<std::size_t>(a.pad[i]);
        if (total >= kMaxSegment)
            awg_fail(std::string(names[i]) + " size + junkSize:" + std::to_string(a.pad[i]) +
                     "; should be smaller than maxSegmentSize: 65535");
        for (int j = 0; j < i; ++j)
            if (base[j] + static_cast<std::size_t>(a.pad[j]) == total)
                awg_fail("new sizes should differ; init: " + std::to_string(base[0] + a.pad[0]) +
                         "; response: " + std::to_string(base[1] + a.pad[1]) +
                         "; cookie: " + std::to_string(base[2] + a.pad[2]) +
                         "; trans: " + std::to_string(base[3] + a.pad[3]));
    }
    for (const char* k : {"i1", "i2", "i3", "i4", "i5"}) {
        const std::string v = o.str(k);
        if (!v.empty()) a.special.push_back(parse_tags(k, v));
    }
    for (const char* k : {"j1", "j2", "j3"}) {
        const std::string v = o.str(k);
        if (!v.empty()) a.controlled.push_back(parse_tags(k, v));
    }
    // The signature packets have to be numbered from 1 without gaps.
    for (const auto* list : {&a.special, &a.controlled}) {
        std::vector<bool> seen(list->size(), false);
        for (const auto& p : *list) {
            const auto idx = static_cast<std::size_t>(p.name[1] - '0');
            if (idx > list->size()) awg_fail("handshake handler validate: junk packet index should be consecutive");
            seen[idx - 1] = true;
        }
        for (bool b : seen)
            if (!b) awg_fail("handshake handler validate: junk packet index should be consecutive");
    }
    a.itime = o.integer("itime");
    return a;
}

std::string strip_prefix(const std::string& ip) { return ip.substr(0, ip.find('/')); }

struct Config {
    Bytes private_key;
    Bytes public_key;  // ours
    std::string ip4, ip6;
    int mtu = 1408;
    int persistent_keepalive = 0;
    bool remote_dns = false;
    std::vector<std::string> dns;
    std::vector<PeerConfig> peers;
    Awg awg;
};

// --------------------------------------------------------------- device
struct Keypair {
    Keypair(std::string_view send_key, std::string_view recv_key) : send(send_key, true), recv(recv_key, false) {}
    std::uint32_t local_index = 0, remote_index = 0;
    DataCipher send, recv;
    std::uint64_t send_counter = 0;
    ReplayFilter replay;
    Clock::time_point created = Clock::now();
};

struct Peer {
    PeerConfig cfg;
    sockaddr_storage addr{};
    socklen_t addr_len = 0;
    int fd = -1;
    Bytes mac1_key, cookie_key;  // derived from the peer's public key

    // Handshake in flight.
    bool handshaking = false;
    std::uint32_t pending_index = 0;
    Bytes eph_priv, chain, hash;
    Bytes last_mac1;
    Clock::time_point handshake_started{}, initiation_sent{};
    Clock::duration retry_after{};  // the rekey timeout picked for this initiation
    std::uint32_t attempts = 0, max_attempts = 0;
    std::atomic<std::uint32_t> udp_window{500};  // AmneziaWG v3: largest datagram seen, for trailers
    std::string handshake_error;

    Bytes cookie;
    Clock::time_point cookie_time{};

    std::shared_ptr<Keypair> current, previous;
    Clock::time_point last_sent{}, last_received{};
    std::condition_variable cv;
};

class Device {
public:
    Device(const Config& cfg, Deadline dl) : cfg_(cfg) {
        static_ = cfg_.private_key;
        const Bytes our_mac1 = hash({kLabelMac1, cfg_.public_key});
        our_mac1_key_ = our_mac1;
        for (const auto& pc : cfg_.peers) {
            auto p = std::make_unique<Peer>();
            p->cfg = pc;
            p->mac1_key = hash({kLabelMac1, pc.public_key});
            p->cookie_key = hash({kLabelCookie, pc.public_key});
            resolve(*p, dl);
            peers_.push_back(std::move(p));
        }
        nic_ = netstack::Nic::create([this](const char* pkt, std::size_t n) { send_ip(pkt, n); }, cfg_.ip4, cfg_.ip6,
                                     cfg_.mtu);
        thread_ = std::thread([this] { loop(); });
    }

    ~Device() {
        stop_ = true;
        if (thread_.joinable()) thread_.join();
        nic_->shutdown();
        if (fd4_ >= 0) ::close(fd4_);
        if (fd6_ >= 0) ::close(fd6_);
    }

    netstack::Nic& nic() { return *nic_; }
    const Config& config() const { return cfg_; }

    // Waits for a session with the peer that routes `ip`.
    void ready_for(const std::string& ip, Deadline dl) {
        unsigned char raw[16];
        bool v6 = false;
        if (inet_pton(AF_INET, ip.c_str(), raw) != 1) {
            if (inet_pton(AF_INET6, ip.c_str(), raw) != 1) wg_fail("not an IP address: " + ip);
            v6 = true;
        }
        Peer* p = route(v6, raw);
        if (!p) wg_fail("no peer allows " + ip);
        std::unique_lock lk(mu_);
        while (!usable(*p)) {
            if (!p->handshaking) start_handshake(*p);
            if (p->cv.wait_until(lk, dl) == std::cv_status::timeout && !usable(*p))
                throw NetError(NetError::Kind::Timeout, "wireguard: handshake timeout");
            if (!p->handshaking && !usable(*p))
                throw NetError(NetError::Kind::Refused, "wireguard: handshake failed: " + p->handshake_error);
        }
    }

private:
    bool usable(const Peer& p) const {
        return p.current && Clock::now() - p.current->created < reject_after() &&
               p.current->send_counter < kRejectAfterMessages;
    }

    int socket_for(int family) {
        int& fd = family == AF_INET6 ? fd6_ : fd4_;
        if (fd >= 0) return fd;
        fd = ::socket(family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (fd < 0) wg_fail("cannot open a UDP socket");
        const int buf = 4 << 20;
        ::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf, sizeof buf);
        ::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buf, sizeof buf);
        return fd;
    }

    void resolve(Peer& p, Deadline dl) {
        const auto ips = net::resolve_system(p.cfg.server, net::Network::Tcp, dl);
        for (const auto& ip : ips) {
            auto* a4 = reinterpret_cast<sockaddr_in*>(&p.addr);
            auto* a6 = reinterpret_cast<sockaddr_in6*>(&p.addr);
            if (inet_pton(AF_INET, ip.c_str(), &a4->sin_addr) == 1) {
                a4->sin_family = AF_INET;
                a4->sin_port = htons(p.cfg.port);
                p.addr_len = sizeof(sockaddr_in);
                p.fd = socket_for(AF_INET);
                return;
            }
            if (inet_pton(AF_INET6, ip.c_str(), &a6->sin6_addr) == 1) {
                a6->sin6_family = AF_INET6;
                a6->sin6_port = htons(p.cfg.port);
                p.addr_len = sizeof(sockaddr_in6);
                p.fd = socket_for(AF_INET6);
                return;
            }
        }
        throw NetError(NetError::Kind::Resolve, "wireguard: cannot resolve " + p.cfg.server);
    }

    Peer* route(bool v6, const unsigned char* ip) {
        // Longest matching allowed-ips prefix wins.
        Peer* best = nullptr;
        int best_bits = -1;
        for (auto& p : peers_)
            for (const auto& a : p->cfg.allowed)
                if (a.bits > best_bits && a.contains(v6, ip)) {
                    best = p.get();
                    best_bits = a.bits;
                }
        return best;
    }

    // Timings (AmneziaWG v3 can set them; WireGuard's otherwise).
    Clock::duration rekey_after() const {
        const auto& r = cfg_.awg.rekey_after;
        return is_set(r) ? Clock::duration(seconds(pick(r))) : Clock::duration(kRekeyAfterTime);
    }
    Clock::duration reject_after() const {
        const auto& r = cfg_.awg.reject_after;
        return is_set(r) ? Clock::duration(seconds(r.max)) : Clock::duration(kRejectAfterTime);
    }
    Clock::duration rekey_timeout() const {
        const auto& r = cfg_.awg.rekey_timeout;
        return is_set(r) ? Clock::duration(seconds(pick(r))) : Clock::duration(kRekeyTimeout);
    }
    Clock::duration keepalive_timeout() const {
        const auto& r = cfg_.awg.keepalive;
        return is_set(r) ? Clock::duration(seconds(pick(r))) : Clock::duration(kKeepaliveTimeout);
    }

    // AmneziaWG v3: ChaCha20 keystream for header protection, nonce = the
    // first 12 bytes of the datagram (its padding).
    Bytes header_keystream(const char* nonce, std::size_t n) const {
        Bytes ks(n, '\0');
        unsigned char iv[16] = {0};
        std::memcpy(iv + 4, nonce, 12);
        EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
        int len = 0;
        const bool ok =
            ctx &&
            EVP_EncryptInit_ex(ctx, EVP_chacha20(), nullptr,
                               reinterpret_cast<const unsigned char*>(cfg_.awg.header_key.data()), iv) == 1 &&
            EVP_EncryptUpdate(ctx, reinterpret_cast<unsigned char*>(ks.data()), &len,
                              reinterpret_cast<const unsigned char*>(ks.data()), static_cast<int>(n)) == 1;
        EVP_CIPHER_CTX_free(ctx);
        if (!ok) throw std::runtime_error("wireguard: ChaCha20 unavailable");
        return ks;
    }

    // v3 i1..i5 packets.
    static Bytes v3_packet(const std::vector<Tag>& tags) {
        Bytes out;
        for (const auto& t : tags) {
            switch (t.kind) {
            case Tag::Static: out += t.value; break;
            case Tag::Timestamp: {
                const auto v = static_cast<std::uint32_t>(
                    std::chrono::duration_cast<seconds>(std::chrono::system_clock::now().time_since_epoch()).count());
                for (int i = 3; i >= 0; --i) out += static_cast<char>(v >> (8 * i));
                break;
            }
            case Tag::Random: out += crypto::random_bytes(static_cast<std::size_t>(t.size)); break;
            case Tag::RandomChars:
                for (unsigned char c : crypto::random_bytes(static_cast<std::size_t>(t.size)))
                    out += "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"[c % 52];
                break;
            case Tag::RandomDigits:
                for (unsigned char c : crypto::random_bytes(static_cast<std::size_t>(t.size)))
                    out += static_cast<char>('0' + c % 10);
                break;
            case Tag::Counter: out.append(static_cast<std::size_t>(t.size), '\0'); break;  // <dz N> of no data
            case Tag::Wait: break;
            }
        }
        return out;
    }

    // v3: padding in front, then the message with its header protected, and
    // for handshake messages an optional random trailer.
    void v3_wrap(Peer& p, Bytes& msg, int kind) {
        const auto& a = cfg_.awg;
        const auto pad = static_cast<std::size_t>(a.pad[static_cast<std::size_t>(kind)]);
        Bytes nonce_src = crypto::random_bytes(pad);
        if (!a.header_key.empty()) {
            const std::size_t n = kind == 3 ? kDataHeader : msg.size();
            const Bytes ks = header_keystream(nonce_src.data(), n);
            for (std::size_t i = 0; i < n; ++i) msg[i] = static_cast<char>(msg[i] ^ ks[i]);
        }
        msg.insert(0, nonce_src);
        if (kind != 3 && a.random_trailers) {
            const std::size_t size = msg.size(), window = p.udp_window;
            if (window > size) msg += crypto::random_bytes(static_cast<std::size_t>(crypto::random_u64() % (window - size)));
        }
    }

    void raw_send(Peer& p, const Bytes& b) {
        ::sendto(p.fd, b.data(), b.size(), MSG_DONTWAIT, reinterpret_cast<const sockaddr*>(&p.addr), p.addr_len);
    }

    // Sends a protocol message; `kind` (0..3) picks the AmneziaWG padding.
    void transmit(Peer& p, Bytes& msg, int kind) {
        const auto& a = cfg_.awg;
        if (!a.enabled) {
            if (msg.size() >= 4) std::memcpy(msg.data() + 1, p.cfg.reserved.data(), 3);
            raw_send(p, msg);
        } else if (a.v3) {
            v3_wrap(p, msg, kind);
            raw_send(p, msg);
        } else {
            const int pad = a.pad[static_cast<std::size_t>(kind)];
            if (pad > 0) msg.insert(0, crypto::random_bytes(static_cast<std::size_t>(pad)));
            raw_send(p, msg);
            ++awg_counter_;
        }
        p.last_sent = Clock::now();
    }

    // The message type for kind 0..3 (initiation .. transport).
    std::uint32_t msg_type(int kind) const {
        const auto& r = cfg_.awg.type[static_cast<std::size_t>(kind)];
        return cfg_.awg.v3 ? pick(r) : random_in(r.min, r.max);
    }

    // AmneziaWG: the signature (i1..i5, or else j1..j3) and junk packets
    // that go out before an initiation. Returns how long the <wt> tags make
    // amneziawg-go wait before sending them with the initiation.
    std::vector<Bytes> awg_prelude(std::chrono::milliseconds& wait) {
        const auto& a = cfg_.awg;
        std::vector<Bytes> out;
        if (!a.enabled) return out;
        if (a.v3) {
            for (const auto& ip : a.ipackets) out.push_back(v3_packet(ip));
            for (int i = 0; i < a.jc; ++i) {
                const auto span = static_cast<std::uint32_t>(a.jmax - a.jmin);
                const auto size = static_cast<std::size_t>(a.jmin) + (span ? crypto::random_u64() % span : 0);
                out.push_back(crypto::random_bytes(size));
            }
            return out;
        }
        const std::vector<TagPacket>* tags = nullptr;
        if (!a.special.empty()) {
            const auto now = Clock::now();
            if (!special_sent_) {
                special_sent_ = true;
                tags = &a.special;
            } else if (now > next_special_) {
                tags = &a.special;
            }
            if (tags) next_special_ = now + seconds(a.itime);
        }
        if (!tags && !a.controlled.empty()) tags = &a.controlled;
        if (tags) {
            for (const auto& tp : *tags) {
                Bytes pkt;
                for (const auto& t : tp.tags) {
                    switch (t.kind) {
                    case Tag::Static: pkt += t.value; break;
                    case Tag::Counter:
                    case Tag::Timestamp: {
                        const std::uint64_t v =
                            t.kind == Tag::Counter
                                ? awg_counter_
                                : static_cast<std::uint64_t>(std::chrono::duration_cast<seconds>(
                                                                 std::chrono::system_clock::now().time_since_epoch())
                                                                 .count());
                        for (int i = 7; i >= 0; --i) pkt += static_cast<char>(v >> (8 * i));
                        break;
                    }
                    case Tag::Random: pkt += crypto::random_bytes(static_cast<std::size_t>(t.size)); break;
                    case Tag::RandomChars:
                    case Tag::RandomDigits: {
                        static constexpr char kAlnum[] =
                            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
                        for (unsigned char c : crypto::random_bytes(static_cast<std::size_t>(t.size)))
                            pkt += t.kind == Tag::RandomDigits ? static_cast<char>('0' + c % 10) : kAlnum[c % 62];
                        break;
                    }
                    case Tag::Wait: wait += std::chrono::milliseconds(t.size); break;
                    }
                }
                out.push_back(std::move(pkt));
                --awg_counter_;  // as amneziawg-go counts them
            }
            awg_counter_ += static_cast<std::uint64_t>(a.jc);
        }
        for (int i = 0; i < a.jc; ++i)
            out.push_back(crypto::random_bytes(
                random_in(static_cast<std::uint32_t>(a.jmin), static_cast<std::uint32_t>(a.jmax))));
        return out;
    }

    std::uint32_t new_index() {
        for (;;) {
            const auto i = static_cast<std::uint32_t>(crypto::random_u64());
            if (!i) continue;
            bool used = false;
            for (auto& p : peers_)
                used |= p->pending_index == i || (p->current && p->current->local_index == i) ||
                        (p->previous && p->previous->local_index == i);
            if (!used) return i;
        }
    }

    // Under mu_.
    void start_handshake(Peer& p) {
        p.handshaking = true;
        p.handshake_error.clear();
        p.handshake_started = Clock::now();
        p.attempts = 0;
        p.max_attempts = is_set(cfg_.awg.max_attempts) ? pick(cfg_.awg.max_attempts) : 0;
        send_initiation(p);
    }

    void send_initiation(Peer& p) {
        Bytes chain = hash({kConstruction});
        Bytes h = hash({chain, kIdentifier});
        h = hash({h, p.cfg.public_key});
        const auto eph = crypto::x25519_generate();
        chain = kdf(chain, eph.pub, 1)[0];
        h = hash({h, eph.pub});
        auto k = kdf(chain, dh(eph.priv, p.cfg.public_key), 2);
        chain = k[0];
        const Bytes enc_static = aead_seal(k[1], 0, cfg_.public_key, h);
        h = hash({h, enc_static});
        k = kdf(chain, dh(static_, p.cfg.public_key), 2);
        chain = k[0];
        const Bytes enc_time = aead_seal(k[1], 0, tai64n(), h);
        h = hash({h, enc_time});

        p.pending_index = new_index();
        Bytes msg(kInitiationSize, '\0');
        put_le32(&msg[0], msg_type(0));
        put_le32(&msg[4], p.pending_index);
        std::memcpy(&msg[8], eph.pub.data(), 32);
        std::memcpy(&msg[40], enc_static.data(), 48);
        std::memcpy(&msg[88], enc_time.data(), 28);
        const Bytes m1 = mac16(p.mac1_key, std::string_view(msg).substr(0, 116));
        std::memcpy(&msg[116], m1.data(), 16);
        if (!p.cookie.empty() && Clock::now() - p.cookie_time < kCookieLifetime) {
            const Bytes m2 = mac16(p.cookie, std::string_view(msg).substr(0, 132));
            std::memcpy(&msg[132], m2.data(), 16);
        }
        p.last_mac1 = m1;
        p.eph_priv = eph.priv;
        p.chain = chain;
        p.hash = h;
        p.initiation_sent = Clock::now();
        p.retry_after = rekey_timeout();
        std::chrono::milliseconds wait{0};
        auto pre = awg_prelude(wait);
        if (wait.count() > 0) {
            // amneziawg-go sleeps for <wt> while it builds these packets and
            // then sends them all; the loop sends them when the wait is over.
            if (cfg_.awg.pad[0] > 0) msg.insert(0, crypto::random_bytes(static_cast<std::size_t>(cfg_.awg.pad[0])));
            pre.push_back(std::move(msg));
            delayed_.push_back({Clock::now() + wait, &p, std::move(pre)});
            return;
        }
        for (const auto& j : pre) raw_send(p, j);
        transmit(p, msg, 0);
    }

    // Under mu_. Returns the peer whose handshake completed.
    Peer* on_response(Bytes& msg) {
        const std::uint32_t receiver = le32(&msg[8]);
        Peer* p = nullptr;
        for (auto& q : peers_)
            if (q->handshaking && q->pending_index == receiver) p = q.get();
        if (!p) return nullptr;
        if (mac16(our_mac1_key_, std::string_view(msg).substr(0, 60)) != std::string_view(msg).substr(60, 16))
            return nullptr;
        const Bytes eph_r = msg.substr(12, 32);
        Bytes chain = kdf(p->chain, eph_r, 1)[0];
        Bytes h = hash({p->hash, eph_r});
        const Bytes s1 = crypto::x25519_shared(p->eph_priv, eph_r);
        const Bytes s2 = crypto::x25519_shared(static_, eph_r);
        if (s1.size() != 32 || s2.size() != 32) return nullptr;
        chain = kdf(chain, s1, 1)[0];
        chain = kdf(chain, s2, 1)[0];
        const auto k = kdf(chain, p->cfg.psk, 3);
        chain = k[0];
        h = hash({h, k[1]});
        Bytes empty;
        if (!aead_open(k[2], 0, std::string_view(msg).substr(44, 16), h, empty)) return nullptr;
        const auto keys = kdf(chain, "", 2);
        auto kp = std::make_shared<Keypair>(keys[0], keys[1]);
        kp->local_index = p->pending_index;
        kp->remote_index = le32(&msg[4]);
        p->previous = std::move(p->current);
        p->current = std::move(kp);
        p->handshaking = false;
        p->pending_index = 0;
        p->eph_priv.clear();
        p->cv.notify_all();
        return p;
    }

    void on_cookie(const Bytes& msg) {
        const std::uint32_t receiver = le32(&msg[4]);
        for (auto& p : peers_) {
            if (!p->handshaking || p->pending_index != receiver || p->last_mac1.empty()) continue;
            auto a = crypto::make_aead("xchacha20-poly1305", p->cookie_key);
            Bytes cookie;
            if (!a || !a->open(std::string_view(msg).substr(8, 24), std::string_view(msg).substr(32, 32), cookie,
                               p->last_mac1))
                return;
            p->cookie = cookie;
            p->cookie_time = Clock::now();
            return;
        }
    }

    // Encrypts one IP packet (or a keepalive when n == 0). Under mu_.
    bool send_data(Peer& p, const char* pkt, std::size_t n) {
        if (!usable(p)) return false;
        auto& kp = *p.current;
        std::size_t padded = (n + 15) & ~std::size_t{15};
        if (padded > static_cast<std::size_t>(cfg_.mtu)) padded = std::max(n, static_cast<std::size_t>(cfg_.mtu));
        if (cfg_.awg.v3) {
            // Content padding or a random trailer inside the encryption, up
            // to the largest datagram seen so far, else to a multiple of 16.
            const auto& a = cfg_.awg;
            const std::size_t size = n + kDataHeader + kTag + static_cast<std::size_t>(a.pad[3]);
            if (p.udp_window < size) p.udp_window = static_cast<std::uint32_t>(size);
            const std::size_t window = p.udp_window;
            const std::size_t room = window > size ? window - size : 0;
            if (is_set(a.content_padding)) padded = n + std::min<std::size_t>(pick(a.content_padding), room);
            else if (a.random_trailers) padded = n + (room ? crypto::random_u64() % room : 0);
        }
        Bytes plain(padded, '\0');
        if (n) std::memcpy(plain.data(), pkt, n);
        Bytes msg(kDataHeader + padded + kTag, '\0');
        put_le32(&msg[0], msg_type(3));
        put_le32(&msg[4], kp.remote_index);
        const std::uint64_t counter = kp.send_counter++;
        for (int i = 0; i < 8; ++i) msg[8 + i] = static_cast<char>(counter >> (8 * i));
        kp.send.seal(counter, plain.data(), padded, msg.data() + kDataHeader);
        transmit(p, msg, 3);
        return true;
    }

    // Called by the stack (under its lock) for each outgoing IP packet.
    void send_ip(const char* pkt, std::size_t n) {
        if (n < 20) return;
        const int version = static_cast<unsigned char>(pkt[0]) >> 4;
        Peer* p = nullptr;
        if (version == 4) p = route(false, reinterpret_cast<const unsigned char*>(pkt + 16));
        else if (version == 6 && n >= 40) p = route(true, reinterpret_cast<const unsigned char*>(pkt + 24));
        if (!p) return;
        std::lock_guard lk(mu_);
        if (!send_data(*p, pkt, n)) {
            if (!p->handshaking) start_handshake(*p);
            return;
        }
        if (!p->handshaking && (Clock::now() - p->current->created >= rekey_after() ||
                                p->current->send_counter >= kRekeyAfterMessages))
            start_handshake(*p);
    }

    // Returns the plaintext IP packet, or empty for keepalives and drops.
    Bytes on_data(const Bytes& msg, Peer*& from) {
        const std::uint32_t receiver = le32(&msg[4]);
        const std::uint64_t counter = le64(&msg[8]);
        std::shared_ptr<Keypair> kp;
        for (auto& p : peers_) {
            for (auto* k : {&p->current, &p->previous})
                if (*k && (*k)->local_index == receiver) {
                    kp = *k;
                    from = p.get();
                }
        }
        if (!kp || Clock::now() - kp->created >= reject_after()) return {};
        const std::size_t n = msg.size() - kDataHeader - kTag;
        Bytes plain(n, '\0');
        if (!kp->recv.open(counter, msg.data() + kDataHeader, n, plain.data())) return {};
        if (!kp->replay.accept(counter)) return {};
        from->last_received = Clock::now();
        if (plain.empty()) return {};
        // Strip the padding and check the source against allowed-ips.
        const int version = static_cast<unsigned char>(plain[0]) >> 4;
        std::size_t len = 0;
        if (version == 4 && n >= 20) {
            len = (static_cast<unsigned char>(plain[2]) << 8) | static_cast<unsigned char>(plain[3]);
            if (route(false, reinterpret_cast<const unsigned char*>(plain.data() + 12)) != from) return {};
        } else if (version == 6 && n >= 40) {
            len = 40 + ((static_cast<unsigned char>(plain[4]) << 8) | static_cast<unsigned char>(plain[5]));
            if (route(true, reinterpret_cast<const unsigned char*>(plain.data() + 8)) != from) return {};
        }
        if (len == 0 || len > n) return {};
        plain.resize(len);
        return plain;
    }

    void timers() {
        std::lock_guard lk(mu_);
        const auto now = Clock::now();
        for (auto& pp : peers_) {
            Peer& p = *pp;
            if (p.handshaking) {
                const bool give_up = p.max_attempts ? p.attempts > p.max_attempts
                                                    : now - p.handshake_started >= kRekeyAttemptTime;
                if (give_up) {
                    p.handshaking = false;
                    p.handshake_error = "no response from the peer";
                    p.cv.notify_all();
                } else if (now - p.initiation_sent >= p.retry_after) {
                    ++p.attempts;
                    send_initiation(p);
                }
            }
            if (!usable(p)) continue;
            if (cfg_.persistent_keepalive > 0 && now - p.last_sent >= seconds(cfg_.persistent_keepalive)) {
                send_data(p, nullptr, 0);
            } else if (p.last_received > p.last_sent && now - p.last_sent >= keepalive_timeout()) {
                send_data(p, nullptr, 0);
            }
        }
    }

    void loop() {
        Bytes buf(65536, '\0');
        auto last_timers = Clock::now();
        while (!stop_) {
            pollfd fds[2];
            int nfds = 0;
            for (int fd : {fd4_, fd6_})
                if (fd >= 0) fds[nfds++] = {fd, POLLIN, 0};
            ::poll(fds, static_cast<nfds_t>(nfds), 50);
            for (int i = 0; i < nfds; ++i) {
                if (!(fds[i].revents & POLLIN)) continue;
                for (int burst = 0; burst < 256; ++burst) {
                    const ssize_t got = ::recv(fds[i].fd, buf.data(), buf.size(), MSG_DONTWAIT);
                    if (got < 4) break;
                    handle(Bytes(buf.data(), static_cast<std::size_t>(got)));
                }
            }
            if (!delayed_.empty()) flush_delayed();
            if (Clock::now() - last_timers >= std::chrono::milliseconds(100)) {
                last_timers = Clock::now();
                timers();
            }
        }
    }

    void flush_delayed() {
        std::lock_guard lk(mu_);
        const auto now = Clock::now();
        while (!delayed_.empty() && delayed_.front().due <= now) {
            auto& d = delayed_.front();
            for (const auto& b : d.packets) raw_send(*d.peer, b);
            ++awg_counter_;
            d.peer->last_sent = now;
            delayed_.pop_front();
        }
    }

    // AmneziaWG: tells the message kind by size and type field, and strips
    // the padding. Returns 0 for anything else.
    std::uint8_t awg_classify(Bytes& msg) {
        const auto& a = cfg_.awg;
        if (a.v3) return v3_classify(msg);
        auto is = [&](int kind, std::size_t base) {
            const auto pad = static_cast<std::size_t>(a.pad[static_cast<std::size_t>(kind)]);
            return msg.size() >= pad + 4 && (base == 0 || msg.size() == base + pad) &&
                   a.type[static_cast<std::size_t>(kind)].contains(le32(msg.data() + pad));
        };
        std::uint8_t type = 0;
        int kind = -1;
        if (is(1, kResponseSize)) type = kResponse, kind = 1;
        else if (is(2, kCookieReplySize)) type = kCookieReply, kind = 2;
        else if (is(0, kInitiationSize)) return 0;  // we never answer initiations
        else if (is(3, 0)) type = kData, kind = 3;
        else return 0;
        msg.erase(0, static_cast<std::size_t>(a.pad[static_cast<std::size_t>(kind)]));
        return type;
    }

    // v3's DeterminePacketTypeAndPadding, then header protection removed.
    std::uint8_t v3_classify(Bytes& msg) {
        const auto& a = cfg_.awg;
        if (msg.size() < kDataHeader + kTag) return 0;
        Bytes ks;
        if (!a.header_key.empty()) ks = header_keystream(msg.data(), kInitiationSize);
        auto type_at = [&](std::size_t pad) {
            std::uint32_t t = le32(msg.data() + pad);
            if (!ks.empty()) t ^= le32(ks.data());
            return t;
        };
        const std::size_t sizes[] = {kInitiationSize, kResponseSize, kCookieReplySize, kDataHeader + kTag};
        const std::uint8_t types[] = {kInitiation, kResponse, kCookieReply, kData};
        for (int kind = 0; kind < 4; ++kind) {
            const auto pad = static_cast<std::size_t>(a.pad[static_cast<std::size_t>(kind)]);
            const std::size_t want = pad + sizes[kind];
            const bool fits = kind == 3 ? msg.size() >= want
                                        : msg.size() == want || (a.random_trailers && msg.size() > want);
            if (!fits || !a.type[static_cast<std::size_t>(kind)].contains(type_at(pad))) continue;
            if (kind == 0) return 0;  // we never answer initiations
            msg.erase(0, pad);
            if (kind != 3) msg.resize(sizes[kind]);
            if (!ks.empty()) {
                const std::size_t n = kind == 3 ? kDataHeader : sizes[kind];
                for (std::size_t i = 0; i < n; ++i) msg[i] = static_cast<char>(msg[i] ^ ks[i]);
            }
            if (kind == 3) {
                // The peer's datagrams set how large our trailers may be.
                const auto seen = static_cast<std::uint32_t>(msg.size() + pad - kTag);
                for (auto& peer : peers_)
                    if (peer->udp_window < seen) peer->udp_window = seen;
            }
            return types[kind];
        }
        return 0;
    }

    void handle(Bytes msg) {
        std::uint8_t type;
        if (cfg_.awg.enabled) {
            type = awg_classify(msg);
            if (!type) return;
        } else {
            // Reserved bytes (WARP) are not part of the protocol.
            std::memset(msg.data() + 1, 0, 3);
            type = static_cast<std::uint8_t>(msg[0]);
        }
        if (type == kData && msg.size() >= kDataHeader + kTag) {
            Bytes ip;
            {
                std::lock_guard lk(mu_);
                Peer* from = nullptr;
                ip = on_data(msg, from);
            }
            if (!ip.empty()) nic_->input(ip.data(), ip.size());
            return;
        }
        std::lock_guard lk(mu_);
        if (type == kResponse && msg.size() == kResponseSize) {
            if (Peer* p = on_response(msg)) send_data(*p, nullptr, 0);  // confirms the session
        } else if (type == kCookieReply && msg.size() == kCookieReplySize) {
            on_cookie(msg);
        }
    }

    Config cfg_;
    Bytes static_;
    Bytes our_mac1_key_;
    std::vector<std::unique_ptr<Peer>> peers_;
    netstack::NicPtr nic_;
    int fd4_ = -1, fd6_ = -1;
    struct Delayed {
        Clock::time_point due;
        Peer* peer;
        std::vector<Bytes> packets;
    };
    std::deque<Delayed> delayed_;
    std::uint64_t awg_counter_ = 0;  // amneziawg-go's packet counter, for <c>
    bool special_sent_ = false;
    Clock::time_point next_special_{};
    std::mutex mu_;
    std::atomic<bool> stop_{false};
    std::thread thread_;
};

// Resolves a target host to an address inside the tunnel's families.
std::string pick_address(const std::vector<std::string>& ips, const netstack::Nic& nic) {
    for (const auto& ip : ips) {
        const bool v6 = ip.find(':') != std::string::npos;
        if (v6 ? nic.has_ip6() : nic.has_ip4()) return ip;
    }
    return {};
}

class WireGuard;

class WgPacketConn final : public net::PacketConn {
public:
    WgPacketConn(WireGuard& wg, std::shared_ptr<Device> dev, net::PacketConnPtr inner)
        : wg_(wg), dev_(std::move(dev)), inner_(std::move(inner)) {}
    void send_to(const void* buf, std::size_t n, const net::Endpoint& to, Deadline dl) override;
    std::size_t recv_from(void* buf, std::size_t n, net::Endpoint& from, Deadline dl) override {
        return inner_->recv_from(buf, n, from, dl);
    }
    void close() override { inner_->close(); }

private:
    WireGuard& wg_;
    std::shared_ptr<Device> dev_;
    net::PacketConnPtr inner_;
};

class WireGuard final : public Outbound {
public:
    explicit WireGuard(Config cfg, bool udp) : cfg_(std::move(cfg)), udp_(udp) {}

    std::string type_name() const override { return "WireGuard"; }
    bool supports_udp() const override { return udp_; }

    StreamPtr dial(const std::string& host, std::uint16_t port, Deadline dl) override {
        auto dev = device(dl);
        const std::string ip = resolve(*dev, host, dl);
        dev->ready_for(ip, dl);
        return dev->nic().tcp_connect(ip, port, dl, dev);
    }

    PacketConnPtr listen_packet(Deadline dl) override {
        auto dev = device(dl);
        auto inner = dev->nic().udp_open(dev);
        return std::make_unique<WgPacketConn>(*this, dev, std::move(inner));
    }

    std::string resolve(Device& dev, const std::string& host, Deadline dl) {
        std::string ip;
        if (net::is_ip_literal(host)) {
            ip = host;
            if (ip.size() > 2 && ip.front() == '[') ip = ip.substr(1, ip.size() - 2);
        } else if (cfg_.remote_dns && !cfg_.dns.empty()) {
            ip = pick_address(tunnel_lookup(dev, host, dl), dev.nic());
        } else {
            ip = pick_address(net::resolve_system(host, net::Network::Tcp, dl), dev.nic());
        }
        if (ip.empty()) throw NetError(NetError::Kind::Resolve, "wireguard: cannot resolve " + host);
        return ip;
    }

private:
    std::shared_ptr<Device> device(Deadline dl) {
        std::lock_guard lk(mu_);
        if (!dev_) dev_ = std::make_shared<Device>(cfg_, dl);
        return dev_;
    }

    std::vector<std::string> tunnel_lookup(Device& dev, const std::string& host, Deadline dl) {
        return netstack::tunnel_dns_lookup(dev.nic(), cfg_.dns, host, dl,
                                           [&](const std::string& ip) { dev.ready_for(ip, dl); });
    }

    Config cfg_;
    bool udp_;
    std::mutex mu_;
    std::shared_ptr<Device> dev_;
};

void WgPacketConn::send_to(const void* buf, std::size_t n, const net::Endpoint& to, Deadline dl) {
    const std::string ip = wg_.resolve(*dev_, to.host, dl);
    dev_->ready_for(ip, dl);
    inner_->send_to(buf, n, {ip, to.port}, dl);
}

}  // namespace

OutboundPtr make_wireguard(const Opts& o, std::string& err) {
    try {
        Config c;
        if (o.has("amnezia-wg-option")) c.awg = parse_awg(o);
        c.private_key = decode_key(o.str("private-key"), "private-key");
        c.public_key = crypto::x25519_public(c.private_key);
        c.ip4 = strip_prefix(o.str("ip"));
        c.ip6 = strip_prefix(o.str("ipv6"));
        if (c.ip4.empty() && c.ip6.empty()) wg_fail("missing ip or ipv6");
        c.mtu = static_cast<int>(o.integer("mtu", 1408));
        if (c.mtu <= 0) c.mtu = 1408;
        if (c.mtu < 576 || c.mtu > 65535) wg_fail("invalid mtu");
        c.persistent_keepalive = static_cast<int>(o.integer("persistent-keepalive"));
        c.remote_dns = o.boolean("remote-dns-resolve");
        c.dns = o.list("dns");
        const auto& peers = o.node()["peers"];
        if (peers && peers.IsSequence() && peers.size() > 0) {
            for (const auto& n : peers) c.peers.push_back(parse_peer(Opts(n), false));
        } else {
            c.peers.push_back(parse_peer(o, true));
        }
        const std::string first_server = c.peers.front().server;
        const auto first_port = c.peers.front().port;
        auto ob = std::make_unique<WireGuard>(std::move(c), o.boolean("udp"));
        ob->server = first_server;
        ob->port = first_port;
        return ob;
    } catch (const std::exception& e) {
        err = e.what();
        return nullptr;
    }
}

}  // namespace ms::proxy
