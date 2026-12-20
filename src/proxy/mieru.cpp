// Mieru, following enfein/mieru v3.38 (pkg/protocol, pkg/cipher,
// apis/trafficpattern, apis/internal) and mihomo's adapter/outbound/mieru.go.
//
// Each proxy connection is a mieru session. Sessions may share an underlay:
//  * TCP: segments on a TCP connection. The XChaCha20-Poly1305 nonce is
//    sent once per direction and then incremented for every AEAD call.
//  * UDP: one datagram per segment, each with its own nonce, carried by a
//    small reliable transport (sequence numbers, acknowledgements,
//    retransmission with backoff, a congestion window) like the Go one.
// Inside the session the client sends a SOCKS5-style request (CONNECT or
// UDP ASSOCIATE, no method negotiation) and reads the reply. UDP associate
// frames every datagram as 0x00 | len | SOCKS5 UDP header | data | 0xff.
#include "proxy/mieru.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <openssl/evp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <bit>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <exception>
#include <map>
#include <mutex>
#include <random>
#include <thread>
#include <unordered_map>

#include "net/url.hpp"
#include "proxy/crypto.hpp"
#include "proxy/encoding.hpp"
#include "proxy/protocols.hpp"

namespace ms::proxy {

namespace mieru {
namespace {

constexpr std::size_t kNonceSize = 24;
constexpr std::size_t kTagSize = 16;
constexpr std::size_t kMetaLen = 32;
constexpr std::size_t kMaxPDU = 32 * 1024;
constexpr std::size_t kMaxSessionOpenPayload = 1024;
constexpr std::size_t kPacketOverhead = kNonceSize + kMetaLen + kTagSize * 2;
constexpr std::size_t kStreamOverhead = kMetaLen + kTagSize * 2;
constexpr int kDefaultMTU = 1400;
constexpr const char* kAppVersion = "3.38.0";

// Segment types (pkg/protocol/metadata.go).
enum : std::uint8_t {
    kOpenSessionRequest = 2,
    kOpenSessionResponse = 3,
    kCloseSessionRequest = 4,
    kCloseSessionResponse = 5,
    kDataC2S = 6,
    kDataS2C = 7,
    kAckC2S = 8,
    kAckS2C = 9,
    kDataC2SLowEntropy = 10,
    kDataS2CLowEntropy = 11,
};

bool is_session_proto(std::uint8_t p) { return p >= kOpenSessionRequest && p <= kCloseSessionResponse; }
bool is_data_ack_proto(std::uint8_t p) { return p >= kDataC2S && p <= kDataS2CLowEntropy; }

[[noreturn]] void mfail(const std::string& what) { fail("mieru: " + what); }

std::mt19937_64& rng() {
    thread_local std::mt19937_64 g(crypto::random_u64());
    return g;
}
int rand_int(int n) {  // math/rand Intn: [0, n)
    if (n <= 0) return 0;
    return static_cast<int>(std::uniform_int_distribution<int>(0, n - 1)(rng()));
}
// rng.Intn: a value in [0, n] skewed towards small numbers.
int scaled_int(int n) {
    if (n <= 0) return 0;
    const double base = std::uniform_real_distribution<double>(0, 1)(rng());
    return static_cast<int>(static_cast<double>(rand_int(n + 1)) * std::sqrt(base * base * base));
}

std::uint32_t unix_minutes() {
    return static_cast<std::uint32_t>(
        std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count() /
        60);
}
std::int64_t now_us() {
    return std::chrono::duration_cast<std::chrono::microseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}
std::int64_t unix_ms_now() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
        .count();
}

std::string host_name() {
    char buf[256] = {};
    if (::gethostname(buf, sizeof buf - 1) != 0) return {};
    return buf;
}
// rng.FixedIntV / FixedIntVH.
int fixed_int_v(int n, std::string_view hint) { return fixed_int(n, std::string(hint) + " " + kAppVersion); }
int fixed_int_vh(int n) { return fixed_int_v(n, host_name()); }

// ------------------------------------------------------------- protobuf

struct PbReader {
    std::string_view b;
    std::size_t off = 0;
    bool ok = true;
    bool done() const { return off >= b.size() || !ok; }
    std::uint64_t varint() {
        std::uint64_t v = 0;
        for (int shift = 0; shift < 64; shift += 7) {
            if (off >= b.size()) {
                ok = false;
                return 0;
            }
            const auto c = static_cast<std::uint8_t>(b[off++]);
            v |= static_cast<std::uint64_t>(c & 0x7f) << shift;
            if (!(c & 0x80)) return v;
        }
        ok = false;
        return 0;
    }
    std::string_view bytes() {
        const auto n = varint();
        if (!ok || n > b.size() - off) {
            ok = false;
            return {};
        }
        auto s = b.substr(off, n);
        off += n;
        return s;
    }
    void skip(int wt) {
        switch (wt) {
            case 0: varint(); break;
            case 1: off += 8; break;
            case 2: bytes(); break;
            case 5: off += 4; break;
            default: ok = false;
        }
        if (off > b.size()) ok = false;
    }
};

}  // namespace

// ---------------------------------------------------------------- public

Bytes derive_key(std::string_view username, std::string_view password, std::int64_t unix_ms, int offset) {
    // hashed password: sha256(password 0x00 username).
    std::string material(password);
    material.push_back('\0');
    material.append(username);
    const Bytes hashed = crypto::sha256(material);
    // time.Round(2 * time.Minute): halfway rounds up.
    constexpr std::int64_t kWindow = 120000;
    std::int64_t r = unix_ms % kWindow;
    if (r < 0) r += kWindow;
    std::int64_t rounded = unix_ms - r + (r * 2 >= kWindow ? kWindow : 0);
    rounded += offset * kWindow;
    std::string be;
    put_be64(be, static_cast<std::uint64_t>(rounded / 1000));
    const Bytes salt = crypto::sha256(be);
    Bytes key(32, '\0');
    if (PKCS5_PBKDF2_HMAC(hashed.data(), static_cast<int>(hashed.size()),
                          reinterpret_cast<const unsigned char*>(salt.data()), static_cast<int>(salt.size()), 64,
                          EVP_sha256(), 32, reinterpret_cast<unsigned char*>(key.data())) != 1)
        mfail("PBKDF2 failed");
    return key;
}

void add_user_hint(Bytes& nonce, std::string_view username) {
    if (username.empty() || nonce.size() < 20) return;
    std::string input(username);
    input.append(nonce, 0, 16);
    const Bytes h = crypto::sha256(input);
    std::memcpy(nonce.data() + nonce.size() - 4, h.data(), 4);
}

int fixed_int(int n, std::string_view hint) {
    if (n <= 0) return 0;
    Bytes h = crypto::sha256(hint);
    h[0] = static_cast<char>(h[0] & 0x7f);
    const std::uint32_t v = be32(h.data());
    return static_cast<int>(v % static_cast<std::uint32_t>(n));
}

bool parse_traffic_pattern(std::string_view b64, TrafficPattern& out, std::string& err, std::optional<int> host_seed) {
    out = {};
    std::string raw;
    if (!b64.empty()) {
        raw = base64_decode_any(b64);
        if (raw.empty()) {
            err = "decode base64 string failed";
            return false;
        }
    }
    std::optional<bool> unlock_all, frag_enable;
    std::optional<std::int32_t> seed, frag_sleep, nonce_type, nonce_min, nonce_max, mid_pad, end_pad, le_mode, le_rot;
    std::optional<bool> nonce_all;
    std::vector<std::string> hexes;
    auto i32 = [](std::uint64_t v) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(v)); };
    PbReader r{raw};
    while (!r.done()) {
        const auto tag = r.varint();
        const int field = static_cast<int>(tag >> 3), wt = static_cast<int>(tag & 7);
        if (!r.ok) break;
        auto sub = [&](auto&& fn) {
            if (wt != 2) return r.skip(wt);
            PbReader s{r.bytes()};
            while (r.ok && !s.done()) {
                const auto t = s.varint();
                if (!s.ok) break;
                fn(s, static_cast<int>(t >> 3), static_cast<int>(t & 7));
            }
            if (!s.ok) r.ok = false;
        };
        if (field == 1 && wt == 0) {
            seed = i32(r.varint());
        } else if (field == 2 && wt == 0) {
            unlock_all = r.varint() != 0;
        } else if (field == 3) {
            sub([&](PbReader& s, int f, int w) {
                if (f == 1 && w == 0)
                    frag_enable = s.varint() != 0;
                else if (f == 2 && w == 0)
                    frag_sleep = i32(s.varint());
                else
                    s.skip(w);
            });
        } else if (field == 4) {
            sub([&](PbReader& s, int f, int w) {
                if (f == 1 && w == 0)
                    nonce_type = i32(s.varint());
                else if (f == 2 && w == 0)
                    nonce_all = s.varint() != 0;
                else if (f == 3 && w == 0)
                    nonce_min = i32(s.varint());
                else if (f == 4 && w == 0)
                    nonce_max = i32(s.varint());
                else if (f == 5 && w == 2)
                    hexes.emplace_back(s.bytes());
                else
                    s.skip(w);
            });
        } else if (field == 5) {
            sub([&](PbReader& s, int f, int w) {
                if (f == 1 && w == 0)
                    mid_pad = i32(s.varint());
                else if (f == 2 && w == 0)
                    end_pad = i32(s.varint());
                else
                    s.skip(w);
            });
        } else if (field == 6) {
            sub([&](PbReader& s, int f, int w) {
                if (f == 1 && w == 0)
                    le_mode = i32(s.varint());
                else if (f == 2 && w == 0)
                    le_rot = i32(s.varint());
                else
                    s.skip(w);
            });
        } else {
            r.skip(wt);
        }
    }
    if (!r.ok) {
        err = "proto.Unmarshal() failed";
        return false;
    }
    // Validate (apis/trafficpattern.Validate).
    if (frag_sleep && (*frag_sleep < 0 || *frag_sleep > 100)) {
        err = "TCPFragment maxSleepMs " + std::to_string(*frag_sleep) + " is out of range";
        return false;
    }
    for (auto* v : {&nonce_min, &nonce_max})
        if (*v && (**v < 0 || **v > 12)) {
            err = "NoncePattern length " + std::to_string(**v) + " is out of range";
            return false;
        }
    if (nonce_min && nonce_max && *nonce_min > *nonce_max) {
        err = "NoncePattern minLen is greater than maxLen";
        return false;
    }
    if (nonce_type && (*nonce_type < 0 || *nonce_type > 3)) {
        err = "NoncePattern type " + std::to_string(*nonce_type) + " is invalid";
        return false;
    }
    for (const auto& h : hexes) {
        Bytes d;
        if (!crypto::unhex(h, d)) {
            err = "NoncePattern customHexStrings " + h + " is not a valid hex string";
            return false;
        }
        if (d.size() > 12) {
            err = "NoncePattern customHexStrings decoded length exceeds maximum 12 bytes";
            return false;
        }
        out.nonce_fixed.push_back(d);
    }
    for (auto* v : {&mid_pad, &end_pad})
        if (*v && (**v < 0 || **v > 255)) {
            err = "PaddingPattern length " + std::to_string(**v) + " is out of range";
            return false;
        }
    if (le_mode && (*le_mode < 0 || *le_mode > 4)) {
        err = "LowEntropyPattern mode " + std::to_string(*le_mode) + " is invalid";
        return false;
    }
    if (le_rot && !((*le_rot >= 0 && *le_rot <= 15) || (*le_rot >= 16 && *le_rot <= 240 && *le_rot % 16 == 0))) {
        err = "LowEntropyPattern maskRotation " + std::to_string(*le_rot) + " is invalid";
        return false;
    }

    // Implicit values (Config.generateImplicitTrafficPattern).
    out.seed = seed;
    out.unlock_all = unlock_all.value_or(false);
    const int s = seed ? *seed : host_seed.value_or(fixed_int_vh(0x7fffffff));
    const std::string sp = std::to_string(s) + ":";
    const bool ua = out.unlock_all;
    out.tcp_fragment = frag_enable.value_or(ua && fixed_int(2, sp + "tcpFragment.enable") == 1);
    out.tcp_fragment_sleep_ms = frag_sleep.value_or(ua ? 1 + fixed_int(100, sp + "tcpFragment.maxSleepMs") : 0);
    out.nonce_type = nonce_type ? *nonce_type
                                : (ua ? fixed_int(3, sp + "nonce.type") : fixed_int(2, sp + "nonce.type") + 1);
    out.nonce_all_udp = nonce_all ? *nonce_all : fixed_int(2, sp + "nonce.applyToAllUDPPacket") == 1;
    out.nonce_min = nonce_min ? *nonce_min : (ua ? fixed_int(13, sp + "nonce.minLen") : fixed_int(7, sp + "nonce.minLen") + 6);
    out.nonce_max = nonce_max ? *nonce_max : out.nonce_min + fixed_int(13 - out.nonce_min, sp + "nonce.maxLen");
    if (mid_pad) {
        out.max_middle_padding = *mid_pad;
    } else {
        out.max_middle_padding = std::max(0, fixed_int(256, sp + "padding.maxMiddlePaddingLen") - 128);
    }
    out.max_end_padding = end_pad ? *end_pad : (ua ? fixed_int(256, sp + "padding.maxEndPaddingLen") : 255);
    out.low_entropy_mode = le_mode ? *le_mode : (ua ? fixed_int(5, sp + "lowEntropy.mode") : 0);
    if (le_rot) {
        out.low_entropy_rotation = *le_rot;
    } else {
        const int idx = fixed_int(31, sp + "lowEntropy.maskRotation");
        out.low_entropy_rotation = idx <= 15 ? idx : (idx - 15) * 16;
    }
    return true;
}

namespace {

int le_bytes_per_chunk(int mode) { return mode >= 1 && mode <= 4 ? mode + 3 : 0; }

std::uint64_t pdep(std::uint64_t src, std::uint64_t mask) {
    std::uint64_t r = 0;
    for (std::uint64_t bb = 1; mask; bb <<= 1) {
        if (src & bb) r |= mask & (~mask + 1);
        mask &= mask - 1;
    }
    return r;
}
std::uint64_t pext(std::uint64_t src, std::uint64_t mask) {
    std::uint64_t r = 0;
    for (std::uint64_t bb = 1; mask; bb <<= 1) {
        if (src & mask & (~mask + 1)) r |= bb;
        mask &= mask - 1;
    }
    return r;
}
std::uint64_t chunk_mask(std::uint32_t half, int rotation, std::size_t idx) {
    const std::uint64_t m = (static_cast<std::uint64_t>(half) << 32) | half;
    if (rotation == 0 || idx == 0) return m;
    const int i = static_cast<int>(idx % 64);
    if (rotation <= 15) return std::rotr(m, i * rotation);
    return std::rotl(m, i * (rotation / 16));
}
bool le_params_ok(int mode, std::uint32_t half, int rotation) {
    const int c = le_bytes_per_chunk(mode);
    if (!c || std::popcount(half) != c * 4) return false;
    return (rotation >= 0 && rotation <= 15) || (rotation >= 16 && rotation <= 240 && rotation % 16 == 0);
}
std::uint64_t low_bits(int n) { return n >= 64 ? ~0ULL : (1ULL << n) - 1; }

}  // namespace

std::size_t low_entropy_encoded_len(std::size_t extracted_len, int mode) {
    const auto c = static_cast<std::size_t>(le_bytes_per_chunk(mode));
    if (!c) return 0;
    return (extracted_len + c - 1) / c * 8;
}

Bytes low_entropy_encode(std::string_view src, int mode, std::uint32_t half_mask, int rotation, int padding_bit) {
    if (!le_params_ok(mode, half_mask, rotation)) mfail("invalid low entropy parameters");
    const auto c = static_cast<std::size_t>(le_bytes_per_chunk(mode));
    Bytes out(low_entropy_encoded_len(src.size(), mode), '\0');
    for (std::size_t idx = 0, off = 0; off < src.size(); ++idx, off += c) {
        const std::size_t n = std::min(c, src.size() - off);
        std::uint64_t source = 0;
        for (std::size_t k = 0; k < n; ++k) source = (source << 8) | static_cast<std::uint8_t>(src[off + k]);
        const auto mask = chunk_mask(half_mask, rotation, idx);
        const auto data_mask = pdep(low_bits(static_cast<int>(n * 8)), mask);
        auto chunk = pdep(source, mask);
        if (padding_bit) chunk |= ~data_mask;
        for (int k = 0; k < 8; ++k) out[idx * 8 + k] = static_cast<char>(chunk >> (56 - 8 * k));
    }
    return out;
}

bool low_entropy_decode(std::string_view encoded, std::size_t extracted_len, int mode, std::uint32_t half_mask,
                        int rotation, Bytes& out) {
    if (!le_params_ok(mode, half_mask, rotation)) return false;
    if (encoded.size() != low_entropy_encoded_len(extracted_len, mode)) return false;
    const auto c = static_cast<std::size_t>(le_bytes_per_chunk(mode));
    out.assign(extracted_len, '\0');
    int padding_bit = 0;
    for (std::size_t idx = 0, off = 0; off < extracted_len; ++idx, off += c) {
        const std::size_t n = std::min(c, extracted_len - off);
        const std::uint64_t chunk = be64(encoded.data() + idx * 8);
        const auto mask = chunk_mask(half_mask, rotation, idx);
        const auto pad_mask = ~pdep(low_bits(static_cast<int>(n * 8)), mask);
        const auto pad = chunk & pad_mask;
        if (idx == 0) {
            if (pad == 0)
                padding_bit = 0;
            else if (pad == pad_mask)
                padding_bit = 1;
            else
                return false;
        } else if ((padding_bit == 0 && pad != 0) || (padding_bit == 1 && pad != pad_mask)) {
            return false;
        }
        const auto source = pext(chunk, mask);
        for (std::size_t k = 0; k < n; ++k) out[off + k] = static_cast<char>(source >> (8 * (n - 1 - k)));
    }
    return true;
}

namespace {

// ----------------------------------------------------------------- config

struct Config {
    std::string username;
    std::string password;
    TrafficPattern tp;
    int mtu = kDefaultMTU;
    bool udp = false;
    bool no_wait = false;
    int multiplex_factor = 1;
    std::string server;
    std::uint16_t port_lo = 0, port_hi = 0;
    // Host-dependent constants (rng.FixedIntV*).
    int session_padding_strategy = 0;  // 0 ascii, 1 entropy
    int ascii_run = 24;
    int le_padding_bit = 0;
    Opts opts;

    std::uint16_t pick_port() const {
        if (port_hi <= port_lo) return port_lo;
        return static_cast<std::uint16_t>(port_lo + rand_int(port_hi - port_lo + 1));
    }
};
using ConfigPtr = std::shared_ptr<const Config>;

// ----------------------------------------------------------------- cipher

const std::string kPrintable = [] {
    std::string s;
    for (int c = 0x20; c <= 0x7e; ++c) s.push_back(static_cast<char>(c));
    return s;
}();
constexpr std::string_view kCommon64 = "CCOzB3KKr9NDAgVnJcCn9ib37T1JH6vRSVx8YaNnXbfo6yFU1EHPy2r3D5LM1Qi4";

class Block {
public:
    Block(const Config& c, Bytes key, bool implicit) : cfg_(c), implicit_(implicit) {
        aead_ = crypto::make_aead("xchacha20-poly1305", key);
    }

    Bytes new_nonce() {
        Bytes n = crypto::random_bytes(kNonceSize);
        const auto& tp = cfg_.tp;
        if (implicit_ || !applied_ || tp.nonce_all_udp) {
            auto rewrite_len = [&] {
                int lo = tp.nonce_min, hi = std::min<int>(tp.nonce_max, kNonceSize);
                if (lo > hi) lo = hi;
                return lo == hi ? lo : lo + rand_int(hi - lo + 1);
            };
            switch (tp.nonce_type) {
                case 1:
                    for (int i = 0, e = rewrite_len(); i < e; ++i) {
                        auto& b = reinterpret_cast<unsigned char&>(n[i]);
                        if (b >= 0x20 && b <= 0x7e) continue;
                        if ((b & 0x80) && (b & 0x7f) >= 0x20 && (b & 0x7f) <= 0x7e)
                            b &= 0x7f;
                        else
                            b = static_cast<unsigned char>(kPrintable[rand_int(static_cast<int>(kPrintable.size()))]);
                    }
                    break;
                case 2:
                    for (int i = 0, e = rewrite_len(); i < e; ++i)
                        n[i] = kCommon64[static_cast<unsigned char>(n[i]) & 0x3f];
                    break;
                case 3:
                    if (!tp.nonce_fixed.empty()) {
                        const auto& p = tp.nonce_fixed[rand_int(static_cast<int>(tp.nonce_fixed.size()))];
                        std::memcpy(n.data(), p.data(), std::min(p.size(), n.size()));
                    }
                    break;
                default: break;
            }
            applied_ = true;
        }
        add_user_hint(n, cfg_.username);
        return n;
    }

    // Implicit-nonce mode (TCP).
    Bytes seal_next(std::string_view pt) {
        if (nonce_.empty()) {
            nonce_ = new_nonce();
            return nonce_ + aead_->seal(nonce_, pt);
        }
        increment();
        return aead_->seal(nonce_, pt);
    }
    bool has_nonce() const { return !nonce_.empty(); }
    void set_nonce(Bytes n) {
        nonce_ = std::move(n);
        fresh_ = true;
    }
    bool open_next(std::string_view ct, Bytes& pt) {
        if (fresh_)
            fresh_ = false;
        else
            increment();
        return aead_->open(nonce_, ct, pt);
    }

    // Stateless mode (UDP).
    Bytes seal_with(std::string_view nonce, std::string_view pt) const { return aead_->seal(nonce, pt); }
    bool open_with(std::string_view nonce, std::string_view ct, Bytes& pt) const { return aead_->open(nonce, ct, pt); }

private:
    void increment() {
        for (std::size_t i = nonce_.size(); i-- > 0;)
            if (++reinterpret_cast<unsigned char&>(nonce_[i]) != 0) break;
    }

    const Config& cfg_;
    bool implicit_;
    crypto::AeadPtr aead_;
    Bytes nonce_;
    bool fresh_ = false;
    bool applied_ = false;
};

// ---------------------------------------------------------------- padding

Bytes padding_ascii(int max_len, int min_run) {
    if (max_len <= 0) return {};
    min_run = std::min(min_run, max_len);
    const int len = scaled_int(max_len - min_run + 1) + min_run;
    Bytes p = crypto::random_bytes(static_cast<std::size_t>(std::min(len, max_len)));
    if (min_run > 0 && !p.empty()) {
        const int begin = static_cast<int>(p.size()) > min_run ? rand_int(static_cast<int>(p.size()) - min_run) : 0;
        for (int i = begin; i < begin + min_run && i < static_cast<int>(p.size()); ++i) {
            auto& b = reinterpret_cast<unsigned char&>(p[i]);
            if (b < 0x20 || b > 0x7e) b = static_cast<unsigned char>(0x20 + b % 95);
        }
    }
    return p;
}

// Padding that lowers the share of the rarer bit value (entropyPaddingOpts).
Bytes padding_entropy(int max_len, std::size_t existing_len) {
    if (max_len <= 0) return {};
    constexpr double kTarget = 0.325;
    const Bytes data = crypto::random_bytes(existing_len);
    std::size_t ones = 0;
    for (unsigned char c : data) ones += static_cast<std::size_t>(std::popcount(c));
    const std::size_t zeros = existing_len * 8 - ones;
    const bool lower_is_one = ones < zeros;
    const std::size_t lower = lower_is_one ? ones : zeros;
    int min_bits = static_cast<int>(static_cast<double>(lower) / kTarget - static_cast<double>(existing_len * 8));
    min_bits = std::max(min_bits, 0);
    const int min_bytes = (min_bits + 7) / 8;
    const int len = min_bytes >= max_len ? max_len : scaled_int(max_len - min_bytes + 1) + min_bytes;
    const int l = std::min(len, max_len);
    Bytes p(static_cast<std::size_t>(l), lower_is_one ? '\0' : '\xff');
    int flip = std::max(static_cast<int>(static_cast<double>(existing_len + l) * 8 * kTarget) - static_cast<int>(lower), 0);
    flip = std::min(flip, l * 8);
    for (int i = 0; i < flip && l > 0; ++i) {
        const int j = rand_int(l * 8);
        if (lower_is_one)
            p[j / 8] = static_cast<char>(p[j / 8] | (1 << (j % 8)));
        else
            p[j / 8] = static_cast<char>(p[j / 8] & ~(1 << (j % 8)));
    }
    return p;
}

int max_padding(const Config& c, bool packet, std::size_t payload_len, std::size_t existing, bool middle) {
    int m = 255;
    if (packet) {
        const long res = static_cast<long>(c.mtu) - static_cast<long>(payload_len) - static_cast<long>(kPacketOverhead);
        m = res <= static_cast<long>(existing) ? 0 : static_cast<int>(std::min<long>(res - static_cast<long>(existing), 255));
    }
    const int configured = middle ? c.tp.max_middle_padding : c.tp.max_end_padding;
    if (configured >= 0) m = std::min(m, configured);
    return m;
}

Bytes session_padding(const Config& c, bool packet, std::size_t payload_len) {
    const int m = max_padding(c, packet, payload_len, 0, false);
    const std::size_t random_len = (packet ? kPacketOverhead : kStreamOverhead) + payload_len;
    if (c.session_padding_strategy == 0) return padding_ascii(m, std::min(m, c.ascii_run));
    return padding_entropy(m, random_len);
}

// --------------------------------------------------------------- metadata

Bytes session_meta(std::uint8_t proto, std::uint32_t sid, std::uint32_t seq, std::uint8_t status,
                   std::uint16_t payload_len, std::uint8_t suffix) {
    Bytes b(kMetaLen, '\0');
    b[0] = static_cast<char>(proto);
    auto put32 = [&](std::size_t off, std::uint32_t v) {
        for (int i = 0; i < 4; ++i) b[off + i] = static_cast<char>(v >> (24 - 8 * i));
    };
    put32(2, unix_minutes());
    put32(6, sid);
    put32(10, seq);
    b[14] = static_cast<char>(status);
    b[15] = static_cast<char>(payload_len >> 8);
    b[16] = static_cast<char>(payload_len);
    b[17] = static_cast<char>(suffix);
    return b;
}

struct DataAck {
    std::uint8_t proto = 0;
    std::uint32_t sid = 0, seq = 0, unack = 0;
    std::uint16_t window = 0;
    std::uint8_t fragment = 0, prefix = 0, suffix = 0;
    std::uint16_t payload_len = 0;
    std::uint8_t le_mode = 0, le_rotation = 0;
    std::uint32_t le_mask = 0;
    std::uint16_t extracted_len = 0;

    bool low_entropy() const { return proto == kDataC2SLowEntropy || proto == kDataS2CLowEntropy; }

    Bytes marshal() const {
        Bytes b(kMetaLen, '\0');
        auto put32 = [&](std::size_t off, std::uint32_t v) {
            for (int i = 0; i < 4; ++i) b[off + i] = static_cast<char>(v >> (24 - 8 * i));
        };
        auto put16 = [&](std::size_t off, std::uint16_t v) {
            b[off] = static_cast<char>(v >> 8);
            b[off + 1] = static_cast<char>(v);
        };
        b[0] = static_cast<char>(proto);
        if (low_entropy()) b[1] = static_cast<char>(le_mode);
        put32(2, unix_minutes());
        put32(6, sid);
        put32(10, seq);
        put32(14, unack);
        put16(18, window);
        b[20] = static_cast<char>(fragment);
        b[21] = static_cast<char>(prefix);
        put16(22, payload_len);
        b[24] = static_cast<char>(suffix);
        if (low_entropy()) {
            put32(25, le_mask);
            put16(29, extracted_len);
            b[31] = static_cast<char>(le_rotation);
        }
        return b;
    }

    static DataAck parse(const Bytes& b) {
        DataAck d;
        d.proto = static_cast<std::uint8_t>(b[0]);
        d.sid = be32(b.data() + 6);
        d.seq = be32(b.data() + 10);
        d.unack = be32(b.data() + 14);
        d.window = be16(b.data() + 18);
        d.fragment = static_cast<std::uint8_t>(b[20]);
        d.prefix = static_cast<std::uint8_t>(b[21]);
        d.payload_len = be16(b.data() + 22);
        d.suffix = static_cast<std::uint8_t>(b[24]);
        if (d.low_entropy()) {
            d.le_mode = static_cast<std::uint8_t>(b[1]);
            d.le_mask = be32(b.data() + 25);
            d.extracted_len = be16(b.data() + 29);
            d.le_rotation = static_cast<std::uint8_t>(b[31]);
        }
        return d;
    }

    bool le_valid() const {
        if (extracted_len > kMaxPDU || payload_len % 8 != 0) return false;
        if (!le_params_ok(le_mode, le_mask, le_rotation)) return false;
        if (extracted_len == 0) return payload_len == 0;
        return payload_len == low_entropy_encoded_len(extracted_len, le_mode);
    }
};

// rng.Uint32WithBits
std::uint32_t random_half_mask(int ones) {
    std::array<int, 32> pos{};
    for (int i = 0; i < 32; ++i) pos[i] = i;
    std::uint32_t r = 0;
    for (int i = 0; i < ones; ++i) {
        const int j = i + rand_int(32 - i);
        std::swap(pos[i], pos[j]);
        r |= 1u << pos[i];
    }
    return r;
}

// Fills the low-entropy fields of `d` for a payload of `n` bytes.
void prepare_low_entropy(const Config& c, DataAck& d, std::size_t n) {
    d.le_mode = static_cast<std::uint8_t>(c.tp.low_entropy_mode);
    d.le_rotation = static_cast<std::uint8_t>(c.tp.low_entropy_rotation);
    d.extracted_len = static_cast<std::uint16_t>(n);
    d.payload_len = static_cast<std::uint16_t>(n ? low_entropy_encoded_len(n, d.le_mode) : 0);
    d.le_mask = random_half_mask(le_bytes_per_chunk(d.le_mode) * 4);
}

// Replaces the ciphertext body (not the tag) by its low-entropy encoding.
Bytes encode_wire_payload(const Config& c, const DataAck& d, const Bytes& sealed) {
    const std::size_t body = sealed.size() - kTagSize;
    Bytes out = low_entropy_encode(std::string_view(sealed).substr(0, body), d.le_mode, d.le_mask, d.le_rotation,
                                   c.le_padding_bit);
    out.append(sealed, body, kTagSize);
    return out;
}
bool decode_wire_payload(const DataAck& d, const Bytes& wire, Bytes& sealed) {
    if (!d.le_valid() || wire.size() != d.payload_len + kTagSize) return false;
    if (!low_entropy_decode(std::string_view(wire).substr(0, d.payload_len), d.extracted_len, d.le_mode, d.le_mask,
                            d.le_rotation, sealed))
        return false;
    sealed.append(wire, d.payload_len, kTagSize);
    return true;
}

std::size_t max_fragment(const Config& c, bool packet) {
    const int mode = c.tp.low_entropy_mode;
    const std::size_t plain = packet ? static_cast<std::size_t>(std::max<long>(0, c.mtu - static_cast<long>(kPacketOverhead)))
                                     : kMaxPDU;
    if (!mode) return plain;
    const auto bpc = static_cast<std::size_t>(le_bytes_per_chunk(mode));
    if (!packet) return std::min(plain, std::size_t{65535 / 8} * bpc);
    return plain / 8 * bpc;
}

std::uint32_t new_session_id() {
    std::uint32_t id = 0;
    while (id == 0) id = static_cast<std::uint32_t>(crypto::random_u64());
    return id;
}

// ---------------------------------------------------------- TCP underlay

using namespace std::chrono_literals;

struct TcpChannel {
    std::uint32_t sid = 0, next_send = 0;
    Bytes receive;
    std::size_t pos = 0;
    bool opened = false, eof = false, closed = false, reset = false, interrupted = false;
};

class TcpCarrier {
public:
    TcpCarrier(StreamPtr inner, ConfigPtr cfg)
        : inner_(std::move(inner)),
          cfg_(std::move(cfg)),
          send_(*cfg_, derive_key(cfg_->username, cfg_->password, unix_ms_now()), true),
          recv_(*cfg_, derive_key(cfg_->username, cfg_->password, unix_ms_now()), true),
          remote_(inner_->remote_address()) {
        if (!inner_->cooperative_reads()) mfail("TCP underlay requires cooperative I/O");
        worker_ = std::thread([this] { loop(); });
    }
    ~TcpCarrier() {
        {
            std::scoped_lock lock(mu_);
            stop_ = true;
        }
        worker_.join();
    }

    bool reusable() const {
        std::scoped_lock lock(mu_);
        return !failure_ && in_bytes_ < volume_limit() && out_bytes_ < volume_limit();
    }
    bool retired() const {
        std::scoped_lock lock(mu_);
        return failure_ || (channels_.empty() && (in_bytes_ >= volume_limit() || out_bytes_ >= volume_limit()));
    }
    std::shared_ptr<TcpChannel> open() {
        std::scoped_lock lock(mu_);
        check_carrier();
        auto ch = std::make_shared<TcpChannel>();
        do {
            ch->sid = new_session_id();
        } while (channels_.count(ch->sid));
        channels_.emplace(ch->sid, ch);
        return ch;
    }
    const std::string& remote() const { return remote_; }

    void write(const std::shared_ptr<TcpChannel>& ch, const void* buf, std::size_t n, Deadline dl) {
        const char* ptr = static_cast<const char*>(buf);
        do {
            const auto count = std::min(n, 4 * kMaxPDU);
            submit(ch, count ? std::string_view(ptr, count) : std::string_view{}, false, dl);
            if (count == 0) break;
            ptr += count;
            n -= count;
        } while (n != 0);
    }

    std::size_t read(const std::shared_ptr<TcpChannel>& ch, void* buf, std::size_t n, Deadline dl) {
        if (n == 0) return 0;
        std::unique_lock lock(mu_);
        if (!cv_.wait_until(lock, dl, [&] {
                return ch->interrupted || ch->pos < ch->receive.size() || ch->eof ||
                       ch->closed || ch->reset || failure_;
            })) timeout();
        if (ch->interrupted) {
            ch->interrupted = false;
            throw NetError(NetError::Kind::Timeout, "mieru: read interrupted");
        }
        if (ch->closed || ch->reset) closed();
        if (ch->pos < ch->receive.size()) {
            const auto k = std::min(n, ch->receive.size() - ch->pos);
            std::memcpy(buf, ch->receive.data() + ch->pos, k);
            ch->pos += k;
            buffered_ -= k;
            if (ch->pos == ch->receive.size()) clear_data(*ch);
            return k;
        }
        if (ch->eof) return 0;
        check_carrier();
        return 0;
    }

    void close(const std::shared_ptr<TcpChannel>& ch) {
        {
            std::scoped_lock lock(mu_);
            if (ch->closed) return;
            ch->closed = true;
            clear_data(*ch);
            channels_.erase(ch->sid);
            if (channels_.empty()) empty_since_ = net::Clock::now();
            cv_.notify_all();
            if (ch->reset || ch->eof || failure_) return;
        }
        try {
            submit(ch, {}, true, net::after_ms(cfg_->tp.tcp_fragment ? 2500 : 250));
        } catch (...) {
        }
    }

    void interrupt(const std::shared_ptr<TcpChannel>& ch) {
        std::scoped_lock lock(mu_);
        ch->interrupted = true;
        cv_.notify_all();
    }

private:
    struct Operation {
        struct Stop {};
        std::shared_ptr<TcpChannel> channel;
        Bytes payload;
        Deadline dl;
        bool close = false, started = false, finished = false, cancelled = false, rejected = false;
    };

    static constexpr std::size_t kStreamBuffer = 4u << 20, kCarrierBuffer = 32u << 20;
    std::uint64_t volume_limit() const { return std::uint64_t{512 * 1024 * 1024} << cfg_->multiplex_factor; }
    [[noreturn]] static void timeout() { throw NetError(NetError::Kind::Timeout, "mieru: TCP session deadline"); }
    [[noreturn]] static void closed() { throw NetError(NetError::Kind::Closed, "mieru: TCP session closed"); }
    void check_carrier() const {
        if (failure_) std::rethrow_exception(failure_);
    }
    void clear_data(TcpChannel& ch) {
        buffered_ -= ch.receive.size() - ch.pos;
        ch.receive.clear();
        ch.pos = 0;
    }

    void submit(const std::shared_ptr<TcpChannel>& ch, std::string_view bytes, bool close, Deadline dl) {
        auto op = std::make_shared<Operation>();
        op->channel = ch;
        op->payload = bytes;
        op->dl = dl;
        op->close = close;
        std::unique_lock lock(mu_);
        if (!cv_.wait_until(lock, dl, [&] { return failure_ || queued_ + bytes.size() <= kCarrierBuffer; })) timeout();
        check_carrier();
        if (net::Clock::now() >= dl) timeout();
        queued_ += bytes.size();
        pending_.push_back(op);
        if (!cv_.wait_until(lock, dl, [&] { return failure_ || op->finished; })) {
            if (!op->started) op->cancelled = true;
            timeout();
        }
        if (!op->finished) check_carrier();
        if (op->rejected) closed();
    }

    void send_wire(const Bytes& out, Deadline dl) {
        if (out.empty()) return;
        inner_->write_all(out, dl);
        std::scoped_lock lock(mu_);
        out_bytes_ += out.size();
    }

    void send_session_wire(const Bytes& out, Deadline dl) {
        if (!cfg_->tp.tcp_fragment) return send_wire(out, dl);
        // Only session control segments use writeWithPossibleFragment in
        // mieru v3.38. Size bounds are based on the complete encrypted segment.
        const int min_size = static_cast<int>(std::sqrt(out.size())) + 1;
        const int max_size = std::max(min_size, static_cast<int>(out.size() / 2));
        std::string_view remaining(out);
        while (!remaining.empty()) {
            if (net::Clock::now() >= dl) timeout();
            const auto len = std::min(remaining.size(), static_cast<std::size_t>(
                min_size + rand_int(max_size - min_size + 1)));
            inner_->write_all(remaining.data(), len, dl);
            remaining.remove_prefix(len);
            if (const auto delay = rand_int(cfg_->tp.tcp_fragment_sleep_ms + 1))
                std::this_thread::sleep_until(std::min(dl, net::after_ms(delay)));
        }
        std::scoped_lock lock(mu_);
        out_bytes_ += out.size();
    }

    void send_data(TcpChannel& ch, std::string_view bytes, Deadline dl) {
        const char* p = bytes.data();
        std::size_t n = bytes.size();
        std::string out;
        if (!ch.opened) {
            ch.opened = true;
            const bool piggy = !cfg_->tp.low_entropy_mode && n <= kMaxSessionOpenPayload;
            append_session(out, ch, kOpenSessionRequest, piggy ? bytes : std::string_view{});
            if (piggy || cfg_->tp.tcp_fragment) {
                send_session_wire(out, dl);
                if (piggy) return;
                out.clear();
            }
        }
        const std::size_t frag = max_fragment(*cfg_, false);
        while (n > 0) {
            const std::size_t chunk = std::min(n, kMaxPDU);
            const std::size_t nfrag = (chunk + frag - 1) / frag;
            std::size_t off = 0;
            for (std::size_t i = nfrag; i-- > 0;) {
                const std::size_t part = std::min(frag, chunk - off);
                append_data(out, ch, std::string_view(p + off, part), static_cast<std::uint8_t>(i));
                off += part;
            }
            p += chunk;
            n -= chunk;
            if (out.size() >= 256 * 1024) {
                send_wire(out, dl);
                out.clear();
            }
        }
        send_wire(out, dl);
    }

    void append_session(std::string& out, TcpChannel& ch, std::uint8_t proto, std::string_view payload) {
        const Bytes pad = session_padding(*cfg_, false, payload.size());
        out += send_.seal_next(session_meta(proto, ch.sid, ch.next_send++, 0, static_cast<std::uint16_t>(payload.size()),
                                            static_cast<std::uint8_t>(pad.size())));
        if (!payload.empty()) out += send_.seal_next(payload);
        out += pad;
    }

    void append_data(std::string& out, TcpChannel& ch, std::string_view payload, std::uint8_t fragment) {
        DataAck d;
        d.proto = cfg_->tp.low_entropy_mode ? kDataC2SLowEntropy : kDataC2S;
        d.sid = ch.sid;
        d.seq = ch.next_send++;
        d.unack = 0;
        d.window = 4096;
        d.fragment = fragment;
        d.payload_len = static_cast<std::uint16_t>(payload.size());
        if (d.low_entropy()) prepare_low_entropy(*cfg_, d, payload.size());
        const Bytes p1 = padding_ascii(max_padding(*cfg_, false, d.payload_len, 0, true), 0);
        const Bytes p2 = padding_ascii(max_padding(*cfg_, false, d.payload_len, p1.size(), false), 0);
        d.prefix = static_cast<std::uint8_t>(p1.size());
        d.suffix = static_cast<std::uint8_t>(p2.size());
        out += send_.seal_next(d.marshal());
        out += p1;
        if (!payload.empty()) {
            Bytes sealed = send_.seal_next(payload);
            out += d.low_entropy() ? encode_wire_payload(*cfg_, d, sealed) : sealed;
        }
        out += p2;
    }

    Bytes read_n(std::size_t n, Deadline dl) {
        Bytes b(n, '\0');
        if (n) inner_->read_exact(b.data(), n, dl);
        {
            std::scoped_lock lock(mu_);
            in_bytes_ += n;
        }
        return b;
    }

    Bytes open_or_fail(const Bytes& ct) {
        Bytes pt;
        if (!recv_.open_next(ct, pt)) mfail("decryption failed");
        return pt;
    }

    void read_segment(Deadline dl) {
        if (!recv_.has_nonce()) recv_.set_nonce(read_n(kNonceSize, dl));
        const Bytes meta = open_or_fail(read_n(kMetaLen + kTagSize, dl));
        const auto proto = static_cast<std::uint8_t>(meta[0]);
        const auto sid = be32(meta.data() + 6);
        if (is_session_proto(proto)) {
            const std::uint16_t plen = be16(meta.data() + 15);
            if (plen > kMaxSessionOpenPayload) mfail("session payload too large");
            Bytes payload;
            if (plen) payload = open_or_fail(read_n(plen + kTagSize, dl));
            read_n(static_cast<std::uint8_t>(meta[17]), dl);
            dispatch(sid, proto, payload);
            return;
        }
        if (!is_data_ack_proto(proto)) mfail("invalid segment type " + std::to_string(proto));
        const DataAck d = DataAck::parse(meta);
        if (d.low_entropy() && !d.le_valid()) mfail("invalid low entropy metadata");
        read_n(d.prefix, dl);
        Bytes payload;
        if (d.payload_len) {
            Bytes wire = read_n(d.payload_len + kTagSize, dl);
            if (d.low_entropy()) {
                Bytes sealed;
                if (!decode_wire_payload(d, wire, sealed)) mfail("bad low entropy payload");
                wire = std::move(sealed);
            }
            payload = open_or_fail(wire);
        }
        read_n(d.suffix, dl);
        dispatch(sid, proto, payload);
    }

    void dispatch(std::uint32_t sid, std::uint8_t proto, std::string_view payload) {
        std::shared_ptr<TcpChannel> ch;
        std::uint8_t reply = 0;
        {
            std::scoped_lock lock(mu_);
            auto it = channels_.find(sid);
            if (it == channels_.end()) return;  // authenticated frame for a locally closed session
            ch = it->second;
            switch (proto) {
            case kOpenSessionResponse:
            case kDataS2C:
            case kDataS2CLowEntropy:
                if (ch->eof || ch->reset || payload.empty()) return;
                if (ch->receive.size() - ch->pos + payload.size() > kStreamBuffer ||
                    buffered_ + payload.size() > kCarrierBuffer) {
                    ch->reset = true;
                    clear_data(*ch);
                    reply = kCloseSessionRequest;
                } else {
                    if (ch->pos && ch->pos >= ch->receive.size() / 2) {
                        ch->receive.erase(0, ch->pos);
                        ch->pos = 0;
                    }
                    ch->receive += payload;
                    buffered_ += payload.size();
                }
                break;
            case kCloseSessionRequest:
                reply = kCloseSessionResponse;
                [[fallthrough]];
            case kCloseSessionResponse:
                ch->eof = true;
                break;
            case kAckS2C: break;
            default: mfail("unexpected segment type " + std::to_string(proto));
            }
            cv_.notify_all();
        }
        if (reply != 0) {
            Bytes out;
            append_session(out, *ch, reply, {});
            send_session_wire(out, net::after_ms(cfg_->tp.tcp_fragment ? 2500 : 500));
        }
    }

    // One owner keeps the AEAD nonce chain and wire writes in the same order.
    // A read only yields at TCP while no operation is pending on its socket.
    void drain() {
        for (int budget = 0; budget < 8; ++budget) {
            std::shared_ptr<Operation> op;
            {
                std::scoped_lock lock(mu_);
                if (stop_ || (channels_.empty() && pending_.empty() && net::Clock::now() - empty_since_ > 2min))
                    throw Operation::Stop{};
                if (pending_.empty()) return;
                op = pending_.front();
                pending_.pop_front();
                queued_ -= op->payload.size();
                cv_.notify_all();
                if (op->cancelled || net::Clock::now() >= op->dl) continue;
                if (!op->close && (op->channel->closed || op->channel->eof || op->channel->reset)) {
                    op->rejected = true;
                    op->finished = true;
                    cv_.notify_all();
                    continue;
                }
                op->started = true;
            }
            auto& ch = *op->channel;
            if (op->close) {
                if (ch.opened) {
                    Bytes out;
                    append_session(out, ch, kCloseSessionRequest, {});
                    send_session_wire(out, op->dl);
                }
            } else {
                send_data(ch, op->payload, std::min(op->dl, net::Clock::now() + 20s));
            }
            {
                std::scoped_lock lock(mu_);
                op->finished = true;
                cv_.notify_all();
            }
        }
    }

    void loop() noexcept {
        std::exception_ptr cause;
        try {
            for (;;) {
                drain();
                net::ReadCooperation cooperative([this] { drain(); });
                // Never time-slice encrypted reads: they can already have
                // consumed the metadata or advanced the carrier nonce.
                read_segment(Deadline::max());
            }
        } catch (const Operation::Stop&) {
            cause = std::make_exception_ptr(NetError(NetError::Kind::Closed, "mieru: TCP underlay stopped"));
        } catch (...) {
            cause = std::current_exception();
        }
        {
            std::scoped_lock lock(mu_);
            failure_ = cause;
            pending_.clear();
            queued_ = 0;
            cv_.notify_all();
        }
        try {
            inner_->close();
        } catch (...) {
        }
    }

    StreamPtr inner_;
    ConfigPtr cfg_;
    Block send_, recv_;
    std::string remote_;
    mutable std::mutex mu_;
    std::condition_variable cv_;
    std::unordered_map<std::uint32_t, std::shared_ptr<TcpChannel>> channels_;
    std::deque<std::shared_ptr<Operation>> pending_;
    std::uint64_t in_bytes_ = 0, out_bytes_ = 0;
    std::size_t queued_ = 0, buffered_ = 0;
    Deadline empty_since_ = net::Clock::now();
    std::exception_ptr failure_;
    bool stop_ = false;
    std::thread worker_;
};

class TcpSession final : public net::Stream {
public:
    explicit TcpSession(std::shared_ptr<TcpCarrier> carrier)
        : carrier_(std::move(carrier)), channel_(carrier_->open()) {}
    ~TcpSession() override { close(); }
    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        std::unique_lock lock(write_mu_, std::defer_lock);
        if (!lock.try_lock_until(dl)) throw NetError(NetError::Kind::Timeout, "mieru: TCP session write deadline");
        carrier_->write(channel_, buf, n, dl);
    }
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override { return carrier_->read(channel_, buf, n, dl); }
    void close() override {
        std::scoped_lock lock(write_mu_);
        carrier_->close(channel_);
    }
    void interrupt() override { carrier_->interrupt(channel_); }
    std::string remote_address() const override { return carrier_->remote(); }

private:
    std::shared_ptr<TcpCarrier> carrier_;
    std::shared_ptr<TcpChannel> channel_;
    std::timed_mutex write_mu_;
};

// ---------------------------------------------------------- UDP underlay

struct ReceivedPacket {
    Bytes wire, metadata;
};

// This inbox can outlive a closing session if the carrier was already
// dispatching a datagram. The wake pipe is owned by the inbox as well.
class PacketInbox {
public:
    PacketInbox() {
        if (::pipe2(wake_, O_NONBLOCK | O_CLOEXEC) != 0) mfail("pipe failed");
    }
    ~PacketInbox() {
        ::close(wake_[0]);
        ::close(wake_[1]);
    }
    void wake() const {
        const char c = 0;
        [[maybe_unused]] const auto sent = ::write(wake_[1], &c, 1);
    }
    void drain_wake() const {
        char tmp[64];
        while (::read(wake_[0], tmp, sizeof tmp) > 0) {
        }
    }
    int wake_fd() const { return wake_[0]; }

    void push(ReceivedPacket packet) {
        {
            std::scoped_lock lock(mu_);
            // Dropping at the socket boundary is equivalent to a lost
            // datagram; reliability remains the session's responsibility.
            if (queue_.size() >= 4096 || bytes_ + packet.wire.size() > (4u << 20)) return;
            bytes_ += packet.wire.size();
            queue_.push_back(std::move(packet));
        }
        wake();
    }
    std::optional<ReceivedPacket> pop() {
        std::scoped_lock lock(mu_);
        if (queue_.empty()) return std::nullopt;
        auto packet = std::move(queue_.front());
        queue_.pop_front();
        bytes_ -= packet.wire.size();
        return packet;
    }
    void fail() {
        broken_ = true;
        wake();
    }
    bool broken() const { return broken_; }

private:
    std::mutex mu_;
    std::deque<ReceivedPacket> queue_;
    std::size_t bytes_ = 0;
    int wake_[2] = {-1, -1};
    std::atomic<bool> broken_{false};
};

class PacketCarrier {
public:
    PacketCarrier(ConfigPtr cfg, Deadline dl)
        : cfg_(std::move(cfg)), key_(derive_key(cfg_->username, cfg_->password, unix_ms_now())),
          nonce_block_(*cfg_, key_, false), receive_block_(*cfg_, key_, false) {
        const auto ips = net::resolve_system(cfg_->server, net::Network::Tcp, dl);
        if (ips.empty()) mfail("cannot resolve " + cfg_->server);
        const std::uint16_t port = cfg_->pick_port();
        sockaddr_storage ss{};
        socklen_t slen = 0;
        if (inet_pton(AF_INET, ips.front().c_str(), &reinterpret_cast<sockaddr_in&>(ss).sin_addr) == 1) {
            auto& a = reinterpret_cast<sockaddr_in&>(ss);
            a.sin_family = AF_INET;
            a.sin_port = htons(port);
            slen = sizeof(sockaddr_in);
        } else if (inet_pton(AF_INET6, ips.front().c_str(), &reinterpret_cast<sockaddr_in6&>(ss).sin6_addr) == 1) {
            auto& a = reinterpret_cast<sockaddr_in6&>(ss);
            a.sin6_family = AF_INET6;
            a.sin6_port = htons(port);
            slen = sizeof(sockaddr_in6);
        } else {
            mfail("bad server address " + ips.front());
        }
        remote_ = net::join_host_port(ips.front(), port);
        fd_ = ::socket(ss.ss_family, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        if (fd_ < 0) mfail("cannot open a UDP socket");
        const int bufsz = 4 << 20;
        ::setsockopt(fd_, SOL_SOCKET, SO_RCVBUF, &bufsz, sizeof bufsz);
        ::setsockopt(fd_, SOL_SOCKET, SO_SNDBUF, &bufsz, sizeof bufsz);
        if (::connect(fd_, reinterpret_cast<sockaddr*>(&ss), slen) != 0) {
            ::close(fd_);
            mfail("cannot connect the UDP socket to " + remote_);
        }
        try {
            thread_ = std::thread([this] { run(); });
        } catch (...) {
            ::close(fd_);
            throw;
        }
    }
    ~PacketCarrier() {
        stop_ = true;
        thread_.join();
        ::close(fd_);
    }

    bool reusable() const {
        // Like upstream, never put a new session on aging UDP key material.
        return !failed_ && net::Clock::now() < created_ + 1min &&
               in_bytes_ < volume_limit() && out_bytes_ < volume_limit();
    }
    bool retired() const { return !reusable(); }
    std::uint32_t attach(const std::shared_ptr<PacketInbox>& inbox) {
        std::scoped_lock lock(mu_);
        if (!reusable()) throw NetError(NetError::Kind::Closed, "mieru: UDP underlay retired");
        std::uint32_t sid;
        do {
            sid = new_session_id();
        } while (inboxes_.count(sid));
        inboxes_.emplace(sid, inbox);
        return sid;
    }
    void detach(std::uint32_t sid) {
        std::scoped_lock lock(mu_);
        inboxes_.erase(sid);
    }
    const Bytes& key() const { return key_; }
    const std::string& remote() const { return remote_; }
    Bytes nonce() {
        // The traffic pattern's first-packet state belongs to the underlay.
        std::scoped_lock lock(nonce_mu_);
        return nonce_block_.new_nonce();
    }
    int send(const Bytes& packet) {
        // Datagram sends are atomic. The connected socket is immutable and
        // stays open as long as any session holds the underlay.
        if (failed_) return EPIPE;
        const auto sent = ::send(fd_, packet.data(), packet.size(), 0);
        if (sent < 0) return errno;
        out_bytes_ += static_cast<std::uint64_t>(sent);
        return 0;
    }

private:
    std::uint64_t volume_limit() const { return std::uint64_t{512 * 1024 * 1024} << cfg_->multiplex_factor; }
    void fail() {
        std::scoped_lock lock(mu_);
        failed_ = true;
        for (const auto& [sid, inbox] : inboxes_)
            if (auto ptr = inbox.lock()) ptr->fail();
    }
    void run() noexcept {
        try {
            Bytes buf(65536, '\0');
            while (!stop_) {
                pollfd fd{fd_, POLLIN, 0};
                const auto ready = ::poll(&fd, 1, 50);
                if (ready == 0 || (ready < 0 && errno == EINTR)) continue;
                if (ready < 0) {
                    fail();
                    return;
                }
                for (int i = 0; i < 256 && !stop_; ++i) {
                    const auto n = ::recv(fd_, buf.data(), buf.size(), 0);
                    if (n < 0) {
                        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR || errno == ECONNREFUSED) break;
                        fail();
                        return;
                    }
                    in_bytes_ += static_cast<std::uint64_t>(n);
                    if (static_cast<std::size_t>(n) < kNonceSize + kMetaLen + kTagSize) continue;
                    Bytes meta;
                    if (!receive_block_.open_with(std::string_view(buf).substr(0, kNonceSize),
                            std::string_view(buf).substr(kNonceSize, kMetaLen + kTagSize), meta) ||
                        meta.size() != kMetaLen) continue;
                    std::shared_ptr<PacketInbox> inbox;
                    {
                        std::scoped_lock lock(mu_);
                        const auto it = inboxes_.find(be32(meta.data() + 6));
                        if (it != inboxes_.end()) inbox = it->second.lock();
                    }
                    if (inbox) inbox->push({buf.substr(0, static_cast<std::size_t>(n)), std::move(meta)});
                }
            }
        } catch (...) {
            fail();
        }
    }

    ConfigPtr cfg_;
    const Bytes key_;
    Block nonce_block_, receive_block_;
    std::string remote_;
    int fd_ = -1;
    std::mutex mu_, nonce_mu_;
    std::unordered_map<std::uint32_t, std::weak_ptr<PacketInbox>> inboxes_;
    const Deadline created_ = net::Clock::now();
    std::atomic<std::uint64_t> in_bytes_{0}, out_bytes_{0};
    std::atomic<bool> stop_{false}, failed_{false};
    std::thread thread_;
};

class PacketSession final : public net::Stream {
public:
    PacketSession(ConfigPtr cfg, std::shared_ptr<PacketCarrier> carrier)
        : cfg_(std::move(cfg)), carrier_(std::move(carrier)), inbox_(std::make_shared<PacketInbox>()),
          block_(*cfg_, carrier_->key(), false), sid_(carrier_->attach(inbox_)) {
        jitter_us_ = rand_int(1000) * 1000;
        try {
            thread_ = std::thread([this] {
                try {
                    loop();
                } catch (const std::exception& e) {
                    std::scoped_lock lock(mu_);
                    set_failed(e.what());
                }
            });
        } catch (...) {
            carrier_->detach(sid_);
            throw;
        }
    }

    ~PacketSession() override {
        close();
        if (thread_.joinable()) thread_.join();
    }

    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        const char* p = static_cast<const char*>(buf);
        std::unique_lock lk(mu_);
        check_open();
        if (!open_sent_) {
            open_sent_ = true;
            Seg s;
            s.proto = kOpenSessionRequest;
            s.seq = next_send_++;
            if (!cfg_->tp.low_entropy_mode && n <= kMaxSessionOpenPayload) {
                if (n) s.payload.assign(p, n);
                n = 0;
            }
            send_queue_.push_back(std::move(s));
            wake();
        }
        const std::size_t frag = std::max<std::size_t>(1, max_fragment(*cfg_, true));
        while (n > 0) {
            const std::size_t chunk = std::min(n, kMaxPDU);
            const std::size_t nfrag = (chunk + frag - 1) / frag;
            if (!cv_.wait_until(lk, dl, [&] { return failed_ || closing_ || send_queue_.size() + nfrag < 1024; }))
                throw NetError(NetError::Kind::Timeout, "mieru: write timeout");
            check_open();
            std::size_t off = 0;
            for (std::size_t i = nfrag; i-- > 0;) {
                Seg s;
                s.proto = cfg_->tp.low_entropy_mode ? kDataC2SLowEntropy : kDataC2S;
                s.seq = next_send_++;
                s.fragment = static_cast<std::uint8_t>(i);
                const std::size_t part = std::min(frag, chunk - off);
                s.payload.assign(p + off, part);
                off += part;
                send_queue_.push_back(std::move(s));
            }
            p += chunk;
            n -= chunk;
            wake();
        }
    }

    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        std::unique_lock lk(mu_);
        if (!cv_.wait_until(lk, dl, [&] { return rpos_ < rbuf_.size() || eof() || failed_ || closing_; }))
            throw NetError(NetError::Kind::Timeout, "mieru: read timeout");
        if (rpos_ >= rbuf_.size()) {
            if (failed_) throw NetError(NetError::Kind::Other, "mieru: " + error_);
            return 0;
        }
        const std::size_t k = std::min(n, rbuf_.size() - rpos_);
        std::memcpy(buf, rbuf_.data() + rpos_, k);
        rpos_ += k;
        if (rpos_ == rbuf_.size()) {
            rbuf_.clear();
            rpos_ = 0;
        } else if (rpos_ > (1 << 20)) {
            rbuf_.erase(0, rpos_);
            rpos_ = 0;
        }
        // Tell the server as soon as a small advertised window opens up.
        if (last_window_ < 256 && receive_window() >= 256) {
            ack_pending_ = true;
            ack_deadline_ = 0;
            wake();
        }
        return k;
    }

    void close() override {
        {
            std::lock_guard lk(mu_);
            if (closing_) return;
            closing_ = true;
            if (open_sent_ && !remote_closed_ && !failed_) {
                Seg s;
                s.proto = kCloseSessionRequest;
                s.seq = next_send_++;
                send_seg(s);
            }
            cv_.notify_all();
        }
        stop_ = true;
        wake();
        carrier_->detach(sid_);
    }

    std::string remote_address() const override { return carrier_->remote(); }

private:
    struct Seg {
        std::uint8_t proto = 0;
        std::uint32_t seq = 0;
        std::uint8_t fragment = 0;
        Bytes payload;
        int tx = 0;
        std::int64_t tx_time = 0, timeout = 0;
        int ack_count = 0;
    };

    void check_open() {
        if (failed_) throw NetError(NetError::Kind::Other, "mieru: " + error_);
        if (closing_ || remote_closed_) throw NetError(NetError::Kind::Closed, "mieru: session closed");
    }
    bool eof() const {
        return remote_closed_ ||
               (close_seq_ && (next_recv_ >= *close_seq_ || now_us() - close_seen_ > 3'000'000));
    }
    void wake() { inbox_->wake(); }
    int receive_window() const {
        const std::size_t frag = std::max<std::size_t>(1, max_fragment(*cfg_, true));
        const long used = static_cast<long>(recv_buf_.size()) + static_cast<long>((rbuf_.size() - rpos_ + frag - 1) / frag);
        return static_cast<int>(std::max<long>(0, 4096 - used));
    }
    std::int64_t rto() const {
        std::int64_t r = has_rtt_ ? srtt_ + std::max<std::int64_t>(4 * rttvar_, 10'000) + 1'000 : 1'000'000;
        return static_cast<std::int64_t>(static_cast<double>(r) * 1.5);
    }
    std::int64_t seg_timeout(int tx) const {
        return std::min<std::int64_t>(static_cast<std::int64_t>(static_cast<double>(rto()) * std::pow(1.5, tx)),
                                      10'000'000);
    }

    // Encrypts and sends one segment. Must hold mu_.
    void send_seg(const Seg& s) {
        const Bytes nonce = carrier_->nonce();
        Bytes pkt = nonce;
        if (is_session_proto(s.proto)) {
            const Bytes pad = session_padding(*cfg_, true, s.payload.size());
            pkt += block_.seal_with(nonce, session_meta(s.proto, sid_, s.seq, 0,
                                                        static_cast<std::uint16_t>(s.payload.size()),
                                                        static_cast<std::uint8_t>(pad.size())));
            if (!s.payload.empty()) pkt += block_.seal_with(nonce, s.payload);
            pkt += pad;
        } else {
            DataAck d;
            d.proto = s.proto;
            d.sid = sid_;
            d.seq = s.seq;
            d.unack = next_recv_;
            d.window = static_cast<std::uint16_t>(receive_window());
            last_window_ = d.window;
            d.fragment = s.fragment;
            d.payload_len = static_cast<std::uint16_t>(s.payload.size());
            if (d.low_entropy()) prepare_low_entropy(*cfg_, d, s.payload.size());
            const Bytes p1 = padding_ascii(max_padding(*cfg_, true, d.payload_len, 0, true), 0);
            const Bytes p2 = padding_ascii(max_padding(*cfg_, true, d.payload_len, p1.size(), false), 0);
            d.prefix = static_cast<std::uint8_t>(p1.size());
            d.suffix = static_cast<std::uint8_t>(p2.size());
            pkt += block_.seal_with(nonce, d.marshal());
            pkt += p1;
            if (!s.payload.empty()) {
                Bytes sealed = block_.seal_with(nonce, s.payload);
                pkt += d.low_entropy() ? encode_wire_payload(*cfg_, d, sealed) : sealed;
            }
            pkt += p2;
        }
        const auto error = carrier_->send(pkt);
        if (error && error != EAGAIN && error != EWOULDBLOCK && error != ENOBUFS && error != ECONNREFUSED)
            set_failed(std::string("send failed: ") + std::strerror(error));
        last_tx_ = now_us();
    }

    void set_failed(std::string e) {
        if (!failed_) {
            failed_ = true;
            error_ = std::move(e);
        }
        cv_.notify_all();
    }

    void on_unack(std::uint32_t unack) {
        // RTT is sampled only from the newest segment of a cumulative ack,
        // and only when nothing in that ack was retransmitted: a segment
        // that waited behind a hole would measure the recovery, not the
        // path, and inflate the timeout (Karn's rule).
        const auto now = now_us();
        bool retransmitted = false;
        std::int64_t last_tx_time = 0;
        int last_tx = 0;
        bool any = false;
        while (!send_buf_.empty() && send_buf_.begin()->first < unack) {
            const auto& s = send_buf_.begin()->second;
            retransmitted |= s.tx > 1;
            last_tx_time = s.tx_time;
            last_tx = s.tx;
            any = true;
            // Congestion window: slow start, then additive increase.
            if (cwnd_ < ssthresh_)
                cwnd_ += 1;
            else
                cwnd_ += 1.0 / cwnd_;
            cwnd_ = std::min(cwnd_, 4096.0);
            send_buf_.erase(send_buf_.begin());
        }
        if (any && !retransmitted && last_tx == 1) {
            const std::int64_t sample = now - last_tx_time;
            if (sample > 0) {
                if (!has_rtt_) {
                    has_rtt_ = true;
                    srtt_ = sample;
                    rttvar_ = sample / 2;
                } else {
                    rttvar_ = (3 * rttvar_ + std::llabs(srtt_ - sample)) / 4;
                    srtt_ = (7 * srtt_ + sample) / 8;
                }
            }
        }
        if (any) cv_.notify_all();
    }

    void request_ack() {
        if (!ack_pending_) {
            ack_pending_ = true;
            ack_deadline_ = now_us() + 1000;
        }
    }

    void deliver() {
        while (!recv_buf_.empty()) {
            auto it = recv_buf_.begin();
            if (it->first < next_recv_) {
                recv_buf_.erase(it);
                continue;
            }
            if (it->first != next_recv_) break;
            if (it->second.first == kOpenSessionResponse) established_ = true;
            rbuf_ += it->second.second;
            recv_buf_.erase(it);
            ++next_recv_;
        }
        cv_.notify_all();
    }

    // Handles one datagram. Must hold mu_.
    void on_packet(const ReceivedPacket& data) {
        const auto& pkt = data.wire;
        const auto& meta = data.metadata;
        const std::string_view nonce(pkt.data(), kNonceSize);
        const auto proto = static_cast<std::uint8_t>(meta[0]);
        if (be32(meta.data() + 6) != sid_) return;
        std::string_view rest = std::string_view(pkt).substr(kNonceSize + kMetaLen + kTagSize);
        if (is_session_proto(proto)) {
            const std::uint16_t plen = be16(meta.data() + 15);
            const std::size_t suffix = static_cast<std::uint8_t>(meta[17]);
            Bytes payload;
            if (plen) {
                if (rest.size() != plen + kTagSize + suffix) return;
                if (!block_.open_with(nonce, rest.substr(0, plen + kTagSize), payload)) return;
            } else if (rest.size() != suffix) {
                return;
            }
            const std::uint32_t seq = be32(meta.data() + 10);
            if (proto == kOpenSessionResponse) {
                if (seq >= next_recv_ && !recv_buf_.count(seq)) recv_buf_[seq] = {proto, std::move(payload)};
                request_ack();
                deliver();
            } else if (proto == kCloseSessionRequest) {
                Seg s;
                s.proto = kCloseSessionResponse;
                s.seq = next_send_++;
                send_seg(s);
                if (!close_seq_) {
                    close_seq_ = seq;
                    close_seen_ = now_us();
                }
                cv_.notify_all();
            } else if (proto == kCloseSessionResponse) {
                remote_closed_ = true;
                cv_.notify_all();
            }
            return;
        }
        if (!is_data_ack_proto(proto)) return;
        const DataAck d = DataAck::parse(meta);
        if (d.low_entropy() && !d.le_valid()) return;
        if (d.prefix > rest.size()) return;
        rest.remove_prefix(d.prefix);
        Bytes payload;
        if (d.payload_len) {
            const std::size_t wire = d.payload_len + kTagSize;
            if (rest.size() != wire + d.suffix) return;
            Bytes sealed(rest.substr(0, wire));
            if (d.low_entropy()) {
                Bytes dec;
                if (!decode_wire_payload(d, sealed, dec)) return;
                sealed = std::move(dec);
            }
            if (!block_.open_with(nonce, sealed, payload)) return;
        } else if (rest.size() != d.suffix) {
            return;
        }
        on_unack(d.unack);
        remote_window_ = d.window;
        if (proto == kDataS2C || proto == kDataS2CLowEntropy) {
            if (d.seq >= next_recv_ && d.seq < next_recv_ + 8192 && !recv_buf_.count(d.seq))
                recv_buf_[d.seq] = {proto, std::move(payload)};
            request_ack();
            deliver();
        } else if (proto == kAckS2C) {
            if (auto it = send_buf_.find(d.unack); it != send_buf_.end() && ++it->second.ack_count >= 3 &&
                                                   it->second.tx <= 1)
                next_rtx_ = 0;  // fast retransmit on the next output pass
        }
    }

    // Retransmissions, new segments and acknowledgements. Must hold mu_.
    void output() {
        const auto now = now_us();
        if (!send_buf_.empty() && now >= next_rtx_) {
            bool loss = false, timeout = false;
            std::int64_t next = INT64_MAX;
            for (auto& [seq, s] : send_buf_) {
                if (s.tx >= 20) {
                    set_failed("too many retransmissions");
                    return;
                }
                const bool early = s.ack_count >= 3 && s.tx <= 1;
                if (early || now - s.tx_time >= s.timeout) {
                    (early ? loss : timeout) = true;
                    s.ack_count = 0;
                    ++s.tx;
                    s.tx_time = now;
                    s.timeout = seg_timeout(s.tx);
                    send_seg(s);
                }
                next = std::min(next, s.tx_time + s.timeout);
            }
            next_rtx_ = next;
            if (timeout || loss) {
                ssthresh_ = std::max(16.0, cwnd_ * 0.7);
                cwnd_ = timeout ? std::max(16.0, cwnd_ * 0.5) : ssthresh_;
            }
        }
        const long window = std::max<long>(
            0, std::min<long>(static_cast<long>(cwnd_) - static_cast<long>(send_buf_.size()), remote_window_));
        long sent = 0;
        while (!send_queue_.empty() && sent < window && send_buf_.size() < 4095) {
            if (!established_ && send_queue_.front().proto != kOpenSessionRequest) break;
            Seg s = std::move(send_queue_.front());
            send_queue_.pop_front();
            s.tx = 1;
            s.tx_time = now;
            s.timeout = seg_timeout(1);
            if (send_buf_.empty())
                next_rtx_ = std::min(s.tx_time + s.timeout, s.tx_time + 10'000);
            else
                next_rtx_ = std::min(next_rtx_, s.tx_time + s.timeout);
            send_seg(s);
            send_buf_.emplace(s.seq, std::move(s));
            ++sent;
        }
        if (sent) cv_.notify_all();
        if (established_ && ((ack_pending_ && now >= ack_deadline_) || now - last_tx_ > 5'000'000 + jitter_us_)) {
            ack_pending_ = false;
            Seg a;
            a.proto = kAckC2S;
            a.seq = next_send_ ? next_send_ - 1 : 0;
            send_seg(a);
            jitter_us_ = rand_int(1000) * 1000;
        }
    }

    std::int64_t next_wakeup_us() const {
        std::int64_t next = now_us() + 50'000;
        if (!send_buf_.empty()) next = std::min(next, next_rtx_);
        if (established_) {
            if (ack_pending_) next = std::min(next, ack_deadline_);
            next = std::min(next, last_tx_ + 5'000'000 + jitter_us_);
        }
        return next;
    }

    void loop() {
        while (!stop_) {
            int timeout_ms;
            {
                std::lock_guard lk(mu_);
                const auto d = next_wakeup_us() - now_us();
                timeout_ms = d <= 0 ? 0 : static_cast<int>((d + 999) / 1000);
            }
            pollfd descriptor{inbox_->wake_fd(), POLLIN, 0};
            ::poll(&descriptor, 1, timeout_ms);
            if (stop_) break;
            if (descriptor.revents & POLLIN) inbox_->drain_wake();
            std::lock_guard lk(mu_);
            if (inbox_->broken()) {
                set_failed("UDP underlay failed");
                break;
            }
            int i = 0;
            for (; i < 256; ++i) {
                auto packet = inbox_->pop();
                if (!packet) break;
                on_packet(*packet);
            }
            if (i == 256) wake();  // the bounded burst may have left inbox work
            if (failed_ || remote_closed_) {
                cv_.notify_all();
                if (failed_) break;
            }
            output();
            if (failed_) break;
        }
        std::lock_guard lk(mu_);
        cv_.notify_all();
    }

    ConfigPtr cfg_;
    std::shared_ptr<PacketCarrier> carrier_;
    std::shared_ptr<PacketInbox> inbox_;
    Block block_;
    std::uint32_t sid_;
    std::thread thread_;
    std::atomic<bool> stop_{false};

    std::mutex mu_;
    std::condition_variable cv_;
    std::deque<Seg> send_queue_;
    std::map<std::uint32_t, Seg> send_buf_;
    std::map<std::uint32_t, std::pair<std::uint8_t, Bytes>> recv_buf_;
    Bytes rbuf_;
    std::size_t rpos_ = 0;
    std::uint32_t next_send_ = 0, next_recv_ = 0;
    long remote_window_ = 16;
    double cwnd_ = 16, ssthresh_ = 4096;
    bool has_rtt_ = false;
    std::int64_t srtt_ = 0, rttvar_ = 0;
    std::int64_t next_rtx_ = 0, last_tx_ = 0, ack_deadline_ = 0, jitter_us_ = 0;
    bool ack_pending_ = false;
    int last_window_ = 4096;
    bool open_sent_ = false, established_ = false, closing_ = false, remote_closed_ = false, failed_ = false;
    std::optional<std::uint32_t> close_seq_;
    std::int64_t close_seen_ = 0;
    std::string error_;
};

// --------------------------------------------------------------- handshake

void read_reply(net::Stream& s, Deadline dl) {
    unsigned char h[3];
    s.read_exact(h, 3, dl);
    if (h[0] != 5) mfail("bad reply version");
    std::string host;
    std::uint16_t port = 0;
    read_socks_addr(s, dl, host, port);
    if (h[1] != 0) mfail("server returned socks5 error code " + std::to_string(h[1]));
}

// HANDSHAKE_NO_WAIT: the request leaves with the first write and the reply
// is read before the first read (apis/internal/early_conn.go).
class EarlyRequestStream final : public net::Stream {
public:
    EarlyRequestStream(StreamPtr inner, std::string req) : inner_(std::move(inner)), req_(std::move(req)) {}

    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        std::unique_lock lk(mu_);
        if (!sent_) {
            sent_ = true;
            std::string first = req_;
            first.append(static_cast<const char*>(buf), n);
            lk.unlock();
            inner_->write_all(first, dl);
            return;
        }
        lk.unlock();
        inner_->write_all(buf, n, dl);
    }
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        {
            std::unique_lock lk(mu_);
            if (!sent_) {
                sent_ = true;
                lk.unlock();
                inner_->write_all(req_, dl);
            }
        }
        if (!replied_) {
            read_reply(*inner_, dl);
            replied_ = true;
        }
        return inner_->read_some(buf, n, dl);
    }
    void close() override { inner_->close(); }
    std::string remote_address() const override { return inner_->remote_address(); }

private:
    StreamPtr inner_;
    std::string req_;
    std::mutex mu_;
    bool sent_ = false;
    bool replied_ = false;
};

// UDP associate over a session (PacketOverStreamTunnel + UDPAssociateWrapper).
class AssociateConn final : public net::PacketConn {
public:
    explicit AssociateConn(StreamPtr s) : s_(std::move(s)) {}
    ~AssociateConn() override { close(); }

    void send_to(const void* buf, std::size_t n, const net::Endpoint& to, Deadline dl) override {
        std::string body("\0\0\0", 3);
        body += socks_addr(to.host, to.port);
        body.append(static_cast<const char*>(buf), n);
        if (body.size() > 65535) mfail("packet too large");
        std::string frame(1, '\0');
        put_be16(frame, static_cast<std::uint16_t>(body.size()));
        frame += body;
        frame.push_back('\xff');
        std::lock_guard lk(wmu_);
        s_->write_all(frame, dl);
    }

    std::size_t recv_from(void* buf, std::size_t n, net::Endpoint& from, Deadline dl) override {
        std::lock_guard lk(rmu_);
        for (;;) {
            if (rbuf_.size() >= 3) {
                if (rbuf_[0] != '\0') mfail("bad packet prefix");
                const std::size_t len = be16(rbuf_.data() + 1);
                if (rbuf_.size() >= len + 4) {
                    if (rbuf_[3 + len] != '\xff') mfail("bad packet suffix");
                    const std::string body = rbuf_.substr(3, len);
                    rbuf_.erase(0, len + 4);
                    if (body.size() <= 6 || body[0] || body[1] || body[2]) mfail("invalid UDP header");
                    std::size_t off = 3;
                    std::string host;
                    std::uint16_t port = 0;
                    if (!parse_socks_addr(body, off, host, port)) mfail("invalid UDP header");
                    if (body[3] == 3) continue;  // FQDN replies are unsupported, as in mieru
                    from = {host, port};
                    const std::size_t k = std::min(n, body.size() - off);
                    std::memcpy(buf, body.data() + off, k);
                    return k;
                }
            }
            char tmp[65536];
            const auto k = s_->read_some(tmp, sizeof tmp, dl);
            if (k == 0) throw NetError(NetError::Kind::Closed, "mieru: session closed");
            rbuf_.append(tmp, k);
        }
    }

    void close() override {
        if (!closed_.exchange(true)) s_->close();
    }

private:
    StreamPtr s_;
    std::mutex wmu_, rmu_;
    std::string rbuf_;
    std::atomic<bool> closed_{false};
};

class MieruOutbound final : public Outbound {
public:
    std::string type_name() const override { return "Mieru"; }
    bool supports_udp() const override { return cfg->opts.boolean("udp"); }

    StreamPtr open_session(Deadline dl, bool exclusive = false) {
        if (cfg->udp) {
            return pooled(udp_pool_, exclusive,
                          [&] { return std::make_shared<PacketCarrier>(cfg, dl); },
                          [&](const auto& c) { return std::make_unique<PacketSession>(cfg, c); }, dl);
        }
        return pooled(tcp_pool_, exclusive,
                      [&] { return std::make_shared<TcpCarrier>(dial_server(cfg->server, cfg->pick_port(), dl, cfg->opts), cfg); },
                      [](const auto& c) { return std::make_unique<TcpSession>(c); }, dl);
    }

    StreamPtr dial(const std::string& host, std::uint16_t port, Deadline dl) override {
        auto s = open_session(dl);
        std::string req("\x05\x01\x00", 3);
        req += socks_addr(host, port);
        if (cfg->no_wait) return std::make_unique<EarlyRequestStream>(std::move(s), req);
        s->write_all(req, dl);
        read_reply(*s, dl);
        return s;
    }

    PacketConnPtr listen_packet(Deadline dl) override {
        // mihomo's Mieru listener keys UDP NAT by the carrier peer endpoint,
        // not the Mieru session ID. Two associations on the same endpoint
        // would race to receive each other's replies, even over TCP carriers.
        auto s = open_session(dl, true);
        std::string req("\x05\x03\x00", 3);
        req += socks_addr("0.0.0.0", 0);
        s->write_all(req, dl);
        read_reply(*s, dl);
        return std::make_unique<AssociateConn>(std::move(s));
    }

    ConfigPtr cfg;

private:
    template <class Carrier, class NewCarrier, class NewSession>
    StreamPtr pooled(std::vector<std::shared_ptr<Carrier>>& pool, bool exclusive, NewCarrier open_carrier,
                     NewSession open, Deadline dl) {
        const int factor = cfg->multiplex_factor;
        if (exclusive || factor == 0) return open(open_carrier());
        std::unique_lock lock(pool_mu_, std::defer_lock);
        if (!lock.try_lock_until(dl)) throw NetError(NetError::Kind::Timeout, "mieru: underlay pool deadline");
        std::erase_if(pool, [](const auto& c) { return c->retired(); });
        std::vector<std::shared_ptr<Carrier>> active;
        for (const auto& c : pool)
            if (c->reusable()) active.push_back(c);
        // One slot opens a new underlay; each reusable underlay has factor slots.
        const auto existing = active.size() * static_cast<std::size_t>(factor);
        const auto slot = static_cast<std::size_t>(crypto::random_u64() % (existing + 1));
        lock.unlock();
        if (slot < existing) {
            try {
                return open(active[slot / factor]);
            } catch (const NetError&) {
                if (net::Clock::now() >= dl) throw;
            }
        }
        // A slow network dial must not block reuse by other callers.
        auto c = open_carrier();
        auto session = open(c);
        if (lock.try_lock_until(dl)) pool.push_back(std::move(c));
        return session;
    }

    std::timed_mutex pool_mu_;
    std::vector<std::shared_ptr<TcpCarrier>> tcp_pool_;
    std::vector<std::shared_ptr<PacketCarrier>> udp_pool_;
};

}  // namespace
}  // namespace mieru

OutboundPtr make_mieru(const Opts& o, std::string& err) {
    using namespace mieru;
    auto ob = std::make_unique<MieruOutbound>();
    fill_common(*ob, o);
    auto cfg = std::make_shared<Config>();
    cfg->opts = o;
    cfg->server = o.str("server");
    const auto port = o.integer("port");
    const auto range = o.str("port-range");
    if (cfg->server.empty()) {
        err = "server is empty";
        return nullptr;
    }
    if (port == 0 && range.empty()) {
        err = "either port or port-range must be set";
        return nullptr;
    }
    if (port != 0 && !range.empty()) {
        err = "port and port-range cannot be set at the same time";
        return nullptr;
    }
    if (port != 0) {
        if (port < 1 || port > 65535) {
            err = "port must be between 1 and 65535";
            return nullptr;
        }
        cfg->port_lo = cfg->port_hi = static_cast<std::uint16_t>(port);
    } else {
        int begin = 0, end = 0;
        if (std::sscanf(range.c_str(), "%d-%d", &begin, &end) != 2) {
            err = "invalid port-range format";
            return nullptr;
        }
        if (begin < 1 || begin > 65535 || end < 1 || end > 65535) {
            err = "port-range ports must be between 1 and 65535";
            return nullptr;
        }
        if (begin > end) {
            err = "begin port must be less than or equal to end port";
            return nullptr;
        }
        cfg->port_lo = static_cast<std::uint16_t>(begin);
        cfg->port_hi = static_cast<std::uint16_t>(end);
        ob->port = cfg->port_lo;
    }
    const auto transport = o.str("transport");
    if (transport != "TCP" && transport != "UDP") {
        err = "transport must be TCP or UDP";
        return nullptr;
    }
    cfg->udp = transport == "UDP";
    cfg->username = o.str("username");
    cfg->password = o.str("password");
    if (cfg->username.empty()) {
        err = "username is empty";
        return nullptr;
    }
    if (cfg->password.empty()) {
        err = "password is empty";
        return nullptr;
    }
    if (const auto m = o.str("multiplexing"); !m.empty()) {
        if (m == "MULTIPLEXING_OFF") cfg->multiplex_factor = 0;
        else if (m == "MULTIPLEXING_LOW" || m == "MULTIPLEXING_DEFAULT") cfg->multiplex_factor = 1;
        else if (m == "MULTIPLEXING_MIDDLE") cfg->multiplex_factor = 2;
        else if (m == "MULTIPLEXING_HIGH") cfg->multiplex_factor = 3;
        else {
            err = "invalid multiplexing level: " + m;
            return nullptr;
        }
    }
    if (const auto h = o.str("handshake-mode"); !h.empty()) {
        if (h != "HANDSHAKE_DEFAULT" && h != "HANDSHAKE_STANDARD" && h != "HANDSHAKE_NO_WAIT") {
            err = "invalid handshake mode: " + h;
            return nullptr;
        }
        cfg->no_wait = h == "HANDSHAKE_NO_WAIT";
    }
    std::string tp_err;
    if (!parse_traffic_pattern(o.str("traffic-pattern"), cfg->tp, tp_err)) {
        err = "failed to decode traffic pattern \"" + o.str("traffic-pattern") + "\": " + tp_err;
        return nullptr;
    }
    cfg->session_padding_strategy = fixed_int_v(2, cfg->username);
    cfg->ascii_run = 24 + fixed_int_vh(17);
    cfg->le_padding_bit = fixed_int_vh(2);
    ob->cfg = std::move(cfg);
    return ob;
}

}  // namespace ms::proxy
