// WireGuard (mihomo's "wireguard" proxy type): Noise_IKpsk2 handshakes and
// transport data over UDP, with a userspace TCP/IP stack (lwIP, see
// netstack.hpp) carrying the TCP and UDP connections inside the tunnel.
//
// Covered: one peer (top-level server/port/public-key) or several (`peers`
// with allowed-ips), pre-shared keys, `reserved` header bytes (Cloudflare
// WARP), mtu, persistent-keepalive, rekeying, cookie replies, and DNS
// through the tunnel (remote-dns-resolve with `dns`). Not covered: the
// AmneziaWG options, which are rejected.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/core_names.h>
#include <openssl/evp.h>

#include <array>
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
    static bool usable(const Peer& p) {
        return p.current && Clock::now() - p.current->created < kRejectAfterTime &&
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

    void transmit(Peer& p, Bytes& msg) {
        if (msg.size() >= 4) std::memcpy(msg.data() + 1, p.cfg.reserved.data(), 3);
        ::sendto(p.fd, msg.data(), msg.size(), MSG_DONTWAIT, reinterpret_cast<const sockaddr*>(&p.addr), p.addr_len);
        p.last_sent = Clock::now();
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
        msg[0] = static_cast<char>(kInitiation);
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
        transmit(p, msg);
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
        Bytes plain(padded, '\0');
        if (n) std::memcpy(plain.data(), pkt, n);
        Bytes msg(kDataHeader + padded + kTag, '\0');
        msg[0] = static_cast<char>(kData);
        put_le32(&msg[4], kp.remote_index);
        const std::uint64_t counter = kp.send_counter++;
        for (int i = 0; i < 8; ++i) msg[8 + i] = static_cast<char>(counter >> (8 * i));
        kp.send.seal(counter, plain.data(), padded, msg.data() + kDataHeader);
        transmit(p, msg);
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
        if (!p->handshaking && (Clock::now() - p->current->created >= kRekeyAfterTime ||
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
        if (!kp || Clock::now() - kp->created >= kRejectAfterTime) return {};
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
                if (now - p.handshake_started >= kRekeyAttemptTime) {
                    p.handshaking = false;
                    p.handshake_error = "no response from the peer";
                    p.cv.notify_all();
                } else if (now - p.initiation_sent >= kRekeyTimeout) {
                    send_initiation(p);
                }
            }
            if (!usable(p)) continue;
            if (cfg_.persistent_keepalive > 0 && now - p.last_sent >= seconds(cfg_.persistent_keepalive)) {
                send_data(p, nullptr, 0);
            } else if (p.last_received > p.last_sent && now - p.last_sent >= kKeepaliveTimeout) {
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
            if (Clock::now() - last_timers >= std::chrono::milliseconds(100)) {
                last_timers = Clock::now();
                timers();
            }
        }
    }

    void handle(Bytes msg) {
        // Reserved bytes (WARP) are not part of the protocol.
        std::memset(msg.data() + 1, 0, 3);
        const auto type = static_cast<std::uint8_t>(msg[0]);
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

    // DNS over UDP through the tunnel, as mihomo's remote-dns-resolve.
    std::vector<std::string> tunnel_lookup(Device& dev, const std::string& host, Deadline dl) {
        std::vector<std::string> out;
        auto conn = dev.nic().udp_open();
        for (const auto& server : cfg_.dns) {
            std::string ip = server;
            std::uint16_t port = 53;
            if (ip.size() > 2 && ip.front() == '[') {
                const auto close = ip.find(']');
                if (close != std::string::npos && close + 2 < ip.size() && ip[close + 1] == ':')
                    port = static_cast<std::uint16_t>(std::atoi(ip.c_str() + close + 2));
                ip = ip.substr(1, close - 1);
            } else if (std::count(ip.begin(), ip.end(), ':') == 1) {
                port = static_cast<std::uint16_t>(std::atoi(ip.c_str() + ip.find(':') + 1));
                ip = ip.substr(0, ip.find(':'));
            }
            try {
                dev.ready_for(ip, dl);
            } catch (const NetError&) {
                continue;
            }
            for (std::uint16_t qtype : {std::uint16_t{1}, std::uint16_t{28}}) {
                if ((qtype == 1 && !dev.nic().has_ip4()) || (qtype == 28 && !dev.nic().has_ip6())) continue;
                const auto id = static_cast<std::uint16_t>(crypto::random_u64());
                const std::string q = net::dns_build_query(host, qtype, id);
                for (int attempt = 0; attempt < 2; ++attempt) {
                    try {
                        conn->send_to(q.data(), q.size(), {ip, port}, dl);
                        std::string buf(4096, '\0');
                        net::Endpoint from;
                        const auto wait = std::min(dl, net::after_ms(2000));
                        const auto n = conn->recv_from(buf.data(), buf.size(), from, wait);
                        buf.resize(n);
                        if (buf.size() < 2 || ((static_cast<unsigned char>(buf[0]) << 8) |
                                               static_cast<unsigned char>(buf[1])) != id)
                            continue;
                        net::dns_parse_answers(buf, qtype, out);
                        break;
                    } catch (const NetError& e) {
                        if (!e.timeout() || net::Clock::now() >= dl) break;
                    }
                }
            }
            if (!out.empty()) break;
        }
        conn->close();
        return out;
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
        if (o.has("amnezia-wg-option")) wg_fail("amnezia-wg-option is not supported yet");
        Config c;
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
