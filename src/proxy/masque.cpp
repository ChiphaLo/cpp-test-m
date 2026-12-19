// Masque (mihomo adapter/outbound/masque.go, transport/masque): Cloudflare
// WARP's MASQUE endpoint. Both sides authenticate with pinned ECDSA keys:
// the client presents a self-signed certificate for `private-key`, and the
// server's certificates must carry `public-key` (the chain is not checked
// otherwise, since the SNI names a different host).
//
// - network h3 (default): HTTP/3 extended CONNECT with :protocol
//   cf-connect-ip (RFC 9484 as Cloudflare runs it). IP packets travel in
//   HTTP datagrams with context ID 0 after the client advertises routes to
//   everything.
// - network h2: HTTP/2 CONNECT with `cf-connect-proto: cf-connect-ip`; IP
//   packets travel in DATAGRAM capsules (type 0) without a context ID.
// - network h3-l4proxy: plain HTTP/3 CONNECT to host:port for each TCP dial
//   (no UDP), at Cloudflare's proxy SNI.
//
// In the IP modes a userspace stack (netstack.hpp) terminates TCP and UDP
// at `ip` / `ipv6`, as for WireGuard. One tunnel serves every dial while it
// lives; a thread of its own moves packets between it and the stack.
#include <arpa/inet.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <charconv>
#include <cstring>
#include <deque>
#include <mutex>
#include <thread>

#include <nghttp2/nghttp2.h>

#include "net/dns.hpp"
#include "net/tls.hpp"
#include "proxy/encoding.hpp"
#include "proxy/netstack.hpp"
#include "proxy/protocols.hpp"
#include "proxy/quic.hpp"
#include "proxy/tls.hpp"
#include "proxy/xhttp_h3.hpp"

namespace ms::proxy {
namespace {

constexpr const char* kConnectSni = "consumer-masque.cloudflareclient.com";
constexpr const char* kL4ConnectSni = "consumer-masque-proxy.cloudflareclient.com";
constexpr const char* kConnectUri = "https://cloudflareaccess.com";
constexpr std::uint64_t kFrameData = 0x0, kFrameHeaders = 0x1, kFrameSettings = 0x4;
constexpr std::uint64_t kSettingDatagram = 0x33, kSettingDatagramDraft00 = 0x276;
constexpr std::uint64_t kCapsuleDatagram = 0x0, kCapsuleRouteAdvertisement = 0x3;
constexpr std::size_t kQueueLimit = 4096;

using PkeyPtr = std::shared_ptr<EVP_PKEY>;
using X509Ptr = std::shared_ptr<X509>;

// ------------------------------------------------------------ credentials

struct Credentials {
    PkeyPtr key, peer;
    X509Ptr cert;
    std::string cert_pem, key_pem;
    bool skip_verify = false;

    // transport/masque PrepareTlsConfig's VerifyConnection: every
    // certificate the server sends must carry the pinned ECDSA key.
    void verify(const std::vector<X509*>& chain) const {
        if (skip_verify) return;
        std::string err;
        for (X509* cert : chain) {
            EVP_PKEY* pub = X509_get0_pubkey(cert);
            std::string e;
            if (!pub || EVP_PKEY_get_base_id(pub) != EVP_PKEY_EC)
                e = "x509: cannot verify signature: algorithm unimplemented";
            else if (EVP_PKEY_eq(pub, peer.get()) != 1)
                e = "x509: no valid chains built: remote endpoint has a different public key than what we trust";
            if (!e.empty()) err += (err.empty() ? "" : "\n") + e;
        }
        if (chain.empty()) err = "x509: no valid chains built: remote endpoint has a different public key than what we trust";
        if (!err.empty()) fail(err);
    }
};

std::string der_of(const std::string& base64, const char* what) {
    auto out = base64_decode_any(base64);
    if (out.empty()) fail(std::string("failed to decode ") + what + ": illegal base64 data at input byte 0");
    return out;
}

Credentials load_credentials(const Opts& o) {
    Credentials c;
    const auto priv = der_of(o.str("private-key"), "private key");
    const auto* p = reinterpret_cast<const unsigned char*>(priv.data());
    EVP_PKEY* key = d2i_PrivateKey(EVP_PKEY_EC, nullptr, &p, static_cast<long>(priv.size()));
    if (!key || p != reinterpret_cast<const unsigned char*>(priv.data()) + priv.size())
        fail("failed to parse private key: x509: failed to parse EC private key");
    c.key.reset(key, EVP_PKEY_free);

    const auto pub = der_of(o.str("public-key"), "public key");
    p = reinterpret_cast<const unsigned char*>(pub.data());
    EVP_PKEY* peer = d2i_PUBKEY(nullptr, &p, static_cast<long>(pub.size()));
    if (!peer) fail("failed to parse public key: x509: failed to parse public key");
    c.peer.reset(peer, EVP_PKEY_free);
    if (EVP_PKEY_get_base_id(peer) != EVP_PKEY_EC) fail("failed to assert public key as ECDSA");

    // GenerateCert: serial 0, valid for a day from now, empty names.
    X509* cert = X509_new();
    c.cert.reset(cert, X509_free);
    const int bits = EVP_PKEY_get_bits(key);
    const EVP_MD* md = bits > 384 ? EVP_sha512() : bits > 256 ? EVP_sha384() : EVP_sha256();
    if (!cert || X509_set_version(cert, 2) != 1 || ASN1_INTEGER_set(X509_get_serialNumber(cert), 0) != 1 ||
        !X509_gmtime_adj(X509_getm_notBefore(cert), 0) || !X509_gmtime_adj(X509_getm_notAfter(cert), 24 * 3600) ||
        X509_set_pubkey(cert, key) != 1 || X509_sign(cert, key, md) <= 0)
        fail("failed to prepare TLS config: failed to generate cert");

    auto pem = [](auto write) {
        BIO* bio = BIO_new(BIO_s_mem());
        std::string out;
        if (bio && write(bio)) {
            char* data = nullptr;
            const long n = BIO_get_mem_data(bio, &data);
            out.assign(data, static_cast<std::size_t>(n));
        }
        BIO_free(bio);
        return out;
    };
    c.cert_pem = pem([&](BIO* b) { return PEM_write_bio_X509(b, cert) == 1; });
    c.key_pem = pem([&](BIO* b) { return PEM_write_bio_PrivateKey(b, key, nullptr, nullptr, 0, nullptr, nullptr) == 1; });
    c.skip_verify = o.boolean("skip-cert-verify");
    return c;
}

// ------------------------------------------------------------ IP packets

std::uint16_t ipv4_checksum(const unsigned char* h) {
    std::uint32_t sum = 0;
    for (int i = 0; i < 20; i += 2)
        if (i != 10) sum += static_cast<std::uint32_t>(h[i] << 8 | h[i + 1]);
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return static_cast<std::uint16_t>(~sum);
}

// composeDatagram: decrements the TTL / hop limit; false drops the packet.
bool forward(std::string& p) {
    if (p.empty()) return false;
    auto* b = reinterpret_cast<unsigned char*>(p.data());
    switch (b[0] >> 4) {
        case 4: {
            if (p.size() < 20 || b[8] <= 1) return false;
            --b[8];
            const auto sum = ipv4_checksum(b);
            b[10] = static_cast<unsigned char>(sum >> 8);
            b[11] = static_cast<unsigned char>(sum);
            return true;
        }
        case 6:
            if (p.size() < 40 || b[7] <= 1) return false;
            --b[7];
            return true;
        default: return false;
    }
}

// handleIncomingProxiedPacket: the client advertised every route, so only
// the IP version and length are checked.
bool acceptable(std::string_view p) {
    if (p.empty()) return false;
    const auto v = static_cast<unsigned char>(p[0]) >> 4;
    return (v == 4 && p.size() >= 20) || (v == 6 && p.size() >= 40);
}


std::string capsule(std::uint64_t type, std::string_view payload) {
    std::string out;
    put_quic_varint(out, type);
    put_quic_varint(out, payload.size());
    out += payload;
    return out;
}

// Pops whole capsules off the front of `buf`; false while incomplete.
bool next_capsule(std::string& buf, std::uint64_t& type, std::string& payload) {
    std::size_t off = 0;
    std::uint64_t len = 0;
    if (!get_quic_varint(buf, off, type) || !get_quic_varint(buf, off, len) || buf.size() - off < len) return false;
    payload = buf.substr(off, static_cast<std::size_t>(len));
    buf.erase(0, off + static_cast<std::size_t>(len));
    return true;
}

// A tunnel's packet transport, used only by the tunnel thread once started.
class Carrier {
public:
    virtual ~Carrier() = default;
    virtual void send(std::string& packet, Deadline dl) = 0;
    // Collects packets that have arrived, waiting until `dl` or wake() if
    // none have. Throws a non-timeout NetError once the tunnel has ended.
    virtual void receive(std::vector<std::string>& out, Deadline dl) = 0;
    virtual void wake() = 0;  // any thread
    // The largest IP packet that fits in one datagram.
    virtual std::size_t max_packet() const = 0;
};

class Tunnel {
public:
    Tunnel(std::unique_ptr<Carrier> carrier, const std::string& ip4, const std::string& ip6, std::size_t mtu)
        : carrier_(std::move(carrier)) {
        const auto fit = std::min<std::size_t>(mtu, carrier_->max_packet());
        nic_ = netstack::Nic::create([this](const char* p, std::size_t n) { enqueue(p, n); }, ip4, ip6,
                                     static_cast<int>(std::max<std::size_t>(fit, 576)));
        thread_ = std::thread([this] { run(); });
    }
    ~Tunnel() {
        stop_ = true;
        carrier_->wake();
        if (thread_.joinable()) thread_.join();
        nic_->shutdown();
    }
    netstack::Nic& nic() { return *nic_; }
    bool alive() const { return !dead_; }

private:
    void enqueue(const char* p, std::size_t n) {
        {
            std::lock_guard lk(mu_);
            if (queue_.size() >= kQueueLimit) return;
            queue_.emplace_back(p, n);
        }
        carrier_->wake();
    }
    void run() {
        std::vector<std::string> in;
        while (!stop_) {
            std::deque<std::string> out;
            {
                std::lock_guard lk(mu_);
                out.swap(queue_);
            }
            try {
                for (auto& p : out)
                    if (forward(p)) carrier_->send(p, net::after_ms(5000));
                in.clear();
                carrier_->receive(in, net::after_ms(1000));
            } catch (const NetError& e) {
                if (!e.timeout()) break;
            } catch (const std::exception&) {
                break;
            }
            for (const auto& p : in)
                if (acceptable(p)) nic_->input(p.data(), p.size());
        }
        dead_ = true;
        if (!stop_) nic_->shutdown();
    }

    std::unique_ptr<Carrier> carrier_;
    netstack::NicPtr nic_;
    std::mutex mu_;
    std::deque<std::string> queue_;
    std::atomic<bool> stop_{false}, dead_{false};
    std::thread thread_;
};

// ------------------------------------------------------------ HTTP/3

void put_qpack_prefix(std::string& out, unsigned tag, unsigned bits, std::size_t n) {
    const std::size_t mask = (std::size_t{1} << bits) - 1;
    if (n < mask) {
        out += static_cast<char>(tag | n);
        return;
    }
    out += static_cast<char>(tag | mask);
    n -= mask;
    while (n >= 128) {
        out += static_cast<char>(0x80 | (n & 0x7f));
        n >>= 7;
    }
    out += static_cast<char>(n);
}

// A plain CONNECT (no :scheme or :path), literal names, no Huffman.
std::string plain_connect_headers(const std::string& authority) {
    std::string out("\x00\x00", 2);
    for (const auto& [name, value] : {std::pair<std::string, std::string>{":method", "CONNECT"},
                                      std::pair<std::string, std::string>{":authority", authority}}) {
        put_qpack_prefix(out, 0x20, 3, name.size());
        out += name;
        put_qpack_prefix(out, 0x00, 7, value.size());
        out += value;
    }
    return out;
}

std::string h3_frame(std::uint64_t type, std::string_view payload) {
    std::string out;
    put_quic_varint(out, type);
    put_quic_varint(out, payload.size());
    out += payload;
    return out;
}

std::uint64_t read_varint(net::Stream& s, Deadline dl, bool& eof) {
    unsigned char first;
    if (!s.read_some(&first, 1, dl)) {
        eof = true;
        return 0;
    }
    std::uint64_t v = first & 0x3f;
    for (std::size_t i = 1; i < (std::size_t{1} << (first >> 6)); ++i) {
        unsigned char b;
        s.read_exact(&b, 1, dl);
        v = v << 8 | b;
    }
    return v;
}

// Reads frames up to the final response HEADERS and returns its :status.
int read_response_status(net::Stream& s, Deadline dl) {
    for (;;) {
        bool eof = false;
        const auto type = read_varint(s, dl, eof);
        if (eof) fail("failed to read response: stream closed");
        const auto len = read_varint(s, dl, eof);
        if (eof || len > (1u << 20)) fail("failed to read response: invalid frame");
        std::string payload(static_cast<std::size_t>(len), '\0');
        if (len) s.read_exact(payload.data(), payload.size(), dl);
        if (type == kFrameData) fail("failed to read response: DATA before HEADERS");
        if (type != kFrameHeaders) continue;
        const int status = xhttp::h3::decode_status(payload);
        if (status == 0) fail("failed to read response: missing :status");
        if (status >= 200) return status;
    }
}

struct H3Settings {
    bool seen = false, datagrams = false;
};

// Reads the server's control stream until its SETTINGS frame.
H3Settings wait_settings(QuicSession& q, Deadline dl, std::vector<StreamPtr>& keep) {
    struct Uni {
        StreamPtr s;
        std::string buf;
    };
    std::vector<Uni> unis;
    H3Settings result;
    while (!result.seen) {
        while (auto s = q.try_accept_uni_stream()) unis.push_back({std::move(s), {}});
        for (auto& u : unis) {
            while (const auto n = q.buffered(*u.s)) {
                if (n == SIZE_MAX || u.buf.size() > 4096) break;
                char chunk[512];
                const auto got = u.s->read_some(chunk, std::min(n, sizeof chunk), dl);
                if (!got) break;
                u.buf.append(chunk, got);
            }
            std::size_t off = 0;
            std::uint64_t stream_type = 0, frame = 0, len = 0;
            if (!get_quic_varint(u.buf, off, stream_type) || stream_type != 0) continue;
            if (!get_quic_varint(u.buf, off, frame) || !get_quic_varint(u.buf, off, len) ||
                u.buf.size() - off < len)
                continue;
            if (frame != kFrameSettings) fail("connect-ip: missing SETTINGS on the control stream");
            const std::string_view payload(u.buf.data() + off, static_cast<std::size_t>(len));
            std::size_t p = 0;
            while (p < payload.size()) {
                std::uint64_t id = 0, value = 0;
                if (!get_quic_varint(payload, p, id) || !get_quic_varint(payload, p, value))
                    fail("connect-ip: invalid SETTINGS frame");
                if (id == kSettingDatagram) result.datagrams = value == 1;
            }
            result.seen = true;
        }
        if (!result.seen) q.poll(dl);
    }
    for (auto& u : unis) keep.push_back(std::move(u.s));
    return result;
}

void open_h3_control(QuicSession& q, Deadline dl) {
    // SETTINGS_H3_DATAGRAM, and the deprecated draft-00 codepoint that the
    // official client still sends.
    std::string settings;
    for (const auto id : {kSettingDatagram, kSettingDatagramDraft00}) {
        put_quic_varint(settings, id);
        put_quic_varint(settings, 1);
    }
    q.write_uni(q.open_uni(dl), std::string(1, '\0') + h3_frame(kFrameSettings, settings), false, dl);
}

class H3Carrier final : public Carrier {
public:
    H3Carrier(QuicPtr q, StreamPtr request, std::vector<StreamPtr> keep)
        : q_(std::move(q)), request_(std::move(request)), keep_(std::move(keep)) {
        const auto id = q_->stream_id(*request_);
        if (id < 0) fail("connect-ip: unknown request stream");
        quarter_ = static_cast<std::uint64_t>(id) / 4;
        put_quic_varint(prefix_, quarter_);
        prefix_ += '\0';  // context ID 0: IP packets
    }
    ~H3Carrier() override { q_->close(); }

    void send(std::string& packet, Deadline dl) override {
        if (prefix_.size() + packet.size() > q_->max_datagram_size()) return;  // too large: dropped
        pace();
        q_->send_datagram(prefix_ + packet, dl);
    }
    void receive(std::vector<std::string>& out, Deadline dl) override {
        drain_request();
        out.swap(arrived_);
        arrived_.clear();
        take(out);
        if (!out.empty()) return;
        q_->poll(dl);
        drain_request();
        take(out);
    }
    void wake() override { q_->wake(); }
    std::size_t max_packet() const override {
        const auto limit = q_->max_datagram_size();
        return limit > prefix_.size() ? limit - prefix_.size() : 0;
    }

private:
    // QUIC datagrams are never retransmitted, and quic-go queues only 128
    // of them for the application, so a burst from the TCP stack (lwIP does
    // not pace) overflows the server's queue and TCP then waits for its
    // retransmission timeout. Spread bursts over time instead.
    void pace() {
        const auto now = net::Clock::now();
        if (now - burst_start_ > std::chrono::microseconds(kBurstWindowUs)) {
            burst_start_ = now;
            burst_ = 0;
        }
        if (++burst_ <= kBurstPackets) return;
        const auto until = burst_start_ + std::chrono::microseconds(kBurstWindowUs);
        while (net::Clock::now() < until) {
            try {
                q_->poll(until);
            } catch (const NetError& e) {
                if (!e.timeout()) throw;
            }
            take(arrived_);  // the receive queue must not overflow meanwhile
        }
        burst_start_ = net::Clock::now();
        burst_ = 1;
    }
    static constexpr int kBurstPackets = 32;
    static constexpr int kBurstWindowUs = 1000;
    net::Clock::time_point burst_start_{};
    int burst_ = 0;
    std::vector<std::string> arrived_;

    // Capsules from the server (address assignment, routes) are ignored.
    void drain_request() {
        while (const auto n = q_->buffered(*request_)) {
            char chunk[4096];
            if (n == SIZE_MAX || !request_->read_some(chunk, std::min(n, sizeof chunk), net::after_ms(1000)))
                throw NetError(NetError::Kind::Closed, "connect-ip: tunnel closed by the server");
        }
    }
    void take(std::vector<std::string>& out) {
        std::string d;
        while (q_->try_recv_datagram(d)) {
            std::size_t off = 0;
            std::uint64_t quarter = 0, context = 0;
            if (!get_quic_varint(d, off, quarter) || quarter != quarter_ || !get_quic_varint(d, off, context) ||
                context != 0)
                continue;
            out.push_back(d.substr(off));
        }
    }
    QuicPtr q_;
    StreamPtr request_;
    std::vector<StreamPtr> keep_;
    std::uint64_t quarter_ = 0;
    std::string prefix_;
};

// The client's view of an HTTP/3 request stream after CONNECT: DATA frames.
class H3DataStream final : public net::Stream {
public:
    H3DataStream(QuicPtr q, StreamPtr s) : q_(std::move(q)), s_(std::move(s)) {}
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        if (!n) return 0;
        while (left_ == 0) {
            bool eof = false;
            const auto type = read_varint(*s_, dl, eof);
            if (eof) return 0;
            const auto len = read_varint(*s_, dl, eof);
            if (eof) fail("masque: truncated HTTP/3 frame");
            if (type == kFrameData) {
                left_ = len;
                continue;
            }
            for (std::uint64_t skip = len; skip;) {  // trailers, unknown frames
                char chunk[4096];
                const auto k = s_->read_some(chunk, static_cast<std::size_t>(std::min<std::uint64_t>(skip, sizeof chunk)), dl);
                if (!k) fail("masque: truncated HTTP/3 frame");
                skip -= k;
            }
        }
        const auto k = s_->read_some(buf, static_cast<std::size_t>(std::min<std::uint64_t>(n, left_)), dl);
        if (!k) fail("masque: truncated HTTP/3 DATA frame");
        left_ -= k;
        return k;
    }
    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        if (!n) return;
        s_->write_all(h3_frame(kFrameData, {static_cast<const char*>(buf), n}), dl);
    }
    void close() override {
        if (!q_) return;
        q_->close();
        s_->close();
        q_.reset();
    }
    std::string remote_address() const override { return s_->remote_address(); }

private:
    QuicPtr q_;
    StreamPtr s_;
    std::uint64_t left_ = 0;
};

// ------------------------------------------------------------ HTTP/2

class H2Carrier final : public Carrier {
public:
    H2Carrier(StreamPtr tls, const std::string& authority, std::size_t mtu, Deadline dl)
        : tls_(std::move(tls)), mtu_(mtu) {
        nghttp2_session_callbacks* cbs = nullptr;
        nghttp2_session_callbacks_new(&cbs);
        nghttp2_session_callbacks_set_send_callback(cbs, [](nghttp2_session*, const uint8_t* data, size_t len, int,
                                                           void* user) -> ssize_t {
            static_cast<H2Carrier*>(user)->wbuf_.append(reinterpret_cast<const char*>(data), len);
            return static_cast<ssize_t>(len);
        });
        nghttp2_session_callbacks_set_on_data_chunk_recv_callback(
            cbs, [](nghttp2_session*, uint8_t, int32_t sid, const uint8_t* data, size_t len, void* user) {
                auto* self = static_cast<H2Carrier*>(user);
                if (sid == self->sid_) self->rbuf_.append(reinterpret_cast<const char*>(data), len);
                return 0;
            });
        nghttp2_session_callbacks_set_on_stream_close_callback(cbs, [](nghttp2_session*, int32_t sid, uint32_t,
                                                                       void* user) {
            auto* self = static_cast<H2Carrier*>(user);
            if (sid == self->sid_) self->closed_ = true;
            return 0;
        });
        nghttp2_session_callbacks_set_on_header_callback(
            cbs, [](nghttp2_session*, const nghttp2_frame* f, const uint8_t* name, size_t namelen,
                    const uint8_t* value, size_t valuelen, uint8_t, void* user) {
                auto* self = static_cast<H2Carrier*>(user);
                if (f->hd.stream_id == self->sid_ && namelen == 7 && std::memcmp(name, ":status", 7) == 0)
                    self->status_ = std::atoi(std::string(reinterpret_cast<const char*>(value), valuelen).c_str());
                return 0;
            });
        nghttp2_session_client_new(&session_, cbs, this);
        nghttp2_session_callbacks_del(cbs);
        nghttp2_settings_entry iv[] = {{NGHTTP2_SETTINGS_ENABLE_PUSH, 0},
                                       {NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, 4 << 20}};
        nghttp2_submit_settings(session_, NGHTTP2_FLAG_NONE, iv, 2);
        nghttp2_session_set_local_window_size(session_, NGHTTP2_FLAG_NONE, 0, 16 << 20);

        const std::pair<std::string, std::string> headers[] = {{":method", "CONNECT"},
                                                               {":authority", authority},
                                                               {"cf-connect-proto", "cf-connect-ip"},
                                                               {"pq-enabled", "false"}};
        std::vector<nghttp2_nv> nva;
        for (const auto& [k, v] : headers)
            nva.push_back({reinterpret_cast<uint8_t*>(const_cast<char*>(k.data())),
                           reinterpret_cast<uint8_t*>(const_cast<char*>(v.data())), k.size(), v.size(),
                           NGHTTP2_NV_FLAG_NONE});
        nghttp2_data_provider body{};
        body.source.ptr = this;
        body.read_callback = [](nghttp2_session*, int32_t, uint8_t* buf, size_t length, uint32_t*,
                                nghttp2_data_source*, void* user) -> ssize_t {
            auto* self = static_cast<H2Carrier*>(user);
            if (self->obuf_.empty()) return NGHTTP2_ERR_DEFERRED;
            const auto k = std::min(length, self->obuf_.size());
            std::memcpy(buf, self->obuf_.data(), k);
            self->obuf_.erase(0, k);
            return static_cast<ssize_t>(k);
        };
        sid_ = nghttp2_submit_request(session_, nullptr, nva.data(), nva.size(), &body, this);
        if (sid_ < 0) fail("connect-ip: failed to send request");
        flush(dl);
        while (!status_) {
            if (closed_) fail("failed to dial connect-ip over HTTP/2: connect-ip: failed to send request: stream closed");
            recv(dl);
            flush(dl);
        }
        if (status_ < 200 || status_ > 299)
            fail("failed to dial connect-ip over HTTP/2: connect-ip: server responded with " + std::to_string(status_));
        if (status_ != 200) fail("failed to dial connect-ip: " + std::to_string(status_));
    }
    ~H2Carrier() override {
        if (session_) nghttp2_session_del(session_);
        tls_->close();
    }

    void send(std::string& packet, Deadline dl) override {
        obuf_ += capsule(kCapsuleDatagram, packet);
        nghttp2_session_resume_data(session_, sid_);
        flush(dl);
    }
    void receive(std::vector<std::string>& out, Deadline dl) override {
        take(out);
        if (!out.empty()) return;
        flush(dl);
        recv(dl);
        flush(dl);
        take(out);
    }
    void wake() override { tls_->interrupt(); }
    std::size_t max_packet() const override { return mtu_; }

private:
    void flush(Deadline dl) {
        const int rv = nghttp2_session_send(session_);
        if (rv != 0) throw NetError(NetError::Kind::Closed, std::string("connect-ip: ") + nghttp2_strerror(rv));
        if (!wbuf_.empty()) {
            std::string w;
            w.swap(wbuf_);
            tls_->write_all(w, dl);
        }
    }
    void recv(Deadline dl) {
        if (closed_) throw NetError(NetError::Kind::Closed, "connect-ip: tunnel closed by the server");
        char tmp[32768];
        const auto k = tls_->read_some(tmp, sizeof tmp, dl);
        if (!k) throw NetError(NetError::Kind::Closed, "connect-ip: tunnel closed by the server");
        const auto rv = nghttp2_session_mem_recv(session_, reinterpret_cast<const uint8_t*>(tmp), k);
        if (rv < 0) throw NetError(NetError::Kind::Closed, std::string("connect-ip: ") + nghttp2_strerror(static_cast<int>(rv)));
    }
    void take(std::vector<std::string>& out) {
        std::uint64_t type;
        std::string payload;
        while (next_capsule(rbuf_, type, payload))
            if (type == kCapsuleDatagram) out.push_back(std::move(payload));
        if (rbuf_.size() > (1u << 20)) throw NetError(NetError::Kind::Closed, "connect-ip: capsule too large");
    }

    StreamPtr tls_;
    std::size_t mtu_;
    nghttp2_session* session_ = nullptr;
    std::int32_t sid_ = -1;
    int status_ = 0;
    bool closed_ = false;
    std::string wbuf_, rbuf_, obuf_;
};

// ------------------------------------------------------------ outbound

struct Config {
    std::string network, uri, host, path, authority_h2, sni;
    std::string ip4, ip6;
    std::size_t mtu = 1280;
    bool udp = false, remote_dns = false;
    unsigned handshake_timeout = 0;
    std::vector<std::string> dns;
    Credentials creds;
};

std::string strip_prefix(std::string ip, const char* what, bool v6) {
    const auto slash = ip.find('/');
    std::string bits;
    if (slash != std::string::npos) {
        bits = ip.substr(slash + 1);
        ip.resize(slash);
    }
    unsigned char raw[16];
    bool ok = inet_pton(v6 ? AF_INET6 : AF_INET, ip.c_str(), raw) == 1;
    if (ok && !bits.empty()) {
        int n = -1;
        const auto r = std::from_chars(bits.data(), bits.data() + bits.size(), n);
        ok = r.ec == std::errc() && r.ptr == bits.data() + bits.size() && n >= 0 && n <= (v6 ? 128 : 32);
    }
    if (!ok) fail(std::string(what) + " address parse error: netip.ParsePrefix(\"" + ip + (bits.empty() ? "" : "/" + bits) + "\"): invalid prefix");
    return ip;
}

std::string pick(const std::vector<std::string>& ips, const netstack::Nic& nic) {
    for (const auto& ip : ips) {
        const bool v6 = ip.find(':') != std::string::npos;
        if (v6 ? nic.has_ip6() : nic.has_ip4()) return ip;
    }
    return {};
}

class Masque;

class MasquePackets final : public net::PacketConn {
public:
    MasquePackets(Masque& m, std::shared_ptr<Tunnel> t, net::PacketConnPtr inner)
        : m_(m), t_(std::move(t)), inner_(std::move(inner)) {}
    void send_to(const void* buf, std::size_t n, const net::Endpoint& to, Deadline dl) override;
    std::size_t recv_from(void* buf, std::size_t n, net::Endpoint& from, Deadline dl) override {
        return inner_->recv_from(buf, n, from, dl);
    }
    void close() override {
        if (inner_) inner_->close();
        t_.reset();
    }

private:
    Masque& m_;
    std::shared_ptr<Tunnel> t_;
    net::PacketConnPtr inner_;
};

class Masque final : public Outbound {
public:
    Masque(const Opts& o, Config cfg) : opts_(o), cfg_(std::move(cfg)) {
        YAML::Node n = YAML::Clone(o.node());
        n["sni"] = cfg_.sni;
        n.remove("servername");
        n.remove("alpn");
        n.remove("fingerprint");
        n.remove("private-key");  // the client certificate's key, not TLS's own option
        n.remove("public-key");
        quic_opts_ = Opts(n);
        quic_ = std::make_unique<QuicOptions>(quic_opts_);
        quic_->alpn = {"h3"};
        quic_->keep_alive_ms = 30000;
        quic_->cid_length = 20;  // without it the backend occasionally closes with PROTOCOL_VIOLATION
        quic_->incremental_uni = true;
        const auto cc = o.str("congestion-controller");
        quic_->congestion = cc == "new_reno" ? "reno" : cc == "bbr" || cc == "bbr_meta_v1" || cc == "bbr_meta_v2" ? "bbr" : "cubic";
        auto creds = std::make_shared<Credentials>(cfg_.creds);
        quic_->before_handshake = [creds](void* p) {
            auto* ssl = static_cast<SSL*>(p);
            SSL_set_verify(ssl, SSL_VERIFY_NONE, nullptr);
            if (SSL_use_certificate(ssl, creds->cert.get()) != 1 || SSL_use_PrivateKey(ssl, creds->key.get()) != 1)
                fail("masque: cannot use the client certificate");
        };
        quic_->after_handshake = [creds](void* p) {
            STACK_OF(X509)* chain = SSL_get_peer_cert_chain(static_cast<SSL*>(p));
            std::vector<X509*> certs;
            for (int i = 0; chain && i < sk_X509_num(chain); ++i) certs.push_back(sk_X509_value(chain, i));
            creds->verify(certs);
        };
    }
    std::string type_name() const override { return "Masque"; }
    bool supports_udp() const override { return cfg_.udp && cfg_.network != "h3-l4proxy"; }

    StreamPtr dial(const std::string& host, std::uint16_t p, Deadline dl) override {
        if (cfg_.network == "h3-l4proxy") return dial_l4(host, p, dl);
        auto t = tunnel(dl);
        return t->nic().tcp_connect(resolve(*t, host, dl), p, dl, t);
    }

    PacketConnPtr listen_packet(Deadline dl) override {
        if (cfg_.network == "h3-l4proxy") fail("masque L4 proxy mode is not supported for UDP");
        auto t = tunnel(dl);
        return std::make_unique<MasquePackets>(*this, t, t->nic().udp_open(t));
    }

    std::string resolve(Tunnel& t, const std::string& host, Deadline dl) {
        std::string ip;
        if (net::is_ip_literal(host)) {
            ip = host;
            if (ip.size() > 2 && ip.front() == '[') ip = ip.substr(1, ip.size() - 2);
        } else if (cfg_.remote_dns && !cfg_.dns.empty()) {
            ip = pick(netstack::tunnel_dns_lookup(t.nic(), cfg_.dns, host, dl), t.nic());
        } else {
            ip = pick(net::resolve_system(host, net::Network::Tcp, dl), t.nic());
        }
        if (ip.empty()) throw NetError(NetError::Kind::Resolve, "can't resolve ip: " + host);
        return ip;
    }

private:
    Deadline handshake_deadline(Deadline dl) const {
        return cfg_.handshake_timeout ? std::min(dl, net::after(std::chrono::seconds(cfg_.handshake_timeout))) : dl;
    }

    std::shared_ptr<Tunnel> tunnel(Deadline dl) {
        std::lock_guard lk(mu_);
        if (tunnel_ && tunnel_->alive()) return tunnel_;
        tunnel_.reset();
        const auto hdl = handshake_deadline(dl);
        auto carrier = cfg_.network == "h2" ? connect_h2(hdl) : connect_h3(hdl);
        tunnel_ = std::make_shared<Tunnel>(std::move(carrier), cfg_.ip4, cfg_.ip6, cfg_.mtu);
        return tunnel_;
    }

    std::unique_ptr<Carrier> connect_h3(Deadline dl) {
        auto q = quic_connect(quic_opts_, *quic_, dl);
        open_h3_control(*q, dl);
        std::vector<StreamPtr> keep;
        const auto settings = wait_settings(*q, dl, keep);
        if (!settings.datagrams)
            fail("failed to dial connect-ip: connect-ip: server didn't enable datagrams");
        xhttp::h3::Head head;
        head.method = "CONNECT";
        head.authority = cfg_.host;
        head.path = cfg_.path;
        head.headers = {{":protocol", "cf-connect-ip"}, {"capsule-protocol", "?1"}};
        auto request = q->open_bidi(dl);
        request->write_all(h3_frame(kFrameHeaders, xhttp::h3::encode_headers(head)), dl);
        const int status = read_response_status(*request, dl);
        if (status < 200 || status > 299)
            fail("failed to dial connect-ip: connect-ip: server responded with " + std::to_string(status));
        // AdvertiseRoute: everything, for both families (any protocol).
        std::string ranges;
        ranges += '\x04';
        ranges.append(4, '\0');
        ranges.append(4, '\xff');
        ranges += '\0';
        ranges += '\x06';
        ranges.append(16, '\0');
        ranges.append(16, '\xff');
        ranges += '\0';
        request->write_all(h3_frame(kFrameData, capsule(kCapsuleRouteAdvertisement, ranges)), dl);
        if (status != 200) fail("failed to dial connect-ip: " + std::to_string(status));
        return std::make_unique<H3Carrier>(std::move(q), std::move(request), std::move(keep));
    }

    std::unique_ptr<Carrier> connect_h2(Deadline dl) {
        auto tcp = dial_server(server, port, dl, opts_);
        TlsConfig tls;
        tls.enabled = true;
        tls.sni = cfg_.sni;
        tls.alpn = {"h2"};
        tls.skip_verify = true;
        tls.certificate = cfg_.creds.cert_pem;
        tls.private_key = cfg_.creds.key_pem;
        auto s = tls_handshake(std::move(tcp), tls, dl);
        auto* conn = dynamic_cast<net::TlsConn*>(s.get());
        if (!conn) fail("masque: TLS stream without certificates");
        std::vector<std::shared_ptr<X509>> owned;
        std::vector<X509*> certs;
        for (const auto& der : conn->peer_certificates()) {
            const auto* p = reinterpret_cast<const unsigned char*>(der.data());
            X509* x = d2i_X509(nullptr, &p, static_cast<long>(der.size()));
            if (!x) fail("masque: invalid server certificate");
            owned.emplace_back(x, X509_free);
            certs.push_back(x);
        }
        cfg_.creds.verify(certs);
        return std::make_unique<H2Carrier>(std::move(s), cfg_.authority_h2, cfg_.mtu, dl);
    }

    StreamPtr dial_l4(const std::string& host, std::uint16_t p, Deadline dl) {
        std::string ip = host;
        if (!net::is_ip_literal(host)) {
            const auto ips = net::resolve_system(host, net::Network::Tcp, dl);
            if (ips.empty()) throw NetError(NetError::Kind::Resolve, "can't resolve ip: " + host);
            ip = ips.front();
        } else if (ip.size() > 2 && ip.front() == '[') {
            ip = ip.substr(1, ip.size() - 2);
        }
        const auto address = ip.find(':') != std::string::npos ? "[" + ip + "]:" + std::to_string(p)
                                                                : ip + ":" + std::to_string(p);
        auto q = quic_connect(quic_opts_, *quic_, handshake_deadline(dl));
        q->write_uni(q->open_uni(dl), std::string(1, '\0') + h3_frame(kFrameSettings, {}), false, dl);
        auto s = q->open_bidi(dl);
        s->write_all(h3_frame(kFrameHeaders, plain_connect_headers(address)), dl);
        const int status = read_response_status(*s, dl);
        if (status < 200 || status > 299) fail("CONNECT rejected with status " + std::to_string(status));
        return std::make_unique<H3DataStream>(std::move(q), std::move(s));
    }

    Opts opts_, quic_opts_;
    Config cfg_;
    std::unique_ptr<QuicOptions> quic_;
    std::mutex mu_;
    std::shared_ptr<Tunnel> tunnel_;
};

void MasquePackets::send_to(const void* buf, std::size_t n, const net::Endpoint& to, Deadline dl) {
    if (!t_) throw NetError(NetError::Kind::Closed, "masque: closed");
    inner_->send_to(buf, n, {m_.resolve(*t_, to.host, dl), to.port}, dl);
}

void validate_ip_stack(const Opts& o) {
    const Opts stack = o.sub("ip-stack");
    if (!stack.valid()) return;
    const auto mode = lower(stack.str("mode"));
    if (!mode.empty() && mode != "auto" && mode != "gvisor" && mode != "mips")
        fail("invalid IP stack mode \"" + mode + "\"; expected auto, gvisor, or mips");
    const auto cc = lower(stack.str("congestion-controller"));
    if (!cc.empty() && cc != "cubic" && cc != "reno" && cc != "bbr" && cc != "bbr3")
        fail("invalid IP stack congestion controller \"" + cc + "\"; expected cubic, reno, bbr, or bbr3");
}

}  // namespace

OutboundPtr make_masque(const Opts& o, std::string& err) {
    try {
        if (o.integer("handshake-timeout") < 0) fail("masque handshake timeout must be non-negative");
        validate_ip_stack(o);
        Config c;
        c.creds = load_credentials(o);
        c.network = o.str("network");
        const bool l4 = c.network == "h3-l4proxy";
        c.uri = o.str("uri", kConnectUri);
        if (c.uri.empty()) c.uri = kConnectUri;
        // uritemplate: variables would mean IP flow forwarding.
        if (c.uri.find('{') != std::string::npos) fail("failed to dial connect-ip: connect-ip: IP flow forwarding not supported");
        const auto scheme = c.uri.find("://");
        const auto rest = scheme == std::string::npos ? c.uri : c.uri.substr(scheme + 3);
        const auto slash = rest.find('/');
        c.host = rest.substr(0, slash);
        c.path = slash == std::string::npos ? "/" : rest.substr(slash);
        const auto colon = c.host.rfind(':');
        const bool has_port = colon != std::string::npos && c.host.find(']', colon) == std::string::npos;
        c.authority_h2 = has_port ? c.host : c.host + ":443";
        c.sni = o.str("sni");
        if (c.sni.empty()) c.sni = l4 ? kL4ConnectSni : kConnectSni;
        c.mtu = o.integer("mtu") > 0 ? static_cast<std::size_t>(o.integer("mtu")) : 1280;
        c.udp = o.boolean("udp");
        c.handshake_timeout = static_cast<unsigned>(o.integer("handshake-timeout"));
        c.remote_dns = o.boolean("remote-dns-resolve");
        c.dns = o.list("dns");
        if (!l4) {
            if (!o.str("ip").empty()) c.ip4 = strip_prefix(o.str("ip"), "ip", false);
            if (!o.str("ipv6").empty()) c.ip6 = strip_prefix(o.str("ipv6"), "ipv6", true);
            if (c.ip4.empty() && c.ip6.empty()) fail("missing local address");
        }
        auto ob = std::make_unique<Masque>(o, std::move(c));
        ob->server = o.str("server");
        ob->port = static_cast<std::uint16_t>(o.integer("port"));
        return ob;
    } catch (const std::exception& e) {
        err = e.what();
        return nullptr;
    }
}

}  // namespace ms::proxy
