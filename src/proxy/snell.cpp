// Snell v1 to v5, following mihomo's transport/snell and adapter/outbound/snell.
//
// v1 to v3 frame the stream like Shadowsocks AEAD (16-byte salt, 2-byte
// length chunks of at most 0x3FFF bytes), with the key derived by Argon2id
// instead of HKDF: v1 uses ChaCha20-Poly1305, v2 and v3 AES-128-GCM.
// v4 (and v5, which mihomo treats as v4) encrypts a 7-byte frame header and
// pads the first frame. UDP (v3 and later) runs over the same stream, one
// datagram per chunk.
#include <algorithm>
#include <bit>
#include <chrono>
#include <vector>

#include <boost/asio/ip/address.hpp>
#include <cmath>
#include <cstring>

#include "proxy/crypto.hpp"
#include "proxy/plugins.hpp"
#include "proxy/protocols.hpp"

namespace ms::proxy {

namespace {

constexpr std::size_t kMaxLength = 0x3FFF;
constexpr unsigned char kVersion = 1;
constexpr unsigned char kCommandConnect = 1;
constexpr unsigned char kCommandConnectV2 = 5;
constexpr unsigned char kCommandUdp = 6;
constexpr unsigned char kCommandUdpForward = 1;
constexpr unsigned char kReplyTunnel = 0;
constexpr unsigned char kReplyError = 2;

std::string snell_kdf(const std::string& psk, const std::string& salt, std::size_t key_size) {
    return crypto::argon2id(psk, salt, 3, 8, 1, 32).substr(0, key_size);
}

void increment_le(std::string& nonce) {
    for (auto& c : nonce)
        if (++reinterpret_cast<unsigned char&>(c) != 0) break;
}

std::uint64_t random_below(std::uint64_t n) { return crypto::random_u64() % n; }

// One end of the chunked, encrypted Snell stream. A zero-length chunk is the
// end of a request on a reusable connection and reads as EOF.
class SnellCodec {
public:
    SnellCodec(StreamPtr inner, std::string psk, int version)
        : inner_(std::move(inner)), psk_(std::move(psk)), v4_(version >= 4) {
        aead_ = v4_ || version != 1 ? "aes-128-gcm" : "chacha20-poly1305";
        key_size_ = aead_ == "aes-128-gcm" ? 16 : 32;
        if (v4_) initial_padding_ = static_cast<std::uint16_t>(0x100 + random_below(0x100));
    }

    net::Stream& inner() { return *inner_; }

    // Appends the encrypted chunks for `data` to `out` (salt first if unsent).
    void encode(std::string& out, std::string_view data, bool single_frame = false) {
        if (!enc_) {
            salt_ = crypto::random_bytes(16);
            enc_ = crypto::make_aead(aead_, snell_kdf(psk_, salt_, key_size_));
            enc_nonce_.assign(12, '\0');
        }
        if (data.empty()) {
            frame(out, {}, 0);
            return;
        }
        if (single_frame && data.size() > kMaxLength) fail("snell: frame too large");
        while (!data.empty()) {
            std::size_t limit = kMaxLength;
            if (v4_ && !single_frame) {
                limit = next_payload_limit();
                if (limit == 0 || limit > kMaxLength) limit = kMaxLength;
            }
            const auto k = std::min(limit, data.size());
            const std::size_t padding = v4_ && !salt_sent_ ? initial_padding_ : 0;
            frame(out, data.substr(0, k), padding);
            data.remove_prefix(k);
        }
    }

    void write(std::string_view data, Deadline dl, bool single_frame = false) {
        std::string out;
        encode(out, data, single_frame);
        inner_->write_all(out, dl);
    }

    // Returns false on EOF (of the stream, or a zero-length chunk).
    bool read_chunk(std::string& out, Deadline dl) {
        out.clear();
        if (!dec_) {
            std::string salt(16, '\0');
            if (!read_full(salt.data(), salt.size(), dl)) return false;
            dec_ = crypto::make_aead(aead_, snell_kdf(psk_, salt, key_size_));
            dec_nonce_.assign(12, '\0');
        }
        if (v4_) return read_v4(out, dl);
        std::string lenc(2 + 16, '\0');
        if (!read_full(lenc.data(), lenc.size(), dl)) return false;
        std::string lp;
        if (!open(lenc, lp)) fail("snell: decrypt failed");
        const std::size_t len = be16(lp.data()) & kMaxLength;
        if (len == 0) return false;
        std::string payload(len + 16, '\0');
        if (!read_full(payload.data(), payload.size(), dl)) fail("snell: unexpected EOF");
        if (!open(payload, out)) fail("snell: decrypt failed");
        return true;
    }

    void close() { inner_->close(); }

private:
    bool read_v4(std::string& out, Deadline dl) {
        std::string hc(7 + 16, '\0');
        if (!read_full(hc.data(), hc.size(), dl)) return false;
        std::string h;
        if (!open(hc, h) || h.size() != 7 || static_cast<unsigned char>(h[0]) != 4)
            fail("snell v4: invalid frame header");
        const std::size_t padding = be16(h.data() + 3), len = be16(h.data() + 5);
        if (len == 0) {
            if (padding) fail("snell v4: zero chunk with padding");
            return false;
        }
        if (len > kMaxLength || padding > kMaxLength) fail("snell v4: frame too large");
        std::string frame(padding + len + 16, '\0');
        if (!read_full(frame.data(), frame.size(), dl)) fail("snell: unexpected EOF");
        if (padding) swap_padding(frame.data(), padding, frame.data() + padding, len + 16);
        if (!open(frame.substr(padding), out)) fail("snell: decrypt failed");
        return true;
    }

    static void swap_padding(char* pad, std::size_t pad_len, char* ct, std::size_t ct_len) {
        const std::size_t limit = std::min(pad_len, ct_len);
        for (std::size_t i = 0; i < limit; i += 2) std::swap(pad[i], ct[i]);
    }

    std::string seal(std::string_view plain) {
        std::string c = enc_->seal(enc_nonce_, plain);
        increment_le(enc_nonce_);
        return c;
    }

    bool open(const std::string& c, std::string& out) {
        const bool ok = dec_->open(dec_nonce_, c, out);
        increment_le(dec_nonce_);
        return ok;
    }

    void frame(std::string& out, std::string_view payload, std::size_t padding) {
        if (!salt_sent_) {
            out += salt_;
            salt_sent_ = true;
        }
        if (!v4_) {
            std::string lb;
            put_be16(lb, static_cast<std::uint16_t>(payload.size()));
            out += seal(lb);
            if (!payload.empty()) out += seal(payload);
            return;
        }
        std::string header(7, '\0');
        header[0] = 4;
        header[3] = static_cast<char>(padding >> 8);
        header[4] = static_cast<char>(padding);
        header[5] = static_cast<char>(payload.size() >> 8);
        header[6] = static_cast<char>(payload.size());
        out += seal(header);
        std::string ct;
        if (!payload.empty()) ct = seal(payload);
        if (padding) {
            std::string pad = make_padding(ct, padding);
            swap_padding(pad.data(), pad.size(), ct.data(), ct.size());
            out += pad;
        }
        out += ct;
    }

    std::size_t next_payload_limit() {
        // The first frame shrinks by its padding; later frames grow by one
        // segment each, and reset after 30 idle seconds.
        const auto now = std::chrono::steady_clock::now();
        std::size_t limit;
        if (!wrote_) limit = 1460 - 55 - initial_padding_;
        else if (now - last_write_ > std::chrono::seconds(30)) limit = 1460 - 39;
        else limit = payload_limit_;
        wrote_ = true;
        last_write_ = now;
        payload_limit_ = std::min<std::size_t>(limit + 1460 - 39, kMaxLength);
        return limit;
    }

    // Pads so that the bit balance of padding and ciphertext together looks
    // like mihomo's, which nudges the ones/zeros ratio away from 1.
    static std::string make_padding(const std::string& ct, std::size_t len) {
        std::size_t ones = 0;
        const std::size_t limit = ct.size() & ~std::size_t{3};
        for (std::size_t i = 0; i < limit; ++i) ones += std::popcount(static_cast<unsigned char>(ct[i]));
        const auto zeros = static_cast<long long>(8 * ct.size()) - static_cast<long long>(ones);
        if (zeros <= 0) return crypto::random_bytes(len);
        const double ratio = static_cast<double>(ones) / static_cast<double>(zeros);
        if (ratio <= 0.5 || ratio >= 1.6) return crypto::random_bytes(len);
        const double base = zeros < static_cast<long long>(ones) ? 0.4 : 1.6;
        const double target = base + static_cast<double>(crypto::random_u64() >> 11) / 9007199254740992.0 / 10;
        const double total = 8.0 * static_cast<double>(len + ct.size());
        const long long want = static_cast<long long>(total * (target / (target + 1)) - static_cast<double>(ones));
        if (want < 0 || want > static_cast<long long>(8 * len)) return crypto::random_bytes(len);
        std::vector<unsigned char> bits(8 * len, 0);
        std::fill(bits.begin(), bits.begin() + want, 1);
        for (std::size_t i = bits.size() - 1; i > 0; --i) std::swap(bits[i], bits[random_below(i + 1)]);
        std::string pad(len, '\0');
        for (std::size_t i = 0; i < bits.size(); ++i)
            if (bits[i]) pad[i / 8] = static_cast<char>(pad[i / 8] | (1 << (i % 8)));
        return pad;
    }

    bool read_full(char* p, std::size_t n, Deadline dl) {
        std::size_t total = 0;
        while (total < n) {
            const std::size_t got = inner_->read_some(p + total, n - total, dl);
            if (got == 0) {
                if (total == 0) return false;
                fail("snell: unexpected EOF");
            }
            total += got;
        }
        return true;
    }

    StreamPtr inner_;
    std::string psk_;
    bool v4_;
    std::string aead_;
    std::size_t key_size_;
    crypto::AeadPtr enc_, dec_;
    std::string enc_nonce_, dec_nonce_, salt_;
    bool salt_sent_ = false;
    std::uint16_t initial_padding_ = 0;
    bool wrote_ = false;
    std::chrono::steady_clock::time_point last_write_{};
    std::size_t payload_limit_ = 0;
};

// Reads the one-byte reply (and an error message) that precedes the tunnel.
void read_reply(SnellCodec& c, std::string& buf, std::size_t& pos, Deadline dl) {
    auto next = [&]() -> unsigned char {
        while (pos >= buf.size()) {
            pos = 0;
            if (!c.read_chunk(buf, dl)) fail("snell: connection closed before reply");
        }
        return static_cast<unsigned char>(buf[pos++]);
    };
    const unsigned char cmd = next();
    if (cmd == kReplyTunnel) return;
    if (cmd != kReplyError) fail("snell: command not support");
    const unsigned code = next();
    const std::size_t len = next();
    std::string msg;
    while (msg.size() < len) msg.push_back(static_cast<char>(next()));
    fail("snell: server reported code: " + std::to_string(code) + ", message: " + msg);
}

class SnellStream final : public net::Stream {
public:
    SnellStream(std::unique_ptr<SnellCodec> c, std::string header) : c_(std::move(c)), header_(std::move(header)) {}

    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        std::string out;
        if (!header_.empty()) {
            // One chunk for the header and the start of the payload, so the
            // server has payload buffered when it parses the header.
            header_.append(static_cast<const char*>(buf), n);
            c_->encode(out, header_);
            header_.clear();
        } else if (n) {
            c_->encode(out, std::string_view(static_cast<const char*>(buf), n));
        }
        if (!out.empty()) c_->inner().write_all(out, dl);
    }

    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        if (!header_.empty()) write_all("", 0, dl);
        if (!replied_) {
            read_reply(*c_, plain_, pos_, dl);
            replied_ = true;
        }
        while (pos_ >= plain_.size()) {
            pos_ = 0;
            if (eof_ || !c_->read_chunk(plain_, dl)) {
                eof_ = true;
                return 0;
            }
        }
        const std::size_t k = std::min(n, plain_.size() - pos_);
        std::memcpy(buf, plain_.data() + pos_, k);
        pos_ += k;
        return k;
    }

    void close() override { c_->close(); }
    std::string remote_address() const override { return c_->inner().remote_address(); }

private:
    std::unique_ptr<SnellCodec> c_;
    std::string header_;
    std::string plain_;
    std::size_t pos_ = 0;
    bool replied_ = false, eof_ = false;
};

class SnellUdp final : public net::PacketConn {
public:
    explicit SnellUdp(std::unique_ptr<SnellCodec> c) : c_(std::move(c)) {}

    void send_to(const void* buf, std::size_t n, const net::Endpoint& to, Deadline dl) override {
        if (!c_) fail("snell: closed packet connection");
        if (to.host.empty() || to.host.size() > 255) fail("snell: invalid UDP destination");
        std::string pkt(1, static_cast<char>(kCommandUdpForward));
        boost::system::error_code ec;
        const auto ip = boost::asio::ip::make_address(to.host, ec);
        if (ec) {
            pkt.push_back(static_cast<char>(to.host.size()));
            pkt += to.host;
        } else if (ip.is_v4()) {
            pkt += std::string("\x00\x04", 2);
            const auto b = ip.to_v4().to_bytes();
            pkt.append(reinterpret_cast<const char*>(b.data()), b.size());
        } else {
            pkt += std::string("\x00\x06", 2);
            const auto b = ip.to_v6().to_bytes();
            pkt.append(reinterpret_cast<const char*>(b.data()), b.size());
        }
        put_be16(pkt, to.port);
        if (n + pkt.size() > kMaxLength) fail("snell: UDP payload too large");
        pkt.append(static_cast<const char*>(buf), n);
        c_->write(pkt, dl, true);
    }

    std::size_t recv_from(void* buf, std::size_t n, net::Endpoint& from, Deadline dl) override {
        if (!c_) fail("snell: closed packet connection");
        if (!replied_) {
            read_reply(*c_, pending_, pos_, dl);
            replied_ = true;
        }
        std::string pkt;
        if (pos_ < pending_.size()) {
            pkt = pending_.substr(pos_);
            pending_.clear();
            pos_ = 0;
        } else if (!c_->read_chunk(pkt, dl)) {
            throw NetError(NetError::Kind::Closed, "snell: packet connection closed");
        }
        if (pkt.empty()) fail("snell: insufficient UDP length");
        std::size_t head;
        if (pkt[0] == 4) head = 1 + 4 + 2;
        else if (pkt[0] == 6) head = 1 + 16 + 2;
        else fail("snell: ip version invalid");
        if (pkt.size() < head) fail("snell: insufficient UDP length");
        std::string addr = pkt.substr(0, head);
        addr[0] = pkt[0] == 4 ? 1 : 4;
        std::size_t off = 0;
        if (!parse_socks_addr(addr, off, from.host, from.port)) fail("snell: remote address invalid");
        const std::size_t k = std::min(n, pkt.size() - head);
        std::memcpy(buf, pkt.data() + head, k);
        return k;
    }

    void close() override {
        if (auto c = std::move(c_)) c->close();
    }

private:
    std::unique_ptr<SnellCodec> c_;
    std::string pending_;
    std::size_t pos_ = 0;
    bool replied_ = false;
};

class SnellOutbound final : public Outbound {
public:
    std::string type_name() const override { return "Snell"; }
    bool supports_udp() const override { return udp; }

    std::unique_ptr<SnellCodec> open(Deadline dl) {
        StreamPtr s = dial_server(server, port, dl, opts);
        if (mode == "tls") s = simple_obfs_tls(std::move(s), host);
        else if (mode == "http") s = simple_obfs_http(std::move(s), host, std::to_string(port));
        else if (mode == "shadow-tls") s = shadow_tls_client(std::move(s), shadow_tls, dl);
        else if (mode == "restls") s = restls_client(std::move(s), restls, dl);
        else if (mode == "jls") s = jls_client(std::move(s), jls, dl);
        return std::make_unique<SnellCodec>(std::move(s), psk, version);
    }

    StreamPtr dial(const std::string& h, std::uint16_t p, Deadline dl) override {
        if (h.size() > 255) fail("snell: host too long");
        std::string header;
        header.push_back(static_cast<char>(kVersion));
        header.push_back(static_cast<char>(reuse ? kCommandConnectV2 : kCommandConnect));
        header.push_back(0);  // client ID length
        header.push_back(static_cast<char>(h.size()));
        header += h;
        put_be16(header, p);
        auto c = open(dl);
        // mihomo's client writes the header as soon as the connection is up.
        // Sending it with the first payload instead (or before the first
        // read) avoids a race in mihomo's server: its tunnel peeks the
        // client's first bytes and cancels that read with a deadline once
        // the target is dialled. If no payload has arrived by then, the
        // buffered timeout ends the relay ("Remote EOF").
        return std::make_unique<SnellStream>(std::move(c), std::move(header));
    }

    PacketConnPtr listen_packet(Deadline dl) override {
        if (!udp) return Outbound::listen_packet(dl);
        auto c = open(dl);
        const char header[] = {static_cast<char>(kVersion), static_cast<char>(kCommandUdp), 0};
        c->write(std::string_view(header, sizeof header), dl);
        auto pc = std::make_unique<SnellUdp>(std::move(c));
        return pc;
    }

    Opts opts;
    std::string psk, mode, host = "bing.com";
    int version = 1;
    bool udp = false, reuse = false;
    ShadowTlsOptions shadow_tls;
    RestlsOptions restls;
    JlsOptions jls;
};

}  // namespace

OutboundPtr make_snell(const Opts& o, std::string& err) {
    auto ob = std::make_unique<SnellOutbound>();
    fill_common(*ob, o);
    ob->opts = o;
    ob->psk = o.str("psk");
    ob->udp = o.boolean("udp");
    const Opts obfs = o.sub("obfs-opts");
    if (obfs.valid()) {
        ob->mode = obfs.str("mode");
        ob->host = obfs.str("host", "bing.com");
    }
    const std::string cf = o.str("client-fingerprint");
    if (ob->mode == "shadow-tls") ob->shadow_tls = parse_shadow_tls(obfs, cf);
    else if (ob->mode == "restls") {
        ob->restls = parse_restls(obfs, cf);
        if (const auto e = restls_check(ob->restls); !e.empty()) {
            err = "snell " + ob->addr() + " initialize restls-plugin error: " + e;
            return nullptr;
        }
    }
    else if (ob->mode == "jls") {
        ob->jls = parse_jls(obfs);
        if (const auto e = jls_check(ob->jls); !e.empty()) {
            err = "snell " + ob->addr() + " initialize jls-plugin error: " + e;
            return nullptr;
        }
    }
    else if (!ob->mode.empty() && ob->mode != "tls" && ob->mode != "http") {
        err = "snell " + ob->addr() + " obfs mode error: " + ob->mode;
        return nullptr;
    }
    int v = static_cast<int>(o.integer("version"));
    if (v == 0) v = 1;
    if (v == 5) v = 4;
    if (v < 1 || v > 4) {
        err = "snell version error: " + std::to_string(v);
        return nullptr;
    }
    if (v <= 2 && ob->udp) {
        err = "snell version " + std::to_string(v) + " not support UDP";
        return nullptr;
    }
    ob->version = v;
    ob->reuse = v == 2 || (v == 4 && o.boolean("reuse"));
    return ob;
}

}  // namespace ms::proxy
