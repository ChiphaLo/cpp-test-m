// Hysteria (v1, protocol version 3), as mihomo's transport/hysteria client.
//
// QUIC with ALPN "hysteria". The first bidirectional stream carries the
// client hello (version, send/receive rates, auth) and the server hello,
// whose receive rate sets the Brutal sending rate. Every TCP connection is
// one more bidirectional stream: request (udp flag, host, port), then a
// response (ok, UDP session id, message). A UDP association is a stream
// with the udp flag that stays open; its packets are QUIC datagrams that
// carry the session id, the address and (when too large) fragment fields.
//
// The UDP packets of the QUIC connection can be obfuscated with XPlus
// (16-byte salt, payload XOR SHA-256(key || salt)) and wrapped in a fake
// WeChat video header ("wechat-video"). "faketcp" needs raw sockets and is
// not supported.
#include <algorithm>
#include <atomic>
#include <charconv>
#include <limits>
#include <optional>
#include <regex>

#include "proxy/crypto.hpp"
#include "proxy/quic_shared.hpp"
#include "proxy/encoding.hpp"
#include "proxy/hysteria2.hpp"
#include "proxy/protocols.hpp"
#include "proxy/quic.hpp"

namespace ms::proxy {
namespace {

constexpr std::uint8_t kProtocolVersion = 3;
constexpr std::size_t kSaltSize = 16;
constexpr std::size_t kWeChatHeader = 13;
constexpr std::uint64_t kMbps = 125000;  // bytes per second

// mihomo's utils.StringToBps: "100" is 100 Mbps; "10 MBps" is bytes.
std::uint64_t bandwidth(const std::string& text) {
    if (text.empty()) return 0;
    std::uint64_t value = 0;
    const auto end = text.data() + text.size();
    auto r = std::from_chars(text.data(), end, value);
    if (r.ec != std::errc()) return 0;
    if (r.ptr == end) {
        if (value > std::numeric_limits<std::uint64_t>::max() / kMbps) return 0;
        return value * kMbps;
    }
    static const std::regex unit(R"(^\s*([KMGT]?)([Bb])ps$)");
    std::cmatch m;
    if (!std::regex_match(r.ptr, end, m, unit)) return 0;
    std::uint64_t scale = 1;
    if (m[1].length()) {
        const auto prefix = std::string_view("KMGT").find(m[1].str()[0]);
        for (std::size_t i = 0; i <= prefix; ++i) scale *= 1000;
    }
    if (value > std::numeric_limits<std::uint64_t>::max() / scale) return 0;
    value *= scale;
    return m[2].str() == "b" ? value / 8 : value;
}

std::string xplus(std::string_view data, const std::string& key, bool encode) {
    if (!encode && data.size() <= kSaltSize) return {};
    const auto salt = encode ? crypto::random_bytes(kSaltSize) : std::string(data.substr(0, kSaltSize));
    if (!encode) data.remove_prefix(kSaltSize);
    const auto mask = crypto::sha256(key + salt);
    std::string out;
    out.reserve(data.size() + kSaltSize);
    if (encode) out += salt;
    for (std::size_t i = 0; i < data.size(); ++i) out += static_cast<char>(data[i] ^ mask[i % mask.size()]);
    return out;
}

void read_exact(net::Stream& s, std::string& out, std::size_t n, Deadline dl) {
    out.resize(n);
    if (n) s.read_exact(out.data(), n, dl);
}

struct Response {
    bool ok = false;
    std::uint32_t session = 0;
    std::string message;
};

Response read_response(net::Stream& s, Deadline dl) {
    std::string head;
    read_exact(s, head, 7, dl);
    Response r;
    r.ok = head[0] == 1;
    r.session = be32(head.data() + 1);
    read_exact(s, r.message, be16(head.data() + 5), dl);
    return r;
}

std::string request(bool udp, const std::string& host, std::uint16_t port) {
    if (host.size() > 0xffff) fail("hysteria: host too long");
    std::string out(1, udp ? '\1' : '\0');
    put_be16(out, static_cast<std::uint16_t>(host.size()));
    out += host;
    put_be16(out, port);
    return out;
}

// A TCP stream. With fast-open the response is read on the first read.
class TcpStream final : public EarlyStream {
public:
    TcpStream(StreamPtr inner, bool established) : EarlyStream(std::move(inner)), established_(established) {}
    void write_all(const void* buf, std::size_t n, Deadline dl) override { inner_->write_all(buf, n, dl); }
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        if (!n) return 0;
        if (!established_) {
            const auto r = read_response(*inner_, dl);
            if (!r.ok) fail("hysteria: connection rejected: " + r.message);
            established_ = true;
        }
        return inner_->read_some(buf, n, dl);
    }

private:
    bool established_;
};

struct Message {
    std::uint32_t session = 0;
    std::string host;
    std::uint16_t port = 0, id = 0;
    std::uint8_t index = 0, count = 1;
    std::string data;
};

std::string pack(const Message& m, std::string_view data) {
    std::string out;
    put_be32(out, m.session);
    put_be16(out, static_cast<std::uint16_t>(m.host.size()));
    out += m.host;
    put_be16(out, m.port);
    put_be16(out, m.id);
    out += static_cast<char>(m.index);
    out += static_cast<char>(m.count);
    put_be16(out, static_cast<std::uint16_t>(data.size()));
    out += data;
    return out;
}

std::optional<Message> unpack(std::string_view in) {
    if (in.size() < 6) return std::nullopt;
    Message m;
    m.session = be32(in.data());
    const std::size_t host_len = be16(in.data() + 4);
    in.remove_prefix(6);
    if (in.size() < host_len + 8) return std::nullopt;
    m.host = std::string(in.substr(0, host_len));
    in.remove_prefix(host_len);
    m.port = be16(in.data());
    m.id = be16(in.data() + 2);
    m.index = static_cast<std::uint8_t>(in[4]);
    m.count = static_cast<std::uint8_t>(in[5]);
    const std::size_t len = be16(in.data() + 6);
    in.remove_prefix(8);
    if (in.size() != len) return std::nullopt;
    m.data = std::string(in);
    return m;
}

class Packets final : public net::PacketConn {
public:
    Packets(QuicPtr session, StreamPtr control, std::uint32_t id)
        : session_(std::move(session)), control_(std::move(control)), id_(id) {}

    void send_to(const void* buf, std::size_t n, const net::Endpoint& to, Deadline dl) override {
        if (!session_) fail("hysteria: closed UDP association");
        if (n > 0xffff) fail("hysteria: UDP packet too large");
        Message m;
        m.session = id_;
        m.host = to.host;
        m.port = to.port;
        if (m.host.size() > 0xffff) fail("hysteria: host too long");
        const std::string_view data(static_cast<const char*>(buf), n);
        const auto max = session_->max_datagram_size();
        const std::size_t header = 4 + 2 + m.host.size() + 2 + 2 + 1 + 1 + 2;
        if (header + n <= max) {
            session_->send_datagram(pack(m, data), dl);
            return;
        }
        // As mihomo: fragment only when the datagram does not fit.
        if (max <= header) fail("hysteria: UDP header exceeds the datagram size");
        const auto room = max - header;
        const auto count = (n + room - 1) / room;
        if (count > 255) fail("hysteria: too many UDP fragments");
        m.id = static_cast<std::uint16_t>(crypto::random_u64() % 0xffff + 1);
        m.count = static_cast<std::uint8_t>(count);
        for (std::size_t i = 0; i < count; ++i) {
            m.index = static_cast<std::uint8_t>(i);
            session_->send_datagram(pack(m, data.substr(i * room, std::min(room, n - i * room))), dl);
        }
    }

    std::size_t recv_from(void* buf, std::size_t n, net::Endpoint& from, Deadline dl) override {
        if (!session_) fail("hysteria: closed UDP association");
        for (;;) {
            auto m = unpack(session_->recv_datagram(dl));
            if (!m || m->session != id_ || !(m = defrag(std::move(*m)))) continue;
            if (m->host.empty() || !m->port) continue;
            from.host = std::move(m->host);
            from.port = m->port;
            return m->data.copy(static_cast<char*>(buf), n);
        }
    }

    void close() override {
        control_.reset();
        if (session_) session_->close();
        session_.reset();
    }

private:
    // mihomo's defragger: one message in reassembly at a time.
    std::optional<Message> defrag(Message m) {
        if (m.count <= 1) return m;
        if (m.index >= m.count) return std::nullopt;
        if (m.id != frag_id_ || frags_.size() != m.count) {
            frag_id_ = m.id;
            frags_.assign(m.count, std::nullopt);
            received_ = 0;
        }
        if (frags_[m.index]) return std::nullopt;
        const auto index = m.index;
        frags_[index] = std::move(m);
        if (++received_ != frags_.size()) return std::nullopt;
        Message whole = std::move(*frags_[0]);
        for (std::size_t i = 1; i < frags_.size(); ++i) whole.data += frags_[i]->data;
        whole.index = 0;
        whole.count = 1;
        frags_.clear();
        frag_id_ = 0;
        return whole;
    }

    QuicPtr session_;
    StreamPtr control_;  // the association lives as long as its stream
    std::uint32_t id_;
    std::uint16_t frag_id_ = 0;
    std::vector<std::optional<Message>> frags_;
    std::size_t received_ = 0;
};

class Hysteria final : public Outbound {
public:
    explicit Hysteria(const Opts& o) : opts_(o), quic_(o) {
        for (const auto* key : {"auth", "auth-str", "obfs", "protocol", "obfs-protocol", "up", "down", "ports", "sni"}) {
            if (o.has(key) && !o.node()[key].IsScalar()) fail(std::string("hysteria: invalid ") + key);
        }
        if (!o.has("alpn")) quic_.alpn = {"hysteria"};
        // mihomo's quic.Config for Hysteria: the receive windows (the stream
        // default applies whenever recv-window is unset, as upstream checks
        // that key for both), 10 s keep-alives, PMTUD unless disabled and
        // quic-go's default DATAGRAM limit.
        {
            constexpr std::uint64_t kStreamWindow = 15728640, kConnWindow = 67108864;
            const std::uint64_t stream_window = quic_uint_option(o, "recv-window-conn");
            const std::uint64_t conn_window = quic_uint_option(o, "recv-window");
            if (stream_window) quic_.initial_rx_stream_window = quic_.max_rx_stream_window = stream_window;
            if (conn_window) {
                quic_.initial_rx_conn_window = quic_.max_rx_conn_window = conn_window;
            } else {
                quic_.initial_rx_stream_window = kStreamWindow / 10;
                quic_.max_rx_stream_window = kStreamWindow;
                quic_.initial_rx_conn_window = kConnWindow / 10;
                quic_.max_rx_conn_window = kConnWindow;
            }
            quic_.keep_alive_ms = 10000;
            quic_.path_mtu_discovery = !o.boolean("disable-mtu-discovery");
        }
        auth_ = o.str("auth-str");
        if (!o.str("auth").empty()) {
            auth_ = base64_decode_any(o.str("auth"));
            if (auth_.empty()) fail("hysteria: invalid base64 auth");
        }
        if (auth_.size() > 0xffff) fail("hysteria: auth too long");

        up_ = bandwidth(o.str("up"));
        if (!up_) fail("hysteria: invalid upload speed: " + o.str("up"));
        down_ = bandwidth(o.str("down"));
        if (!down_) fail("hysteria: invalid download speed: " + o.str("down"));
        if (o.integer("up-speed") > 0) up_ = static_cast<std::uint64_t>(o.integer("up-speed")) * kMbps;
        if (o.integer("down-speed") > 0) down_ = static_cast<std::uint64_t>(o.integer("down-speed")) * kMbps;
        fast_open_ = o.boolean("fast-open");

        if (!o.str("ports").empty()) {
            const auto interval = o.integer("hop-interval");
            quic_.hopping = std::make_shared<QuicPorts>(
                hy2::parse_ports(o.str("ports"), std::to_string(interval > 0 ? interval : 10)));
        }

        std::string protocol = o.str("protocol");
        if (!o.str("obfs-protocol").empty()) protocol = o.str("obfs-protocol");
        if (protocol.empty()) protocol = "udp";
        const auto key = o.str("obfs");
        if (protocol == "udp") {
            if (!key.empty()) {
                quic_.encode_packet = [key](std::string_view d) { return xplus(d, key, true); };
                quic_.decode_packet = [key](std::string_view d) { return xplus(d, key, false); };
            }
        } else if (protocol == "wechat-video") {
            if (quic_.hopping) fail("hysteria: port hopping needs protocol udp");
            auto sn = std::make_shared<std::atomic<std::uint32_t>>(crypto::random_u64() & 0xffff);
            quic_.encode_packet = [key, sn](std::string_view d) {
                std::string out("\xa1\x08", 2);
                put_be32(out, sn->fetch_add(1));
                out.append("\x00\x10\x11\x18\x30\x22\x30", 7);
                return out + (key.empty() ? std::string(d) : xplus(d, key, true));
            };
            quic_.decode_packet = [key](std::string_view d) {
                if (d.size() <= kWeChatHeader) return std::string();
                d.remove_prefix(kWeChatHeader);
                return key.empty() ? std::string(d) : xplus(d, key, false);
            };
        } else if (protocol == "faketcp") {
            fail("hysteria: faketcp is unsupported");
        } else {
            fail("hysteria: unsupported protocol: " + protocol);
        }
    }

    std::string type_name() const override { return "Hysteria"; }
    bool supports_udp() const override { return true; }

    StreamPtr dial(const std::string& host, std::uint16_t port, Deadline dl) override {
        // As mihomo's Hysteria client: TCP requests share one authenticated
        // connection, opened again only after it has failed.
        auto conn = shared_.get(dl, [&] {
            return std::make_shared<SharedQuic>(connect(dl), std::chrono::milliseconds(quic_.keep_alive_ms));
        });
        auto stream = conn->open(dl);
        stream->write_all(request(false, host, port), dl);
        if (!fast_open_) {
            const auto r = read_response(*stream, dl);
            if (!r.ok) fail("hysteria: connection rejected: " + r.message);
        }
        return std::make_unique<TcpStream>(std::move(stream), !fast_open_);
    }

    PacketConnPtr listen_packet(Deadline dl) override {
        auto session = connect(dl);
        if (!session->max_datagram_size()) fail("hysteria: server does not accept datagrams");
        auto stream = session->open_bidi(dl);
        stream->write_all(request(true, {}, 0), dl);
        const auto r = read_response(*stream, dl);
        if (!r.ok) fail("hysteria: connection rejected: " + r.message);
        return std::make_unique<Packets>(std::move(session), std::move(stream), r.session);
    }

private:
    // A new authenticated connection: shared by TCP dials, and one per UDP
    // association.
    QuicPtr connect(Deadline dl) const {
        auto session = quic_connect(opts_, quic_, dl);
        std::string hello(1, static_cast<char>(kProtocolVersion));
        put_be64(hello, up_);
        put_be64(hello, down_);
        put_be16(hello, static_cast<std::uint16_t>(auth_.size()));
        hello += auth_;
        auto control = session->open_bidi(dl);
        control->write_all(hello, dl);
        std::string head;
        read_exact(*control, head, 19, dl);
        std::string message;
        read_exact(*control, message, be16(head.data() + 17), dl);
        if (head[0] != 1) {
            session->close();
            fail("hysteria: auth error: " + message);
        }
        // Brutal at the rate the server is willing to receive.
        std::uint64_t receive_bps = 0;
        for (int i = 9; i < 17; ++i) receive_bps = (receive_bps << 8) | static_cast<unsigned char>(head[i]);
        session->activate_hysteria2(receive_bps ? receive_bps : up_);
        // Like mihomo, leave the control stream open without using it again.
        return session;
    }

    Opts opts_;
    QuicOptions quic_;
    std::string auth_;
    std::uint64_t up_ = 0, down_ = 0;
    bool fast_open_ = false;
    mutable SharedQuicSlot shared_;
};

}  // namespace

OutboundPtr make_hysteria(const Opts& o, std::string&) { return std::make_unique<Hysteria>(o); }

}  // namespace ms::proxy
