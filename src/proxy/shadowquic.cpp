// ShadowQuic (mihomo adapter/outbound/shadowquic.go, transport/shadowquic):
// QUIC whose TLS handshake is authenticated with JLS (quic_jls.hpp), so the
// server needs no certificate and answers strangers as the site it imitates.
//
// Each bidirectional stream starts with a command byte and a SOCKS address:
// 0x01 connects TCP; 0x03 and 0x04 open a UDP association whose packets go
// by QUIC datagram or by unidirectional stream. A UDP association's control
// stream then carries [SOCKS address][u16 id] in both directions, binding an
// id to a peer; datagrams are [u16 id][payload] and packet streams are
// [u16 id] followed by [u16 length][payload] records. 0xff is mihomo's
// private extension, used to negotiate a Brutal send rate (as Hysteria 2).
//
// mihomo keeps one QUIC connection for all dials. Here, as for TUIC and
// Hysteria 2, each dial and each association gets a connection of its own.
#include <charconv>
#include <deque>
#include <map>

#include "proxy/protocols.hpp"
#include "proxy/quic.hpp"

namespace ms::proxy {
namespace {

constexpr std::uint64_t kBrutalOpcode = 0x6d69686f6d6f0001;  // "mihomo" + extension 1
constexpr std::size_t kMaxPacket = 0xffff;
constexpr std::size_t kPendingPerId = 32, kPendingIds = 256;
constexpr std::size_t kStreamBuffer = 1 << 20;

// utils.StringToBps: a bare integer is Mbps; anything unparsable is 0.
std::uint64_t string_to_bps(const std::string& s) {
    if (s.empty()) return 0;
    {
        std::string_view digits(s);
        if (!digits.empty() && digits.front() == '+') digits.remove_prefix(1);
        std::int64_t v = 0;
        const auto end = digits.data() + digits.size();
        const auto r = std::from_chars(digits.data(), end, v);
        if (!digits.empty() && r.ec == std::errc() && r.ptr == end)
            return v < 0 ? 0 : static_cast<std::uint64_t>(v) * 1000000 / 8;
    }
    std::size_t i = 0;
    while (i < s.size() && s[i] >= '0' && s[i] <= '9') ++i;
    if (!i) return 0;
    std::uint64_t v = 0;
    std::from_chars(s.data(), s.data() + i, v);  // overflow leaves 0, as ParseUint's error
    std::size_t j = i;
    while (j < s.size() && (s[j] == ' ' || s[j] == '\t' || s[j] == '\n' || s[j] == '\r' || s[j] == '\f' ||
                            s[j] == '\v'))
        ++j;
    std::uint64_t scale = 1;
    if (j < s.size()) {
        const auto prefix = std::string_view("KMGT").find(s[j]);
        if (prefix != std::string_view::npos) {
            for (std::size_t k = 0; k <= prefix; ++k) scale *= 1000;
            ++j;
        }
    }
    const auto unit = std::string_view(s).substr(j);
    if (unit != "bps" && unit != "Bps") return 0;
    const auto n = scale * v;
    return unit == "bps" ? n / 8 : n;
}

int quic_version(const std::string& value) {
    std::string v;
    for (const char c : value) v += c == '_' ? '-' : static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    const auto first = v.find_first_not_of(" \t\r\n");
    v = first == std::string::npos ? "" : v.substr(first, v.find_last_not_of(" \t\r\n") - first + 1);
    if (v == "v1" || v == "1" || v == "rfc9000" || v == "rfc-9000") return 1;
    if (v == "v2" || v == "2" || v == "rfc9369" || v == "rfc-9369") return 2;
    fail("unsupported QUIC version \"" + value + "\" (supported: v1, v2)");
}

// The length of the SOCKS address at the front of `b`: 0 while incomplete.
std::size_t socks_length(std::string_view b) {
    if (b.empty()) return 0;
    switch (static_cast<unsigned char>(b[0])) {
        case 1: return 7;
        case 4: return 19;
        case 3: return b.size() < 2 ? 0 : 4 + static_cast<unsigned char>(b[1]);
        default: fail("shadowquic: invalid address");
    }
}

// mihomo negotiates Brutal beside the data and never waits for the reply,
// so the reply is looked for whenever the connection is used. Until it
// arrives the configured congestion controller runs. A reply asking for
// automatic rates keeps that controller (mihomo would switch to BBR).
class Brutal {
public:
    Brutal(QuicPtr session, std::uint64_t send_bps, std::uint64_t receive_bps, Deadline dl)
        : session_(std::move(session)), send_bps_(send_bps), expires_(net::Clock::now() + std::chrono::seconds(10)) {
        std::string request(1, '\xff');
        for (int i = 7; i >= 0; --i) request += static_cast<char>(kBrutalOpcode >> (8 * i));
        request += '\x01';  // version
        request += '\x00';  // flags
        put_be16(request, 8);
        for (int i = 7; i >= 0; --i) request += static_cast<char>(receive_bps >> (8 * i));
        stream_ = session_->open_bidi(dl);
        stream_->write_all(request, dl);
    }

    void check() noexcept {
        if (!stream_) return;
        try {
            for (;;) {
                if (net::Clock::now() >= expires_) return stop();
                const auto n = session_->buffered(*stream_);
                if (!n) return;
                if (n == SIZE_MAX) return stop();
                char chunk[256];
                const auto got = stream_->read_some(chunk, std::min(n, sizeof chunk), net::after_ms(1000));
                if (!got) return stop();
                reply_.append(chunk, got);
                if (reply_.size() < 4) continue;
                const auto length = be16(reply_.data() + 2);
                if (reply_[0] != 1 || length < 8 || length > 64) return stop();
                if (reply_.size() < 4u + length) continue;
                std::uint64_t rx = 0;
                for (int i = 0; i < 8; ++i) rx = rx << 8 | static_cast<unsigned char>(reply_[4 + i]);
                const bool automatic = reply_[1] & 1;
                const auto tx = rx == 0 || rx > send_bps_ ? send_bps_ : rx;
                if (!automatic && tx) session_->activate_hysteria2(tx);
                return stop();
            }
        } catch (...) {
            stream_.reset();
        }
    }

private:
    void stop() {
        if (!stream_) return;
        // The server may have closed the stream already; a FIN would then be
        // an error on the whole connection.
        session_->abort_stream(*stream_, 0);
        stream_.reset();
    }
    QuicPtr session_;
    StreamPtr stream_;
    std::uint64_t send_bps_;
    Deadline expires_;
    std::string reply_;
};
using BrutalPtr = std::shared_ptr<Brutal>;

class TcpStream final : public net::Stream {
public:
    TcpStream(StreamPtr inner, BrutalPtr brutal) : inner_(std::move(inner)), brutal_(std::move(brutal)) {}
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        if (brutal_) brutal_->check();
        return inner_->read_some(buf, n, dl);
    }
    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        if (brutal_) brutal_->check();
        inner_->write_all(buf, n, dl);
    }
    void close() override {
        brutal_.reset();
        inner_->close();
    }
    std::string remote_address() const override { return inner_->remote_address(); }

private:
    StreamPtr inner_;
    BrutalPtr brutal_;
};

class Packets final : public net::PacketConn {
public:
    Packets(QuicPtr session, StreamPtr control, bool over_stream, BrutalPtr brutal)
        : session_(std::move(session)), control_(std::move(control)), over_stream_(over_stream),
          brutal_(std::move(brutal)) {}

    void send_to(const void* buf, std::size_t n, const net::Endpoint& to, Deadline dl) override {
        if (!session_) throw NetError(NetError::Kind::Closed, "shadowquic: closed UDP association");
        if (n > kMaxPacket) fail("shadowquic: packet too large");
        if (brutal_) brutal_->check();
        const auto key = socks_addr(to.host, to.port);
        auto it = send_ids_.find(key);
        if (it == send_ids_.end()) {
            if (send_ids_.size() > 0xffff) fail("shadowquic: too many udp contexts");
            const auto id = next_id_++;
            std::string message = key;
            put_be16(message, id);
            control_->write_all(message, dl);
            it = send_ids_.emplace(key, Context{id, -1}).first;
        }
        auto& context = it->second;
        const std::string_view payload(static_cast<const char*>(buf), n);
        if (over_stream_) {
            std::string record;
            if (context.stream < 0) {
                context.stream = session_->open_uni(dl);
                put_be16(record, context.id);
            }
            put_be16(record, static_cast<std::uint16_t>(n));
            record += payload;
            session_->write_uni(context.stream, record, false, dl);
            return;
        }
        std::string packet;
        put_be16(packet, context.id);
        packet += payload;
        const auto limit = session_->max_datagram_size();
        if (!limit) fail("shadowquic: datagrams disabled by server");
        if (packet.size() > limit) fail("shadowquic: datagram too large");
        session_->send_datagram(packet, dl);
    }

    std::size_t recv_from(void* buf, std::size_t n, net::Endpoint& from, Deadline dl) override {
        if (!session_) throw NetError(NetError::Kind::Closed, "shadowquic: closed UDP association");
        for (;;) {
            if (brutal_) brutal_->check();
            read_control();
            if (over_stream_) read_streams();
            std::string datagram;
            while (session_->try_recv_datagram(datagram)) {
                if (datagram.size() < 2) continue;
                deliver(be16(datagram.data()), datagram.substr(2));
            }
            if (!ready_.empty()) {
                auto [peer, data] = std::move(ready_.front());
                ready_.pop_front();
                from = std::move(peer);
                return data.copy(static_cast<char*>(buf), n);
            }
            session_->poll(dl);
        }
    }

    void close() override {
        brutal_.reset();
        control_.reset();
        incoming_.clear();
        if (session_) session_->close();
        session_.reset();
    }

private:
    struct Context {
        std::uint16_t id;
        std::int64_t stream;
    };
    struct Incoming {
        StreamPtr stream;
        std::string buffer;
        std::optional<std::uint16_t> id;
        bool ended = false;
    };

    // Reads what the stream holds without waiting; false once it has ended.
    bool drain(net::Stream& stream, std::string& into, std::size_t limit) {
        while (into.size() < limit) {
            const auto n = session_->buffered(stream);
            if (!n) return true;
            char chunk[4096];
            const auto got = stream.read_some(chunk, std::min({n, sizeof chunk, limit - into.size()}), net::after_ms(1000));
            if (!got) return false;
            into.append(chunk, got);
        }
        return true;
    }

    void read_control() {
        const bool open = drain(*control_, control_buffer_, kStreamBuffer);
        for (;;) {
            const auto length = socks_length(control_buffer_);
            if (!length || control_buffer_.size() < length + 2) break;
            net::Endpoint peer;
            std::size_t off = 0;
            if (!parse_socks_addr(control_buffer_, off, peer.host, peer.port))
                fail("shadowquic: invalid address");
            const auto id = be16(control_buffer_.data() + length);
            control_buffer_.erase(0, length + 2);
            peers_[id] = peer;
            if (auto it = pending_.find(id); it != pending_.end()) {
                for (auto& data : it->second) ready_.emplace_back(peer, std::move(data));
                pending_.erase(it);
            }
        }
        if (!open) throw NetError(NetError::Kind::Closed, "shadowquic: UDP association closed");
    }

    void read_streams() {
        while (auto stream = session_->try_accept_uni_stream()) incoming_.push_back(Incoming{std::move(stream), {}, std::nullopt, false});
        for (auto& in : incoming_) {
            if (!in.ended && !drain(*in.stream, in.buffer, kStreamBuffer)) in.ended = true;
            if (!in.id) {
                if (in.buffer.size() < 2) continue;
                in.id = be16(in.buffer.data());
                in.buffer.erase(0, 2);
            }
            const auto peer = peers_.find(*in.id);
            if (peer == peers_.end()) continue;  // wait for the control message
            std::size_t off = 0;
            while (in.buffer.size() - off >= 2) {
                const std::size_t length = be16(in.buffer.data() + off);
                if (in.buffer.size() - off - 2 < length) break;
                ready_.emplace_back(peer->second, in.buffer.substr(off + 2, length));
                off += 2 + length;
            }
            in.buffer.erase(0, off);
        }
        std::erase_if(incoming_, [this](const Incoming& in) {
            return in.ended && (!in.id || peers_.contains(*in.id)) ;
        });
    }

    void deliver(std::uint16_t id, std::string data) {
        if (auto peer = peers_.find(id); peer != peers_.end()) {
            ready_.emplace_back(peer->second, std::move(data));
            return;
        }
        // The datagram can overtake the control message that names its peer.
        auto it = pending_.find(id);
        if (it == pending_.end()) {
            if (pending_.size() >= kPendingIds) return;
            it = pending_.try_emplace(id).first;
        }
        if (it->second.size() < kPendingPerId) it->second.push_back(std::move(data));
    }

    QuicPtr session_;
    StreamPtr control_;
    bool over_stream_;
    BrutalPtr brutal_;
    std::map<std::string, Context> send_ids_;
    std::uint16_t next_id_ = 0;
    std::string control_buffer_;
    std::map<std::uint16_t, net::Endpoint> peers_;
    std::map<std::uint16_t, std::vector<std::string>> pending_;
    std::vector<Incoming> incoming_;
    std::deque<std::pair<net::Endpoint, std::string>> ready_;
};

class ShadowQuic final : public Outbound {
public:
    explicit ShadowQuic(const Opts& o) : opts_(o), quic_(o) {
        quic_.jls = true;
        quic_.jls_username = o.str("username");
        quic_.jls_password = o.str("password");
        if (o.has("quic-versions")) {
            const auto versions = o.list("quic-versions");
            for (const auto& v : versions) quic_version(v);  // every entry must parse
            if (!versions.empty()) quic_.version = quic_version(versions.front());
        }
        over_stream_ = o.boolean("udp-over-stream");
        quic_.incremental_uni = true;
        // The upstream names are reversed relative to the transport
        // parameter names: recv-window-conn controls the per-stream window.
        const auto stream_window = quic_uint_option(o, "recv-window-conn");
        const auto conn_window = quic_uint_option(o, "recv-window");
        constexpr unsigned kDefaultStreamWindow = 15u << 20, kDefaultConnWindow = 64u << 20;
        if (stream_window > kDefaultConnWindow || conn_window > kDefaultConnWindow)
            fail("shadowquic: receive windows above 64 MiB are unsupported");
        quic_.initial_rx_stream_window = stream_window ? stream_window : kDefaultStreamWindow / 10;
        quic_.max_rx_stream_window = stream_window ? stream_window : kDefaultStreamWindow;
        quic_.initial_rx_conn_window = conn_window ? conn_window : kDefaultConnWindow / 10;
        quic_.max_rx_conn_window = conn_window ? conn_window : kDefaultConnWindow;
        std::int64_t max_open = 0;
        if (o.has("max-open-streams")) {
            const auto value = o.str("max-open-streams");
            const auto end = value.data() + value.size();
            const auto r = std::from_chars(value.data(), end, max_open);
            if (r.ec != std::errc{} || r.ptr != end) fail("shadowquic: invalid max-open-streams");
        }
        if (max_open > 4096) fail("shadowquic: max-open-streams exceeds 4096");
        // ShadowQuic uses server-initiated uni streams for UDP-over-stream;
        // it has no use for unsolicited server-initiated bidi streams.
        quic_.incoming_uni_streams = max_open > 0 ? max_open : max_open == 0 ? 1024 : 0;
        quic_.path_mtu_discovery = !o.boolean("disable-mtu-discovery");
        const auto keep_alive = o.integer("keep-alive-interval");
        if (keep_alive > 0) quic_.keep_alive_ms = static_cast<std::uint64_t>(keep_alive);
        const auto frame = o.integer("max-datagram-frame-size");
        quic_.max_datagram_frame = frame ? static_cast<std::uint64_t>(frame) : 1400;
        // quic-go's default controller is CUBIC; mihomo leaves unknown names on it.
        const auto cc = o.str("congestion-controller");
        if (cc == "new_reno") quic_.congestion = "reno";
        else if (cc == "bbr" || cc == "bbr_meta_v1" || cc == "bbr_meta_v2") quic_.congestion = "bbr";
        else quic_.congestion = "cubic";
        send_bps_ = string_to_bps(o.str("up"));
        receive_bps_ = string_to_bps(o.str("down"));
    }
    std::string type_name() const override { return "ShadowQuic"; }
    bool supports_udp() const override { return true; }

    StreamPtr dial(const std::string& host, std::uint16_t port, Deadline dl) override {
        auto session = quic_connect(opts_, quic_, dl);
        auto brutal = negotiate(session, dl);
        auto stream = session->open_bidi(dl);
        stream->write_all("\x01" + socks_addr(host, port), dl);
        return std::make_unique<TcpStream>(std::move(stream), std::move(brutal));
    }

    PacketConnPtr listen_packet(Deadline dl) override {
        auto session = quic_connect(opts_, quic_, dl);
        auto brutal = negotiate(session, dl);
        auto control = session->open_bidi(dl);
        control->write_all(std::string(1, over_stream_ ? '\x04' : '\x03') + socks_addr("0.0.0.0", 0), dl);
        return std::make_unique<Packets>(std::move(session), std::move(control), over_stream_, std::move(brutal));
    }

private:
    BrutalPtr negotiate(const QuicPtr& session, Deadline dl) const {
        if (!send_bps_ && !receive_bps_) return nullptr;
        try {
            return std::make_shared<Brutal>(session, send_bps_, receive_bps_, dl);
        } catch (const NetError&) {
            throw;
        } catch (...) {
            return nullptr;  // an optional upgrade, as in mihomo
        }
    }
    Opts opts_;
    QuicOptions quic_;
    bool over_stream_ = false;
    std::uint64_t send_bps_ = 0, receive_bps_ = 0;
};

}  // namespace

OutboundPtr make_shadowquic(const Opts& o, std::string&) { return std::make_unique<ShadowQuic>(o); }

}  // namespace ms::proxy
