// TUIC v4/v5 client. Authentication and packet streams are unidirectional.
// TCP and sing UDP-over-stream use a bidirectional CONNECT stream.
#include "proxy/tuic.hpp"
#include "proxy/quic_shared.hpp"

#include <arpa/inet.h>

#include <algorithm>
#include <chrono>
#include <map>
#include <optional>
#include <utility>

#include "proxy/crypto.hpp"
#include "proxy/protocols.hpp"
#include "proxy/uot.hpp"

namespace ms::proxy {
namespace {

constexpr char kAuthenticate = 0, kConnect = 1, kPacket = 2, kDissociate = 3, kHeartbeat = 4;

std::string command(TuicVersion version, char type) {
    return {static_cast<char>(version), type};
}

std::string uuid_bytes(std::string uuid) {
    if (uuid.starts_with("urn:uuid:")) uuid.erase(0, 9);
    if (uuid.size() >= 2 && uuid.front() == '{' && uuid.back() == '}') uuid = uuid.substr(1, uuid.size() - 2);
    if (uuid.size() == 36 && uuid[8] == '-' && uuid[13] == '-' && uuid[18] == '-' && uuid[23] == '-')
        std::erase(uuid, '-');
    std::string raw;
    if (uuid.size() != 32 || !crypto::unhex(uuid, raw)) fail("tuic: invalid UUID");
    return raw;
}

// An IP override only changes the dial endpoint. Keep the original name
// for certificate verification, and don't mutate the caller's YAML node.
Opts transport_options(const Opts& o) {
    const auto ip = o.str("ip");
    if (ip.empty()) return o;
    char addr[16];
    if (ip.find('\0') != std::string::npos ||
        (inet_pton(AF_INET, ip.c_str(), addr) != 1 && inet_pton(AF_INET6, ip.c_str(), addr) != 1))
        fail("tuic: invalid server IP override");
    auto node = YAML::Clone(o.node());
    node["server"] = ip;
    if (o.str("sni").empty()) node["sni"] = o.str("server");
    return Opts(node);
}

// TUIC uses SOCKS address bodies, but tags domain/IPv4/IPv6 as 0/1/2.
std::string address(const std::string& host, std::uint16_t port) {
    if (!port || host.empty() || host.size() > 255 || host.find('\0') != std::string::npos)
        fail("tuic: invalid destination");
    auto raw = socks_addr(host, port);
    raw[0] = raw[0] == 1 ? 1 : raw[0] == 4 ? 2 : 0;
    return raw;
}

net::Endpoint read_address(std::string& data, std::size_t& pos) {
    if (pos >= data.size()) fail("tuic: missing packet address");
    switch (data[pos]) {
        case 0: data[pos] = 3; break;
        case 1: break;
        case 2: data[pos] = 4; break;
        default: fail("tuic: bad address type");
    }
    net::Endpoint ep;
    if (!parse_socks_addr(data, pos, ep.host, ep.port) || !ep.port || ep.host.empty() ||
        ep.host.find('\0') != std::string::npos)
        fail("tuic: malformed packet address");
    return ep;
}

void send_uni(QuicSession& session, std::string_view message, Deadline dl) {
    session.write_uni(session.open_uni(dl), message, true, dl);
}

// v4 has a CONNECT response. With fast-open writes may precede it, but the
// first read must still validate the status before exposing application data.
class V4Stream final : public EarlyStream {
public:
    V4Stream(StreamPtr stream, std::int64_t timeout)
        : EarlyStream(std::move(stream)), timeout_(timeout) {}

    void check_response(Deadline dl) {
        if (failed_) fail("tuic: failed CONNECT");
        if (ready_) return;
        char response[3];
        failed_ = true;
        inner_->read_exact(response, sizeof response, std::min(dl, net::after_ms(timeout_)));
        if (std::string_view(response, sizeof response) != std::string_view("\x04\xff\0", 3))
            fail("tuic: v4 CONNECT rejected");
        failed_ = false;
        ready_ = true;
    }
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        if (!n) return 0;
        check_response(dl);
        return inner_->read_some(buf, n, dl);
    }
    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        if (failed_) fail("tuic: failed CONNECT");
        inner_->write_all(buf, n, dl);
    }

private:
    std::int64_t timeout_;
    bool ready_ = false, failed_ = false;
};

class TuicPackets final : public net::PacketConn {
public:
    TuicPackets(QuicPtr session, TuicVersion version, TuicRelay mode, std::size_t max_payload)
        : session_(std::move(session)), version_(version), mode_(mode), max_payload_(max_payload),
          association_(crypto::random_bytes(version == TuicVersion::V5 ? 2 : 4)) {}

    void send_to(const void* buf, std::size_t n, const net::Endpoint& to, Deadline dl) override {
        if (!session_) fail("tuic: closed packet connection");
        if (n > 65535) fail("tuic: UDP payload too large");
        const auto addr = address(to.host, to.port);
        const auto prefix = command(version_, kPacket) + association_;
        const bool v5 = version_ == TuicVersion::V5;
        std::size_t limit = 65535;
        if (mode_ == TuicRelay::Native) {
            // v5 header includes a packet ID and two fragment fields. Every
            // fragment fits even when the first carries a long domain name.
            const auto overhead = (v5 ? 10 : 8) + addr.size();
            const auto mtu = session_->max_datagram_size();
            if (mtu <= overhead || !max_payload_) fail("tuic: insufficient DATAGRAM capacity");
            limit = std::min(max_payload_, mtu - overhead);
        }
        const auto count = std::max<std::size_t>(1, (n + limit - 1) / limit);
        if ((!v5 && count > 1) || count > 255) fail("tuic: UDP payload exceeds relay limit");
        const auto id = next_id_++;
        for (std::size_t i = 0, off = 0; i < count; ++i) {
            const auto len = std::min(limit, n - off);
            auto packet = prefix;
            if (v5) {
                put_be16(packet, id);
                packet += static_cast<char>(count);
                packet += static_cast<char>(i);
            }
            put_be16(packet, static_cast<std::uint16_t>(len));
            if (i == 0) packet += addr;
            else packet += '\xff';  // AtypNone
            if (len) packet.append(static_cast<const char*>(buf) + off, len);
            if (mode_ == TuicRelay::Quic) send_uni(*session_, packet, dl);
            else session_->send_datagram(packet, dl);
            off += len;
        }
    }

    std::size_t recv_from(void* buf, std::size_t n, net::Endpoint& from, Deadline dl) override {
        if (!session_) fail("tuic: closed packet connection");
        for (;;) {
            auto packet = mode_ == TuicRelay::Quic ? session_->recv_uni(dl) : session_->recv_datagram(dl);
            if (packet == command(version_, kHeartbeat)) continue;
            const bool v5 = version_ == TuicVersion::V5;
            const std::size_t header = v5 ? 10 : 8;
            if (packet.size() <= header || !packet.starts_with(command(version_, kPacket) + association_))
                fail("tuic: invalid UDP header or association");
            const unsigned count = v5 ? static_cast<unsigned char>(packet[6]) : 1;
            const unsigned index = v5 ? static_cast<unsigned char>(packet[7]) : 0;
            if (index >= count) fail("tuic: invalid fragment index");
            std::size_t off = header;
            net::Endpoint ep;
            if (index == 0) ep = read_address(packet, off);
            else if (packet[off++] != '\xff') fail("tuic: address in non-initial fragment");
            const auto length = be16(packet.data() + header - 2);
            if (packet.size() - off != length) fail("tuic: incorrect packet length");
            if (count == 1) {
                from = std::move(ep);
                return packet.copy(static_cast<char*>(buf), n, off);
            }
            auto result = reassemble(be16(packet.data() + 4), count, index, std::move(ep), packet.substr(off), from);
            if (result) return result->copy(static_cast<char*>(buf), n);
        }
    }

    void close() override {
        if (!session_) return;
        auto session = std::move(session_);
        try {
            send_uni(*session, command(version_, kDissociate) + association_, net::after_ms(100));
        } catch (const NetError&) {
            // The whole session is about to close, including its association.
        }
        session->close();
    }

private:
    struct Partial {
        Deadline expiry;
        std::vector<std::optional<std::string>> parts;
        std::size_t received = 0, size = 0;
        net::Endpoint from;
    };

    std::optional<std::string> reassemble(std::uint16_t id, unsigned count, unsigned index, net::Endpoint ep,
                                           std::string data, net::Endpoint& from) {
        const auto now = net::Clock::now();
        std::erase_if(partials_, [&](const auto& p) { return p.second.expiry <= now; });
        // A lost native datagram must not leave unbounded state. Each
        // association retains at most 32 messages of at most 65535 bytes.
        if (partials_.size() >= 32 && !partials_.contains(id)) {
            partials_.erase(std::min_element(partials_.begin(), partials_.end(), [](const auto& a, const auto& b) {
                return a.second.expiry < b.second.expiry;
            }));
        }
        auto& p = partials_[id];
        if (p.parts.empty()) {
            p.expiry = now + std::chrono::seconds(10);
            p.parts.resize(count);
        }
        if (p.parts.size() != count) fail("tuic: inconsistent fragment count");
        if (p.parts[index]) return std::nullopt;
        if (p.size + data.size() > 65535) {
            partials_.erase(id);
            fail("tuic: reassembled packet too large");
        }
        p.size += data.size();
        p.parts[index] = std::move(data);
        if (!index) p.from = std::move(ep);
        if (++p.received != count) return std::nullopt;
        std::string message;
        message.reserve(p.size);
        for (const auto& part : p.parts) message += *part;
        from = std::move(p.from);
        partials_.erase(id);
        return message;
    }

    QuicPtr session_;
    TuicVersion version_;
    TuicRelay mode_;
    std::size_t max_payload_;
    std::string association_;
    std::uint16_t next_id_ = static_cast<std::uint16_t>(crypto::random_u64());
    std::map<std::uint16_t, Partial> partials_;
};

class TuicOutbound final : public Outbound {
public:
    explicit TuicOutbound(const Opts& o) : opts_(transport_options(o)), quic_(o) {
        for (const auto* key : {"token", "uuid", "password", "ip", "udp-relay-mode", "udp-over-stream",
                                "congestion-controller"}) {
            if (o.has(key) && !o.node()[key].IsScalar()) fail(std::string("tuic: invalid ") + key);
        }
        const auto token = o.str("token");
        if (!token.empty()) {
            if (!o.str("uuid").empty() || !o.str("password").empty())
                fail("tuic: choose token (v4) or UUID and password (v5)");
            version_ = TuicVersion::V4;
            secret_ = crypto::blake3_hash(token);
        } else {
            version_ = TuicVersion::V5;
            uuid_ = uuid_bytes(o.str("uuid"));
            secret_ = o.str("password");
            if (secret_.empty()) fail("tuic: missing v5 password");
        }
        const auto mode = lower(o.str("udp-relay-mode", "native"));
        if (mode == "quic") mode_ = TuicRelay::Quic;
        else if (mode != "native") fail("tuic: unknown UDP relay mode");
        const auto version = quic_uint_option(o, "udp-over-stream-version");
        if (version > 2) fail("tuic: unknown UDP over stream protocol version");
        // mihomo defaults to the legacy UoT version for both TUIC versions.
        if (o.boolean("udp-over-stream")) uot_version_ = version == 2 ? 2 : 1;
        quic_.disable_sni = o.boolean("disable-sni");
        quic_.congestion = lower(o.str("congestion-controller", "cubic"));
        if (quic_.congestion == "new_reno") quic_.congestion = "reno";
        if (quic_.congestion != "cubic" && quic_.congestion != "reno" && quic_.congestion != "bbr")
            fail("tuic: unknown congestion controller");
        fast_open_ = o.boolean("fast-open");
        timeout_ = quic_uint_option(o, "request-timeout");
        if (!timeout_) timeout_ = 8000;
        const auto size = quic_uint_option(o, "max-udp-relay-packet-size");
        auto frame = quic_uint_option(o, "max-datagram-frame-size");
        // mihomo's PacketOverHead (v4 and v5 alike): a packet command with an
        // IPv6 endpoint as its BytesLen counts it.
        constexpr unsigned overhead = 27;
        if (size > 65535 || (frame && frame <= overhead))
            fail("tuic: invalid UDP relay size");
        if (!frame) frame = (size ? size : 1252) + overhead;
        frame = std::min(frame, 1400u);
        max_payload_ = frame - overhead;
        // mihomo's quic.Config for TUIC: the datagram limit above, 1.1x
        // max-open-streams in each direction, the receive windows (fixed when
        // configured, else 1/10 of 15 MB and 64 MB auto-tuned up to them),
        // heartbeat-interval as the keep-alive and PMTUD unless disabled.
        quic_.max_datagram_frame = frame;
        auto streams = std::uint64_t(quic_uint_option(o, "max-open-streams"));
        if (!streams) streams = 100;
        quic_.incoming_bidi_streams = quic_.incoming_uni_streams = streams + (streams + 9) / 10;
        constexpr std::uint64_t kStreamWindow = 15728640, kConnWindow = 67108864;
        const auto stream_window = quic_uint_option(o, "recv-window-conn");
        const auto conn_window = quic_uint_option(o, "recv-window");
        quic_.initial_rx_stream_window = stream_window ? stream_window : kStreamWindow / 10;
        quic_.max_rx_stream_window = stream_window ? stream_window : kStreamWindow;
        quic_.initial_rx_conn_window = conn_window ? conn_window : kConnWindow / 10;
        quic_.max_rx_conn_window = conn_window ? conn_window : kConnWindow;
        const auto heartbeat = quic_uint_option(o, "heartbeat-interval");
        quic_.keep_alive_ms = heartbeat ? heartbeat : 10000;
        quic_.path_mtu_discovery = !o.boolean("disable-mtu-discovery");
    }

    std::string type_name() const override { return "Tuic"; }
    bool supports_udp() const override { return true; }

    StreamPtr dial(const std::string& host, std::uint16_t port, Deadline dl) override {
        return tunnel(address(host, port), dl);
    }

    PacketConnPtr listen_packet(Deadline dl) override {
        if (uot_version_) {
            // UoT overrides udp-relay-mode. Only its reserved CONNECT
            // destination uses port zero, never ordinary TCP/UDP requests.
            const bool v2 = uot_version_ == 2;
            auto target = socks_addr(uot_destination(v2), 0);
            target[0] = 0;  // TUIC domain tag
            return std::make_unique<UotPacketConn>(tunnel(target, dl), v2);
        }
        return tuic_packet(connect(dl), version_, mode_, max_payload_);
    }

private:
    StreamPtr tunnel(const std::string& target, Deadline dl) const {
        // As mihomo's TUIC client: streams share one authenticated
        // connection, opened again only after it has failed.
        auto conn = shared_.get(dl, [&] {
            return std::make_shared<SharedQuic>(connect(dl), std::chrono::milliseconds(quic_.keep_alive_ms));
        });
        auto stream = conn->open(dl);
        stream->write_all(command(version_, kConnect) + target, dl);
        if (version_ == TuicVersion::V5) return stream;  // v5 has no CONNECT response
        auto v4 = std::make_unique<V4Stream>(std::move(stream), timeout_);
        if (!fast_open_) v4->check_response(dl);
        return v4;
    }

    QuicPtr connect(Deadline dl) const {
        auto session = quic_connect(opts_, quic_, dl);
        auto auth = command(version_, kAuthenticate);
        // The TLS exporter label is the binary UUID, including any NULs.
        if (version_ == TuicVersion::V5) auth += uuid_ + session->export_key(uuid_, secret_, 32);
        else auth += secret_;
        send_uni(*session, auth, dl);
        return session;
    }

    Opts opts_;
    QuicOptions quic_;
    mutable SharedQuicSlot shared_;
    TuicVersion version_;
    TuicRelay mode_ = TuicRelay::Native;
    unsigned uot_version_ = 0;
    std::string uuid_, secret_;
    bool fast_open_;
    std::int64_t timeout_;
    std::size_t max_payload_;
};

}  // namespace

PacketConnPtr tuic_packet(QuicPtr session, TuicVersion version, TuicRelay mode, std::size_t max_payload) {
    return std::make_unique<TuicPackets>(std::move(session), version, mode, max_payload);
}

OutboundPtr make_tuic(const Opts& o, std::string&) { return std::make_unique<TuicOutbound>(o); }

}  // namespace ms::proxy
