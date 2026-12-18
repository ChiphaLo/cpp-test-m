// Common transport and packet handling for VMess and VLESS.
#include "proxy/v2ray.hpp"

#include <arpa/inet.h>

#include <algorithm>
#include <string_view>
#include <utility>

#include "proxy/crypto.hpp"
#include "proxy/mux.hpp"
#include "proxy/protocols.hpp"
#include "proxy/transport.hpp"
#include "proxy/vision.hpp"

namespace ms::proxy {
namespace {

// mihomo's UUIDMap and sing-vmess both map custom IDs to UUIDv5(nil, id).
std::string user_id(const std::string& id) {
    std::string hex = id, raw;
    if (hex.starts_with("urn:uuid:")) hex.erase(0, 9);
    if (hex.size() >= 2 && hex.front() == '{' && hex.back() == '}') hex = hex.substr(1, hex.size() - 2);
    if (hex.size() == 36 && hex[8] == '-' && hex[13] == '-' && hex[18] == '-' && hex[23] == '-')
        std::erase(hex, '-');
    if (hex.size() == 32 && crypto::unhex(hex, raw)) return raw;
    raw = crypto::sha1(std::string(16, '\0') + id).substr(0, 16);
    if (raw.size() != 16) fail("could not derive user ID");
    raw[6] = static_cast<char>((raw[6] & 0x0f) | 0x50);
    raw[8] = static_cast<char>((raw[8] & 0x3f) | 0x80);
    return raw;
}

// Both protocols order the port before the address, including in XUDP.
std::string address(const std::string& host, std::uint16_t port) {
    if (!port || host.empty() || host.size() > 255 || host.find('\0') != std::string::npos)
        fail("invalid VMess/VLESS destination");
    std::string out;
    put_be16(out, port);
    char ip[16];
    if (inet_pton(AF_INET, host.c_str(), ip) == 1) {
        out += '\x01';
        out.append(ip, 4);
    } else if (inet_pton(AF_INET6, host.c_str(), ip) == 1) {
        out += '\x03';
        out.append(ip, 16);
    } else {
        out += '\x02';
        out += static_cast<char>(host.size());
        out += host;
    }
    return out;
}

net::Endpoint parse_address(std::string_view addr) {
    if (addr.size() < 4 || !be16(addr.data())) fail("xudp: missing source address");
    const auto port = be16(addr.data());
    const auto type = addr[2];
    addr.remove_prefix(3);
    if (type == 2 && addr.size() > 1 && static_cast<unsigned char>(addr[0]) == addr.size() - 1)
        return {std::string(addr.substr(1)), port};
    char ip[INET6_ADDRSTRLEN];
    if (type == 1 && addr.size() == 4 && inet_ntop(AF_INET, addr.data(), ip, sizeof ip)) return {ip, port};
    if (type == 3 && addr.size() == 16 && inet_ntop(AF_INET6, addr.data(), ip, sizeof ip)) return {ip, port};
    fail("xudp: invalid source address");
}

class VlessStream final : public EarlyStream {
public:
    VlessStream(StreamPtr s, const std::string& id, V2Command cmd, const std::string& dst, bool vision, Deadline dl)
        : EarlyStream(std::move(s)) {
        // Length-prefixed protobuf Addons. The udp443 suffix is local only.
        const std::string addons = vision ? "\x12\x0a\x10xtls-rprx-vision" : std::string(1, '\0');
        inner_->write_all('\0' + id + addons + static_cast<char>(cmd) + dst, dl);
    }
    void write_all(const void* buf, std::size_t n, Deadline dl) override { inner_->write_all(buf, n, dl); }
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        if (!n) return 0;
        if (failed_) fail("vless: invalid response");
        if (!received_) {
            unsigned char version, length;
            inner_->read_exact(&version, 1, dl);
            failed_ = true;
            if (version != 0) fail("vless: unexpected response version");
            inner_->read_exact(&length, 1, dl);
            char addons[255];
            inner_->read_exact(addons, length, dl);
            received_ = true;
            failed_ = false;
        }
        return inner_->read_some(buf, n, dl);
    }

private:
    bool received_ = false, failed_ = false;
};

// For traditional VMess the destination is in the initial handshake.
// listen_packet() does not know it yet, so defer that step to send_to().
class VmessPackets final : public net::PacketConn {
public:
    VmessPackets(StreamPtr s, std::string id, std::string cipher)
        : stream_(std::move(s)), id_(std::move(id)), cipher_(std::move(cipher)) {}

    void send_to(const void* buf, std::size_t n, const net::Endpoint& to, Deadline dl) override {
        if (!stream_) fail("vmess: closed UDP connection");
        if (peer_.host.empty()) {
            check_vmess_packet_size(n);
            const auto dst = address(to.host, to.port);
            stream_ = vmess_stream(std::move(stream_), id_, cipher_, dst, V2Command::Udp, dl);
            peer_ = to;
        } else if (to.host != peer_.host || to.port != peer_.port) {
            fail("vmess: multiple UDP destinations require xudp");
        }
        stream_->write_all(buf, n, dl);
    }
    std::size_t recv_from(void* buf, std::size_t n, net::Endpoint& from, Deadline dl) override {
        if (!stream_ || peer_.host.empty()) fail("vmess: no UDP destination");
        const auto got = stream_->read_some(buf, n, dl);
        if (!got) throw NetError(NetError::Kind::Closed, "vmess: UDP connection closed");
        from = peer_;
        return got;
    }
    void close() override {
        if (stream_) stream_->close();
        stream_.reset();
    }

private:
    StreamPtr stream_;
    std::string id_, cipher_;
    net::Endpoint peer_;
};

// A single mux.cool session with per-datagram addressing (sing-vmess XUDP).
class Xudp final : public net::PacketConn {
public:
    explicit Xudp(StreamPtr s) : stream_(std::move(s)) {}

    void send_to(const void* buf, std::size_t n, const net::Endpoint& to, Deadline dl) override {
        if (n > 65535) fail("xudp: packet too large");
        auto dst = address(to.host, to.port);
        std::string frame;
        put_be16(frame, static_cast<std::uint16_t>(5 + dst.size()));
        put_be16(frame, 0);  // session ID
        frame += first_.host.empty() ? '\x01' : '\x02';  // New / Keep
        frame += '\x01';  // OptionData
        frame += '\x02';  // NetworkUDP
        frame += dst;
        put_be16(frame, static_cast<std::uint16_t>(n));
        if (n) frame.append(static_cast<const char*>(buf), n);
        stream_->write_all(frame, dl);
        if (first_.host.empty()) first_ = to;
    }

    std::size_t recv_from(void* buf, std::size_t n, net::Endpoint& from, Deadline dl) override {
        if (first_.host.empty()) fail("xudp: no UDP destination");
        for (;;) {
            if (failed_) fail("xudp: invalid receive state");
            char length[2];
            // A timeout before a frame starts does not end the session.
            stream_->read_exact(length, 1, dl);
            failed_ = true;
            stream_->read_exact(length + 1, 1, dl);
            const auto size = be16(length);
            if (size < 4 || size > 5 + 4 + 255) fail("xudp: invalid header length");
            std::string meta(size, '\0');
            stream_->read_exact(meta.data(), size, dl);
            if (be16(meta.data()) != 0) fail("xudp: unexpected session");
            const auto status = meta[2], options = meta[3];
            if (status == 3 || (options & 2)) throw NetError(NetError::Kind::Closed, "xudp: session closed");
            if (status != 2 && status != 4) fail("xudp: invalid session status");
            if (!(options & 1)) {
                failed_ = false;
                continue;
            }
            if (size != 4 && meta[4] != 2) fail("xudp: missing UDP address");
            auto peer = size == 4 ? first_ : parse_address(std::string_view(meta).substr(5));
            stream_->read_exact(length, 2, dl);
            // Always consume the entire frame, even for a short receive buffer.
            std::string payload(be16(length), '\0');
            stream_->read_exact(payload.data(), payload.size(), dl);
            failed_ = false;
            from = std::move(peer);
            return payload.copy(static_cast<char*>(buf), n);
        }
    }
    void close() override { stream_->close(); }

private:
    StreamPtr stream_;
    net::Endpoint first_;
    bool failed_ = false;
};

class V2Outbound final : public Outbound {
public:
    V2Outbound(const Opts& o, bool vless) : opts_(o), vless_(vless), udp_(o.boolean("udp")) {
        const auto uuid = o.str("uuid");
        if (uuid.empty()) fail("missing uuid");
        id_ = user_id(uuid);
        network_ = lower(o.str("network"));
        if (!known_network(network_)) fail("unsupported network: " + network_);
        const Opts smux = o.sub("smux");
        sing_mux_ = smux.boolean("enabled");
        if (sing_mux_) {
            const std::string protocol = lower(smux.str("protocol", "h2mux"));
            if (protocol != "smux") fail("sing-mux: only protocol: smux is supported");
            if (smux.boolean("padding")) fail("sing-mux: smux padding is not supported");
            if (smux.sub("brutal-opts").boolean("enabled")) fail("sing-mux: brutal is not supported");
        }
        if (o.sub("ech-opts").boolean("enable") || o.has("shadow-tls-opts") ||
            o.has("restls-opts") || o.has("jls-opts") || o.has("tlsmirror-opts"))
            fail("unsupported TLS mode");
        tls_ = parse_tls(o, o.str("server"));
        if (network_ == "xhttp" && !tls_.enabled) fail("xhttp requires tls: true");
        if (tls_.reality.enabled && (!vless || !tls_.enabled)) fail("REALITY requires VLESS with tls: true");
        if (tls_.reality.enabled && network_ == "ws") fail("VLESS REALITY does not support WebSocket");

        const auto packet = lower(o.str("packet-encoding"));
        if (o.boolean("packet-addr") || (!packet.empty() && packet != "xudp"))
            fail("unsupported packet encoding");
        xudp_ = vless || packet == "xudp" || o.boolean("xudp");

        if (vless) {
            const auto flow = o.str("flow");
            if ((o.has("flow") && !o.node()["flow"].IsScalar()) ||
                (!flow.empty() && flow != "xtls-rprx-vision" && flow != "xtls-rprx-vision-udp443"))
                fail("unsupported VLESS flow");
            if (!flow.empty()) {
                if (!tls_.enabled || (!network_.empty() && network_ != "tcp"))
                    fail("VLESS Vision requires TCP with tls: true");
                vision_ = true;
                tls_.record_at_a_time = true;
            }
            auto encryption = lower(o.str("encryption"));
            if (!encryption.empty() && encryption != "none") fail("unsupported VLESS encryption");
        } else {
            if (o.has("alterId") && o.str("alterId") != "0") fail("only VMess alterId 0 is supported");
            if (o.boolean("global-padding") || o.boolean("authenticated-length"))
                fail("unsupported VMess chunk options");
            cipher_ = lower(o.str("cipher", "auto"));
            if (cipher_ == "auto") {
#if defined(__x86_64__) || defined(__aarch64__) || defined(__s390x__)
                cipher_ = "aes-128-gcm";
#else
                cipher_ = "chacha20-poly1305";
#endif
            }
            if (cipher_ == "zero") cipher_ = "none";
            if (cipher_ != "aes-128-gcm" && cipher_ != "chacha20-poly1305" && cipher_ != "none")
                fail("unsupported VMess cipher");
        }
    }

    std::string type_name() const override { return vless_ ? "Vless" : "Vmess"; }
    bool supports_udp() const override { return udp_ && !sing_mux_; }
    StreamPtr dial(const std::string& host, std::uint16_t p, Deadline dl) override {
        if (sing_mux_) {
            StreamPtr carrier = open_transport(opts_, server, port, tls_, network_, dl);
            carrier = connect(std::move(carrier), address("sp.mux.sing-box.arpa", 444), V2Command::Tcp, dl);
            return sing_mux_smux_client(std::move(carrier), host, p, dl);
        }
        const auto dst = address(host, p);
        return connect(open_transport(opts_, server, port, tls_, network_, dl), dst, V2Command::Tcp, dl);
    }
    PacketConnPtr listen_packet(Deadline dl) override {
        if (sing_mux_) fail("sing-mux smux UDP is not supported");
        if (!udp_) return Outbound::listen_packet(dl);
        auto s = open_transport(opts_, server, port, tls_, network_, dl);
        if (xudp_) return std::make_unique<Xudp>(connect(std::move(s), {}, V2Command::Mux, dl));
        return std::make_unique<VmessPackets>(std::move(s), id_, cipher_);
    }

private:
    StreamPtr connect(StreamPtr s, const std::string& dst, V2Command cmd, Deadline dl) const {
        if (!vless_) return vmess_stream(std::move(s), id_, cipher_, dst, cmd, dl);
        auto* tls = dynamic_cast<net::TlsConn*>(s.get());
        if (vision_ && !tls) fail("VLESS Vision requires a TLS connection");
        auto vl = std::make_unique<VlessStream>(std::move(s), id_, cmd, dst, vision_, dl);
        if (!vision_) return vl;
        return std::make_unique<VisionStream>(std::move(vl), *tls, id_);
    }
    Opts opts_;
    bool vless_, udp_, xudp_, vision_ = false, sing_mux_ = false;
    std::string id_, network_, cipher_;
    TlsConfig tls_;
};

}  // namespace

std::string map_user_id(const std::string& id) { return user_id(id); }

OutboundPtr make_vmess(const Opts& o, std::string&) { return std::make_unique<V2Outbound>(o, false); }
OutboundPtr make_vless(const Opts& o, std::string&) { return std::make_unique<V2Outbound>(o, true); }

}  // namespace ms::proxy
