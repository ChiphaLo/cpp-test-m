#include "proxy/hysteria2.hpp"
#include "proxy/quic_shared.hpp"
#include "proxy/hysteria2_realm.hpp"

#include <nghttp2/nghttp2.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <iterator>
#include <limits>
#include <map>
#include <optional>
#include <utility>

#include "net/url.hpp"
#include "proxy/crypto.hpp"
#include "proxy/encoding.hpp"
#include "proxy/protocols.hpp"

namespace ms::proxy {
namespace {

// sing-quic/hysteria2/internal/protocol limits.
constexpr std::size_t kAddressLimit = 2048;
constexpr std::size_t kUdpLimit = 4096;
constexpr std::size_t kHeadersLimit = 16384;

std::string destination(const std::string& host, std::uint16_t port) {
    if (!port || host.empty() || host.size() > kAddressLimit || host.find('\0') != std::string::npos)
        fail("hysteria2: invalid destination");
    auto addr = net::join_host_port(host, port);
    if (addr.size() > kAddressLimit) fail("hysteria2: destination too long");
    return addr;
}

std::string padding(std::size_t min_len, std::size_t max_len) {
    constexpr auto alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    auto data = crypto::random_bytes(min_len + crypto::random_u64() % (max_len - min_len));
    for (char& c : data) c = alphabet[static_cast<unsigned char>(c) % 62];
    return data;
}

std::uint64_t read_varint(net::Stream& s, Deadline dl) {
    unsigned char buf[8];
    s.read_exact(buf, 1, dl);
    const unsigned len = 1u << (buf[0] >> 6);
    s.read_exact(buf + 1, len - 1, dl);
    std::uint64_t value = buf[0] & 63;
    for (unsigned i = 1; i < len; ++i) value = (value << 8) | buf[i];
    return value;
}

std::string read_string(net::Stream& s, std::size_t limit, Deadline dl) {
    const auto size = read_varint(s, dl);
    if (size > limit) fail("hysteria2: field too long");
    std::string data(size, '\0');
    s.read_exact(data.data(), data.size(), dl);
    return data;
}

void put_string(std::string& out, std::string_view value) {
    put_quic_varint(out, value.size());
    out += value;
}

// QPACK uses HPACK's prefixed integers, not QUIC varints.
void put_prefix(std::string& out, unsigned tag, unsigned bits, std::size_t n) {
    const unsigned mask = (1u << bits) - 1;
    if (n < mask) {
        out += static_cast<char>(tag | n);
        return;
    }
    out += static_cast<char>(tag | mask);
    n -= mask;
    while (n >= 128) {
        out += static_cast<char>(0x80 | (n & 127));
        n >>= 7;
    }
    out += static_cast<char>(n);
}

std::size_t read_prefix(std::string_view& in, unsigned bits) {
    if (in.empty()) fail("hysteria2: truncated QPACK integer");
    const unsigned mask = (1u << bits) - 1;
    unsigned value = in.front() & mask;
    in.remove_prefix(1);
    if (value < mask) return value;
    // Only string lengths and static indices up to the field section limit.
    for (unsigned shift = 0; shift <= 14 && !in.empty(); shift += 7) {
        const auto byte = static_cast<unsigned char>(in.front());
        in.remove_prefix(1);
        value += (byte & 127u) << shift;
        if (value > kHeadersLimit) break;
        if (byte < 128) return value;
    }
    fail("hysteria2: invalid QPACK integer");
}

std::string read_literal(std::string_view& in, unsigned bits) {
    const bool huffman = !in.empty() && (in.front() & (1u << bits));
    const auto len = read_prefix(in, bits);
    if (len > in.size()) fail("hysteria2: truncated QPACK string");
    const auto data = in.substr(0, len);
    in.remove_prefix(len);
    if (!huffman) return std::string(data);

    // HPACK and QPACK share the Huffman code. Feed one non-indexed HPACK
    // literal (static name index 8) to nghttp2's public decoder.
    std::string field(1, '\x08');
    put_prefix(field, 0x80, 7, len);
    field += data;
    nghttp2_hd_inflater* raw = nullptr;
    if (nghttp2_hd_inflate_new(&raw) != 0) fail("hysteria2: cannot create Huffman decoder");
    std::unique_ptr<nghttp2_hd_inflater, decltype(&nghttp2_hd_inflate_del)> decoder(raw, nghttp2_hd_inflate_del);
    int flags = 0;
    nghttp2_nv nv{};
    const auto n = nghttp2_hd_inflate_hd2(raw, &nv, &flags, reinterpret_cast<const uint8_t*>(field.data()),
                                          field.size(), 1);
    if (n < 0 || static_cast<std::size_t>(n) != field.size() || !(flags & NGHTTP2_HD_INFLATE_EMIT))
        fail("hysteria2: bad QPACK Huffman string");
    return {reinterpret_cast<const char*>(nv.value), nv.valuelen};
}

std::string auth_request(std::string_view password, std::uint64_t receive_bps) {
    // Zero insert count and base. Static :method POST (20), :scheme https
    // (23), :authority (0), :path (1) and content-length 0 (4).
    constexpr char prefix[] = "\x00\x00\xd4\xd7\x50\x08hysteria\x51\x05/auth\xc4";
    std::string fields(prefix, sizeof(prefix) - 1);
    const auto literal = [&](std::string_view name, std::string_view value) {
        put_prefix(fields, 0x30, 3, name.size());  // literal, never index
        fields += name;
        put_prefix(fields, 0, 7, value.size());
        fields += value;
    };
    literal("hysteria-auth", password);
    literal("hysteria-cc-rx", std::to_string(receive_bps));
    literal("hysteria-padding", padding(256, 2048));
    std::string frame(1, '\x01');  // HTTP/3 HEADERS
    put_string(frame, fields);
    return frame;
}

struct AuthResponse {
    bool udp = false;
    std::uint64_t receive_limit = 0;
    bool automatic = false;
};

AuthResponse auth_response(std::string_view headers) {
    // SETTINGS advertises no dynamic table. Consume whole field lines so
    // neither padding nor the body can masquerade as an authentication result.
    if (headers.size() < 2 || headers[0] || headers[1]) fail("hysteria2: unsupported QPACK prefix");
    headers.remove_prefix(2);
    AuthResponse result;
    bool status = false, saw_udp = false, saw_limit = false;
    while (!headers.empty()) {
        const auto tag = static_cast<unsigned char>(headers.front());
        std::string name, value;
        if ((tag & 0xc0) == 0xc0 || (tag & 0xd0) == 0x50) {
            const bool indexed = tag & 0x80;
            const auto idx = read_prefix(headers, indexed ? 6 : 4);
            if (idx >= 99) fail("hysteria2: invalid QPACK index");
            if ((idx >= 24 && idx <= 28) || (idx >= 63 && idx <= 71)) name = ":status";
            if (!indexed) value = read_literal(headers, 7);
        } else if ((tag & 0xe0) == 0x20) {
            name = read_literal(headers, 3);
            value = read_literal(headers, 7);
        } else {
            fail("hysteria2: unexpected QPACK dynamic reference");
        }
        if (name == ":status") {
            // None of the indexed static status values is 233.
            if (status || value != "233") fail("hysteria2: authentication failed");
            status = true;
        } else if (!status) {
            fail("hysteria2: missing authentication status");
        } else if (name == "hysteria-udp") {
            if (saw_udp) fail("hysteria2: duplicate UDP header");
            saw_udp = true;
            result.udp = value == "1" || lower(value) == "true";
        } else if (name == "hysteria-cc-rx") {
            if (saw_limit) fail("hysteria2: duplicate receive rate");
            saw_limit = true;
            result.automatic = value == "auto";
            if (!result.automatic) {
                const auto end = value.data() + value.size();
                const auto r = std::from_chars(value.data(), end, result.receive_limit);
                if (r.ec != std::errc() || r.ptr != end) fail("hysteria2: invalid receive rate");
            }
        }
    }
    if (!status) fail("hysteria2: missing authentication status");
    return result;
}

class TcpStream final : public EarlyStream {
public:
    using EarlyStream::EarlyStream;
    void write_all(const void* buf, std::size_t n, Deadline dl) override { inner_->write_all(buf, n, dl); }
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        if (!n) return 0;
        if (failed_) fail("hysteria2: invalid response");
        if (!received_) {
            unsigned char status;
            inner_->read_exact(&status, 1, dl);
            failed_ = true;
            auto msg = read_string(*inner_, 2048, dl);
            read_string(*inner_, 4096, dl);  // padding
            if (status) fail("hysteria2: remote connection failed: " + msg);
            received_ = true;
            failed_ = false;
        }
        return inner_->read_some(buf, n, dl);
    }

private:
    bool received_ = false, failed_ = false;
};

class Packets final : public net::PacketConn {
public:
    Packets(QuicPtr session, std::size_t mtu) : session_(std::move(session)), mtu_(mtu) {}

    void send_to(const void* buf, std::size_t n, const net::Endpoint& to, Deadline dl) override {
        if (!session_) fail("hysteria2: closed UDP association");
        if (n > kUdpLimit) fail("hysteria2: UDP packet too large");
        // Each association gets a dedicated connection, so its session ID is 0.
        std::string wire(4, '\0');
        put_be16(wire, ++packet_id_);
        wire.append(2, '\0');
        put_string(wire, destination(to.host, to.port));
        const auto mtu = std::min(mtu_, session_->max_datagram_size());
        if (mtu <= wire.size()) fail("hysteria2: UDP header exceeds negotiated MTU");
        const auto room = mtu - wire.size();
        const auto count = n ? 1 + (n - 1) / room : 1;
        if (count > 255) fail("hysteria2: too many UDP fragments");
        wire[7] = static_cast<char>(count);
        const auto header = wire.size();
        for (std::size_t i = 0; i < count; ++i) {
            wire.resize(header);
            wire[6] = static_cast<char>(i);
            if (n) wire.append(static_cast<const char*>(buf) + i * room, std::min(room, n - i * room));
            session_->send_datagram(wire, dl);
        }
    }

    std::size_t recv_from(void* buf, std::size_t n, net::Endpoint& from, Deadline dl) override {
        if (!session_) fail("hysteria2: closed UDP association");
        for (;;) {
            auto wire = session_->recv_datagram(dl);
            if (wire.size() < 9 || be32(wire.data()) != 0) continue;
            const auto id = be16(wire.data() + 4);
            const auto index = static_cast<unsigned char>(wire[6]);
            const auto count = static_cast<unsigned char>(wire[7]);
            std::size_t off = 8;
            std::uint64_t len;
            if (index >= count || !get_quic_varint(wire, off, len) || !len || len > kAddressLimit ||
                len > wire.size() - off || wire.size() - off - len > kUdpLimit)
                continue;
            auto addr = wire.substr(off, len);
            auto data = wire.substr(off + len);
            if (count > 1 && !reassemble(id, index, count, addr, data)) continue;
            net::Endpoint peer;
            std::string port;
            if (!net::split_host_port(addr, peer.host, port) || peer.host.empty() ||
                peer.host.find('\0') != std::string::npos)
                continue;
            const auto parsed = std::from_chars(port.data(), port.data() + port.size(), peer.port);
            if (parsed.ec != std::errc() || parsed.ptr != port.data() + port.size() || !peer.port) continue;
            from = std::move(peer);
            return data.copy(static_cast<char*>(buf), n);
        }
    }

    void close() override {
        if (session_) session_->close();
        session_.reset();
        partial_.clear();
    }

private:
    struct Partial {
        Deadline expires;
        std::string addr;
        std::vector<std::optional<std::string>> pieces;
        std::size_t received = 0, bytes = 0;
    };
    bool reassemble(std::uint16_t id, unsigned index, unsigned count, const std::string& addr, std::string& data) {
        const auto now = net::Clock::now();
        std::erase_if(partial_, [now](const auto& pair) { return pair.second.expires <= now; });
        if (!partial_.contains(id) && partial_.size() >= 64) return false;
        auto [it, fresh] = partial_.try_emplace(id);
        auto& p = it->second;
        if (fresh) {
            p.expires = now + std::chrono::seconds(10);
            p.addr = addr;
            p.pieces.resize(count);
        }
        if (p.pieces.size() != count || p.addr != addr || p.pieces[index]) return false;
        if (p.bytes + data.size() > kUdpLimit) {
            partial_.erase(it);
            return false;
        }
        p.bytes += data.size();
        p.pieces[index] = std::move(data);
        if (++p.received != count) return false;
        data.clear();
        data.reserve(p.bytes);
        for (auto& piece : p.pieces) data += *piece;
        partial_.erase(it);
        return true;
    }

    QuicPtr session_;
    std::size_t mtu_;
    std::uint16_t packet_id_ = 0;
    std::map<std::uint16_t, Partial> partial_;
};

// Salamander's mask is BLAKE2b with a 32-byte output, not a truncated
// 64-byte digest. EVP accepts a configurable digest size since OpenSSL 3.2.
std::string salamander(std::string_view data, const std::string& password, bool encode) {
    constexpr std::size_t salt_size = 8;
    if (!encode && data.size() <= salt_size) return {};
    const auto salt = encode ? crypto::random_bytes(salt_size) : std::string(data.substr(0, salt_size));
    if (!encode) data.remove_prefix(salt_size);
    std::size_t size = 32;
    OSSL_PARAM params[] = {OSSL_PARAM_construct_size_t(OSSL_DIGEST_PARAM_SIZE, &size), OSSL_PARAM_construct_end()};
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    if (!ctx || EVP_DigestInit_ex2(ctx.get(), EVP_blake2b512(), params) != 1 ||
        EVP_DigestUpdate(ctx.get(), password.data(), password.size()) != 1 ||
        EVP_DigestUpdate(ctx.get(), salt.data(), salt.size()) != 1 ||
        EVP_DigestFinal_ex(ctx.get(), digest, &len) != 1 || len != 32)
        fail("hysteria2: BLAKE2b-256 unavailable");
    std::string out;
    out.reserve(data.size() + salt_size);
    if (encode) out += salt;
    for (std::size_t i = 0; i < data.size(); ++i) out += static_cast<char>(data[i] ^ digest[i % len]);
    return out;
}

// Gecko splits QUIC long-header packets and wraps each piece in its own
// Salamander datagram. Short-header packets use bare Salamander framing.
class GeckoCodec final : public QuicPacketCodec {
public:
    static constexpr unsigned kMaxDatagram = 2048;

    GeckoCodec(std::string key, std::size_t min_size, std::size_t max_size)
        : key_(std::move(key)), min_(min_size), max_(max_size) {}

    std::vector<std::string> encode(std::string_view pkt) override {
        if (pkt.empty()) return {};
        if (!(pkt.front() & 0x80)) return {salamander(pkt, key_, true)};
        const std::size_t count = 2 + crypto::random_u64() % 7;
        const auto chunk = pkt.size() / count;
        const auto id = ++tx_id_;
        std::vector<std::string> result;
        result.reserve(count);
        for (std::size_t i = 0; i < count; ++i) {
            const auto data = pkt.substr(i * chunk, i + 1 == count ? pkt.size() - i * chunk : chunk);
            const auto size = 8 + kHead + data.size();  // Includes the Salamander salt.
            const auto lo = std::max(min_, size);
            const auto pad = lo > max_ ? 0 : lo - size + crypto::random_u64() % (max_ - lo + 1);
            std::string frame;
            frame += '\x80';
            frame += static_cast<char>(id);
            frame += static_cast<char>((i << 4) | count);
            put_be16(frame, static_cast<std::uint16_t>(pad));
            if (pad) frame += crypto::random_bytes(pad);
            frame += data;
            result.push_back(salamander(frame, key_, true));
        }
        return result;
    }

    std::string decode(std::string_view datagram, const net::Endpoint& from) override {
        if (datagram.size() > kMaxDatagram) return {};
        auto data = salamander(datagram, key_, false);
        if (data.empty() || !(data.front() & 0x80)) return data;
        if (data.size() < kHead) return {};
        const unsigned shape = static_cast<unsigned char>(data[2]);
        const unsigned index = shape >> 4, count = shape & 15;
        const std::size_t offset = kHead + be16(data.data() + 3);
        if (count < 2 || count > 8 || index >= count || offset > data.size()) return {};

        const auto now = net::Clock::now();
        std::erase_if(partials_, [now](const auto& item) { return item.second.expires <= now; });
        // The caller has already checked the source IP. Keep current and
        // previous port-hop mappings separate so wrapped IDs cannot mix.
        const auto key = std::make_pair(from.port, static_cast<unsigned char>(data[1]));
        auto it = partials_.find(key);
        if (it == partials_.end()) {
            const auto lower = partials_.lower_bound({from.port, 0});
            const auto upper = partials_.upper_bound({from.port, 255});
            if (std::distance(lower, upper) >= 8 || partials_.size() >= 64) return {};
            it = partials_.emplace(key, Partial{now + std::chrono::seconds(8), count, 0, {}}).first;
        }
        auto& p = it->second;
        if (p.count != count || p.parts[index]) return {};
        p.parts[index] = data.substr(offset);
        if (++p.received != count) return {};
        std::string pkt;
        for (unsigned i = 0; i < count; ++i) pkt += *p.parts[i];
        partials_.erase(it);
        return pkt;
    }

private:
    static constexpr std::size_t kHead = 5;
    struct Partial {
        Deadline expires;
        unsigned count, received;
        std::array<std::optional<std::string>, 8> parts;
    };

    std::string key_;
    std::size_t min_, max_;
    std::uint8_t tx_id_ = 0;
    std::map<std::pair<std::uint16_t, unsigned char>, Partial> partials_;
};

// mihomo interprets a bare number as Mbps and Hysteria-CC-RX as bytes/s.
std::uint64_t bandwidth(const std::string& text) {
    if (text.empty()) return 0;
    std::uint64_t value = 0;
    const auto r = std::from_chars(text.data(), text.data() + text.size(), value);
    if (r.ec != std::errc()) fail("hysteria2: invalid bandwidth");
    std::string_view unit(r.ptr, text.data() + text.size() - r.ptr);
    while (!unit.empty() && (unit.front() == ' ' || unit.front() == '\t')) unit.remove_prefix(1);
    if (unit.empty()) unit = "Mbps";
    std::uint64_t scale = 1;
    if (unit.size() == 4) {
        const auto prefix = std::string_view("KMGT").find(unit.front());
        if (prefix == std::string_view::npos) fail("hysteria2: invalid bandwidth prefix");
        for (std::size_t i = 0; i <= prefix; ++i) scale *= 1000;
        unit.remove_prefix(1);
    }
    if ((unit != "bps" && unit != "Bps") || value > std::numeric_limits<std::uint64_t>::max() / scale)
        fail("hysteria2: invalid bandwidth");
    return value * scale / (unit == "bps" ? 8 : 1);
}

std::string_view trim(std::string_view text) {
    constexpr auto spaces = " \t\r\n";
    const auto first = text.find_first_not_of(spaces);
    if (first == std::string_view::npos) return {};
    return text.substr(first, text.find_last_not_of(spaces) - first + 1);
}

std::pair<unsigned, unsigned> parse_range(std::string_view field, const char* key) {
    auto number = [key](std::string_view item) {
        item = trim(item);
        unsigned value;
        if (!item.empty()) {
            const auto end = item.data() + item.size();
            const auto r = std::from_chars(item.data(), end, value);
            if (r.ec == std::errc() && r.ptr == end) return value;
        }
        fail(std::string("hysteria2: invalid ") + key);
    };
    const auto dash = field.find('-');
    const auto first = number(field.substr(0, dash));
    const auto last = dash == std::string_view::npos ? first : number(field.substr(dash + 1));
    return std::minmax(first, last);
}

class Hysteria2 final : public Outbound {
public:
    explicit Hysteria2(const Opts& o)
        : opts_(o), password_(o.str("password")), down_(bandwidth(o.str("down"))), quic_(o) {
        for (const auto* key : {"password", "up", "down", "obfs", "obfs-password", "ports", "hop-interval", "sni"}) {
            if (o.has(key) && !o.node()[key].IsScalar()) fail(std::string("hysteria2: invalid ") + key);
        }
        if (password_.empty() || password_.size() > 8192 ||
            password_.find_first_of("\r\n\0", 0, 3) != std::string::npos)
            fail("hysteria2: invalid password");
        if (o.sub("realm-opts").boolean("enable")) {
            if (!o.str("ports").empty()) fail("hysteria2: realm and port hopping are mutually exclusive");
            realm_.emplace(o.sub("realm-opts"), o);
        }
        if (!o.str("ports").empty()) {
            quic_.hopping = std::make_shared<QuicPorts>(hy2::parse_ports(o.str("ports"), o.str("hop-interval")));
            port = quic_.hopping->ports.front();
        }
        timeout_ = quic_uint_option(o, "handshake-timeout");
        const auto mtu = quic_uint_option(o, "udp-mtu");
        if (mtu > 65535) fail("hysteria2: invalid UDP MTU");
        mtu_ = mtu ? mtu : 1197;
        // Start with BBR. Only authenticated peers can negotiate a Brutal rate.
        up_ = bandwidth(o.str("up"));
        quic_.congestion = "bbr";
        // sing-quic hysteria2 client defaults: 8 MiB stream and 20 MiB
        // connection windows (fixed unless configured), a 30 s idle timeout,
        // 10 s keep-alives and path MTU discovery on Linux.
        constexpr std::uint64_t kStreamWindow = 8388608, kConnWindow = kStreamWindow * 5 / 2;
        const auto window = [&](const char* key, std::uint64_t fallback) {
            const auto v = quic_uint_option(o, key);
            return v ? std::uint64_t(v) : fallback;
        };
        quic_.initial_rx_stream_window = window("initial-stream-receive-window", kStreamWindow);
        quic_.max_rx_stream_window = window("max-stream-receive-window", kStreamWindow);
        quic_.initial_rx_conn_window = window("initial-connection-receive-window", kConnWindow);
        quic_.max_rx_conn_window = window("max-connection-receive-window", kConnWindow);
        quic_.idle_timeout_ms = 30000;
        quic_.keep_alive_ms = 10000;
        quic_.path_mtu_discovery = true;
        const auto obfs = o.str("obfs");
        if (!obfs.empty()) {
            const auto key = o.str("obfs-password");
            if (key.empty()) fail("hysteria2: missing obfs-password");
            if (obfs == "salamander") {
                quic_.encode_packet = [key](std::string_view data) { return salamander(data, key, true); };
                quic_.decode_packet = [key](std::string_view data) { return salamander(data, key, false); };
            } else if (obfs == "gecko") {
                auto min = quic_uint_option(o, "obfs-min-packet-size");
                auto max = quic_uint_option(o, "obfs-max-packet-size");
                if (!min) min = 512;
                if (!max) max = 1200;
                if (min > max || max > GeckoCodec::kMaxDatagram)
                    fail("hysteria2: gecko: invalid packet size range");
                quic_.make_packet_codec = [key, min, max] { return std::make_unique<GeckoCodec>(key, min, max); };
            } else {
                fail("hysteria2: unsupported obfs mode");
            }
        }
    }
    std::string type_name() const override { return "Hysteria2"; }
    bool supports_udp() const override { return true; }
    StreamPtr dial(const std::string& host, std::uint16_t port, Deadline dl) override {
        // As sing-quic's client: TCP requests share one authenticated
        // connection, opened again only after it has failed.
        auto conn = shared_.get(dl, [&] {
            return std::make_shared<SharedQuic>(connect(dl).take_session(),
                                                std::chrono::milliseconds(quic_.keep_alive_ms));
        });
        return hy2::tcp_request(conn->open(dl), host, port, dl);
    }
    PacketConnPtr listen_packet(Deadline dl) override { return connect(dl).packets(mtu_); }

private:
    hy2::Connection connect(Deadline dl) const {
        if (timeout_) dl = std::min(dl, net::Clock::now() + std::chrono::seconds(timeout_));
        if (realm_)
            return {quic_connect(realm_->connect(opts_, dl), opts_, quic_, dl), password_, down_, dl, up_};
        return {quic_connect(opts_, quic_, dl), password_, down_, dl, up_};
    }
    Opts opts_;
    std::string password_;
    std::uint64_t down_, up_;
    std::size_t mtu_;
    unsigned timeout_;
    QuicOptions quic_;
    std::optional<hy2::Realm> realm_;
    mutable SharedQuicSlot shared_;
};

}  // namespace

QuicPorts hy2::parse_ports(std::string_view ports, std::string_view interval) {
    std::vector<std::pair<unsigned, unsigned>> ranges;
    for (;;) {
        if (ranges.size() == 28) fail("hysteria2: too many port ranges");
        const auto sep = ports.find_first_of(",/");
        auto [lo, hi] = parse_range(ports.substr(0, sep), "ports");
        if (!lo || hi > 65535) fail("hysteria2: port outside 1-65535");
        ranges.emplace_back(lo, hi);
        if (sep == std::string_view::npos) break;
        ports.remove_prefix(sep + 1);
    }
    // Do not allocate duplicate entries for repeated or overlapping ranges.
    QuicPorts result;
    std::sort(ranges.begin(), ranges.end());
    for (auto [lo, hi] : ranges) {
        if (!result.ports.empty()) lo = std::max(lo, result.ports.back() + 1u);
        for (auto p = lo; p <= hi; ++p) result.ports.push_back(static_cast<std::uint16_t>(p));
    }
    interval = trim(interval);
    if (!interval.empty()) {
        auto [lo, hi] = parse_range(interval, "hop-interval");
        lo = lo ? std::max(lo, 5u) : 30u;
        result.min_interval = std::chrono::seconds(lo);
        result.max_interval = std::chrono::seconds(std::max(hi, lo));
    }
    return result;
}

hy2::Connection::Connection(QuicPtr session, std::string_view password, std::uint64_t receive_bps, Deadline dl,
                           std::uint64_t send_bps)
    : session_(std::move(session)) {
    // HTTP/3 control stream, empty SETTINGS (no QPACK dynamic table).
    session_->write_uni(session_->open_uni(dl), std::string_view("\x00\x04\x00", 3), false, dl);
    auto auth = session_->open_bidi(dl, auth_request(password, receive_bps));
    if (read_varint(*auth, dl) != 1) fail("hysteria2: expected HTTP/3 HEADERS");
    const auto result = auth_response(read_string(*auth, kHeadersLimit, dl));
    udp_enabled_ = result.udp;
    if (result.receive_limit) send_bps = std::min(send_bps, result.receive_limit);
    session_->activate_hysteria2(result.automatic ? 0 : send_bps);
}

StreamPtr hy2::tcp_request(StreamPtr stream, const std::string& host, std::uint16_t port, Deadline dl) {
    std::string request;
    put_quic_varint(request, 0x401);
    put_string(request, destination(host, port));
    put_string(request, padding(64, 512));
    stream->write_all(request, dl);
    return std::make_unique<TcpStream>(std::move(stream));
}

StreamPtr hy2::Connection::dial(const std::string& host, std::uint16_t port, Deadline dl) {
    return tcp_request(session_->open_bidi(dl), host, port, dl);
}

PacketConnPtr hy2::Connection::packets(std::size_t mtu) {
    if (!udp_enabled_ || !session_->max_datagram_size()) fail("hysteria2: UDP disabled by server");
    return std::make_unique<Packets>(session_, mtu);
}

OutboundPtr make_hysteria2(const Opts& o, std::string&) { return std::make_unique<Hysteria2>(o); }

}  // namespace ms::proxy
