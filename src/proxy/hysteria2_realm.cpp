// Hysteria 2 Realm client: discover endpoints, ask the controller for the
// peer, and punch using the same UDP socket subsequently handed to QUIC.
#include "proxy/hysteria2_realm.hpp"

#include <arpa/inet.h>
#include <openssl/crypto.h>

#include <algorithm>
#include <charconv>
#include <map>
#include <set>

#include "core/json.hpp"
#include "macros/macro.hpp"
#include "net/http.hpp"
#include "proxy/crypto.hpp"

namespace ms::proxy::hy2 {
namespace {

using namespace std::chrono_literals;
using net::Endpoint;
namespace stun = ms::macros::stun;

constexpr std::size_t kMaxCandidates = 64;
constexpr std::size_t kMaxPadding = 1024;
constexpr std::string_view kPunchMagic("HYRLMv1\0", 8);

struct Metadata {
    std::string nonce, key;
};

std::uint16_t port_number(std::string_view s) {
    unsigned n = 0;
    const auto r = std::from_chars(s.data(), s.data() + s.size(), n);
    if (r.ec != std::errc{} || r.ptr != s.data() + s.size() || n == 0 || n > 65535) return 0;
    return static_cast<std::uint16_t>(n);
}

std::optional<Endpoint> parse_endpoint(const std::string& s) {
    std::string host, port;
    if (!net::split_host_port(s, host, port)) return std::nullopt;
    in6_addr raw{};
    char ip[INET6_ADDRSTRLEN] = {};
    if (inet_pton(AF_INET, host.c_str(), &raw) == 1) {
        inet_ntop(AF_INET, &raw, ip, sizeof ip);
    } else if (inet_pton(AF_INET6, host.c_str(), &raw) == 1) {
        if (IN6_IS_ADDR_V4MAPPED(&raw)) inet_ntop(AF_INET, &raw.s6_addr[12], ip, sizeof ip);
        else inet_ntop(AF_INET6, &raw, ip, sizeof ip);
    } else {
        return std::nullopt;
    }
    if (host.find('\0') != std::string::npos) return std::nullopt;
    const auto p = port_number(port);
    if (!p || !*ip || std::string_view(ip) == "::" || std::string_view(ip) == "0.0.0.0") return std::nullopt;
    return Endpoint{ip, p};
}

bool ipv6(const Endpoint& e) { return e.host.find(':') != std::string::npos; }

bool same(const Endpoint& a, const Endpoint& b) { return a.host == b.host && a.port == b.port; }

void unique_append(std::vector<Endpoint>& to, const Endpoint& e) {
    if (to.size() < kMaxCandidates && std::none_of(to.begin(), to.end(), [&](const auto& item) { return same(item, e); }))
        to.push_back(e);
}

std::string path_segment(const std::string& s) {
    constexpr auto digits = "0123456789ABCDEF";
    std::string result;
    for (unsigned char c : s) {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
            c == '-' || c == '_' || c == '.' || c == '~') {
            result += static_cast<char>(c);
        } else {
            result += '%';
            result += digits[c >> 4];
            result += digits[c & 15];
        }
    }
    return result;
}

struct StunRequest {
    Endpoint dest;
    std::string txid;
    bool pending = true;
};

struct Socket {
    bool v6;
    PacketConnPtr conn;
    std::vector<StunRequest> requests;
    std::vector<Endpoint> advertised;
};

std::vector<Socket> open_sockets(const Opts& outbound, const std::vector<std::string>& servers, Deadline dl) {
    auto dial_opts = dial_options(outbound);
    const auto preference = lower(outbound.str("ip-version"));
    // mihomo's Realm options use both families unless one is selected.
    std::vector<Socket> sockets;
    for (const bool v6 : {false, true}) {
        if ((v6 && preference == "ipv4") || (!v6 && preference == "ipv6")) continue;
        try { sockets.push_back({v6, net::udp_open(v6, dial_opts), {}, {}}); }
        catch (const NetError&) { /* May be no usable interface for this family. */ }
    }
    if (sockets.empty()) fail("realm: no usable UDP socket");
    std::vector<Endpoint> stun;
    for (const auto& server : servers) {
        if (stun.size() >= kMaxCandidates) break;
        std::string host, port;
        if (!net::split_host_port(server, host, port)) {
            host = server;
            if (host.size() > 2 && host.front() == '[' && host.back() == ']') host = host.substr(1, host.size() - 2);
            port = "3478";
        }
        const auto p = port_number(port);
        if (!p) fail("realm: invalid STUN server port");
        auto network = sockets.size() == 2 ? net::Network::Tcp : sockets[0].v6 ? net::Network::Tcp6 : net::Network::Tcp4;
        for (const auto& ip : net::resolve_system(host, network, dl)) {
            if (auto e = parse_endpoint(net::join_host_port(ip, p))) unique_append(stun, *e);
        }
    }
    for (auto& s : sockets)
        for (const auto& e : stun)
            if (ipv6(e) == s.v6) s.requests.push_back({e, crypto::random_bytes(12)});
    return sockets;
}

std::vector<Endpoint> discover(std::vector<Socket>& sockets, Deadline dl) {
    char data[65536];
    for (auto interval : {500ms, 2000ms, 4000ms}) {
        if (net::Clock::now() >= dl) break;
        const auto until = std::min(dl, net::after(interval));
        for (auto& s : sockets) {
            for (const auto& r : s.requests) {
                if (!r.pending) continue;
                const auto req = stun::build_binding_request(r.txid);
                try { s.conn->send_to(req.data(), req.size(), r.dest, until); }
                catch (const NetError&) { /* Try the other servers / next round. */ }
            }
        }
        while (net::Clock::now() < until) {
            bool pending = false;
            for (auto& s : sockets) {
                if (std::none_of(s.requests.begin(), s.requests.end(), [](const auto& r) { return r.pending; })) continue;
                pending = true;
                try {
                    Endpoint from;
                    const auto n = s.conn->recv_from(data, sizeof data, from, std::min(until, net::after(25ms)));
                    const auto msg = stun::decode(std::string(data, n));
                    if (!msg || msg->type != 0x0101) continue;  // Binding Success Response
                    const auto request = std::find_if(s.requests.begin(), s.requests.end(), [&](const auto& r) {
                        return r.pending && r.txid == msg->txid && same(from, r.dest);
                    });
                    if (request == s.requests.end()) continue;
                    if (const auto text = stun::xor_mapped_address(*msg)) {
                        if (auto e = parse_endpoint(*text); e && ipv6(*e) == s.v6) unique_append(s.advertised, *e);
                    }
                    request->pending = false;
                } catch (const NetError& e) {
                    if (!e.timeout()) {
                        for (auto& r : s.requests) r.pending = false;
                    }
                }
            }
            if (!pending) break;
        }
    }
    std::vector<Endpoint> result;
    for (const auto& s : sockets)
        for (const auto& e : s.advertised) unique_append(result, e);
    if (result.empty()) fail("realm: STUN discovery returned no mapped endpoints");
    return result;
}

void randomize_punch(std::string& body, const std::string& key, std::string_view salt) {
    const auto mask = crypto::sha256(key + std::string(salt));
    if (mask.size() != 32) fail("realm: SHA-256 failed");
    for (std::size_t i = 0; i < body.size(); ++i) body[i] ^= mask[i % mask.size()];
}

void send_punch(Socket& s, const Endpoint& dest, char type, const Metadata& meta, Deadline dl) {
    auto salt = crypto::random_bytes(8);
    std::string body(kPunchMagic);
    body += type;
    body += meta.nonce;
    const auto n = crypto::random_u64() % (kMaxPadding + 1);
    if (n) body += crypto::random_bytes(n);
    randomize_punch(body, meta.key, salt);
    salt += body;
    try { s.conn->send_to(salt.data(), salt.size(), dest, dl); }
    catch (const NetError&) { /* Other candidates may still work. */ }
}

char punch_type(std::string_view data, const Metadata& meta) {
    constexpr std::size_t kHead = 8 + kPunchMagic.size() + 1 + 16;
    if (data.size() < kHead || data.size() > kHead + kMaxPadding) return 0;
    auto body = std::string(data.substr(8));
    randomize_punch(body, meta.key, data.substr(0, 8));
    const auto type = body[kPunchMagic.size()];
    if ((type != 1 && type != 2) || !body.starts_with(kPunchMagic) ||
        CRYPTO_memcmp(body.data() + kPunchMagic.size() + 1, meta.nonce.data(), 16) != 0)
        return 0;
    return type;
}

void expand_candidates(std::vector<Endpoint>& candidates) {
    std::map<std::string, std::set<unsigned>> groups;
    for (const auto& e : candidates)
        if (!ipv6(e)) groups[e.host].insert(e.port);
    for (const auto& [ip, ports] : groups) {
        if (ports.size() < 2) continue;
        bool predictable = true;
        auto prev = *ports.begin();
        for (const auto p : ports) {
            if (p - prev > 4) predictable = false;
            prev = p;
        }
        if (!predictable) continue;
        unsigned added = 0;
        for (unsigned p = *ports.begin(); p <= std::min(65535u, prev + 4) && added < 32; ++p) {
            if (ports.contains(p)) continue;
            unique_append(candidates, Endpoint{ip, static_cast<std::uint16_t>(p)});
            ++added;
        }
    }
}

UdpTarget punch(std::vector<Socket>& sockets, std::vector<Endpoint> peers, const Metadata& meta, Deadline dl) {
    expand_candidates(peers);
    std::erase_if(sockets, [&](const auto& s) {
        return s.advertised.empty() || std::none_of(peers.begin(), peers.end(), [&](const auto& p) {
            return ipv6(p) == s.v6;
        });
    });
    if (sockets.empty()) fail("realm: controller returned no compatible peer addresses");
    const auto until = std::min(dl, net::after(10s));
    char data[65536];
    while (net::Clock::now() < until) {
        const auto next = std::min(until, net::after(100ms));
        for (auto& s : sockets)
            for (const auto& peer : peers)
                if (ipv6(peer) == s.v6) send_punch(s, peer, 1, meta, next);
        while (net::Clock::now() < next) {
            for (auto& s : sockets) {
                try {
                    Endpoint from;
                    const auto n = s.conn->recv_from(data, sizeof data, from, std::min(next, net::after(20ms)));
                    if (const auto type = punch_type({data, n}, meta)) {
                        if (type == 1) send_punch(s, from, 2, meta, next);
                        return {std::move(s.conn), std::move(from)};
                    }
                } catch (const NetError& e) {
                    if (!e.timeout() && sockets.size() == 1) throw;
                }
            }
        }
    }
    throw NetError(NetError::Kind::Timeout, "realm: punch timed out");
}

}  // namespace

Realm::Realm(const Opts& o) : token_(o.str("token")), stun_servers_(o.list("stun-servers")) {
    const auto url = net::Url::parse(o.str("server-url"));
    if (!url || (url->scheme != "http" && url->scheme != "https") || !url->port_or_default() ||
        !url->userinfo.empty() || !url->query.empty() || !url->fragment.empty() ||
        o.str("server-url").find_first_of(" \t\r\n\0", 0, 5) != std::string::npos)
        fail("realm: expected an HTTP or HTTPS server-url without credentials, query or fragment");
    controller_ = *url;
    const auto id = o.str("realm-id");
    if (id.empty() || id.size() > 256) fail("realm: invalid realm-id");
    if (stun_servers_.empty() || stun_servers_.size() > kMaxCandidates) fail("realm: expected 1 to 64 STUN servers");
    if (token_.find_first_of("\r\n\0", 0, 3) != std::string::npos) fail("realm: invalid token");
    while (!controller_.path.empty() && controller_.path.back() == '/') controller_.path.pop_back();
    controller_.path += "/v1/" + path_segment(id) + "/connect";
    tls_ = parse_tls(o, controller_.host, "sni");
    if (!o.str("name-cert-verify").empty()) fail("realm: name-cert-verify is not supported");
    if (!tls_.alpn.empty() && std::find(tls_.alpn.begin(), tls_.alpn.end(), "http/1.1") == tls_.alpn.end())
        fail("realm: controller ALPN must allow http/1.1");
    tls_.alpn = {"http/1.1"};
    if (o.str("certificate").empty() != o.str("private-key").empty() ||
        (!o.str("certificate").empty() && (tls_.certificate.empty() || tls_.private_key.empty())))
        fail("realm: both readable certificate and private-key are required");
}

UdpTarget Realm::connect(const Opts& outbound, Deadline dl) const {
    auto sockets = open_sockets(outbound, stun_servers_, dl);
    const auto addresses = discover(sockets, dl);
    json::Writer w;
    w.begin_object().key("addresses").begin_array();
    for (const auto& e : addresses) w.string(net::join_host_port(e.host, e.port));
    w.end_array().key("nonce").string(crypto::hex(crypto::random_bytes(16)))
        .key("obfs").string(crypto::hex(crypto::random_bytes(32))).end_object();
    auto stream = dial_server(controller_.host, controller_.port_or_default(), dl, outbound);
    if (controller_.scheme == "https") stream = tls_handshake(std::move(stream), tls_, dl);
    net::HttpConnection control(std::move(stream));
    net::HeaderList headers = {{"Content-Type", "application/json"}, {"Connection", "close"}};
    if (!token_.empty()) headers.emplace_back("Authorization", "Bearer " + token_);
    control.write_request("POST", controller_, headers, w.str(), dl);
    net::HttpResponse resp;
    if (!control.read_head(resp, dl)) fail("realm: controller did not respond");
    if (resp.status_code < 200 || resp.status_code > 299)
        fail("realm: controller returned HTTP " + std::to_string(resp.status_code));
    const auto doc = json::parse(control.read_body_all(dl, 65536));
    const auto* nonce = doc.field("nonce");
    const auto* obfs = doc.field("obfs");
    const auto* peers = doc.field("addresses");
    Metadata metadata;
    if (!nonce || !nonce->is_string() || nonce->text.size() != 32 || !crypto::unhex(nonce->text, metadata.nonce) ||
        !obfs || !obfs->is_string() || obfs->text.size() != 64 || !crypto::unhex(obfs->text, metadata.key) ||
        !peers || !peers->is_array() || peers->items.size() > kMaxCandidates)
        fail("realm: invalid controller response");
    std::vector<Endpoint> candidates;
    for (const auto& item : peers->items) {
        if (!item.is_string()) fail("realm: invalid peer address");
        if (auto e = parse_endpoint(item.text)) unique_append(candidates, *e);
    }
    return punch(sockets, std::move(candidates), metadata, dl);
}

}  // namespace ms::proxy::hy2
