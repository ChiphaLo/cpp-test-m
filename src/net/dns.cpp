#include "net/dns.hpp"

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <resolv.h>
#include <openssl/rand.h>
#include <yaml-cpp/yaml.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <future>
#include <optional>
#include <map>
#include <mutex>
#include <set>

#include "core/challenge.hpp"
#include "core/config.hpp"
#include "core/log.hpp"
#include "net/http.hpp"
#include "net/tls.hpp"
#include "net/url.hpp"

namespace ms::net {

bool is_ip_literal(const std::string& s) {
    unsigned char b[16];
    return inet_pton(AF_INET, s.c_str(), b) == 1 || inet_pton(AF_INET6, s.c_str(), b) == 1;
}


namespace {

constexpr std::uint16_t kTypeA = 1;
constexpr std::uint16_t kTypeAAAA = 28;

std::string lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}
std::string trim(const std::string& s) {
    auto b = s.find_first_not_of(" \t\r\n");
    if (b == std::string::npos) return {};
    auto e = s.find_last_not_of(" \t\r\n");
    return s.substr(b, e - b + 1);
}

std::uint16_t random_id() {
    std::uint16_t id = 0;
    RAND_bytes(reinterpret_cast<unsigned char*>(&id), sizeof id);
    return id;
}

bool skip_name(const std::string& m, std::size_t& off) {
    for (int guard = 0; guard < 128; ++guard) {
        if (off >= m.size()) return false;
        const unsigned char l = static_cast<unsigned char>(m[off]);
        if (l == 0) {
            ++off;
            return true;
        }
        if ((l & 0xC0) == 0xC0) {
            if (off + 2 > m.size()) return false;
            off += 2;
            return true;
        }
        off += 1 + l;
    }
    return false;
}

std::uint16_t rd16(const std::string& m, std::size_t off) {
    return static_cast<std::uint16_t>((static_cast<unsigned char>(m[off]) << 8) | static_cast<unsigned char>(m[off + 1]));
}

std::string ip_text(const std::string& raw) {
    char buf[INET6_ADDRSTRLEN] = {};
    inet_ntop(raw.size() == 4 ? AF_INET : AF_INET6, raw.data(), buf, sizeof buf);
    return buf;
}

std::vector<std::string> system_lookup(const std::string& domain) {
    std::vector<std::string> out;
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    if (::getaddrinfo(domain.c_str(), nullptr, &hints, &res) != 0) return out;
    for (auto* p = res; p; p = p->ai_next) {
        char buf[INET6_ADDRSTRLEN] = {};
        if (p->ai_family == AF_INET)
            inet_ntop(AF_INET, &reinterpret_cast<sockaddr_in*>(p->ai_addr)->sin_addr, buf, sizeof buf);
        else if (p->ai_family == AF_INET6)
            inet_ntop(AF_INET6, &reinterpret_cast<sockaddr_in6*>(p->ai_addr)->sin6_addr, buf, sizeof buf);
        else
            continue;
        if (std::find(out.begin(), out.end(), buf) == out.end()) out.emplace_back(buf);
    }
    ::freeaddrinfo(res);
    return out;
}

// One exchange over a length-prefixed stream (DNS over TCP / TLS).
std::string exchange_stream(Stream& s, const std::string& q, Deadline dl) {
    std::string framed;
    framed.push_back(static_cast<char>(q.size() >> 8));
    framed.push_back(static_cast<char>(q.size() & 0xFF));
    framed += q;
    s.write_all(framed, dl);
    unsigned char lb[2];
    s.read_exact(lb, 2, dl);
    std::string resp((lb[0] << 8) | lb[1], '\0');
    s.read_exact(resp.data(), resp.size(), dl);
    return resp;
}

enum class Transport { Udp, Tcp, Tls };

std::vector<std::string> query_server(const std::string& domain, const std::string& host, std::uint16_t port,
                                      Transport tr, bool want_v6, const std::string& sni = {}) {
    std::vector<std::string> out;
    const std::uint16_t types[] = {kTypeA, kTypeAAAA};
    for (std::uint16_t qt : types) {
        if (qt == kTypeAAAA && !want_v6) continue;
        const Deadline dl = after_ms(3000);
        try {
            const std::string q = dns_build_query(domain, qt, random_id());
            std::string resp;
            bool truncated = false;
            if (tr == Transport::Udp) {
                const bool v6 = host.find(':') != std::string::npos;
                auto pc = udp_open(v6);
                pc->send_to(q.data(), q.size(), Endpoint{host, port}, dl);
                std::string buf(65535, '\0');
                for (;;) {
                    Endpoint from;
                    std::size_t n = pc->recv_from(buf.data(), buf.size(), from, dl);
                    if (n >= 2 && buf.compare(0, 2, q, 0, 2) == 0) {
                        resp = buf.substr(0, n);
                        break;
                    }
                }
                pc->close();
                std::vector<std::string> tmp;
                dns_parse_answers(resp, qt, tmp, &truncated);
                if (!truncated) {
                    out.insert(out.end(), tmp.begin(), tmp.end());
                    continue;
                }
            }
            StreamPtr s = tcp_connect(host, port, dl);
            if (tr == Transport::Tls) {
                TlsOptions o;
                o.sni = sni.empty() ? host : sni;
                o.profile = TlsProfile::Probe;
                s = tls_client(std::move(s), o, dl);
            }
            resp = exchange_stream(*s, q, dl);
            s->close();
            dns_parse_answers(resp, qt, out);
        } catch (const std::exception& e) {
            log::debug("DNS query failed | server={} | err={}", join_host_port(host, port), e.what());
        }
    }
    return out;
}

// ------------------------------------------------------- mihomo:// tokens --

struct MihomoDns {
    bool valid = false;
    bool ipv6 = false;
    std::map<std::string, std::vector<std::string>> hosts;
    std::vector<std::vector<std::string>> resolvers;  // proxy, main, direct
};

std::optional<std::string> decode_any_base64(const std::string& in) {
    std::string s = in;
    std::replace(s.begin(), s.end(), '-', '+');
    std::replace(s.begin(), s.end(), '_', '/');
    while (s.size() % 4) s.push_back('=');
    try {
        return core::base64_std_decode(s);
    } catch (...) {
        return std::nullopt;
    }
}

std::vector<std::string> yaml_list(const YAML::Node& n) {
    std::vector<std::string> out;
    if (!n) return out;
    if (n.IsScalar()) out.push_back(n.as<std::string>());
    if (n.IsSequence())
        for (const auto& i : n)
            if (i.IsScalar()) out.push_back(i.as<std::string>());
    return out;
}

MihomoDns parse_mihomo(const std::string& yaml_text) {
    MihomoDns d;
    try {
        YAML::Node root = YAML::Load(yaml_text);
        if (!root.IsMap()) return d;
        YAML::Node dns = root["dns"];
        if (dns && dns["ipv6"] && dns["ipv6"].IsScalar()) d.ipv6 = dns["ipv6"].as<bool>();
        if (root["hosts"] && root["hosts"].IsMap())
            for (const auto& kv : root["hosts"]) d.hosts[lower(kv.first.as<std::string>())] = yaml_list(kv.second);
        if (dns && dns.IsMap()) {
            d.resolvers.push_back(yaml_list(dns["proxy-server-nameserver"]));
            d.resolvers.push_back(yaml_list(dns["nameserver"]));
            d.resolvers.push_back(yaml_list(dns["direct-nameserver"]));
        }
        d.valid = true;
    } catch (...) {
        d.valid = false;
    }
    return d;
}

std::vector<std::string> hosts_lookup(const MihomoDns& d, const std::string& domain) {
    const std::string dom = lower(domain);
    auto filter = [&](const std::vector<std::string>& in) {
        std::vector<std::string> out;
        for (const auto& ip : in) {
            if (!is_ip_literal(ip)) continue;
            if (!d.ipv6 && ip.find(':') != std::string::npos) continue;
            out.push_back(ip);
        }
        return out;
    };
    if (auto it = d.hosts.find(dom); it != d.hosts.end()) return filter(it->second);
    for (const auto& [pat, ips] : d.hosts) {
        if (pat.rfind("+.", 0) == 0) {
            const std::string base = pat.substr(2);
            if (dom == base || (dom.size() > base.size() && dom.compare(dom.size() - base.size() - 1, std::string::npos, "." + base) == 0))
                if (auto r = filter(ips); !r.empty()) return r;
        } else if (pat.rfind("*.", 0) == 0) {
            const std::string base = pat.substr(1);
            if (dom.size() > base.size() && dom.compare(dom.size() - base.size(), std::string::npos, base) == 0 &&
                dom.substr(0, dom.size() - base.size()).find('.') == std::string::npos)
                if (auto r = filter(ips); !r.empty()) return r;
        }
    }
    return {};
}

std::vector<std::string> mihomo_nameserver_lookup(const std::string& domain, std::string ns, bool v6) {
    ns = trim(ns);
    if (auto h = ns.find('#'); h != std::string::npos) ns = ns.substr(0, h);
    const std::string l = lower(ns);
    if (l.rfind("https://", 0) == 0 || l.rfind("http://", 0) == 0) {
        auto r = dns_lookup_doh(domain, ns);
        if (!v6) r.erase(std::remove_if(r.begin(), r.end(), [](const std::string& s) { return s.find(':') != std::string::npos; }), r.end());
        return r;
    }
    Transport tr = Transport::Udp;
    std::uint16_t def_port = 53;
    std::string addr = ns;
    if (l.rfind("udp://", 0) == 0) addr = ns.substr(6);
    else if (l.rfind("tcp://", 0) == 0) {
        tr = Transport::Tcp;
        addr = ns.substr(6);
    } else if (l.rfind("tls://", 0) == 0) {
        tr = Transport::Tls;
        def_port = 853;
        addr = ns.substr(6);
    } else if (l.find("://") != std::string::npos) {
        return {};  // quic://, dhcp://, system://, rcode:// ... not supported
    }
    std::string host, port_s;
    std::uint16_t port = def_port;
    if (split_host_port(addr, host, port_s)) {
        try {
            port = static_cast<std::uint16_t>(std::stoi(port_s));
        } catch (...) {
            return {};
        }
    } else {
        host = addr;
        if (host.size() > 2 && host.front() == '[' && host.back() == ']') host = host.substr(1, host.size() - 2);
    }
    std::string sni;
    if (!is_ip_literal(host)) {
        sni = host;
        auto ips = system_lookup(host);
        if (ips.empty()) return {};
        host = ips.front();
    }
    return query_server(domain, host, port, tr, v6, sni);
}

std::mutex g_cache_mu;
struct CacheEntry {
    IPStacks value;
    std::chrono::steady_clock::time_point expires;
};
std::map<std::string, CacheEntry> g_cache;

}  // namespace

std::string dns_build_query(const std::string& domain, std::uint16_t qtype, std::uint16_t id) {
    std::string m;
    m.push_back(static_cast<char>(id >> 8));
    m.push_back(static_cast<char>(id & 0xFF));
    m += std::string("\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00", 10);  // RD, QDCOUNT=1
    std::string d = domain;
    if (!d.empty() && d.back() == '.') d.pop_back();
    std::size_t start = 0;
    while (start <= d.size() && !d.empty()) {
        std::size_t dot = d.find('.', start);
        if (dot == std::string::npos) dot = d.size();
        std::string label = d.substr(start, std::min<std::size_t>(dot - start, 63));
        m.push_back(static_cast<char>(label.size()));
        m += label;
        start = dot + 1;
        if (dot == d.size()) break;
    }
    m.push_back(0);
    m.push_back(static_cast<char>(qtype >> 8));
    m.push_back(static_cast<char>(qtype & 0xFF));
    m.push_back(0);
    m.push_back(1);  // IN
    return m;
}

bool dns_parse_answers(const std::string& msg, std::uint16_t qtype, std::vector<std::string>& out, bool* truncated) {
    if (msg.size() < 12) return false;
    if (truncated) *truncated = (static_cast<unsigned char>(msg[2]) & 0x02) != 0;
    const std::uint16_t qd = rd16(msg, 4), an = rd16(msg, 6);
    std::size_t off = 12;
    for (std::uint16_t i = 0; i < qd; ++i) {
        if (!skip_name(msg, off) || off + 4 > msg.size()) return false;
        off += 4;
    }
    for (std::uint16_t i = 0; i < an; ++i) {
        if (!skip_name(msg, off) || off + 10 > msg.size()) return false;
        const std::uint16_t type = rd16(msg, off), cls = rd16(msg, off + 2), len = rd16(msg, off + 8);
        off += 10;
        if (off + len > msg.size()) return false;
        if (cls == 1 && type == qtype && ((type == kTypeA && len == 4) || (type == kTypeAAAA && len == 16)))
            out.push_back(ip_text(msg.substr(off, len)));
        off += len;
    }
    return true;
}

bool dns_parse_https_ech(const std::string& msg, std::string& out) {
    out.clear();
    if (msg.size() < 12) return false;
    const std::uint16_t qd = rd16(msg, 4), an = rd16(msg, 6);
    std::size_t off = 12;
    for (std::uint16_t i = 0; i < qd; ++i) {
        if (!skip_name(msg, off) || off + 4 > msg.size()) return false;
        off += 4;
    }
    unsigned best = 0x10000;
    for (std::uint16_t i = 0; i < an; ++i) {
        if (!skip_name(msg, off) || off + 10 > msg.size()) return false;
        const std::uint16_t type = rd16(msg, off), cls = rd16(msg, off + 2), len = rd16(msg, off + 8);
        off += 10;
        if (off + len > msg.size()) return false;
        const std::size_t end = off + len;
        if (cls == 1 && type == 65 && len >= 3) {
            std::size_t p = off;
            const std::uint16_t priority = rd16(msg, p);
            p += 2;
            // TargetName is never compressed in RDATA.
            for (int guard = 0;; ++guard) {
                if (p >= end || guard > 127) return false;
                const unsigned l = static_cast<unsigned char>(msg[p]);
                if (l & 0xC0) return false;
                p += 1 + l;
                if (l == 0) break;
            }
            while (priority != 0 && p < end) {
                if (p + 4 > end) return false;
                const std::uint16_t key = rd16(msg, p), vlen = rd16(msg, p + 2);
                p += 4;
                if (p + vlen > end) return false;
                if (key == 5 && priority < best) {
                    best = priority;
                    out = msg.substr(p, vlen);
                }
                p += vlen;
            }
        }
        off = end;
    }
    return true;
}

std::string dns_lookup_ech(const std::string& domain) {
    unsigned char buf[8192];
    const int n = res_query(domain.c_str(), 1, 65, buf, sizeof buf);
    if (n <= 0) return {};
    std::string out;
    if (!dns_parse_https_ech(std::string(reinterpret_cast<char*>(buf), static_cast<std::size_t>(n)), out)) return {};
    return out;
}

std::vector<std::string> dns_lookup_plain(const std::string& domain, const std::string& server) {
    std::string host, port_s;
    std::uint16_t port = 53;
    if (split_host_port(server, host, port_s)) {
        try {
            port = static_cast<std::uint16_t>(std::stoi(port_s));
        } catch (...) {
            return {};
        }
    } else {
        host = server;
    }
    if (!is_ip_literal(host)) {
        auto ips = system_lookup(host);
        if (ips.empty()) return {};
        host = ips.front();
    }
    return query_server(domain, host, port, Transport::Udp, true);
}

std::vector<std::string> dns_lookup_doh(const std::string& domain, const std::string& endpoint_text) {
    auto u = Url::parse(trim(endpoint_text));
    if (!u) return {};
    u->scheme = lower(u->scheme);
    if ((u->scheme != "https" && u->scheme != "http") || u->host.empty()) {
        log::debug("Invalid DoH endpoint | server=\"{}\"", endpoint_text);
        return {};
    }
    if (u->path.empty() || u->path == "/") u->path = "/dns-query";
    if (u->path.size() > 1 && u->path.back() == '/') u->path.pop_back();
    u->fragment.clear();

    auto one = [&](std::uint16_t qt) {
        std::vector<std::string> out;
        try {
            std::string q = dns_build_query(domain, qt, 0);
            std::string b64 = core::base64_url(q);
            while (!b64.empty() && b64.back() == '=') b64.pop_back();
            Url target = *u;
            target.query = (u->query.empty() ? "" : u->query + "&") + "dns=" + b64;
            HttpRequest req;
            req.url = target.to_string();
            req.headers.emplace_back("Accept", "application/dns-message");
            HttpResponse resp = http_request(system_dialer(), req, after_ms(5000));
            if (resp.status_code != 200) {
                log::debug("DNS over HTTPS bad status | type={} | status={}", qt, resp.status_code);
                return out;
            }
            dns_parse_answers(resp.body, qt, out);
        } catch (const std::exception& e) {
            log::debug("DNS over HTTPS query error | type={} | err={}", qt, e.what());
        }
        return out;
    };
    auto fa = std::async(std::launch::async, one, kTypeA);
    auto fb = std::async(std::launch::async, one, kTypeAAAA);
    auto a = fa.get();
    auto b = fb.get();
    a.insert(a.end(), b.begin(), b.end());
    return a;
}

bool is_mihomo_dns_token(const std::string& server) {
    const std::string s = trim(server);
    return s.size() > 9 && lower(s.substr(0, 9)) == "mihomo://" && !trim(s.substr(9)).empty();
}

std::vector<std::string> dns_lookup_mihomo(const std::string& domain, const std::string& token, bool& ok) {
    ok = false;
    if (!is_mihomo_dns_token(token)) return {};
    auto raw = decode_any_base64(trim(trim(token).substr(9)));
    if (!raw || raw->empty()) return {};
    MihomoDns d = parse_mihomo(*raw);
    ok = true;
    if (d.valid) {
        if (auto h = hosts_lookup(d, domain); !h.empty()) return h;
        for (const auto& list : d.resolvers) {
            std::vector<std::string> got;
            for (const auto& ns : list) {
                auto r = mihomo_nameserver_lookup(domain, ns, d.ipv6);
                got.insert(got.end(), r.begin(), r.end());
                if (!got.empty()) break;
            }
            if (!got.empty()) return got;
        }
    }
    return system_lookup(domain);  // like upstream's system fallback
}

std::vector<std::string> dns_lookup(const std::string& domain, const std::vector<std::string>& servers) {
    if (servers.empty()) return system_lookup(domain);
    std::vector<std::string> out;
    std::set<std::string> seen;
    auto add = [&](const std::vector<std::string>& ips) {
        for (const auto& ip : ips)
            if (seen.insert(ip).second) out.push_back(ip);
    };
    for (const auto& raw : servers) {
        const std::string server = trim(raw);
        if (server.empty()) continue;
        if (is_mihomo_dns_token(server)) {
            bool ok = false;
            add(dns_lookup_mihomo(domain, server, ok));
            continue;
        }
        const std::string l = lower(server);
        if (l.rfind("https://", 0) == 0 || l.rfind("http://", 0) == 0) add(dns_lookup_doh(domain, server));
        else add(dns_lookup_plain(domain, server));
    }
    return out;
}

IPStacks lookup_ipv46(const std::string& domain, int retry, const std::vector<std::string>& servers) {
    std::string token = domain + "|[";
    for (std::size_t i = 0; i < servers.size(); ++i) token += (i ? " " : "") + servers[i];
    token += "]";
    {
        std::lock_guard<std::mutex> lk(g_cache_mu);
        auto it = g_cache.find(token);
        if (it != g_cache.end()) {
            if (it->second.expires > std::chrono::steady_clock::now()) return it->second.value;
            g_cache.erase(it);
        }
    }
    std::vector<std::string> ips;
    for (int i = 0; i < retry && ips.empty(); ++i) ips = dns_lookup(domain, servers);
    IPStacks st;
    for (const auto& ip : ips) (ip.find(':') == std::string::npos ? st.IPv4 : st.IPv6).push_back(ip);
    if (st.count() > 0) {
        std::lock_guard<std::mutex> lk(g_cache_mu);
        const auto now = std::chrono::steady_clock::now();
        // Drop expired entries too: a long-running server sees an
        // unbounded set of names, most of them never asked for again.
        std::erase_if(g_cache, [&](const auto& kv) { return kv.second.expires <= now; });
        g_cache[token] = {st, now + std::chrono::minutes(1)};
    } else {
        log::warn("DNS Resolver | fail to resolve domain={}", domain);
    }
    return st;
}

}  // namespace ms::net
