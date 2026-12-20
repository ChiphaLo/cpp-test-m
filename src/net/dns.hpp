// DNS resolution used by the GeoIP macro and the Clash vendor
// (utils/dns.go, utils/mihomo_dns.go).
//
// A query server may be:
//   * "1.1.1.1" / "1.1.1.1:53"          plain DNS (UDP, TCP on truncation)
//   * "https://dns.example/dns-query"     DNS over HTTPS (RFC 8484, GET)
//   * "mihomo://<base64 yaml>"            a mihomo config; this port reads its
//     `hosts:` and `dns:` (proxy-server-nameserver, nameserver,
//     direct-nameserver; udp/tcp/tls/https entries) sections, which covers the
//     common setups but not mihomo's full policy engine.
// With no servers the system resolver is used.
#pragma once

#include <string>
#include <vector>

#include "net/stream.hpp"

namespace ms::net {

struct IPStacks {
    std::vector<std::string> IPv4;
    std::vector<std::string> IPv6;
    std::size_t count() const { return IPv4.size() + IPv6.size(); }
};

// Raw DNS wire helpers (exposed for tests).
std::string dns_build_query(const std::string& domain, std::uint16_t qtype, std::uint16_t id);
// Appends A/AAAA answers to `out`; returns false on malformed messages.
// Sets `truncated` when the TC bit is set.
bool dns_parse_answers(const std::string& msg, std::uint16_t qtype, std::vector<std::string>& out, bool* truncated = nullptr);

// Reads the ECHConfigList (SvcParam "ech") of the HTTPS records (RFC 9460)
// in a response: from the ServiceMode record with the lowest priority that
// has one. Returns false on malformed messages; `out` stays empty when no
// record carries a config.
bool dns_parse_https_ech(const std::string& msg, std::string& out);
// Queries the system resolver for the HTTPS record of `domain` and returns
// its ECHConfigList, or an empty string when there is none.
std::string dns_lookup_ech(const std::string& domain);

std::vector<std::string> dns_lookup_plain(const std::string& domain, const std::string& server);
std::vector<std::string> dns_lookup_doh(const std::string& domain, const std::string& endpoint);

// mihomo:// token handling. `matched` tells whether `server` is such a token.
bool is_mihomo_dns_token(const std::string& server);
std::vector<std::string> dns_lookup_mihomo(const std::string& domain, const std::string& token, bool& ok);

// utils.DNSLookuper: union of the answers of every server (deduplicated).
std::vector<std::string> dns_lookup(const std::string& domain, const std::vector<std::string>& servers);

// utils.LookupIPv46, with the one-minute result cache.
// net.ParseIP(s) != nil
bool is_ip_literal(const std::string& s);

IPStacks lookup_ipv46(const std::string& domain, int retry, const std::vector<std::string>& servers);

}  // namespace ms::net
