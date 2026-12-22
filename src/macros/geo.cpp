// GEO macro: inbound / outbound IP geolocation (service/macros/geo).
#include <algorithm>
#include <cctype>
#include <cstring>
#include <mutex>
#include <unordered_map>

#include "core/json.hpp"
#include "core/log.hpp"
#include "engine/vm.hpp"
#include "macros/macro.hpp"
#include "net/dns.hpp"
#include "resources/embedded.hpp"

#ifdef MIAOSPEED_HAVE_MAXMINDDB
#include <maxminddb.h>
#endif

namespace ms::macros {
namespace geo {

namespace {

// ------------------------------------------------------------ GeoCache

class GeoCache {
public:
    GeoInfoPtr get(const std::string& ip) {
        std::lock_guard lk(mu_);
        auto it = m_.find(ip);
        if (it == m_.end()) return nullptr;
        if (net::Clock::now() > it->second.second) {
            m_.erase(it);
            return nullptr;
        }
        return it->second.first;
    }
    void set(const std::string& ip, GeoInfoPtr g) {
        std::lock_guard lk(mu_);
        m_[ip] = {std::move(g), net::Clock::now() + std::chrono::hours(6)};
    }

private:
    std::mutex mu_;
    std::unordered_map<std::string, std::pair<GeoInfoPtr, net::Clock::time_point>> m_;
};
GeoCache& cache() {
    static GeoCache c;
    return c;
}

// --------------------------------------------------------------- MMDB

#ifdef MIAOSPEED_HAVE_MAXMINDDB
struct Mmdb {
    std::vector<std::unique_ptr<MMDB_s>> dbs;
    ~Mmdb() {
        for (auto& d : dbs) MMDB_close(d.get());
    }
};
Mmdb& mmdbs() {
    static Mmdb m;
    return m;
}

void mmdb_string(MMDB_entry_s* e, std::string& out, const char* const* path) {
    MMDB_entry_data_s d;
    if (MMDB_aget_value(e, &d, path) == MMDB_SUCCESS && d.has_data && d.type == MMDB_DATA_TYPE_UTF8_STRING)
        out.assign(d.utf8_string, d.data_size);
}
template <class T>
void mmdb_number(MMDB_entry_s* e, T& out, const char* const* path) {
    MMDB_entry_data_s d;
    if (MMDB_aget_value(e, &d, path) != MMDB_SUCCESS || !d.has_data) return;
    switch (d.type) {
        case MMDB_DATA_TYPE_UINT16: out = static_cast<T>(d.uint16); break;
        case MMDB_DATA_TYPE_UINT32: out = static_cast<T>(d.uint32); break;
        case MMDB_DATA_TYPE_INT32: out = static_cast<T>(d.int32); break;
        case MMDB_DATA_TYPE_UINT64: out = static_cast<T>(d.uint64); break;
        case MMDB_DATA_TYPE_DOUBLE: out = static_cast<T>(d.double_value); break;
        case MMDB_DATA_TYPE_FLOAT: out = static_cast<T>(d.float_value); break;
        default: break;
    }
}
#endif

// RunMMDBCheck: with databases loaded this always yields a record (fields
// stay empty when the IP is not found), like upstream.
GeoInfoPtr run_mmdb_check(const std::string& ip) {
#ifdef MIAOSPEED_HAVE_MAXMINDDB
    auto& m = mmdbs();
    if (m.dbs.empty()) return nullptr;
    auto g = std::make_shared<GeoInfo>();
    g->IP = ip;
    if (!net::is_ip_literal(ip)) {
        log::error("Maxmind Database | Cannot parse ip address, ip={}", ip);
        return g;
    }
    std::string asnOrg;
    std::int64_t asn = 0;
    for (auto& db : m.dbs) {
        int gai = 0, err = 0;
        auto r = MMDB_lookup_string(db.get(), ip.c_str(), &gai, &err);
        if (gai != 0 || err != MMDB_SUCCESS) {
            log::error("Maxmind Database | Cannot query mmdb table, ip={} err={}", ip,
                       err != MMDB_SUCCESS ? MMDB_strerror(err) : "lookup failed");
            continue;
        }
        if (!r.found_entry) continue;
        static const char* pAsn[] = {"autonomous_system_number", nullptr};
        static const char* pAsnOrg[] = {"autonomous_system_organization", nullptr};
        static const char* pCountry[] = {"country", "names", "en", nullptr};
        static const char* pIso[] = {"country", "iso_code", nullptr};
        static const char* pCont[] = {"continent", "code", nullptr};
        static const char* pTz[] = {"location", "time_zone", nullptr};
        static const char* pLat[] = {"location", "latitude", nullptr};
        static const char* pLon[] = {"location", "longitude", nullptr};
        mmdb_number(&r.entry, asn, pAsn);
        mmdb_string(&r.entry, asnOrg, pAsnOrg);
        mmdb_string(&r.entry, g->Country, pCountry);
        mmdb_string(&r.entry, g->CountryCode, pIso);
        mmdb_string(&r.entry, g->ContinentCode, pCont);
        mmdb_string(&r.entry, g->TimeZone, pTz);
        mmdb_number(&r.entry, g->Lat, pLat);
        mmdb_number(&r.entry, g->Lon, pLon);
    }
    g->ASN = asn;
    g->ASNOrg = g->Org = g->ISP = asnOrg;
    return g;
#else
    (void)ip;
    return nullptr;
#endif
}

bool iequal(std::string_view a, std::string_view b) {
    return a.size() == b.size() &&
           std::equal(a.begin(), a.end(), b.begin(), [](char x, char y) { return std::tolower(x) == std::tolower(y); });
}

// ExecIpCheck
net::IPStacks exec_ip_check(const vendors::VendorPtr& p, const std::string& script, net::Network network) {
    net::IPStacks out;
    engine::Vm vm(p, network);
    vm.set_timeout(std::chrono::seconds(30));
    vm.run(std::string(resources::predefined_js) + std::string(resources::default_ip_js) + script);
    std::string caller = vm.has_function("ip_resolve") ? "ip_resolve" : "ip_resolve_default";
    auto ret = vm.call(caller);
    if (engine::throw_exec_task_err("IPResolve", ret.error)) return out;
    auto text = vm.stringify(ret.value);
    if (!text) return out;
    try {
        auto doc = json::parse(*text);
        if (!doc.is_array()) return out;
        for (const auto& item : doc.items) {
            if (!item.is_string()) {
                if (item.is_null()) continue;
                return out;  // jsoniter: type mismatch aborts the decode
            }
            if (!net::is_ip_literal(item.text)) continue;
            (item.text.find(':') == std::string::npos ? out.IPv4 : out.IPv6).push_back(item.text);
        }
    } catch (const std::exception&) {
    }
    return out;
}

// ExecGeoCheck
GeoInfoPtr exec_geo_check(const vendors::VendorPtr& p, const std::string& script, const std::string& ip,
                          net::Network network) {
    engine::Vm vm(p, network);
    vm.set_timeout(std::chrono::seconds(30));
    vm.run(std::string(resources::predefined_js) + (script.empty() ? std::string(resources::default_geoip_js) : script));
    auto ret = vm.call("handler", {engine::Arg::str(ip)});
    if (engine::throw_exec_task_err("GeoCheck", ret.error)) return nullptr;
    auto text = vm.stringify(ret.value);
    if (!text) return nullptr;
    auto g = parse_geo_info(*text);
    return g ? std::make_shared<GeoInfo>(*g) : nullptr;
}

net::IPStacks remote_lookup(const vendors::VendorPtr& p, const std::string& script, int retry) {
    net::IPStacks ret;
    for (int i = 0; i < retry && ret.count() == 0; ++i) ret = exec_ip_check(p, script, net::Network::Tcp);
    return ret;
}

}  // namespace

void load_maxmind(const std::string& path_list) {
    if (path_list.empty()) return;
#ifdef MIAOSPEED_HAVE_MAXMINDDB
    auto& m = mmdbs();
    std::size_t start = 0;
    while (true) {
        auto comma = path_list.find(',', start);
        std::string path = path_list.substr(start, comma == std::string::npos ? std::string::npos : comma - start);
        log::warn("Maxmind Database | Loading maxmind database, path={}", path);
        auto db = std::make_unique<MMDB_s>();
        int rc = MMDB_open(path.c_str(), MMDB_MODE_MMAP, db.get());
        if (rc != MMDB_SUCCESS)
            throw std::runtime_error("Maxmind Database | Cannot load maxmind database, err=" + std::string(MMDB_strerror(rc)));
        m.dbs.push_back(std::move(db));
        if (comma == std::string::npos) break;
        start = comma + 1;
    }
#else
    throw std::runtime_error("this build has no MaxMind support (libmaxminddb was not found)");
#endif
}

bool maxmind_loaded() {
#ifdef MIAOSPEED_HAVE_MAXMINDDB
    return !mmdbs().dbs.empty();
#else
    return false;
#endif
}

std::optional<GeoInfo> parse_geo_info(const std::string& text) {
    json::Value doc;
    try {
        doc = json::parse(text);
    } catch (const std::exception&) {
        return std::nullopt;
    }
    GeoInfo g;
    if (doc.is_null()) return g;
    if (!doc.is_object()) return std::nullopt;
    auto str = [](const json::Value& v, std::string& out) {
        if (v.is_null()) return true;
        if (!v.is_string()) return false;
        out = v.text;
        return true;
    };
    auto num = [](const json::Value& v, float& out) {
        if (v.is_null()) return true;
        if (!v.is_number()) return false;
        out = static_cast<float>(v.as_double());
        return true;
    };
    for (const auto& [k, v] : doc.members) {
        bool ok = true;
        if (iequal(k, "organization")) ok = str(v, g.Org);
        else if (iequal(k, "longitude")) ok = num(v, g.Lon);
        else if (iequal(k, "latitude")) ok = num(v, g.Lat);
        else if (iequal(k, "timezone")) ok = str(v, g.TimeZone);
        else if (iequal(k, "isp")) ok = str(v, g.ISP);
        else if (iequal(k, "asn")) {
            if (!v.is_null()) {
                if (!v.is_number()) return std::nullopt;
                try {
                    g.ASN = v.as_int64();
                } catch (const std::exception&) {
                    return std::nullopt;
                }
            }
        } else if (iequal(k, "asn_organization")) ok = str(v, g.ASNOrg);
        else if (iequal(k, "country")) ok = str(v, g.Country);
        else if (iequal(k, "ip")) ok = str(v, g.IP);
        else if (iequal(k, "continent_code")) ok = str(v, g.ContinentCode);
        else if (iequal(k, "country_code")) ok = str(v, g.CountryCode);
        else if (iequal(k, "stackType")) ok = str(v, g.StackType);
        if (!ok) return std::nullopt;
    }
    return g;
}

GeoInfoPtr run_geo_check(const vendors::VendorPtr& p, const std::string& script, const std::string& ip, int retry,
                         net::Network network) {
    if (auto r = cache().get(ip)) return r;
    GeoInfoPtr ret = run_mmdb_check(ip);
    if (!ret) {
        int tries = std::clamp(retry, 1, 3);
        for (int i = 0; i < tries && (!ret || ret->IP.empty()); ++i) ret = exec_geo_check(p, script, ip, network);
    }
    if (!ret) ret = std::make_shared<GeoInfo>();
    std::string proxyName = p ? p->proxy_info().Name : "NoProxy";
    if (!ret->IP.empty()) {
        cache().set(ret->IP, ret);
        log::logf("GetIP Resolver | Resolved IP={} proxy={} ASN={} ASOrg={}", ip, proxyName, ret->ASN, ret->ASNOrg);
    } else {
        log::warn("GeoIP Resolver | Fail to resolve IP={} proxy={}", ip, proxyName);
    }
    return ret;
}

void detecting_source(const vendors::VendorPtr& p, const std::string& script, int retry,
                      const std::vector<std::string>& dns_servers, MultiStacks& in, MultiStacks& out) {
    const auto info = p->proxy_info();
    out = MultiStacks{info.Name, std::make_shared<GeoInfo>(), std::vector<GeoInfoPtr>{}, std::vector<GeoInfoPtr>{}};
    auto outIps = remote_lookup(p, script, retry);
    for (const auto& ip : outIps.IPv6)
        if (auto g = run_geo_check(p, script, ip, retry, net::Network::Tcp6)) {
            out.IPv6Stack->push_back(g);
            out.MainStack = g;
        }
    for (const auto& ip : outIps.IPv4)
        if (auto g = run_geo_check(p, script, ip, retry, net::Network::Tcp)) {
            out.IPv4Stack->push_back(g);
            out.MainStack = g;
        }

    std::string inIP = info.Address;
    if (std::count(inIP.begin(), inIP.end(), ':') <= 1) inIP = inIP.substr(0, inIP.find(':'));
    const std::string domain = inIP;
    std::vector<std::string> v4, v6;
    if (!net::is_ip_literal(inIP)) {
        auto st = net::lookup_ipv46(inIP, retry, dns_servers);
        v4 = st.IPv4;
        v6 = st.IPv6;
    } else if (inIP.find(':') != std::string::npos) {
        v6 = {inIP};
    } else {
        v4 = {inIP};
    }
    in = MultiStacks{domain, std::make_shared<GeoInfo>(), std::vector<GeoInfoPtr>{}, std::vector<GeoInfoPtr>{}};
    vendors::VendorPtr pcopy = out.count() > 0 ? p : nullptr;
    for (const auto& ip : v4) in.IPv4Stack->push_back(run_geo_check(pcopy, script, ip, retry, net::Network::Tcp));
    for (const auto& ip : v6) in.IPv6Stack->push_back(run_geo_check(pcopy, script, ip, retry, net::Network::Tcp));
    if (in.count() > 0) in.MainStack = !in.IPv4Stack->empty() ? in.IPv4Stack->front() : in.IPv6Stack->front();
}

}  // namespace geo

void GeoMacro::run(const vendors::VendorPtr& proxy, const protocol::SlaveRequest& r) {
    std::string ipScript;
    if (r.Configs.Scripts)
        for (const auto& s : *r.Configs.Scripts)
            if (s.Type == "ip") {
                ipScript = s.Content;
                break;
            }
    geo::detecting_source(proxy, ipScript, 3, r.Configs.DNSServers.value_or(std::vector<std::string>{}), InStacks,
                          OutStacks);
}

}  // namespace ms::macros
