#include "core/config.hpp"

#include <algorithm>
#include <set>

#include "net/url.hpp"

namespace ms::core {

GlobalConfig& gcfg() {
    static GlobalConfig cfg;
    return cfg;
}

bool GlobalConfig::in_whitelist(const std::string& invoker) const {
    if (WhiteList.empty()) return true;
    return std::find(WhiteList.begin(), WhiteList.end(), invoker) != WhiteList.end();
}

std::string normalize_ws_path(const std::string& path) {
    std::string p = path;
    if (!p.empty() && p.front() == '/') p.erase(0, 1);
    return "/" + p;
}

std::vector<std::string> split_trim(const std::string& raw, char sep) {
    std::vector<std::string> out;
    std::size_t start = 0;
    for (;;) {
        auto pos = raw.find(sep, start);
        std::string part = raw.substr(start, pos == std::string::npos ? std::string::npos : pos - start);
        auto b = part.find_first_not_of(" \t\r\n");
        auto e = part.find_last_not_of(" \t\r\n");
        if (b != std::string::npos) out.push_back(part.substr(b, e - b + 1));
        if (pos == std::string::npos) break;
        start = pos + 1;
    }
    return out;
}

ConnectEndpoints parse_connect_endpoints(const std::vector<std::string>& raw) {
    ConnectEndpoints r;
    std::set<std::string> seen;
    for (const auto& item : raw) {
        auto parts = split_trim(item, '\x01');  // trim only
        if (parts.empty()) continue;
        const std::string& trimmed = parts.front();
        auto u = net::Url::parse(trimmed);
        if (!u) {
            r.rejected.push_back(trimmed + ": invalid url");
            continue;
        }
        if (u->scheme != "ws" && u->scheme != "wss") {
            r.rejected.push_back(trimmed + ": scheme must be ws or wss");
            continue;
        }
        if (u->host.empty()) {
            r.rejected.push_back(trimmed + ": missing host");
            continue;
        }
        std::string normalized = u->to_string();
        if (!seen.insert(normalized).second) {
            r.duplicated.push_back(normalized);
            continue;
        }
        r.valid.push_back(normalized);
    }
    return r;
}

}  // namespace ms::core
