#include "net/url.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>

namespace ms::net {

namespace {
std::string lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}
}  // namespace

std::optional<Url> Url::parse(const std::string& raw) {
    Url u;
    std::string rest = raw;
    if (auto f = rest.find('#'); f != std::string::npos) {
        u.fragment = rest.substr(f + 1);
        rest.resize(f);
    }
    auto colon = rest.find(':');
    auto firstSlash = rest.find('/');
    if (colon == std::string::npos || colon == 0 || (firstSlash != std::string::npos && firstSlash < colon))
        return std::nullopt;
    u.scheme = lower(rest.substr(0, colon));
    for (char c : u.scheme)
        if (!(std::isalnum(static_cast<unsigned char>(c)) || c == '+' || c == '-' || c == '.')) return std::nullopt;
    rest = rest.substr(colon + 1);
    if (auto q = rest.find('?'); q != std::string::npos) {
        u.query = rest.substr(q + 1);
        rest.resize(q);
    }
    if (rest.rfind("//", 0) == 0) {
        rest = rest.substr(2);
        auto slash = rest.find('/');
        std::string authority = rest.substr(0, slash);
        u.path = slash == std::string::npos ? "" : rest.substr(slash);
        if (auto at = authority.rfind('@'); at != std::string::npos) {
            u.userinfo = authority.substr(0, at);
            authority = authority.substr(at + 1);
        }
        if (!authority.empty() && authority.front() == '[') {
            auto close = authority.find(']');
            if (close == std::string::npos) return std::nullopt;
            u.host = authority.substr(1, close - 1);
            std::string after = authority.substr(close + 1);
            if (!after.empty()) {
                if (after.front() != ':') return std::nullopt;
                u.port = after.substr(1);
            }
        } else {
            auto pc = authority.rfind(':');
            if (pc != std::string::npos) {
                u.host = authority.substr(0, pc);
                u.port = authority.substr(pc + 1);
            } else {
                u.host = authority;
            }
        }
        for (char c : u.port)
            if (!std::isdigit(static_cast<unsigned char>(c))) return std::nullopt;
        u.host = lower(u.host);
    } else {
        u.path = rest;  // opaque
    }
    return u;
}

std::uint16_t Url::port_or_default() const {
    if (!port.empty()) {
        unsigned v = 0;
        auto r = std::from_chars(port.data(), port.data() + port.size(), v);
        if (r.ec != std::errc() || v > 65535) return 0;
        return static_cast<std::uint16_t>(v);
    }
    if (scheme == "http" || scheme == "ws") return 80;
    if (scheme == "https" || scheme == "wss") return 443;
    return 0;
}

std::string join_host_port(const std::string& host, std::uint16_t port) {
    if (host.find(':') != std::string::npos) return "[" + host + "]:" + std::to_string(port);
    return host + ":" + std::to_string(port);
}

bool split_host_port(const std::string& hp, std::string& host, std::string& port) {
    if (!hp.empty() && hp.front() == '[') {
        auto close = hp.find(']');
        if (close == std::string::npos || close + 1 >= hp.size() || hp[close + 1] != ':') return false;
        host = hp.substr(1, close - 1);
        port = hp.substr(close + 2);
        return true;
    }
    auto c = hp.rfind(':');
    if (c == std::string::npos) return false;
    if (hp.find(':') != c) return false;  // bare IPv6 without brackets
    host = hp.substr(0, c);
    port = hp.substr(c + 1);
    return true;
}

std::string Url::host_port() const { return join_host_port(host, port_or_default()); }

std::string Url::host_header() const {
    std::string h = host.find(':') != std::string::npos ? "[" + host + "]" : host;
    if (!port.empty()) h += ":" + port;
    return h;
}

std::string Url::request_target() const {
    std::string t = path.empty() ? "/" : path;
    if (!query.empty()) t += "?" + query;
    return t;
}

std::string Url::to_string() const {
    std::string s = scheme + "://";
    if (!userinfo.empty()) s += userinfo + "@";
    s += host_header();
    s += path;
    if (!query.empty()) s += "?" + query;
    if (!fragment.empty()) s += "#" + fragment;
    return s;
}

std::string url_query_escape(const std::string& s) {
    static const char* hex = "0123456789ABCDEF";
    std::string out;
    for (unsigned char c : s) {
        if (std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') out.push_back(static_cast<char>(c));
        else if (c == ' ') out.push_back('+');
        else {
            out.push_back('%');
            out.push_back(hex[c >> 4]);
            out.push_back(hex[c & 15]);
        }
    }
    return out;
}

std::string url_unescape(const std::string& s) {
    std::string out;
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '%' && i + 2 < s.size() && std::isxdigit(static_cast<unsigned char>(s[i + 1])) &&
            std::isxdigit(static_cast<unsigned char>(s[i + 2]))) {
            out.push_back(static_cast<char>(std::stoi(s.substr(i + 1, 2), nullptr, 16)));
            i += 2;
        } else {
            out.push_back(s[i]);
        }
    }
    return out;
}

}  // namespace ms::net
