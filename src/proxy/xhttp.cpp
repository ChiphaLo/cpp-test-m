#include "proxy/xhttp.hpp"
#include "proxy/xhttp_io.hpp"

#include <nghttp2/nghttp2.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstring>
#include <ctime>
#include <mutex>
#include <thread>

#include "net/tls.hpp"
#include "proxy/crypto.hpp"
#include "proxy/plugins.hpp"
#include "proxy/encoding.hpp"
#ifdef MIAOSPEED_HAVE_QUIC
#include "proxy/xhttp_h3.hpp"
#endif

namespace ms::proxy::xhttp {

using net::NetError;

// ------------------------------------------------------------------ ranges

namespace {

double random_unit() { return static_cast<double>(crypto::random_u64() >> 11) / 9007199254740992.0; }

std::int64_t random_below(std::int64_t n) {
    return n <= 1 ? 0 : static_cast<std::int64_t>(crypto::random_u64() % static_cast<std::uint64_t>(n));
}

std::string trim(std::string s) {
    const auto b = s.find_first_not_of(" \t\r\n");
    if (b == std::string::npos) return {};
    const auto e = s.find_last_not_of(" \t\r\n");
    return s.substr(b, e - b + 1);
}

std::int64_t atoi_strict(const std::string& s) {
    // strconv.Atoi: optional sign, decimal digits only.
    if (s.empty()) throw std::invalid_argument("strconv.Atoi: parsing \"\": invalid syntax");
    std::size_t i = (s[0] == '+' || s[0] == '-') ? 1 : 0;
    if (i == s.size()) throw std::invalid_argument("strconv.Atoi: parsing \"" + s + "\": invalid syntax");
    for (std::size_t j = i; j < s.size(); ++j)
        if (s[j] < '0' || s[j] > '9')
            throw std::invalid_argument("strconv.Atoi: parsing \"" + s + "\": invalid syntax");
    try {
        return std::stoll(s);
    } catch (...) {
        throw std::invalid_argument("strconv.Atoi: parsing \"" + s + "\": value out of range");
    }
}

Range parse_range_raw(const std::string& in) {
    const std::string s = trim(in);
    std::vector<std::string> parts;
    std::size_t start = 0;
    for (;;) {
        const auto dash = s.find('-', start);
        parts.push_back(s.substr(start, dash == std::string::npos ? std::string::npos : dash - start));
        if (dash == std::string::npos) break;
        start = dash + 1;
    }
    if (parts.size() == 1) {
        const auto v = atoi_strict(parts[0]);
        return {v, v};
    }
    if (parts.size() != 2) throw std::invalid_argument("invalid range: " + in);
    const auto lo = atoi_strict(trim(parts[0])), hi = atoi_strict(trim(parts[1]));
    if (lo < 0 || hi < lo) throw std::invalid_argument("invalid range: " + in);
    return {lo, hi};
}

Range checked_range(const std::string& s, const std::string& fallback, const std::string& what) {
    try {
        return parse_range(s, fallback);
    } catch (const std::invalid_argument& e) {
        fail("invalid " + what + ": " + e.what());
    }
}

}  // namespace

std::int64_t Range::rand() const { return min == max ? min : min + random_below(max - min + 1); }

Range parse_range(const std::string& s, const std::string& fallback) {
    return trim(s).empty() ? parse_range_raw(fallback) : parse_range_raw(s);
}

// ----------------------------------------------------------------- headers

std::string canonical_header_key(std::string_view key) {
    // textproto.CanonicalMIMEHeaderKey: only valid token characters are
    // canonicalized; anything with a space or other byte is kept as is.
    for (char c : key) {
        const bool token = std::isalnum(static_cast<unsigned char>(c)) || std::strchr("!#$%&'*+-.^_`|~", c);
        if (!token || c == '\0') return std::string(key);
    }
    std::string out(key);
    bool upper = true;
    for (char& c : out) {
        if (upper && c >= 'a' && c <= 'z') c = static_cast<char>(c - 32);
        else if (!upper && c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
        upper = c == '-';
    }
    return out;
}

void HeaderMap::set(const std::string& key, const std::string& value) { h_[canonical_header_key(key)] = {value}; }
void HeaderMap::raw_set(const std::string& key, const std::string& value) { h_[key] = {value}; }
void HeaderMap::add(const std::string& key, const std::string& value) {
    h_[canonical_header_key(key)].push_back(value);
}
void HeaderMap::del(const std::string& key) { h_.erase(canonical_header_key(key)); }
std::string HeaderMap::get(const std::string& key) const {
    auto it = h_.find(canonical_header_key(key));
    return it == h_.end() || it->second.empty() ? std::string() : it->second.front();
}
bool HeaderMap::has(const std::string& key) const {
    auto it = h_.find(canonical_header_key(key));
    return it != h_.end() && !it->second.empty();
}

// ------------------------------------------------------- browser headers

namespace {

std::int64_t days_since_epoch(int y, int m, int d) {
    std::tm t{};
    t.tm_year = y - 1900;
    t.tm_mon = m - 1;
    t.tm_mday = d;
    return static_cast<std::int64_t>(timegm(&t)) / 86400;
}
std::int64_t today() { return static_cast<std::int64_t>(std::time(nullptr)) / 86400; }

int chrome_version() {
    const std::int64_t diff = (today() - days_since_epoch(2026, 1, 13) - 35) -
                              static_cast<std::int64_t>(std::floor(std::pow(random_unit(), 2) * 105));
    return static_cast<int>(144 + diff / 35);
}
std::string curl_version() {
    const std::int64_t diff = (today() - days_since_epoch(2023, 3, 20) - 60) -
                              static_cast<std::int64_t>(std::floor(std::pow(random_unit(), 2) * 165));
    return "8." + std::to_string(diff / 57) + ".0";
}
int firefox_version() {
    const std::int64_t diff = today() - days_since_epoch(2024, 7, 29) - 25 -
                              static_cast<std::int64_t>(std::floor(std::pow(random_unit(), 2) * 50));
    return static_cast<int>(diff / 30 + 128);
}
std::string safari_version() {
    static const int minor_map[25] = {0, 0, 0, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 4, 4, 4, 5, 5, 5, 5, 5, 6, 6, 6, 6};
    const std::time_t now = std::time(nullptr);
    std::tm ut{};
    gmtime_r(&now, &ut);
    int year = ut.tm_year + 1900;
    const auto delayed = static_cast<std::int64_t>(std::floor(std::pow(random_unit(), 3) * 75));
    std::int64_t split = days_since_epoch(year, 9, 23) * 86400 + delayed * 86400;
    if (now < split) {
        --year;
        split = days_since_epoch(year, 9, 23) * 86400 + delayed * 86400;
    }
    auto idx = (static_cast<std::int64_t>(now) - split) / 1296000;
    idx = std::clamp<std::int64_t>(idx, 0, 24);
    return std::to_string(year - 1999) + "." + std::to_string(minor_map[idx]);
}

const char* const kGreaseNA[] = {" ", "(", ":", "-", ".", "/", ")", ";", "=", "?", "_"};
const char* const kVersionNA[] = {"8", "99", "24"};
const int kShuffle3[6][3] = {{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}};

std::string greased_ch_ua(int v, const std::string& fork) {
    std::vector<std::string> brands = {
        std::string("\"Not") + kGreaseNA[v % 11] + "A" + kGreaseNA[(v + 1) % 11] + "Brand\";v=\"" +
            kVersionNA[v % 3] + "\"",
        "\"Chromium\";v=\"" + std::to_string(v) + "\""};
    if (fork == "chrome") brands.push_back("\"Google Chrome\";v=\"" + std::to_string(v) + "\"");
    if (fork == "edge") brands.push_back("\"Microsoft Edge\";v=\"" + std::to_string(v) + "\"");
    std::vector<std::string> shuffled(brands.size());
    for (std::size_t i = 0; i < brands.size(); ++i) {
        const int dst = brands.size() == 3 ? kShuffle3[v % 6][i]
                        : brands.size() == 2 ? static_cast<int>((v + i) % 2) : 0;
        shuffled[dst] = brands[i];
    }
    std::string out;
    for (const auto& b : shuffled) out += (out.empty() ? "" : ", ") + b;
    return out;
}

struct Browsers {
    std::string curl_ua, firefox_ua, safari_ua, chrome_ua, chrome_ch, edge_ua, edge_ch;
    Browsers() {
        curl_ua = "curl/" + curl_version();
        const auto ff = std::to_string(firefox_version());
        firefox_ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:" + ff + ".0) Gecko/20100101 Firefox/" + ff + ".0";
        safari_ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) "
                    "Version/" + safari_version() + " Safari/605.1.15";
        const int cv = chrome_version();
        chrome_ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/" +
                    std::to_string(cv) + ".0.0.0 Safari/537.36";
        chrome_ch = greased_ch_ua(cv, "chrome");
        edge_ua = chrome_ua + "Edg/" + std::to_string(cv) + ".0.0.0";
        edge_ch = greased_ch_ua(cv, "edge");
    }
};

const Browsers& browsers() {
    static const Browsers b;
    return b;
}

void masquerade(HeaderMap& h, const std::string& browser) {
    const auto& b = browsers();
    if (browser == "chrome" || browser == "edge") {
        h.raw_set("Sec-CH-UA", browser == "chrome" ? b.chrome_ch : b.edge_ch);
        h.raw_set("Sec-CH-UA-Mobile", "?0");
        h.raw_set("Sec-CH-UA-Platform", "\"Windows\"");
        h.raw_set("DNT", "1");
        h.set("User-Agent", browser == "chrome" ? b.chrome_ua : b.edge_ua);
        h.set("Accept-Language", "en-US,en;q=0.9");
    } else if (browser == "firefox") {
        h.set("User-Agent", b.firefox_ua);
        h.raw_set("DNT", "1");
        h.set("Accept-Language", "en-US,en;q=0.5");
    } else if (browser == "safari") {
        h.set("User-Agent", b.safari_ua);
        h.set("Accept-Language", "en-US,en;q=0.9");
    } else if (browser == "golang") {
        h.del("User-Agent");
        return;
    } else if (browser == "curl") {
        h.set("User-Agent", b.curl_ua);
        return;
    }
    // fetch() context.
    h.set("Sec-Fetch-Mode", "cors");
    h.set("Sec-Fetch-Dest", "empty");
    h.set("Sec-Fetch-Site", "same-origin");
    if (h.get("Priority").empty()) {
        if (browser == "chrome" || browser == "edge") h.set("Priority", "u=1, i");
        else if (browser == "firefox") h.set("Priority", "u=4");
        else if (browser == "safari") h.set("Priority", "u=3, i");
    }
    if (h.get("Cache-Control").empty()) h.set("Cache-Control", "no-cache");
    if (h.get("Pragma").empty()) h.set("Pragma", "no-cache");
    if (h.get("Accept").empty()) h.set("Accept", "*/*");
}

// RFC 7541 Appendix B code lengths (golang.org/x/net/http2/hpack).
const std::uint8_t kHuffmanCodeLen[256] = {
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28,
    28, 28, 28, 28, 6,  10, 10, 12, 13, 6,  8,  11, 10, 10, 8,  11, 8,  6,  6,  6,  5,  5,  5,  6,  6,  6,  6,  6,
    6,  6,  7,  8,  15, 6,  12, 10, 13, 6,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,
    7,  7,  7,  7,  8,  7,  8,  13, 19, 13, 14, 6,  15, 5,  6,  5,  6,  5,  6,  6,  6,  5,  7,  7,  6,  6,  6,  5,
    6,  7,  6,  5,  5,  6,  7,  7,  7,  7,  7,  15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23,
    23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22, 21, 20, 22, 22, 23, 23, 21,
    23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19,
    22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27,
    20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27,
    27, 27, 27, 26,
};

const char* const kBase62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

std::string random_from(std::size_t n, std::string_view charset) {
    std::string out;
    out.reserve(n);
    const auto m = charset.size();
    const auto limit = static_cast<unsigned>(256 - (256 % m));
    while (out.size() < n) {
        for (unsigned char c : crypto::random_bytes(64)) {
            if (c >= limit) continue;
            out.push_back(charset[c % m]);
            if (out.size() == n) break;
        }
    }
    return out;
}

std::string tokenish_padding(std::int64_t target) {
    auto n = static_cast<std::int64_t>(std::ceil(static_cast<double>(target) / 0.8));
    if (n < 1) n = 1;
    std::string s = random_from(static_cast<std::size_t>(n), kBase62);
    char adjust = 'X';
    for (int iter = 0; iter < 150; ++iter) {
        const auto diff = static_cast<std::int64_t>(huffman_length(s)) - target;
        if (std::llabs(diff) <= 2) return s;
        if (diff < 0) {
            s.push_back(adjust);
            adjust = adjust == 'X' ? 'Z' : 'X';
        } else {
            if (s.size() <= 1) return s;
            s.pop_back();
        }
    }
    return s;
}

std::string query_escape(std::string_view s) {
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

void add_cookie(HeaderMap& h, const std::string& name, const std::string& value) {
    const std::string c = name + "=" + value;
    const std::string old = h.get("Cookie");
    h.set("Cookie", old.empty() ? c : old + "; " + c);
}

std::string append_to_path(const std::string& path, const std::string& value) {
    return !path.empty() && path.back() == '/' ? path + value : path + "/" + value;
}

std::string uuid_v4() {
    std::string b = crypto::random_bytes(16);
    b[6] = static_cast<char>((b[6] & 0x0f) | 0x40);
    b[8] = static_cast<char>((b[8] & 0x3f) | 0x80);
    const std::string h = crypto::hex(b);
    return h.substr(0, 8) + "-" + h.substr(8, 4) + "-" + h.substr(12, 4) + "-" + h.substr(16, 4) + "-" + h.substr(20);
}

}  // namespace

void apply_default_headers(HeaderMap& h) {
    if (!h.has("User-Agent")) {
        masquerade(h, "chrome");
        return;
    }
    const std::string ua = h.get("User-Agent");
    for (const char* b : {"chrome", "firefox", "safari", "edge", "curl", "golang"})
        if (ua == b) masquerade(h, b);
}

std::size_t huffman_length(std::string_view s) {
    std::uint64_t bits = 0;
    for (unsigned char c : s) bits += kHuffmanCodeLen[c];
    return static_cast<std::size_t>((bits + 7) / 8);
}

std::string generate_padding(const std::string& method, std::int64_t length) {
    if (length <= 0) return {};
    if (method == "tokenish") {
        auto v = tokenish_padding(length);
        return v.empty() ? std::string(static_cast<std::size_t>(length), 'X') : v;
    }
    return std::string(static_cast<std::size_t>(length), 'X');
}

// ------------------------------------------------------------------ config

std::string Config::normalized_path() const {
    std::string p = path.empty() ? "/" : path;
    if (p.front() != '/') p.insert(p.begin(), '/');
    if ((session_placement_n() == "path" || seq_placement_n() == "path") && p.back() != '/') p.push_back('/');
    return p;
}
std::string Config::session_placement_n() const { return session_placement.empty() ? "path" : session_placement; }
std::string Config::seq_placement_n() const { return seq_placement.empty() ? "path" : seq_placement; }
std::string Config::data_placement_n() const {
    return uplink_data_placement.empty() ? "body" : uplink_data_placement;
}
std::string Config::uplink_method_n() const { return uplink_method.empty() ? "POST" : uplink_method; }
std::string Config::session_key_n() const {
    if (!session_key.empty()) return session_key;
    const auto p = session_placement_n();
    if (p == "header") return "X-Session";
    if (p == "cookie" || p == "query") return "x_session";
    return {};
}
std::string Config::seq_key_n() const {
    if (!seq_key.empty()) return seq_key;
    const auto p = seq_placement_n();
    if (p == "header") return "X-Seq";
    if (p == "cookie" || p == "query") return "x_seq";
    return {};
}
Range Config::uplink_chunk_size_n() const {
    Range r = checked_range(uplink_chunk_size, "0", "uplink-chunk-size");
    if (r.max == 0) {
        const auto p = data_placement_n();
        if (p == "cookie") return {2 * 1024, 3 * 1024};
        if (p == "header") return {3 * 1024, 4 * 1024};
        Range m = checked_range(sc_max_each_post_bytes, "1000000", "sc-max-each-post-bytes");
        if (m.max == 0) fail("invalid sc-max-each-post-bytes: must be greater than zero");
        return m;
    }
    if (r.min < 64) {
        r.min = 64;
        if (r.max < 64) r.max = 64;
    }
    return r;
}

std::string encode_query(const std::map<std::string, std::string>& q) {
    std::string out;
    for (const auto& [k, v] : q) {
        if (!out.empty()) out.push_back('&');
        out += query_escape(k) + "=" + query_escape(v);
    }
    return out;
}

std::string Request::request_uri() const {
    const auto q = encode_query(query);
    return q.empty() ? path : path + "?" + q;
}
std::string Request::url() const { return "https://" + authority + request_uri(); }

namespace {

HeaderMap request_header(const Config& c) {
    HeaderMap h;
    for (const auto& [k, v] : c.headers) h.set(k, v);
    apply_default_headers(h);
    return h;
}

void apply_padding(const Config& c, Request& r) {
    const Range bytes = checked_range(c.x_padding_bytes, "100-1000", "x-padding-bytes");
    const auto length = bytes.rand();
    std::string placement = "queryInHeader", key = "x_padding", header = "Referer", method;
    if (c.obfs_mode) {
        placement = c.padding_placement;
        key = c.padding_key;
        header = c.padding_header;
        method = c.padding_method;
    }
    const std::string value = generate_padding(method, length);
    if (placement == "header") {
        r.headers.set(header, value);
    } else if (placement == "queryInHeader") {
        // u.RawQuery = key + "=" + value on the request URL as it is now.
        r.headers.set(header, "https://" + r.authority + r.path + "?" + key + "=" + value);
    } else if (placement == "cookie") {
        if (!key.empty() && !value.empty()) add_cookie(r.headers, key, value);
    } else if (placement == "query") {
        if (!key.empty() && !value.empty()) r.query[key] = value;
    }
}

void apply_meta(const Config& c, Request& r, const std::string& session, const std::string& seq) {
    const auto place = [&](const std::string& placement, const std::string& key, const std::string& value) {
        if (value.empty()) return;
        if (placement == "path") r.path = append_to_path(r.path, value);
        else if (placement == "query") r.query[key] = value;
        else if (placement == "header") r.headers.set(key, value);
        else if (placement == "cookie") add_cookie(r.headers, key, value);
    };
    place(c.session_placement_n(), c.session_key_n(), session);
    place(c.seq_placement_n(), c.seq_key_n(), seq);
}

}  // namespace

Request stream_request(const Config& c, const std::string& method, const std::string& session, bool has_body) {
    Request r;
    r.method = method;
    r.authority = c.host;
    r.path = c.normalized_path();
    r.headers = request_header(c);
    r.body = has_body ? Request::Body::Streaming : Request::Body::None;
    apply_padding(c, r);
    apply_meta(c, r, session, "");
    if (has_body && !c.no_grpc_header) r.headers.set("Content-Type", "application/grpc");
    return r;
}

Request packet_request(const Config& c, const std::string& session, const std::string& seq, std::string_view data) {
    Request r;
    r.method = c.uplink_method_n();
    r.authority = c.host;
    r.path = c.normalized_path();
    const auto placement = c.data_placement_n();
    r.body = Request::Body::Fixed;
    if (placement == "body" || placement == "auto") {
        r.headers = request_header(c);
        r.fixed.assign(data);
    } else {
        r.headers = request_header(c);
        const Range chunk = c.uplink_chunk_size_n();
        std::string encoded = base64_encode(data, true, false);
        for (int i = 0; !encoded.empty(); ++i) {
            auto size = static_cast<std::size_t>(chunk.rand());
            size = std::min(size, encoded.size());
            const std::string part = encoded.substr(0, size);
            encoded.erase(0, size);
            if (placement == "header") r.headers.set(c.uplink_data_key + "-" + std::to_string(i), part);
            else if (placement == "cookie") add_cookie(r.headers, c.uplink_data_key + "_" + std::to_string(i), part);
        }
    }
    apply_padding(c, r);
    apply_meta(c, r, session, seq);
    return r;
}

std::function<std::string()> session_generator(const Config& c) {
    if (c.session_table.empty()) return [] { return crypto::hex(crypto::random_bytes(16)); };
    if (c.session_table == "uuid") return [] { return uuid_v4(); };
    static const std::map<std::string, std::string> predefined = {
        {"ALPHABET", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"},
        {"Alphabet", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"},
        {"BASE36", "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"},
        {"Base62", "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"},
        {"HEX", "0123456789ABCDEF"},
        {"alphabet", "abcdefghijklmnopqrstuvwxyz"},
        {"base36", "0123456789abcdefghijklmnopqrstuvwxyz"},
        {"hex", "0123456789abcdef"},
        {"number", "0123456789"},
    };
    std::string table = c.session_table;
    if (auto it = predefined.find(table); it != predefined.end()) table = it->second;
    const Range length = checked_range(c.session_length, "16-32", "session-length");
    // Room for at least 2^31 ids: the sum of |table|^k over the lengths.
    long double room = 0;
    for (auto k = length.min; k <= length.max && room < 4294967296.0L; ++k)
        room += std::pow(static_cast<long double>(table.size()), static_cast<long double>(k));
    if (room < 2147483648.0L) fail("session-table or session-length is too small");
    if (length.min <= 0) fail("session-length must be greater than 0");
    for (unsigned char ch : table)
        if (ch >= 0x80) fail("session-table must contain only ASCII characters");
    return [table, length] {
        const auto n = static_cast<std::size_t>(length.rand());
        std::string id(n, '\0');
        for (auto& ch : id) ch = table[static_cast<std::size_t>(random_below(static_cast<std::int64_t>(table.size())))];
        return id;
    };
}

// ================================================================== HTTP
//
// An Exchange is one request and its response; a Transport makes them on
// the connections of one endpoint. Independent tunnels can share a
// transport; access to the underlying TLS and HTTP/2 state is serialized.

namespace {

std::string status_text(int code) {
    static const std::map<int, const char*> text = {
        {200, "OK"}, {204, "No Content"}, {400, "Bad Request"}, {403, "Forbidden"}, {404, "Not Found"},
        {405, "Method Not Allowed"}, {409, "Conflict"}, {413, "Request Entity Too Large"},
        {500, "Internal Server Error"}, {502, "Bad Gateway"}, {503, "Service Unavailable"}};
    auto it = text.find(code);
    return std::to_string(code) + (it == text.end() ? "" : std::string(" ") + it->second);
}

class Exchange {
public:
    virtual ~Exchange() = default;
    virtual void write(const char* p, std::size_t n, Deadline dl) = 0;
    virtual void finish(Deadline dl) = 0;
    virtual int status(Deadline dl) = 0;
    // The status when the response head already arrived, otherwise 0.
    virtual int status_now() = 0;
    virtual std::size_t read(void* buf, std::size_t n, Deadline dl) = 0;
    virtual void close() = 0;
    virtual std::string remote_address() const = 0;
};
using ExchangePtr = std::unique_ptr<Exchange>;

class Transport {
public:
    virtual ~Transport() = default;
    virtual ExchangePtr start(const Request& r, Deadline dl) = 0;
};
using TransportPtr = std::shared_ptr<Transport>;

StreamPtr connect_endpoint(const Endpoint& e, Deadline dl) {
    StreamPtr s = dial_server(e.server, e.port, dl, e.opts);
    if (e.tls.enabled) s = tls_handshake(std::move(s), e.tls, dl);
    return s;
}

// ------------------------------------------------------------------ HTTP/2

class H2Conn {
public:
    H2Conn(StreamPtr carrier, Deadline dl) : carrier_(std::move(carrier)) {
        remote_ = carrier_->remote_address();
        nghttp2_session_callbacks* cbs = nullptr;
        nghttp2_session_callbacks_new(&cbs);
        nghttp2_session_callbacks_set_send_callback(cbs, &H2Conn::on_send);
        nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cbs, &H2Conn::on_data);
        nghttp2_session_callbacks_set_on_stream_close_callback(cbs, &H2Conn::on_close);
        nghttp2_session_callbacks_set_on_header_callback(cbs, &H2Conn::on_header);
        nghttp2_session_callbacks_set_on_frame_recv_callback(cbs, &H2Conn::on_frame);
        nghttp2_option* opt = nullptr;
        nghttp2_option_new(&opt);
        // Window updates follow what the caller reads, so a busy stream
        // cannot fill memory while another one is being written.
        nghttp2_option_set_no_auto_window_update(opt, 1);
        nghttp2_session_client_new2(&session_, cbs, this, opt);
        nghttp2_option_del(opt);
        nghttp2_session_callbacks_del(cbs);
        nghttp2_settings_entry iv[] = {{NGHTTP2_SETTINGS_ENABLE_PUSH, 0},
                                       {NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, 4 << 20}};
        nghttp2_submit_settings(session_, NGHTTP2_FLAG_NONE, iv, 2);
        nghttp2_session_set_local_window_size(session_, NGHTTP2_FLAG_NONE, 0, 16 << 20);
        try {
            flush(dl);
        } catch (...) {
            nghttp2_session_del(session_);
            throw;
        }
    }
    ~H2Conn() {
        timer_.stop();
        if (session_) nghttp2_session_del(session_);
        try {
            carrier_->close();
        } catch (...) {
        }
    }
    H2Conn(const H2Conn&) = delete;
    H2Conn& operator=(const H2Conn&) = delete;

    void start_keepalive(std::chrono::seconds period) {
        if (period.count() <= 0) return;
        const auto sample = ConnectionTimer::sample_interval(period);
        timer_.start(net::after(sample), [this, period, sample] { return keepalive(period, sample); });
    }

    bool usable(Deadline dl) {
        const auto lk = io_.acquire(dl);
        if (!dead_ && !goaway_ && streams_.empty()) {
            // Detect EOF or a queued GOAWAY before sending a new request.
            // SETTINGS and PING frames may arrive between tunnels.
            try {
                recv_once(std::min(dl, net::after_ms(1)));
            } catch (const NetError& e) {
                if (!e.timeout()) dead_ = true;
            }
            if (!dead_ && !goaway_) {
                try {
                    flush(dl);
                } catch (const NetError&) {
                    // No new request has been written yet.
                    dead_ = true;
                }
            }
        }
        return !dead_ && !goaway_ && nghttp2_session_check_request_allowed(session_) != 0;
    }
    const std::string& remote() const { return remote_; }

    std::int32_t submit(const Request& r, Deadline dl) {
        const auto lk = io_.acquire(dl);
        check();
        std::vector<std::pair<std::string, std::string>> h = {
            {":method", r.method}, {":scheme", "https"}, {":authority", r.authority}, {":path", r.request_uri()}};
        for (const auto& [k, vs] : r.headers.entries()) {
            const auto name = lower(k);
            if (name == "host" || name == "connection" || name == "transfer-encoding" || name == "keep-alive" ||
                name == "content-length")
                continue;
            for (const auto& v : vs) h.emplace_back(name, v);
        }
        if (!r.headers.has("User-Agent")) h.emplace_back("user-agent", "Go-http-client/2.0");
        if (r.body == Request::Body::Fixed && (!r.fixed.empty() || r.method != "GET"))
            h.emplace_back("content-length", std::to_string(r.fixed.size()));
        std::vector<nghttp2_nv> nva;
        for (const auto& [k, v] : h) {
            nghttp2_nv nv{};
            nv.name = reinterpret_cast<uint8_t*>(const_cast<char*>(k.data()));
            nv.namelen = k.size();
            nv.value = reinterpret_cast<uint8_t*>(const_cast<char*>(v.data()));
            nv.valuelen = v.size();
            nva.push_back(nv);
        }
        const bool body = r.body == Request::Body::Streaming || (r.body == Request::Body::Fixed && !r.fixed.empty());
        nghttp2_data_provider prd{};
        prd.source.ptr = this;
        prd.read_callback = &H2Conn::on_read_body;
        const auto id = nghttp2_submit_request(session_, nullptr, nva.data(), nva.size(), body ? &prd : nullptr, this);
        if (id < 0) fail(std::string("xhttp: h2 request: ") + nghttp2_strerror(id));
        auto& st = streams_[id];
        if (r.body == Request::Body::Fixed) {
            st.out = r.fixed;
            st.out_eof = true;
        } else if (r.body == Request::Body::None) {
            st.out_eof = true;
        }
        flush(dl);
        return id;
    }

    void write(std::int32_t id, const char* p, std::size_t n, Deadline dl) {
        const auto lk = io_.acquire(dl);
        auto& st = state(id);
        if (st.out_eof || st.closed) throw NetError(NetError::Kind::Closed, "xhttp: request body closed");
        st.out.append(p, n);
        nghttp2_session_resume_data(session_, id);
        flush(dl);
        while (!state(id).out.empty()) {
            auto& s = state(id);
            if (s.closed) throw NetError(NetError::Kind::Closed, "xhttp: stream closed");
            recv_once(dl);
            nghttp2_session_resume_data(session_, id);
            flush(dl);
        }
    }
    void finish(std::int32_t id, Deadline dl) {
        const auto lk = io_.acquire(dl);
        auto& st = state(id);
        if (st.out_eof || st.closed) return;
        st.out_eof = true;
        nghttp2_session_resume_data(session_, id);
        flush(dl);
    }
    int status(std::int32_t id, Deadline dl) {
        for (;;) {
            const auto lk = io_.acquire(dl);
            auto& st = state(id);
            if (st.status) return st.status;
            if (st.closed) fail("xhttp: stream closed before the response" + reset_note(st));
            if (recv_turn(dl)) flush(dl);
        }
    }
    int status_now(std::int32_t id) {
        const auto lk = io_.acquire();
        auto it = streams_.find(id);
        return it == streams_.end() ? 0 : it->second.status;
    }
    std::size_t read(std::int32_t id, void* buf, std::size_t n, Deadline dl) {
        if (n == 0) return 0;
        for (;;) {
            const auto lk = io_.acquire(dl);
            auto& st = state(id);
            if (st.pos < st.in.size()) {
                const auto k = std::min(n, st.in.size() - st.pos);
                std::memcpy(buf, st.in.data() + st.pos, k);
                st.pos += k;
                if (st.pos == st.in.size()) {
                    st.in.clear();
                    st.pos = 0;
                }
                consume(id, k);
                flush(dl);
                return k;
            }
            if (st.end) return 0;
            if (st.closed) {
                if (st.error) fail("xhttp: stream reset" + reset_note(st));
                return 0;
            }
            if (recv_turn(dl)) flush(dl);
        }
    }
    void release(std::int32_t id) {
        const auto lk = io_.acquire();
        auto it = streams_.find(id);
        if (it == streams_.end()) return;
        auto& st = it->second;
        const auto unread = st.in.size() - st.pos;
        if (unread) consume(id, unread);
        if (!st.closed) {
            if (!st.end || !st.out_eof || !st.out.empty())
                nghttp2_submit_rst_stream(session_, NGHTTP2_FLAG_NONE, id, NGHTTP2_CANCEL);
            st.released = true;
            st.in.clear();
            st.pos = 0;
            try {
                flush(net::after_ms(200));
            } catch (...) {
            }
            if (streams_.count(id) && streams_[id].closed) streams_.erase(id);
        } else {
            streams_.erase(it);
        }
    }

private:
    std::optional<Deadline> keepalive(std::chrono::seconds period, std::chrono::milliseconds sample) {
        try {
            const auto lk = io_.acquire(net::after_ms(30));
            if (dead_ || goaway_) return std::nullopt;
            try {
                // Process queued HTTP/2 frames first. A response or PING
                // ACK can already be waiting when this timer expires.
                recv_turn(net::after_ms(5));
            } catch (const NetError& e) {
                if (!e.timeout()) dead_ = true;
            }
            if (dead_ || goaway_) return std::nullopt;
            const auto now = net::Clock::now();
            if (ping_deadline_ && now >= *ping_deadline_) {
                dead_ = true;
                carrier_->close();
                return std::nullopt;
            }
            if (!ping_deadline_ && now >= last_receive_ + period) {
                if (nghttp2_submit_ping(session_, NGHTTP2_FLAG_NONE, kIdlePing.data()) != 0) {
                    dead_ = true;
                    return std::nullopt;
                }
                ping_deadline_ = now + std::chrono::seconds(15);
            }
            flush(net::after_ms(30));
            return ping_deadline_ ? std::min(*ping_deadline_, net::after_ms(100))
                                  : std::min(last_receive_ + period, net::after(sample));
        } catch (const NetError& e) {
            // Do not block active callers on the timer's turn. The normal
            // write path already marks a failed carrier write as fatal.
            return e.timeout() ? std::optional<Deadline>{net::after_ms(50)} : std::nullopt;
        }
    }

    bool recv_turn(Deadline dl) {
        try {
            recv_once(std::min(dl, net::after_ms(20)));
            return true;
        } catch (const NetError& e) {
            if (!e.timeout() || net::Clock::now() >= dl) throw;
            return false;
        }
    }

    struct State {
        std::string in, out;
        std::size_t pos = 0;
        bool out_eof = false, end = false, closed = false, released = false;
        std::uint32_t error = 0;
        int status = 0;
    };

    static std::string reset_note(const State& st) {
        return st.error ? " (error " + std::to_string(st.error) + ")" : std::string();
    }
    State& state(std::int32_t id) {
        auto it = streams_.find(id);
        if (it == streams_.end()) fail("xhttp: unknown h2 stream");
        return it->second;
    }
    void check() const {
        if (dead_) throw NetError(NetError::Kind::Closed, "xhttp: h2 connection closed");
    }
    void consume(std::int32_t id, std::size_t k) {
        if (nghttp2_session_consume(session_, id, k) != 0) nghttp2_session_consume_connection(session_, k);
    }
    void flush(Deadline dl) {
        const int rv = nghttp2_session_send(session_);
        if (rv != 0) fail(std::string("xhttp: h2: ") + nghttp2_strerror(rv));
        if (!wbuf_.empty()) {
            std::string w;
            w.swap(wbuf_);
            try {
                carrier_->write_all(w, dl);
            } catch (...) {
                dead_ = true;
                throw;
            }
        }
    }
    void recv_once(Deadline dl) {
        check();
        char tmp[32768];
        std::size_t k = 0;
        try {
            k = carrier_->read_some(tmp, sizeof tmp, dl);
        } catch (const NetError& e) {
            if (!e.timeout()) dead_ = true;
            throw;
        }
        if (k == 0) {
            dead_ = true;
            for (auto& [id, st] : streams_) {
                if (!st.closed && !st.end) st.error = NGHTTP2_CONNECT_ERROR;
                st.closed = true;
            }
            return;
        }
        const auto rv = nghttp2_session_mem_recv(session_, reinterpret_cast<const uint8_t*>(tmp), k);
        if (rv < 0) {
            dead_ = true;
            fail(std::string("xhttp: h2: ") + nghttp2_strerror(static_cast<int>(rv)));
        }
    }

    static ssize_t on_send(nghttp2_session*, const uint8_t* data, size_t len, int, void* user) {
        static_cast<H2Conn*>(user)->wbuf_.append(reinterpret_cast<const char*>(data), len);
        return static_cast<ssize_t>(len);
    }
    static int on_data(nghttp2_session* s, uint8_t, int32_t sid, const uint8_t* data, size_t len, void* user) {
        auto* self = static_cast<H2Conn*>(user);
        auto it = self->streams_.find(sid);
        if (it == self->streams_.end() || it->second.released) {
            self->consume(sid, len);
            return 0;
        }
        it->second.in.append(reinterpret_cast<const char*>(data), len);
        (void)s;
        return 0;
    }
    static int on_close(nghttp2_session*, int32_t sid, uint32_t error, void* user) {
        auto* self = static_cast<H2Conn*>(user);
        auto it = self->streams_.find(sid);
        if (it == self->streams_.end()) return 0;
        if (it->second.released) {
            self->streams_.erase(it);
            return 0;
        }
        it->second.closed = true;
        if (error && !it->second.end) it->second.error = error;
        return 0;
    }
    static int on_header(nghttp2_session*, const nghttp2_frame* frame, const uint8_t* name, size_t namelen,
                         const uint8_t* value, size_t valuelen, uint8_t, void* user) {
        auto* self = static_cast<H2Conn*>(user);
        if (namelen != 7 || std::memcmp(name, ":status", 7) != 0) return 0;
        auto it = self->streams_.find(frame->hd.stream_id);
        if (it == self->streams_.end()) return 0;
        const int code = std::atoi(std::string(reinterpret_cast<const char*>(value), valuelen).c_str());
        if (code >= 200) it->second.status = code;  // ignore 1xx
        return 0;
    }
    static int on_frame(nghttp2_session*, const nghttp2_frame* frame, void* user) {
        auto* self = static_cast<H2Conn*>(user);
        self->last_receive_ = net::Clock::now();
        if (frame->hd.type == NGHTTP2_PING && (frame->hd.flags & NGHTTP2_FLAG_ACK) &&
            std::memcmp(frame->ping.opaque_data, kIdlePing.data(), kIdlePing.size()) == 0)
            self->ping_deadline_.reset();
        if (frame->hd.type == NGHTTP2_GOAWAY) self->goaway_ = true;
        if ((frame->hd.type == NGHTTP2_DATA || frame->hd.type == NGHTTP2_HEADERS) &&
            (frame->hd.flags & NGHTTP2_FLAG_END_STREAM)) {
            auto it = self->streams_.find(frame->hd.stream_id);
            if (it != self->streams_.end()) it->second.end = true;
        }
        return 0;
    }
    static ssize_t on_read_body(nghttp2_session*, int32_t sid, uint8_t* buf, size_t length, uint32_t* flags,
                                nghttp2_data_source*, void* user) {
        auto* self = static_cast<H2Conn*>(user);
        auto it = self->streams_.find(sid);
        if (it == self->streams_.end()) {
            *flags |= NGHTTP2_DATA_FLAG_EOF;
            return 0;
        }
        auto& st = it->second;
        if (st.out.empty()) {
            if (st.out_eof) {
                *flags |= NGHTTP2_DATA_FLAG_EOF;
                return 0;
            }
            return NGHTTP2_ERR_DEFERRED;
        }
        const auto k = std::min(length, st.out.size());
        std::memcpy(buf, st.out.data(), k);
        st.out.erase(0, k);
        if (st.out.empty() && st.out_eof) *flags |= NGHTTP2_DATA_FLAG_EOF;
        return static_cast<ssize_t>(k);
    }

    IoGate io_{"xhttp: h2 I/O deadline"};
    StreamPtr carrier_;
    std::string remote_;
    nghttp2_session* session_ = nullptr;
    std::string wbuf_;
    std::map<std::int32_t, State> streams_;
    bool dead_ = false, goaway_ = false;
    static constexpr std::array<std::uint8_t, 8> kIdlePing{'x', 'h', 't', 't', 'p', '-', 'k', 'a'};
    Deadline last_receive_ = net::Clock::now();
    std::optional<Deadline> ping_deadline_;
    ConnectionTimer timer_;
};

class H2Exchange final : public Exchange {
public:
    H2Exchange(std::shared_ptr<H2Conn> conn, std::int32_t id) : conn_(std::move(conn)), id_(id) {}
    ~H2Exchange() override { H2Exchange::close(); }
    void write(const char* p, std::size_t n, Deadline dl) override { conn_->write(id_, p, n, dl); }
    void finish(Deadline dl) override { conn_->finish(id_, dl); }
    int status(Deadline dl) override { return conn_->status(id_, dl); }
    int status_now() override { return conn_ ? conn_->status_now(id_) : 0; }
    std::size_t read(void* buf, std::size_t n, Deadline dl) override { return conn_->read(id_, buf, n, dl); }
    void close() override {
        if (!conn_) return;
        conn_->release(id_);
        conn_.reset();
    }
    std::string remote_address() const override { return conn_ ? conn_->remote() : std::string(); }

private:
    std::shared_ptr<H2Conn> conn_;
    std::int32_t id_;
};

class H2Transport final : public Transport {
public:
    explicit H2Transport(Endpoint e) : e_(std::move(e)) {}
    H2Transport(Endpoint e, StreamPtr warm, Deadline dl)
        : e_(std::move(e)), conn_(std::make_shared<H2Conn>(std::move(warm), dl)) {}
    ExchangePtr start(const Request& r, Deadline dl) override {
        std::unique_lock lk(mu_, dl);
        if (!lk.owns_lock()) throw NetError(NetError::Kind::Timeout, "xhttp: h2 transport deadline");
        if (!conn_ || !conn_->usable(dl)) {
            auto conn = std::make_shared<H2Conn>(connect_endpoint(e_, dl), dl);
            conn->start_keepalive(e_.keep_alive);
            conn_ = std::move(conn);
        }
        const auto id = conn_->submit(r, dl);
        return std::make_unique<H2Exchange>(conn_, id);
    }

private:
    Endpoint e_;
    std::timed_mutex mu_;
    std::shared_ptr<H2Conn> conn_;
};

// ---------------------------------------------------------------- HTTP/1.1

struct H1Conn {
    StreamPtr s;
    std::string rbuf;
};

class H1Pool {
public:
    explicit H1Pool(Endpoint e) : e_(std::move(e)) {}
    H1Pool(Endpoint e, StreamPtr warm) : e_(std::move(e)) {
        idle_.push_back(std::make_unique<H1Conn>(H1Conn{std::move(warm), {}}));
    }
    std::unique_ptr<H1Conn> take(Deadline dl) {
        for (;;) {
            std::unique_ptr<H1Conn> c;
            {
                std::lock_guard lk(mu_);
                if (idle_.empty()) break;
                c = std::move(idle_.back());
                idle_.pop_back();
            }
            // Unsolicited bytes and EOF both invalidate an HTTP/1.1 idle
            // connection. Do this before writing a potentially non-idempotent request.
            char extra;
            try {
                c->s->read_some(&extra, 1, std::min(dl, net::after_ms(1)));
            } catch (const NetError& e) {
                if (e.timeout() && net::Clock::now() < dl) return c;
            }
        }
        auto c = std::make_unique<H1Conn>();
        c->s = connect_endpoint(e_, dl);
        return c;
    }
    void give_back(std::unique_ptr<H1Conn> c) {
        std::lock_guard lk(mu_);
        if (c->rbuf.empty() && idle_.size() < 4) idle_.push_back(std::move(c));
    }

private:
    Endpoint e_;
    std::mutex mu_;
    std::vector<std::unique_ptr<H1Conn>> idle_;
};

class H1Exchange final : public Exchange {
public:
    H1Exchange(std::shared_ptr<H1Pool> pool, std::unique_ptr<H1Conn> c, const Request& r, Deadline dl)
        : pool_(std::move(pool)), c_(std::move(c)), streaming_(r.body == Request::Body::Streaming),
          head_request_(r.method == "HEAD") {
        remote_ = c_->s->remote_address();
        std::string head = r.method + " " + r.request_uri() + " HTTP/1.1\r\nHost: " + r.authority + "\r\n";
        if (r.headers.has("User-Agent")) head += "User-Agent: " + r.headers.get("User-Agent") + "\r\n";
        else head += "User-Agent: Go-http-client/1.1\r\n";
        if (streaming_) head += "Transfer-Encoding: chunked\r\n";
        else if (r.body == Request::Body::Fixed && (!r.fixed.empty() || r.method != "GET"))
            head += "Content-Length: " + std::to_string(r.fixed.size()) + "\r\n";
        for (const auto& [k, vs] : r.headers.entries()) {
            const auto name = lower(k);
            if (name == "host" || name == "user-agent" || name == "content-length" || name == "transfer-encoding" ||
                name == "trailer")
                continue;
            for (const auto& v : vs) head += k + ": " + v + "\r\n";
        }
        head += "\r\n";
        if (r.body == Request::Body::Fixed) head += r.fixed;
        sent_ = !streaming_;
        c_->s->write_all(head, dl);
    }
    ~H1Exchange() override { H1Exchange::close(); }

    void write(const char* p, std::size_t n, Deadline dl) override {
        if (!streaming_ || sent_) throw NetError(NetError::Kind::Closed, "xhttp: request body closed");
        if (!n) return;
        char size[24];
        std::snprintf(size, sizeof size, "%zx\r\n", n);
        std::string f = size;
        f.append(p, n);
        f += "\r\n";
        c_->s->write_all(f, dl);
    }
    void finish(Deadline dl) override {
        if (sent_ || !c_) return;
        sent_ = true;
        c_->s->write_all(std::string("0\r\n\r\n"), dl);
    }
    int status(Deadline dl) override {
        read_head(dl);
        return status_;
    }
    int status_now() override { return status_; }
    std::size_t read(void* buf, std::size_t n, Deadline dl) override {
        read_head(dl);
        auto* out = static_cast<char*>(buf);
        while (!done_) {
            switch (framing_) {
            case Framing::None:
                done_ = true;
                break;
            case Framing::Length: {
                if (remain_ == 0) {
                    done_ = true;
                    break;
                }
                if (c_->rbuf.empty() && !fill(dl)) fail("xhttp: h1 response body truncated");
                const auto k = std::min<std::uint64_t>({n, remain_, c_->rbuf.size()});
                std::memcpy(out, c_->rbuf.data(), k);
                c_->rbuf.erase(0, k);
                remain_ -= k;
                if (remain_ == 0) done_ = true;
                return k;
            }
            case Framing::Eof: {
                if (c_->rbuf.empty() && !fill(dl)) {
                    done_ = true;
                    reusable_ = false;
                    break;
                }
                const auto k = std::min(n, c_->rbuf.size());
                std::memcpy(out, c_->rbuf.data(), k);
                c_->rbuf.erase(0, k);
                return k;
            }
            case Framing::Chunked: {
                if (remain_ > 0) {
                    if (c_->rbuf.empty() && !fill(dl)) fail("xhttp: h1 chunk truncated");
                    const auto k = std::min<std::uint64_t>({n, remain_, c_->rbuf.size()});
                    std::memcpy(out, c_->rbuf.data(), k);
                    c_->rbuf.erase(0, k);
                    remain_ -= k;
                    if (remain_ == 0) need_crlf_ = true;
                    return k;
                }
                if (need_crlf_) {
                    while (c_->rbuf.size() < 2)
                        if (!fill(dl)) fail("xhttp: h1 chunk truncated");
                    if (c_->rbuf.compare(0, 2, "\r\n") != 0) fail("xhttp: malformed h1 chunk");
                    c_->rbuf.erase(0, 2);
                    need_crlf_ = false;
                }
                auto line = take_line(dl);
                const auto semi = line.find(';');
                if (semi != std::string::npos) line.resize(semi);
                std::uint64_t size = 0;
                try {
                    std::size_t used = 0;
                    size = std::stoull(trim(line), &used, 16);
                    if (used != trim(line).size()) throw std::invalid_argument("x");
                } catch (...) {
                    fail("xhttp: malformed h1 chunk size");
                }
                if (size == 0) {
                    while (!take_line(dl).empty()) {
                    }
                    done_ = true;
                    break;
                }
                remain_ = size;
                break;
            }
            }
        }
        return 0;
    }
    void close() override {
        if (!c_) return;
        if (sent_ && done_ && reusable_ && pool_) {
            pool_->give_back(std::move(c_));
            return;
        }
        try {
            c_->s->close();
        } catch (...) {
        }
        c_.reset();
    }
    std::string remote_address() const override { return remote_; }

private:
    enum class Framing { None, Length, Chunked, Eof };

    bool fill(Deadline dl) {
        char tmp[32768];
        const auto k = c_->s->read_some(tmp, sizeof tmp, dl);
        if (k == 0) return false;
        c_->rbuf.append(tmp, k);
        return true;
    }
    std::string take_line(Deadline dl) {
        for (;;) {
            const auto eol = c_->rbuf.find("\r\n");
            if (eol != std::string::npos) {
                auto line = c_->rbuf.substr(0, eol);
                c_->rbuf.erase(0, eol + 2);
                return line;
            }
            if (c_->rbuf.size() > 65536) fail("xhttp: h1 line too long");
            if (!fill(dl)) fail("xhttp: h1 response truncated");
        }
    }
    void read_head(Deadline dl) {
        while (status_ == 0) {
            if (!c_) throw NetError(NetError::Kind::Closed, "xhttp: exchange closed");
            std::size_t end;
            while ((end = c_->rbuf.find("\r\n\r\n")) == std::string::npos) {
                if (c_->rbuf.size() > 65536) fail("xhttp: h1 response header too long");
                if (!fill(dl)) fail("xhttp: connection closed before the response");
            }
            const std::string head = c_->rbuf.substr(0, end + 2);
            c_->rbuf.erase(0, end + 4);
            const int code = http_status(head);
            if (code <= 0) fail("xhttp: malformed h1 response");
            if (code < 200) continue;  // 100 Continue and friends
            status_ = code;
            std::uint64_t length = 0;
            bool has_length = false, chunked = false;
            std::size_t pos = head.find("\r\n") + 2;
            while (pos < head.size()) {
                const auto eol = head.find("\r\n", pos);
                const auto line = head.substr(pos, eol - pos);
                pos = eol + 2;
                const auto colon = line.find(':');
                if (colon == std::string::npos) continue;
                const auto name = lower(trim(line.substr(0, colon)));
                const auto value = lower(trim(line.substr(colon + 1)));
                if (name == "transfer-encoding" && value.find("chunked") != std::string::npos) chunked = true;
                if (name == "content-length") {
                    try {
                        length = std::stoull(value);
                        has_length = true;
                    } catch (...) {
                        fail("xhttp: bad h1 content-length");
                    }
                }
                if (name == "connection" && value.find("close") != std::string::npos) reusable_ = false;
            }
            if (head_request_ || code == 204 || code == 304) framing_ = Framing::None;
            else if (chunked) framing_ = Framing::Chunked;
            else if (has_length) {
                framing_ = Framing::Length;
                remain_ = length;
            } else {
                framing_ = Framing::Eof;
                reusable_ = false;
            }
        }
    }

    std::shared_ptr<H1Pool> pool_;
    std::unique_ptr<H1Conn> c_;
    std::string remote_;
    bool streaming_, head_request_;
    bool sent_ = false, done_ = false, reusable_ = true, need_crlf_ = false;
    int status_ = 0;
    Framing framing_ = Framing::None;
    std::uint64_t remain_ = 0;
};

class H1Transport final : public Transport {
public:
    explicit H1Transport(Endpoint e) : pool_(std::make_shared<H1Pool>(std::move(e))) {}
    H1Transport(Endpoint e, StreamPtr warm) : pool_(std::make_shared<H1Pool>(std::move(e), std::move(warm))) {}
    ExchangePtr start(const Request& r, Deadline dl) override {
        return std::make_unique<H1Exchange>(pool_, pool_->take(dl), r, dl);
    }

private:
    std::shared_ptr<H1Pool> pool_;
};

// ------------------------------------------------------------------ HTTP/3

#ifdef MIAOSPEED_HAVE_QUIC
class H3Exchange final : public Exchange {
public:
    explicit H3Exchange(std::unique_ptr<h3::Request> r) : r_(std::move(r)) {}
    ~H3Exchange() override { H3Exchange::close(); }
    void write(const char* p, std::size_t n, Deadline dl) override { r_->write(std::string_view(p, n), dl); }
    void finish(Deadline dl) override { r_->finish(dl); }
    int status(Deadline dl) override { return r_->status(dl); }
    int status_now() override { return r_ ? r_->status_now() : 0; }
    std::size_t read(void* buf, std::size_t n, Deadline dl) override { return r_->read(buf, n, dl); }
    void close() override {
        if (r_) r_->close();
        r_.reset();
    }
    std::string remote_address() const override { return r_ ? r_->remote_address() : std::string(); }

private:
    std::unique_ptr<h3::Request> r_;
};

class H3Transport final : public Transport {
public:
    explicit H3Transport(Endpoint e) : e_(std::move(e)) {}
    ExchangePtr start(const Request& r, Deadline dl) override {
        std::unique_lock lk(mu_, dl);
        if (!lk.owns_lock()) throw NetError(NetError::Kind::Timeout, "xhttp: h3 transport deadline");
        if (!conn_ || !conn_->usable()) conn_ = h3::connect(e_.opts, e_.server, e_.port, e_.tls, e_.keep_alive, dl);
        h3::Head head;
        head.method = r.method;
        head.authority = r.authority;
        head.path = r.request_uri();
        for (const auto& [k, vs] : r.headers.entries()) {
            const auto name = lower(k);
            if (name == "host" || name == "connection" || name == "transfer-encoding" || name == "keep-alive" ||
                name == "content-length")
                continue;
            for (const auto& v : vs) head.headers.emplace_back(name, v);
        }
        if (!r.headers.has("User-Agent")) head.headers.emplace_back("user-agent", "Go-http-client/3");
        if (r.body == Request::Body::Fixed && (!r.fixed.empty() || r.method != "GET"))
            head.headers.emplace_back("content-length", std::to_string(r.fixed.size()));
        std::optional<std::string> body;
        if (r.body == Request::Body::Fixed) body = r.fixed;
        else if (r.body == Request::Body::None) body = std::string();
        return std::make_unique<H3Exchange>(conn_->request(head, body, dl));
    }

private:
    Endpoint e_;
    std::timed_mutex mu_;
    std::shared_ptr<h3::Connection> conn_;
};
#endif

TransportPtr make_transport(const Endpoint& e) {
    switch (e.version) {
    case Version::H1:
        return std::make_shared<H1Transport>(e);
    case Version::H3:
#ifdef MIAOSPEED_HAVE_QUIC
        return std::make_shared<H3Transport>(e);
#else
        fail("xhttp HTTP/3 needs a build with QUIC support");
#endif
    case Version::H2:
        break;
    }
    return std::make_shared<H2Transport>(e);
}

// XMUX accounts for tunnel acquisitions, not the number of HTTP requests
// produced by a tunnel (e.g. a packet-up GET and its many POSTs).
class ReusePool : public std::enable_shared_from_this<ReusePool> {
    struct Entry {
        TransportPtr transport;
        Deadline born;
        std::optional<std::int64_t> requests, seconds;
        std::int64_t active = 0, reuses = 0, reuse_limit = 0;

        bool exhausted(Deadline now) const {
            return (requests && *requests <= 0) || (reuse_limit && reuses >= reuse_limit) ||
                   (seconds && std::chrono::duration_cast<std::chrono::seconds>(now - born).count() >= *seconds);
        }
    };

    class Lease final : public Transport {
    public:
        Lease(std::weak_ptr<ReusePool> pool, std::shared_ptr<Entry> entry)
            : pool_(std::move(pool)), entry_(std::move(entry)) {}
        ~Lease() override {
            if (auto pool = pool_.lock()) pool->release(entry_);
        }
        ExchangePtr start(const Request& r, Deadline dl) override { return entry_->transport->start(r, dl); }

    private:
        std::weak_ptr<ReusePool> pool_;
        std::shared_ptr<Entry> entry_;
    };

public:
    ReusePool(Endpoint endpoint, const ReuseConfig& cfg)
        : endpoint_(std::move(endpoint)), cfg_(cfg), concurrency_(cfg_.max_concurrency.rand()),
          connections_(cfg_.max_connections.rand()) {}

    TransportPtr take() {
        // Keep retired entries alive until the pool lock is released.
        std::vector<std::shared_ptr<Entry>> retired;
        std::lock_guard lk(mu_);
        const auto now = net::Clock::now();
        for (auto it = entries_.begin(); it != entries_.end();) {
            if ((*it)->active == 0 && (*it)->exhausted(now)) {
                retired.push_back(std::move(*it));
                it = entries_.erase(it);
            } else {
                ++it;
            }
        }

        auto best = entries_.end();
        if (connections_ == 0 || entries_.size() >= static_cast<std::uint64_t>(connections_)) {
            for (auto it = entries_.begin(); it != entries_.end(); ++it) {
                const auto& e = **it;
                if (e.exhausted(now) || (concurrency_ > 0 && e.active >= concurrency_)) continue;
                if (best == entries_.end() || e.active < (*best)->active) best = it;
            }
        }
        const bool reused = best != entries_.end();
        std::shared_ptr<Entry> e;
        if (reused) {
            e = *best;
        } else {
            // max-connections fills a target pool size. Like mihomo, we
            // open another transport if none can take a new tunnel.
            e = std::make_shared<Entry>();
            e->transport = make_transport(endpoint_);
            e->born = now;
            if (cfg_.c_max_reuse_times.max > 0) e->reuse_limit = cfg_.c_max_reuse_times.rand();
            if (cfg_.h_max_request_times.max > 0) e->requests = cfg_.h_max_request_times.rand();
            if (cfg_.h_max_reusable_secs.max > 0) e->seconds = cfg_.h_max_reusable_secs.rand();
            entries_.push_back(e);
        }
        auto lease = std::make_shared<Lease>(weak_from_this(), e);
        if (reused && e->reuse_limit) ++e->reuses;
        if (e->requests && *e->requests > 0) --*e->requests;
        ++e->active;
        return lease;
    }

private:
    void release(const std::shared_ptr<Entry>& entry) {
        std::lock_guard lk(mu_);
        if (--entry->active == 0 && entry->exhausted(net::Clock::now())) std::erase(entries_, entry);
    }

    const Endpoint endpoint_;
    const ReuseConfig cfg_;
    const std::int64_t concurrency_, connections_;
    std::mutex mu_;
    std::vector<std::shared_ptr<Entry>> entries_;
};

// ------------------------------------------------------------------- modes

class StreamOne final : public net::Stream {
public:
    StreamOne(TransportPtr t, ExchangePtr ex) : t_(std::move(t)), ex_(std::move(ex)) {}
    ~StreamOne() override { StreamOne::close(); }
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        check(dl);
        return ex_->read(buf, n, dl);
    }
    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        if (!ex_) throw NetError(NetError::Kind::Closed, "xhttp: stream closed");
        if (const int st = ex_->status_now(); st && (st < 200 || st >= 300))
            fail("xhttp stream-one bad status: " + status_text(st));
        ex_->write(static_cast<const char*>(buf), n, dl);
    }
    void close() override {
        if (ex_) {
            try {
                ex_->finish(net::after_ms(200));
            } catch (...) {
            }
            ex_->close();
        }
        ex_.reset();
        t_.reset();
    }
    std::string remote_address() const override { return ex_ ? ex_->remote_address() : std::string(); }

private:
    void check(Deadline dl) {
        if (!ex_) throw NetError(NetError::Kind::Closed, "xhttp: stream closed");
        if (checked_) return;
        const int st = ex_->status(dl);
        if (st < 200 || st >= 300) fail("xhttp stream-one bad status: " + status_text(st));
        checked_ = true;
    }
    TransportPtr t_;
    ExchangePtr ex_;
    bool checked_ = false;
};

class StreamUp final : public net::Stream {
public:
    StreamUp(TransportPtr up, TransportPtr down, ExchangePtr d, ExchangePtr u)
        : up_(std::move(up)), down_(std::move(down)), d_(std::move(d)), u_(std::move(u)) {}
    ~StreamUp() override { StreamUp::close(); }
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        if (!d_) throw NetError(NetError::Kind::Closed, "xhttp: stream closed");
        if (!checked_) {
            const int st = d_->status(dl);
            if (st != 200) fail("xhttp stream-up download bad status: " + status_text(st));
            checked_ = true;
        }
        return d_->read(buf, n, dl);
    }
    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        if (!u_) throw NetError(NetError::Kind::Closed, "xhttp: stream closed");
        if (const int st = u_->status_now(); st && (st < 200 || st >= 300))
            fail("xhttp stream-up upload bad status: " + status_text(st));
        u_->write(static_cast<const char*>(buf), n, dl);
    }
    void close() override {
        if (u_) {
            try {
                u_->finish(net::after_ms(200));
            } catch (...) {
            }
            u_->close();
            u_.reset();
        }
        if (d_) d_->close();
        d_.reset();
        up_.reset();
        down_.reset();
    }
    std::string remote_address() const override { return d_ ? d_->remote_address() : std::string(); }

private:
    TransportPtr up_, down_;
    ExchangePtr d_, u_;
    bool checked_ = false;
};

class PacketUp final : public net::Stream {
public:
    PacketUp(TransportPtr up, TransportPtr down, ExchangePtr d, Config cfg, std::string session,
             std::size_t max_each, Range interval)
        : up_(std::move(up)), down_(std::move(down)), d_(std::move(d)), cfg_(std::move(cfg)),
          session_(std::move(session)), max_each_(std::max<std::size_t>(1, max_each)), interval_(interval) {}
    ~PacketUp() override { PacketUp::close(); }
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        if (!d_) throw NetError(NetError::Kind::Closed, "xhttp: stream closed");
        if (!checked_) {
            const int st = d_->status(dl);
            if (st != 200) fail("xhttp packet-up download bad status: " + status_text(st));
            checked_ = true;
        }
        return d_->read(buf, n, dl);
    }
    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        if (!d_) throw NetError(NetError::Kind::Closed, "xhttp: stream closed");
        if (!error_.empty()) fail(error_);
        const auto* p = static_cast<const char*>(buf);
        while (n) {
            const auto take = std::min(n, max_each_);
            post(std::string_view(p, take), dl);
            p += take;
            n -= take;
        }
    }
    void close() override {
        if (d_) d_->close();
        d_.reset();
        up_.reset();
        down_.reset();
    }
    std::string remote_address() const override { return d_ ? d_->remote_address() : std::string(); }

private:
    void post(std::string_view data, Deadline dl) {
        // sc-min-posts-interval-ms: keep consecutive uploads apart.
        if (posted_) {
            const auto wait = last_ + std::chrono::milliseconds(interval_.rand());
            const auto until = std::min<net::Clock::time_point>(wait, dl);
            if (until > net::Clock::now()) std::this_thread::sleep_until(until);
        }
        last_ = net::Clock::now();
        posted_ = true;
        const Request r = packet_request(cfg_, session_, std::to_string(seq_++), data);
        auto ex = up_->start(r, dl);
        const int st = ex->status(dl);
        char discard[4096];
        while (ex->read(discard, sizeof discard, dl) != 0) {
        }
        ex->close();
        if (st != 200) {
            error_ = "xhttp packet-up bad status: " + status_text(st);
            fail(error_);
        }
    }

    TransportPtr up_, down_;
    ExchangePtr d_;
    Config cfg_;
    std::string session_;
    std::size_t max_each_;
    Range interval_;
    std::uint64_t seq_ = 0;
    bool checked_ = false, posted_ = false;
    net::Clock::time_point last_{};
    std::string error_;
};

// ------------------------------------------------------------------ parsing

Config read_config(const Opts& x) {
    Config c;
    c.path = x.str("path");
    c.host = x.str("host");
    c.mode = x.str("mode");
    for (const auto& [k, v] : x.map("headers")) c.headers.emplace_back(k, v);
    c.no_grpc_header = x.boolean("no-grpc-header");
    c.x_padding_bytes = x.str("x-padding-bytes");
    c.obfs_mode = x.boolean("x-padding-obfs-mode");
    c.padding_key = x.str("x-padding-key");
    c.padding_header = x.str("x-padding-header");
    c.padding_placement = x.str("x-padding-placement");
    c.padding_method = x.str("x-padding-method");
    c.uplink_method = x.str("uplink-http-method");
    c.session_placement = x.str("session-placement");
    c.session_key = x.str("session-key");
    c.session_table = x.str("session-table");
    c.session_length = x.str("session-length");
    c.seq_placement = x.str("seq-placement");
    c.seq_key = x.str("seq-key");
    c.uplink_data_placement = x.str("uplink-data-placement");
    c.uplink_data_key = x.str("uplink-data-key");
    c.uplink_chunk_size = x.str("uplink-chunk-size");
    c.sc_max_each_post_bytes = x.str("sc-max-each-post-bytes");
    c.sc_min_posts_interval_ms = x.str("sc-min-posts-interval-ms");
    return c;
}

std::optional<ReuseConfig> read_reuse(const Opts& r) {
    if (!r.valid()) return std::nullopt;
    return ReuseConfig{
        checked_range(r.str("max-concurrency"), "0", "max-concurrency"),
        checked_range(r.str("max-connections"), "0", "max-connections"),
        checked_range(r.str("c-max-reuse-times"), "0", "c-max-reuse-times"),
        checked_range(r.str("h-max-request-times"), "0", "h-max-request-times"),
        checked_range(r.str("h-max-reusable-secs"), "0", "h-max-reusable-secs"),
        r.integer("h-keep-alive-period"),
    };
}

std::string request_host(const std::string& host, const std::string& servername, const std::string& server) {
    if (!host.empty()) return host;
    std::string h = servername.empty() ? server : servername;
    if (h.find(':') != std::string::npos && h.front() != '[') h = "[" + h + "]";
    return h;
}

Version version_of(const std::vector<std::string>& alpn) {
    if (alpn.size() == 1 && alpn[0] == "h3") return Version::H3;
    if (alpn.size() == 1 && alpn[0] == "http/1.1") return Version::H1;
    return Version::H2;
}

Endpoint make_endpoint(const Opts& o, const std::string& server, std::uint16_t port, TlsConfig tls,
                       const std::optional<ReuseConfig>& reuse) {
    Endpoint e;
    e.opts = o;
    e.server = server;
    e.port = port;
    e.version = version_of(tls.alpn);
    if (e.version == Version::H3) {
        if (!tls.enabled) fail("xhttp HTTP/3 requires TLS");
        if (tls.reality.enabled) fail("xhttp HTTP/3 does not support REALITY");
        tls.alpn = {"h3"};
    } else if (e.version == Version::H2) {
        tls.alpn = {"h2"};
    }
    e.tls = std::move(tls);
    const auto period = reuse ? reuse->h_keep_alive_period : 0;
    // mihomo's HTTP/1.1 transport has no periodic protocol PING.
    if (e.version != Version::H1 && period >= 0)
        e.keep_alive = std::chrono::seconds(period ? std::min<std::int64_t>(period, INT32_MAX)
                                                  : (e.version == Version::H3 ? 10 : 45));
    return e;
}

}  // namespace

Plan parse_plan(const Opts& o, const std::string& server, std::uint16_t port, const TlsConfig& tls) {
    const Opts x = o.sub("xhttp-opts");
    Plan p;
    p.upload = read_config(x);
    p.upload.host = request_host(p.upload.host, o.str("servername"), server);
    p.up_reuse = read_reuse(x.sub("reuse-settings"));
    p.up = make_endpoint(o, server, port, tls, p.up_reuse);
    const YAML::Node ds = x.valid() ? x.node()["download-settings"] : YAML::Node();
    const bool has_download = ds.IsDefined() && !ds.IsNull();
    if (has_download) {
        if (!ds.IsMap()) fail("xhttp: download-settings must be a mapping");
        if (p.upload.mode == "stream-one") fail("xhttp mode \"stream-one\" cannot be used with download-settings");
        const Opts d(ds);
        YAML::Node merged = YAML::Clone(o.node());
        merged["server"] = server;
        merged["port"] = port;
        for (const auto& kv : ds) {
            const auto key = kv.first.as<std::string>();
            if (key == "path" || key == "host" || key == "headers" || key == "reuse-settings") continue;
            merged[key] = YAML::Clone(kv.second);
        }
        const Opts mo(merged);
        const std::string dserver = mo.str("server");
        TlsConfig dtls = parse_tls(mo, dserver);
        if (!dtls.enabled && dtls.reality.enabled) fail("xhttp download-settings: REALITY requires TLS");
        // download-settings may override the TLS modes of the main config.
        std::string dmode;
        if (auto e = parse_tls_security(mo, dtls, true, &dmode); !e.empty())
            fail(e.rfind("security modes", 0) == 0 ? "xhttp download-settings " + e : e);
        if (!dmode.empty() && dmode != "REALITY" && !dtls.enabled)
            fail("xhttp download-settings: " + dmode + " requires TLS");
        Config dc = p.upload;
        if (d.has("path")) dc.path = d.str("path");
        if (d.has("headers")) {
            dc.headers.clear();
            for (const auto& [k, v] : d.map("headers")) dc.headers.emplace_back(k, v);
        }
        dc.host = request_host(d.has("host") ? d.str("host") : x.str("host"), mo.str("servername"), dserver);
        p.down_reuse = read_reuse(d.sub("reuse-settings"));
        if (!p.down_reuse) p.down_reuse = p.up_reuse;
        p.down = make_endpoint(mo, dserver, static_cast<std::uint16_t>(mo.integer("port")), std::move(dtls), p.down_reuse);
        p.download_cfg = std::move(dc);
    }

    // Config.EffectiveMode
    std::string mode = p.upload.mode.empty() ? "auto" : p.upload.mode;
    if (mode == "auto") mode = tls.reality.enabled ? (has_download ? "stream-up" : "stream-one") : "packet-up";
    if (mode != "stream-one" && mode != "stream-up" && mode != "packet-up")
        fail("xhttp mode " + mode + " is not implemented yet");
    p.mode = mode;

    // Ranges that NewClient and the request builders check.
    p.max_each_post = checked_range(p.upload.sc_max_each_post_bytes, "1000000", "sc-max-each-post-bytes");
    if (p.max_each_post.max == 0) fail("invalid sc-max-each-post-bytes: must be greater than zero");
    p.min_interval = checked_range(p.upload.sc_min_posts_interval_ms, "30", "sc-min-posts-interval-ms");
    if (p.min_interval.max == 0) fail("invalid sc-min-posts-interval-ms: must be greater than zero");
    session_generator(p.upload);
    checked_range(p.upload.x_padding_bytes, "100-1000", "x-padding-bytes");
    p.upload.uplink_chunk_size_n();
    return p;
}

struct Client::State {
    explicit State(Plan config) : plan(std::move(config)) {
        if (plan.up_reuse) up = std::make_shared<ReusePool>(plan.up, *plan.up_reuse);
        if (plan.down && plan.down_reuse) down = std::make_shared<ReusePool>(*plan.down, *plan.down_reuse);
    }

    Plan plan;
    std::shared_ptr<ReusePool> up, down;
};

Client::Client(Plan plan) : state_(std::make_unique<State>(std::move(plan))) {}
Client::~Client() = default;

StreamPtr Client::dial(Deadline dl) const {
    const Plan& p = state_->plan;
    const auto up = state_->up ? state_->up->take() : make_transport(p.up);
    if (p.mode == "stream-one") {
        auto ex = up->start(stream_request(p.upload, p.upload.uplink_method_n(), "", true), dl);
        return std::make_unique<StreamOne>(up, std::move(ex));
    }
    const auto down = p.down ? (state_->down ? state_->down->take() : make_transport(*p.down)) : up;
    const Config& dcfg = p.download_cfg ? *p.download_cfg : p.upload;
    const std::string session = session_generator(p.upload)();
    // Open the download first so the server has the session before uploads.
    auto d = down->start(stream_request(dcfg, "GET", session, false), dl);
    if (p.mode == "stream-up") {
        auto u = up->start(stream_request(p.upload, p.upload.uplink_method_n(), session, true), dl);
        return std::make_unique<StreamUp>(up, down, std::move(d), std::move(u));
    }
    return std::make_unique<PacketUp>(up, down, std::move(d), p.upload, session,
                                      static_cast<std::size_t>(p.max_each_post.rand()), p.min_interval);
}

StreamPtr dial(const Plan& p, Deadline dl) { return Client(p).dial(dl); }

namespace {

class PostResponse final : public net::Stream {
public:
    explicit PostResponse(ExchangePtr exchange) : exchange_(std::move(exchange)) {}
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        if (!n) return 0;
        if (!exchange_) throw NetError(NetError::Kind::Closed, "http: POST response closed");
        return exchange_->read(buf, n, dl);
    }
    void write_all(const void*, std::size_t, Deadline) override { fail("http: POST response is read-only"); }
    void close() override { exchange_.reset(); }
    std::string remote_address() const override { return exchange_ ? exchange_->remote_address() : std::string(); }

private:
    ExchangePtr exchange_;
};

}  // namespace

struct PostClient::State {
    State(Endpoint e, std::size_t lanes) : endpoint(std::move(e)), h2_lanes(lanes) {}
    Endpoint endpoint;
    std::size_t h2_lanes;
    std::vector<TransportPtr> transports;
    std::size_t next = 0;
    std::timed_mutex mu;

    TransportPtr take(Deadline dl) {
        std::unique_lock lk(mu, dl);
        if (!lk.owns_lock()) throw NetError(NetError::Kind::Timeout, "http: POST transport deadline");
        if (transports.empty()) {
            auto initial = connect_endpoint(endpoint, dl);
            auto selected = endpoint;
            const auto* tls = dynamic_cast<net::TlsConn*>(initial.get());
            if (selected.version == Version::H1 || (tls && tls->negotiated_alpn() != "h2")) {
                if (tls && !tls->negotiated_alpn().empty() && tls->negotiated_alpn() != "http/1.1")
                    fail("http: unusable ALPN " + tls->negotiated_alpn());
                selected.tls.alpn = {"http/1.1"};
                transports.push_back(std::make_shared<H1Transport>(std::move(selected), std::move(initial)));
            } else {
                // Build the pool before publishing it so an exception
                // leaves the next POST free to try again.
                selected.tls.alpn = {"h2"};
                std::vector<TransportPtr> h2;
                h2.push_back(std::make_shared<H2Transport>(selected, std::move(initial), dl));
                for (std::size_t i = 1; i < h2_lanes; ++i)
                    h2.push_back(std::make_shared<H2Transport>(selected));
                transports = std::move(h2);
            }
        }
        auto result = transports[next];
        next = (next + 1) % transports.size();
        return result;
    }
};

PostClient::PostClient(Endpoint endpoint, std::size_t h2_pool_size)
    : state_(std::make_unique<State>(std::move(endpoint), h2_pool_size)) {}
PostClient::~PostClient() = default;

PostClient::Response PostClient::post(const std::string& authority, const std::string& request_target,
                                     const std::vector<std::pair<std::string, std::string>>& headers,
                                     std::string body, Deadline dl) {
    Request req;
    req.method = "POST";
    req.authority = authority;
    req.path = request_target;
    for (const auto& [name, value] : headers) req.headers.add(name, value);
    req.body = Request::Body::Fixed;
    req.fixed = std::move(body);
    auto response = state_->take(dl)->start(req, dl);
    const int status = response->status(dl);
    return {status, std::make_unique<PostResponse>(std::move(response))};
}

namespace {

class H1RoundTripper final : public RoundTripper {
public:
    explicit H1RoundTripper(StreamPtr conn) : pool_(std::make_shared<H1Pool>(Endpoint{})) {
        auto c = std::make_unique<H1Conn>();
        c->s = std::move(conn);
        pool_->give_back(std::move(c));
    }
    int round_trip(const Request& r, std::string* body, Deadline dl) override {
        H1Exchange ex(pool_, pool_->take(dl), r, dl);
        const int st = ex.status(dl);
        char buf[16384];
        for (;;) {
            const auto n = ex.read(buf, sizeof buf, dl);
            if (!n) break;
            if (body) body->append(buf, n);
        }
        return st;
    }

private:
    std::shared_ptr<H1Pool> pool_;
};

class H2RoundTripper final : public RoundTripper {
public:
    H2RoundTripper(StreamPtr conn, Deadline dl) : conn_(std::make_shared<H2Conn>(std::move(conn), dl)) {}
    int round_trip(const Request& r, std::string* body, Deadline dl) override {
        H2Exchange ex(conn_, conn_->submit(r, dl));
        const int st = ex.status(dl);
        char buf[16384];
        for (;;) {
            const auto n = ex.read(buf, sizeof buf, dl);
            if (!n) break;
            if (body) body->append(buf, n);
        }
        return st;
    }

private:
    std::shared_ptr<H2Conn> conn_;
};

}  // namespace

std::unique_ptr<RoundTripper> make_round_tripper(StreamPtr conn, Version v, Deadline dl) {
    if (v == Version::H2) return std::make_unique<H2RoundTripper>(std::move(conn), dl);
    if (v == Version::H1) return std::make_unique<H1RoundTripper>(std::move(conn));
    fail("xhttp: HTTP/3 needs its own connection");
}

}  // namespace ms::proxy::xhttp
