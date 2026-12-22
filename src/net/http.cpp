#include "net/http.hpp"

#include <zlib.h>

#include <algorithm>
#include <cctype>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <string_view>

#include "net/tls.hpp"

namespace ms::net {

namespace {

bool iequals(std::string_view a, std::string_view b) {
    auto lower = [](char c) { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c; };
    return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin(), [lower](char x, char y) {
               return lower(x) == lower(y);
           });
}

std::string trim(std::string s) {
    auto b = s.find_first_not_of(" \t");
    if (b == std::string::npos) return {};
    auto e = s.find_last_not_of(" \t\r\n");
    return s.substr(b, e - b + 1);
}

std::string_view trim_cookie(std::string_view s) {
    auto begin = s.find_first_not_of(" \t\r\n");
    if (begin == std::string_view::npos) return {};
    return s.substr(begin, s.find_last_not_of(" \t\r\n") - begin + 1);
}

bool valid_cookie_name(std::string_view s) {
    return !s.empty() && std::all_of(s.begin(), s.end(), [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
               std::string_view("!#$%&'*+-.^`_|~").find(c) != std::string_view::npos;
    });
}

bool valid_cookie_value(std::string_view s) {
    return std::all_of(s.begin(), s.end(), [](unsigned char c) {
        return c >= 0x20 && c < 0x7f && c != '"' && c != ';' && c != '\\';
    });
}

constexpr bool digit(char c) { return c >= '0' && c <= '9'; }

std::optional<std::intptr_t> cookie_max_age(std::string_view val) {
    if (val.empty()) return {};
    const bool leading_zero = val.front() == '0';
    if (val.front() == '+') {
        val.remove_prefix(1);  // std::from_chars only accepts a minus sign
        if (val.empty() || !digit(val.front())) return {};
    }
    std::intptr_t age = 0;
    const auto end = val.data() + val.size();
    auto result = std::from_chars(val.data(), end, age);
    if (result.ec != std::errc{} || result.ptr != end || (age != 0 && leading_zero)) return {};
    return age > 0 ? age : -1;
}

// The MST element of the two Go layouts accepts zone abbreviations. GMT and
// UTC are the HTTP forms; other valid abbreviations use UTC wall time here
// (like Go with an unknown zone), independent of the machine's local zone.
bool valid_cookie_zone(std::string_view zone) {
    if (zone == "GMT" || zone == "UTC") return true;
    if (zone.starts_with("UTC")) return false;
    const bool gmt = zone.starts_with("GMT");
    if (gmt) zone.remove_prefix(3);
    if (zone.size() >= (gmt ? 2u : 3u) && (zone.front() == '+' || zone.front() == '-')) {
        int hours = 0;
        for (char c : zone.substr(1)) {
            if (!digit(c)) return false;
            hours = hours * 10 + c - '0';
            if (hours > 23) return false;
        }
        return true;
    }
    if (gmt) return false;
    if (zone == "ChST" || zone == "MeST" || zone == "WITA") return true;
    return (zone.size() == 3 || ((zone.size() == 4 || zone.size() == 5) && zone.back() == 'T')) &&
           std::all_of(zone.begin(), zone.end(), [](char c) { return c >= 'A' && c <= 'Z'; });
}

std::optional<CookieExpiry> parse_cookie_expiry(std::string_view s) {
    using namespace std::chrono;
    // Match "Mon, 02 Jan 2006 15:04:05 MST" and the legacy 02-Jan-2006
    // variant. Weekday is validated but deliberately not checked against the
    // date. Use a calendar rather than locale-dependent date parsing.
    auto literal = [&s](char c) {
        if (s.empty() || s.front() != c) return false;
        s.remove_prefix(1);
        if (c == ' ') s.remove_prefix(std::min(s.find_first_not_of(' '), s.size()));
        return true;
    };
    auto number = [&s](int width) {
        int n = 0;
        while (width-- > 0) {
            if (s.empty() || !digit(s.front())) return -1;
            n = n * 10 + s.front() - '0';
            s.remove_prefix(1);
        }
        return n;
    };
    auto name = [&s](const auto& names) {
        if (s.size() < 3) return 0;
        int i = 0;
        const auto prefix = s.substr(0, 3);
        for (const char* n : names) {
            ++i;
            if (!iequals(prefix, n)) continue;
            s.remove_prefix(3);
            return i;
        }
        return 0;
    };

    static constexpr const char* weekdays[] = {"Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"};
    static constexpr const char* months[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                             "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    if (!name(weekdays) || !literal(',') || !literal(' ')) return {};
    const int d = number(2);
    const char sep = s.starts_with('-') ? '-' : ' ';
    if (d < 0 || !literal(sep)) return {};
    const int m = name(months);
    if (!m || !literal(sep)) return {};
    const int y = number(4);
    if (y < 0 || !literal(' ')) return {};
    const int h = number(s.size() > 1 && digit(s[1]) ? 2 : 1);
    if (h < 0 || h > 23 || !literal(':')) return {};
    const int min = number(2);
    if (min < 0 || min > 59 || !literal(':')) return {};
    const int sec = number(2);
    if (sec < 0 || sec > 59) return {};
    int ns = 0;
    if (s.starts_with('.') || s.starts_with(',')) {
        s.remove_prefix(1);
        const auto len = std::min(s.find_first_not_of("0123456789"), s.size());
        if (len == 0) return {};
        const auto digits = std::min<std::size_t>(9, len);
        for (std::size_t i = 0; i < 9; ++i) ns = ns * 10 + (i < digits ? s[i] - '0' : 0);
        s.remove_prefix(len);
    }
    if (!literal(' ') || !valid_cookie_zone(s)) return {};
    const auto date = year(y) / m / d;
    if (!date.ok()) return {};
    const auto t = sys_days(date) + hours(h) + minutes(min) + seconds(sec);
    return CookieExpiry{t.time_since_epoch().count(), ns};
}

std::string format_cookie_expiry(const CookieExpiry& t, char separator) {
    using namespace std::chrono;
    const auto time = sys_seconds(seconds(t.unix_seconds));
    const auto day = floor<days>(time);
    const year_month_day date(day);
    const hh_mm_ss clock(time - day);
    char buf[32];
    std::snprintf(buf, sizeof buf, "%04d-%02u-%02u%c%02d:%02d:%02d", int(date.year()), unsigned(date.month()),
                  unsigned(date.day()), separator, int(clock.hours().count()), int(clock.minutes().count()),
                  int(clock.seconds().count()));
    std::string out(buf);
    if (t.nanosecond != 0) {
        std::snprintf(buf, sizeof buf, ".%09d", t.nanosecond);
        out += buf;
        out.erase(out.find_last_not_of('0') + 1);
    }
    return out;
}

}  // namespace

std::string CookieExpiry::rfc3339() const { return format_cookie_expiry(*this, 'T') + 'Z'; }
std::string CookieExpiry::to_string() const { return format_cookie_expiry(*this, ' ') + " +0000 UTC"; }

std::string canonical_header_key(const std::string& k) {
    std::string out = k;
    bool upper = true;
    for (auto& c : out) {
        if (c == ' ' || c == '_') return k;  // Go leaves invalid keys untouched
        c = upper ? static_cast<char>(std::toupper(static_cast<unsigned char>(c)))
                  : static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        upper = c == '-';
    }
    return out;
}

Dialer system_dialer() {
    return [](const std::string& host, std::uint16_t port, Network nw, Deadline dl) {
        DialOptions o;
        o.network = nw;
        return tcp_connect(host, port, dl, o);
    };
}

std::string HttpResponse::header(const std::string& name) const {
    for (const auto& [k, v] : headers)
        if (iequals(k, name)) return v;
    return {};
}

std::vector<std::string> HttpResponse::header_values(const std::string& name) const {
    std::vector<std::string> out;
    for (const auto& [k, v] : headers)
        if (iequals(k, name)) out.push_back(v);
    return out;
}

std::vector<Cookie> HttpResponse::cookies() const {
    const auto lines = header_values("Set-Cookie");
    // net/http drops the whole slice when the default response-cookie limit
    // is exceeded, counting even lines that would otherwise be malformed.
    if (lines.size() > 3000) return {};
    std::vector<Cookie> out;
    for (const auto& line : lines) {
        std::string_view rest = trim_cookie(line);
        auto next = [&rest]() {
            const auto semi = rest.find(';');
            const auto part = trim_cookie(rest.substr(0, semi));
            rest = semi == std::string_view::npos ? std::string_view{} : rest.substr(semi + 1);
            return part;
        };
        const auto first = next();
        const auto eq = first.find('=');
        if (eq == std::string_view::npos) continue;
        const auto name = trim_cookie(first.substr(0, eq));
        if (!valid_cookie_name(name)) continue;
        auto value = first.substr(eq + 1);
        Cookie c;
        c.quoted = value.size() >= 2 && value.front() == '"' && value.back() == '"';
        if (c.quoted) value = value.substr(1, value.size() - 2);
        if (!valid_cookie_value(value)) continue;
        c.name = name;
        c.value = value;
        c.raw = line;
        while (!rest.empty()) {
            const auto part = next();
            if (part.empty()) continue;
            const auto split = part.find('=');
            const auto key = part.substr(0, split);
            const auto val = split == std::string_view::npos ? std::string_view{} : part.substr(split + 1);
            if (!std::all_of(key.begin(), key.end(), [](unsigned char b) { return b >= 0x20 && b < 0x7f; })) continue;
            if (!valid_cookie_value(val)) {
                c.unparsed.emplace_back(part);
                continue;
            }
            if (iequals(key, "samesite")) {
                c.same_site = iequals(val, "lax") ? 2 : iequals(val, "strict") ? 3 : iequals(val, "none") ? 4 : 1;
            } else if (iequals(key, "secure")) {
                c.secure = true;
            } else if (iequals(key, "httponly")) {
                c.http_only = true;
            } else if (iequals(key, "partitioned")) {
                c.partitioned = true;
            } else if (iequals(key, "path")) {
                c.path = val;
            } else if (iequals(key, "domain")) {
                c.domain = val;
            } else if (iequals(key, "max-age")) {
                if (const auto age = cookie_max_age(val)) c.max_age = *age;
                else c.unparsed.emplace_back(part);
            } else if (iequals(key, "expires")) {
                c.raw_expires = val;
                const auto expires = parse_cookie_expiry(val);
                c.expires = expires.value_or(CookieExpiry{});
                if (!expires) c.unparsed.emplace_back(part);
            } else {
                c.unparsed.emplace_back(part);
            }
        }
        out.push_back(std::move(c));
    }
    return out;
}

std::string gunzip(const std::string& in, std::size_t limit) {
    z_stream zs{};
    if (inflateInit2(&zs, 16 + MAX_WBITS) != Z_OK) throw NetError(NetError::Kind::Protocol, "gzip: init failed");
    zs.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(in.data()));
    zs.avail_in = static_cast<uInt>(in.size());
    std::string out;
    char buf[32768];
    int rc = Z_OK;
    while (rc != Z_STREAM_END) {
        zs.next_out = reinterpret_cast<Bytef*>(buf);
        zs.avail_out = sizeof buf;
        rc = inflate(&zs, Z_NO_FLUSH);
        if (rc != Z_OK && rc != Z_STREAM_END) {
            inflateEnd(&zs);
            throw NetError(NetError::Kind::Protocol, "gzip: invalid data");
        }
        out.append(buf, sizeof buf - zs.avail_out);
        if (out.size() > limit) {
            inflateEnd(&zs);
            throw NetError(NetError::Kind::Protocol, "http: body too large");
        }
        if (rc == Z_OK && zs.avail_in == 0 && zs.avail_out != 0) break;
    }
    inflateEnd(&zs);
    return out;
}

// ---------------------------------------------------------- HttpConnection --

void HttpConnection::write_request(const std::string& method, const Url& u, const HeaderList& headers,
                                   const std::string& body, Deadline dl, bool chunked_body) {
    std::string req = method + " " + u.request_target() + " HTTP/1.1\r\n";
    bool hasHost = false, hasUA = false, hasLen = false;
    for (const auto& [k, v] : headers) {
        if (iequals(k, "Host")) hasHost = true;
        if (iequals(k, "User-Agent")) hasUA = true;
        if (iequals(k, "Content-Length") || iequals(k, "Transfer-Encoding")) hasLen = true;
    }
    if (!hasHost) req += "Host: " + u.host_header() + "\r\n";
    if (!hasUA) req += "User-Agent: Go-http-client/1.1\r\n";
    for (const auto& [k, v] : headers) req += k + ": " + v + "\r\n";
    if (chunked_body) {
        req += "Transfer-Encoding: chunked\r\n";
    } else if (!hasLen && (!body.empty() || method == "POST" || method == "PUT" || method == "PATCH")) {
        req += "Content-Length: " + std::to_string(body.size()) + "\r\n";
    }
    req += "\r\n";
    req += body;
    s_->write_all(req, dl);
}

void HttpConnection::write_chunk(const void* data, std::size_t n, Deadline dl) {
    char head[32];
    auto r = std::to_chars(head, head + sizeof head, n, 16);
    std::string frame(head, r.ptr);
    frame += "\r\n";
    if (n) frame.append(static_cast<const char*>(data), n);
    frame += "\r\n";
    if (n == 0) frame += "\r\n";
    s_->write_all(frame, dl);
}

bool HttpConnection::fill(Deadline dl) {
    if (pos_ > 0 && pos_ == buf_.size()) {
        buf_.clear();
        pos_ = 0;
    }
    char tmp[16384];
    std::size_t got = s_->read_some(tmp, sizeof tmp, dl);
    if (got == 0) return false;
    buf_.append(tmp, got);
    return true;
}

std::string HttpConnection::read_line(Deadline dl) {
    for (;;) {
        auto nl = buf_.find('\n', pos_);
        if (nl != std::string::npos) {
            std::string line = buf_.substr(pos_, nl - pos_);
            pos_ = nl + 1;
            if (!line.empty() && line.back() == '\r') line.pop_back();
            return line;
        }
        if (buf_.size() - pos_ > (1u << 20)) throw NetError(NetError::Kind::Protocol, "http: header line too long");
        if (!fill(dl)) throw NetError(NetError::Kind::Closed, "http: unexpected EOF");
    }
}

bool HttpConnection::read_head(HttpResponse& resp, Deadline dl, bool head_request) {
    if (pos_ >= buf_.size() && !fill(dl)) return false;
    for (;;) {
        std::string status = read_line(dl);
        auto sp = status.find(' ');
        if (sp == std::string::npos || status.rfind("HTTP/", 0) != 0)
            throw NetError(NetError::Kind::Protocol, "http: malformed HTTP response \"" + status + "\"");
        resp.proto = status.substr(0, sp);
        std::string rest = status.substr(sp + 1);
        int code = 0;
        std::from_chars(rest.data(), rest.data() + std::min<std::size_t>(3, rest.size()), code);
        resp.status_code = code;
        resp.status = rest;
        resp.headers.clear();
        for (;;) {
            std::string line = read_line(dl);
            if (line.empty()) break;
            auto colon = line.find(':');
            if (colon == std::string::npos) continue;
            resp.headers.emplace_back(canonical_header_key(trim(line.substr(0, colon))), trim(line.substr(colon + 1)));
        }
        if (code >= 100 && code < 200 && code != 101) continue;  // skip 1xx
        break;
    }
    remaining_ = 0;
    chunk_done_ = false;
    reading_trailers_ = false;
    trailers_.clear();
    const std::string te = resp.header("Transfer-Encoding");
    const std::string cl = resp.header("Content-Length");
    if (head_request || resp.status_code == 204 || resp.status_code == 304) {
        framing_ = Framing::None;
    } else if (!te.empty() && te.find("chunked") != std::string::npos) {
        framing_ = Framing::Chunked;
    } else if (!cl.empty()) {
        framing_ = Framing::Length;
        std::from_chars(cl.data(), cl.data() + cl.size(), remaining_);
    } else {
        framing_ = Framing::Close;
    }
    return true;
}

std::size_t HttpConnection::read_body(void* out, std::size_t n, Deadline dl) {
    auto take = [&](std::size_t max) -> std::size_t {
        // Headers may leave buffered body bytes. Once drained, read directly
        // into the caller's buffer without crossing a framing boundary.
        if (pos_ >= buf_.size() && n) return s_->read_some(out, std::min(max, n), dl);
        if (pos_ >= buf_.size() && !fill(dl)) return 0;
        std::size_t k = std::min({max, n, buf_.size() - pos_});
        std::memcpy(out, buf_.data() + pos_, k);
        pos_ += k;
        return k;
    };
    switch (framing_) {
        case Framing::None: return 0;
        case Framing::Close: return take(SIZE_MAX);
        case Framing::Length: {
            if (remaining_ == 0) return 0;
            std::size_t k = take(static_cast<std::size_t>(std::min<std::uint64_t>(remaining_, SIZE_MAX)));
            if (k == 0) throw NetError(NetError::Kind::Closed, "http: unexpected EOF reading body");
            remaining_ -= k;
            return k;
        }
        case Framing::Chunked: {
            if (chunk_done_) return 0;
            if (remaining_ == 0 && !reading_trailers_) {
                std::string line = read_line(dl);
                if (line.empty()) line = read_line(dl);  // CRLF after previous chunk
                auto semi = line.find(';');
                std::string hex = trim(line.substr(0, semi));
                std::uint64_t size = 0;
                auto r = std::from_chars(hex.data(), hex.data() + hex.size(), size, 16);
                if (r.ec != std::errc()) throw NetError(NetError::Kind::Protocol, "http: bad chunk size");
                reading_trailers_ = size == 0;
                remaining_ = size;
            }
            if (reading_trailers_) {
                for (;;) {
                    std::string t = read_line(dl);
                    if (t.empty()) break;
                    if (!capture_trailers_) continue;
                    auto colon = t.find(':');
                    if (colon == std::string::npos) continue;
                    if (trailers_.size() >= 64) throw NetError(NetError::Kind::Protocol, "http: too many trailers");
                    trailers_.emplace_back(canonical_header_key(trim(t.substr(0, colon))), trim(t.substr(colon + 1)));
                }
                reading_trailers_ = false;
                chunk_done_ = true;
                return 0;
            }
            std::size_t k = take(static_cast<std::size_t>(std::min<std::uint64_t>(remaining_, SIZE_MAX)));
            if (k == 0) throw NetError(NetError::Kind::Closed, "http: unexpected EOF in chunk");
            remaining_ -= k;
            return k;
        }
    }
    return 0;
}

std::string HttpConnection::read_body_all(Deadline dl, std::size_t limit) {
    std::string out;
    char tmp[16384];
    for (;;) {
        std::size_t k = read_body(tmp, sizeof tmp, dl);
        if (k == 0) break;
        out.append(tmp, k);
        if (out.size() > limit) throw NetError(NetError::Kind::Protocol, "http: body too large");
    }
    return out;
}

std::string HttpConnection::trailer(const std::string& name) const {
    for (const auto& [key, value] : trailers_)
        if (iequals(key, name)) return value;
    return {};
}

// --------------------------------------------------------------- requests --

StreamPtr open_http_stream(const Dialer& dial, const Url& u, Network network, const std::string& sni, Deadline dl) {
    if (u.scheme != "http" && u.scheme != "https")
        throw NetError(NetError::Kind::Protocol, "unsupported protocol scheme \"" + u.scheme + "\"");
    const std::uint16_t port = u.port_or_default();
    StreamPtr s = dial(u.host, port, network, dl);
    if (u.scheme == "https") {
        TlsOptions o;
        o.sni = sni.empty() ? u.host : sni;
        o.profile = TlsProfile::Probe;  // Go's http.Transport with a custom dialer: no ALPN
        s = tls_client(std::move(s), o, dl);
    }
    return s;
}

std::string resolve_reference(const Url& u, const std::string& loc) {
    if (loc.find("://") != std::string::npos) return loc;
    if (loc.rfind("//", 0) == 0) return u.scheme + ":" + loc;
    if (!loc.empty() && loc.front() == '/') return u.scheme + "://" + u.host_header() + loc;
    std::string base = u.path.empty() ? "/" : u.path;
    base = base.substr(0, base.rfind('/') + 1);
    return u.scheme + "://" + u.host_header() + base + loc;
}

StreamingResponse http_open(const Dialer& dial, const HttpRequest& req, Deadline dl,
                            const std::function<void(HttpConnection&)>& body_writer) {
    std::vector<std::string> redirects;
    std::string url = req.url;
    std::string method = req.method.empty() ? "GET" : req.method;
    bool first = true;
    for (;;) {
        auto u = Url::parse(url);
        if (!u || u->host.empty()) throw NetError(NetError::Kind::Protocol, "invalid url: " + url);
        auto conn = std::make_unique<HttpConnection>(open_http_stream(dial, *u, req.network, req.sni, dl));
        if (first && body_writer) {
            conn->write_request(method, *u, req.headers, "", dl, true);
            body_writer(*conn);
        } else {
            conn->write_request(method, *u, req.headers, first ? req.body : "", dl);
        }
        first = false;
        StreamingResponse out;
        if (!conn->read_head(out.head, dl, method == "HEAD"))
            throw NetError(NetError::Kind::Closed, "http: server closed connection");
        out.head.final_url = url;
        const int sc = out.head.status_code;
        const bool isRedirect = sc == 301 || sc == 302 || sc == 303 || sc == 307 || sc == 308;
        const std::string loc = out.head.header("Location");
        if (!isRedirect || loc.empty() || req.no_redirect || redirects.size() > 64) {
            out.head.redirects = std::move(redirects);
            out.conn = std::move(conn);
            return out;
        }
        redirects.push_back(loc);
        url = resolve_reference(*u, loc);
        if (sc == 301 || sc == 302 || sc == 303) {
            if (method != "GET" && method != "HEAD") method = "GET";
        }
    }
}

HttpResponse http_request(const Dialer& dial, HttpRequest req, Deadline dl, std::size_t max_body) {
    std::vector<std::string> redirects;
    std::string url = req.url;
    std::string method = req.method.empty() ? "GET" : req.method;
    std::string body = req.body;
    for (int hop = 0;; ++hop) {
        auto u = Url::parse(url);
        if (!u || u->host.empty()) throw NetError(NetError::Kind::Protocol, "invalid url: " + url);
        HeaderList headers = req.headers;
        if (!req.cookies.empty()) {
            std::string c;
            for (const auto& [k, v] : req.cookies) {
                if (!c.empty()) c += "; ";
                c += k + "=" + v;
            }
            headers.emplace_back("Cookie", c);
        }
        // Like Go's Transport: ask for gzip unless the caller set
        // Accept-Encoding or Range, and decode it transparently.
        bool auto_gzip = method != "HEAD";
        for (const auto& [k, v] : headers)
            if (iequals(k, "Accept-Encoding") || iequals(k, "Range")) auto_gzip = false;
        if (auto_gzip) headers.emplace_back("Accept-Encoding", "gzip");
        HttpConnection conn(open_http_stream(dial, *u, req.network, req.sni, dl));
        conn.write_request(method, *u, headers, body, dl);
        HttpResponse resp;
        if (!conn.read_head(resp, dl, method == "HEAD")) throw NetError(NetError::Kind::Closed, "http: server closed connection");
        resp.body = conn.read_body_all(dl, max_body);
        if (auto_gzip && iequals(resp.header("Content-Encoding"), "gzip")) {
            resp.body = gunzip(resp.body, max_body);
            std::erase_if(resp.headers, [](const auto& h) {
                return iequals(h.first, "Content-Encoding") || iequals(h.first, "Content-Length");
            });
        }
        resp.final_url = url;
        const int sc = resp.status_code;
        const bool isRedirect = sc == 301 || sc == 302 || sc == 303 || sc == 307 || sc == 308;
        const std::string loc = resp.header("Location");
        if (!isRedirect || loc.empty() || req.no_redirect || redirects.size() > 64) {
            resp.redirects = std::move(redirects);
            return resp;
        }
        redirects.push_back(loc);
        url = resolve_reference(*u, loc);
        if (sc == 301 || sc == 302 || sc == 303) {
            if (method != "GET" && method != "HEAD") method = "GET";
            body.clear();
        }
    }
}

}  // namespace ms::net
