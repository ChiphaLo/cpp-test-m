#include "net/http.hpp"

#include <zlib.h>

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstring>

#include "net/tls.hpp"

namespace ms::net {

namespace {

bool iequals(const std::string& a, const std::string& b) {
    return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin(), [](char x, char y) {
               return std::tolower(static_cast<unsigned char>(x)) == std::tolower(static_cast<unsigned char>(y));
           });
}

std::string trim(std::string s) {
    auto b = s.find_first_not_of(" \t");
    if (b == std::string::npos) return {};
    auto e = s.find_last_not_of(" \t\r\n");
    return s.substr(b, e - b + 1);
}

}  // namespace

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
    std::vector<Cookie> out;
    for (const auto& line : header_values("Set-Cookie")) {
        Cookie c;
        c.raw = line;
        std::size_t start = 0;
        bool first = true;
        while (start <= line.size()) {
            auto semi = line.find(';', start);
            std::string part = trim(line.substr(start, semi == std::string::npos ? std::string::npos : semi - start));
            auto eq = part.find('=');
            std::string key = trim(part.substr(0, eq));
            std::string val = eq == std::string::npos ? "" : trim(part.substr(eq + 1));
            if (val.size() >= 2 && val.front() == '"' && val.back() == '"') val = val.substr(1, val.size() - 2);
            if (first) {
                if (eq == std::string::npos || key.empty()) break;
                c.name = key;
                c.value = val;
                first = false;
            } else if (iequals(key, "path")) {
                c.path = val;
            } else if (iequals(key, "domain")) {
                c.domain = val;
            } else if (iequals(key, "expires")) {
                c.raw_expires = val;
            } else if (iequals(key, "max-age")) {
                int v = 0;
                std::from_chars(val.data(), val.data() + val.size(), v);
                c.max_age = v <= 0 ? -1 : v;
            } else if (iequals(key, "secure")) {
                c.secure = true;
            } else if (iequals(key, "httponly")) {
                c.http_only = true;
            }
            if (semi == std::string::npos) break;
            start = semi + 1;
        }
        if (!c.name.empty()) out.push_back(std::move(c));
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
    frame.append(static_cast<const char*>(data), n);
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
            if (remaining_ == 0) {
                std::string line = read_line(dl);
                if (line.empty()) line = read_line(dl);  // CRLF after previous chunk
                auto semi = line.find(';');
                std::string hex = trim(line.substr(0, semi));
                std::uint64_t size = 0;
                auto r = std::from_chars(hex.data(), hex.data() + hex.size(), size, 16);
                if (r.ec != std::errc()) throw NetError(NetError::Kind::Protocol, "http: bad chunk size");
                if (size == 0) {
                    // trailers
                    for (;;) {
                        std::string t = read_line(dl);
                        if (t.empty()) break;
                    }
                    chunk_done_ = true;
                    return 0;
                }
                remaining_ = size;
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

// --------------------------------------------------------------- requests --

StreamPtr open_http_stream(const Dialer& dial, const Url& u, Network network, const std::string& sni, Deadline dl) {
    if (u.scheme != "http" && u.scheme != "https")
        throw NetError(NetError::Kind::Protocol, "unsupported protocol scheme \"" + u.scheme + "\"");
    const std::uint16_t port = u.port_or_default();
    StreamPtr s = dial(u.host, port, network, dl);
    if (u.scheme == "https") {
        TlsOptions o;
        o.sni = sni.empty() ? u.host : sni;
        o.alpn = "http/1.1";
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
