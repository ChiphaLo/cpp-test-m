#include "proxy/sudoku_http.hpp"

#include <algorithm>
#include <charconv>
#include <cstring>
#include <deque>
#include <mutex>
#include <string_view>
#include <thread>

#include "net/http.hpp"
#include "net/tls.hpp"
#include "proxy/crypto.hpp"
#include "proxy/encoding.hpp"
#include "proxy/transport.hpp"

namespace ms::proxy::sudoku {
using namespace std::chrono_literals;

class HttpMaskClient {
public:
    std::unique_ptr<net::HttpConnection> take() {
        std::scoped_lock lock(mu_);
        expire();
        if (idle_.empty()) return {};
        auto conn = std::move(idle_.back().conn);
        idle_.pop_back();
        return conn;
    }

    void put(std::unique_ptr<net::HttpConnection> conn) {
        if (conn->has_buffered()) return;
        std::scoped_lock lock(mu_);
        expire();
        if (idle_.size() == 32) idle_.pop_front();
        idle_.push_back({std::move(conn), net::Clock::now() + 30s});
    }

private:
    struct Idle {
        std::unique_ptr<net::HttpConnection> conn;
        Deadline expires;
    };
    void expire() {
        while (!idle_.empty() && idle_.front().expires <= net::Clock::now()) idle_.pop_front();
    }
    std::mutex mu_;
    std::deque<Idle> idle_;
};

namespace {

struct HttpTarget {
    std::string server, sni, host, root;
    std::uint16_t port = 0;
    Opts opts;
    bool tls = false;

    StreamPtr connect(Deadline dl) const {
        auto raw = dial_server(server, port, dl, opts);
        if (tls) {
            net::TlsOptions opt;
            opt.sni = sni;
            opt.alpn = "http/1.1";
            raw = net::tls_client(std::move(raw), opt, dl);
        }
        return raw;
    }
    net::Url url(std::string_view path, std::string query) const {
        net::Url u;
        u.scheme = tls ? "https" : "http";
        u.host = sni;
        u.path = root;
        u.path += path;
        u.query = std::move(query);
        return u;
    }
};

HttpTarget make_target(const HttpMaskOptions& mask, const std::string& server,
                       std::uint16_t port, const Opts& opts) {
    HttpTarget target{server, mask.host.empty() ? server : mask.host, {}, {}, port, opts, mask.tls};
    if (!mask.path_root.empty()) target.root = "/" + mask.path_root;
    std::string host, port_str;
    if (!mask.host.empty() && net::split_host_port(mask.host, host, port_str)) {
        if (!host.empty()) target.sni = host;
        if (!port_str.empty()) {
            unsigned p = 0;
            auto end = port_str.data() + port_str.size();
            auto r = std::from_chars(port_str.data(), end, p);
            if (r.ec != std::errc{} || r.ptr != end || p == 0 || p > 65535) fail("sudoku: invalid HTTP mask port");
            target.port = static_cast<std::uint16_t>(p);
        }
    } else if (target.sni.starts_with('[') && target.sni.ends_with(']')) {
        target.sni = target.sni.substr(1, target.sni.size() - 2);
    }
    if (target.sni.empty() || target.sni.find_first_of(" \t\r\n/?#@[]") != std::string::npos)
        fail("sudoku: invalid HTTP mask host");
    target.host = net::join_host_port(target.sni, target.port);
    if (target.port == (mask.tls ? 443 : 80))
        target.host = target.sni.find(':') == std::string::npos ? target.sni : "[" + target.sni + "]";
    return target;
}

StreamPtr open_ws(const HttpTarget& target, const std::string& seed, Deadline dl) {
    const auto secs = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    std::string timestamp;
    put_be64(timestamp, static_cast<std::uint64_t>(secs));
    const char domain[] = "ws\0GET\0/ws\0";
    std::string msg(domain, sizeof domain - 1);
    msg += timestamp;
    const auto authenticator = crypto::hmac("SHA256", crypto::sha256("sudoku-httpmask-auth-v1:" + seed), msg);
    const auto token = base64_encode(timestamp + authenticator.substr(0, 16), true, false);
    WsOptions ws;
    ws.path = target.root + "/ws?auth=" + token;
    ws.host = target.host;
    ws.validate_server_accept = true;
    ws.headers = {{"Authorization", "Bearer " + token}, {"Cache-Control", "no-cache"}, {"Pragma", "no-cache"},
                  {"X-Sudoku-Tunnel", "ws"}, {"X-Sudoku-Version", "1"}};
    return ws_client(target.connect(dl), std::move(ws), dl);
}

std::string_view trim(std::string_view s) {
    const auto first = s.find_first_not_of(" \t\r\n");
    if (first == std::string_view::npos) return {};
    return s.substr(first, s.find_last_not_of(" \t\r\n") - first + 1);
}

std::string parse_token(std::string_view body) {
    std::string token;
    bool can_sequence = false;
    while (!body.empty()) {
        const auto nl = body.find('\n');
        const auto line = trim(body.substr(0, nl));
        if (line.starts_with("token=")) token = line.substr(6);
        if (line == "cap=upload-seq") can_sequence = true;
        if (nl == std::string_view::npos) break;
        body.remove_prefix(nl + 1);
    }
    if (!can_sequence || token.empty() || token.size() > 256 ||
        token.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") != std::string::npos)
        fail("sudoku: invalid HTTP mask session response");
    return token;
}

void retry_pause(Deadline dl, std::chrono::milliseconds& backoff) {
    if (net::Clock::now() + backoff >= dl)
        throw NetError(NetError::Kind::Timeout, "sudoku: HTTP mask retry deadline");
    std::this_thread::sleep_for(backoff);
    backoff = std::min(backoff * 2, 250ms);
}

bool reusable_response(const net::HttpResponse& response) {
    if (response.proto != "HTTP/1.1") return false;
    for (std::string_view value : response.header_values("Connection")) {
        for (;;) {
            const auto comma = value.find(',');
            if (lower(std::string(trim(value.substr(0, comma)))) == "close") return false;
            if (comma == std::string_view::npos) break;
            value.remove_prefix(comma + 1);
        }
    }
    const auto lengths = response.header_values("Content-Length");
    const auto encodings = response.header_values("Transfer-Encoding");
    // An EOF-framed or ambiguous body is never eligible for reuse.
    if (!encodings.empty()) return lengths.empty() && encodings.size() == 1 && encodings[0] == "chunked";
    if (lengths.size() != 1) return false;
    const auto& value = lengths[0];
    std::uint64_t length;
    const auto end = value.data() + value.size();
    const auto r = std::from_chars(value.data(), end, length);
    return r.ec == std::errc{} && r.ptr == end;
}

struct MaskResponse {
    std::unique_ptr<net::HttpConnection> conn;
    bool reusable = false;
};

class SplitHttpMask final : public net::Stream {
public:
    SplitHttpMask(HttpTarget target, std::string mode, std::shared_ptr<HttpMaskClient> client)
        : target_(std::move(target)), mode_(std::move(mode)), client_(std::move(client)) {}
    ~SplitHttpMask() override { close(); }

    void initialize(Deadline dl) {
        auto auth = request("GET", "/session", {}, {}, dl);
        token_query_ = "token=" + parse_token(auth.conn->read_body_all(dl, 4096));
        release(std::move(auth));
        pull_ = new_pull(dl);
    }

    std::string remote_address() const override { return net::join_host_port(target_.server, target_.port); }
    // A pull and a push use distinct sockets, and the write path does not
    // mutate a pull's response parser or its receive buffers.
    bool cooperative_reads() const override { return true; }

    void close() override {
        drop_pull();
        if (!token_query_.empty()) {
            auto token = std::move(token_query_);
            token_query_.clear();
            try {
                const auto dl = net::after_ms(250);
                drain_control(request("POST", "/api/v1/upload", token + "&close=1", {}, dl), dl);
            } catch (...) {
            }
        }
    }

    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        if (token_query_.empty() || failed_write_) throw NetError(NetError::Kind::Closed, "sudoku: closed HTTP mask");
        const bool poll = mode_ == "poll";
        const auto* bytes = static_cast<const char*>(buf);
        while (n != 0) {
            const auto count = std::min<std::size_t>(n, poll ? 64 * 1024 : 256 * 1024);
            std::string body;
            if (poll) {
                for (std::size_t off = 0; off < count; off += 16 * 1024) {
                    body += base64_encode(std::string_view(bytes + off, std::min<std::size_t>(count - off, 16 * 1024)));
                    body += '\n';
                }
            } else {
                body.assign(bytes, count);
            }
            try {
                // A retry must retain the sequence number and exact bytes.
                drain_control(request("POST", "/api/v1/upload", token_query_ + "&seq=" + std::to_string(++sequence_),
                                      body, dl), dl);
            } catch (...) {
                // The server may have accepted bytes even if we did not see its reply.
                failed_write_ = true;
                throw;
            }
            bytes += count;
            n -= count;
        }
    }

    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        if (n == 0) return 0;
        const bool poll = mode_ == "poll";
        for (;;) {
            if (!decoded_.empty()) {
                const auto count = std::min(n, decoded_.size() - decode_pos_);
                std::memcpy(buf, decoded_.data() + decode_pos_, count);
                decode_pos_ += count;
                if (decode_pos_ == decoded_.size()) {
                    decoded_.clear();
                    decode_pos_ = 0;
                }
                return count;
            }
            if (read_eof_ || token_query_.empty()) return 0;
            if (!pull_.conn) pull_ = new_pull(dl);
            const auto nl = poll ? encoded_.find('\n') : std::string::npos;
            if (nl != std::string::npos) {
                decode_line(nl);
                encoded_.erase(0, nl + 1);
                continue;
            }
            if (poll && encoded_.size() > 64 * 1024) fail("sudoku: poll line too long");
            try {
                char tmp[16384];
                const auto got = pull_.conn->read_body(poll ? tmp : buf, poll ? sizeof tmp : n, dl);
                if (got != 0) {
                    pull_delay_ = 10ms;
                    if (!poll) return got;
                    encoded_.append(tmp, got);
                    continue;
                }
            } catch (const NetError& e) {
                // Recover a lost HTTP response, not a logical session. There
                // is no wire resume offset. An interrupted partial Base64
                // line cannot be joined to data from the replacement response.
                if (e.kind() != NetError::Kind::Closed) throw;
                drop_pull();
                retry_pause(dl, pull_delay_);
                continue;
            }
            if (poll) {
                if (!encoded_.empty()) {
                    decode_line(encoded_.size());
                    encoded_.clear();
                }
            }
            // Each idle pull can expire without closing the logical stream.
            read_eof_ = pull_.conn->trailer("X-Sudoku-Stream-EOF") == "1";
            release(std::move(pull_));
            if (!read_eof_ && decoded_.empty()) retry_pause(dl, pull_delay_);
        }
    }

private:
    MaskResponse request(const std::string& method, std::string_view path, const std::string& query,
                         const std::string& body, Deadline dl) const {
        const auto url = target_.url(path, query);
        net::HeaderList headers{{"Host", target_.host}, {"Cache-Control", "no-cache"}, {"Pragma", "no-cache"},
                                {"Connection", client_ ? "keep-alive" : "close"}, {"X-Sudoku-Tunnel", mode_}};
        if (method == "POST")
            headers.emplace_back("Content-Type", mode_ == "poll" ? "text/plain" : "application/octet-stream");
        auto backoff = 10ms;
        for (;;) {
            try {
                const auto attempt = std::min(dl, net::Clock::now() + 20s);
                auto conn = client_ ? client_->take() : nullptr;
                if (!conn) conn = std::make_unique<net::HttpConnection>(target_.connect(attempt), client_ || path == "/stream");
                conn->write_request(method, url, headers, body, attempt);
                net::HttpResponse response;
                if (!conn->read_head(response, attempt))
                    throw NetError(NetError::Kind::Closed, "sudoku: no HTTP mask response");
                if (response.status_code == 200) return {std::move(conn), client_ && reusable_response(response)};
                if (response.status_code != 408 && response.status_code != 429 && response.status_code < 500)
                    fail("sudoku: HTTP mask " + method + " " + std::string(path) + ": " + response.status);
            } catch (const NetError& e) {
                if (e.kind() == NetError::Kind::Protocol || net::Clock::now() >= dl) throw;
            }
            retry_pause(dl, backoff);
        }
    }

    MaskResponse new_pull(Deadline dl) const {
        return request("GET", "/stream", token_query_, {}, dl);
    }

    void drop_pull() {
        pull_.conn.reset();
        encoded_.clear();
    }

    void release(MaskResponse response) const {
        if (response.reusable) client_->put(std::move(response.conn));
    }

    void drain_control(MaskResponse response, Deadline dl) const {
        if (!response.reusable) return;
        try {
            // The 200 response has already acknowledged this upload. If the
            // body cannot be drained, discard the socket without retransmit.
            (void)response.conn->read_body_all(std::min(dl, net::after_ms(250)), 4096);
            release(std::move(response));
        } catch (const NetError&) {
        }
    }

    void decode_line(std::size_t size) {
        auto line = std::string_view(encoded_).substr(0, size);
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        if (line.size() > 64 * 1024) fail("sudoku: poll line too long");
        if (line.empty()) return;
        auto decoded = base64_decode_any(line);
        if (decoded.empty() || base64_encode(decoded) != line) fail("sudoku: invalid poll base64 line");
        decoded_ = std::move(decoded);
    }

    HttpTarget target_;
    std::string mode_, token_query_, encoded_, decoded_;
    std::shared_ptr<HttpMaskClient> client_;
    MaskResponse pull_;
    std::chrono::milliseconds pull_delay_{10};
    std::size_t decode_pos_ = 0;
    std::uint64_t sequence_ = 0;
    bool read_eof_ = false, failed_write_ = false;
};

}  // namespace

std::shared_ptr<HttpMaskClient> make_http_mask_client() { return std::make_shared<HttpMaskClient>(); }

StreamPtr open_http_mask(const HttpMaskOptions& mask, const std::string& server, std::uint16_t port,
                         const std::string& seed, const Opts& proxy_opts, Deadline dl) {
    auto target = make_target(mask, server, port, proxy_opts);
    if (mask.mode == "ws") return open_ws(target, seed, dl);
    auto raw = std::make_unique<SplitHttpMask>(std::move(target), mask.mode, mask.client);
    raw->initialize(dl);
    return raw;
}

}  // namespace ms::proxy::sudoku
