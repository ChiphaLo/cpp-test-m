#include "proxy/transport.hpp"

#include <nghttp2/nghttp2.h>

#include <algorithm>
#include <cstring>
#include <deque>
#include <mutex>

#include "net/tls.hpp"
#include "net/url.hpp"
#include "proxy/crypto.hpp"
#include "proxy/encoding.hpp"
#include "proxy/mkcp.hpp"
#include "proxy/xhttp.hpp"

namespace ms::proxy {

namespace {

bool header_is(const std::string& a, const char* b) { return lower(a) == lower(b); }

std::string header_get(const Headers& h, const char* key) {
    for (const auto& [k, v] : h)
        if (header_is(k, key)) return v;
    return {};
}

// Value of a header in an HTTP/1.x response head (case-insensitive).
std::string head_value(const std::string& head, const std::string& key) {
    std::size_t pos = head.find("\r\n");
    while (pos != std::string::npos && pos + 2 < head.size()) {
        std::size_t end = head.find("\r\n", pos + 2);
        if (end == std::string::npos) break;
        std::string line = head.substr(pos + 2, end - pos - 2);
        std::size_t colon = line.find(':');
        if (colon != std::string::npos && lower(line.substr(0, colon)) == lower(key)) {
            std::string v = line.substr(colon + 1);
            while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) v.erase(v.begin());
            while (!v.empty() && (v.back() == ' ' || v.back() == '\t')) v.pop_back();
            return v;
        }
        pos = end;
    }
    return {};
}

bool header_has_token(const std::string& value, const std::string& token) {
    std::size_t start = 0;
    while (start <= value.size()) {
        const std::size_t comma = value.find(',', start);
        std::string part = value.substr(start, comma == std::string::npos ? std::string::npos : comma - start);
        const std::size_t first = part.find_first_not_of(" \t");
        if (first != std::string::npos) {
            const std::size_t last = part.find_last_not_of(" \t");
            if (lower(part.substr(first, last - first + 1)) == lower(token)) return true;
        }
        if (comma == std::string::npos) break;
        start = comma + 1;
    }
    return false;
}

// --------------------------------------------------------------- WebSocket

class WsStream final : public net::Stream {
public:
    bool cooperative_reads() const override { return inner_->cooperative_reads(); }
    WsStream(StreamPtr inner, WsOptions opt) : inner_(std::move(inner)), opt_(std::move(opt)) {}

    // Sends the upgrade request carrying `early` (already limited to
    // max_early_data) and, unless fast open is used, reads the response.
    void handshake(const std::string& early, Deadline dl) {
        std::string path = opt_.path.empty() ? "/" : opt_.path;
        if (path.front() != '/') path = "/" + path;
        std::string host = opt_.host;
        std::string hdr_host = header_get(opt_.headers, "Host");
        if (!hdr_host.empty()) host = hdr_host;
        std::string ed;
        if (!early.empty() || (opt_.max_early_data > 0 && !opt_.early_data_header.empty())) {
            ed = base64_encode(early, true, false);
            if (opt_.early_data_header.empty()) {
                // appended to the path, before the query
                std::size_t q = path.find('?');
                if (q == std::string::npos)
                    path += ed;
                else
                    path.insert(q, ed);
            }
        }
        std::string req = "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\n";
        bool has_ua = false;
        for (const auto& [k, v] : opt_.headers) {
            if (header_is(k, "Host")) continue;
            if (header_is(k, "User-Agent")) has_ua = true;
            req += k + ": " + v + "\r\n";
        }
        if (!has_ua) req += "User-Agent: Go-http-client/1.1\r\n";
        req += "Connection: Upgrade\r\nUpgrade: websocket\r\n";
        if (!opt_.v2ray_http_upgrade) {
            const std::string key = base64_encode(crypto::random_bytes(16));
            if (opt_.validate_server_accept)
                expected_accept_ = base64_encode(crypto::sha1(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"));
            req += "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " + key + "\r\n";
        }
        if (!ed.empty() && !opt_.early_data_header.empty()) req += opt_.early_data_header + ": " + ed + "\r\n";
        req += "\r\n";
        inner_->write_all(req, dl);
        handshaken_ = true;
        if (opt_.v2ray_http_upgrade && opt_.v2ray_http_upgrade_fast_open) {
            response_pending_ = true;
            return;
        }
        read_response(dl);
    }

    void handshake_if_needed(const void* first, std::size_t n, std::size_t& consumed, Deadline dl) {
        consumed = 0;
        if (handshaken_) return;
        std::size_t k = std::min<std::size_t>(n, static_cast<std::size_t>(std::max(0, opt_.max_early_data)));
        handshake(std::string(static_cast<const char*>(first), k), dl);
        consumed = k;
    }

    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        if (!handshaken_) handshake({}, dl);
        if (response_pending_) read_response(dl);
        if (opt_.v2ray_http_upgrade) {
            if (pos_ < pending_.size()) return take(buf, n);
            return inner_->read_some(buf, n, dl);
        }
        while (pos_ >= pending_.size()) {
            if (eof_) return 0;
            read_frame(dl);
        }
        return take(buf, n);
    }

    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        std::size_t consumed = 0;
        handshake_if_needed(buf, n, consumed, dl);
        const char* p = static_cast<const char*>(buf) + consumed;
        n -= consumed;
        if (n == 0) return;
        if (opt_.v2ray_http_upgrade) {
            inner_->write_all(p, n, dl);
            return;
        }
        write_frame(0x2, p, n, dl);
    }

    void close() override {
        if (handshaken_ && !opt_.v2ray_http_upgrade && !closed_) {
            closed_ = true;
            try {
                write_frame(0x8, "\x03\xe8", 2, net::after_ms(200));
            } catch (...) {
            }
        }
        inner_->close();
    }
    std::string remote_address() const override { return inner_->remote_address(); }

private:
    std::size_t take(void* buf, std::size_t n) {
        std::size_t k = std::min(n, pending_.size() - pos_);
        std::memcpy(buf, pending_.data() + pos_, k);
        pos_ += k;
        if (pos_ == pending_.size()) {
            pending_.clear();
            pos_ = 0;
        }
        return k;
    }

    void read_response(Deadline dl) {
        response_pending_ = false;
        std::string rest;
        std::string head = read_http_head(*inner_, dl, rest);
        if (http_status(head) != 101 || !header_has_token(head_value(head, "Connection"), "upgrade") ||
            !header_has_token(head_value(head, "Upgrade"), "websocket")) {
            std::string line = head.substr(0, head.find("\r\n"));
            fail("websocket: unexpected status: " + line);
        }
        if (!expected_accept_.empty() && head_value(head, "Sec-WebSocket-Accept") != expected_accept_)
            fail("websocket: invalid Sec-WebSocket-Accept");
        raw_ = std::move(rest);
        if (opt_.v2ray_http_upgrade) {
            pending_ = std::move(raw_);
            raw_.clear();
            pos_ = 0;
        }
    }

    void fill(std::size_t want, Deadline dl) {
        char tmp[16384];
        while (raw_.size() < want) {
            std::size_t k = inner_->read_some(tmp, sizeof tmp, dl);
            if (k == 0) throw NetError(NetError::Kind::Closed, "websocket: connection closed");
            raw_.append(tmp, k);
        }
    }

    void read_frame(Deadline dl) {
        fill(2, dl);
        auto b0 = static_cast<unsigned char>(raw_[0]);
        auto b1 = static_cast<unsigned char>(raw_[1]);
        std::size_t hl = 2;
        std::uint64_t len = b1 & 0x7f;
        if (len == 126) {
            fill(4, dl);
            len = be16(raw_.data() + 2);
            hl = 4;
        } else if (len == 127) {
            fill(10, dl);
            len = be64(raw_.data() + 2);
            hl = 10;
        }
        bool masked = b1 & 0x80;
        std::string mask;
        if (masked) {
            fill(hl + 4, dl);
            mask = raw_.substr(hl, 4);
            hl += 4;
        }
        if (len > (1u << 26)) fail("websocket: frame too large");
        fill(hl + len, dl);
        std::string payload = raw_.substr(hl, len);
        raw_.erase(0, hl + len);
        if (masked)
            for (std::size_t i = 0; i < payload.size(); ++i) payload[i] ^= mask[i % 4];
        const int op = b0 & 0x0f;
        switch (op) {
        case 0x0:
        case 0x1:
        case 0x2:
            pending_ += payload;
            break;
        case 0x8:
            eof_ = true;
            break;
        case 0x9:
            write_frame(0xA, payload.data(), payload.size(), dl);
            break;
        default:
            break;  // pong and unknown control frames
        }
    }

    void write_frame(int op, const void* p, std::size_t n, Deadline dl) {
        std::string f;
        f.push_back(static_cast<char>(0x80 | op));
        if (n < 126) {
            f.push_back(static_cast<char>(0x80 | n));
        } else if (n <= 0xffff) {
            f.push_back(static_cast<char>(0x80 | 126));
            put_be16(f, static_cast<std::uint16_t>(n));
        } else {
            f.push_back(static_cast<char>(0x80 | 127));
            put_be64(f, n);
        }
        std::string mask = crypto::random_bytes(4);
        f += mask;
        std::size_t off = f.size();
        f.append(static_cast<const char*>(p), n);
        for (std::size_t i = 0; i < n; ++i) f[off + i] ^= mask[i % 4];
        inner_->write_all(f, dl);
    }

    StreamPtr inner_;
    WsOptions opt_;
    bool handshaken_ = false;
    bool response_pending_ = false;
    bool eof_ = false;
    bool closed_ = false;
    std::string expected_accept_;
    std::string raw_;
    std::string pending_;
    std::size_t pos_ = 0;
};

// ------------------------------------------------------- HTTP header obfs

class HttpObfsStream final : public net::Stream {
public:
    HttpObfsStream(StreamPtr inner, HttpObfsOptions opt) : inner_(std::move(inner)), opt_(std::move(opt)) {}
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        if (!read_head_) {
            read_head_ = true;
            read_http_head(*inner_, dl, rest_);
        }
        if (pos_ < rest_.size()) {
            std::size_t k = std::min(n, rest_.size() - pos_);
            std::memcpy(buf, rest_.data() + pos_, k);
            pos_ += k;
            return k;
        }
        return inner_->read_some(buf, n, dl);
    }
    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        if (sent_) {
            inner_->write_all(buf, n, dl);
            return;
        }
        sent_ = true;
        const std::string path = opt_.paths.empty() ? "/" : opt_.paths[crypto::random_u64() % opt_.paths.size()];
        std::string host = opt_.host;
        std::vector<std::string> hosts;
        for (const auto& [k, v] : opt_.headers)
            if (header_is(k, "Host")) hosts.push_back(v);
        if (!hosts.empty()) host = hosts[crypto::random_u64() % hosts.size()];
        std::string req = opt_.method + " " + path + " HTTP/1.1\r\nHost: " + host + "\r\n";
        for (const auto& [k, v] : opt_.headers)
            if (!header_is(k, "Host")) req += k + ": " + v + "\r\n";
        req += "Content-Length: " + std::to_string(n) + "\r\n\r\n";
        req.append(static_cast<const char*>(buf), n);
        inner_->write_all(req, dl);
    }
    void close() override { inner_->close(); }
    std::string remote_address() const override { return inner_->remote_address(); }

private:
    StreamPtr inner_;
    HttpObfsOptions opt_;
    bool sent_ = false, read_head_ = false;
    std::string rest_;
    std::size_t pos_ = 0;
};

// ------------------------------------------------------------------ HTTP/2

// One HTTP/2 request stream used as a bidirectional byte pipe. The request
// body is produced by write_all and the response body is returned by
// read_some; nghttp2 does the framing, HPACK and flow control.
class H2Pipe final : public net::Stream {
public:
    H2Pipe(StreamPtr inner, const std::vector<std::pair<std::string, std::string>>& hdrs, Deadline dl,
           bool request_body = true)
        : inner_(std::move(inner)) {
        nghttp2_session_callbacks* cbs = nullptr;
        nghttp2_session_callbacks_new(&cbs);
        nghttp2_session_callbacks_set_send_callback(cbs, &H2Pipe::on_send);
        nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cbs, &H2Pipe::on_data);
        nghttp2_session_callbacks_set_on_stream_close_callback(cbs, &H2Pipe::on_close);
        nghttp2_session_callbacks_set_on_header_callback(cbs, &H2Pipe::on_header);
        nghttp2_session_client_new(&session_, cbs, this);
        nghttp2_session_callbacks_del(cbs);

        nghttp2_settings_entry iv[] = {{NGHTTP2_SETTINGS_ENABLE_PUSH, 0},
                                       {NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, 4 << 20}};
        nghttp2_submit_settings(session_, NGHTTP2_FLAG_NONE, iv, 2);
        nghttp2_session_set_local_window_size(session_, NGHTTP2_FLAG_NONE, 0, 16 << 20);

        std::vector<nghttp2_nv> nva;
        for (const auto& [k, v] : hdrs) {
            nghttp2_nv nv{};
            nv.name = reinterpret_cast<uint8_t*>(const_cast<char*>(k.data()));
            nv.namelen = k.size();
            nv.value = reinterpret_cast<uint8_t*>(const_cast<char*>(v.data()));
            nv.valuelen = v.size();
            nv.flags = NGHTTP2_NV_FLAG_NONE;
            nva.push_back(nv);
        }
        nghttp2_data_provider prd{};
        prd.source.ptr = this;
        prd.read_callback = &H2Pipe::on_read_body;
        stream_id_ = nghttp2_submit_request(session_, nullptr, nva.data(), nva.size(),
                                            request_body ? &prd : nullptr, this);
        if (stream_id_ < 0) fail("h2: submit request failed");
        pump_send(dl);
    }
    ~H2Pipe() override {
        if (session_) nghttp2_session_del(session_);
    }

    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        while (pos_ >= in_.size()) {
            if (stream_closed_) {
                if (status_ != 0 && status_ != 200) fail("h2: unexpected status " + std::to_string(status_));
                return 0;
            }
            recv_once(dl);
            pump_send(dl);
        }
        if (status_ != 0 && status_ != 200) fail("h2: unexpected status " + std::to_string(status_));
        std::size_t k = std::min(n, in_.size() - pos_);
        std::memcpy(buf, in_.data() + pos_, k);
        pos_ += k;
        if (pos_ == in_.size()) {
            in_.clear();
            pos_ = 0;
        }
        return k;
    }

    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        if (stream_closed_ || eof_out_) throw NetError(NetError::Kind::Closed, "h2: stream closed");
        out_.append(static_cast<const char*>(buf), n);
        nghttp2_session_resume_data(session_, stream_id_);
        pump_send(dl);
        // Flow control may hold the body back: read until the peer opens
        // the window (incoming DATA is kept for read_some).
        while (!out_.empty() && !stream_closed_) {
            recv_once(dl);
            nghttp2_session_resume_data(session_, stream_id_);
            pump_send(dl);
        }
    }

    void finish_body(Deadline dl) {
        if (eof_out_ || stream_closed_) return;
        eof_out_ = true;
        nghttp2_session_resume_data(session_, stream_id_);
        pump_send(dl);
    }

    void close() override {
        if (!stream_closed_ && session_ && !eof_out_) {
            eof_out_ = true;
            nghttp2_submit_rst_stream(session_, NGHTTP2_FLAG_NONE, stream_id_, NGHTTP2_CANCEL);
            try {
                pump_send(net::after_ms(200));
            } catch (...) {
            }
        }
        inner_->close();
    }
    std::string remote_address() const override { return inner_->remote_address(); }

private:
    void pump_send(Deadline dl) {
        int rv = nghttp2_session_send(session_);
        if (rv != 0) fail(std::string("h2: ") + nghttp2_strerror(rv));
        if (!wbuf_.empty()) {
            std::string w;
            w.swap(wbuf_);
            inner_->write_all(w, dl);
        }
    }
    void recv_once(Deadline dl) {
        char tmp[32768];
        std::size_t k = inner_->read_some(tmp, sizeof tmp, dl);
        if (k == 0) {
            stream_closed_ = true;
            return;
        }
        ssize_t rv = nghttp2_session_mem_recv(session_, reinterpret_cast<const uint8_t*>(tmp), k);
        if (rv < 0) fail(std::string("h2: ") + nghttp2_strerror(static_cast<int>(rv)));
    }

    static ssize_t on_send(nghttp2_session*, const uint8_t* data, size_t len, int, void* user) {
        static_cast<H2Pipe*>(user)->wbuf_.append(reinterpret_cast<const char*>(data), len);
        return static_cast<ssize_t>(len);
    }
    static int on_data(nghttp2_session*, uint8_t, int32_t sid, const uint8_t* data, size_t len, void* user) {
        auto* self = static_cast<H2Pipe*>(user);
        if (sid == self->stream_id_) self->in_.append(reinterpret_cast<const char*>(data), len);
        return 0;
    }
    static int on_close(nghttp2_session*, int32_t sid, uint32_t, void* user) {
        auto* self = static_cast<H2Pipe*>(user);
        if (sid == self->stream_id_) self->stream_closed_ = true;
        return 0;
    }
    static int on_header(nghttp2_session*, const nghttp2_frame* frame, const uint8_t* name, size_t namelen,
                         const uint8_t* value, size_t valuelen, uint8_t, void* user) {
        auto* self = static_cast<H2Pipe*>(user);
        if (frame->hd.stream_id == self->stream_id_ && namelen == 7 && std::memcmp(name, ":status", 7) == 0)
            self->status_ = std::atoi(std::string(reinterpret_cast<const char*>(value), valuelen).c_str());
        return 0;
    }
    static ssize_t on_read_body(nghttp2_session*, int32_t, uint8_t* buf, size_t length, uint32_t* flags,
                                nghttp2_data_source*, void* user) {
        auto* self = static_cast<H2Pipe*>(user);
        if (self->out_.empty()) {
            if (self->eof_out_) {
                *flags |= NGHTTP2_DATA_FLAG_EOF;
                return 0;
            }
            return NGHTTP2_ERR_DEFERRED;
        }
        std::size_t k = std::min(length, self->out_.size());
        std::memcpy(buf, self->out_.data(), k);
        self->out_.erase(0, k);
        return static_cast<ssize_t>(k);
    }

    StreamPtr inner_;
    nghttp2_session* session_ = nullptr;
    int32_t stream_id_ = -1;
    std::string wbuf_, out_, in_;
    std::size_t pos_ = 0;
    bool stream_closed_ = false, eof_out_ = false;
    int status_ = 0;
};

// gRPC "gun" framing over an HTTP/2 pipe: each write becomes
// 0x00 | len32 | 0x0A | uvarint(n) | data, reads strip the same framing.
class GrpcStream final : public net::Stream {
public:
    explicit GrpcStream(StreamPtr pipe) : pipe_(std::move(pipe)) {}
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        while (remain_ == 0) {
            char h[5];
            std::size_t got = 0;
            while (got < 5) {
                std::size_t k = pipe_->read_some(h + got, 5 - got, dl);
                if (k == 0) {
                    if (got == 0) return 0;
                    fail("grpc: truncated frame");
                }
                got += k;
            }
            std::uint32_t len = be32(h + 1);
            if (len == 0) continue;
            // protobuf: field 1 (0x0A), varint length
            unsigned char tag = 0;
            pipe_->read_exact(&tag, 1, dl);
            std::uint64_t dlen = 0;
            int shift = 0, vlen = 0;
            for (;;) {
                unsigned char b = 0;
                pipe_->read_exact(&b, 1, dl);
                ++vlen;
                dlen |= std::uint64_t(b & 0x7f) << shift;
                if (!(b & 0x80)) break;
                shift += 7;
                if (shift > 63) fail("grpc: bad varint");
            }
            if (tag != 0x0A || 1 + vlen + dlen != len) {
                // Unknown message layout: skip it.
                std::string skip(len - 1 - vlen, '\0');
                if (!skip.empty()) pipe_->read_exact(skip.data(), skip.size(), dl);
                continue;
            }
            remain_ = dlen;
        }
        std::size_t k = pipe_->read_some(buf, std::min<std::uint64_t>(n, remain_), dl);
        if (k == 0) fail("grpc: truncated frame");
        remain_ -= k;
        return k;
    }
    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        std::string f;
        std::string var;
        put_uvarint(var, n);
        f.push_back('\0');
        put_be32(f, static_cast<std::uint32_t>(1 + var.size() + n));
        f.push_back(0x0A);
        f += var;
        f.append(static_cast<const char*>(buf), n);
        pipe_->write_all(f, dl);
    }
    void close() override { pipe_->close(); }
    std::string remote_address() const override { return pipe_->remote_address(); }

private:
    StreamPtr pipe_;
    std::uint64_t remain_ = 0;
};

}  // namespace

// ------------------------------------------------------------------ public

WsOptions parse_ws_opts(const Opts& o, const std::string& server, std::uint16_t port) {
    WsOptions w;
    const Opts ws = o.sub("ws-opts");
    w.host = server;
    w.port = std::to_string(port);
    if (ws.valid()) {
        w.path = ws.str("path", "/");
        w.headers = ws.headers("headers");
        w.max_early_data = static_cast<int>(ws.integer("max-early-data"));
        w.early_data_header = ws.str("early-data-header-name");
        w.v2ray_http_upgrade = ws.boolean("v2ray-http-upgrade");
        w.v2ray_http_upgrade_fast_open = ws.boolean("v2ray-http-upgrade-fast-open");
    } else {
        // legacy vmess fields
        w.path = o.str("ws-path", "/");
        for (const auto& [k, v] : o.map("ws-headers")) w.headers.emplace_back(k, v);
    }
    // ?ed=N in the path: Xray style 0-RTT through Sec-WebSocket-Protocol
    std::size_t q = w.path.find('?');
    if (q != std::string::npos) {
        std::string query = w.path.substr(q + 1);
        std::string kept;
        std::size_t start = 0;
        while (start <= query.size()) {
            std::size_t amp = query.find('&', start);
            std::string kv = query.substr(start, amp == std::string::npos ? std::string::npos : amp - start);
            if (kv.rfind("ed=", 0) == 0) {
                try {
                    int ed = std::stoi(kv.substr(3));
                    w.max_early_data = ed;
                    w.early_data_header = "Sec-WebSocket-Protocol";
                } catch (...) {
                    if (!kept.empty()) kept += "&";
                    kept += kv;
                }
            } else if (!kv.empty()) {
                if (!kept.empty()) kept += "&";
                kept += kv;
            }
            if (amp == std::string::npos) break;
            start = amp + 1;
        }
        w.path = w.path.substr(0, q) + (kept.empty() ? "" : "?" + kept);
    }
    return w;
}

StreamPtr ws_client(StreamPtr s, WsOptions opt, Deadline dl) {
    const bool lazy = opt.max_early_data > 0 && !opt.v2ray_http_upgrade;
    auto w = std::make_unique<WsStream>(std::move(s), std::move(opt));
    if (!lazy) w->handshake({}, dl);
    return w;
}

HttpObfsOptions parse_http_opts(const Opts& o, const std::string& server) {
    HttpObfsOptions h;
    const Opts ho = o.sub("http-opts");
    h.host = server;
    if (ho.valid()) {
        h.method = ho.str("method", "GET");
        auto p = ho.list("path");
        if (!p.empty()) h.paths = p;
        // header values are lists; keep all so one can be picked per request
        const YAML::Node& hn = ho.node()["headers"];
        if (hn && hn.IsMap()) {
            for (const auto& kv : hn) {
                const std::string k = kv.first.as<std::string>();
                if (kv.second.IsSequence()) {
                    if (header_is(k, "Host")) {
                        for (const auto& v : kv.second) h.headers.emplace_back(k, v.as<std::string>());
                    } else if (kv.second.size() > 0) {
                        const std::size_t i = crypto::random_u64() % kv.second.size();
                        h.headers.emplace_back(k, kv.second[i].as<std::string>());
                    }
                } else if (kv.second.IsScalar()) {
                    h.headers.emplace_back(k, kv.second.as<std::string>());
                }
            }
        }
    }
    return h;
}

StreamPtr http_obfs_client(StreamPtr s, HttpObfsOptions opt) {
    return std::make_unique<HttpObfsStream>(std::move(s), std::move(opt));
}

StreamPtr h2_client(StreamPtr tls, const H2Options& opt, Deadline dl) {
    std::string host = opt.hosts.empty() ? "www.example.com" : opt.hosts[crypto::random_u64() % opt.hosts.size()];
    std::vector<std::pair<std::string, std::string>> h = {
        {":method", "PUT"},
        {":scheme", "https"},
        {":authority", host},
        {":path", opt.path.empty() ? "/" : opt.path},
        {"accept-encoding", "identity"},
    };
    return std::make_unique<H2Pipe>(std::move(tls), h, dl);
}

StreamPtr h2_connect_client(StreamPtr tls, const std::string& target, const Headers& headers, Deadline dl) {
    std::vector<std::pair<std::string, std::string>> h = {{":method", "CONNECT"}, {":authority", target}};
    for (const auto& [name, value] : headers) {
        const std::string key = lower(name);
        if (key.empty() || key.front() == ':' || key == "host" || key == "connection" ||
            key == "transfer-encoding")
            fail("h2 CONNECT: invalid header name: " + name);
        h.emplace_back(key, value);
    }
    return std::make_unique<H2Pipe>(std::move(tls), h, dl);
}

GrpcOptions parse_grpc_opts(const Opts& o, const std::string& sni) {
    GrpcOptions g;
    const Opts go = o.sub("grpc-opts");
    g.host = sni;
    if (go.valid()) {
        g.service_name = go.str("grpc-service-name", "GunService");
        g.user_agent = go.str("grpc-user-agent");
        g.ping = go.boolean("ping-interval") || go.integer("ping-interval") > 0;
    }
    return g;
}

StreamPtr grpc_client(StreamPtr tls, const GrpcOptions& opt, Deadline dl) {
    std::string svc = opt.service_name.empty() ? "GunService" : opt.service_name;
    std::string path = svc.front() == '/' ? svc : "/" + svc + "/Tun";
    std::vector<std::pair<std::string, std::string>> h = {
        {":method", "POST"},
        {":scheme", "https"},
        {":authority", opt.host},
        {":path", path},
        {"content-type", "application/grpc"},
        {"user-agent", opt.user_agent.empty() ? "grpc-go/1.36.0" : opt.user_agent},
        {"te", "trailers"},
    };
    return std::make_unique<GrpcStream>(std::make_unique<H2Pipe>(std::move(tls), h, dl));
}

bool known_network(const std::string& network) {
    return network.empty() || network == "tcp" || network == "ws" || network == "http" || network == "h2" ||
           network == "grpc" || network == "httpupgrade" || network == "xhttp";
}

StreamPtr apply_network(StreamPtr s, const Opts& o, const std::string& network, const TlsConfig& tls,
                        const std::string& server, std::uint16_t port, Deadline dl, bool ws_host_is_sni) {
    if (network.empty() || network == "tcp") return s;
    if (network == "ws") {
        WsOptions w = parse_ws_opts(o, server, port);
        if (ws_host_is_sni && !tls.sni.empty()) w.host = tls.sni;
        return ws_client(std::move(s), std::move(w), dl);
    }
    if (network == "httpupgrade") {
        // HTTPUpgrade is an HTTP/1.1 Upgrade handshake followed by an
        // unframed bidirectional byte stream. WsStream already implements
        // that wire mode for v2ray-http-upgrade.
        const Opts httpupgrade = o.sub("httpupgrade-opts");
        WsOptions w;
        w.host = httpupgrade.str("host", server);
        w.path = httpupgrade.str("path", "/");
        w.headers = httpupgrade.headers("headers");
        w.v2ray_http_upgrade = true;
        return ws_client(std::move(s), std::move(w), dl);
    }
    if (network == "xhttp")
        fail("xhttp: the transport opens its own connections; use open_transport");
    if (network == "http") return http_obfs_client(std::move(s), parse_http_opts(o, server));
    if (network == "h2") {
        H2Options h;
        const Opts ho = o.sub("h2-opts");
        h.hosts = ho.list("host");
        if (h.hosts.empty()) h.hosts.push_back(tls.sni.empty() ? server : tls.sni);
        h.path = ho.str("path", "/");
        return h2_client(std::move(s), h, dl);
    }
    if (network == "grpc") return grpc_client(std::move(s), parse_grpc_opts(o, tls.sni.empty() ? server : tls.sni), dl);
    fail("unsupported network: " + network);
}

StreamPtr open_transport(const Opts& o, const std::string& server, std::uint16_t port, TlsConfig tls,
                         const std::string& network, Deadline dl, bool ws_host_is_sni) {
    if (network == "xhttp") return xhttp::dial(xhttp::parse_plan(o, server, port, tls), dl);
    if (network == "mkcp" || network == "kcp") {
        // VMess over mKCP: UDP underneath, then TLS like plain TCP.
        StreamPtr s = mkcp::dial(server, port, mkcp::parse(o), dl, o);
        return tls.enabled ? tls_handshake(std::move(s), tls, dl) : std::move(s);
    }
    StreamPtr s = dial_server(server, port, dl, o);
    if (network == "ws" && tls.enabled && !ws_host_is_sni) {
        // ws: the SNI defaults to the Host header (mihomo vmess.go)
        if (o.str("servername").empty() && o.str("sni").empty()) {
            std::string h = header_get(parse_ws_opts(o, server, port).headers, "Host");
            if (!h.empty()) tls.sni = h;
        }
        if (tls.alpn.empty()) tls.alpn = {"http/1.1"};
    }
    if ((network == "h2" || network == "grpc") && tls.alpn.empty()) tls.alpn = {"h2"};
    if ((network == "ws" || network == "httpupgrade") && tls.enabled && tls.alpn.empty())
        tls.alpn = {"http/1.1"};
    if (tls.enabled) s = tls_handshake(std::move(s), tls, dl);
    return apply_network(std::move(s), o, network, tls, server, port, dl, ws_host_is_sni);
}

}  // namespace ms::proxy
