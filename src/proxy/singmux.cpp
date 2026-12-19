#include "proxy/singmux.hpp"

#include <nghttp2/nghttp2.h>

#include <algorithm>
#include <charconv>
#include <cstring>
#include <limits>
#include <map>
#include <regex>

#include "proxy/crypto.hpp"

namespace ms::proxy::singmux {

namespace {

constexpr std::size_t kReadChunk = 65536;

std::uint32_t le32(const char* p) {
    auto* u = reinterpret_cast<const unsigned char*>(p);
    return std::uint32_t(u[0]) | (std::uint32_t(u[1]) << 8) | (std::uint32_t(u[2]) << 16) | (std::uint32_t(u[3]) << 24);
}
void put_le16(std::string& s, std::uint16_t v) {
    s.push_back(static_cast<char>(v));
    s.push_back(static_cast<char>(v >> 8));
}
void put_le32(std::string& s, std::uint32_t v) {
    put_le16(s, static_cast<std::uint16_t>(v));
    put_le16(s, static_cast<std::uint16_t>(v >> 16));
}

[[noreturn]] void closed(const std::string& what) { throw NetError(NetError::Kind::Closed, what); }

// Reads a uvarint-prefixed string (sing rw.ReadVString).
std::string read_vstring(net::Stream& s, Deadline dl) {
    std::uint64_t length = 0;
    for (int shift = 0;; shift += 7) {
        unsigned char byte = 0;
        s.read_exact(&byte, 1, dl);
        if (shift > 63) fail("sing-mux: invalid string length");
        length |= std::uint64_t(byte & 0x7f) << shift;
        if (!(byte & 0x80)) break;
    }
    if (length > 65536) fail("sing-mux: string too long");
    std::string out(static_cast<std::size_t>(length), '\0');
    if (!out.empty()) s.read_exact(out.data(), out.size(), dl);
    return out;
}

std::size_t default_padding_len() { return 256 + crypto::random_u64() % 512; }

// ------------------------------------------------------------- byte layers

class ProtocolStream final : public net::Stream {
public:
    ProtocolStream(StreamPtr inner, std::string request) : inner_(std::move(inner)), request_(std::move(request)) {}
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override { return inner_->read_some(buf, n, dl); }
    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        if (request_.empty()) return inner_->write_all(buf, n, dl);
        std::string out;
        out.swap(request_);
        out.append(static_cast<const char*>(buf), n);
        inner_->write_all(out, dl);
    }
    void close() override { inner_->close(); }
    std::string remote_address() const override { return inner_->remote_address(); }

private:
    StreamPtr inner_;
    std::string request_;
};

class PaddingStream final : public net::Stream {
public:
    PaddingStream(StreamPtr inner, std::function<std::size_t()> padding_len)
        : inner_(std::move(inner)), padding_len_(padding_len ? std::move(padding_len) : default_padding_len) {}

    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        for (;;) {
            if (read_remaining_ > 0) {
                const std::size_t k = inner_->read_some(buf, std::min(n, read_remaining_), dl);
                if (k == 0) fail("sing-mux: truncated padded frame");
                read_remaining_ -= k;
                return k;
            }
            if (padding_remaining_ > 0) {
                char scratch[4096];
                const std::size_t k =
                    inner_->read_some(scratch, std::min(sizeof scratch, padding_remaining_), dl);
                if (k == 0) fail("sing-mux: truncated padding");
                padding_remaining_ -= k;
                continue;
            }
            if (read_padding_ >= kFirstPaddings) return inner_->read_some(buf, n, dl);
            const std::size_t k = inner_->read_some(header_ + header_got_, 4 - header_got_, dl);
            if (k == 0) {
                if (header_got_ == 0) return 0;
                fail("sing-mux: truncated padding header");
            }
            header_got_ += k;
            if (header_got_ < 4) continue;
            header_got_ = 0;
            ++read_padding_;
            read_remaining_ = be16(header_);
            padding_remaining_ = be16(header_ + 2);
        }
    }

    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        const char* p = static_cast<const char*>(buf);
        while (n > 0) {
            const std::size_t k = std::min<std::size_t>(n, 65535);
            if (write_padding_ < kFirstPaddings) {
                const std::size_t pad = std::min<std::size_t>(padding_len_(), 65535);
                std::string out;
                out.reserve(4 + k + pad);
                put_be16(out, static_cast<std::uint16_t>(k));
                put_be16(out, static_cast<std::uint16_t>(pad));
                out.append(p, k);
                out.append(pad, '\0');
                inner_->write_all(out, dl);
                ++write_padding_;
            } else {
                inner_->write_all(p, k, dl);
            }
            p += k;
            n -= k;
        }
    }
    void close() override { inner_->close(); }
    std::string remote_address() const override { return inner_->remote_address(); }

private:
    StreamPtr inner_;
    std::function<std::size_t()> padding_len_;
    int read_padding_ = 0, write_padding_ = 0;
    std::size_t read_remaining_ = 0, padding_remaining_ = 0;
    char header_[4]{};
    std::size_t header_got_ = 0;
};

// ---------------------------------------------------------------- sessions

// Frame-based sessions keep partial frames in rx_ so a read that times out
// can be resumed.
class FramedSession : public Session {
public:
    using Session::Session;

protected:
    // Reads once from the carrier and handles every complete frame.
    void pump(Deadline dl) {
        if (eof_) return;
        const std::size_t old = rx_.size();
        rx_.resize(old + kReadChunk);
        std::size_t k = 0;
        try {
            k = carrier_->read_some(rx_.data() + old, kReadChunk, dl);
        } catch (...) {
            rx_.resize(old);
            throw;
        }
        rx_.resize(old + k);
        if (k == 0) {
            eof_ = true;
            return;
        }
        std::size_t off = 0;
        while (std::size_t used = parse(rx_.data() + off, rx_.size() - off, dl)) off += used;
        rx_.erase(0, off);
    }
    // Handles one frame at `p`; returns its size, or 0 when incomplete.
    virtual std::size_t parse(const char* p, std::size_t n, Deadline dl) = 0;

    std::string rx_;
    bool eof_ = false;
};

struct Buffered {
    std::string in;
    std::size_t pos = 0;
    bool fin = false;   // peer ended its side
    bool reset = false;
    std::size_t available() const { return in.size() - pos; }
    std::size_t take(void* buf, std::size_t n) {
        const std::size_t k = std::min(n, available());
        std::memcpy(buf, in.data() + pos, k);
        pos += k;
        if (pos == in.size()) {
            in.clear();
            pos = 0;
        }
        return k;
    }
};

// xtaci/smux protocol version 1 with keepalive disabled (sing-mux's
// smuxConfig): 8-byte little-endian header [ver cmd len sid].
class SmuxSession final : public FramedSession {
public:
    using FramedSession::FramedSession;

    std::uint32_t open(Deadline dl) override {
        next_ += 2;
        const std::uint32_t id = next_;
        streams_[id];
        carrier_->write_all(frame(kSyn, id, nullptr, 0), dl);
        return id;
    }
    std::size_t read(std::uint32_t id, void* buf, std::size_t n, Deadline dl) override {
        for (;;) {
            auto& st = stream(id);
            if (st.available()) return st.take(buf, n);
            if (st.fin || eof_) return 0;
            pump(dl);
        }
    }
    void write(std::uint32_t id, const void* buf, std::size_t n, Deadline dl) override {
        const char* p = static_cast<const char*>(buf);
        while (n > 0) {
            if (stream(id).fin) closed("smux: stream closed by peer");
            const std::size_t k = std::min<std::size_t>(n, kMaxFrame);
            carrier_->write_all(frame(kPsh, id, p, k), dl);
            p += k;
            n -= k;
        }
    }
    void close_stream(std::uint32_t id, Deadline dl) override {
        if (streams_.erase(id)) carrier_->write_all(frame(kFin, id, nullptr, 0), dl);
    }

private:
    static constexpr char kSyn = 0, kFin = 1, kPsh = 2, kNop = 3;
    static constexpr std::size_t kMaxFrame = 32768;

    Buffered& stream(std::uint32_t id) {
        auto it = streams_.find(id);
        if (it == streams_.end()) closed("smux: stream closed");
        return it->second;
    }
    static std::string frame(char cmd, std::uint32_t id, const char* data, std::size_t n) {
        std::string f;
        f.reserve(8 + n);
        f.push_back(1);
        f.push_back(cmd);
        put_le16(f, static_cast<std::uint16_t>(n));
        put_le32(f, id);
        if (n) f.append(data, n);
        return f;
    }
    std::size_t parse(const char* p, std::size_t n, Deadline) override {
        if (n < 8) return 0;
        if (p[0] != 1) fail("smux: invalid protocol");
        const std::size_t len = static_cast<unsigned char>(p[2]) | (static_cast<unsigned char>(p[3]) << 8);
        if (n < 8 + len) return 0;
        const std::uint32_t id = le32(p + 4);
        auto it = streams_.find(id);
        switch (p[1]) {
        case kPsh:
            if (it != streams_.end() && len) it->second.in.append(p + 8, len);
            break;
        case kFin:
            if (it != streams_.end()) it->second.fin = true;
            break;
        case kSyn:
        case kNop:
            break;
        default:
            fail("smux: invalid protocol");
        }
        return 8 + len;
    }

    std::uint32_t next_ = 1;
    std::map<std::uint32_t, Buffered> streams_;
};

// hashicorp/yamux framing (metacubex/yamux DefaultConfig): 12-byte
// big-endian header [ver type flags sid length], 256 KiB stream windows.
class YamuxSession final : public FramedSession {
public:
    using FramedSession::FramedSession;

    std::uint32_t open(Deadline dl) override {
        if (go_away_) closed("yamux: remote end is not accepting connections");
        const std::uint32_t id = next_;
        next_ += 2;
        streams_[id];
        carrier_->write_all(header(kWindowUpdate, kSyn, id, 0), dl);
        return id;
    }
    std::size_t read(std::uint32_t id, void* buf, std::size_t n, Deadline dl) override {
        for (;;) {
            auto& st = stream(id);
            if (st.available()) {
                const std::size_t k = st.take(buf, n);
                // sendWindowUpdate: top the window up once half of it is used.
                const std::uint32_t delta =
                    kWindow - static_cast<std::uint32_t>(st.available()) - st.recv_window;
                if (delta >= kWindow / 2) {
                    st.recv_window += delta;
                    carrier_->write_all(header(kWindowUpdate, 0, id, delta), dl);
                }
                return k;
            }
            if (st.reset) closed("yamux: stream reset");
            if (st.fin || eof_) return 0;
            pump(dl);
        }
    }
    void write(std::uint32_t id, const void* buf, std::size_t n, Deadline dl) override {
        const char* p = static_cast<const char*>(buf);
        while (n > 0) {
            auto& st = stream(id);
            if (st.reset) closed("yamux: stream reset");
            if (eof_) closed("yamux: session shutdown");
            if (st.send_window == 0) {
                pump(dl);
                continue;
            }
            const std::size_t k = std::min<std::size_t>(n, st.send_window);
            std::string f = header(kData, 0, id, static_cast<std::uint32_t>(k));
            f.append(p, k);
            carrier_->write_all(f, dl);
            st.send_window -= static_cast<std::uint32_t>(k);
            p += k;
            n -= k;
        }
    }
    void close_stream(std::uint32_t id, Deadline dl) override {
        if (streams_.erase(id)) carrier_->write_all(header(kWindowUpdate, kFin, id, 0), dl);
    }

private:
    static constexpr std::uint8_t kData = 0, kWindowUpdate = 1, kPing = 2, kGoAway = 3;
    static constexpr std::uint16_t kSyn = 1, kAck = 2, kFin = 4, kRst = 8;
    static constexpr std::uint32_t kWindow = 256 * 1024;

    struct Stream : Buffered {
        std::uint32_t send_window = kWindow;
        std::uint32_t recv_window = kWindow;
    };
    Stream& stream(std::uint32_t id) {
        auto it = streams_.find(id);
        if (it == streams_.end()) closed("yamux: stream closed");
        return it->second;
    }
    static std::string header(std::uint8_t type, std::uint16_t flags, std::uint32_t id, std::uint32_t length) {
        std::string h;
        h.reserve(12);
        h.push_back(0);
        h.push_back(static_cast<char>(type));
        put_be16(h, flags);
        put_be32(h, id);
        put_be32(h, length);
        return h;
    }
    std::size_t parse(const char* p, std::size_t n, Deadline dl) override {
        if (n < 12) return 0;
        if (p[0] != 0) fail("yamux: invalid protocol version");
        const auto type = static_cast<std::uint8_t>(p[1]);
        const std::uint16_t flags = be16(p + 2);
        const std::uint32_t id = be32(p + 4);
        const std::uint32_t length = be32(p + 8);
        switch (type) {
        case kData: {
            if (n - 12 < length) return 0;
            auto it = streams_.find(id);
            if (it != streams_.end()) {
                auto& st = it->second;
                if (length > st.recv_window) fail("yamux: receive window exceeded");
                st.recv_window -= length;
                st.in.append(p + 12, length);
                stream_flags(st, flags);
            }
            return 12 + length;
        }
        case kWindowUpdate: {
            auto it = streams_.find(id);
            if (it != streams_.end()) {
                it->second.send_window += length;
                stream_flags(it->second, flags);
            }
            return 12;
        }
        case kPing:
            if (flags & kSyn) carrier_->write_all(header(kPing, kAck, 0, length), dl);
            return 12;
        case kGoAway:
            go_away_ = true;
            return 12;
        default:
            fail("yamux: invalid message type");
        }
    }
    static void stream_flags(Stream& st, std::uint16_t flags) {
        if (flags & kFin) st.fin = true;
        if (flags & kRst) st.reset = true;
    }

    std::uint32_t next_ = 1;
    bool go_away_ = false;
    std::map<std::uint32_t, Stream> streams_;
};

// h2mux: an HTTP/2 client over the session connection (no TLS); every
// stream is a CONNECT request to "localhost" whose bodies carry the bytes.
class H2Session final : public Session {
public:
    H2Session(StreamPtr carrier, Deadline dl) : Session(std::move(carrier)) {
        nghttp2_session_callbacks* cbs = nullptr;
        nghttp2_session_callbacks_new(&cbs);
        nghttp2_session_callbacks_set_send_callback(cbs, &H2Session::on_send);
        nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cbs, &H2Session::on_data);
        nghttp2_session_callbacks_set_on_stream_close_callback(cbs, &H2Session::on_close);
        nghttp2_session_callbacks_set_on_header_callback(cbs, &H2Session::on_header);
        nghttp2_session_callbacks_set_on_frame_recv_callback(cbs, &H2Session::on_frame);
        nghttp2_session_client_new(&session_, cbs, this);
        nghttp2_session_callbacks_del(cbs);
        // x/net/http2 Transport with MaxReadFrameSize = buf.BufferSize.
        nghttp2_settings_entry iv[] = {{NGHTTP2_SETTINGS_ENABLE_PUSH, 0},
                                       {NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, 4 << 20},
                                       {NGHTTP2_SETTINGS_MAX_FRAME_SIZE, 32768}};
        nghttp2_submit_settings(session_, NGHTTP2_FLAG_NONE, iv, 3);
        nghttp2_session_set_local_window_size(session_, NGHTTP2_FLAG_NONE, 0, 1 << 30);
        flush(dl);
    }
    ~H2Session() override { nghttp2_session_del(session_); }

    std::uint32_t open(Deadline dl) override {
        static const std::pair<std::string, std::string> kHeaders[] = {
            {":method", "CONNECT"}, {":authority", "localhost"}, {"user-agent", "Go-http-client/2.0"}};
        nghttp2_nv nva[3];
        for (int i = 0; i < 3; ++i) {
            nva[i].name = reinterpret_cast<uint8_t*>(const_cast<char*>(kHeaders[i].first.data()));
            nva[i].namelen = kHeaders[i].first.size();
            nva[i].value = reinterpret_cast<uint8_t*>(const_cast<char*>(kHeaders[i].second.data()));
            nva[i].valuelen = kHeaders[i].second.size();
            nva[i].flags = NGHTTP2_NV_FLAG_NONE;
        }
        nghttp2_data_provider body{};
        body.read_callback = &H2Session::on_read_body;
        const int32_t id = nghttp2_submit_request(session_, nullptr, nva, 3, &body, nullptr);
        if (id < 0) fail(std::string("h2mux: ") + nghttp2_strerror(id));
        streams_[static_cast<std::uint32_t>(id)];
        flush(dl);
        return static_cast<std::uint32_t>(id);
    }

    std::size_t read(std::uint32_t id, void* buf, std::size_t n, Deadline dl) override {
        for (;;) {
            auto& st = stream(id);
            if (st.status != 0 && st.status != 200)
                fail("unexpected status: " + std::to_string(st.status));
            if (st.status == 200 && st.available()) {
                return st.take(buf, n);
            }
            if (st.fin || eof_) {
                if (st.status == 0) fail("h2mux: stream closed before the response");
                if (st.reset) closed("h2mux: stream reset");
                return 0;
            }
            receive(dl);
        }
    }

    void write(std::uint32_t id, const void* buf, std::size_t n, Deadline dl) override {
        auto& st = stream(id);
        if (st.fin || eof_) closed("h2mux: stream closed");
        st.out.append(static_cast<const char*>(buf), n);
        nghttp2_session_resume_data(session_, static_cast<int32_t>(id));
        flush(dl);
        // Flow control may hold the body back: read until the window opens.
        while (!stream(id).out.empty()) {
            if (stream(id).fin || eof_) closed("h2mux: stream closed");
            receive(dl);
            nghttp2_session_resume_data(session_, static_cast<int32_t>(id));
            flush(dl);
        }
    }

    void close_stream(std::uint32_t id, Deadline dl) override {
        auto it = streams_.find(id);
        if (it == streams_.end()) return;
        const bool open = !it->second.fin;
        streams_.erase(it);
        if (open && !eof_) {
            nghttp2_submit_rst_stream(session_, NGHTTP2_FLAG_NONE, static_cast<int32_t>(id), NGHTTP2_CANCEL);
            flush(dl);
        }
    }

private:
    struct Stream : Buffered {
        std::string out;
        int status = 0;
    };
    Stream& stream(std::uint32_t id) {
        auto it = streams_.find(id);
        if (it == streams_.end()) closed("h2mux: stream closed");
        return it->second;
    }
    Stream* find(int32_t id) {
        auto it = streams_.find(static_cast<std::uint32_t>(id));
        return it == streams_.end() ? nullptr : &it->second;
    }
    void flush(Deadline dl) {
        const int rv = nghttp2_session_send(session_);
        if (rv != 0) fail(std::string("h2mux: ") + nghttp2_strerror(rv));
        if (!wbuf_.empty()) {
            std::string w;
            w.swap(wbuf_);
            carrier_->write_all(w, dl);
        }
    }
    void receive(Deadline dl) {
        char tmp[kReadChunk];
        const std::size_t k = carrier_->read_some(tmp, sizeof tmp, dl);
        if (k == 0) {
            eof_ = true;
            return;
        }
        const auto rv = nghttp2_session_mem_recv(session_, reinterpret_cast<const uint8_t*>(tmp), k);
        if (rv < 0) fail(std::string("h2mux: ") + nghttp2_strerror(static_cast<int>(rv)));
        flush(dl);
    }

    static ssize_t on_send(nghttp2_session*, const uint8_t* data, size_t len, int, void* user) {
        static_cast<H2Session*>(user)->wbuf_.append(reinterpret_cast<const char*>(data), len);
        return static_cast<ssize_t>(len);
    }
    static int on_data(nghttp2_session*, uint8_t, int32_t id, const uint8_t* data, size_t len, void* user) {
        auto* self = static_cast<H2Session*>(user);
        if (auto* st = self->find(id)) st->in.append(reinterpret_cast<const char*>(data), len);
        return 0;
    }
    static int on_frame(nghttp2_session*, const nghttp2_frame* frame, void* user) {
        auto* self = static_cast<H2Session*>(user);
        if ((frame->hd.flags & NGHTTP2_FLAG_END_STREAM) &&
            (frame->hd.type == NGHTTP2_DATA || frame->hd.type == NGHTTP2_HEADERS)) {
            if (auto* st = self->find(frame->hd.stream_id)) st->fin = true;
        }
        return 0;
    }
    static int on_close(nghttp2_session*, int32_t id, uint32_t error, void* user) {
        if (auto* st = static_cast<H2Session*>(user)->find(id)) {
            st->fin = true;
            if (error != NGHTTP2_NO_ERROR) st->reset = true;
        }
        return 0;
    }
    static int on_header(nghttp2_session*, const nghttp2_frame* frame, const uint8_t* name, size_t namelen,
                         const uint8_t* value, size_t valuelen, uint8_t, void* user) {
        auto* st = static_cast<H2Session*>(user)->find(frame->hd.stream_id);
        if (st && namelen == 7 && std::memcmp(name, ":status", 7) == 0) {
            int status = 0;
            std::from_chars(reinterpret_cast<const char*>(value), reinterpret_cast<const char*>(value) + valuelen,
                            status);
            // 1xx responses precede the final one.
            if (status >= 200) st->status = status;
        }
        return 0;
    }
    static ssize_t on_read_body(nghttp2_session*, int32_t id, uint8_t* buf, size_t length, uint32_t*,
                                nghttp2_data_source*, void* user) {
        auto* st = static_cast<H2Session*>(user)->find(id);
        if (!st || st->out.empty()) return NGHTTP2_ERR_DEFERRED;
        const std::size_t k = std::min(length, st->out.size());
        std::memcpy(buf, st->out.data(), k);
        st->out.erase(0, k);
        return static_cast<ssize_t>(k);
    }

    nghttp2_session* session_ = nullptr;
    std::string wbuf_;
    bool eof_ = false;
    std::map<std::uint32_t, Stream> streams_;
};

// ----------------------------------------------------------------- streams

class SessionStream final : public net::Stream {
public:
    SessionStream(SessionPtr session, std::uint32_t id, bool owner)
        : session_(std::move(session)), id_(id), owner_(owner) {}
    ~SessionStream() override {
        if (!closed_ && owner_) session_->close();
    }
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        if (closed_) closed("sing-mux: stream closed");
        return session_->read(id_, buf, n, dl);
    }
    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        if (closed_) closed("sing-mux: stream closed");
        session_->write(id_, buf, n, dl);
    }
    void close() override {
        if (closed_) return;
        closed_ = true;
        try {
            session_->close_stream(id_, net::after_ms(500));
        } catch (...) {
        }
        if (owner_) session_->close();
    }
    std::string remote_address() const override { return session_->remote_address(); }

private:
    SessionPtr session_;
    std::uint32_t id_;
    bool owner_, closed_ = false;
};

void read_status(net::Stream& s, Deadline dl) {
    unsigned char status = 0;
    if (s.read_some(&status, 1, dl) == 0) closed("sing-mux: stream closed before the response");
    if (status == 1) fail("remote error: " + read_vstring(s, dl));
    if (status != 0) fail("sing-mux: invalid response status");
}

class TcpRequestStream final : public net::Stream {
public:
    TcpRequestStream(StreamPtr inner, std::string destination)
        : inner_(std::move(inner)), destination_(std::move(destination)) {}
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        // A server-speaks-first protocol reads before writing: the request
        // has to go out for the server to answer.
        if (!request_written_) write_all(nullptr, 0, dl);
        if (!response_read_) {
            read_status(*inner_, dl);
            response_read_ = true;
        }
        return inner_->read_some(buf, n, dl);
    }
    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        if (request_written_) return inner_->write_all(buf, n, dl);
        std::string request("\0\0", 2);  // flags: TCP
        request += destination_;
        if (n) request.append(static_cast<const char*>(buf), n);
        inner_->write_all(request, dl);
        request_written_ = true;
    }
    void close() override { inner_->close(); }
    std::string remote_address() const override { return inner_->remote_address(); }

private:
    StreamPtr inner_;
    std::string destination_;
    bool request_written_ = false, response_read_ = false;
};

class PacketAddrConn final : public net::PacketConn {
public:
    explicit PacketAddrConn(StreamPtr stream) : stream_(std::move(stream)) {}
    void send_to(const void* buf, std::size_t n, const net::Endpoint& to, Deadline dl) override {
        if (n > 65535) fail("sing-mux: packet too large");
        const std::string addr = socks_addr(to.host, to.port);
        std::string out;
        if (!request_written_) {
            put_be16(out, 3);  // flags: UDP | Addr
            out += addr;       // the association's destination
        }
        out += addr;
        put_be16(out, static_cast<std::uint16_t>(n));
        out.append(static_cast<const char*>(buf), n);
        stream_->write_all(out, dl);
        request_written_ = true;
    }
    std::size_t recv_from(void* buf, std::size_t n, net::Endpoint& from, Deadline dl) override {
        if (!request_written_) fail("sing-mux: packet connection read before the first send");
        if (!response_read_) {
            read_status(*stream_, dl);
            response_read_ = true;
        }
        for (;;) {
            const std::size_t need = packet_size();
            if (need && rx_.size() >= need) {
                std::size_t off = 0;
                parse_socks_addr(rx_, off, from.host, from.port);
                const std::size_t len = be16(rx_.data() + off);
                off += 2;
                const std::size_t k = std::min(n, len);
                std::memcpy(buf, rx_.data() + off, k);
                rx_.erase(0, off + len);
                return k;
            }
            char tmp[kReadChunk];
            const std::size_t k = stream_->read_some(tmp, sizeof tmp, dl);
            if (k == 0) closed("sing-mux: packet connection closed");
            rx_.append(tmp, k);
        }
    }
    void close() override { stream_->close(); }

private:
    // Size of the first buffered packet, or 0 while its header is incomplete.
    std::size_t packet_size() const {
        if (rx_.empty()) return 0;
        std::size_t addr = 0;
        switch (static_cast<unsigned char>(rx_[0])) {
        case 1:
            addr = 7;
            break;
        case 4:
            addr = 19;
            break;
        case 3:
            if (rx_.size() < 2) return 0;
            addr = 4 + static_cast<unsigned char>(rx_[1]);
            break;
        default:
            fail("sing-mux: bad packet address type");
        }
        if (rx_.size() < addr + 2) return 0;
        return addr + 2 + be16(rx_.data() + addr);
    }

    StreamPtr stream_;
    std::string rx_;
    bool request_written_ = false, response_read_ = false;
};

class SingMuxOutbound final : public Outbound {
public:
    SingMuxOutbound(OutboundPtr inner, Options options) : inner_(std::move(inner)), opt_(options) {
        name = inner_->name;
        server = inner_->server;
        port = inner_->port;
    }
    std::string type_name() const override { return inner_->type_name(); }
    bool supports_udp() const override { return opt_.only_tcp ? inner_->supports_udp() : true; }

    StreamPtr dial(const std::string& host, std::uint16_t p, Deadline dl) override {
        auto session = new_session(dl);
        const auto id = session->open(dl);
        return tcp_request_stream(session_stream(std::move(session), id, true), socks_addr(host, p));
    }
    PacketConnPtr listen_packet(Deadline dl) override {
        if (opt_.only_tcp) return inner_->listen_packet(dl);
        auto session = new_session(dl);
        const auto id = session->open(dl);
        return packet_addr_conn(session_stream(std::move(session), id, true));
    }

private:
    SessionPtr new_session(Deadline dl) {
        StreamPtr carrier = inner_->dial(kDestinationHost, kDestinationPort, dl);
        carrier = protocol_stream(std::move(carrier),
                                  session_request(opt_.protocol, opt_.padding, default_padding_len()));
        if (opt_.padding) carrier = padding_stream(std::move(carrier));
        auto session = client_session(opt_.protocol, std::move(carrier), dl);
        if (opt_.brutal) {
            try {
                brutal_exchange(session, opt_.brutal_down, dl);
            } catch (...) {
                session->close();
                throw;
            }
            // Setting the TCP Brutal congestion control on the local socket
            // is skipped: sing-mux only logs that failure at debug level.
        }
        return session;
    }

    OutboundPtr inner_;
    Options opt_;
};

}  // namespace

std::uint64_t string_to_bps(const std::string& text) {
    if (text.empty()) return 0;
    constexpr std::uint64_t kMbps = 125000;
    std::uint64_t value = 0;
    const auto end = text.data() + text.size();
    const auto r = std::from_chars(text.data(), end, value);
    if (r.ec == std::errc() && r.ptr == end) {
        if (value > std::numeric_limits<std::uint64_t>::max() / kMbps) return 0;
        return value * kMbps;
    }
    static const std::regex rate(R"(^(\d+)\s*([KMGT]?)([Bb])ps$)");
    std::smatch m;
    if (!std::regex_match(text, m, rate)) return 0;
    std::uint64_t n = 1;
    if (m[2].length()) {
        const auto prefix = std::string_view("KMGT").find(m[2].str()[0]);
        for (std::size_t i = 0; i <= prefix; ++i) n *= 1000;
    }
    const auto digits = m[1].str();
    std::from_chars(digits.data(), digits.data() + digits.size(), value);  // overflow leaves 0, as ParseUint does
    n *= value;
    return m[3].str() == "b" ? n / 8 : n;
}

Options parse_options(const Opts& smux) {
    Options o;
    const std::string protocol = smux.str("protocol");
    if (protocol.empty() || protocol == "h2mux") o.protocol = kH2mux;
    else if (protocol == "smux") o.protocol = kSmux;
    else if (protocol == "yamux") o.protocol = kYamux;
    else fail("unknown protocol: " + protocol);
    o.padding = smux.boolean("padding");
    o.only_tcp = smux.boolean("only-tcp");
    o.max_connections = smux.integer("max-connections");
    o.min_streams = smux.integer("min-streams");
    o.max_streams = smux.integer("max-streams");
    const Opts brutal = smux.sub("brutal-opts");
    o.brutal = brutal.boolean("enabled");
    o.brutal_up = string_to_bps(brutal.str("up"));
    o.brutal_down = string_to_bps(brutal.str("down"));
    return o;
}

std::string session_request(Protocol protocol, bool padding, std::size_t padding_len) {
    std::string out;
    out.push_back(padding ? 1 : 0);
    out.push_back(static_cast<char>(protocol));
    if (padding) {
        out.push_back(1);
        put_be16(out, static_cast<std::uint16_t>(padding_len));
        out.append(padding_len, '\0');
    }
    return out;
}

StreamPtr protocol_stream(StreamPtr inner, std::string request) {
    return std::make_unique<ProtocolStream>(std::move(inner), std::move(request));
}

StreamPtr padding_stream(StreamPtr inner, std::function<std::size_t()> padding_len) {
    return std::make_unique<PaddingStream>(std::move(inner), std::move(padding_len));
}

SessionPtr client_session(Protocol protocol, StreamPtr carrier, Deadline dl) {
    switch (protocol) {
    case kSmux:
        return std::make_shared<SmuxSession>(std::move(carrier));
    case kYamux:
        return std::make_shared<YamuxSession>(std::move(carrier));
    case kH2mux:
        return std::make_shared<H2Session>(std::move(carrier), dl);
    }
    fail("unexpected protocol " + std::to_string(protocol));
}

StreamPtr session_stream(SessionPtr session, std::uint32_t id, bool owner) {
    return std::make_unique<SessionStream>(std::move(session), id, owner);
}

StreamPtr tcp_request_stream(StreamPtr stream, std::string destination) {
    return std::make_unique<TcpRequestStream>(std::move(stream), std::move(destination));
}

PacketConnPtr packet_addr_conn(StreamPtr stream) { return std::make_unique<PacketAddrConn>(std::move(stream)); }

std::uint64_t brutal_exchange(const SessionPtr& session, std::uint64_t receive_bps, Deadline dl) {
    const std::string prefix = "brutal exchange: ";
    try {
        const auto id = session->open(dl);
        auto conn = tcp_request_stream(session_stream(session, id, false), socks_addr(kBrutalExchangeDomain, 0));
        std::string request;
        put_be64(request, receive_bps);
        conn->write_all(request, dl);
        unsigned char ok = 0;
        conn->read_exact(&ok, 1, dl);
        if (!ok) fail("remote error: " + read_vstring(*conn, dl));
        char rate[8];
        conn->read_exact(rate, 8, dl);
        conn->close();
        return be64(rate);
    } catch (const NetError& e) {
        throw NetError(e.kind(), prefix + e.what());
    } catch (const std::exception& e) {
        fail(prefix + e.what());
    }
}

OutboundPtr wrap(OutboundPtr inner, const Options& options) {
    return std::make_unique<SingMuxOutbound>(std::move(inner), options);
}

}  // namespace ms::proxy::singmux
