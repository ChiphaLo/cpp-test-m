#include "proxy/h3_tunnel.hpp"

#include "proxy/encoding.hpp"
#include "proxy/xhttp_h3.hpp"

namespace ms::proxy::h3 {
namespace {

void put_prefix(std::string& out, unsigned tag, unsigned bits, std::size_t n) {
    const std::size_t mask = (std::size_t{1} << bits) - 1;
    if (n < mask) {
        out += static_cast<char>(tag | n);
        return;
    }
    out += static_cast<char>(tag | mask);
    n -= mask;
    while (n >= 128) {
        out += static_cast<char>(0x80 | (n & 0x7f));
        n >>= 7;
    }
    out += static_cast<char>(n);
}

std::uint64_t read_varint(net::Stream& s, Deadline dl, bool& eof) {
    unsigned char first;
    if (!s.read_some(&first, 1, dl)) {
        eof = true;
        return 0;
    }
    std::uint64_t v = first & 0x3f;
    for (std::size_t i = 1; i < (std::size_t{1} << (first >> 6)); ++i) {
        unsigned char b;
        s.read_exact(&b, 1, dl);
        v = v << 8 | b;
    }
    return v;
}

class DataStream final : public net::Stream {
public:
    DataStream(QuicPtr q, StreamPtr s) : q_(std::move(q)), s_(std::move(s)) {}
    ~DataStream() override { DataStream::close(); }
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        if (!q_) throw NetError(NetError::Kind::Closed, "h3: stream closed");
        if (!n) return 0;
        while (left_ == 0) {
            bool eof = false;
            const auto type = read_varint(*s_, dl, eof);
            if (eof) return 0;
            const auto len = read_varint(*s_, dl, eof);
            if (eof) fail("h3: truncated frame");
            if (type == kFrameData) {
                left_ = len;
                continue;
            }
            for (std::uint64_t skip = len; skip;) {  // trailers, unknown frames
                char chunk[4096];
                const auto k =
                    s_->read_some(chunk, static_cast<std::size_t>(std::min<std::uint64_t>(skip, sizeof chunk)), dl);
                if (!k) fail("h3: truncated frame");
                skip -= k;
            }
        }
        const auto k = s_->read_some(buf, static_cast<std::size_t>(std::min<std::uint64_t>(n, left_)), dl);
        if (!k) fail("h3: truncated DATA frame");
        left_ -= k;
        return k;
    }
    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        if (!q_) throw NetError(NetError::Kind::Closed, "h3: stream closed");
        if (!n) return;
        s_->write_all(frame(kFrameData, {static_cast<const char*>(buf), n}), dl);
    }
    void close() override {
        if (!q_) return;
        q_->close();
        s_->close();
        q_.reset();
    }
    std::string remote_address() const override { return s_ ? s_->remote_address() : std::string(); }

private:
    QuicPtr q_;
    StreamPtr s_;
    std::uint64_t left_ = 0;
};

}  // namespace

std::string frame(std::uint64_t type, std::string_view payload) {
    std::string out;
    put_quic_varint(out, type);
    put_quic_varint(out, payload.size());
    out += payload;
    return out;
}

std::string literal_headers(const std::vector<std::pair<std::string, std::string>>& fields) {
    std::string out("\x00\x00", 2);  // Required Insert Count 0, Base 0
    for (const auto& [name, value] : fields) {
        put_prefix(out, 0x20, 3, name.size());
        out += name;
        put_prefix(out, 0x00, 7, value.size());
        out += value;
    }
    return out;
}

void open_control(QuicSession& q, const std::vector<std::pair<std::uint64_t, std::uint64_t>>& settings, Deadline dl) {
    std::string payload;
    for (const auto& [id, value] : settings) {
        put_quic_varint(payload, id);
        put_quic_varint(payload, value);
    }
    q.write_uni(q.open_uni(dl), std::string(1, '\0') + frame(kFrameSettings, payload), false, dl);
}

int read_status(net::Stream& s, Deadline dl) {
    for (;;) {
        bool eof = false;
        const auto type = read_varint(s, dl, eof);
        if (eof) fail("h3: stream closed before the response");
        const auto len = read_varint(s, dl, eof);
        if (eof || len > (1u << 20)) fail("h3: invalid response frame");
        std::string payload(static_cast<std::size_t>(len), '\0');
        if (len) s.read_exact(payload.data(), payload.size(), dl);
        if (type == kFrameData) fail("h3: DATA before the response HEADERS");
        if (type != kFrameHeaders) continue;
        const int status = xhttp::h3::decode_status(payload);
        if (status == 0) fail("h3: response without :status");
        if (status >= 200) return status;
    }
}

StreamPtr data_stream(QuicPtr q, StreamPtr s) { return std::make_unique<DataStream>(std::move(q), std::move(s)); }

}  // namespace ms::proxy::h3
