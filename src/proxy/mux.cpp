#include "proxy/mux.hpp"

#include <cstring>
#include <memory>

namespace ms::proxy {

namespace {

std::uint16_t le16(const char* p) {
    auto* u = reinterpret_cast<const unsigned char*>(p);
    return static_cast<std::uint16_t>(u[0] | (u[1] << 8));
}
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

class MuxCool final : public net::Stream {
public:
    explicit MuxCool(StreamPtr s) : s_(std::move(s)) {
        // New session frame: id 0, network TCP, port 0, address 127.0.0.1
        pending_ = std::string("\x00\x00\x00\x00\x01\x00\x01\x00\x00\x01\x7f\x00\x00\x01", 14);
        pending_[0] = 0;
        pending_[1] = static_cast<char>(pending_.size() - 2);
    }
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        while (remain_ == 0) {
            char h[2];
            s_->read_exact(h, 2, dl);
            const std::size_t meta = be16(h);
            if (meta > 512 || meta < 4) fail("mux.cool: invalid metalen");
            std::string m(meta, '\0');
            s_->read_exact(m.data(), meta, dl);
            const unsigned char status = static_cast<unsigned char>(m[2]);
            const unsigned char opt = static_cast<unsigned char>(m[3]);
            if (status == 0x03) return 0;  // end
            if (!(opt & 0x01)) continue;
            s_->read_exact(h, 2, dl);
            remain_ = be16(h);
        }
        std::size_t k = s_->read_some(buf, std::min(n, remain_), dl);
        if (k == 0) fail("mux.cool: truncated frame");
        remain_ -= k;
        return k;
    }
    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        std::string out;
        out.swap(pending_);
        const char* p = static_cast<const char*>(buf);
        do {
            std::size_t k = std::min<std::size_t>(n, 0xffff);
            out += std::string("\x00\x04\x00\x00\x02\x01", 6);
            put_be16(out, static_cast<std::uint16_t>(k));
            out.append(p, k);
            p += k;
            n -= k;
        } while (n > 0);
        s_->write_all(out, dl);
    }
    void close() override {
        try {
            s_->write_all(std::string("\x00\x04\x00\x00\x03\x00", 6), net::after_ms(200));
        } catch (...) {
        }
        s_->close();
    }
    std::string remote_address() const override { return s_->remote_address(); }

private:
    StreamPtr s_;
    std::string pending_;
    std::size_t remain_ = 0;
};

class Smux final : public net::Stream {
public:
    Smux(StreamPtr s, int version, Deadline dl) : s_(std::move(s)), ver_(static_cast<char>(version)) {
        s_->write_all(frame(0, ""), dl);  // SYN
    }
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        while (pos_ >= in_.size()) {
            in_.clear();
            pos_ = 0;
            if (eof_) return 0;
            char h[8];
            std::size_t got = 0;
            while (got < 8) {
                std::size_t k = s_->read_some(h + got, 8 - got, dl);
                if (k == 0) {
                    if (got == 0) return 0;
                    fail("smux: truncated frame");
                }
                got += k;
            }
            const unsigned char cmd = static_cast<unsigned char>(h[1]);
            const std::size_t len = le16(h + 2);
            const std::uint32_t sid = le32(h + 4);
            std::string data(len, '\0');
            if (len) s_->read_exact(data.data(), len, dl);
            if (sid != kSid) continue;
            if (cmd == 2) {  // PSH
                in_ = std::move(data);
                consumed_ += len;
                if (ver_ == 2 && consumed_ >= kWindow / 2) {
                    std::string upd;
                    put_le32(upd, static_cast<std::uint32_t>(consumed_total_ += consumed_));
                    put_le32(upd, kWindow);
                    consumed_ = 0;
                    s_->write_all(frame(4, upd), dl);
                }
            } else if (cmd == 1) {  // FIN
                eof_ = true;
            } else if (cmd == 4 && len >= 8) {  // UPD
                peer_consumed_ = le32(data.data());
                peer_window_ = le32(data.data() + 4);
            }
        }
        std::size_t k = std::min(n, in_.size() - pos_);
        std::memcpy(buf, in_.data() + pos_, k);
        pos_ += k;
        return k;
    }
    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        const char* p = static_cast<const char*>(buf);
        while (n > 0) {
            std::size_t k = std::min<std::size_t>(n, 32768);
            s_->write_all(frame(2, std::string(p, k)), dl);
            sent_ += k;
            p += k;
            n -= k;
        }
    }
    void close() override {
        try {
            s_->write_all(frame(1, ""), net::after_ms(200));
        } catch (...) {
        }
        s_->close();
    }
    std::string remote_address() const override { return s_->remote_address(); }

private:
    static constexpr std::uint32_t kSid = 3;  // first client stream
    static constexpr std::uint32_t kWindow = 65536;
    std::string frame(char cmd, const std::string& data) const {
        std::string f;
        f.push_back(ver_);
        f.push_back(cmd);
        put_le16(f, static_cast<std::uint16_t>(data.size()));
        put_le32(f, kSid);
        f += data;
        return f;
    }
    StreamPtr s_;
    char ver_;
    std::string in_;
    std::size_t pos_ = 0;
    bool eof_ = false;
    std::uint64_t consumed_ = 0, consumed_total_ = 0, sent_ = 0;
    std::uint32_t peer_consumed_ = 0, peer_window_ = kWindow;
};

class SingMuxOpenStream final : public net::Stream {
public:
    SingMuxOpenStream(StreamPtr stream, std::string destination)
        : stream_(std::move(stream)), destination_(std::move(destination)) {}

    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        if (!response_read_) {
            unsigned char status = 0;
            stream_->read_exact(&status, 1, dl);
            if (status == 1) {
                std::string length_bytes;
                for (int i = 0; i < 10; ++i) {
                    unsigned char byte = 0;
                    stream_->read_exact(&byte, 1, dl);
                    length_bytes.push_back(static_cast<char>(byte));
                    if ((byte & 0x80) == 0) break;
                    if (i == 9) fail("sing-mux: invalid error string length");
                }
                std::uint64_t length = 0;
                int shift = 0;
                for (unsigned char byte : length_bytes) {
                    length |= std::uint64_t(byte & 0x7f) << shift;
                    shift += 7;
                }
                if (length > 4096) fail("sing-mux: remote error is too large");
                std::string message(static_cast<std::size_t>(length), '\0');
                if (!message.empty()) stream_->read_exact(message.data(), message.size(), dl);
                fail("sing-mux: " + message);
            }
            if (status != 0) fail("sing-mux: invalid response status");
            response_read_ = true;
        }
        return stream_->read_some(buf, n, dl);
    }

    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        if (request_written_) {
            stream_->write_all(buf, n, dl);
            return;
        }
        request_written_ = true;
        std::string request("\0\0", 2);  // TCP request flags
        request += destination_;
        request.append(static_cast<const char*>(buf), n);
        stream_->write_all(request, dl);
    }

    void close() override { stream_->close(); }
    std::string remote_address() const override { return stream_->remote_address(); }

private:
    StreamPtr stream_;
    std::string destination_;
    bool request_written_ = false, response_read_ = false;
};

}  // namespace

StreamPtr mux_cool_client(StreamPtr s) { return std::make_unique<MuxCool>(std::move(s)); }

StreamPtr smux_client(StreamPtr s, int version, Deadline dl) {
    return std::make_unique<Smux>(std::move(s), version == 2 ? 2 : 1, dl);
}

StreamPtr sing_mux_smux_client(StreamPtr s, const std::string& host, std::uint16_t port, Deadline dl) {
    // sing-mux v0 session preface: protocol version 0, smux protocol 0.
    s->write_all(std::string("\0\0", 2), dl);
    StreamPtr carrier = smux_client(std::move(s), 1, dl);
    return std::make_unique<SingMuxOpenStream>(std::move(carrier), socks_addr(host, port));
}

}  // namespace ms::proxy
