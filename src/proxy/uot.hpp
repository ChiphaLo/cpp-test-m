// sing's UDP-over-TCP protocol, also used over a bidirectional TUIC stream.
#pragma once

#include <algorithm>
#include <utility>

#include "proxy/base.hpp"

namespace ms::proxy {

inline const char* uot_destination(bool v2) {
    return v2 ? "sp.v2.udp-over-tcp.arpa" : "sp.udp-over-tcp.arpa";
}

class UotPacketConn final : public net::PacketConn {
public:
    explicit UotPacketConn(StreamPtr stream, bool v2)
        : stream_(std::move(stream)), request_pending_(v2) {}

    void send_to(const void* buf, std::size_t n, const net::Endpoint& to, Deadline dl) override {
        if (!stream_) fail("uot: closed packet connection");
        if (n > 65535) fail("uot: UDP payload too large");
        if (!valid(to)) fail("uot: invalid destination");
        auto addr = socks_addr(to.host, to.port);
        std::string frame;
        if (request_pending_) {
            // v2 sends Request{IsConnect: false, Destination} once, in SOCKS
            // encoding. Every packet still carries its own UoT address.
            frame.push_back(0);
            frame += addr;
        }
        addr[0] = addr[0] == 1 ? 0 : addr[0] == 4 ? 1 : 2;
        frame += addr;
        put_be16(frame, static_cast<std::uint16_t>(n));
        if (n) frame.append(static_cast<const char*>(buf), n);
        try {
            stream_->write_all(frame, dl);
            request_pending_ = false;
        } catch (const NetError&) {
            // A partially written frame cannot be retried on the same stream.
            close();
            throw;
        }
    }

    std::size_t recv_from(void* buf, std::size_t n, net::Endpoint& from, Deadline dl) override {
        if (!stream_) fail("uot: closed packet connection");
        fill(1, dl);
        std::size_t size;
        switch (input_[0]) {
            case 0: size = 7; break;   // IPv4, family and port
            case 1: size = 19; break;  // IPv6, family and port
            case 2:
                fill(2, dl);
                size = 4 + static_cast<unsigned char>(input_[1]);
                break;
            default: fail("uot: unknown address family");
        }
        fill(size + 2, dl);
        auto addr = input_.substr(0, size);
        addr[0] = addr[0] == 0 ? 1 : addr[0] == 1 ? 4 : 3;
        net::Endpoint sender;
        std::size_t off = 0;
        if (!parse_socks_addr(addr, off, sender.host, sender.port) || !valid(sender))
            fail("uot: invalid sender");
        const auto len = be16(input_.data() + size);
        fill(size + 2 + len, dl);
        const auto copied = std::min<std::size_t>(n, len);
        if (copied) input_.copy(static_cast<char*>(buf), copied, size + 2);
        from = std::move(sender);
        received_ = 0;  // discard any truncated tail before the next frame
        return copied;
    }

    void close() override {
        if (auto stream = std::move(stream_)) stream->close();
    }

private:
    static bool valid(const net::Endpoint& ep) {
        return ep.port && !ep.host.empty() && ep.host.size() <= 255 && ep.host.find('\0') == std::string::npos;
    }

    // A read deadline may expire anywhere in the address, length or body.
    // Retain one incomplete frame across calls without reading into the next.
    void fill(std::size_t size, Deadline dl) {
        if (input_.size() < size) input_.resize(size);
        while (received_ < size) {
            const auto got = stream_->read_some(input_.data() + received_, size - received_, dl);
            if (!got) throw NetError(NetError::Kind::Closed, "uot: unexpected EOF");
            received_ += got;
        }
    }

    StreamPtr stream_;
    bool request_pending_;
    std::string input_;
    std::size_t received_ = 0;
};

}  // namespace ms::proxy
