#include <gtest/gtest.h>

#include <algorithm>
#include <utility>

#include "proxy/v2ray.hpp"

namespace {
using namespace ms;

struct MemoryStream final : net::Stream {
    std::string input, output;
    bool timeout = false;

    std::size_t read_some(void* buf, std::size_t n, net::Deadline) override {
        if (timeout) throw net::NetError(net::NetError::Kind::Timeout, "timeout");
        const auto got = input.copy(static_cast<char*>(buf), std::min<std::size_t>(n, 3));
        input.erase(0, got);
        return got;
    }
    void write_all(const void* buf, std::size_t n, net::Deadline) override {
        output.append(static_cast<const char*>(buf), n);
    }
    void close() override {}
};

const std::string kUuid(16, 'u');
const std::string kAddress("\x00\x50\x01\x7f\x00\x00\x01", 7);  // 127.0.0.1:80

TEST(VmessStream, RejectsTruncatedAndForgedResponseLengths) {
    using Kind = net::NetError::Kind;
    // The first record is a two-byte length and a 16-byte authentication tag.
    for (auto [size, kind] : {std::pair{17, Kind::Closed}, std::pair{18, Kind::Protocol}}) {
        SCOPED_TRACE(size);
        const auto dl = net::after_ms(1000);
        auto inner = std::make_unique<MemoryStream>();
        auto* wire = inner.get();
        wire->input.assign(size, '\0');
        auto s = proxy::vmess_stream(std::move(inner), kUuid, "aes-128-gcm", kAddress, proxy::V2Command::Tcp, dl);
        std::string buf = "unchanged";
        // No bytes arrived on this attempt. A retry must process the
        // actual header rather than reporting a permanently failed state.
        wire->timeout = true;
        EXPECT_THROW(s->read_some(buf.data(), buf.size(), dl), net::NetError);
        wire->timeout = false;
        try {
            s->read_some(buf.data(), buf.size(), dl);
            FAIL() << "accepted invalid response";
        } catch (const net::NetError& e) {
            EXPECT_EQ(e.kind(), kind);
        }
        EXPECT_TRUE(wire->input.empty());
        wire->input = "later bytes";
        EXPECT_THROW(s->read_some(buf.data(), buf.size(), dl), net::NetError);
        EXPECT_EQ(wire->input, "later bytes");
        EXPECT_EQ(buf, "unchanged");
    }
}

TEST(VmessStream, UdpRejectsInvalidSizesWithoutSplittingOrWriting) {
    const auto dl = net::after_ms(1000);
    auto inner = std::make_unique<MemoryStream>();
    auto* wire = inner.get();
    auto s = proxy::vmess_stream(std::move(inner), kUuid, "none", kAddress, proxy::V2Command::Udp, dl);
    wire->output.clear();  // discard the AEAD handshake
    EXPECT_THROW(s->write_all("", 0, dl), net::NetError);
    EXPECT_THROW(s->write_all(std::string(15001, 'x'), dl), net::NetError);
    EXPECT_TRUE(wire->output.empty());
    const std::string packet(15000, 'p');
    s->write_all(packet, dl);
    EXPECT_EQ(wire->output, "\x3a\x98" + packet);
}

}  // namespace
