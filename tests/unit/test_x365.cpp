#include <gtest/gtest.h>

#include <algorithm>
#include <cstring>

#include "proxy/crypto.hpp"
#include "proxy/protocols.hpp"

namespace {

class Pipe final : public ms::net::Stream {
public:
    std::string input;
    std::string output;
    std::size_t read_some(void* dst, std::size_t n, ms::net::Deadline) override {
        const std::size_t got = std::min(n, input.size());
        if (got == 0) return 0;
        std::memcpy(dst, input.data(), got);
        input.erase(0, got);
        return got;
    }
    void write_all(const void* src, std::size_t n, ms::net::Deadline) override {
        output.append(static_cast<const char*>(src), n);
    }
    void close() override {}
};

TEST(X365, EncodesFirstRequestWithMappedUuidAndWaitsForResponseMagic) {
    using namespace std::string_literals;
    auto pipe = std::make_unique<Pipe>();
    Pipe* wire = pipe.get();
    wire->input = "X365\x00"s + "reply";
    auto stream = ms::proxy::x365_stream(std::move(pipe), "test-id", "example.com", 443);

    stream->write_all("hello", ms::net::after_ms(1000));
    stream->write_all("!", ms::net::after_ms(1000));
    EXPECT_EQ(stream->read_all(ms::net::after_ms(1000)), "reply");

    std::string expected = "X365\x01\x01"s;
    std::string id;
    ASSERT_TRUE(ms::proxy::crypto::unhex("0a3ed06e5daf5efc8552ed40c62d6111", id));
    expected += id;
    expected.push_back('\x01');
    expected.push_back('\xbb');
    expected.push_back('\x02');
    expected.push_back('\x0b');
    expected += "example.com";
    expected += "hello!";
    EXPECT_EQ(wire->output, expected);
}

TEST(X365, ParsesNativeOutboundAndRejectsOtherXhttpModes) {
    std::string err;
    auto node = YAML::Load("{name: test, type: x365, server: 127.0.0.1, port: 443, uuid: test-id}");
    auto outbound = ms::proxy::make_outbound(node, err);
    ASSERT_TRUE(outbound) << err;
    EXPECT_EQ(outbound->type_name(), "X365");
    EXPECT_FALSE(outbound->supports_udp());

    node["xhttp-opts"] = YAML::Load("{mode: stream-up}");
    err.clear();
    EXPECT_FALSE(ms::proxy::make_outbound(node, err));
    EXPECT_NE(err.find("stream-one"), std::string::npos);
}

}  // namespace
