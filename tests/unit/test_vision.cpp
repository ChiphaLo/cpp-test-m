#include <gtest/gtest.h>

#include <algorithm>
#include <utility>

#include "proxy/crypto.hpp"
#include "proxy/encoding.hpp"
#include "proxy/vision.hpp"

namespace {
using namespace ms;
using namespace std::string_literals;

const std::string kUuid(16, 'u');
const auto kClient = "\x16\x03\x01\x00\x04\x01\x00\x00\x00"s;
const auto kApp = "\x17\x03\x03\x00\x04test"s;

// A ServerHello with an empty session ID and one supported_versions
// extension. Include a lookalike in the random to catch substring scans.
std::string server_hello() {
    return "\x16\x03\x03\x00\x32\x02\x00\x00\x2e\x03\x03"s +
           "\x00\x2b\x00\x02\x03\x04"s + std::string(26, 'r') +
           "\x00\x13\x01\x00\x00\x06\x00\x2b\x00\x02\x03\x04"s;
}

std::string frame(char cmd, const std::string& payload, std::uint16_t pad = 3) {
    std::string data(1, cmd);
    proxy::put_be16(data, static_cast<std::uint16_t>(payload.size()));
    proxy::put_be16(data, pad);
    return data + payload + std::string(pad, 'p');
}

struct Pipe final : net::Stream {
    std::string input, output;
    bool timeout = false;
    std::size_t read_some(void* dst, std::size_t n, net::Deadline) override {
        if (timeout) throw net::NetError(net::NetError::Kind::Timeout, "timeout");
        const auto got = input.copy(static_cast<char*>(dst), std::min<std::size_t>(n, 2));
        input.erase(0, got);
        return got;
    }
    void write_all(const void* src, std::size_t n, net::Deadline) override {
        output.append(static_cast<const char*>(src), n);
    }
    void close() override {}
};

struct TestTls final : net::TlsConn {
    Pipe outer, raw;
    std::string buffered;
    std::string negotiated_alpn() const override { return {}; }
    std::string take_unconsumed() override { return std::exchange(buffered, {}); }
    net::Stream& inner() override { return raw; }
    std::size_t read_some(void* dst, std::size_t n, net::Deadline dl) override { return outer.read_some(dst, n, dl); }
    void write_all(const void* src, std::size_t n, net::Deadline dl) override { outer.write_all(src, n, dl); }
    void close() override {}
};

struct Connection {
    explicit Connection(std::unique_ptr<TestTls> outer = std::make_unique<TestTls>())
        : tls(outer.get()), s(std::move(outer), *tls, kUuid) {}
    TestTls* tls;
    proxy::VisionStream s;
    const net::Deadline dl = net::after_ms(1000);
};

TEST(Vision, FragmentedPaddingAndEndStayOnTls) {
    Connection c;
    auto& outer = c.tls->outer;
    outer.input = kUuid + frame(0, "") + frame(0, "A", 300) + frame(1, "B") + "unframed";
    c.tls->raw.input = "must not read";
    outer.timeout = true;
    char ch;
    EXPECT_EQ(c.s.read_some(&ch, 0, c.dl), 0u);
    EXPECT_THROW(c.s.read_some(&ch, 1, c.dl), net::NetError);
    outer.timeout = false;
    EXPECT_EQ(c.s.read_all(c.dl), "ABunframed");
    EXPECT_FALSE(c.s.direct_read());
    EXPECT_EQ(c.tls->raw.input, "must not read");
}

TEST(Vision, DirectDrainsReadAheadAndSwitchesEachDirectionOnce) {
    Connection c;
    auto& outer = c.tls->outer;
    c.s.write_all(kClient, c.dl);
    ASSERT_EQ(outer.output.substr(0, 17), kUuid + '\0');
    EXPECT_GE(outer.output.size(), 21 + 900);
    outer.output.clear();
    outer.input = kUuid;
    const auto hello = server_hello();
    for (char ch : hello) outer.input += frame(0, std::string(1, ch));
    outer.input += frame(2, kApp, 64);
    c.tls->buffered = "ahead";
    c.tls->raw.input = "raw";
    std::string received;
    char ch;
    while (c.s.read_some(&ch, 1, c.dl)) received += ch;
    EXPECT_EQ(received, hello + kApp + "aheadraw");
    EXPECT_TRUE(c.s.direct_read());
    EXPECT_FALSE(c.s.direct_write());
    EXPECT_TRUE(c.tls->buffered.empty());
    c.s.write_all(kApp, c.dl);
    ASSERT_TRUE(c.s.direct_write());
    ASSERT_GE(outer.output.size(), 5u + kApp.size());
    EXPECT_EQ(outer.output[0], 2);
    EXPECT_EQ(outer.output.substr(5, kApp.size()), kApp);
    EXPECT_TRUE(c.tls->raw.output.empty());
    c.s.write_all("next", c.dl);
    EXPECT_EQ(c.tls->raw.output, "next");
}

TEST(Vision, RejectsWrongUuidInvalidCommandsAndTruncation) {
    for (auto input : {"bad"s, std::string(16, 'x') + frame(0, "data"), kUuid + frame('\xff', "data"),
                       kUuid + frame(2, "not TLS"), kUuid + frame(1, "data").substr(0, 7),
                       kUuid + frame(1, "data").substr(0, 10)}) {
        Connection c;
        c.tls->outer.input = input;
        char ch = 0;
        EXPECT_THROW(c.s.read_some(&ch, 1, c.dl), net::NetError);
        c.tls->outer.input = kUuid + frame(1, "more");
        EXPECT_THROW(c.s.read_some(&ch, 1, c.dl), net::NetError);
        EXPECT_EQ(ch, 0);
        EXPECT_FALSE(c.s.direct_read());
    }
}

TEST(Vision, NoDirectOnTls12MalformedExtensionsOrUnsupportedCipher) {
    for (int offset : {54, 48, 45}) {
        Connection c;
        auto& outer = c.tls->outer;
        c.s.write_all(kClient, c.dl);
        outer.output.clear();
        auto hello = server_hello();
        hello[offset] = offset == 54 ? 3 : 5;
        outer.input = kUuid + frame(0, hello);
        EXPECT_EQ(c.s.read_all(c.dl), hello);
        c.s.write_all(kApp, c.dl);
        ASSERT_FALSE(outer.output.empty());
        EXPECT_EQ(outer.output[0], 1);
        c.s.write_all("next", c.dl);
        EXPECT_TRUE(outer.output.ends_with("next"));
        EXPECT_TRUE(c.tls->raw.output.empty());
        EXPECT_FALSE(c.s.direct_write());
    }
}

TEST(Vision, LargePlainWriteHasOneUuidAndEndsOnTls) {
    Connection c;
    std::string data(100000, 'x');
    c.s.write_all(data, c.dl);
    std::string_view wire = c.tls->outer.output;
    ASSERT_TRUE(wire.starts_with(kUuid));
    wire.remove_prefix(kUuid.size());
    std::string back;
    for (int i = 1; i <= 7; ++i) {
        ASSERT_GE(wire.size(), 5u);
        ASSERT_EQ(wire[0], i == 7 ? 1 : 0);
        const std::size_t len = proxy::be16(wire.data() + 1);
        ASSERT_EQ(proxy::be16(wire.data() + 3), 0);
        ASSERT_LE(len, 8192 - 21);
        ASSERT_GE(wire.size(), len + 5);
        back.append(wire.substr(5, len));
        wire.remove_prefix(5 + len);
    }
    back.append(wire);
    EXPECT_TRUE(back == data);
    EXPECT_TRUE(c.tls->raw.output.empty());
}

TEST(Vless, VisionAndRealityOptions) {
    const auto key = proxy::base64_encode(proxy::crypto::x25519_generate().pub, true, false);
    const auto valid = YAML::Load("{type: vless, name: test, server: 127.0.0.1, port: 443, uuid: test, tls: true, "
                                  "servername: example.com, flow: xtls-rprx-vision, reality-opts: {public-key: '" +
                                  key + "', short-id: '01abcdef'}}");
    std::string err;
    ASSERT_TRUE(proxy::make_outbound(valid, err)) << err;
    auto alt = YAML::Clone(valid);
    alt["flow"] = "xtls-rprx-vision-udp443";
    alt["reality-opts"]["short-id"] = "";
    EXPECT_TRUE(proxy::make_outbound(alt, err)) << err;
    for (const auto option : {"tls: false", "network: ws", "network: grpc", "network: h2", "flow: other",
                              "flow: []", "servername: 127.0.0.1", "servername: '-bad.example'",
                              "reality-opts: null", "reality-opts: []", "reality-opts: {}", "fingerprint: abcd",
                              "ech-opts: {enable: true}", "certificate: client.pem"}) {
        SCOPED_TRACE(option);
        auto node = YAML::Clone(valid);
        const auto change = YAML::Load(option);
        for (const auto& kv : change) node[kv.first.Scalar()] = kv.second;
        err.clear();
        EXPECT_FALSE(proxy::make_outbound(node, err));
        EXPECT_FALSE(err.empty());
    }
    for (const auto option : {"short-id: '123'", "short-id: '123456789012345678'", "short-id: 'gg'", "short-id: []",
                              "public-key: 'abc'", "public-key: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'",
                              "support-x25519mlkem768: true"}) {
        SCOPED_TRACE(option);
        auto node = YAML::Clone(valid);
        node.remove("flow");
        const auto change = YAML::Load(option);
        for (const auto& kv : change) node["reality-opts"][kv.first.Scalar()] = kv.second;
        err.clear();
        EXPECT_FALSE(proxy::make_outbound(node, err));
        EXPECT_FALSE(err.empty());
    }
}

}  // namespace
