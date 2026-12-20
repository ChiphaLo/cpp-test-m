// sing-mux framing against byte-exact expectations from metacubex/sing-mux
// v0.3.12 (protocol.go, padding.go) and the smux / yamux wire formats.
#include <gtest/gtest.h>

#include <algorithm>
#include <cstring>

#include "proxy/base.hpp"
#include "proxy/singmux.hpp"

namespace {

using namespace ms;
namespace sm = ms::proxy::singmux;

class Pipe final : public net::Stream {
public:
    std::string input, output;
    std::size_t max_read = SIZE_MAX;
    bool closed = false;
    std::size_t read_some(void* dst, std::size_t n, net::Deadline) override {
        const std::size_t got = std::min({n, input.size(), max_read});
        if (got == 0) return 0;
        std::memcpy(dst, input.data(), got);
        input.erase(0, got);
        return got;
    }
    void write_all(const void* src, std::size_t n, net::Deadline) override {
        output.append(static_cast<const char*>(src), n);
    }
    void close() override { closed = true; }
};

std::string bytes(std::initializer_list<int> list) {
    std::string out;
    for (int b : list) out.push_back(static_cast<char>(b));
    return out;
}

std::string smux(int cmd, std::uint32_t sid, const std::string& data = {}) {
    std::string f = bytes({1, cmd, static_cast<int>(data.size() & 0xff), static_cast<int>(data.size() >> 8)});
    for (int i = 0; i < 4; ++i) f.push_back(static_cast<char>(sid >> (8 * i)));
    return f + data;
}

std::string yamux(int type, int flags, std::uint32_t sid, std::uint32_t length, const std::string& data = {}) {
    std::string f = bytes({0, type});
    proxy::put_be16(f, static_cast<std::uint16_t>(flags));
    proxy::put_be32(f, sid);
    proxy::put_be32(f, length);
    return f + data;
}

const std::string kExampleAddr = bytes({3, 11}) + "example.com" + bytes({1, 0xbb});

TEST(SingMux, ParsesOptions) {
    auto o = sm::parse_options(proxy::Opts(YAML::Load(
        "{enabled: true, padding: true, only-tcp: true, max-streams: 4, "
        "brutal-opts: {enabled: true, up: '50', down: 100 Mbps}}")));
    EXPECT_EQ(o.protocol, sm::kH2mux);
    EXPECT_TRUE(o.padding);
    EXPECT_TRUE(o.only_tcp);
    EXPECT_EQ(o.max_streams, 4);
    EXPECT_TRUE(o.brutal);
    EXPECT_EQ(o.brutal_up, 50u * 125000);
    EXPECT_EQ(o.brutal_down, 100u * 125000);
    EXPECT_EQ(sm::parse_options(proxy::Opts(YAML::Load("{protocol: smux}"))).protocol, sm::kSmux);
    EXPECT_EQ(sm::parse_options(proxy::Opts(YAML::Load("{protocol: yamux}"))).protocol, sm::kYamux);
    // The protocol name is matched as written, like the Go switch.
    EXPECT_THROW(sm::parse_options(proxy::Opts(YAML::Load("{protocol: SMUX}"))), std::exception);
}

TEST(SingMux, StringToBps) {
    EXPECT_EQ(sm::string_to_bps(""), 0u);
    EXPECT_EQ(sm::string_to_bps("100"), 12500000u);
    EXPECT_EQ(sm::string_to_bps("10 MBps"), 10000000u);
    EXPECT_EQ(sm::string_to_bps("8Kbps"), 1000u);
    EXPECT_EQ(sm::string_to_bps("1 Gbps"), 125000000u);
    EXPECT_EQ(sm::string_to_bps("3 bps"), 0u);  // integer division by 8
    EXPECT_EQ(sm::string_to_bps("fast"), 0u);
    EXPECT_EQ(sm::string_to_bps("10 mbps"), 0u);
}

TEST(SingMux, SessionRequest) {
    EXPECT_EQ(sm::session_request(sm::kSmux, false, 300), bytes({0, 0}));
    EXPECT_EQ(sm::session_request(sm::kH2mux, false, 300), bytes({0, 2}));
    EXPECT_EQ(sm::session_request(sm::kYamux, true, 300), bytes({1, 1, 1, 1, 44}) + std::string(300, '\0'));
}

TEST(SingMux, ProtocolRequestPrecedesFirstPaddedWrite) {
    auto pipe = std::make_unique<Pipe>();
    Pipe* wire = pipe.get();
    auto s = sm::padding_stream(sm::protocol_stream(std::move(pipe), bytes({0, 0})), [] { return std::size_t(3); });
    const auto dl = net::after_ms(1000);
    s->write_all("ab", dl);
    EXPECT_EQ(wire->output, bytes({0, 0, 0, 2, 0, 3}) + "ab" + std::string(3, '\0'));
    wire->output.clear();
    for (int i = 1; i < sm::kFirstPaddings; ++i) s->write_all("x", dl);
    EXPECT_EQ(wire->output.size(), 15u * 8);
    wire->output.clear();
    s->write_all("plain", dl);
    EXPECT_EQ(wire->output, "plain");
}

TEST(SingMux, PaddingSplitsLargeWrites) {
    auto pipe = std::make_unique<Pipe>();
    Pipe* wire = pipe.get();
    auto s = sm::padding_stream(std::move(pipe), [] { return std::size_t(0); });
    s->write_all(std::string(70000, 'z'), net::after_ms(1000));
    ASSERT_EQ(wire->output.size(), 4 + 65535 + 4 + (70000 - 65535));
    EXPECT_EQ(wire->output.substr(0, 4), bytes({0xff, 0xff, 0, 0}));
    EXPECT_EQ(wire->output.substr(4 + 65535, 4), bytes({0x11, 0x71, 0, 0}));
}

TEST(SingMux, PaddingReadSkipsPaddingAcrossShortReads) {
    auto pipe = std::make_unique<Pipe>();
    pipe->max_read = 3;  // header, data and padding arrive in pieces
    pipe->input = bytes({0, 5, 0, 2}) + "hello" + bytes({0, 0}) +  // data, padding
                  bytes({0, 0, 0, 4}) + std::string(4, '\0') +      // empty frame
                  bytes({0, 3, 0, 0}) + "abc";
    for (int i = 3; i < sm::kFirstPaddings; ++i) pipe->input += bytes({0, 1, 0, 1}) + "." + std::string(1, '\0');
    pipe->input += "tail";
    auto s = sm::padding_stream(std::move(pipe));
    EXPECT_EQ(s->read_all(net::after_ms(1000)), "helloabc" + std::string(13, '.') + "tail");
}

TEST(SingMux, SmuxStreamCarriesRequestAndResponse) {
    auto pipe = std::make_unique<Pipe>();
    Pipe* wire = pipe.get();
    wire->input = smux(2, 3, bytes({0}) + "ok") + smux(2, 5, "other stream") + smux(1, 3);
    const auto dl = net::after_ms(1000);
    auto session = sm::client_session(sm::kSmux, std::move(pipe), dl);
    const auto id = session->open(dl);
    EXPECT_EQ(id, 3u);
    auto stream = sm::tcp_request_stream(sm::session_stream(session, id, true), kExampleAddr);
    stream->write_all("hi", dl);
    EXPECT_EQ(stream->read_all(dl), "ok");
    EXPECT_EQ(wire->output, smux(0, 3) + smux(2, 3, bytes({0, 0}) + kExampleAddr + "hi"));
    stream->close();
    EXPECT_EQ(wire->output.substr(wire->output.size() - 8), smux(1, 3));
    EXPECT_TRUE(wire->closed);
}

TEST(SingMux, SmuxReportsRemoteError) {
    auto pipe = std::make_unique<Pipe>();
    pipe->input = smux(2, 3, bytes({1, 7}) + "refused");
    const auto dl = net::after_ms(1000);
    auto session = sm::client_session(sm::kSmux, std::move(pipe), dl);
    auto stream = sm::tcp_request_stream(sm::session_stream(session, session->open(dl), true), kExampleAddr);
    try {
        char c;
        stream->read_some(&c, 1, dl);  // sends the request first
        FAIL();
    } catch (const std::exception& e) {
        EXPECT_STREQ(e.what(), "remote error: refused");
    }
}

TEST(SingMux, YamuxFlowControl) {
    auto pipe = std::make_unique<Pipe>();
    Pipe* wire = pipe.get();
    const std::string big(200 * 1024, 'd');
    wire->input = yamux(1, 2, 1, 0) +  // ACK
                  yamux(0, 0, 1, 1 + big.size(), bytes({0}) + big) + yamux(2, 1, 0, 77) +  // ping
                  yamux(1, 4, 1, 0);                                                     // FIN
    const auto dl = net::after_ms(1000);
    auto session = sm::client_session(sm::kYamux, std::move(pipe), dl);
    const auto id = session->open(dl);
    EXPECT_EQ(id, 1u);
    auto stream = sm::tcp_request_stream(sm::session_stream(session, id, true), kExampleAddr);
    stream->write_all("hi", dl);
    const std::string expect_out = yamux(1, 1, 1, 0) + yamux(0, 0, 1, 2 + kExampleAddr.size() + 2) +
                                   bytes({0, 0}) + kExampleAddr + "hi";
    EXPECT_EQ(wire->output, expect_out);
    EXPECT_EQ(stream->read_all(dl), big);
    // The ping is answered, and the window is topped up once more than
    // half of it was consumed.
    const std::string rest = wire->output.substr(expect_out.size());
    EXPECT_NE(rest.find(yamux(2, 2, 0, 77)), std::string::npos);
    EXPECT_NE(rest.find(yamux(1, 0, 1, 0).substr(0, 8)), std::string::npos);
}

TEST(SingMux, YamuxWaitsForSendWindow) {
    auto pipe = std::make_unique<Pipe>();
    Pipe* wire = pipe.get();
    wire->input = yamux(1, 2, 1, 100);  // ACK opens 100 more bytes
    const auto dl = net::after_ms(1000);
    auto session = sm::client_session(sm::kYamux, std::move(pipe), dl);
    const auto id = session->open(dl);
    const std::string payload(256 * 1024 + 100, 'u');
    session->write(id, payload.data(), payload.size(), dl);
    const std::size_t frames = wire->output.size() - 12 - payload.size();
    EXPECT_EQ(frames, 2u * 12);  // the whole window, then the extra 100 bytes
    EXPECT_THROW(session->write(id, "x", 1, dl), net::NetError);  // window empty, session at EOF
}

TEST(SingMux, PacketAddrConnection) {
    auto pipe = std::make_unique<Pipe>();
    Pipe* wire = pipe.get();
    const std::string a = bytes({1, 127, 0, 0, 1, 0x1f, 0x90});
    wire->input = smux(2, 3, bytes({0}) + a + bytes({0, 4}) + "pong") + smux(2, 3, a + bytes({0, 2}) + "ok");
    const auto dl = net::after_ms(1000);
    auto session = sm::client_session(sm::kSmux, std::move(pipe), dl);
    auto pc = sm::packet_addr_conn(sm::session_stream(session, session->open(dl), true));
    pc->send_to("ping", 4, {"127.0.0.1", 8080}, dl);
    pc->send_to("2", 1, {"127.0.0.1", 8080}, dl);
    EXPECT_EQ(wire->output, smux(0, 3) + smux(2, 3, bytes({0, 3}) + a + a + bytes({0, 4}) + "ping") +
                                smux(2, 3, a + bytes({0, 1}) + "2"));
    char buf[16];
    net::Endpoint from;
    ASSERT_EQ(pc->recv_from(buf, sizeof buf, from, dl), 4u);
    EXPECT_EQ(std::string(buf, 4), "pong");
    EXPECT_EQ(from.host, "127.0.0.1");
    EXPECT_EQ(from.port, 8080);
    ASSERT_EQ(pc->recv_from(buf, sizeof buf, from, dl), 2u);
    EXPECT_EQ(std::string(buf, 2), "ok");
}

TEST(SingMux, BrutalExchange) {
    const std::string request = bytes({0, 0, 3, 17}) + "_BrutalBwExchange" + bytes({0, 0}) +
                                bytes({0, 0, 0, 0, 0, 0x98, 0x96, 0x80});
    {
        auto pipe = std::make_unique<Pipe>();
        Pipe* wire = pipe.get();
        wire->input = smux(2, 3, bytes({0, 1, 0, 0, 0, 0, 0, 0x0f, 0x42, 0x40}));
        const auto dl = net::after_ms(1000);
        auto session = sm::client_session(sm::kSmux, std::move(pipe), dl);
        EXPECT_EQ(sm::brutal_exchange(session, 10000000, dl), 1000000u);
        EXPECT_EQ(wire->output, smux(0, 3) + smux(2, 3, request) + smux(1, 3));
        EXPECT_FALSE(wire->closed);  // the session stays for the real stream
        EXPECT_EQ(session->open(dl), 5u);
    }
    {
        auto pipe = std::make_unique<Pipe>();
        pipe->input = smux(2, 3, bytes({0, 0, 4}) + "nope");
        const auto dl = net::after_ms(1000);
        auto session = sm::client_session(sm::kSmux, std::move(pipe), dl);
        try {
            sm::brutal_exchange(session, 10000000, dl);
            FAIL();
        } catch (const std::exception& e) {
            EXPECT_STREQ(e.what(), "brutal exchange: remote error: nope");
        }
    }
}

TEST(SingMux, WrapsAnyProxyType) {
    std::string err;
    auto ob = proxy::make_outbound(YAML::Load("{name: n, type: ss, server: 127.0.0.1, port: 1, cipher: aes-128-gcm, "
                                              "password: p, smux: {enabled: true, protocol: yamux}}"),
                                   err);
    ASSERT_TRUE(ob) << err;
    EXPECT_EQ(ob->type_name(), "Shadowsocks");
    EXPECT_EQ(ob->name, "n");
    EXPECT_EQ(ob->addr(), "127.0.0.1:1");
    EXPECT_TRUE(ob->supports_udp());
    auto disabled = proxy::make_outbound(YAML::Load("{name: n, type: ss, server: 127.0.0.1, port: 1, "
                                                    "cipher: aes-128-gcm, password: p, smux: {enabled: false}}"),
                                         err);
    ASSERT_TRUE(disabled) << err;
    EXPECT_FALSE(disabled->supports_udp());
}

}  // namespace
