#include <gtest/gtest.h>

#include <algorithm>
#include <cstring>

#include "proxy/transport.hpp"
#include "proxy/mux.hpp"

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

TEST(HttpUpgrade, ExchangesUpgradeHeadersAndThenCarriesRawBytes) {
    auto pipe = std::make_unique<Pipe>();
    Pipe* wire = pipe.get();
    wire->input = "HTTP/1.1 101 Switching Protocols\r\nConnection: keep-alive, Upgrade\r\n"
                  "Upgrade: websocket, h2c\r\n\r\n"
                  "server-bytes";
    const ms::proxy::Opts opts(YAML::Load(
        "{httpupgrade-opts: {host: edge.example, path: '/raw?token=1', headers: {X-Test: present}}}"));

    EXPECT_TRUE(ms::proxy::known_network("httpupgrade"));
    auto stream = ms::proxy::apply_network(std::move(pipe), opts, "httpupgrade", {}, "origin.example", 443,
                                           ms::net::after_ms(1000));
    EXPECT_EQ(stream->read_all(ms::net::after_ms(1000)), "server-bytes");
    stream->write_all("client-bytes", ms::net::after_ms(1000));
    EXPECT_EQ(wire->output,
              "GET /raw?token=1 HTTP/1.1\r\nHost: edge.example\r\nX-Test: present\r\n"
              "User-Agent: Go-http-client/1.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
              "client-bytes");
}

TEST(HttpUpgrade, RejectsNonUpgradeResponse) {
    auto pipe = std::make_unique<Pipe>();
    pipe->input = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    const ms::proxy::Opts opts(YAML::Load("{httpupgrade-opts: {path: /raw}}"));
    EXPECT_THROW(ms::proxy::apply_network(std::move(pipe), opts, "httpupgrade", {}, "origin.example", 443,
                                          ms::net::after_ms(1000)),
                 ms::net::NetError);
}

TEST(SingMux, OpensSmuxTcpStreamWithProtocolAndDestinationHeaders) {
    auto pipe = std::make_unique<Pipe>();
    Pipe* wire = pipe.get();
    std::string response;
    response.push_back(1);  // smux v1
    response.push_back(2);  // PSH
    response.push_back(3);  // len low
    response.push_back(0);  // len high
    response.push_back(3);  // stream id low
    response.append(3, '\0');
    response.push_back(0);  // sing-mux stream success
    response += "ok";
    wire->input = response;

    auto stream = ms::proxy::sing_mux_smux_client(std::move(pipe), "example.com", 443, ms::net::after_ms(1000));
    stream->write_all("hi", ms::net::after_ms(1000));
    EXPECT_EQ(stream->read_all(ms::net::after_ms(1000)), "ok");

    std::string expected("\0\0", 2);  // sing-mux v0, smux
    expected.push_back(1);              // smux SYN
    expected.push_back(0);
    expected.append(2, '\0');
    expected.push_back(3);
    expected.append(3, '\0');
    expected.push_back(1);  // smux PSH
    expected.push_back(2);
    expected.push_back(19); // little-endian payload length
    expected.push_back(0);
    expected.push_back(3);  // stream id
    expected.append(3, '\0');
    expected.append("\0\0", 2); // TCP flags
    expected.push_back(3);        // SOCKS domain address
    expected.push_back(11);
    expected += "example.com";
    expected.push_back(static_cast<char>(1));
    expected.push_back(static_cast<char>(0xbb));
    expected += "hi";
    EXPECT_EQ(wire->output, expected);
}

}  // namespace
