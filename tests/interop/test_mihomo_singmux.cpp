// sing-mux (`smux`) over real mihomo listeners, which hand the
// sp.mux.sing-box.arpa destination to sing-mux's server. Every protocol and
// padding mode is crossed with a TCP echo and a UDP echo through the mux.
#include "mihomo_harness.hpp"

#include <future>
#include <thread>
#include <vector>

namespace {

using interop::run_case;

const std::string kSsIn = "{name: in, type: shadowsocks, listen: 127.0.0.1, port: {PORT}, cipher: aes-128-gcm, "
                          "password: pw";
const std::string kSsOut = "{name: n, type: ss, server: 127.0.0.1, port: {PORT}, cipher: aes-128-gcm, password: pw";

std::string mux(const std::string& protocol, bool padding, const std::string& extra = {}) {
    return ", smux: {enabled: true, protocol: " + protocol + (padding ? ", padding: true" : "") + extra + "}";
}

struct Variant {
    const char* protocol;
    bool padding;
};

class MihomoSingMux : public ::testing::TestWithParam<Variant> {};

TEST_P(MihomoSingMux, ShadowsocksTcpAndUdp) {
    const auto [protocol, padding] = GetParam();
    // The server only accepts padded sessions when its mux-option says so.
    const std::string in = kSsIn + (padding ? ", mux-option: {padding: true}}" : "}");
    // `udp` stays off on both sides: the mux session carries the packets.
    run_case({std::string("ss-") + protocol, in, kSsOut + mux(protocol, padding) + "}", true, 2 << 20});
}

std::vector<std::string> mux_tcp_peers(const std::string& log, std::uint16_t port) {
    const auto target = " --> 127.0.0.1:" + std::to_string(port) + " ";
    constexpr std::string_view prefix = "[TCP] 127.0.0.1:";
    std::vector<std::string> peers;
    std::istringstream lines(log);
    for (std::string line; std::getline(lines, line);) {
        auto pos = line.find(prefix);
        if (pos != std::string::npos && line.find(target, pos) != std::string::npos) {
            pos += prefix.size();
            peers.push_back(line.substr(pos, line.find_first_not_of("0123456789", pos) - pos));
        }
    }
    return peers;
}

void ping_mux_stream(ms::net::Stream& s, const std::string& msg, ms::net::Deadline dl) {
    s.write_all(msg, dl);
    std::string got(msg.size(), '\0');
    s.read_exact(got.data(), got.size(), dl);
    EXPECT_EQ(got, msg);
}

TEST_P(MihomoSingMux, SharedCarrierProgressAndIsolation) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    const auto [protocol, padding] = GetParam();
    const auto port = std::to_string(interop::free_port());
    const auto listener = kSsIn + (padding ? ", mux-option: {padding: true}}" : "}");
    interop::MihomoServer server({interop::replace_all(listener, "{PORT}", port)});
    ASSERT_TRUE(server.ready()) << server.log_text();
    std::string err;
    auto outbound = ms::proxy::make_outbound(YAML::Load(interop::replace_all(
        kSsOut + mux(protocol, padding, ", max-connections: 1") + "}", "{PORT}", port)), err);
    ASSERT_TRUE(outbound) << err;
    auto echo = interop::echo_server();
    try {
        auto quiet = outbound->dial("127.0.0.1", echo->port(), ms::net::after_ms(3000));
        ping_mux_stream(*quiet, "quiet", ms::net::after_ms(3000));
        std::promise<void> started;
        auto waiting = std::async(std::launch::async, [&] {
            started.set_value();
            char byte;
            try {
                quiet->read_some(&byte, 1, ms::net::after_ms(3000));
            } catch (const ms::net::NetError& e) {
                return std::string(e.what());
            }
            return std::string{};
        });
        started.get_future().wait();
        EXPECT_EQ(waiting.wait_for(std::chrono::milliseconds(10)), std::future_status::timeout);
        const auto fast = ms::net::after_ms(1000);
        auto sibling = outbound->dial("127.0.0.1", echo->port(), fast);
        ping_mux_stream(*sibling, "another stream progresses", fast);
        quiet->interrupt();
        EXPECT_NE(waiting.get().find("interrupted"), std::string::npos);
        quiet->close();

        auto refused = outbound->dial("127.0.0.1", interop::free_port(), ms::net::after_ms(3000));
        try {
            refused->write_all("x", ms::net::after_ms(500));
            char byte;
            EXPECT_EQ(refused->read_some(&byte, 1, ms::net::after_ms(250)), 0u);
        } catch (const ms::net::NetError& e) {
            // Mihomo may retry the refused TCP target before sending EOF.
            EXPECT_TRUE(e.timeout() || e.kind() == ms::net::NetError::Kind::Closed ||
                        e.kind() == ms::net::NetError::Kind::Protocol) << e.what();
        }
        refused->close();
        interop::UdpEcho udp;
        interop::check_udp_echo(*outbound, udp.port());
        ping_mux_stream(*sibling, "survived", ms::net::after_ms(3000));

        // Both echo streams in the listener's stream log came
        // from the same TCP source port: not just two separate mux sessions.
        const auto peers = mux_tcp_peers(server.log_text(), echo->port());
        ASSERT_EQ(peers.size(), 2u) << server.log_text();
        EXPECT_EQ(peers[0], peers[1]) << server.log_text();
    } catch (const std::exception& e) {
        ADD_FAILURE() << e.what() << "\n" << server.log_text();
    }
}

INSTANTIATE_TEST_SUITE_P(Protocols, MihomoSingMux,
                         ::testing::Values(Variant{"smux", false}, Variant{"smux", true}, Variant{"yamux", false},
                                           Variant{"yamux", true}, Variant{"h2mux", false}, Variant{"h2mux", true}),
                         [](const auto& info) {
                             return std::string(info.param.protocol) + (info.param.padding ? "Padding" : "");
                         });

const std::string kUuid = "2b0c2e3a-8c4e-4c1d-9d3e-111111111111";
const std::string kTlsIn = ", certificate: {CERT}, private-key: {KEY}";
const std::string kTlsOut = ", tls: true, servername: example.com, skip-cert-verify: true";

TEST(MihomoSingMuxOver, VlessTlsDefaultProtocol) {
    const std::string in =
        "{name: in, type: vless, listen: 127.0.0.1, port: {PORT}, users: [{username: u, uuid: " + kUuid + "}]" +
        kTlsIn + "}";
    // No protocol: h2mux.
    const std::string out = "{name: n, type: vless, server: 127.0.0.1, port: {PORT}, uuid: " + kUuid + kTlsOut +
                            ", smux: {enabled: true}}";
    run_case({"vless-h2mux", in, out, true, 1 << 20});
}

TEST(MihomoSingMuxOver, VmessWebSocketYamuxPadding) {
    const std::string in = "{name: in, type: vmess, listen: 127.0.0.1, port: {PORT}, users: [{username: u, uuid: " +
                           kUuid + ", alterId: 0}], ws-path: /ws, mux-option: {padding: true}}";
    const std::string out = "{name: n, type: vmess, server: 127.0.0.1, port: {PORT}, uuid: " + kUuid +
                            ", alterId: 0, cipher: auto, network: ws, ws-opts: {path: /ws}" + mux("yamux", true) + "}";
    run_case({"vmess-ws-yamux", in, out, true, 1 << 20});
}

TEST(MihomoSingMuxOver, TrojanSmux) {
    const std::string in = "{name: in, type: trojan, listen: 127.0.0.1, port: {PORT}, users: [{password: tpw}]" +
                           kTlsIn + "}";
    const std::string out = "{name: n, type: trojan, server: 127.0.0.1, port: {PORT}, password: tpw, "
                            "sni: example.com, skip-cert-verify: true" + mux("smux", false) + "}";
    run_case({"trojan-smux", in, out, true, 1 << 20});
}

TEST(MihomoSingMuxOver, OnlyTcpLeavesUdpToTheProxy) {
    // only-tcp: UDP uses the Shadowsocks relay, which needs `udp` on both ends.
    run_case({"ss-only-tcp", kSsIn + ", udp: true}", kSsOut + ", udp: true" + mux("h2mux", false, ", only-tcp: true") + "}",
              true});
}

template <class F>
void with_server(const std::string& listener, const std::string& proxy, F&& body) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    const auto port = std::to_string(interop::free_port());
    interop::MihomoServer server({interop::replace_all(listener, "{PORT}", port)});
    ASSERT_TRUE(server.ready()) << server.log_text();
    std::string err;
    auto ob = ms::proxy::make_outbound(YAML::Load(interop::replace_all(proxy, "{PORT}", port)), err);
    ASSERT_TRUE(ob) << err;
    body(*ob, server);
}

TEST(MihomoSingMuxOver, PoolSpreadsOverLeastActiveCarriers) {
    with_server(kSsIn + "}", kSsOut + mux("yamux", false, ", max-connections: 2, min-streams: 2") + "}",
                [](ms::proxy::Outbound& out, interop::MihomoServer& server) {
                    auto echo = interop::echo_server();
                    std::vector<ms::net::StreamPtr> streams;
                    for (int i = 0; i < 5; ++i) {
                        const auto dl = ms::net::after_ms(3000);
                        streams.push_back(out.dial("127.0.0.1", echo->port(), dl));
                        ping_mux_stream(*streams.back(), "stream " + std::to_string(i), dl);
                    }
                    auto peers = mux_tcp_peers(server.log_text(), echo->port());
                    ASSERT_EQ(peers.size(), 5u) << server.log_text();
                    EXPECT_NE(peers[0], peers[2]);
                    EXPECT_EQ(peers[0], peers[1]);
                    EXPECT_EQ(peers[2], peers[3]);
                    EXPECT_EQ(peers[0], peers[4]);
                });
}

TEST(MihomoSingMuxOver, UnpaddedSessionRejected) {
    with_server(kSsIn + ", mux-option: {padding: true}}", kSsOut + mux("smux", false) + "}",
                [](ms::proxy::Outbound& ob, interop::MihomoServer&) {
                    auto echo = interop::echo_server();
                    const auto dl = ms::net::after_ms(5000);
                    EXPECT_ANY_THROW({
                        auto s = ob.dial("127.0.0.1", echo->port(), dl);
                        s->write_all("probe", dl);
                        char c;
                        if (s->read_some(&c, 1, dl) == 0) throw std::runtime_error("closed");
                    });
                });
}

TEST(MihomoSingMuxOver, BrutalNotEnabledByServer) {
    for (const char* protocol : {"smux", "yamux", "h2mux"}) {
        SCOPED_TRACE(protocol);
        with_server(kSsIn + "}", kSsOut + mux(protocol, false, ", brutal-opts: {enabled: true, up: 10, down: 20}") + "}",
                    [](ms::proxy::Outbound& ob, interop::MihomoServer& server) {
                        try {
                            ob.dial("127.0.0.1", 9, ms::net::after_ms(5000));
                            ADD_FAILURE() << "dial succeeded\n" << server.log_text();
                        } catch (const std::exception& e) {
                            EXPECT_STREQ(e.what(),
                                         "brutal exchange: remote error: brutal is not enabled by the server");
                        }
                    });
    }
}

TEST(MihomoSingMuxOver, ConcurrentDialsAndUnreachableTarget) {
    with_server(kSsIn + "}", kSsOut + mux("yamux", false) + "}", [](ms::proxy::Outbound& ob, interop::MihomoServer&) {
        auto echo = interop::echo_server();
        std::vector<std::thread> threads;
        for (int i = 0; i < 4; ++i)
            threads.emplace_back([&] { interop::check_tcp_echo(ob, echo->port(), 300000); });
        for (auto& t : threads) t.join();
        // A refused destination closes the stream without data.
        const auto dl = ms::net::after_ms(5000);
        auto s = ob.dial("127.0.0.1", interop::free_port(), dl);
        s->write_all("x", dl);
        char c;
        try {
            EXPECT_EQ(s->read_some(&c, 1, dl), 0u);
        } catch (const ms::net::NetError&) {
        }
    });
}

}  // namespace
