// A real mihomo listener speaks QUIC to the C++ outbound. All proxy
// traffic and both echo destinations stay on the IPv4 loopback interface.
#include "mihomo_harness.hpp"

#include <array>
#include <thread>
#include <vector>

#include "../unit/udp_server.hpp"

namespace {
using interop::QuicMode;
using ms::net::NetError;

// Reuse one association across different destinations, as in the STUN
// macro. The larger packet exercises fragmentation in datagram mode.
void check_udp(ms::proxy::Outbound& ob, std::size_t large = 4096) {
    interop::UdpEcho first, second;
    ASSERT_NE(first.port(), second.port());
    const auto dl = ms::net::after_ms(10000);
    auto pc = ob.listen_packet(dl);
    ASSERT_TRUE(pc);
    for (int round = 0; round < 3; ++round) {
        SCOPED_TRACE(round);
        const auto port = round == 1 ? second.port() : first.port();
        const std::size_t size = round == 1 ? large : (round == 0 ? 273 : 901);
        std::string msg(size, '\0');
        for (std::size_t i = 0; i < size; ++i) msg[i] = static_cast<char>((i * 131 + i / 256 + round) & 0xff);
        pc->send_to(msg.data(), msg.size(), {"127.0.0.1", port}, dl);
        ms::net::Endpoint from;
        char buf[8192];
        const auto n = pc->recv_from(buf, sizeof buf, from, dl);
        ASSERT_EQ(n, msg.size());
        EXPECT_TRUE(std::string_view(buf, n) == msg) << "UDP echo differs";
        EXPECT_EQ(from.host, "127.0.0.1");
        EXPECT_EQ(from.port, port);
    }
    pc->close();
}

// TUIC can return a stream before the server has checked the credentials.
// Exercise the stream and also ensure the destination was never contacted.
void expect_rejected(const YAML::Node& node, std::string_view reason = {}) {
    std::string err;
    auto ob = ms::proxy::make_outbound(node, err);
    ASSERT_TRUE(ob) << err;
    std::atomic<bool> reached = false;
    {
        testsupport::TestServer target([&](ms::net::Stream& s) {
            reached = true;
            s.write_all("unexpected", ms::net::after_ms(1000));
        });
        const auto dl = ms::net::after_ms(5000);
        try {
            auto s = ob->dial("127.0.0.1", target.port(), dl);
            s->write_all("probe", dl);
            char ch;
            EXPECT_EQ(s->read_some(&ch, 1, dl), 0u);
            EXPECT_TRUE(reason.empty()) << "missing rejection reason";
        } catch (const NetError& e) {
            EXPECT_TRUE(e.kind() == NetError::Kind::Protocol || e.kind() == NetError::Kind::Closed) << e.what();
            if (!reason.empty()) EXPECT_NE(std::string_view(e.what()).find(reason), std::string_view::npos) << e.what();
        }
    }
    EXPECT_FALSE(reached.load());
}

void run_quic(QuicMode mode) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    interop::QuicCase test(mode);
    interop::MihomoServer server({test.listener});
    ASSERT_TRUE(server.ready()) << server.log_text();
    auto node = YAML::Load(test.proxy);
    std::string err;
    auto ob = ms::proxy::make_outbound(node, err);
    ASSERT_TRUE(ob) << err;
    ASSERT_TRUE(ob->supports_udp());
    auto echo = interop::echo_server();
    try {
        ASSERT_NO_FATAL_FAILURE(interop::check_tcp_echo(*ob, echo->port()));
        // TUIC v4 native packets cannot be fragmented.
        ASSERT_NO_FATAL_FAILURE(check_udp(*ob, mode == QuicMode::TuicV4Native ? 768 : 4096));
        auto wrong = YAML::Clone(node);
        wrong[node["token"] ? "token" : "password"] = "wrong-credential";
        expect_rejected(wrong, ob->type_name() == "Hysteria2" ? "authentication failed" : "");
    } catch (const std::exception& e) {
        FAIL() << e.what() << "\n" << server.log_text();
    }
}

TEST(MihomoHysteria2, TcpAndUdp) { run_quic(QuicMode::Hysteria2); }
TEST(MihomoHysteria2, Salamander) { run_quic(QuicMode::Hysteria2Salamander); }
TEST(MihomoHysteria2, Gecko) { run_quic(QuicMode::Hysteria2Gecko); }
TEST(MihomoTuic, V4Native) { run_quic(QuicMode::TuicV4Native); }

TEST(MihomoHysteria2, VerifiesClientIdentity) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    interop::QuicCase test(QuicMode::Hysteria2);
    test.listener.pop_back();
    test.listener += ", client-auth-cert: {CERT}}";
    interop::MihomoServer server({test.listener});
    ASSERT_TRUE(server.ready()) << server.log_text();
    auto node = YAML::Load(test.proxy);
    expect_rejected(node);  // Password alone is not sufficient.

    node["certificate"] = interop::kCert;
    node["private-key"] = interop::kKey;
    std::string err;
    auto ob = ms::proxy::make_outbound(node, err);
    ASSERT_TRUE(ob) << err;
    auto echo = interop::echo_server();
    ASSERT_NO_FATAL_FAILURE(interop::check_tcp_echo(*ob, echo->port(), 32768));

    node["name-cert-verify"] = "example.com";
    // The explicit verification name re-enables trust-chain verification,
    // so the server's self-signed certificate is rejected.
    expect_rejected(node, "certificate verification failed");
}

void check_realm(const std::string& alpn) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    testsupport::StunServer stun;
    const auto realm_port = std::to_string(interop::free_port());
    const bool https = !alpn.empty();
    const std::string controller = "{name: control, type: hysteria2-realm, listen: 127.0.0.1, port: " +
        realm_port + ", token: realm-secret" +
        (https ? ", certificate: {CERT}, private-key: {KEY}, alpn: [" + alpn + "]" : "") + "}";
    const std::string options = std::string("{enable: true, server-url: '") + (https ? "https" : "http") +
        "://127.0.0.1:" + realm_port +
        "', token: realm-secret, realm-id: local-interop, stun-servers: ['127.0.0.1:" + std::to_string(stun.port()) +
        "']" + (https ? ", sni: example.com, skip-cert-verify: true, alpn: [" + alpn + "]" : "") + "}";
    interop::QuicCase test(QuicMode::Hysteria2);
    test.listener.pop_back();
    test.listener += ", realm-opts: " + options + "}";
    interop::MihomoServer server({controller, test.listener});
    ASSERT_TRUE(server.ready()) << server.log_text();
    auto node = YAML::Load(test.proxy);
    node["port"] = 1;  // QUIC must use the punched endpoint, not this port.
    node["ip-version"] = "ipv4";
    node["realm-opts"] = YAML::Load(options);
    std::string err;
    auto ob = ms::proxy::make_outbound(node, err);
    ASSERT_TRUE(ob) << err;
    auto echo = interop::echo_server();
    try {
        ASSERT_NO_FATAL_FAILURE(interop::check_tcp_echo(*ob, echo->port(), 32768));
        ASSERT_NO_FATAL_FAILURE(check_udp(*ob));
    } catch (const std::exception& e) {
        FAIL() << e.what() << '\n' << server.log_text();
    }
    node["realm-opts"]["token"] = "invalid-token";
    expect_rejected(node, "controller returned HTTP 401");
    if (https) {
        node["realm-opts"]["token"] = "realm-secret";
        node["realm-opts"]["name-cert-verify"] = "example.com";
        expect_rejected(node, "failed to verify certificate");
    }
    node["ports"] = "443,8443";
    EXPECT_FALSE(ms::proxy::make_outbound(node, err));
    EXPECT_NE(err.find("mutually exclusive"), std::string::npos);
}

TEST(MihomoHysteria2, RealmControllerAndPunch) { check_realm(""); }
TEST(MihomoHysteria2, RealmHttpsControllerAndPunch) { check_realm("http/1.1"); }
TEST(MihomoHysteria2, RealmHttp2ControllerAndPunch) { check_realm("h2"); }

// sing-mux wraps any outbound: one h2mux session per dial over a Hysteria2
// stream, with UDP inside the mux instead of QUIC datagrams.
TEST(MihomoHysteria2, SingMuxH2muxPadding) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    interop::QuicCase test(QuicMode::Hysteria2);
    test.listener.pop_back();
    test.listener += ", mux-option: {padding: true}}";
    test.proxy.pop_back();
    test.proxy += ", smux: {enabled: true, padding: true}}";
    interop::MihomoServer server({test.listener});
    ASSERT_TRUE(server.ready()) << server.log_text();
    std::string err;
    auto ob = ms::proxy::make_outbound(YAML::Load(test.proxy), err);
    ASSERT_TRUE(ob) << err;
    EXPECT_EQ(ob->type_name(), "Hysteria2");
    auto echo = interop::echo_server();
    try {
        ASSERT_NO_FATAL_FAILURE(interop::check_tcp_echo(*ob, echo->port(), 1 << 20));
        ASSERT_NO_FATAL_FAILURE(check_udp(*ob, 8000));
    } catch (const std::exception& e) {
        FAIL() << e.what() << "\n" << server.log_text();
    }
}
TEST(MihomoTuic, V4Quic) { run_quic(QuicMode::TuicV4Quic); }
TEST(MihomoTuic, V5Native) { run_quic(QuicMode::TuicV5Native); }
TEST(MihomoTuic, V5Quic) { run_quic(QuicMode::TuicV5Quic); }

void check_udp_over_stream(QuicMode mode, int version) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    interop::QuicCase test(mode);
    interop::MihomoServer server({test.listener});
    ASSERT_TRUE(server.ready()) << server.log_text();
    auto node = YAML::Load(test.proxy);
    node["udp-over-stream"] = true;
    if (version) node["udp-over-stream-version"] = version;
    if (mode == QuicMode::TuicV4Native && version == 2) node["fast-open"] = true;
    // A silent fallback to the configured native relay would fail on
    // every packet: v4 cannot fragment and v5 allows only 255 fragments.
    node["max-udp-relay-packet-size"] = 1;
    std::string err;
    auto ob = ms::proxy::make_outbound(node, err);
    ASSERT_TRUE(ob) << err;
    ASSERT_TRUE(ob->supports_udp());
    try {
        ASSERT_NO_FATAL_FAILURE(check_udp(*ob));
    } catch (const std::exception& e) {
        FAIL() << e.what() << "\n" << server.log_text();
    }

    // With fast-open off, a v4 CONNECT to the UoT address must receive
    // the server response before exposing a packet connection. Neither
    // native nor the unidirectional QUIC relay performs this exchange.
    if (mode == QuicMode::TuicV4Native && !version) {
        node["token"] = "wrong-token";
        auto bad = ms::proxy::make_outbound(node, err);
        ASSERT_TRUE(bad) << err;
        try {
            bad->listen_packet(ms::net::after_ms(5000));
            FAIL() << "accepted invalid token";
        } catch (const NetError& e) {
            EXPECT_FALSE(e.timeout()) << e.what();
        }
    }
}

TEST(MihomoTuic, V4UdpOverStreamDefault) { check_udp_over_stream(QuicMode::TuicV4Native, 0); }
TEST(MihomoTuic, V4UdpOverStreamV2FastOpen) { check_udp_over_stream(QuicMode::TuicV4Native, 2); }
TEST(MihomoTuic, V5UdpOverStreamV1) { check_udp_over_stream(QuicMode::TuicV5Native, 1); }
TEST(MihomoTuic, V5UdpOverStreamV2) { check_udp_over_stream(QuicMode::TuicV5Native, 2); }

// Two loopback ports forward to one real mihomo listener. As with a
// destination NAT rule the server sees a stable peer across a hop, and
// replies reach the client from the most recently selected port.
class QuicRelay {
public:
    explicit QuicRelay(const std::string& server_port, bool inject_loss = false) {
        sockaddr_in server{};
        server.sin_family = AF_INET;
        server.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        server.sin_port = htons(static_cast<std::uint16_t>(std::stoi(server_port)));
        if (::connect(backend_.fd, reinterpret_cast<sockaddr*>(&server), sizeof server) != 0)
            throw std::runtime_error("cannot connect QUIC test relay");
        worker_ = std::jthread([this, inject_loss](std::stop_token stop) { forward(stop, inject_loss); });
    }
    std::uint16_t port(int i) const { return ingress_[i].port; }
    std::string ports() const { return std::to_string(port(0)) + "," + std::to_string(port(1)); }
    std::array<std::atomic<std::uint16_t>, 2> client_ports{};
    std::atomic<int> dropped{0};
    std::atomic<bool> delay_until_hop{false};
    std::atomic<std::size_t> delayed_bytes{0};

private:
    void forward(std::stop_token stop, bool inject_loss) {
        pollfd p[] = {{ingress_[0].fd, POLLIN, 0}, {ingress_[1].fd, POLLIN, 0}, {backend_.fd, POLLIN, 0}};
        sockaddr_in client{};
        int active = -1, large = 0;
        std::vector<std::string> pending;
        auto reply = [&](std::string_view data) {
            ::sendto(ingress_[active].fd, data.data(), data.size(), 0,
                     reinterpret_cast<sockaddr*>(&client), sizeof client);
        };
        char buf[65536];
        while (!stop.stop_requested()) {
            if (::poll(p, 3, 20) <= 0) continue;
            for (int i = 0; i < 3; ++i) {
                if (!(p[i].revents & POLLIN)) continue;
                sockaddr_in from{};
                socklen_t len = sizeof from;
                auto n = ::recvfrom(p[i].fd, buf, sizeof buf, 0, reinterpret_cast<sockaddr*>(&from), &len);
                if (n <= 0) continue;
                if (i == 2) {
                    if (active < 0) continue;
                    if (delay_until_hop) {
                        if (pending.size() < 32) {
                            pending.emplace_back(buf, n);
                            delayed_bytes += n;
                        }
                    } else {
                        reply({buf, static_cast<std::size_t>(n)});
                    }
                    continue;
                }
                // Release queued replies on the original port only when
                // the client has actually sent through the new mapping.
                if (active >= 0 && active != i && delay_until_hop.exchange(false)) {
                    for (const auto& data : pending) reply(data);
                    pending.clear();
                }
                client_ports[i] = ntohs(from.sin_port);
                active = i;
                client = from;
                // Drop every 19th large short-header packet, leaving the
                // handshake untouched. The stream must recover all bytes.
                if (inject_loss && n >= 1000 && !(buf[0] & 0x80) && ++large % 19 == 0) {
                    ++dropped;
                    continue;
                }
                ::send(backend_.fd, buf, n, 0);
            }
        }
    }

    testsupport::LoopbackUdp ingress_[2], backend_;
    std::jthread worker_;
};

TEST(MihomoHysteria2, BrutalServerLimitWithLoss) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    interop::QuicCase test(QuicMode::Hysteria2);
    test.listener.pop_back();
    test.listener += ", down: 2 Mbps, ignore-client-bandwidth: true}";
    interop::MihomoServer server({test.listener});
    ASSERT_TRUE(server.ready()) << server.log_text();
    QuicRelay relay(test.port, true);
    auto node = YAML::Load(test.proxy);
    node["port"] = relay.port(0);
    std::string err;
    auto ob = ms::proxy::make_outbound(node, err);
    ASSERT_TRUE(ob) << err;
    auto echo = interop::echo_server();
    const auto start = ms::net::Clock::now();
    ASSERT_NO_FATAL_FAILURE(interop::check_tcp_echo(*ob, echo->port(), 192 * 1024));
    EXPECT_GE(relay.dropped.load(), 4);
    // 192 KiB at the server's 2 Mbps takes ~0.79 s. Allow for initial
    // burst credit and loss compensation, but reject an unpaced upload.
    EXPECT_GE(std::chrono::duration_cast<std::chrono::milliseconds>(ms::net::Clock::now() - start).count(), 350);

    // This listener requires a client receive rate to enable Brutal.
    auto no_rate = YAML::Load(test.proxy);
    no_rate.remove("down");
    expect_rejected(no_rate, "authentication failed");
}

TEST(MihomoHysteria2, SalamanderPortHopKeepsSession) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    interop::QuicCase test(QuicMode::Hysteria2Salamander);
    interop::MihomoServer server({test.listener});
    ASSERT_TRUE(server.ready()) << server.log_text();
    QuicRelay tcp(test.port), udp(test.port);
    auto node = YAML::Load(test.proxy);
    node.remove("port");
    node["ports"] = tcp.ports();
    node["hop-interval"] = 5;
    std::string err;
    auto ob = ms::proxy::make_outbound(node, err);
    ASSERT_TRUE(ob) << err;
    auto udp_node = YAML::Clone(node);
    udp_node["ports"] = udp.ports();
    auto udp_ob = ms::proxy::make_outbound(udp_node, err);
    ASSERT_TRUE(udp_ob) << err;
    auto echo = interop::echo_server();
    interop::UdpEcho target;
    const auto dl = ms::net::after_ms(15000);
    auto stream = ob->dial("127.0.0.1", echo->port(), dl);
    auto packets = udp_ob->listen_packet(dl);
    auto tcp_echo = [&](const std::string& message) {
        stream->write_all(message, dl);
        std::string back(message.size(), '\0');
        stream->read_exact(back.data(), back.size(), dl);
        ASSERT_EQ(back, message);
    };
    auto send = [&](const std::string& data) {
        packets->send_to(data.data(), data.size(), {"127.0.0.1", target.port()}, dl);
    };
    auto receive = [&] {
        char buf[1024];
        ms::net::Endpoint from;
        auto n = packets->recv_from(buf, sizeof buf, from, dl);
        EXPECT_EQ(from.host, "127.0.0.1");
        EXPECT_EQ(from.port, target.port());
        return std::string(buf, n);
    };
    ASSERT_NO_FATAL_FAILURE(tcp_echo("before hop"));
    send("before hop");
    ASSERT_EQ(receive(), "before hop");
    for (const auto* relay : {&tcp, &udp})
        ASSERT_NE(relay->client_ports[0].load() == 0, relay->client_ports[1].load() == 0);

    // Hold an actual UDP echo in flight. DATAGRAM frames cannot be
    // retransmitted, so filtering the previous port would lose this echo.
    udp.delay_until_hop = true;
    const std::string late(800, 'x');
    send(late);
    std::this_thread::sleep_for(std::chrono::milliseconds(5250));
    ASSERT_GE(udp.delayed_bytes.load(), late.size());
    send("after hop");
    ASSERT_NO_FATAL_FAILURE(tcp_echo("after hop"));
    const auto first = receive(), second = receive();
    EXPECT_TRUE((first == late && second == "after hop") || (second == late && first == "after hop"));
    for (const auto* relay : {&tcp, &udp}) {
        ASSERT_NE(relay->client_ports[0].load(), 0);
        ASSERT_EQ(relay->client_ports[0].load(), relay->client_ports[1].load());
    }
    ASSERT_FALSE(udp.delay_until_hop.load());
}

// More than one receive window and more than the retained send buffer.
// ACKs must release the borrowed bytes and reads must return flow credit.
TEST(MihomoTuic, StreamFlowControl) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    interop::QuicCase test(QuicMode::TuicV5Native);
    interop::MihomoServer server({test.listener});
    ASSERT_TRUE(server.ready()) << server.log_text();
    std::string err;
    auto ob = ms::proxy::make_outbound(YAML::Load(test.proxy), err);
    ASSERT_TRUE(ob) << err;
    auto echo = interop::echo_server();
    const auto dl = ms::net::after_ms(20000);
    auto s = ob->dial("127.0.0.1", echo->port(), dl);
    std::string data(65536, 'a'), back(data.size(), '\0');
    try {
        s->read_some(back.data(), 1, ms::net::after_ms(30));
        FAIL() << "unexpected data before first write";
    } catch (const NetError& e) {
        ASSERT_TRUE(e.timeout()) << e.what();
    }
    for (int round = 0; round < 80; ++round) {
        data[round] = static_cast<char>(round);
        s->write_all(data, dl);
        s->read_exact(back.data(), back.size(), dl);
        ASSERT_TRUE(back == data) << "wrong echo at round " << round;
    }
    s->close();
}

TEST(MihomoTuic, QuicCertificateVerification) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    interop::QuicCase test(QuicMode::TuicV5Native);
    interop::MihomoServer server({test.listener});
    ASSERT_TRUE(server.ready()) << server.log_text();
    auto node = YAML::Load(test.proxy);
    node.remove("skip-cert-verify");
    expect_rejected(node);  // self-signed certificate

    // A correct SHA-256 pin is sufficient even without a trusted issuer.
    std::string_view pem(interop::kCert);
    pem.remove_prefix(pem.find('\n') + 1);
    const auto der = ms::proxy::base64_decode_any(pem.substr(0, pem.find("-----END")));
    ASSERT_FALSE(der.empty());
    auto pin = ms::proxy::crypto::hex(ms::proxy::crypto::sha256(der));
    ASSERT_EQ(pin.size(), 64u);
    node["fingerprint"] = pin;
    std::string err;
    auto ob = ms::proxy::make_outbound(node, err);
    ASSERT_TRUE(ob) << err;
    auto echo = interop::echo_server();
    interop::check_tcp_echo(*ob, echo->port(), 4096);

    pin[0] = pin[0] == '0' ? '1' : '0';
    node["fingerprint"] = pin;
    node["skip-cert-verify"] = true;
    expect_rejected(node);
}

}  // namespace
