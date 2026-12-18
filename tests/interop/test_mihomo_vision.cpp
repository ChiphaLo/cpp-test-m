// The second loopback listener supplies both REALITY's TLS destination and
// a real TLS session inside VLESS. Neither leg needs an external server.
#include "mihomo_harness.hpp"

#include "net/tls.hpp"
#include "proxy/vision.hpp"

namespace {
using interop::VlessMode;

void check_inner_tls(ms::proxy::Outbound& ob, std::uint16_t https_port, std::uint16_t echo_port,
                     bool vision, bool tls13) {
    const auto dl = ms::net::after_ms(15000);
    auto tunnel = ob.dial("127.0.0.1", https_port, dl);
    auto* stream = dynamic_cast<ms::proxy::VisionStream*>(tunnel.get());
    ASSERT_EQ(stream != nullptr, vision);
    ms::net::TlsOptions opt;
    opt.sni = "example.com";
    opt.verify = false;  // The local HTTPS listener uses the harness certificate.
    opt.tls13_only = tls13;
    opt.tls12_max = !tls13;
    auto tls = ms::net::tls_client(std::move(tunnel), opt, dl);
    const auto dest = "127.0.0.1:" + std::to_string(echo_port);
    tls->write_all("CONNECT " + dest + " HTTP/1.1\r\nHost: " + dest + "\r\n\r\n", dl);
    std::string rest;
    const auto head = ms::proxy::read_http_head(*tls, dl, rest);
    ASSERT_EQ(ms::proxy::http_status(head), 200) << head;
    ASSERT_TRUE(rest.empty());

    std::string data(32768, '\0'), back(data.size(), '\0');
    for (int round = 0; round < 16; ++round) {
        for (std::size_t i = 0; i < data.size(); ++i) data[i] = static_cast<char>((i * 131 + round) & 0xff);
        tls->write_all(data, dl);
        tls->read_exact(back.data(), back.size(), dl);
        ASSERT_TRUE(back == data) << "TLS echo differs in round " << round;
    }
    // A successful echo alone also passes if the client omits flow entirely.
    // tls still owns the original tunnel here.
    if (stream) {
        EXPECT_EQ(stream->direct_read(), tls13);
        EXPECT_EQ(stream->direct_write(), tls13);
    }
    tls->close();
}

void run_vless(VlessMode mode) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    interop::VlessTlsCase test(mode);
    ASSERT_TRUE(test.target.ready()) << test.target.log_text();
    interop::MihomoServer server({test.listener});
    ASSERT_TRUE(server.ready()) << server.log_text();
    auto node = YAML::Load(test.proxy);
    std::string err;
    auto ob = ms::proxy::make_outbound(node, err);
    ASSERT_TRUE(ob) << err;
    auto echo = interop::echo_server();
    try {
        interop::check_tcp_echo(*ob, echo->port());
        check_inner_tls(*ob, test.https_port, echo->port(), test.vision, true);
        if (test.vision) check_inner_tls(*ob, test.https_port, echo->port(), true, false);
        interop::UdpEcho udp;
        interop::check_udp_echo(*ob, udp.port());
        if (test.reality) {
            // REALITY must reject the ordinary certificate returned by the
            // fallback listener even when normal PKI checks are disabled.
            node["skip-cert-verify"] = true;
            const auto other_key = ms::proxy::base64_encode(ms::proxy::crypto::x25519_generate().pub, true, false);
            for (const auto* field : {"short-id", "public-key"}) {
                SCOPED_TRACE(field);
                auto bad = YAML::Clone(node);
                bad["reality-opts"][field] = std::string_view(field) == "short-id" ? "0123456789abcdee" : other_key;
                auto wrong = ms::proxy::make_outbound(bad, err);
                ASSERT_TRUE(wrong) << err;
                try {
                    wrong->dial("127.0.0.1", echo->port(), ms::net::after_ms(5000));
                    FAIL() << "REALITY accepted the wrong " << field;
                } catch (const ms::net::NetError& e) {
                    EXPECT_EQ(e.kind(), ms::net::NetError::Kind::Protocol);
                    EXPECT_NE(std::string(e.what()).find("REALITY authentication failed"), std::string::npos)
                        << e.what();
                }
            }
        }
    } catch (const std::exception& e) {
        FAIL() << e.what() << "\n" << server.log_text() << "\n" << test.target.log_text();
    }
}

TEST(MihomoVless, VisionTls) { run_vless(VlessMode::VisionTls); }
TEST(MihomoVless, Reality) { run_vless(VlessMode::Reality); }
TEST(MihomoVless, RealityGrpc) { run_vless(VlessMode::RealityGrpc); }
TEST(MihomoVless, VisionReality) { run_vless(VlessMode::VisionReality); }

}  // namespace
