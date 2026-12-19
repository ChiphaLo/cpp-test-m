// Native outbounds against mihomo listeners: Shadowsocks (every cipher the
// listener supports, plugins), Trojan (tcp, ws, grpc), SOCKS5 and HTTP.
#include "mihomo_harness.hpp"

using interop::Case;
using interop::run_case;

namespace {

const char* kPsk16 = "DgDLZ2IZHzCRrS28Q80uNw==";
const char* kPsk32 = "PvdMRHUR3IPfFojpxtOACoZxDigan4VmVbIoi5nwosc=";

std::string ss_password(const std::string& cipher) {
    if (cipher.rfind("2022-", 0) == 0) return cipher.find("-128-") != std::string::npos ? kPsk16 : kPsk32;
    return "interop-password";
}

class SsCipher : public ::testing::TestWithParam<std::string> {};

TEST_P(SsCipher, TcpAndUdp) {
    const std::string c = GetParam(), pw = ss_password(c);
    run_case({c,
              "{name: in, type: shadowsocks, listen: 127.0.0.1, port: {PORT}, cipher: " + c + ", password: '" + pw +
                  "', udp: true}",
              "{name: n, type: ss, server: 127.0.0.1, port: {PORT}, cipher: " + c + ", password: '" + pw +
                  "', udp: true}",
              true});
}

std::string param_name(const ::testing::TestParamInfo<std::string>& i) {
    std::string s;
    for (char ch : i.param) s.push_back(std::isalnum(static_cast<unsigned char>(ch)) ? ch : '_');
    return s;
}

INSTANTIATE_TEST_SUITE_P(Mihomo, SsCipher,
                         ::testing::Values("none", "aes-128-gcm", "aes-192-gcm", "aes-256-gcm",
                                           "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
                                           "chacha8-ietf-poly1305", "xchacha8-ietf-poly1305", "aes-128-ccm",
                                           "aes-192-ccm", "aes-256-ccm", "aes-128-gcm-siv", "aes-256-gcm-siv",
                                           "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
                                           "2022-blake3-chacha20-poly1305", "2022-blake3-chacha8-poly1305",
                                           "2022-blake3-aes-128-ccm", "2022-blake3-aes-256-ccm", "aes-128-ctr",
                                           "aes-192-ctr", "aes-256-ctr", "aes-128-cfb", "aes-192-cfb",
                                           "aes-256-cfb", "rc4-md5", "chacha20-ietf", "xchacha20", "chacha20"),
                         param_name);

const std::string kSsIn = "{name: in, type: shadowsocks, listen: 127.0.0.1, port: {PORT}, cipher: aes-128-gcm, "
                          "password: pw, udp: true";
const std::string kSsOut = "{name: n, type: ss, server: 127.0.0.1, port: {PORT}, cipher: aes-128-gcm, password: pw";

TEST(MihomoSs, SimpleObfsHttp) {
    run_case({"obfs-http", kSsIn + ", simple-obfs: {enable: true, mode: http}}",
              kSsOut + ", plugin: obfs, plugin-opts: {mode: http, host: bing.com}}"});
}

TEST(MihomoSs, SimpleObfsTls) {
    run_case({"obfs-tls", kSsIn + ", simple-obfs: {enable: true, mode: tls}}",
              kSsOut + ", plugin: obfs, plugin-opts: {mode: tls, host: bing.com}}"});
}

// ShadowTLS needs a real TLS server for the handshake: a second mihomo
// listener (trojan, which terminates TLS 1.3 with the test certificate).
void shadow_tls_case(int version) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    const std::string port = std::to_string(interop::free_port());
    const std::string dest = std::to_string(interop::free_port());
    std::string stls = "{enable: true, version: " + std::to_string(version) +
                       (version == 3 ? ", users: [{name: u, password: stpw}]" : ", password: stpw") +
                       ", handshake: {dest: '127.0.0.1:" + dest + "'}}";
    interop::MihomoServer srv(
        {"{name: dest, type: trojan, listen: 127.0.0.1, port: " + dest +
             ", users: [{password: x}], certificate: {CERT}, private-key: {KEY}}",
         interop::replace_all(kSsIn, "{PORT}", port) + ", shadow-tls: " + stls + "}"});
    ASSERT_TRUE(srv.ready()) << srv.log_text();
    std::string err;
    auto ob = ms::proxy::make_outbound(
        YAML::Load(interop::replace_all(kSsOut, "{PORT}", port) +
                   ", plugin: shadow-tls, plugin-opts: {host: example.com, password: stpw, skip-cert-verify: true, "
                   "version: " + std::to_string(version) + (version == 2 ? ", alpn: [http/1.1]" : "") + "}}"),
        err);
    ASSERT_TRUE(ob) << err;
    auto echo = interop::echo_server();
    try {
        interop::check_tcp_echo(*ob, echo->port());
    } catch (const std::exception& e) {
        ADD_FAILURE() << e.what() << "\n" << srv.log_text();
    }
}

TEST(MihomoSs, ShadowTlsV1) { shadow_tls_case(1); }
TEST(MihomoSs, ShadowTlsV2) { shadow_tls_case(2); }
TEST(MihomoSs, ShadowTlsV3) { shadow_tls_case(3); }

// Shadowsocks UDP over TCP (the outbound's udp-over-tcp option).
TEST(MihomoSs, UdpOverTcp) {
    run_case({"uot", kSsIn + "}", kSsOut + ", udp: true, udp-over-tcp: true, udp-over-tcp-version: 2}", true});
}

const std::string kTrojanIn = "{name: in, type: trojan, listen: 127.0.0.1, port: {PORT}, users: [{password: tpw}], "
                              "certificate: {CERT}, private-key: {KEY}";
const std::string kTrojanOut = "{name: n, type: trojan, server: 127.0.0.1, port: {PORT}, password: tpw, sni: "
                               "example.com, skip-cert-verify: true, udp: true";

TEST(MihomoTrojan, Tcp) { run_case({"trojan", kTrojanIn + "}", kTrojanOut + "}", true}); }

TEST(MihomoTrojan, WebSocket) {
    run_case({"trojan-ws", kTrojanIn + ", ws-path: /tws}",
              kTrojanOut + ", network: ws, ws-opts: {path: /tws}}", true});
}

TEST(MihomoTrojan, Grpc) {
    run_case({"trojan-grpc", kTrojanIn + ", grpc-service-name: tgun}",
              kTrojanOut + ", network: grpc, grpc-opts: {grpc-service-name: tgun}}", true});
}

TEST(MihomoTrojan, SsOption) {
    run_case({"trojan-ss", kTrojanIn + ", ws-path: /tws, ss-option: {enabled: true, method: aes-128-gcm, password: sp}}",
              kTrojanOut + ", network: ws, ws-opts: {path: /tws}, ss-opts: {enabled: true, method: aes-128-gcm, "
                           "password: sp}}"});
}

TEST(MihomoSocks, AuthAndUdp) {
    run_case({"socks", "{name: in, type: socks, listen: 127.0.0.1, port: {PORT}, udp: true, users: [{username: u, "
                       "password: p}]}",
              "{name: n, type: socks5, server: 127.0.0.1, port: {PORT}, username: u, password: p, udp: true}", true});
}

TEST(MihomoSocks, OverTls) {
    run_case({"socks-tls", "{name: in, type: socks, listen: 127.0.0.1, port: {PORT}, certificate: {CERT}, "
                           "private-key: {KEY}}",
              "{name: n, type: socks5, server: 127.0.0.1, port: {PORT}, tls: true, sni: example.com, "
              "skip-cert-verify: true}"});
}

TEST(MihomoHttp, AuthConnect) {
    run_case({"http", "{name: in, type: http, listen: 127.0.0.1, port: {PORT}, users: [{username: u, password: p}]}",
              "{name: n, type: http, server: 127.0.0.1, port: {PORT}, username: u, password: p}"});
}

TEST(MihomoHttp, OverTls) {
    run_case({"https", "{name: in, type: http, listen: 127.0.0.1, port: {PORT}, certificate: {CERT}, private-key: "
                       "{KEY}}",
              "{name: n, type: http, server: 127.0.0.1, port: {PORT}, tls: true, sni: example.com, "
              "skip-cert-verify: true}"});
}

TEST(MihomoTrustTunnel, Http2ConnectTcp) {
    const std::string in = "{name: trust, type: trusttunnel, listen: 127.0.0.1, port: {PORT}, "
                           "users: [{username: user, password: pass}], certificate: {CERT}, private-key: {KEY}}";
    const std::string out = "{name: trust, type: trusttunnel, server: 127.0.0.1, port: {PORT}, "
                            "username: user, password: pass, skip-cert-verify: true}";
    run_case({"trusttunnel-h2-connect", in, out, false, 65536});
}

const std::string kTrustIn = "{name: trust, type: trusttunnel, listen: 127.0.0.1, port: {PORT}, "
                             "users: [{username: user, password: pass}], certificate: {CERT}, private-key: {KEY}, "
                             "network: [tcp, udp]}";

TEST(MihomoTrustTunnel, Http2Udp) {
    run_case({"trusttunnel-h2-udp", kTrustIn,
              "{name: trust, type: trusttunnel, server: 127.0.0.1, port: {PORT}, username: user, password: pass, "
              "skip-cert-verify: true, udp: true, alpn: [h2, http/1.1], max-connections: 4, health-check: true}",
              true, 200000});
}

#ifdef MIAOSPEED_HAVE_QUIC
TEST(MihomoTrustTunnel, Http3TcpAndUdp) {
    run_case({"trusttunnel-h3", kTrustIn,
              "{name: trust, type: trusttunnel, server: 127.0.0.1, port: {PORT}, username: user, password: pass, "
              "skip-cert-verify: true, udp: true, quic: true, congestion-controller: bbr}",
              true, 1000000});
}

TEST(MihomoTrustTunnel, Http3WrongPassword) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    const auto port = std::to_string(interop::free_port());
    interop::MihomoServer srv({interop::replace_all(kTrustIn, "{PORT}", port)});
    ASSERT_TRUE(srv.ready()) << srv.log_text();
    std::string err;
    auto ob = ms::proxy::make_outbound(
        YAML::Load("{name: t, type: trusttunnel, server: 127.0.0.1, port: " + port +
                   ", username: user, password: wrong, skip-cert-verify: true, quic: true}"),
        err);
    ASSERT_TRUE(ob) << err;
    try {
        ob->dial("127.0.0.1", 9, ms::net::after_ms(5000));
        ADD_FAILURE() << "dial succeeded with a wrong password";
    } catch (const std::exception& e) {
        EXPECT_NE(std::string(e.what()).find("unexpected status code"), std::string::npos) << e.what();
    }
}
#endif

}  // namespace
