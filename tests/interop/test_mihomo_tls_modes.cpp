// The TLS replacements of Trojan, VMess and VLESS (shadow-tls-opts,
// restls-opts, jls-opts; mihomo's vmess.StreamTLSConn) against mihomo
// listeners with shadow-tls, res-tls and jls-config, over TCP and the
// TLS-carrying networks.
#include <gtest/gtest.h>
#include <yaml-cpp/yaml.h>

#include "mihomo_harness.hpp"

namespace {

const std::string kUuid = "2b0c2e3a-8c4e-4c1d-9d3e-222222222222";

struct Mode {
    const char* name;
    std::string in, out;  // {DEST}: the camouflage TLS server
};

const Mode kShadowTls{"shadow-tls",
                      ", shadow-tls: {enable: true, version: 3, users: [{name: u, password: stpw}], "
                      "handshake: {dest: '127.0.0.1:{DEST}'}}",
                      ", shadow-tls-opts: {password: stpw, version: 3}"};
const Mode kRestls{"restls", ", res-tls: {enable: true, dest: '127.0.0.1:{DEST}', password: rpw}",
                   ", restls-opts: {password: rpw, version-hint: tls13}"};
const Mode kJls{"jls",
                ", jls-config: {enable: true, users: [{username: ju, password: jpw}], sni: example.com, "
                "dest: '127.0.0.1:{DEST}'}",
                ", jls-opts: {username: ju, password: jpw}"};

const std::string kTrojanIn = "{name: in, type: trojan, listen: 127.0.0.1, port: {PORT}, users: [{password: tpw}]";
const std::string kTrojanOut = "{name: n, type: trojan, server: 127.0.0.1, port: {PORT}, password: tpw, "
                               "sni: example.com, skip-cert-verify: true, udp: true";
const std::string kVmessIn = "{name: in, type: vmess, listen: 127.0.0.1, port: {PORT}, "
                             "users: [{username: u, uuid: " + kUuid + ", alterId: 0}]";
const std::string kVmessOut = "{name: n, type: vmess, server: 127.0.0.1, port: {PORT}, uuid: " + kUuid +
                              ", alterId: 0, cipher: auto, udp: true, tls: true, servername: example.com, "
                              "skip-cert-verify: true";
const std::string kVlessIn = "{name: in, type: vless, listen: 127.0.0.1, port: {PORT}, "
                             "users: [{username: u, uuid: " + kUuid + "}]";
const std::string kVlessOut = "{name: n, type: vless, server: 127.0.0.1, port: {PORT}, uuid: " + kUuid +
                              ", udp: true, tls: true, servername: example.com, skip-cert-verify: true";

// `in` and `out` are the listener and proxy maps without the mode and the
// closing brace.
void run(const Mode& m, const std::string& in, const std::string& out, bool udp = true) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    const std::string port = std::to_string(interop::free_port());
    const std::string dest = std::to_string(interop::free_port());
    interop::MihomoServer srv({"{name: dest, type: trojan, listen: 127.0.0.1, port: " + dest +
                                   ", users: [{password: x}], certificate: {CERT}, private-key: {KEY}}",
                               interop::replace_all(in + interop::replace_all(m.in, "{DEST}", dest) + "}",
                                                    "{PORT}", port)});
    ASSERT_TRUE(srv.ready()) << m.name << "\n" << srv.log_text();
    std::string err;
    auto ob = ms::proxy::make_outbound(YAML::Load(interop::replace_all(out + m.out + "}", "{PORT}", port)), err);
    ASSERT_TRUE(ob) << m.name << ": " << err;
    auto e = interop::echo_server();
    try {
        interop::check_tcp_echo(*ob, e->port(), 300000);
        if (udp) {
            interop::UdpEcho u;
            interop::check_udp_echo(*ob, u.port());
        }
    } catch (const std::exception& ex) {
        ADD_FAILURE() << m.name << ": " << ex.what() << "\n" << srv.log_text();
    }
}

}  // namespace

TEST(MihomoTlsModes, Trojan) {
    for (const Mode* m : {&kShadowTls, &kRestls, &kJls}) run(*m, kTrojanIn, kTrojanOut);
}

TEST(MihomoTlsModes, Vmess) {
    for (const Mode* m : {&kShadowTls, &kRestls, &kJls}) run(*m, kVmessIn, kVmessOut);
}

TEST(MihomoTlsModes, Vless) {
    for (const Mode* m : {&kShadowTls, &kRestls, &kJls}) run(*m, kVlessIn, kVlessOut);
}

TEST(MihomoTlsModes, OtherNetworks) {
    // Not Restls over ws: mihomo's server reads the next Restls record in
    // net/http's background read, which the WebSocket hijack aborts with a
    // past deadline, so the record the client sends right after the
    // upgrade (its reply to the server's first record) can be lost and
    // the server closes the WebSocket. Restls runs over gRPC below.
    run(kJls, kVmessIn + ", ws-path: /echo", kVmessOut + ", network: ws, ws-opts: {path: /echo}");
    run(kShadowTls, kTrojanIn + ", ws-path: /echo", kTrojanOut + ", network: ws, ws-opts: {path: /echo}");
    run(kJls, kVlessIn + ", grpc-service-name: echo",
        kVlessOut + ", network: grpc, grpc-opts: {grpc-service-name: echo}");
    run(kRestls, kTrojanIn + ", grpc-service-name: echo",
        kTrojanOut + ", network: grpc, grpc-opts: {grpc-service-name: echo}", false);
}

TEST(MihomoTlsModes, Errors) {
    std::string err;
    const auto bad = [&](const std::string& yaml) {
        return !ms::proxy::make_outbound(YAML::Load(interop::replace_all(yaml, "{PORT}", "443")), err);
    };
    EXPECT_TRUE(bad(kVlessOut + ", restls-opts: {password: p, version-hint: tls13}, "
                               "reality-opts: {public-key: 'cS2Ak4QXv2ra1QZ-ltZuNJvzjxEMTjFn0uwcq1t_eWw'}, "
                               "client-fingerprint: chrome}"));
    EXPECT_EQ(err, "security modes are mutually exclusive: Restls, REALITY");
    EXPECT_TRUE(bad(kTrojanOut + ", shadow-tls-opts: {password: a}, jls-opts: {username: b, password: c}}"));
    EXPECT_EQ(err, "security modes are mutually exclusive: ShadowTLS, JLS");
    EXPECT_TRUE(bad(kVmessOut + ", jls-opts: {username: b}}"));
    EXPECT_EQ(err, "jls: password is required");
    EXPECT_TRUE(bad(kTrojanOut + ", restls-opts: {password: p}}"));
    EXPECT_EQ(err, "invalid version hint: should be either tls12 or tls13");
    // A malformed TLSMirror key, like mihomo, only fails at dial time
    // (test_mihomo_tlsmirror.cpp).
    EXPECT_FALSE(bad(kVmessOut + ", tlsmirror-opts: {primary-key: k}}")) << err;
    EXPECT_TRUE(bad(kVmessOut + ", jls-opts: {username: b, password: c}, tlsmirror-opts: {primary-key: k}}"));
    EXPECT_EQ(err, "security modes are mutually exclusive: JLS, TLSMirror");
}

TEST(MihomoTlsModes, VisionNeedsPlainTls) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    // mihomo's Vision only runs over plain TLS and REALITY.
    const std::string port = std::to_string(interop::free_port());
    const std::string dest = std::to_string(interop::free_port());
    interop::MihomoServer srv({"{name: dest, type: trojan, listen: 127.0.0.1, port: " + dest +
                                   ", users: [{password: x}], certificate: {CERT}, private-key: {KEY}}",
                               interop::replace_all(kVlessIn + interop::replace_all(kRestls.in, "{DEST}", dest) + "}",
                                                    "{PORT}", port)});
    ASSERT_TRUE(srv.ready()) << srv.log_text();
    std::string err;
    auto ob = ms::proxy::make_outbound(
        YAML::Load(interop::replace_all(kVlessOut + ", flow: xtls-rprx-vision" + kRestls.out + "}", "{PORT}", port)),
        err);
    ASSERT_TRUE(ob) << err;
    try {
        ob->dial("127.0.0.1", 9, ms::net::after_ms(10000));
        FAIL() << "Vision dial succeeded over Restls";
    } catch (const std::exception& e) {
        EXPECT_NE(std::string(e.what()).find("failed to use vision"), std::string::npos) << e.what();
    }
}
