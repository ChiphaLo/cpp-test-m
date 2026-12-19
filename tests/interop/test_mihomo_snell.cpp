// Native Snell v1 to v5 against mihomo's Snell listener: AEAD framing,
// Argon2id keys, v4 padding, simple-obfs, ShadowTLS and UDP over the stream.
#include "mihomo_harness.hpp"

using interop::run_case;

namespace {

std::string snell_in(int version, const std::string& extra = {}) {
    return "{name: in, type: snell, listen: 127.0.0.1, port: {PORT}, psk: snellpsk, udp: true, version: " +
           std::to_string(version) + extra + "}";
}

std::string snell_out(int version, bool udp, const std::string& extra = {}) {
    return "{name: n, type: snell, server: 127.0.0.1, port: {PORT}, psk: snellpsk, version: " +
           std::to_string(version) + (udp ? ", udp: true" : "") + extra + "}";
}

}  // namespace

TEST(MihomoSnell, V1) { run_case({"snell-v1", snell_in(1), snell_out(1, false)}); }

TEST(MihomoSnell, V2) { run_case({"snell-v2", snell_in(2), snell_out(2, false)}); }

TEST(MihomoSnell, V3TcpAndUdp) {
    // Larger than one 0x3FFF chunk in both directions.
    run_case({"snell-v3", snell_in(3), snell_out(3, true), true, 1024 * 1024});
}

TEST(MihomoSnell, V4TcpAndUdp) { run_case({"snell-v4", snell_in(4), snell_out(4, true), true, 1024 * 1024}); }

TEST(MihomoSnell, V4Reuse) { run_case({"snell-v4-reuse", snell_in(4), snell_out(4, true, ", reuse: true"), true}); }

TEST(MihomoSnell, V5) { run_case({"snell-v5", snell_in(5), snell_out(5, true), true}); }

TEST(MihomoSnell, ObfsHttp) {
    run_case({"snell-obfs-http", snell_in(3, ", obfs-opts: {mode: http, host: bing.com}"),
              snell_out(3, false, ", obfs-opts: {mode: http, host: bing.com}")});
}

TEST(MihomoSnell, ObfsTls) {
    run_case({"snell-obfs-tls", snell_in(4, ", obfs-opts: {mode: tls, host: bing.com}"),
              snell_out(4, true, ", obfs-opts: {mode: tls, host: bing.com}"), true});
}

TEST(MihomoSnell, ShadowTlsV3) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    const std::string port = std::to_string(interop::free_port());
    const std::string dest = std::to_string(interop::free_port());
    interop::MihomoServer srv(
        {"{name: dest, type: trojan, listen: 127.0.0.1, port: " + dest +
             ", users: [{password: x}], certificate: {CERT}, private-key: {KEY}}",
         interop::replace_all(snell_in(4, ", shadow-tls: {enable: true, version: 3, users: [{name: u, password: stpw}],"
                                          " handshake: {dest: '127.0.0.1:" + dest + "'}}"),
                              "{PORT}", port)});
    ASSERT_TRUE(srv.ready()) << srv.log_text();
    std::string err;
    auto ob = ms::proxy::make_outbound(
        YAML::Load(interop::replace_all(
            snell_out(4, false, ", obfs-opts: {mode: shadow-tls, host: example.com, password: stpw, version: 3, "
                                "skip-cert-verify: true}"),
            "{PORT}", port)),
        err);
    ASSERT_TRUE(ob) << err;
    auto echo = interop::echo_server();
    try {
        interop::check_tcp_echo(*ob, echo->port());
    } catch (const std::exception& e) {
        ADD_FAILURE() << e.what() << "\n" << srv.log_text();
    }
}

TEST(MihomoSnell, WrongPskFails) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    const std::string port = std::to_string(interop::free_port());
    interop::MihomoServer srv({interop::replace_all(snell_in(4), "{PORT}", port)});
    ASSERT_TRUE(srv.ready()) << srv.log_text();
    std::string err;
    auto ob = ms::proxy::make_outbound(
        YAML::Load(interop::replace_all(interop::replace_all(snell_out(4, false), "snellpsk", "wrong"), "{PORT}", port)),
        err);
    ASSERT_TRUE(ob) << err;
    auto echo = interop::echo_server();
    EXPECT_ANY_THROW(interop::check_tcp_echo(*ob, echo->port()));
}

TEST(SnellOptions, RejectsUdpBeforeV3AndBadVersion) {
    std::string err;
    EXPECT_FALSE(ms::proxy::make_outbound(
        YAML::Load("{name: n, type: snell, server: s, port: 1, psk: p, version: 2, udp: true}"), err));
    EXPECT_NE(err.find("not support UDP"), std::string::npos);
    EXPECT_FALSE(ms::proxy::make_outbound(YAML::Load("{name: n, type: snell, server: s, port: 1, psk: p, version: 6}"), err));
    EXPECT_FALSE(ms::proxy::make_outbound(
        YAML::Load("{name: n, type: snell, server: s, port: 1, psk: p, obfs-opts: {mode: nope}}"), err));
}
