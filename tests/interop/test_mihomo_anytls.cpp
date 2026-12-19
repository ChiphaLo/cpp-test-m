// Native AnyTLS against mihomo's AnyTLS listener: the session handshake,
// padding of the early records, a server-pushed padding scheme, UoT v2,
// ShadowTLS v3 in place of TLS, and option validation.
#include "mihomo_harness.hpp"

using interop::run_case;

namespace {

std::string anytls_in(const std::string& extra = {}, bool cert = true) {
    return "{name: in, type: anytls, listen: 127.0.0.1, port: {PORT}, users: {u: anypw}" +
           std::string(cert ? ", certificate: {CERT}, private-key: {KEY}" : "") + extra + "}";
}

std::string anytls_out(bool udp, const std::string& extra = {}) {
    return "{name: a, type: anytls, server: 127.0.0.1, port: {PORT}, password: anypw, sni: example.com,"
           " skip-cert-verify: true" +
           std::string(udp ? ", udp: true" : "") + extra + "}";
}

}  // namespace

TEST(MihomoAnyTls, TcpAndUdp) { run_case({"anytls", anytls_in(), anytls_out(true), true, 1024 * 1024}); }

TEST(MihomoAnyTls, ClientMetadataAndAlpn) {
    run_case({"anytls-meta", anytls_in(), anytls_out(false, ", client-metadata: miaospeed, alpn: [h2, http/1.1]")});
}

TEST(MihomoAnyTls, ServerPaddingScheme) {
    // A scheme other than the default makes the server push it to the client
    // on the first session; later sessions pad with it.
    const std::string scheme = "\"stop=5\\n0=60-80\\n1=200-300\\n2=300-500,c,400-600\\n3=20-20,c,700-900\\n4=500-1000\"";
    run_case({"anytls-padding", anytls_in(", padding-scheme: " + scheme), anytls_out(true), true, 256 * 1024});
}

TEST(MihomoAnyTls, ShadowTlsV3) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    const std::string port = std::to_string(interop::free_port());
    const std::string dest = std::to_string(interop::free_port());
    interop::MihomoServer srv(
        {"{name: dest, type: trojan, listen: 127.0.0.1, port: " + dest +
             ", users: [{password: x}], certificate: {CERT}, private-key: {KEY}}",
         interop::replace_all(anytls_in(", shadow-tls: {enable: true, version: 3, users: [{name: u, password: stpw}],"
                                        " handshake: {dest: '127.0.0.1:" + dest + "'}}",
                                        false),
                              "{PORT}", port)});
    ASSERT_TRUE(srv.ready()) << srv.log_text();
    std::string err;
    auto ob = ms::proxy::make_outbound(
        YAML::Load(interop::replace_all(anytls_out(false, ", shadow-tls-opts: {password: stpw, version: 3}"), "{PORT}",
                                        port)),
        err);
    ASSERT_TRUE(ob) << err;
    auto echo = interop::echo_server();
    try {
        interop::check_tcp_echo(*ob, echo->port());
    } catch (const std::exception& e) {
        ADD_FAILURE() << e.what() << "\n" << srv.log_text();
    }
}

TEST(MihomoAnyTls, WrongPasswordFails) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    const std::string port = std::to_string(interop::free_port());
    interop::MihomoServer srv({interop::replace_all(anytls_in(), "{PORT}", port)});
    ASSERT_TRUE(srv.ready()) << srv.log_text();
    std::string err;
    auto ob = ms::proxy::make_outbound(
        YAML::Load(interop::replace_all(interop::replace_all(anytls_out(false), "anypw", "wrong"), "{PORT}", port)),
        err);
    ASSERT_TRUE(ob) << err;
    auto echo = interop::echo_server();
    EXPECT_ANY_THROW(interop::check_tcp_echo(*ob, echo->port()));
}

TEST(MihomoAnyTls, SecurityModesAreExclusive) {
    std::string err;
    auto ob = ms::proxy::make_outbound(
        YAML::Load("{name: a, type: anytls, server: 127.0.0.1, port: 1, password: p,"
                   " shadow-tls-opts: {password: x, version: 3}, jls-opts: {username: u, password: y}}"),
        err);
    EXPECT_FALSE(ob);
    EXPECT_NE(err.find("mutually exclusive"), std::string::npos) << err;
}
