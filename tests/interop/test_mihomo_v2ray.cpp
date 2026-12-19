// Exercise native VMess AEAD and VLESS without Vision against real listeners.
// VMess defaults to a fixed UDP destination, while VLESS uses XUDP by default.
#include "mihomo_harness.hpp"

using interop::run_case;

namespace {

const std::string kUuid = "2b0c2e3a-8c4e-4c1d-9d3e-111111111111";
const std::string kTlsIn = ", certificate: {CERT}, private-key: {KEY}";
const std::string kTlsOut = ", tls: true, servername: example.com, skip-cert-verify: true";
const std::string kWsIn = ", ws-path: /echo";
const std::string kWsOut = ", network: ws, ws-opts: {path: /echo}";
const std::string kGrpcIn = kTlsIn + ", grpc-service-name: echo";
const std::string kGrpcOut = kTlsOut + ", network: grpc, grpc-opts: {grpc-service-name: echo}";

// A single echo target would also pass if the outbound ignored the encoding and
// pinned the connection to the first destination.
void check_udp_destinations(const std::string& listener, const std::string& proxy) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    const auto port = std::to_string(interop::free_port());
    interop::MihomoServer server({interop::replace_all(listener, "{PORT}", port)});
    ASSERT_TRUE(server.ready()) << server.log_text();
    std::string err;
    auto ob = ms::proxy::make_outbound(YAML::Load(interop::replace_all(proxy, "{PORT}", port)), err);
    ASSERT_TRUE(ob) << err;
    interop::UdpEcho first, second;
    ASSERT_NE(first.port(), second.port());
    try {
        const auto dl = ms::net::after_ms(10000);
        auto pc = ob->listen_packet(dl);
        ASSERT_TRUE(pc);
        for (auto target : {first.port(), second.port(), first.port()}) {
            const std::string message = "udp-" + std::to_string(target);
            pc->send_to(message.data(), message.size(), {"127.0.0.1", target}, dl);
            char buf[128];
            ms::net::Endpoint from;
            auto n = pc->recv_from(buf, sizeof buf, from, dl);
            EXPECT_EQ(std::string(buf, n), message);
            EXPECT_EQ(from.host, "127.0.0.1");
            EXPECT_EQ(from.port, target);
        }
        pc->close();
    } catch (const std::exception& e) {
        FAIL() << e.what() << "\n" << server.log_text();
    }
}

const std::string kVmessIn = "{name: in, type: vmess, listen: 127.0.0.1, port: {PORT}, "
                             "users: [{username: u, uuid: " + kUuid + ", alterId: 0}]";
const std::string kVmessOut = "{name: n, type: vmess, server: 127.0.0.1, port: {PORT}, uuid: " + kUuid +
                              ", udp: true, alterId: 0, cipher: ";

TEST(MihomoVmess, Auto) {
    run_case({"vmess-auto", kVmessIn + "}", kVmessOut + "auto}", true});
}

TEST(MihomoVmess, Aes128Gcm) {
    // Cross the first 128 chunk masks in both directions.
    run_case({"vmess-aes", kVmessIn + "}", kVmessOut + "aes-128-gcm}", true, 2 * 1024 * 1024});
}

TEST(MihomoVmess, Aes128GcmGlobalPadding) {
    run_case({"vmess-aes-padding", kVmessIn + "}", kVmessOut + "aes-128-gcm, global-padding: true}", true,
              2 * 1024 * 1024});
}

TEST(MihomoVmess, ChaChaGlobalPadding) {
    run_case({"vmess-chacha-padding", kVmessIn + "}", kVmessOut + "chacha20-poly1305, global-padding: true}", true,
              128 * 1024});
}

TEST(MihomoVmess, XudpDestinations) {
    check_udp_destinations(kVmessIn + "}", kVmessOut + "auto, packet-encoding: xudp}");
}

TEST(MihomoVmess, PacketAddrDestinations) {
    check_udp_destinations(kVmessIn + "}", kVmessOut + "auto, packet-encoding: packet}");
}

TEST(MihomoVmess, ChaCha20Poly1305) {
    run_case({"vmess-chacha", kVmessIn + "}", kVmessOut + "chacha20-poly1305}", true});
}

TEST(MihomoVmess, None) {
    run_case({"vmess-none", kVmessIn + "}", kVmessOut + "none}", true});
}

TEST(MihomoVmess, Tls) {
    run_case({"vmess-tls", kVmessIn + kTlsIn + "}", kVmessOut + "auto" + kTlsOut + "}", true});
}

TEST(MihomoVmess, WebSocket) {
    run_case({"vmess-ws", kVmessIn + kWsIn + "}", kVmessOut + "auto" + kWsOut + "}", true});
}

TEST(MihomoVmess, Grpc) {
    run_case({"vmess-grpc", kVmessIn + kGrpcIn + "}", kVmessOut + "auto" + kGrpcOut + "}", true});
}

const std::string kVlessIn = "{name: in, type: vless, listen: 127.0.0.1, port: {PORT}, "
                             "users: [{username: u, uuid: " + kUuid + "}]";
const std::string kVlessOut = "{name: n, type: vless, server: 127.0.0.1, port: {PORT}, uuid: " + kUuid +
                              ", udp: true";

TEST(MihomoVless, Tcp) {
    run_case({"vless", kVlessIn + ", allow-insecure: true}", kVlessOut + "}", true});
}

TEST(MihomoVless, XudpDestinations) {
    check_udp_destinations(kVlessIn + ", allow-insecure: true}", kVlessOut + "}");
}

TEST(MihomoVless, PacketAddrDestinations) {
    check_udp_destinations(kVlessIn + ", allow-insecure: true}", kVlessOut + ", packet-encoding: packetaddr}");
}

TEST(MihomoVless, Tls) {
    run_case({"vless-tls", kVlessIn + kTlsIn + "}", kVlessOut + kTlsOut + "}", true});
}

TEST(MihomoVless, WebSocket) {
    run_case({"vless-ws", kVlessIn + ", allow-insecure: true" + kWsIn + "}", kVlessOut + kWsOut + "}", true});
}

TEST(MihomoVless, Grpc) {
    run_case({"vless-grpc", kVlessIn + kGrpcIn + "}", kVlessOut + kGrpcOut + "}", true});
}

TEST(MihomoVless, XhttpStreamOne) {
    const std::string in = kVlessIn + kTlsIn + ", xhttp-config: {path: /xhttp, host: example.com, mode: stream-one}}";
    const std::string out = kVlessOut + kTlsOut +
                            ", network: xhttp, xhttp-opts: {path: /xhttp, host: example.com, mode: stream-one, "
                            "x-padding-bytes: '100'} }";
    run_case({"vless-xhttp-stream-one", in, out, false, 65536});
}

TEST(MihomoVless, XhttpStreamUp) {
    const std::string in = kVlessIn + kTlsIn +
                           ", xhttp-config: {path: /xhttp, host: example.com, mode: stream-up}}";
    const std::string out = kVlessOut + kTlsOut +
                            ", network: xhttp, xhttp-opts: {path: /xhttp, host: example.com, mode: stream-up, "
                            "x-padding-bytes: '100'} }";
    run_case({"vless-xhttp-stream-up", in, out, false, 65536});
}

TEST(MihomoVless, XhttpPacketUp) {
    const std::string in = kVlessIn + kTlsIn +
                           ", xhttp-config: {path: /xhttp, host: example.com, mode: packet-up}}";
    const std::string out = kVlessOut + kTlsOut +
                            ", network: xhttp, xhttp-opts: {path: /xhttp, host: example.com, mode: packet-up, "
                            "x-padding-bytes: '100', sc-max-each-post-bytes: '8192'} }";
    run_case({"vless-xhttp-packet-up", in, out, false, 65536});
}

TEST(MihomoVless, SingMuxSmuxTcp) {
    const std::string in = kVlessIn + kTlsIn + "}";
    const std::string out = kVlessOut + kTlsOut + ", smux: {enabled: true, protocol: smux, only-tcp: true}}";
    run_case({"vless-sing-mux-smux", in, out, false, 65536});
}

}  // namespace
