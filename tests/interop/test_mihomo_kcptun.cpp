// kcptun (Shadowsocks plugin) against mihomo's Shadowsocks listener with
// kcp-tun: kcp-go sessions, FEC, every `crypt`, snappy and smux v1/v2.
#include <gtest/gtest.h>

#include "mihomo_harness.hpp"

#include <atomic>
#include <thread>

#include "../unit/udp_server.hpp"

namespace {

const std::string kSsIn = "{name: in, type: shadowsocks, listen: 127.0.0.1, port: {PORT}, cipher: aes-128-gcm, "
                          "password: pw, udp: true, kcp-tun: {enable: true";
const std::string kSsOut = "{name: n, type: ss, server: 127.0.0.1, port: {PORT}, cipher: aes-128-gcm, password: pw, "
                           "udp: true, plugin: kcptun, plugin-opts: {";

// `opts` go into both the listener's kcp-tun and the plugin's options.
void kcp_case(const std::string& name, const std::string& opts, std::size_t bytes = 1000000, bool udp = false) {
    const std::string extra = opts.empty() ? "" : ", " + opts;
    interop::run_case({name, kSsIn + extra + "}}", kSsOut + opts + "}}", udp, bytes});
}

}  // namespace

TEST(MihomoKcptun, Defaults) { kcp_case("kcptun", "", 3000000, true); }
TEST(MihomoKcptun, KeyAndModes) {
    kcp_case("fast3", "key: s3cret, mode: fast3");
    kcp_case("normal", "key: s3cret, mode: normal, acknodelay: true");
    kcp_case("fast2", "key: s3cret, mode: fast2, sndwnd: 256, rcvwnd: 256, mtu: 1200");
}
TEST(MihomoKcptun, NoCompression) { kcp_case("nocomp", "nocomp: true", 2000000); }
TEST(MihomoKcptun, SmuxV2) { kcp_case("smux2", "smuxver: 2, framesize: 4096", 2000000); }
TEST(MihomoKcptun, FecSettings) {
    kcp_case("fec-5-2", "datashard: 5, parityshard: 2");
    kcp_case("no-fec", "datashard: -1, parityshard: -1");
}
TEST(MihomoKcptun, Ciphers) {
    for (const char* c : {"null", "none", "xor", "tea", "xtea", "aes-128", "aes-192", "3des", "blowfish", "cast5",
                          "twofish", "salsa20", "aes-128-gcm"}) {
        SCOPED_TRACE(c);
        kcp_case(c, std::string("crypt: ") + c, 300000);
    }
}
TEST(MihomoKcptun, WrongKeyFails) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    const std::string port = std::to_string(interop::free_port());
    interop::MihomoServer srv({interop::replace_all(kSsIn + ", key: right}}", "{PORT}", port)});
    ASSERT_TRUE(srv.ready()) << srv.log_text();
    std::string err;
    auto ob = ms::proxy::make_outbound(YAML::Load(interop::replace_all(kSsOut + "key: wrong}}", "{PORT}", port)), err);
    ASSERT_TRUE(ob) << err;
    auto echo = interop::echo_server();
    EXPECT_ANY_THROW({
        auto s = ob->dial("127.0.0.1", echo->port(), ms::net::after_ms(3000));
        s->write_all("ping", 4, ms::net::after_ms(3000));
        char b[4];
        s->read_exact(b, 4, ms::net::after_ms(3000));
    });
}

// A loopback relay that drops every 11th datagram in each direction: KCP
// retransmission and FEC recovery must still deliver every byte.
namespace {
class LossyRelay {
public:
    explicit LossyRelay(std::uint16_t server_port) {
        sockaddr_in server{};
        server.sin_family = AF_INET;
        server.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        server.sin_port = htons(server_port);
        if (::connect(backend_.fd, reinterpret_cast<sockaddr*>(&server), sizeof server) != 0)
            throw std::runtime_error("cannot connect the relay");
        worker_ = std::jthread([this](std::stop_token stop) { run(stop); });
    }
    std::uint16_t port() const { return front_.port; }
    std::atomic<int> dropped{0};

private:
    void run(std::stop_token stop) {
        pollfd p[] = {{front_.fd, POLLIN, 0}, {backend_.fd, POLLIN, 0}};
        sockaddr_in client{};
        bool have_client = false;
        int up = 0, down = 0;
        char buf[65536];
        while (!stop.stop_requested()) {
            if (::poll(p, 2, 20) <= 0) continue;
            if (p[0].revents & POLLIN) {
                sockaddr_in from{};
                socklen_t len = sizeof from;
                const auto n = ::recvfrom(front_.fd, buf, sizeof buf, 0, reinterpret_cast<sockaddr*>(&from), &len);
                if (n > 0) {
                    client = from;
                    have_client = true;
                    if (++up % 11 == 0) ++dropped;
                    else ::send(backend_.fd, buf, static_cast<std::size_t>(n), 0);
                }
            }
            if (p[1].revents & POLLIN) {
                const auto n = ::recv(backend_.fd, buf, sizeof buf, 0);
                if (n > 0 && have_client) {
                    if (++down % 11 == 0) ++dropped;
                    else ::sendto(front_.fd, buf, static_cast<std::size_t>(n), 0, reinterpret_cast<sockaddr*>(&client),
                                  sizeof client);
                }
            }
        }
    }
    testsupport::LoopbackUdp front_, backend_;
    std::jthread worker_;
};
}  // namespace

TEST(MihomoKcptun, RecoversFromLoss) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    for (const char* fec : {"", "datashard: -1, parityshard: -1, "}) {
        SCOPED_TRACE(*fec ? "without FEC" : "with FEC");
        const std::string port = std::to_string(interop::free_port());
        const std::string opts = std::string(fec) + "mode: fast3";
        interop::MihomoServer srv({interop::replace_all(kSsIn + ", " + opts + "}}", "{PORT}", port)});
        ASSERT_TRUE(srv.ready()) << srv.log_text();
        LossyRelay relay(static_cast<std::uint16_t>(std::stoi(port)));
        std::string err;
        auto ob = ms::proxy::make_outbound(
            YAML::Load(interop::replace_all(kSsOut + opts + "}}", "{PORT}", std::to_string(relay.port()))), err);
        ASSERT_TRUE(ob) << err;
        auto echo = interop::echo_server();
        try {
            interop::check_tcp_echo(*ob, echo->port(), 1500000);
        } catch (const std::exception& e) {
            ADD_FAILURE() << e.what() << "\n" << srv.log_text();
        }
        EXPECT_GE(relay.dropped.load(), 20);
    }
}
