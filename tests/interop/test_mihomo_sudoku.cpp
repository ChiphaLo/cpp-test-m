// Native Sudoku against mihomo's Sudoku listener: the table layouts, the
// record AEADs, packed and pure downlinks, the legacy HTTP mask, padding,
// UDP over the stream and private-key client material.
#include "mihomo_harness.hpp"

#include <future>

using interop::run_case;

namespace {

std::string sudoku_in(const std::string& extra = {}, const std::string& key = "sudoku-test-key") {
    return "{name: in, type: sudoku, listen: 127.0.0.1, port: {PORT}, key: " + key + extra + "}";
}

std::string sudoku_out(const std::string& extra = {}, const std::string& key = "sudoku-test-key") {
    return "{name: s, type: sudoku, server: 127.0.0.1, port: {PORT}, key: " + key + ", udp: true" + extra + "}";
}

}  // namespace

TEST(MihomoSudoku, DefaultTcpAndUdp) {
    run_case({"sudoku-default", sudoku_in(), sudoku_out(), true, 1024 * 1024});
}

TEST(MihomoSudoku, AsciiPacked) {
    const std::string o = ", table-type: prefer_ascii, enable-pure-downlink: false";
    run_case({"sudoku-ascii-packed", sudoku_in(o), sudoku_out(o), true, 1024 * 1024});
}

TEST(MihomoSudoku, UpAsciiDownEntropy) {
    const std::string o = ", table-type: up_ascii_down_entropy";
    run_case({"sudoku-up-ascii", sudoku_in(o), sudoku_out(o), true});
}

TEST(MihomoSudoku, UpEntropyDownAsciiPacked) {
    const std::string o = ", table-type: up_entropy_down_ascii, enable-pure-downlink: false";
    run_case({"sudoku-down-ascii", sudoku_in(o), sudoku_out(o), true});
}

TEST(MihomoSudoku, CustomTable) {
    const std::string o = ", custom-table: xpxvvpvv, enable-pure-downlink: false";
    run_case({"sudoku-custom", sudoku_in(o), sudoku_out(o), true});
}

TEST(MihomoSudoku, CustomTables) {
    // The client picks one of several tables per connection; the hint in
    // the ClientHello tells the server which.
    const std::string o = ", custom-tables: [xpxvvpvv, vvpxpxvv, pvxvxvpv]";
    run_case({"sudoku-custom-tables", sudoku_in(o), sudoku_out(o), true, 1024 * 1024});
}

TEST(MihomoSudoku, Aes128Gcm) {
    const std::string o = ", aead-method: aes-128-gcm";
    run_case({"sudoku-aes", sudoku_in(o), sudoku_out(o), true});
}

TEST(MihomoSudoku, AeadNone) {
    const std::string o = ", aead-method: none";
    run_case({"sudoku-none", sudoku_in(o), sudoku_out(o), true});
}

TEST(MihomoSudoku, NoHttpMaskNoPadding) {
    run_case({"sudoku-plain", sudoku_in(", disable-http-mask: true, padding-min: 0, padding-max: 0"),
              sudoku_out(", http-mask: false, padding-min: 0, padding-max: 0"), true});
}

TEST(MihomoSudoku, HttpMaskPathRoot) {
    run_case({"sudoku-path-root", sudoku_in(", path-root: edge"),
              sudoku_out(", httpmask: {path-root: /edge/}, padding-min: 60, padding-max: 90"), true});
}

TEST(MihomoSudoku, HttpMaskSplitStream) {
    run_case({"sudoku-stream", sudoku_in(", http-mask-mode: stream, path-root: edge"),
              sudoku_out(", httpmask: {mode: stream, path-root: /edge/, host: edge.test}"), true, 65537});
}

TEST(MihomoSudoku, HttpMaskPoll) {
    run_case({"sudoku-poll", sudoku_in(", http-mask-mode: poll"), sudoku_out(", http-mask-mode: poll"), true, 65537});
}

TEST(MihomoSudoku, HttpMaskAutoFallsBackToPoll) {
    run_case({"sudoku-auto-poll", sudoku_in(", http-mask-mode: poll"), sudoku_out(", http-mask-mode: auto"), true, 65537});
}

TEST(MihomoSudoku, HttpMaskWebsocket) {
    run_case({"sudoku-ws", sudoku_in(", http-mask-mode: ws, path-root: edge"),
              sudoku_out(", httpmask: {mode: ws, path-root: /edge/, host: edge.test}"), true, 65537});
}

TEST(MihomoSudoku, MultiplexSharesOneCarrier) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    const auto port = interop::free_port();
    interop::MihomoServer srv({interop::replace_all(sudoku_in(", disable-http-mask: true"), "{PORT}",
                                                   std::to_string(port))});
    ASSERT_TRUE(srv.ready()) << srv.log_text();
    std::atomic<unsigned> carriers{0};
    testsupport::TestServer relay([&](ms::net::Stream& client) {
        if (carriers.fetch_add(1) != 0) return;  // count and reject separate handshakes
        const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) return;
        testsupport::FdStream upstream(fd);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port);
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0) return;
        auto copy = [](ms::net::Stream& from, ms::net::Stream& to) {
            try {
                char buf[16384];
                while (auto k = from.read_some(buf, sizeof buf, ms::net::after_ms(5000)))
                    to.write_all(buf, k, ms::net::after_ms(5000));
            } catch (const ms::net::NetError&) {
            }
        };
        auto uplink = std::thread([&] {
            copy(client, upstream);
            ::shutdown(fd, SHUT_WR);
        });
        copy(upstream, client);
        uplink.join();
    });
    std::string err;
    auto ob = ms::proxy::make_outbound(YAML::Load(interop::replace_all(
        sudoku_out(", http-mask: false, multiplex: on"), "{PORT}", std::to_string(relay.port()))), err);
    ASSERT_TRUE(ob) << err;
    auto echo = interop::echo_server();
    const auto dl = ms::net::after_ms(6000);
    auto a = ob->dial("127.0.0.1", echo->port(), dl);
    auto b = ob->dial("127.0.0.1", echo->port(), dl);
    const auto exchange = [dl](ms::net::Stream& stream, std::string bytes) {
        stream.write_all(bytes, dl);
        std::string result(bytes.size(), '\0');
        stream.read_exact(result.data(), result.size(), dl);
        return result == bytes;
    };
    auto pending = std::async(std::launch::async, [&] { return exchange(*a, std::string(131073, 'a')); });
    EXPECT_TRUE(exchange(*b, std::string(65537, 'b')));
    EXPECT_TRUE(pending.get());
    a->close();
    EXPECT_TRUE(exchange(*b, "still open"));
    interop::check_tcp_echo(*ob, echo->port(), 4096);
    EXPECT_EQ(carriers.load(), 1u);
}

TEST(MihomoSudoku, MultiplexOverHttpMask) {
    for (const auto* mode : {"stream", "poll", "ws"}) {
        SCOPED_TRACE(mode);
        const auto option = std::string(", http-mask-mode: ") + mode;
        run_case({std::string("sudoku-mux-") + mode, sudoku_in(option),
                  sudoku_out(option + ", multiplex: on"), true, 65537});
    }
}

TEST(MihomoSudoku, PrivateKeyClient) {
    // The client holds the private scalar 2, the server its public key.
    run_case({"sudoku-private-key",
              sudoku_in({}, "c9a3f86aae465f0e56513864510f3997561fa2c9e85ea21dc2292309f3cd6022"),
              sudoku_out({}, "'0200000000000000000000000000000000000000000000000000000000000000'"), true});
}

TEST(MihomoSudoku, WrongKeyFails) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    const std::string port = std::to_string(interop::free_port());
    interop::MihomoServer srv({interop::replace_all(sudoku_in(), "{PORT}", port)});
    ASSERT_TRUE(srv.ready()) << srv.log_text();
    std::string err;
    auto ob = ms::proxy::make_outbound(YAML::Load(interop::replace_all(sudoku_out({}, "other-key"), "{PORT}", port)),
                                       err);
    ASSERT_TRUE(ob) << err;
    auto echo = interop::echo_server();
    EXPECT_ANY_THROW(interop::check_tcp_echo(*ob, echo->port()));
}

TEST(MihomoSudoku, RecordRekey) {
    // Past 32 MiB the sender moves to the next record epoch.
    const std::string o = ", padding-min: 0, padding-max: 0";
    run_case({"sudoku-rekey", sudoku_in(o), sudoku_out(o), false, 34 * 1024 * 1024});
}
