// ShadowsocksR. There is no mihomo SSR listener, so the server role of our
// codecs plays the server. Each case runs twice against it: once with
// mihomo's own SSR client (our SOCKS5 outbound -> a mihomo SOCKS listener
// whose `proxy:` is an SSR proxy), which checks the server role against
// upstream, and once with our SSR outbound, which checks the client role.
#include <atomic>
#include <mutex>
#include <thread>

#include "mihomo_harness.hpp"
#include "proxy/ssr.hpp"

namespace {

using ms::net::Deadline;
using ms::net::Stream;
using ms::net::StreamPtr;

// A non-owning view of a test connection.
class RefStream final : public Stream {
public:
    explicit RefStream(Stream& s) : s_(s) {}
    std::size_t read_some(void* b, std::size_t n, Deadline dl) override { return s_.read_some(b, n, dl); }
    void write_all(const void* b, std::size_t n, Deadline dl) override { s_.write_all(b, n, dl); }
    void close() override { s_.close(); }

private:
    Stream& s_;
};

int connect_loopback(std::uint16_t port) {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(port);
    if (::connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0) {
        ::close(fd);
        return -1;
    }
    return fd;
}

sockaddr_in loopback(std::uint16_t port) {
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(port);
    return a;
}

// TCP and UDP on one port, relaying to loopback targets.
class SsrServer {
public:
    explicit SsrServer(const ms::proxy::ssr::Config& base) : port_(interop::free_port()) {
        ms::proxy::ssr::Config c = base;
        c.port = port_;
        std::string err;
        server_ = ms::proxy::ssr::Server::create(c, err);
        if (!server_) throw std::runtime_error(err);
        tcp_ = ::socket(AF_INET, SOCK_STREAM, 0);
        udp_ = ::socket(AF_INET, SOCK_DGRAM, 0);
        int one = 1;
        ::setsockopt(tcp_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        auto a = loopback(port_);
        if (::bind(tcp_, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0 ||
            ::bind(udp_, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0 || ::listen(tcp_, 16) != 0)
            throw std::runtime_error("cannot bind the SSR test server");
        accept_ = std::thread([this] { accept_loop(); });
        udp_thread_ = std::thread([this] { udp_loop(); });
    }
    ~SsrServer() {
        stop_ = true;
        accept_.join();
        udp_thread_.join();
        for (auto& w : workers_) w.join();
        ::close(tcp_);
        ::close(udp_);
    }
    std::uint16_t port() const { return port_; }
    int errors() const { return errors_; }
    std::string log() const {
        std::lock_guard<std::mutex> lock(mu_);
        return log_;
    }

private:
    void accept_loop() {
        while (!stop_) {
            pollfd p{tcp_, POLLIN, 0};
            if (::poll(&p, 1, 50) <= 0) continue;
            int c = ::accept(tcp_, nullptr, nullptr);
            if (c >= 0) workers_.emplace_back([this, c] { serve(c); });
        }
    }

    void serve(int fd) {
        testsupport::FdStream client(fd);
        try {
            const auto dl = ms::net::after_ms(20000);
            StreamPtr s = server_->accept(std::make_unique<RefStream>(client), dl);
            std::string host;
            std::uint16_t port = 0;
            ms::proxy::read_socks_addr(*s, dl, host, port);
            int up_fd = connect_loopback(port);
            if (up_fd < 0) return;
            testsupport::FdStream up(up_fd);
            std::thread back([&] {
                std::string buf(32768, '\0');
                try {
                    for (;;) {
                        std::size_t n = up.read_some(buf.data(), buf.size(), dl);
                        if (n == 0) break;
                        s->write_all(buf.data(), n, dl);
                    }
                } catch (...) {
                }
                client.close();
            });
            std::string buf(32768, '\0');
            try {
                for (;;) {
                    std::size_t n = s->read_some(buf.data(), buf.size(), dl);
                    if (n == 0) break;
                    up.write_all(buf.data(), n, dl);
                }
            } catch (const std::exception& e) {
                note(e.what());
            }
            ::shutdown(up_fd, SHUT_WR);
            back.join();
        } catch (const std::exception& e) {
            note(e.what());
        }
    }

    void note(const std::string& what) {
        std::lock_guard<std::mutex> lock(mu_);
        ++errors_;
        log_ += what + "\n";
    }

    void udp_loop() {
        int up = ::socket(AF_INET, SOCK_DGRAM, 0);
        std::string buf(65536, '\0');
        while (!stop_) {
            pollfd p{udp_, POLLIN, 0};
            if (::poll(&p, 1, 50) <= 0) continue;
            sockaddr_in from{};
            socklen_t fl = sizeof from;
            ssize_t n = ::recvfrom(udp_, buf.data(), buf.size(), 0, reinterpret_cast<sockaddr*>(&from), &fl);
            if (n <= 0) continue;
            std::string plain;
            if (!server_->open_packet(buf.substr(0, static_cast<std::size_t>(n)), plain)) {
                note("UDP packet does not authenticate");
                continue;
            }
            std::size_t off = 0;
            std::string host;
            std::uint16_t port = 0;
            if (!ms::proxy::parse_socks_addr(plain, off, host, port)) continue;
            auto to = loopback(port);
            ::sendto(up, plain.data() + off, plain.size() - off, 0, reinterpret_cast<sockaddr*>(&to), sizeof to);
            pollfd q{up, POLLIN, 0};
            if (::poll(&q, 1, 1000) <= 0) continue;
            ssize_t r = ::recv(up, buf.data(), buf.size(), 0);
            if (r <= 0) continue;
            std::string reply = ms::proxy::socks_addr("127.0.0.1", port) + buf.substr(0, static_cast<std::size_t>(r));
            std::string pkt = server_->seal_packet(reply);
            ::sendto(udp_, pkt.data(), pkt.size(), 0, reinterpret_cast<sockaddr*>(&from), fl);
        }
        ::close(up);
    }

    std::uint16_t port_;
    std::unique_ptr<ms::proxy::ssr::Server> server_;
    int tcp_ = -1, udp_ = -1;
    std::atomic<bool> stop_{false};
    std::atomic<int> errors_{0};
    mutable std::mutex mu_;
    std::string log_;
    std::thread accept_, udp_thread_;
    std::vector<std::thread> workers_;
};

std::string yaml_quote(const std::string& s) { return "'" + interop::replace_all(s, "'", "''") + "'"; }

std::string proxy_map(const ms::proxy::ssr::Config& c, std::uint16_t port, const std::string& name) {
    std::string m = "{name: " + name + ", type: ssr, server: 127.0.0.1, port: " + std::to_string(port) +
                    ", cipher: " + c.cipher + ", password: " + yaml_quote(c.password) + ", obfs: " + c.obfs +
                    ", protocol: " + c.protocol + ", udp: true";
    if (!c.obfs_param.empty()) m += ", obfs-param: " + yaml_quote(c.obfs_param);
    if (!c.protocol_param.empty()) m += ", protocol-param: " + yaml_quote(c.protocol_param);
    return m + "}";
}

// check_tcp_echo (with the ping first) without gtest assertions.
bool tcp_echo_ok(ms::proxy::Outbound& ob, std::uint16_t echo_port, std::size_t size) {
    try {
        auto dl = ms::net::after_ms(15000);
        auto s = ob.dial("127.0.0.1", echo_port, dl);
        std::string data(size, '\0');
        for (std::size_t i = 0; i < size; ++i) data[i] = static_cast<char>((i * 131 + 7) & 0xff);
        std::string back, buf(65536, '\0');
        const std::size_t ping = std::min<std::size_t>(64, size);
        s->write_all(data.data(), ping, dl);
        std::size_t sent = ping;
        while (back.size() < size) {
            if (back.size() >= ping && sent < size) {
                const std::size_t k = std::min<std::size_t>(size - sent, 9000);
                s->write_all(data.data() + sent, k, dl);
                sent += k;
                if (sent < size && back.size() + 60000 > sent) continue;
            }
            const std::size_t n = s->read_some(buf.data(), buf.size(), dl);
            if (n == 0) return false;
            back.append(buf, 0, n);
        }
        s->close();
        return back == data;
    } catch (const std::exception&) {
        return false;
    }
}

// Our client against our server, then mihomo's client against our server.
void run_ssr(const ms::proxy::ssr::Config& c, std::size_t bytes = 200000) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    SsrServer srv(c);
    auto echo = interop::echo_server();
    interop::UdpEcho uecho;

    std::string err;
    auto ob = ms::proxy::make_outbound(YAML::Load(proxy_map(c, srv.port(), "ours")), err);
    ASSERT_TRUE(ob) << err;
    EXPECT_EQ(ob->type_name(), "ShadowsocksR");
    try {
        SCOPED_TRACE("our client");
        interop::check_tcp_echo(*ob, echo->port(), bytes);
        interop::check_udp_echo(*ob, uecho.port());
    } catch (const std::exception& e) {
        ADD_FAILURE() << "our client: " << e.what();
    }

    const std::string socks = std::to_string(interop::free_port());
    interop::MihomoServer mihomo({"{name: in, type: socks, listen: 127.0.0.1, port: " + socks +
                                  ", udp: true, proxy: ssr1}"},
                                 "proxies:\n  - " + proxy_map(c, srv.port(), "ssr1"));
    ASSERT_TRUE(mihomo.ready()) << mihomo.log_text();
    auto via = ms::proxy::make_outbound(
        YAML::Load("{name: s, type: socks5, server: 127.0.0.1, port: " + socks + ", udp: true}"), err);
    ASSERT_TRUE(via) << err;
    // mihomo's random_head and tls1.2_ticket_* clients flush their buffered
    // first write from the reading goroutine without a lock, so a second
    // write racing that flush can be lost or duplicated (mihomo's tunnel can
    // write the client's first bytes in two parts). Let the obfs handshake
    // finish before streaming, and give a broken first connection one retry.
    const bool racy_obfs = c.obfs == "random_head" || c.obfs.rfind("tls1.2_ticket", 0) == 0;
    int retried = 0;
    if (racy_obfs && !tcp_echo_ok(*via, echo->port(), bytes)) {
        retried = 1;
        std::printf("mihomo client: first connection broke (upstream client race), retrying\n");
    }
    try {
        SCOPED_TRACE("mihomo client");
        if (!racy_obfs || retried) interop::check_tcp_echo(*via, echo->port(), bytes, racy_obfs);
        interop::check_udp_echo(*via, uecho.port());
    } catch (const std::exception& e) {
        ADD_FAILURE() << "mihomo client: " << e.what();
    }
    if (::testing::Test::HasFailure()) std::printf("--- mihomo log ---\n%s\n", mihomo.log_text().c_str());
    EXPECT_LE(srv.errors(), retried) << srv.log();
}

const char* const kProtocols[] = {"origin",          "auth_sha1_v4", "auth_aes128_md5",
                                  "auth_aes128_sha1", "auth_chain_a", "auth_chain_b"};
const char* const kObfs[] = {"plain",       "http_simple",        "http_post",
                             "random_head", "tls1.2_ticket_auth", "tls1.2_ticket_fastauth"};
const char* const kCiphers[] = {"aes-128-ctr", "aes-256-cfb", "rc4-md5",  "chacha20-ietf",
                                "xchacha20",   "chacha20",    "aes-192-ctr", "none"};

class SsrMatrix : public ::testing::TestWithParam<std::tuple<int, int>> {};

TEST_P(SsrMatrix, TcpAndUdp) {
    const auto [p, o] = GetParam();
    ms::proxy::ssr::Config c;
    c.protocol = kProtocols[p];
    c.obfs = kObfs[o];
    c.cipher = kCiphers[(p * 6 + o) % std::size(kCiphers)];
    c.password = "ssr-pass";
    run_ssr(c);
}

INSTANTIATE_TEST_SUITE_P(All, SsrMatrix, ::testing::Combine(::testing::Range(0, 6), ::testing::Range(0, 6)),
                         [](const auto& info) {
                             std::string n = std::string(kProtocols[std::get<0>(info.param)]) + "_" +
                                             kObfs[std::get<1>(info.param)];
                             for (auto& ch : n)
                                 if (!std::isalnum(static_cast<unsigned char>(ch))) ch = '_';
                             return n;
                         });

TEST(MihomoSsr, LargeTransfer) {
    ms::proxy::ssr::Config c;
    c.cipher = "aes-256-ctr";
    c.password = "big";
    c.obfs = "tls1.2_ticket_auth";
    c.protocol = "auth_chain_b";
    run_ssr(c, 2 * 1024 * 1024);
}

TEST(MihomoSsr, UserParamsAndObfsParams) {
    for (const char* proto : {"auth_aes128_md5", "auth_aes128_sha1", "auth_chain_a", "auth_chain_b"}) {
        SCOPED_TRACE(proto);
        ms::proxy::ssr::Config c;
        c.cipher = "chacha20-ietf";
        c.password = "server-pass";
        c.protocol = proto;
        c.protocol_param = "1024:user-pass";
        c.obfs = "http_post";
        c.obfs_param = "a.example.com,b.example.com#User-Agent: test\\nAccept: */*";
        run_ssr(c, 100000);
    }
    ms::proxy::ssr::Config c;
    c.cipher = "rc4-md5";
    c.password = "p";
    c.protocol = "auth_sha1_v4";
    c.obfs = "tls1.2_ticket_auth";
    c.obfs_param = "cloudflare.com,example.org";
    run_ssr(c, 100000);
}

TEST(MihomoSsr, WrongPasswordFails) {
    ms::proxy::ssr::Config c;
    c.cipher = "aes-128-ctr";
    c.password = "right";
    c.obfs = "tls1.2_ticket_auth";
    c.protocol = "auth_aes128_md5";
    SsrServer srv(c);
    auto echo = interop::echo_server();
    c.password = "wrong";
    std::string err;
    auto ob = ms::proxy::make_outbound(YAML::Load(proxy_map(c, srv.port(), "x")), err);
    ASSERT_TRUE(ob) << err;
    bool failed = false;
    try {
        auto dl = ms::net::after_ms(5000);
        auto s = ob->dial("127.0.0.1", echo->port(), dl);
        s->write_all("hello", dl);
        char b[16];
        failed = s->read_some(b, sizeof b, dl) == 0;
    } catch (const std::exception&) {
        failed = true;
    }
    EXPECT_TRUE(failed);
}

TEST(MihomoSsr, RejectsUnsupportedOptions) {
    std::string err;
    EXPECT_FALSE(ms::proxy::make_outbound(
        YAML::Load("{name: x, type: ssr, server: a, port: 1, cipher: aes-128-gcm, password: p, obfs: plain, "
                   "protocol: origin}"),
        err));
    EXPECT_NE(err.find("is not none or a supported stream cipher in ssr"), std::string::npos) << err;
    EXPECT_FALSE(ms::proxy::make_outbound(
        YAML::Load("{name: x, type: ssr, server: a, port: 1, cipher: rc4-md5, password: p, obfs: nope, "
                   "protocol: origin}"),
        err));
    EXPECT_NE(err.find("Obfs nope not supported"), std::string::npos) << err;
    EXPECT_FALSE(ms::proxy::make_outbound(
        YAML::Load("{name: x, type: ssr, server: a, port: 1, cipher: rc4-md5, password: p, obfs: plain, "
                   "protocol: auth_chain_z}"),
        err));
    EXPECT_NE(err.find("protocol auth_chain_z not supported"), std::string::npos) << err;
}

}  // namespace
