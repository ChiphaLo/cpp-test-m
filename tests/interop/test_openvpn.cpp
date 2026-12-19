// Native OpenVPN outbound against the real OpenVPN 2.6 server
// (MIAOSPEED_TEST_OPENVPN=/path/to/openvpn; it needs /dev/net/tun and
// CAP_NET_ADMIN). mihomo has no OpenVPN listener. Each test starts a server
// on its own tunnel subnet; the targets are TCP, UDP and DNS servers in this
// process bound to the wildcard address, reached through the server's own
// tunnel address.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>

#include <atomic>
#include <random>

#include <gtest/gtest.h>
#include <yaml-cpp/yaml.h>

#include "mihomo_harness.hpp"
#include "net/dns.hpp"
#include "proxy/protocols.hpp"

namespace {

const char* ovpn_binary() {
    const char* b = std::getenv("MIAOSPEED_TEST_OPENVPN");
    return (b && *b) ? b : nullptr;
}

std::string data_dir() { return std::string(MIAOSPEED_TEST_DATA_DIR) + "/openvpn/"; }

std::string read_file(const std::string& path) {
    std::ifstream in(path);
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

// TCP echo, UDP echo and a DNS server answering echo.test, all on the
// IPv6 wildcard with IPv4 mapped, so the tunnel addresses reach them.
class Targets {
public:
    Targets() {
        tcp_ = open(SOCK_STREAM);
        udp_ = open(SOCK_DGRAM);
        dns_ = open(SOCK_DGRAM);
        ::listen(tcp_, 64);
        threads_.emplace_back([this] { accept_loop(); });
        threads_.emplace_back([this] { udp_loop(udp_, false); });
        threads_.emplace_back([this] { udp_loop(dns_, true); });
    }
    ~Targets() {
        stop_ = true;
        for (auto& t : threads_) t.join();
        for (int fd : {tcp_, udp_, dns_}) ::close(fd);
    }
    std::uint16_t tcp_port() const { return port(tcp_); }
    std::uint16_t udp_port() const { return port(udp_); }
    std::uint16_t dns_port() const { return port(dns_); }
    void set_dns_answer(std::string ip4) { dns_answer_ = std::move(ip4); }

private:
    static int open(int type) {
        const int one = 1;
        int fd = ::socket(AF_INET6, type, 0);
        if (fd >= 0) {
            const int zero = 0;
            ::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof zero);
            ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
            sockaddr_in6 a{};
            a.sin6_family = AF_INET6;
            a.sin6_addr = in6addr_any;
            ::bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof a);
            return fd;
        }
        // No IPv6 in this kernel.
        fd = ::socket(AF_INET, type, 0);
        ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        ::bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof a);
        return fd;
    }
    static std::uint16_t port(int fd) {
        sockaddr_storage a{};
        socklen_t l = sizeof a;
        ::getsockname(fd, reinterpret_cast<sockaddr*>(&a), &l);
        return a.ss_family == AF_INET6 ? ntohs(reinterpret_cast<sockaddr_in6*>(&a)->sin6_port)
                                       : ntohs(reinterpret_cast<sockaddr_in*>(&a)->sin_port);
    }
    void accept_loop() {
        std::vector<std::thread> workers;
        while (!stop_) {
            pollfd p{tcp_, POLLIN, 0};
            if (::poll(&p, 1, 50) <= 0) continue;
            const int c = ::accept(tcp_, nullptr, nullptr);
            if (c < 0) continue;
            workers.emplace_back([this, c] {
                char buf[65536];
                while (!stop_) {
                    pollfd q{c, POLLIN, 0};
                    if (::poll(&q, 1, 100) <= 0) continue;
                    const ssize_t n = ::recv(c, buf, sizeof buf, 0);
                    if (n <= 0) break;
                    ssize_t off = 0;
                    while (off < n) {
                        const ssize_t w = ::send(c, buf + off, static_cast<std::size_t>(n - off), MSG_NOSIGNAL);
                        if (w <= 0) break;
                        off += w;
                    }
                }
                ::close(c);
            });
        }
        for (auto& w : workers) w.join();
    }
    void udp_loop(int fd, bool dns) {
        char buf[65536];
        while (!stop_) {
            pollfd p{fd, POLLIN, 0};
            if (::poll(&p, 1, 50) <= 0) continue;
            sockaddr_storage from{};
            socklen_t fl = sizeof from;
            const ssize_t n = ::recvfrom(fd, buf, sizeof buf, 0, reinterpret_cast<sockaddr*>(&from), &fl);
            if (n <= 0) continue;
            std::string reply(buf, static_cast<std::size_t>(n));
            if (dns) reply = answer(reply);
            if (!reply.empty())
                ::sendto(fd, reply.data(), reply.size(), 0, reinterpret_cast<sockaddr*>(&from), fl);
        }
    }
    // Answers A queries with dns_answer_ and anything else with no records.
    std::string answer(const std::string& q) {
        if (q.size() < 12) return {};
        std::size_t off = 12;
        while (off < q.size() && q[off] != 0) off += 1 + static_cast<unsigned char>(q[off]);
        if (off + 5 > q.size()) return {};
        const std::uint16_t qtype = (static_cast<unsigned char>(q[off + 1]) << 8) | static_cast<unsigned char>(q[off + 2]);
        std::string r = q.substr(0, off + 5);
        r[2] = static_cast<char>(0x81);
        r[3] = static_cast<char>(0x80);
        const bool a = qtype == 1 && !dns_answer_.empty();
        r[6] = 0;
        r[7] = a ? 1 : 0;
        r[8] = r[9] = r[10] = r[11] = 0;
        if (a) {
            r += std::string("\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04", 12);
            in_addr ip{};
            inet_pton(AF_INET, dns_answer_.c_str(), &ip);
            r.append(reinterpret_cast<const char*>(&ip), 4);
        }
        return r;
    }

    int tcp_ = -1, udp_ = -1, dns_ = -1;
    std::string dns_answer_;
    std::atomic<bool> stop_{false};
    std::vector<std::thread> threads_;
};

struct ServerOptions {
    std::string proto = "udp";        // udp or tcp
    std::string wrap;                 // "", tls-auth, tls-crypt, tls-crypt-v2
    std::string data_ciphers = "AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305";
    std::string auth;                 // server --auth
    bool user_pass = false;           // auth-user-pass-verify, no client certificate
    bool lzo = false;
    bool ipv6 = false;
    std::string extra;                // further config lines
    std::string cert = "server";      // server certificate file stem
};

class OvpnServer {
public:
    explicit OvpnServer(const ServerOptions& o) : opt_(o) {
        auto path = (std::filesystem::temp_directory_path() / "ms-ovpn-XXXXXX").string();
        if (!::mkdtemp(path.data())) return;
        dir_ = path;
        port_ = interop::free_port();
        static std::atomic<int> counter{0};
        std::mt19937 rng(static_cast<unsigned>(port_ * 7919 + counter++));
        net_ = "10." + std::to_string(64 + rng() % 128) + "." + std::to_string(rng() % 250 + 1);
        v6_ = "fd" + std::to_string(10 + rng() % 89) + ":" + std::to_string(1000 + rng() % 8999);
        const std::string d = data_dir();
        std::string conf = "dev tun\ntopology subnet\nlocal 127.0.0.1\nport " + std::to_string(port_) + "\n" +
                           "proto " + (o.proto == "tcp" ? "tcp-server" : "udp") + "\n" + "server " + net_ +
                           ".0 255.255.255.0\n" + "ca " + d + "ca.crt\ncert " + d + o.cert + ".crt\nkey " + d +
                           o.cert + ".key\ndh none\nkeepalive 10 60\nduplicate-cn\nverb 4\n" +
                           "data-ciphers " + o.data_ciphers + "\n";
        if (!o.auth.empty()) conf += "auth " + o.auth + "\n";
        if (o.wrap == "tls-auth") conf += "tls-auth " + d + "ta.key 0\n";
        if (o.wrap == "tls-crypt") conf += "tls-crypt " + d + "ta.key\n";
        if (o.wrap == "tls-crypt-v2") conf += "tls-crypt-v2 " + d + "v2-server.key\n";
        if (o.user_pass) {
            const std::string script = (dir_ / "check.sh").string();
            std::ofstream(script) << "#!/bin/sh\n{ read u; read p; } < \"$1\"\n"
                                     "[ \"$u\" = alice ] && [ \"$p\" = 'secret pass' ]\n";
            std::filesystem::permissions(script, std::filesystem::perms::owner_all);
            conf += "verify-client-cert none\nscript-security 2\nauth-user-pass-verify " + script + " via-file\n" +
                    "username-as-common-name\n";
        }
        if (o.lzo) conf += "comp-lzo yes\nallow-compression yes\n";
        if (o.ipv6) conf += "server-ipv6 " + v6_ + "::/64\n";
        conf += o.extra;
        std::ofstream(dir_ / "server.conf") << conf;

        const std::string log = (dir_ / "log.txt").string();
        posix_spawn_file_actions_t fa;
        posix_spawn_file_actions_init(&fa);
        posix_spawn_file_actions_addopen(&fa, 1, log.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        posix_spawn_file_actions_adddup2(&fa, 1, 2);
        std::string conf_path = (dir_ / "server.conf").string();
        std::string bin = ovpn_binary();
        std::string flag = "--config";
        char* argv[] = {bin.data(), flag.data(), conf_path.data(), nullptr};
        if (posix_spawn(&pid_, bin.c_str(), &fa, nullptr, argv, environ) != 0) pid_ = 0;
        posix_spawn_file_actions_destroy(&fa);
        for (int i = 0; i < 200 && pid_; ++i) {
            if (log_text().find("Initialization Sequence Completed") != std::string::npos) {
                ready_ = true;
                return;
            }
            if (::waitpid(pid_, nullptr, WNOHANG) == pid_) {
                pid_ = 0;
                return;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
    }
    ~OvpnServer() {
        if (pid_) {
            ::kill(pid_, SIGTERM);
            ::waitpid(pid_, nullptr, 0);
        }
        if (!dir_.empty() && !std::getenv("MIAOSPEED_TEST_KEEP")) std::filesystem::remove_all(dir_);
    }
    bool ready() const { return ready_; }
    std::string log_text() const { return read_file((dir_ / "log.txt").string()); }
    // The server's own tunnel address.
    std::string gateway() const { return net_ + ".1"; }
    std::string gateway6() const { return v6_ + "::1"; }

    // Client options matching this server; `extra` overrides keys.
    YAML::Node client(const std::map<std::string, std::string>& extra = {}) const {
        const std::string d = data_dir();
        YAML::Node n;
        n["name"] = "o";
        n["type"] = "openvpn";
        n["server"] = "127.0.0.1";
        n["port"] = port_;
        n["proto"] = opt_.proto;
        n["ca"] = read_file(d + "ca.crt");
        if (opt_.user_pass) {
            n["username"] = "alice";
            n["password"] = "secret pass";
        } else {
            n["cert"] = read_file(d + "client.crt");
            n["key"] = read_file(d + "client.key");
        }
        if (!opt_.auth.empty()) n["auth"] = opt_.auth;
        if (opt_.wrap == "tls-auth") {
            n["tls-auth"] = read_file(d + "ta.key");
            n["key-direction"] = "1";
        }
        if (opt_.wrap == "tls-crypt") n["tls-crypt"] = read_file(d + "ta.key");
        if (opt_.wrap == "tls-crypt-v2") n["tls-crypt-v2"] = read_file(d + "v2-client.key");
        if (opt_.lzo) n["comp-lzo"] = "yes";
        n["udp"] = true;
        for (const auto& [k, v] : extra) {
            if (v.empty()) n.remove(k);
            else n[k] = v;
        }
        return n;
    }

private:
    ServerOptions opt_;
    std::filesystem::path dir_;
    std::uint16_t port_ = 0;
    std::string net_, v6_;
    pid_t pid_ = 0;
    bool ready_ = false;
};

ms::proxy::OutboundPtr make(const YAML::Node& n) {
    std::string err;
    auto ob = ms::proxy::make_outbound(n, err);
    EXPECT_TRUE(ob) << err;
    return ob;
}

std::string pattern(std::size_t size, bool compressible) {
    std::string data(size, '\0');
    if (!compressible)
        for (std::size_t i = 0; i < size; ++i) data[i] = static_cast<char>((i * 131 + 7 + i / 977) & 0xff);
    else
        for (std::size_t i = 0; i < size; ++i) data[i] = "abcdabcdabcd0000"[i % 16];
    return data;
}

void tcp_echo(ms::proxy::Outbound& ob, const std::string& host, std::uint16_t port, std::size_t size,
              bool compressible = false) {
    auto dl = ms::net::after_ms(30000);
    auto s = ob.dial(host, port, dl);
    const std::string data = pattern(size, compressible);
    std::string back, buf(65536, '\0');
    std::size_t sent = 0;
    while (back.size() < size) {
        if (sent < size) {
            const std::size_t k = std::min<std::size_t>(size - sent, 16000);
            s->write_all(data.data() + sent, k, dl);
            sent += k;
            if (sent < size && back.size() + 200000 > sent) continue;
        }
        const std::size_t n = s->read_some(buf.data(), buf.size(), dl);
        ASSERT_GT(n, 0u) << "connection closed after " << back.size() << " bytes";
        back.append(buf, 0, n);
    }
    EXPECT_TRUE(back == data) << "echoed data differs";
    s->close();
}

void udp_echo(ms::proxy::Outbound& ob, const std::string& host, std::uint16_t port, std::size_t size = 800) {
    auto dl = ms::net::after_ms(15000);
    auto pc = ob.listen_packet(dl);
    ASSERT_TRUE(pc);
    for (int round = 0; round < 3; ++round) {
        const std::string msg = "ovpn-udp-" + std::to_string(round) + std::string(size, 'u');
        bool ok = false;
        for (int attempt = 0; attempt < 5 && !ok; ++attempt) {
            pc->send_to(msg.data(), msg.size(), {host, port}, dl);
            std::string buf(65536, '\0');
            ms::net::Endpoint from;
            try {
                const std::size_t n = pc->recv_from(buf.data(), buf.size(), from, ms::net::after_ms(1500));
                ok = buf.substr(0, n) == msg;
                EXPECT_EQ(from.port, port);
            } catch (const ms::net::NetError&) {
            }
        }
        EXPECT_TRUE(ok) << "no UDP echo in round " << round;
    }
    pc->close();
}

#define REQUIRE_OVPN()                                                         \
    if (!ovpn_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_OPENVPN not set"

#define DUMP_ON_FAILURE(srv) \
    if (::testing::Test::HasFailure()) std::printf("--- openvpn log ---\n%s\n", (srv).log_text().c_str())

void basic(const ServerOptions& so, const std::map<std::string, std::string>& extra = {}, std::size_t size = 2000000) {
    Targets t;
    OvpnServer srv(so);
    ASSERT_TRUE(srv.ready()) << srv.log_text();
    auto ob = make(srv.client(extra));
    ASSERT_TRUE(ob);
    EXPECT_EQ(ob->type_name(), "OpenVPN");
    tcp_echo(*ob, srv.gateway(), t.tcp_port(), size);
    udp_echo(*ob, srv.gateway(), t.udp_port());
    // A second connection reuses the session.
    tcp_echo(*ob, srv.gateway(), t.tcp_port(), 100000);
    DUMP_ON_FAILURE(srv);
}

}  // namespace

TEST(OpenVpnInterop, UdpWithClientCertificate) {
    REQUIRE_OVPN();
    basic({});
}

TEST(OpenVpnInterop, Tcp) {
    REQUIRE_OVPN();
    ServerOptions so;
    so.proto = "tcp";
    basic(so);
}

TEST(OpenVpnInterop, TlsAuth) {
    REQUIRE_OVPN();
    // The tls-auth HMAC follows --auth, whose default differs: SHA1 on the
    // server, SHA256 in mihomo. Both sides name it here.
    ServerOptions so;
    so.wrap = "tls-auth";
    so.auth = "SHA256";
    basic(so, {}, 500000);
    so.proto = "tcp";
    so.auth = "SHA512";
    basic(so, {}, 300000);
    so.proto = "udp";
    so.auth = "SHA1";
    basic(so, {}, 300000);
}

TEST(OpenVpnInterop, TlsCrypt) {
    REQUIRE_OVPN();
    ServerOptions so;
    so.wrap = "tls-crypt";
    basic(so, {}, 500000);
}

TEST(OpenVpnInterop, TlsCryptV2) {
    REQUIRE_OVPN();
    ServerOptions so;
    so.wrap = "tls-crypt-v2";
    basic(so, {}, 500000);
    so.proto = "tcp";
    basic(so, {}, 300000);
}

TEST(OpenVpnInterop, UsernamePassword) {
    REQUIRE_OVPN();
    ServerOptions so;
    so.user_pass = true;
    basic(so, {}, 300000);
}

TEST(OpenVpnInterop, WrongPasswordIsRejected) {
    REQUIRE_OVPN();
    ServerOptions so;
    so.user_pass = true;
    OvpnServer srv(so);
    ASSERT_TRUE(srv.ready()) << srv.log_text();
    auto ob = make(srv.client({{"password", "wrong"}}));
    ASSERT_TRUE(ob);
    try {
        ob->dial(srv.gateway(), 7, ms::net::after_ms(15000));
        FAIL() << "dial succeeded with a wrong password";
    } catch (const std::exception& e) {
        EXPECT_NE(std::string(e.what()).find("AUTH_FAILED"), std::string::npos) << e.what();
    }
}

TEST(OpenVpnInterop, ChaCha20AndAes128) {
    REQUIRE_OVPN();
    for (const char* c : {"CHACHA20-POLY1305", "AES-128-GCM"}) {
        ServerOptions so;
        so.data_ciphers = c;
        basic(so, {{"cipher", c}}, 300000);
    }
}

TEST(OpenVpnInterop, DataCipherNegotiation) {
    REQUIRE_OVPN();
    ServerOptions so;
    so.data_ciphers = "AES-128-GCM:CHACHA20-POLY1305";
    Targets t;
    OvpnServer srv(so);
    ASSERT_TRUE(srv.ready()) << srv.log_text();
    auto n = srv.client();
    n["data-ciphers"].push_back("CHACHA20-POLY1305");
    n["data-ciphers"].push_back("AES-256-GCM");
    auto ob = make(n);
    ASSERT_TRUE(ob);
    tcp_echo(*ob, srv.gateway(), t.tcp_port(), 300000);
    DUMP_ON_FAILURE(srv);
    EXPECT_NE(srv.log_text().find("CHACHA20-POLY1305"), std::string::npos);
}

TEST(OpenVpnInterop, CbcWithHmac) {
    REQUIRE_OVPN();
    for (const char* auth : {"SHA1", "SHA256", "SHA512"}) {
        ServerOptions so;
        so.data_ciphers = "AES-256-CBC";
        so.auth = auth;
        basic(so, {{"cipher", "AES-256-CBC"}}, 300000);
    }
}

TEST(OpenVpnInterop, CompLzo) {
    REQUIRE_OVPN();
    ServerOptions so;
    so.lzo = true;
    Targets t;
    OvpnServer srv(so);
    ASSERT_TRUE(srv.ready()) << srv.log_text();
    auto ob = make(srv.client());
    ASSERT_TRUE(ob);
    // Compressible data makes the server send LZO-compressed packets.
    tcp_echo(*ob, srv.gateway(), t.tcp_port(), 2000000, true);
    tcp_echo(*ob, srv.gateway(), t.tcp_port(), 500000, false);
    udp_echo(*ob, srv.gateway(), t.udp_port());
    DUMP_ON_FAILURE(srv);
}

TEST(OpenVpnInterop, Ipv6InsideTheTunnel) {
    REQUIRE_OVPN();
    if (const int fd = ::socket(AF_INET6, SOCK_DGRAM, 0); fd < 0) GTEST_SKIP() << "no IPv6 in this kernel";
    else ::close(fd);
    ServerOptions so;
    so.ipv6 = true;
    Targets t;
    OvpnServer srv(so);
    ASSERT_TRUE(srv.ready()) << srv.log_text();
    auto ob = make(srv.client());
    ASSERT_TRUE(ob);
    tcp_echo(*ob, srv.gateway6(), t.tcp_port(), 1000000);
    udp_echo(*ob, srv.gateway6(), t.udp_port());
    tcp_echo(*ob, srv.gateway(), t.tcp_port(), 100000);
    DUMP_ON_FAILURE(srv);
}

TEST(OpenVpnInterop, ServerRenegotiation) {
    REQUIRE_OVPN();
    // Over UDP the server renegotiates every second, so the key ids (1 to 7)
    // wrap around while older keys are still retiring.
    for (const auto& [proto, secs] : {std::pair<const char*, int>{"udp", 1}, {"tcp", 3}}) {
        ServerOptions so;
        so.proto = proto;
        so.extra = "reneg-sec " + std::to_string(secs) + "\n";
        Targets t;
        OvpnServer srv(so);
        ASSERT_TRUE(srv.ready()) << srv.log_text();
        auto ob = make(srv.client());
        ASSERT_TRUE(ob);
        // Traffic keeps flowing across several renegotiations.
        const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(secs == 1 ? 12 : 7);
        int rounds = 0;
        while (std::chrono::steady_clock::now() < end && !::testing::Test::HasFailure()) {
            tcp_echo(*ob, srv.gateway(), t.tcp_port(), 200000);
            ++rounds;
        }
        udp_echo(*ob, srv.gateway(), t.udp_port());
        EXPECT_GT(rounds, 3);
        const std::string log = srv.log_text();
        EXPECT_NE(log.find("TLS: soft reset"), std::string::npos) << "the server never renegotiated";
        DUMP_ON_FAILURE(srv);
    }
}

TEST(OpenVpnInterop, KeepalivePings) {
    REQUIRE_OVPN();
    ServerOptions so;
    so.extra = "keepalive 1 3\n";
    Targets t;
    OvpnServer srv(so);
    ASSERT_TRUE(srv.ready()) << srv.log_text();
    auto ob = make(srv.client());
    ASSERT_TRUE(ob);
    tcp_echo(*ob, srv.gateway(), t.tcp_port(), 10000);
    // The server drops a client that is silent for 6 seconds; the pushed
    // "ping 1" keeps this one alive while idle.
    std::this_thread::sleep_for(std::chrono::seconds(8));
    tcp_echo(*ob, srv.gateway(), t.tcp_port(), 10000);
    EXPECT_EQ(srv.log_text().find("Inactivity timeout"), std::string::npos);
    DUMP_ON_FAILURE(srv);
}

TEST(OpenVpnInterop, RemoteDnsThroughTheTunnel) {
    REQUIRE_OVPN();
    Targets t;
    OvpnServer srv({});
    ASSERT_TRUE(srv.ready()) << srv.log_text();
    t.set_dns_answer(srv.gateway());
    auto n = srv.client({{"remote-dns-resolve", "true"}});
    n["dns"].push_back(srv.gateway() + ":" + std::to_string(t.dns_port()));
    auto ob = make(n);
    ASSERT_TRUE(ob);
    tcp_echo(*ob, "echo.test", t.tcp_port(), 50000);
    udp_echo(*ob, "echo.test", t.udp_port());
    DUMP_ON_FAILURE(srv);
}

TEST(OpenVpnInterop, UntrustedServerCertificate) {
    REQUIRE_OVPN();
    OvpnServer srv({});
    ASSERT_TRUE(srv.ready()) << srv.log_text();
    auto ob = make(srv.client({{"ca", read_file(data_dir() + "other-ca.crt")}}));
    ASSERT_TRUE(ob);
    try {
        ob->dial(srv.gateway(), 7, ms::net::after_ms(15000));
        FAIL() << "dial succeeded with an untrusted server";
    } catch (const std::exception& e) {
        EXPECT_NE(std::string(e.what()).find("certificate verify failed"), std::string::npos) << e.what();
    }
}

TEST(OpenVpnInterop, ServerCertificateWithoutServerAuth) {
    REQUIRE_OVPN();
    ServerOptions so;
    so.cert = "clientcert-as-server";
    OvpnServer srv(so);
    ASSERT_TRUE(srv.ready()) << srv.log_text();
    auto ob = make(srv.client());
    ASSERT_TRUE(ob);
    try {
        ob->dial(srv.gateway(), 7, ms::net::after_ms(15000));
        FAIL() << "dial succeeded with a certificate that lacks serverAuth";
    } catch (const std::exception& e) {
        EXPECT_NE(std::string(e.what()).find("certificate verify failed"), std::string::npos) << e.what();
    }
}

TEST(OpenVpnInterop, HandshakeTimeoutWithoutServer) {
    REQUIRE_OVPN();
    auto n = OvpnServer({}).client();
    n["port"] = interop::free_port();
    n["handshake-timeout"] = 2;
    auto ob = make(n);
    ASSERT_TRUE(ob);
    const auto start = std::chrono::steady_clock::now();
    EXPECT_THROW(ob->dial("10.0.0.1", 7, ms::net::after_ms(20000)), std::exception);
    EXPECT_LT(std::chrono::steady_clock::now() - start, std::chrono::seconds(10));
}
