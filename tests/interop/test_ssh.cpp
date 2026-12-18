// Native SSH outbound against an SSH server built on golang.org/x/crypto/ssh
// (tests/interop/sshd; MIAOSPEED_TEST_SSHD=/path/to/sshd, built by
// scripts/build_test_sshd.sh). The library is the one mihomo's SSH client
// forks, so this is the same peer mihomo is written against.
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <fstream>
#include <thread>
#include <gtest/gtest.h>

#include "mihomo_harness.hpp"
#include "proxy/ssh_keys.hpp"

extern char** environ;

namespace {

const char* sshd_binary() { return std::getenv("MIAOSPEED_TEST_SSHD"); }

// Runs the helper and collects its stdout (until it exits, or until the
// LISTEN line for -serve).
class Helper {
public:
    explicit Helper(std::vector<std::string> args, bool serve) {
        int out[2], in[2];
        if (::pipe(out) != 0 || ::pipe(in) != 0) return;
        posix_spawn_file_actions_t fa;
        posix_spawn_file_actions_init(&fa);
        posix_spawn_file_actions_adddup2(&fa, out[1], 1);
        posix_spawn_file_actions_adddup2(&fa, in[0], 0);
        posix_spawn_file_actions_addclose(&fa, out[0]);
        posix_spawn_file_actions_addclose(&fa, in[1]);
        std::vector<char*> argv;
        args.insert(args.begin(), sshd_binary());
        for (auto& a : args) argv.push_back(a.data());
        argv.push_back(nullptr);
        if (posix_spawn(&pid_, argv[0], &fa, nullptr, argv.data(), environ) != 0) pid_ = 0;
        posix_spawn_file_actions_destroy(&fa);
        ::close(out[1]);
        ::close(in[0]);
        stdin_ = in[1];
        char buf[4096];
        for (;;) {
            const ssize_t n = ::read(out[0], buf, sizeof buf);
            if (n <= 0) break;
            output_.append(buf, static_cast<std::size_t>(n));
            if (serve && output_.find("LISTEN ") != std::string::npos && output_.back() == '\n') break;
        }
        ::close(out[0]);
        if (!serve) wait();
    }
    ~Helper() {
        if (stdin_ >= 0) ::close(stdin_);
        if (pid_ > 0) {
            ::kill(pid_, SIGTERM);
            wait();
        }
    }
    const std::string& output() const { return output_; }
    std::vector<std::string> lines(const std::string& prefix) const {
        std::vector<std::string> out;
        std::size_t p = 0;
        while (p < output_.size()) {
            auto e = output_.find('\n', p);
            if (e == std::string::npos) e = output_.size();
            std::string l = output_.substr(p, e - p);
            if (l.rfind(prefix, 0) == 0) out.push_back(l.substr(prefix.size()));
            p = e + 1;
        }
        return out;
    }

private:
    void wait() {
        int st = 0;
        if (pid_ > 0) ::waitpid(pid_, &st, 0);
        pid_ = 0;
    }
    pid_t pid_ = 0;
    int stdin_ = -1;
    std::string output_;
};

struct ClientKey {
    std::string pem;
    std::string pub;  // authorized_keys line
};

ClientKey gen_key(const std::string& type, const std::string& format = "openssh", const std::string& pass = "") {
    std::vector<std::string> args = {"-genkey", type, "-format", format};
    if (!pass.empty()) args.insert(args.end(), {"-passphrase", pass});
    Helper h(args, false);
    ClientKey k;
    const auto& out = h.output();
    const auto pub = out.find("PUB ");
    if (pub == std::string::npos) return k;
    k.pem = out.substr(0, pub);
    k.pub = out.substr(pub + 4);
    while (!k.pub.empty() && (k.pub.back() == '\n' || k.pub.back() == '\r')) k.pub.pop_back();
    return k;
}

struct ServerOpts {
    std::string host_keys = "ed25519";
    std::string password = "secret";
    std::vector<std::string> authorized;
    std::string kex, ciphers, macs;
    std::string rekey;
};

class Server {
public:
    explicit Server(const ServerOpts& o) {
        std::vector<std::string> args = {"-hostkeys", o.host_keys, "-user", "tester"};
        if (!o.password.empty()) args.insert(args.end(), {"-password", o.password});
        if (!o.authorized.empty()) {
            char path[] = "/tmp/ms-ssh-authorized-XXXXXX";
            const int fd = ::mkstemp(path);
            std::string all;
            for (const auto& a : o.authorized) all += a + "\n";
            if (fd >= 0 && ::write(fd, all.data(), all.size()) == static_cast<ssize_t>(all.size())) {
                auth_file_ = path;
                args.insert(args.end(), {"-authorized", auth_file_});
            }
            if (fd >= 0) ::close(fd);
        }
        if (!o.kex.empty()) args.insert(args.end(), {"-kex", o.kex});
        if (!o.ciphers.empty()) args.insert(args.end(), {"-ciphers", o.ciphers});
        if (!o.macs.empty()) args.insert(args.end(), {"-macs", o.macs});
        if (!o.rekey.empty()) args.insert(args.end(), {"-rekey", o.rekey});
        helper_ = std::make_unique<Helper>(args, true);
        const auto l = helper_->lines("LISTEN ");
        if (!l.empty()) port_ = static_cast<std::uint16_t>(std::stoi(l[0]));
        host_keys_ = helper_->lines("HOSTKEY ");
    }
    ~Server() {
        helper_.reset();
        if (!auth_file_.empty()) ::unlink(auth_file_.c_str());
    }
    std::uint16_t port() const { return port_; }
    const std::vector<std::string>& host_keys() const { return host_keys_; }

private:
    std::unique_ptr<Helper> helper_;
    std::uint16_t port_ = 0;
    std::vector<std::string> host_keys_;
    std::string auth_file_;
};

std::string quoted(const std::string& s) {
    std::string out = "\"";
    for (char c : s) {
        if (c == '\n') out += "\\n";
        else if (c == '"' || c == '\\') out += std::string("\\") + c;
        else out += c;
    }
    return out + "\"";
}

ms::proxy::OutboundPtr make(std::uint16_t port, const std::string& extra, std::string& err) {
    return ms::proxy::make_outbound(
        YAML::Load("{name: s, type: ssh, server: 127.0.0.1, port: " + std::to_string(port) +
                   ", username: tester" + extra + "}"),
        err);
}

void expect_echo(const ServerOpts& so, const std::string& extra, std::size_t bytes = 100000) {
    Server srv(so);
    ASSERT_NE(srv.port(), 0) << "sshd did not start";
    auto echo = interop::echo_server();
    std::string err;
    auto ob = make(srv.port(), extra, err);
    ASSERT_TRUE(ob) << err;
    EXPECT_EQ(ob->type_name(), "Ssh");
    try {
        interop::check_tcp_echo(*ob, echo->port(), bytes);
    } catch (const std::exception& e) {
        ADD_FAILURE() << e.what();
    }
}

class SshTest : public ::testing::Test {
protected:
    void SetUp() override {
        if (!sshd_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_SSHD not set";
    }
};

// ------------------------------------------------------------- algorithms

class SshKex : public SshTest, public ::testing::WithParamInterface<const char*> {};
TEST_P(SshKex, Echo) {
    ServerOpts so;
    so.kex = GetParam();
    expect_echo(so, ", password: secret");
}
INSTANTIATE_TEST_SUITE_P(All, SshKex,
                         ::testing::Values("curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256",
                                           "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
                                           "diffie-hellman-group14-sha256", "diffie-hellman-group16-sha512",
                                           "diffie-hellman-group14-sha1"),
                         [](const auto& i) {
                             std::string n = i.param;
                             for (auto& c : n)
                                 if (!std::isalnum(static_cast<unsigned char>(c))) c = '_';
                             return n;
                         });

class SshCipher : public SshTest, public ::testing::WithParamInterface<std::pair<const char*, const char*>> {};
TEST_P(SshCipher, Echo) {
    ServerOpts so;
    so.ciphers = GetParam().first;
    so.macs = GetParam().second;
    expect_echo(so, ", password: secret", 300000);
}
INSTANTIATE_TEST_SUITE_P(
    All, SshCipher,
    ::testing::Values(std::pair{"aes128-gcm@openssh.com", ""}, std::pair{"aes256-gcm@openssh.com", ""},
                      std::pair{"chacha20-poly1305@openssh.com", ""},
                      std::pair{"aes128-ctr", "hmac-sha2-256-etm@openssh.com"},
                      std::pair{"aes192-ctr", "hmac-sha2-512-etm@openssh.com"},
                      std::pair{"aes256-ctr", "hmac-sha2-256"}, std::pair{"aes128-ctr", "hmac-sha2-512"},
                      std::pair{"aes256-ctr", "hmac-sha1"}, std::pair{"aes192-ctr", "hmac-sha1-96"}),
    [](const auto& i) {
        std::string n = std::string(i.param.first) + "_" + i.param.second;
        for (auto& c : n)
            if (!std::isalnum(static_cast<unsigned char>(c))) c = '_';
        return n;
    });

// Every host key type, pinned with host-key.
class SshHostKey : public SshTest, public ::testing::WithParamInterface<const char*> {};
TEST_P(SshHostKey, PinnedHostKey) {
    ServerOpts so;
    so.host_keys = GetParam();
    Server srv(so);
    ASSERT_EQ(srv.host_keys().size(), 1u);
    auto echo = interop::echo_server();
    std::string err;
    auto ob = make(srv.port(), ", password: secret, host-key: [" + quoted(srv.host_keys()[0]) + "]", err);
    ASSERT_TRUE(ob) << err;
    interop::check_tcp_echo(*ob, echo->port(), 50000);

    // The same type, but another key: rejected.
    Server other(so);
    auto bad = make(other.port(), ", password: secret, host-key: [" + quoted(srv.host_keys()[0]) + "]", err);
    ASSERT_TRUE(bad) << err;
    EXPECT_THROW(bad->dial("127.0.0.1", echo->port(), ms::net::after_ms(5000)), ms::net::NetError);
}
INSTANTIATE_TEST_SUITE_P(All, SshHostKey, ::testing::Values("ed25519", "rsa", "ecdsa256", "ecdsa384", "ecdsa521"));

TEST_F(SshTest, PinnedKeyPicksMatchingAlgorithm) {
    // The server offers three host keys; pinning the RSA one has to steer
    // negotiation to an RSA algorithm.
    ServerOpts so;
    so.host_keys = "ed25519,ecdsa256,rsa";
    Server srv(so);
    ASSERT_EQ(srv.host_keys().size(), 3u);
    auto echo = interop::echo_server();
    std::string err;
    auto ob = make(srv.port(), ", password: secret, host-key: [" + quoted(srv.host_keys()[2]) + "]", err);
    ASSERT_TRUE(ob) << err;
    interop::check_tcp_echo(*ob, echo->port(), 20000);

    auto alg = make(srv.port(), ", password: secret, host-key-algorithms: [ecdsa-sha2-nistp256]", err);
    ASSERT_TRUE(alg) << err;
    interop::check_tcp_echo(*alg, echo->port(), 20000);
}

// ------------------------------------------------------------ client keys

struct KeyCase {
    const char* type;
    const char* format;
    const char* pass;
};
// Stable ctest names: the default printer shows the raw pointer bytes,
// which change between test discovery and the run.
void PrintTo(const KeyCase& k, std::ostream* os) { *os << k.type << ' ' << k.format << (*k.pass ? " enc" : ""); }

class SshClientKey : public SshTest, public ::testing::WithParamInterface<KeyCase> {};
TEST_P(SshClientKey, PublicKeyAuth) {
    const auto& kc = GetParam();
    const ClientKey key = gen_key(kc.type, kc.format, kc.pass);
    ASSERT_FALSE(key.pem.empty());
    ServerOpts so;
    so.password.clear();
    so.authorized = {key.pub};
    std::string extra = ", private-key: " + quoted(key.pem);
    if (*kc.pass) extra += ", private-key-passphrase: " + quoted(kc.pass);
    expect_echo(so, extra, 50000);

    if (*kc.pass) {
        std::string err;
        auto none = make(1, ", private-key: " + quoted(key.pem), err);
        EXPECT_FALSE(none);
        EXPECT_NE(err.find("passphrase protected"), std::string::npos) << err;
        auto wrong = make(1, ", private-key: " + quoted(key.pem) + ", private-key-passphrase: nope", err);
        EXPECT_FALSE(wrong);
        EXPECT_NE(err.find("incorrect"), std::string::npos) << err;
    }
}
INSTANTIATE_TEST_SUITE_P(All, SshClientKey,
                         ::testing::Values(KeyCase{"ed25519", "openssh", ""}, KeyCase{"rsa", "openssh", ""},
                                           KeyCase{"ecdsa256", "openssh", ""}, KeyCase{"ecdsa384", "openssh", ""},
                                           KeyCase{"ecdsa521", "openssh", ""},
                                           KeyCase{"ed25519", "openssh", "hunter2"},
                                           KeyCase{"rsa", "openssh", "hunter2"},
                                           KeyCase{"ecdsa256", "openssh", "hunter2"},
                                           KeyCase{"ed25519", "pkcs8", ""}, KeyCase{"rsa", "pkcs1", ""},
                                           KeyCase{"ecdsa384", "sec1", ""}, KeyCase{"rsa", "pkcs1", "hunter2"},
                                           KeyCase{"ecdsa256", "sec1", "hunter2"}),
                         [](const auto& i) {
                             return std::string(i.param.type) + "_" + i.param.format + (*i.param.pass ? "_enc" : "");
                         });

TEST_F(SshTest, KeyThenPasswordFallback) {
    // The key is not authorized, so authentication falls through to the
    // password, as x/crypto's ordered AuthMethods do.
    const ClientKey key = gen_key("ed25519");
    ServerOpts so;
    so.authorized = {gen_key("ed25519").pub};
    expect_echo(so, ", password: secret, private-key: " + quoted(key.pem), 20000);
}

TEST_F(SshTest, WrongPasswordFails) {
    Server srv(ServerOpts{});
    auto echo = interop::echo_server();
    std::string err;
    auto ob = make(srv.port(), ", password: wrong", err);
    ASSERT_TRUE(ob) << err;
    EXPECT_THROW(ob->dial("127.0.0.1", echo->port(), ms::net::after_ms(5000)), ms::net::NetError);
}

TEST_F(SshTest, RefusedTargetFails) {
    Server srv(ServerOpts{});
    std::string err;
    auto ob = make(srv.port(), ", password: secret", err);
    ASSERT_TRUE(ob) << err;
    EXPECT_THROW(ob->dial("127.0.0.1", interop::free_port(), ms::net::after_ms(5000)), ms::net::NetError);
}

// ---------------------------------------------------------- long streams

TEST_F(SshTest, LargeTransferWithRekeys) {
    // 4 MiB through a server that rekeys every 256 KiB: exercises window
    // updates in both directions and server-initiated key re-exchange.
    for (const char* cipher : {"chacha20-poly1305@openssh.com", "aes128-ctr", "aes256-gcm@openssh.com"}) {
        SCOPED_TRACE(cipher);
        ServerOpts so;
        so.ciphers = cipher;
        so.rekey = "262144";
        expect_echo(so, ", password: secret", 4 << 20);
    }
}

TEST_F(SshTest, ManyParallelDials) {
    Server srv(ServerOpts{});
    auto echo = interop::echo_server();
    std::string err;
    auto ob = make(srv.port(), ", password: secret", err);
    ASSERT_TRUE(ob) << err;
    std::vector<std::thread> threads;
    std::atomic<int> failures{0};
    for (int i = 0; i < 8; ++i)
        threads.emplace_back([&] {
            try {
                auto s = ob->dial("127.0.0.1", echo->port(), ms::net::after_ms(10000));
                std::string msg(20000, 'x');
                s->write_all(msg, ms::net::after_ms(10000));
                std::string back(msg.size(), '\0');
                s->read_exact(back.data(), back.size(), ms::net::after_ms(10000));
                if (back != msg) ++failures;
            } catch (const std::exception&) {
                ++failures;
            }
        });
    for (auto& t : threads) t.join();
    EXPECT_EQ(failures.load(), 0);
}

// ----------------------------------------------------------------- options

TEST(SshOptions, RejectsBadOptions) {
    std::string err;
    EXPECT_FALSE(make(22, ", private-key: \"-----BEGIN OPENSSH PRIVATE KEY-----\\nAAAA\\n-----END OPENSSH PRIVATE KEY-----\"", err));
    EXPECT_FALSE(make(22, ", host-key: [\"ssh-ed25519 notbase64!!\"]", err));
    EXPECT_NE(err.find("parse host key"), std::string::npos) << err;
    EXPECT_FALSE(make(22, ", host-key-algorithms: [ssh-dss]", err));
    // A key path outside SAFE_PATHS is not read.
    EXPECT_FALSE(make(22, ", private-key: /etc/hostname", err));
    EXPECT_NE(err.find("SAFE_PATHS"), std::string::npos) << err;
}

}  // namespace
