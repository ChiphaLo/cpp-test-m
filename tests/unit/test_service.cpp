// Service layer: flags, IP filter, task poll, reverse handshake, TLS, tar.
#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <set>
#include <thread>

#include "core/challenge.hpp"
#include "core/flags.hpp"
#include "core/json.hpp"
#include "core/tar.hpp"
#include "core/task_stop.hpp"
#include "service/ipfilter.hpp"
#include "service/reverse.hpp"
#include "service/taskpoll.hpp"
#include "service/tls_server.hpp"

using namespace ms;
using namespace std::chrono_literals;

// ------------------------------------------------------------------ flags --

TEST(Flags, GoLikeParsing) {
    core::FlagSet fs("t");
    std::string token, bind;
    bool nospeed = false, ipv6 = true;
    std::uint64_t threads = 0;
    std::vector<std::string> connect;
    fs.string_var(token, "token", "", "");
    fs.string_var(bind, "bind", "x", "");
    fs.bool_var(nospeed, "nospeed", false, "");
    fs.bool_var(ipv6, "ipv6", false, "");
    fs.uint_var(threads, "connthread", 64, "");
    fs.func_var("connect", "", [&](const std::string& v) { connect.push_back(v); });
    EXPECT_EQ(bind, "x");
    ASSERT_EQ(fs.parse({"-token", "abc", "--nospeed", "-ipv6=false", "-connthread=0x10", "-connect", "a", "-connect=b",
                        "rest", "-bind", "y"}),
              core::FlagSet::Result::Ok);
    EXPECT_EQ(token, "abc");
    EXPECT_TRUE(nospeed);
    EXPECT_FALSE(ipv6);
    EXPECT_EQ(threads, 16u);
    EXPECT_EQ(connect, (std::vector<std::string>{"a", "b"}));
    EXPECT_EQ(bind, "x");  // parsing stops at the first non-flag
    EXPECT_EQ(fs.rest(), (std::vector<std::string>{"rest", "-bind", "y"}));
}

TEST(Flags, Errors) {
    std::string s;
    bool b = false;
    std::uint64_t u = 0;
    auto make = [&] {
        core::FlagSet fs("t");
        fs.string_var(s, "s", "", "");
        fs.bool_var(b, "b", false, "");
        fs.uint_var(u, "u", 0, "");
        return fs;
    };
    {
        auto fs = make();
        EXPECT_EQ(fs.parse({"-nope"}), core::FlagSet::Result::Error);
        EXPECT_EQ(fs.error(), "flag provided but not defined: -nope");
    }
    {
        auto fs = make();
        EXPECT_EQ(fs.parse({"-s"}), core::FlagSet::Result::Error);
        EXPECT_EQ(fs.error(), "flag needs an argument: -s");
    }
    {
        auto fs = make();
        EXPECT_EQ(fs.parse({"-u", "-1"}), core::FlagSet::Result::Error);
        EXPECT_EQ(fs.error(), "invalid value \"-1\" for flag -u: parse error");
    }
    {
        auto fs = make();
        EXPECT_EQ(fs.parse({"-b=maybe"}), core::FlagSet::Result::Error);
    }
    {
        auto fs = make();
        EXPECT_EQ(fs.parse({"-help"}), core::FlagSet::Result::Help);
        EXPECT_NE(fs.usage().find("  -u uint\n"), std::string::npos);
        EXPECT_NE(fs.usage().find("  -s string\n"), std::string::npos);
    }
}

// --------------------------------------------------------------- ipfilter --

TEST(IpFilter, CidrsAndSingleAddresses) {
    service::IpFilter f({"10.0.0.0/8", "192.168.1.7", "2001:db8::/32", " bogus"});
    EXPECT_TRUE(f.allowed("10.1.2.3"));
    EXPECT_TRUE(f.allowed("192.168.1.7"));
    EXPECT_FALSE(f.allowed("192.168.1.8"));
    EXPECT_TRUE(f.allowed("2001:db8::1"));
    EXPECT_FALSE(f.allowed("2001:db9::1"));
    EXPECT_TRUE(f.allowed("::ffff:10.9.9.9"));  // v4-mapped counts as v4
    EXPECT_FALSE(f.allowed("not-an-ip"));
    EXPECT_FALSE(f.allowed(""));

    service::IpFilter any({"0.0.0.0/0", "::/0"});
    EXPECT_TRUE(any.allowed("8.8.8.8"));
    EXPECT_TRUE(any.allowed("::1"));
    service::IpFilter v4only({"0.0.0.0/0"});
    EXPECT_FALSE(v4only.allowed("::1"));
}

// --------------------------------------------------------------- taskpoll --

namespace {
struct Recorder : service::PollItem {
    std::string id_;
    int count_;
    std::mutex mu;
    std::condition_variable cv;
    std::vector<int> seen;
    std::vector<service::ExitCode> exits;
    std::atomic<int> active{0}, max_active{0};
    std::chrono::milliseconds work;

    Recorder(std::string id, int count, std::chrono::milliseconds w = 0ms) : id_(std::move(id)), count_(count), work(w) {}
    std::string id() const override { return id_; }
    std::string task_name() const override { return "rec"; }
    unsigned weight() const override { return 1; }
    int count() const override { return count_; }
    void yield(int index, service::Controller&) override {
        int a = ++active;
        int m = max_active.load();
        while (a > m && !max_active.compare_exchange_weak(m, a)) {
        }
        std::this_thread::sleep_for(work);
        --active;
        std::lock_guard lk(mu);
        seen.push_back(index);
    }
    void on_exit(service::ExitCode code) override {
        std::lock_guard lk(mu);
        exits.push_back(code);
        cv.notify_all();
    }
    bool wait_exit(std::chrono::milliseconds d) {
        std::unique_lock lk(mu);
        return cv.wait_for(lk, d, [&] { return !exits.empty(); });
    }
};
}  // namespace

TEST(TaskPoll, SharedQueueBudgetRejectsAndRecovers) {
    auto budget = std::make_shared<service::QueueBudget>(1);
    service::Controller a("a", 1, 0ms, 20ms, budget);
    service::Controller b("b", 1, 0ms, 20ms, budget);
    auto x = std::make_shared<Recorder>("x", 5);
    auto y = std::make_shared<Recorder>("y", 1);
    ASSERT_TRUE(a.push(x));
    EXPECT_FALSE(b.push(y));
    EXPECT_EQ(b.awaiting_count(), 0);
    a.remove("x", service::ExitCode::Interrupt);
    ASSERT_TRUE(b.push(y));
    b.start();
    EXPECT_TRUE(y->wait_exit(2s));
    EXPECT_EQ(budget->used.load(), 0u);
    b.stop();
    EXPECT_FALSE(b.push(x));
}

TEST(TaskPoll, InterruptFullyDispatchedBatch) {
    struct Waiting final : Recorder {
        Waiting() : Recorder("running", 1) {}
        std::atomic<bool> entered{false}, cancelled{false};
        void yield(int, service::Controller&) override {
            entered = true;
            core::task_sleep(3s);
            cancelled = core::cancelled();
        }
    };
    service::Controller c("test", 1, 0ms, 20ms);
    auto job = std::make_shared<Waiting>();
    c.start();
    ASSERT_TRUE(c.push(job));
    for (int i = 0; !job->entered && i < 200; ++i) std::this_thread::sleep_for(5ms);
    ASSERT_TRUE(job->entered);
    EXPECT_EQ(c.awaiting_count(), 0);
    c.remove(job->id(), service::ExitCode::Interrupt);
    auto next = std::make_shared<Recorder>("next", 1);
    ASSERT_TRUE(c.push(next));
    EXPECT_TRUE(next->wait_exit(1s));
    EXPECT_TRUE(job->cancelled);
    c.stop();
    EXPECT_EQ(job->exits, std::vector<service::ExitCode>{service::ExitCode::Interrupt});
}

TEST(TaskPoll, PartialBatchRemovedDuringPauseReleasesOwner) {
    auto budget = std::make_shared<service::QueueBudget>(1);
    service::Controller c("paused", 1, 2s, 10ms, budget);
    auto item = std::make_shared<Recorder>("partial", 2);
    std::weak_ptr<Recorder> ref = item;
    ASSERT_TRUE(c.push(item, 123));
    c.start();
    for (int i = 0; i < 100 && c.awaiting_count() == 2; ++i) std::this_thread::sleep_for(5ms);
    ASSERT_EQ(c.awaiting_count(), 1);
    std::this_thread::sleep_for(50ms);
    c.remove("partial", service::ExitCode::Interrupt);
    item.reset();
    for (int i = 0; i < 100 && !ref.expired(); ++i) std::this_thread::sleep_for(5ms);
    EXPECT_TRUE(ref.expired());
    std::lock_guard lock(budget->resources);
    EXPECT_EQ(budget->bytes, 0u);
    EXPECT_EQ(budget->nodes, 0u);
}

TEST(TaskPoll, StopNotifiesQueuedItemsAndRefundsResources) {
    auto budget = std::make_shared<service::QueueBudget>(10);
    service::Controller c("queued", 1, 0ms, 20ms, budget);
    auto a = std::make_shared<Recorder>("a", 1);
    auto b = std::make_shared<Recorder>("b", 1);
    ASSERT_TRUE(c.push(a, service::QueueBudget::max_bytes));
    EXPECT_FALSE(c.push(b, 1));
    EXPECT_EQ(budget->used.load(), 1u);
    c.stop();
    c.stop();
    EXPECT_EQ(a->exits, std::vector<service::ExitCode>{service::ExitCode::Interrupt});
    EXPECT_EQ(budget->used.load(), 0u);
    EXPECT_EQ(budget->bytes, 0u);
}

TEST(TaskPoll, CompletionCountsAgainstWorkerLimit) {
    struct Slow : Recorder {
        std::atomic<int>& depth;
        std::atomic<bool>& overlap;
        Slow(int n, std::atomic<int>& d, std::atomic<bool>& o)
            : Recorder(std::to_string(n), 1), depth(d), overlap(o) {}
        void on_exit(service::ExitCode code) override {
            if (++depth > 1) overlap = true;
            std::this_thread::sleep_for(25ms);
            --depth;
            Recorder::on_exit(code);
        }
    };
    std::atomic<int> depth{0};
    std::atomic<bool> overlap{false};
    service::Controller c("serial", 1, 0ms, 10ms);
    for (int i = 0; i < 6; ++i) ASSERT_TRUE(c.push(std::make_shared<Slow>(i, depth, overlap)));
    c.start();
    std::this_thread::sleep_for(45ms);
    c.stop();
    EXPECT_FALSE(overlap);
}

TEST(TaskPoll, RunsEveryIndexOnceAndExitsOnce) {
    service::Controller c("test", 4, 0ms, 20ms);
    c.start();
    auto a = std::make_shared<Recorder>("a", 10, 5ms);
    auto b = std::make_shared<Recorder>("b", 3);
    c.push(a);
    c.push(b);
    ASSERT_TRUE(a->wait_exit(5s));
    ASSERT_TRUE(b->wait_exit(5s));
    std::this_thread::sleep_for(50ms);
    c.stop();
    std::multiset<int> sa(a->seen.begin(), a->seen.end());
    EXPECT_EQ(sa, (std::multiset<int>{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}));
    EXPECT_EQ(b->seen.size(), 3u);
    EXPECT_EQ(a->exits, std::vector<service::ExitCode>{service::ExitCode::Success});
    EXPECT_EQ(b->exits, std::vector<service::ExitCode>{service::ExitCode::Success});
    EXPECT_LE(a->max_active.load(), 4);
    EXPECT_EQ(c.awaiting_count(), 0);
}

TEST(TaskPoll, ConcurrencyOneIsSerial) {
    service::Controller c("speed", 1, 0ms, 20ms);
    c.start();
    auto a = std::make_shared<Recorder>("a", 4, 10ms);
    c.push(a);
    ASSERT_TRUE(a->wait_exit(5s));
    c.stop();
    EXPECT_EQ(a->max_active.load(), 1);
    EXPECT_EQ(a->seen, (std::vector<int>{0, 1, 2, 3}));
}

TEST(TaskPoll, RemoveInterruptsImmediately) {
    service::Controller c("test", 1, 0ms, 20ms);
    c.start();
    auto a = std::make_shared<Recorder>("a", 1000, 20ms);
    c.push(a);
    std::this_thread::sleep_for(50ms);
    EXPECT_GT(c.awaiting_count(), 0);
    c.remove("a", service::ExitCode::Interrupt);
    ASSERT_TRUE(a->wait_exit(1s));
    std::this_thread::sleep_for(100ms);
    c.stop();
    EXPECT_EQ(a->exits, std::vector<service::ExitCode>{service::ExitCode::Interrupt});
    EXPECT_LT(a->seen.size(), 1000u);
}

// ---------------------------------------------------------------- reverse --

TEST(Reverse, HelloAndAck) {
    service::ReverseHello h;
    h.Type = "hello";
    h.Protocol = service::kReverseProtocolV1;
    h.Version = "4.6.X";
    h.Nonce = "n";
    h.Timestamp = 1700000000;
    h.Sign = service::reverse_handshake_sign("tok", "n", 1700000000);
    EXPECT_EQ(h.Sign, core::sign_challenge("tok", "reverse-hello|n|1700000000"));
    const auto j = service::reverse_hello_to_json(h);
    EXPECT_EQ(j, R"({"Type":"hello","Protocol":"msr-v1","Version":"4.6.X","Nonce":"n","Timestamp":1700000000,"Sign":")" +
                     h.Sign + "\"}");
    h.Role = "control";
    EXPECT_NE(service::reverse_hello_to_json(h).find(R"("Role":"control")"), std::string::npos);

    auto ack = service::parse_reverse_ack(
        R"({"Type":"ack","Protocol":"msr-v1","Sign":"s","SessionID":"x","Heartbeat":15,"Pool":3,"Control":true})");
    EXPECT_EQ(ack.Type, "ack");
    EXPECT_EQ(ack.Heartbeat, 15);
    EXPECT_EQ(ack.Pool, 3);
    EXPECT_TRUE(ack.Control);
    EXPECT_THROW(service::parse_reverse_ack("{"), std::exception);

    EXPECT_EQ(service::clamp_reverse_pool_size(0), 1);
    EXPECT_EQ(service::clamp_reverse_pool_size(5), 5);
    EXPECT_EQ(service::clamp_reverse_pool_size(99), 16);
}

// -------------------------------------------------------------------- tls --

TEST(Tls, SelfSignedPairs) {
    std::string c1, k1, c2, k2;
    service::generate_self_signed("miaospeed", c1, k1);
    service::generate_self_signed("other", c2, k2);
    EXPECT_NE(c1.find("BEGIN CERTIFICATE"), std::string::npos);
    EXPECT_EQ(service::check_key_pair(c1, k1), "");
    EXPECT_NE(service::check_key_pair(c1, k2), "");
    service::TlsServerConfig cfg{c1, k1, ""};
    EXPECT_NE(service::make_server_tls(cfg), nullptr);
    cfg.client_ca_pem = c2;
    EXPECT_NE(service::make_server_tls(cfg), nullptr);
}

// -------------------------------------------------------------------- tar --

namespace {
std::string tar_entry(const std::string& name, const std::string& body, char type = '0') {
    std::string h(512, '\0');
    std::copy(name.begin(), name.end(), h.begin());
    char size[12];
    std::snprintf(size, sizeof size, "%011o", static_cast<unsigned>(body.size()));
    std::copy(size, size + 11, h.begin() + 124);
    h[156] = type;
    std::copy_n("ustar", 5, h.begin() + 257);
    std::string padded = body;
    padded.resize((body.size() + 511) / 512 * 512, '\0');
    return h + padded;
}
}  // namespace

TEST(Tar, ExtractsMatchingRegularFiles) {
    std::string tar = tar_entry("GeoLite2-ASN_20240101/", "", '5') +
                      tar_entry("GeoLite2-ASN_20240101/GeoLite2-ASN.mmdb", std::string(700, 'x')) +
                      tar_entry("GeoLite2-ASN_20240101/LICENSE.txt", "license") +
                      tar_entry("././@LongLink", "deep/dir/GeoLite2-City.mmdb", 'L') +
                      tar_entry("ignored", "city") + std::string(1024, '\0');
    auto files = core::tar_extract(tar, std::regex(R"(\.mmdb$)"));
    ASSERT_EQ(files.size(), 2u);
    EXPECT_EQ(files["GeoLite2-ASN.mmdb"], std::string(700, 'x'));
    EXPECT_EQ(files["GeoLite2-City.mmdb"], "city");
    EXPECT_THROW(core::tar_extract(tar.substr(0, 700), std::regex("mmdb")), std::runtime_error);
}
