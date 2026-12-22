#include "core/task_stop.hpp"
#include "macros/macro.hpp"

#include <atomic>
#include <cstdlib>
#include <mutex>
#include <regex>
#include <semaphore>
#include <thread>

#include "core/log.hpp"
#include "engine/vm.hpp"
#include "resources/embedded.hpp"
#include "vendors/request.hpp"

namespace ms::macros {

MacroPtr find(const std::string& type) {
    if (type == kSpeed) return std::make_shared<SpeedMacro>();
    if (type == kPing) return std::make_shared<PingMacro>();
    if (type == kUDP) return std::make_shared<UdpMacro>();
    if (type == kGeo) return std::make_shared<GeoMacro>();
    if (type == kScript) return std::make_shared<ScriptMacro>();
    if (type == kSleep) return std::make_shared<SleepMacro>();
    if (type == kUploadSpeed) return std::make_shared<UploadSpeedMacro>();
    if (type == kHijack) return std::make_shared<HijackMacro>();
    return std::make_shared<InvalidMacro>();
}

// ----------------------------------------------------------------- sleep

namespace {
std::chrono::milliseconds g_sleep{10000};

// Go's time.Duration.String() for whole seconds / milliseconds.
std::string go_duration(std::chrono::milliseconds d) {
    auto ms = d.count();
    if (ms % 1000 == 0) return std::to_string(ms / 1000) + "s";
    if (ms < 1000) return std::to_string(ms) + "ms";
    std::string frac = std::to_string(ms % 1000);
    frac = std::string(3 - frac.size(), '0') + frac;
    while (!frac.empty() && frac.back() == '0') frac.pop_back();
    return std::to_string(ms / 1000) + "." + frac + "s";
}
}  // namespace

void set_sleep_duration_for_tests(std::chrono::milliseconds d) { g_sleep = d; }

void SleepMacro::run(const vendors::VendorPtr&, const protocol::SlaveRequest&) {
    core::task_sleep(g_sleep);
    Value = "slept for " + go_duration(g_sleep) + " seconds";
}

// ---------------------------------------------------------------- hijack

namespace hijack {
std::string extract_ip_address(const std::string& body) {
    static const std::regex re(R"(IP address:\s*([0-9a-fA-F\.:]+)<br>)");
    std::smatch m;
    if (std::regex_search(body, m, re) && m.size() > 1) return m[1].str();
    return "";
}
}  // namespace hijack

void HijackMacro::run(const vendors::VendorPtr& proxy, const protocol::SlaveRequest&) {
    auto fetch = [&](const char* sni) -> std::string {
        net::HttpRequest req;
        req.url = "https://ipv4.google.com/sorry/index";
        req.sni = sni;
        auto resp = vendors::request_with_retry(proxy, 3, 7000, req);
        return resp ? resp->body : std::string();
    };
    SpeedIP = hijack::extract_ip_address(fetch("dl.google.com"));
    RealIP = hijack::extract_ip_address(fetch("ipv4.google.com"));
}

// ---------------------------------------------------------------- script

namespace script {
namespace {
void read_result(const engine::Value& ret, ScriptResult& s) {
    if (auto text = ret.as_string()) {
        s.Text = *text;
    } else if (ret.is_plain_object()) {
        if (auto v = ret.get("text").as_string()) s.Text = *v;
        if (auto v = ret.get("color").as_string()) s.Color = *v;
        if (auto v = ret.get("background").as_string()) s.Background = *v;
    }
}
std::int64_t now_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
        .count();
}
}  // namespace

ScriptResult exec_script(const vendors::VendorPtr& p, const protocol::Script& script) {
    ScriptResult s;
    engine::Vm vm(p, net::Network::Tcp);
    auto start = now_ms();
    vm.set_timeout(std::chrono::milliseconds(static_cast<std::int64_t>(std::min<std::uint64_t>(script.TimeoutMillis ? script.TimeoutMillis : 30000, INT64_MAX))));
    vm.run(std::string(resources::predefined_js) + script.Content);
    auto ret = vm.call("handler");
    s.TimeElapsed = now_ms() - start;
    if (!engine::throw_exec_task_err("MediaTest", ret.error)) read_result(ret.value, s);
    return s;
}

ScriptResult format_extra_matrix(const std::string& script, const std::string& matrix_json) {
    ScriptResult s;
    if (script.empty()) return s;
    engine::Vm vm;
    vm.set_timeout(std::chrono::seconds(5));
    vm.run(std::string(resources::predefined_js) + script);
    auto ret = vm.call("matrice_formatter", {engine::Arg::json(matrix_json)});
    if (!ret.ok()) ret = vm.call("matrix_extract", {engine::Arg::json(matrix_json)});
    if (!engine::throw_exec_task_err("Extra Matrice Format", ret.error)) read_result(ret.value, s);
    return s;
}
}  // namespace script

namespace {
std::counting_semaphore<64>& script_control() {
    static std::counting_semaphore<64> sem([] {
        const char* env = std::getenv("MIAOKO_SCRIPT_CONCURRENCY");
        long long v = env ? std::atoll(env) : 0;
        return static_cast<std::ptrdiff_t>((v < 1 || v > 64) ? 32 : v);
    }());
    return sem;
}
}  // namespace

void ScriptMacro::run(const vendors::VendorPtr& proxy, const protocol::SlaveRequest& r) {
    std::vector<const protocol::Script*> scripts;
    if (r.Configs.Scripts)
        for (const auto& s : *r.Configs.Scripts)
            if (s.Type == "media") scripts.push_back(&s);
    std::mutex mu;
    if (scripts.empty()) return;
    // Acquire capacity before spawning. One permit runs one worker which
    // drains the shared index; no thread per script waiting on a semaphore.
    auto& sem = script_control();
    for (;;) {
        if (core::cancelled()) return;
        if (sem.try_acquire_for(std::chrono::milliseconds(20))) break;
    }
    std::atomic<std::size_t> next{0};
    auto drain = [&, token = core::task_token] {
        struct Permit {
            ~Permit() { script_control().release(); }
        } permit;
        core::TaskScope scope(token);
        while (!core::cancelled()) {
            auto index = next.fetch_add(1);
            if (index >= scripts.size()) break;
            const auto* s = scripts[index];
            ScriptResult res;
            try {
                res = script::exec_script(proxy, *s);
            } catch (const std::exception& e) {
                log::error("Script | {}: {}", s->ID, e.what());
            }
            if (core::cancelled()) break;
            std::lock_guard lk(mu);
            Store[s->ID] = std::move(res);
        }
    };
    std::vector<std::jthread> workers;
    for (std::size_t i = 1; i < scripts.size() && i < 64 && !core::cancelled(); ++i) {
        if (!sem.try_acquire()) break;
        try {
            workers.emplace_back(drain);
        } catch (...) {
            sem.release();
            break;  // already-acquired workers and caller can drain the rest
        }
    }
    drain();
}

}  // namespace ms::macros
