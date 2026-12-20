#include "core/log.hpp"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <mutex>

namespace ms::log {

namespace {
std::atomic<Level> g_level{Level::Warn};
std::mutex g_mu;

const char* type_str(Level l) {
    switch (l) {
        case Level::Log: return "ALOG";
        case Level::Info: return "INFO";
        case Level::Warn: return "WARN";
        case Level::Error: return "ERRO";
        default: return "UDEF";
    }
}

std::string rfc3339_now() {
    const auto now = std::chrono::system_clock::now();
    const std::time_t t = std::chrono::system_clock::to_time_t(now);
    std::tm tm{};
    localtime_r(&t, &tm);
    char buf[64];
    std::strftime(buf, sizeof buf, "%Y-%m-%dT%H:%M:%S%z", &tm);
    std::string s(buf);
    if (s.size() > 5) s.insert(s.size() - 2, ":");  // +0800 -> +08:00
    if (s.ends_with("+00:00")) s.replace(s.size() - 6, 6, "Z");
    return s;
}
}  // namespace

void set_level(Level lvl) { g_level = lvl; }
Level level() { return g_level; }
bool enabled(Level lvl) { return lvl >= g_level.load(); }

void write(Level lvl, std::string_view msg) {
    if (!enabled(lvl)) return;
    std::lock_guard lk(g_mu);
    std::FILE* out = lvl <= Level::Warn ? stdout : stderr;
    std::fprintf(out, "%s | %s | %.*s\n", type_str(lvl), rfc3339_now().c_str(), static_cast<int>(msg.size()), msg.data());
    std::fflush(out);
}

}  // namespace ms::log
