// Logger mirroring utils/logger.go: "TYPE | RFC3339 time | message".
#pragma once

#include <format>
#include <string>
#include <string_view>

namespace ms::log {

enum class Level { Debug = 0, Log = 1, Info = 2, Warn = 3, Error = 4 };

void set_level(Level lvl);
Level level();
bool enabled(Level lvl);
void write(Level lvl, std::string_view msg);

template <class... A>
void debug(std::format_string<A...> f, A&&... a) {
    if (enabled(Level::Debug)) write(Level::Debug, std::format(f, std::forward<A>(a)...));
}
template <class... A>
void info(std::format_string<A...> f, A&&... a) {
    if (enabled(Level::Info)) write(Level::Info, std::format(f, std::forward<A>(a)...));
}
template <class... A>
void logf(std::format_string<A...> f, A&&... a) {
    if (enabled(Level::Log)) write(Level::Log, std::format(f, std::forward<A>(a)...));
}
template <class... A>
void warn(std::format_string<A...> f, A&&... a) {
    if (enabled(Level::Warn)) write(Level::Warn, std::format(f, std::forward<A>(a)...));
}
template <class... A>
void error(std::format_string<A...> f, A&&... a) {
    if (enabled(Level::Error)) write(Level::Error, std::format(f, std::forward<A>(a)...));
}

}  // namespace ms::log
