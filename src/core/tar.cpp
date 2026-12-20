#include "core/tar.hpp"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <stdexcept>
#include <utility>

namespace ms::core {

std::map<std::string, std::string> tar_extract(const std::string& tar, const std::regex& filter) {
    std::map<std::string, std::string> out;
    std::size_t pos = 0;
    std::string long_name;
    bool trailer = false;
    while (pos + 512 <= tar.size()) {
        const char* h = tar.data() + pos;
        if (std::all_of(h, h + 512, [](char c) { return c == 0; })) {
            trailer = true;
            break;
        }
        std::string name(h, strnlen(h, 100));
        if (std::string(h + 257, 5) == "ustar") {
            std::string prefix(h + 345, strnlen(h + 345, 155));
            if (!prefix.empty()) name = prefix + "/" + name;
        }
        const std::size_t size = std::strtoull(std::string(h + 124, strnlen(h + 124, 12)).c_str(), nullptr, 8);
        const char type = h[156];
        pos += 512;
        if (size > tar.size() - pos) throw std::runtime_error("unexpected EOF");
        std::string body = tar.substr(pos, size);
        pos += std::min(tar.size() - pos, (size + 511) / 512 * 512);
        if (type == 'L') {  // GNU long name for the next entry
            long_name = std::string(body.c_str());
            continue;
        }
        if (type == 'x' || type == 'g') continue;  // pax extended headers
        if (!long_name.empty()) name = std::exchange(long_name, {});
        if ((type == '0' || type == '\0') && std::regex_search(name, filter))
            out[std::filesystem::path(name).filename().string()] = std::move(body);
    }
    if (!trailer && pos < tar.size()) throw std::runtime_error("unexpected EOF");  // a cut header
    return out;
}

}  // namespace ms::core
