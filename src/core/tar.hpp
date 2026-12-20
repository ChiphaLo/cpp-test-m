// Minimal reader for (ustar / GNU) tar archives, used by the maxmind updater
// (cli_misc.go extracts the *.mmdb files of the downloaded tar.gz).
#pragma once

#include <map>
#include <regex>
#include <string>

namespace ms::core {

// Regular files whose full name matches `filter`, keyed by base name.
// Throws std::runtime_error on a truncated archive.
std::map<std::string, std::string> tar_extract(const std::string& tar, const std::regex& filter);

}  // namespace ms::core
