// LZO1X decompression, for OpenVPN's comp-lzo data channel framing.
#pragma once

#include <cstddef>
#include <string>
#include <string_view>

namespace ms::proxy::lzo {

// Decompresses one LZO1X block. Returns false on malformed input or when
// the output would exceed `limit` bytes.
bool decompress1x(std::string_view in, std::string& out, std::size_t limit = 65536);

}  // namespace ms::proxy::lzo
