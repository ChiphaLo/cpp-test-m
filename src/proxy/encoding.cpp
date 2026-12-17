#include "proxy/encoding.hpp"

namespace ms::proxy {

std::string base64_decode_any(std::string_view t) {
    auto val = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+' || c == '-') return 62;
        if (c == '/' || c == '_') return 63;
        return -1;
    };
    std::string out;
    unsigned buf = 0;
    int bits = 0;
    for (char c : t) {
        if (c == '=' || c == '\n' || c == '\r' || c == ' ') continue;
        int v = val(c);
        if (v < 0) return {};
        buf = (buf << 6) | static_cast<unsigned>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<char>((buf >> bits) & 0xFF));
        }
    }
    return out;
}

std::string base64_encode(std::string_view d, bool url, bool pad) {
    const char* tbl = url ? "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
                          : "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    std::size_t i = 0;
    for (; i + 3 <= d.size(); i += 3) {
        unsigned v = (static_cast<unsigned char>(d[i]) << 16) | (static_cast<unsigned char>(d[i + 1]) << 8) |
                     static_cast<unsigned char>(d[i + 2]);
        out.push_back(tbl[v >> 18]);
        out.push_back(tbl[(v >> 12) & 63]);
        out.push_back(tbl[(v >> 6) & 63]);
        out.push_back(tbl[v & 63]);
    }
    if (i < d.size()) {
        unsigned v = static_cast<unsigned char>(d[i]) << 16;
        if (i + 1 < d.size()) v |= static_cast<unsigned char>(d[i + 1]) << 8;
        out.push_back(tbl[v >> 18]);
        out.push_back(tbl[(v >> 12) & 63]);
        if (i + 1 < d.size()) out.push_back(tbl[(v >> 6) & 63]);
        else if (pad) out.push_back('=');
        if (pad) out.push_back('=');
    }
    return out;
}

void put_uvarint(std::string& out, std::uint64_t v) {
    while (v >= 0x80) {
        out.push_back(static_cast<char>((v & 0x7F) | 0x80));
        v >>= 7;
    }
    out.push_back(static_cast<char>(v));
}

bool get_uvarint(std::string_view in, std::size_t& off, std::uint64_t& v) {
    v = 0;
    for (int shift = 0; shift < 64 && off < in.size(); shift += 7) {
        unsigned char b = static_cast<unsigned char>(in[off++]);
        v |= std::uint64_t(b & 0x7F) << shift;
        if (!(b & 0x80)) return true;
    }
    return false;
}

std::size_t quic_varint_len(std::uint64_t v) {
    if (v < 64) return 1;
    if (v < 16384) return 2;
    if (v < 1073741824) return 4;
    return 8;
}

void put_quic_varint(std::string& out, std::uint64_t v) {
    const std::size_t n = quic_varint_len(v);
    const unsigned prefix = n == 1 ? 0 : n == 2 ? 0x40 : n == 4 ? 0x80 : 0xC0;
    for (std::size_t i = 0; i < n; ++i) {
        unsigned char b = static_cast<unsigned char>(v >> (8 * (n - 1 - i)));
        if (i == 0) b = static_cast<unsigned char>(b | prefix);
        out.push_back(static_cast<char>(b));
    }
}

bool get_quic_varint(std::string_view in, std::size_t& off, std::uint64_t& v) {
    if (off >= in.size()) return false;
    const unsigned char first = static_cast<unsigned char>(in[off]);
    const std::size_t n = std::size_t(1) << (first >> 6);
    if (off + n > in.size()) return false;
    v = first & 0x3F;
    for (std::size_t i = 1; i < n; ++i) v = (v << 8) | static_cast<unsigned char>(in[off + i]);
    off += n;
    return true;
}

}  // namespace ms::proxy
