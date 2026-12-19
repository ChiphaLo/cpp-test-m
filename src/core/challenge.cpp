#include "core/challenge.hpp"

#include <openssl/evp.h>

#include <memory>
#include <stdexcept>
#include <vector>

#ifndef MIAOSPEED_BUILD_TOKEN
#define MIAOSPEED_BUILD_TOKEN "MIAOKO4|580JxAo049R|GEnERAl|1X571R930|T0kEN"
#endif

namespace ms::core {

namespace {

using MdCtx = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;

MdCtx new_ctx() {
    MdCtx ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    if (!ctx || EVP_DigestInit_ex(ctx.get(), EVP_sha512(), nullptr) != 1) throw std::runtime_error("sha512 init failed");
    return ctx;
}

// hash.Hash.Sum(nil) without finalising the running state.
std::string peek_digest(EVP_MD_CTX* ctx) {
    MdCtx copy(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    if (!copy || EVP_MD_CTX_copy_ex(copy.get(), ctx) != 1) throw std::runtime_error("sha512 copy failed");
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int n = 0;
    EVP_DigestFinal_ex(copy.get(), out, &n);
    return std::string(reinterpret_cast<char*>(out), n);
}

std::string_view trim_space(std::string_view s) {
    auto ws = [](char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f'; };
    while (!s.empty() && ws(s.front())) s.remove_prefix(1);
    while (!s.empty() && ws(s.back())) s.remove_suffix(1);
    return s;
}

std::string b64(std::string_view in, const char* alphabet) {
    std::string out;
    out.reserve((in.size() + 2) / 3 * 4);
    std::size_t i = 0;
    for (; i + 3 <= in.size(); i += 3) {
        const unsigned v = (static_cast<unsigned char>(in[i]) << 16) | (static_cast<unsigned char>(in[i + 1]) << 8) |
                           static_cast<unsigned char>(in[i + 2]);
        out.push_back(alphabet[(v >> 18) & 63]);
        out.push_back(alphabet[(v >> 12) & 63]);
        out.push_back(alphabet[(v >> 6) & 63]);
        out.push_back(alphabet[v & 63]);
    }
    if (i < in.size()) {
        unsigned v = static_cast<unsigned char>(in[i]) << 16;
        if (i + 1 < in.size()) v |= static_cast<unsigned char>(in[i + 1]) << 8;
        out.push_back(alphabet[(v >> 18) & 63]);
        out.push_back(alphabet[(v >> 12) & 63]);
        out.push_back(i + 1 < in.size() ? alphabet[(v >> 6) & 63] : '=');
        out.push_back('=');
    }
    return out;
}

constexpr const char* kStd = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
constexpr const char* kUrl = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

}  // namespace

std::string_view build_token() { return MIAOSPEED_BUILD_TOKEN; }

std::string hash_miaospeed(std::string_view token, std::string_view build, std::string_view payload) {
    std::vector<std::string_view> tokens{token};
    std::string_view rest = trim_space(build);
    for (;;) {  // strings.Split keeps empty segments
        auto p = rest.find('|');
        tokens.push_back(rest.substr(0, p));
        if (p == std::string_view::npos) break;
        rest.remove_prefix(p + 1);
    }
    auto ctx = new_ctx();
    EVP_DigestUpdate(ctx.get(), payload.data(), payload.size());
    for (auto t : tokens) {
        if (t.empty()) t = "SOME_TOKEN";
        std::string chunk(t);
        chunk += peek_digest(ctx.get());
        EVP_DigestUpdate(ctx.get(), chunk.data(), chunk.size());
    }
    return base64_url(peek_digest(ctx.get()));
}

std::string sign_challenge(std::string_view token, std::string_view payload) {
    return hash_miaospeed(token, build_token(), payload);
}

std::optional<std::string> sign_request(std::string_view token, std::string_view build,
                                        const protocol::SlaveRequest& req) {
    try {
        return hash_miaospeed(token, build, protocol::signing_payload(req));
    } catch (const protocol::MalformedRequest&) {
        return std::nullopt;
    }
}

std::optional<std::string> sign_request(std::string_view token, const protocol::SlaveRequest& req) {
    return sign_request(token, build_token(), req);
}

bool verify_request(std::string_view token, const protocol::SlaveRequest& req) {
    auto s = sign_request(token, req);
    return s && *s == req.Challenge;
}

std::string base64_url(std::string_view bytes) { return b64(bytes, kUrl); }
std::string base64_std(std::string_view bytes) { return b64(bytes, kStd); }

std::string base64_std_decode(std::string_view text) {
    std::string out;
    unsigned acc = 0;
    int bits = 0;
    for (char c : text) {
        if (c == '=') break;
        int v;
        if (c >= 'A' && c <= 'Z') v = c - 'A';
        else if (c >= 'a' && c <= 'z') v = c - 'a' + 26;
        else if (c >= '0' && c <= '9') v = c - '0' + 52;
        else if (c == '+' || c == '-') v = 62;
        else if (c == '/' || c == '_') v = 63;
        else if (c == '\n' || c == '\r') continue;
        else throw std::invalid_argument("illegal base64 data");
        acc = (acc << 6) | static_cast<unsigned>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<char>((acc >> bits) & 0xFF));
        }
    }
    return out;
}

}  // namespace ms::core
