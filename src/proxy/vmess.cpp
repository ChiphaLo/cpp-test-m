// VMess AEAD (alterId 0), following metacubex/sing-vmess v0.2.5.
#include "proxy/v2ray.hpp"

#include <openssl/evp.h>

#include <algorithm>
#include <cstring>
#include <ctime>
#include <initializer_list>
#include <memory>
#include <string_view>
#include <utility>

#include "proxy/crypto.hpp"

namespace ms::proxy {
namespace {

constexpr char kChunkStream = 1;
constexpr char kChunkMasking = 4;
constexpr char kGlobalPadding = 8;
enum class Security : unsigned char { Aes = 3, ChaCha = 4, None = 5 };

Security security_for(const std::string& cipher) {
    if (cipher == "aes-128-gcm") return Security::Aes;
    if (cipher == "chacha20-poly1305") return Security::ChaCha;
    if (cipher == "none") return Security::None;
    fail("vmess: unsupported cipher");
}

// Each path component defines an HMAC whose hash function is itself the
// preceding HMAC. All path components are fixed labels or short nonces.
std::string kdf(std::string_view key, std::initializer_list<std::string_view> path) {
    auto hash = [&](auto& self, std::size_t depth, std::string_view data) -> std::string {
        if (!depth) {
            auto digest = crypto::hmac("SHA256", "VMess AEAD KDF", data);
            if (digest.size() != 32) fail("vmess: HMAC-SHA256 failed");
            return digest;
        }
        const auto salt = path.begin()[depth - 1];
        std::string inner(64, '\x36'), outer(64, '\x5c');
        if (salt.size() > inner.size()) fail("vmess: invalid KDF component");
        for (std::size_t i = 0; i < salt.size(); ++i) {
            inner[i] ^= salt[i];
            outer[i] ^= salt[i];
        }
        inner += data;
        outer += self(self, depth - 1, inner);
        return self(self, depth - 1, outer);
    };
    return hash(hash, path.size(), key);
}

struct Secrets {
    std::string key, iv;

    Secrets response() const {
        return {crypto::sha256(key).substr(0, 16), crypto::sha256(iv).substr(0, 16)};
    }
};

std::string request_header(const std::string& uuid, const std::string& address, Security security, V2Command command,
                           const Secrets& request, char marker, bool global_padding) {
    const auto key = crypto::md5(uuid + "c48619fe-8f02-49e0-b9e9-edf763e17e21");
    std::string auth;
    put_be64(auth, static_cast<std::uint64_t>(std::time(nullptr)));
    auth += crypto::random_bytes(4);
    put_be32(auth, crypto::crc32(auth));
    auth = crypto::aes_ecb_encrypt(kdf(key, {"AES Auth ID Encryption"}).substr(0, 16), auth);

    const auto padding = crypto::random_bytes(crypto::random_u64() % 16);
    std::string header = '\x01' + request.iv + request.key + marker;
    // With cipher none only the traditional UDP command has a VMess
    // length field. Mux carries its own framing, just like TCP payloads.
    header += security == Security::None ? (command == V2Command::Udp ? kChunkStream : 0)
                                         : (kChunkStream | kChunkMasking | (global_padding ? kGlobalPadding : 0));
    header += static_cast<char>((padding.size() << 4) | static_cast<unsigned char>(security));
    header += '\0';  // reserved
    header += static_cast<char>(command);
    if (command != V2Command::Mux) header += address;
    header += padding;
    put_be32(header, crypto::fnv1a32(header));

    const auto nonce = crypto::random_bytes(8);
    auto seal = [&](std::string_view key_label, std::string_view iv_label, const std::string& plain) {
        auto aead = crypto::make_aead("aes-128-gcm", kdf(key, {key_label, auth, nonce}).substr(0, 16));
        return aead->seal(kdf(key, {iv_label, auth, nonce}).substr(0, 12), plain, auth);
    };
    std::string length;
    put_be16(length, static_cast<std::uint16_t>(header.size()));
    return auth + seal("VMess Header AEAD Key_Length", "VMess Header AEAD Nonce_Length", length) + nonce +
           seal("VMess Header AEAD Key", "VMess Header AEAD Nonce", header);
}

void read_response(net::Stream& s, const Secrets& response, char marker, std::string_view length_record, Deadline dl) {
    auto open = [&](std::string_view key_label, std::string_view iv_label, std::string_view wire) {
        auto aead = crypto::make_aead("aes-128-gcm", kdf(response.key, {key_label}).substr(0, 16));
        std::string plain;
        if (!aead->open(kdf(response.iv, {iv_label}).substr(0, 12), wire, plain))
            fail("vmess: response authentication failed");
        return plain;
    };
    const auto length = open("AEAD Resp Header Len Key", "AEAD Resp Header Len IV", length_record);
    const auto n = be16(length.data());
    if (n < 4 || n > 4 + 255) fail("vmess: invalid response header length");
    std::string wire(n + 16, '\0');
    s.read_exact(wire.data(), wire.size(), dl);
    const auto header = open("AEAD Resp Header Key", "AEAD Resp Header IV", wire);
    if (header[0] != marker || static_cast<unsigned char>(header[3]) != n - 4)
        fail("vmess: invalid response header");
}

// One independent chunk sequence per direction. The low 16 bits of the
// counter occupy the first two bytes of each AEAD nonce.
class Chunks {
public:
    Chunks(Security security, const Secrets& secrets, bool global_padding)
        : iv_(secrets.iv), global_padding_(global_padding && security != Security::None) {
        if (security == Security::Aes) {
            aead_ = crypto::make_aead("aes-128-gcm", secrets.key);
        } else if (security == Security::ChaCha) {
            auto part = crypto::md5(secrets.key);
            aead_ = crypto::make_aead("chacha20-poly1305", part + crypto::md5(part));
        }
    }

    std::string encode(std::string_view plain) {
        std::string out;
        if (!aead_) {
            put_be16(out, static_cast<std::uint16_t>(plain.size()));
            out += plain;
        } else {
            const auto padding = padding_size();
            put_be16(out, static_cast<std::uint16_t>(plain.size() + aead_->overhead() + padding) ^ mask_word());
            out += aead_->seal(next_nonce(), plain);
            if (padding) out += crypto::random_bytes(padding);
        }
        return out;
    }

    std::string read(net::Stream& s, std::uint16_t length, Deadline dl) {
        const auto padding = padding_size();
        const std::size_t n = aead_ ? (length ^ mask_word()) : length;
        if (aead_ && n < padding + aead_->overhead()) fail("vmess: short encrypted chunk");
        std::string wire(n - padding, '\0');
        s.read_exact(wire.data(), wire.size(), dl);
        if (!aead_) return wire;
        char discard[63];
        if (padding) s.read_exact(discard, padding, dl);
        // open() may fill its output before tag verification. Never use the
        // caller's read buffer or the stream's plaintext cache as its output.
        std::string plain;
        if (!aead_->open(next_nonce(), wire, plain)) fail("vmess: chunk authentication failed");
        return plain;
    }

private:
    std::size_t padding_size() { return global_padding_ ? mask_word() % 64 : 0; }

    // When global padding is on, each frame draws the padding length and
    // the mask (in that order) from the same SHAKE128 stream.
    std::uint16_t mask_word() {
        if (counter_ > 0xffff) fail("vmess: chunk nonce exhausted");
        const auto offset = mask_offset_;
        if (offset == masks_.size()) {
            // OpenSSL 3.0 only supports a single XOF squeeze. Grow the
            // SHAKE128 prefix geometrically, bounded by the nonce space.
            std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
            std::string prefix(masks_.empty() ? 256 : masks_.size() * 2, '\0');
            if (!ctx || EVP_DigestInit_ex(ctx.get(), EVP_shake128(), nullptr) != 1 ||
                EVP_DigestUpdate(ctx.get(), iv_.data(), iv_.size()) != 1 ||
                EVP_DigestFinalXOF(ctx.get(), reinterpret_cast<unsigned char*>(prefix.data()), prefix.size()) != 1)
                fail("vmess: SHAKE128 failed");
            masks_ = std::move(prefix);
        }
        mask_offset_ += 2;
        return be16(masks_.data() + offset);
    }

    std::string next_nonce() {
        std::string nonce;
        put_be16(nonce, static_cast<std::uint16_t>(counter_++));
        nonce.append(iv_, 2, 10);
        return nonce;
    }

    crypto::AeadPtr aead_;
    std::string iv_, masks_;
    std::uint32_t counter_ = 0;
    std::size_t mask_offset_ = 0;
    bool global_padding_;
};

class VmessStream final : public EarlyStream {
public:
    bool cooperative_reads() const override { return inner_->cooperative_reads(); }
    VmessStream(StreamPtr inner, const std::string& uuid, Security security, const std::string& address,
                V2Command command, Deadline dl, const Secrets& request, bool global_padding)
        : EarlyStream(std::move(inner)), udp_(command == V2Command::Udp), raw_(!udp_ && security == Security::None),
          first_tcp_chunk_(command == V2Command::Tcp), response_(request.response()), marker_(crypto::random_bytes(1)[0]),
          tx_(security, request, global_padding), rx_(security, response_, global_padding) {
        inner_->write_all(request_header(uuid, address, security, command, request, marker_, global_padding), dl);
    }

    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        if (raw_) return inner_->write_all(buf, n, dl);
        if (udp_) check_vmess_packet_size(n);
        const auto* p = static_cast<const char*>(buf);
        while (n) {
            // mihomo reads up to 4 KiB before handing the TCP stream to
            // the relay. A larger first decrypted chunk can leave a tail
            // in sing-vmess's ChunkReader when the relay switches readers.
            const auto k = std::min(n, first_tcp_chunk_ ? 4096u : kVmessWriteChunk);
            inner_->write_all(tx_.encode({p, k}), dl);
            first_tcp_chunk_ = false;
            p += k;
            n -= k;
        }
    }

    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        if (!n || phase_ == Phase::Eof) return 0;
        if (phase_ == Phase::Failed) fail("vmess: invalid receive state");
        if (phase_ == Phase::Header) {
            // Keep the connection retryable if no response bytes have arrived.
            char length_record[2 + 16];
            const auto got = inner_->read_some(length_record, sizeof length_record, dl);
            if (!got) throw NetError(NetError::Kind::Closed, "vmess: missing response");
            phase_ = Phase::Failed;
            inner_->read_exact(length_record + got, sizeof length_record - got, dl);
            read_response(*inner_, response_, marker_, {length_record, sizeof length_record}, dl);
            phase_ = Phase::Body;
        }
        if (raw_) return inner_->read_some(buf, n, dl);
        if (pos_ == plain_.size()) {
            char length[2];
            const auto got = inner_->read_some(length, sizeof length, dl);
            if (!got) {
                phase_ = Phase::Eof;
                return 0;
            }
            // A timeout between packets can be retried. Once the frame has
            // started, only successful authentication permits another read.
            phase_ = Phase::Failed;
            try {
                inner_->read_exact(length + got, sizeof length - got, dl);
                plain_ = rx_.read(*inner_, be16(length), dl);
            } catch (const NetError& e) {
                // read_all() treats Closed after earlier data as a clean EOF.
                if (e.kind() == NetError::Kind::Closed) fail("vmess: truncated chunk");
                throw;
            }
            pos_ = 0;
            if (plain_.empty()) {
                phase_ = Phase::Eof;
                return 0;
            }
            phase_ = Phase::Body;
        }
        const auto k = std::min(n, plain_.size() - pos_);
        std::memcpy(buf, plain_.data() + pos_, k);
        pos_ = udp_ ? plain_.size() : pos_ + k;
        return k;
    }

private:
    enum class Phase { Header, Body, Eof, Failed };
    Phase phase_ = Phase::Header;
    bool udp_, raw_, first_tcp_chunk_;
    Secrets response_;
    char marker_;
    Chunks tx_, rx_;
    std::string plain_;
    std::size_t pos_ = 0;
};

}  // namespace

StreamPtr vmess_stream(StreamPtr inner, const std::string& uuid, const std::string& cipher,
                       const std::string& address, V2Command command, Deadline dl, bool global_padding) {
    return std::make_unique<VmessStream>(std::move(inner), uuid, security_for(cipher), address, command, dl,
                                         Secrets{crypto::random_bytes(16), crypto::random_bytes(16)}, global_padding);
}

}  // namespace ms::proxy
