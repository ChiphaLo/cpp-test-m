// HPKE (RFC 9180), base mode, sender side only: what an Encrypted Client
// Hello needs. The KEM is DHKEM(X25519, HKDF-SHA256); the KDF is
// HKDF-SHA256/384/512 and the AEAD AES-128-GCM, AES-256-GCM or
// ChaCha20-Poly1305. OpenSSL 3.0 has no HPKE, so it is built here from the
// HKDF, X25519 and AEAD primitives in proxy/crypto.hpp.
#pragma once

#include <cstdint>
#include <string>
#include <string_view>

#include "proxy/crypto.hpp"

namespace ms::proxy::hpke {

constexpr std::uint16_t kKemX25519 = 0x0020;
constexpr std::uint16_t kKdfSha256 = 0x0001, kKdfSha384 = 0x0002, kKdfSha512 = 0x0003;
constexpr std::uint16_t kAeadAes128Gcm = 0x0001, kAeadAes256Gcm = 0x0002, kAeadChaCha20 = 0x0003;

bool kdf_supported(std::uint16_t kdf);
bool aead_supported(std::uint16_t aead);

class SenderContext {
public:
    // Seals with the next sequence number.
    std::string seal(std::string_view aad, std::string_view plaintext);

private:
    friend SenderContext setup_base_sender(std::uint16_t, std::uint16_t, std::string_view, std::string_view,
                                           std::string&, std::string_view);
    crypto::AeadPtr aead_;
    std::string base_nonce_;
    std::uint64_t seq_ = 0;
};

// SetupBaseS(pkR, info). Writes the encapsulated key to `enc`. Throws on an
// unsupported suite or a bad recipient key. `eph_priv` fixes the ephemeral
// key (for test vectors); empty draws a fresh one.
SenderContext setup_base_sender(std::uint16_t kdf, std::uint16_t aead, std::string_view recipient_pub,
                                std::string_view info, std::string& enc, std::string_view eph_priv = {});

}  // namespace ms::proxy::hpke
