#include "proxy/hpke.hpp"

#include "proxy/base.hpp"

namespace ms::proxy::hpke {

namespace {

std::string i2osp2(unsigned v) {
    std::string o;
    o.push_back(static_cast<char>(v >> 8));
    o.push_back(static_cast<char>(v));
    return o;
}

const char* kdf_md(std::uint16_t kdf) {
    switch (kdf) {
        case kKdfSha256: return "SHA256";
        case kKdfSha384: return "SHA384";
        case kKdfSha512: return "SHA512";
        default: return nullptr;
    }
}

std::string labeled_extract(const char* md, const std::string& suite, std::string_view salt, std::string_view label,
                            std::string_view ikm) {
    std::string labeled = "HPKE-v1" + suite;
    labeled += label;
    labeled += ikm;
    return crypto::hkdf_extract(md, salt, labeled);
}

std::string labeled_expand(const char* md, const std::string& suite, std::string_view prk, std::string_view label,
                           std::string_view info, std::size_t len) {
    std::string labeled = i2osp2(static_cast<unsigned>(len)) + "HPKE-v1" + suite;
    labeled += label;
    labeled += info;
    return crypto::hkdf_expand(md, prk, labeled, len);
}

}  // namespace

bool kdf_supported(std::uint16_t kdf) { return kdf_md(kdf) != nullptr; }
bool aead_supported(std::uint16_t aead) { return aead >= kAeadAes128Gcm && aead <= kAeadChaCha20; }

std::string SenderContext::seal(std::string_view aad, std::string_view plaintext) {
    std::string nonce = base_nonce_;
    for (int i = 0; i < 8; ++i) nonce[nonce.size() - 1 - i] ^= static_cast<char>(seq_ >> (8 * i));
    ++seq_;
    return aead_->seal(nonce, plaintext, aad);
}

SenderContext setup_base_sender(std::uint16_t kdf, std::uint16_t aead, std::string_view recipient_pub,
                                std::string_view info, std::string& enc, std::string_view eph_priv) {
    const char* md = kdf_md(kdf);
    if (!md || !aead_supported(aead)) fail("hpke: unsupported cipher suite");
    if (recipient_pub.size() != 32) fail("hpke: bad X25519 public key");

    // DHKEM(X25519, HKDF-SHA256) Encap.
    crypto::KeyPair eph;
    if (eph_priv.empty()) {
        eph = crypto::x25519_generate();
    } else {
        eph.priv = std::string(eph_priv);
        eph.pub = crypto::x25519_public(eph_priv);
    }
    const std::string dh = crypto::x25519_shared(eph.priv, recipient_pub);
    if (dh.size() != 32) fail("hpke: bad X25519 public key");
    enc = eph.pub;
    const std::string kem_suite = "KEM" + i2osp2(kKemX25519);
    const std::string kem_context = enc + std::string(recipient_pub);
    const std::string eae_prk = labeled_extract("SHA256", kem_suite, {}, "eae_prk", dh);
    const std::string shared = labeled_expand("SHA256", kem_suite, eae_prk, "shared_secret", kem_context, 32);

    // KeySchedule, mode_base.
    const std::string suite = "HPKE" + i2osp2(kKemX25519) + i2osp2(kdf) + i2osp2(aead);
    const std::string psk_id_hash = labeled_extract(md, suite, {}, "psk_id_hash", {});
    const std::string info_hash = labeled_extract(md, suite, {}, "info_hash", info);
    const std::string context = std::string(1, '\0') + psk_id_hash + info_hash;
    const std::string secret = labeled_extract(md, suite, shared, "secret", {});
    const std::size_t nk = aead == kAeadAes128Gcm ? 16 : 32;
    SenderContext c;
    c.aead_ = crypto::make_aead(aead == kAeadAes128Gcm   ? "aes-128-gcm"
                                : aead == kAeadAes256Gcm ? "aes-256-gcm"
                                                         : "chacha20-poly1305",
                                labeled_expand(md, suite, secret, "key", context, nk));
    c.base_nonce_ = labeled_expand(md, suite, secret, "base_nonce", context, 12);
    return c;
}

}  // namespace ms::proxy::hpke
