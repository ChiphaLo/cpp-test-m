// Cryptographic building blocks shared by the proxy protocols.
//
// Everything is built on OpenSSL's EVP interfaces where OpenSSL has the
// primitive. Primitives missing from OpenSSL 3.0 (reduced-round ChaCha,
// XChaCha, Salsa20, RC4, AES-GCM-SIV, BLAKE3) are implemented here or come
// from the official BLAKE3 C library.
#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

namespace ms::proxy::crypto {

using Bytes = std::string;

Bytes random_bytes(std::size_t n);
std::uint64_t random_u64();

// ------------------------------------------------------------------ hashes
Bytes md5(std::string_view data);
Bytes sha1(std::string_view data);
Bytes sha224(std::string_view data);
Bytes sha256(std::string_view data);
Bytes sha512(std::string_view data);
Bytes blake2s256(std::string_view data);
Bytes hmac(const char* md, std::string_view key, std::string_view data);  // md: "MD5", "SHA1", "SHA256"...
Bytes hkdf(const char* md, std::string_view key, std::string_view salt, std::string_view info, std::size_t len);
// HKDF-Expand only (RFC 5869 section 2.3), for TLS 1.3 / QUIC key schedules.
Bytes hkdf_expand(const char* md, std::string_view prk, std::string_view info, std::size_t len);
Bytes hkdf_extract(const char* md, std::string_view salt, std::string_view ikm);
// BLAKE3 key derivation (blake3.DeriveKey) and keyed hash.
Bytes blake3_derive_key(std::string_view context, std::string_view material, std::size_t len);
Bytes blake3_hash(std::string_view data, std::size_t len = 32);
// Keyed BLAKE3 (blake3.New(len, key)); `key` must be 32 bytes.
Bytes blake3_keyed(std::string_view key, std::string_view data, std::size_t len = 32);
// BLAKE2b with a digest of 1 to 64 bytes (unkeyed).
Bytes blake2b(std::string_view data, std::size_t len, std::string_view key = {});
// Argon2id, RFC 9106 (golang.org/x/crypto/argon2.IDKey with secret and ad empty).
Bytes argon2id(std::string_view password, std::string_view salt, std::uint32_t time, std::uint32_t memory_kib,
               std::uint32_t lanes, std::size_t len, std::string_view secret = {}, std::string_view ad = {});
std::uint32_t crc32(std::string_view data);
std::uint32_t fnv1a32(std::string_view data);

std::string hex(std::string_view data);
bool unhex(std::string_view text, Bytes& out);

// EVP_BytesToKey(MD5) as used by Shadowsocks to turn a password into a key.
Bytes evp_bytes_to_key(std::string_view password, std::size_t key_len);

// ------------------------------------------------------------------- AEADs
// A keyed AEAD. Nonce sizes: GCM/CCM/ChaCha 12, XChaCha 24, GCM-SIV 12.
class Aead {
public:
    virtual ~Aead() = default;
    virtual std::size_t nonce_size() const = 0;
    virtual std::size_t overhead() const { return 16; }
    // Returns ciphertext || tag.
    virtual Bytes seal(std::string_view nonce, std::string_view plaintext, std::string_view aad = {}) const = 0;
    // Writes a complete, authenticated record of plaintext.size() + overhead()
    // bytes to a non-aliasing buffer.
    virtual void seal_to(char* out, std::string_view nonce, std::string_view plaintext) const {
        const Bytes record = seal(nonce, plaintext);
        record.copy(out, record.size());
    }
    // Returns false when authentication fails.
    virtual bool open(std::string_view nonce, std::string_view ciphertext, Bytes& plaintext,
                      std::string_view aad = {}) const = 0;
    // As open(), into a buffer of ciphertext.size() - overhead() bytes, which
    // is wiped when authentication fails.
    virtual bool open_to(char* out, std::string_view nonce, std::string_view ciphertext) const {
        Bytes plain;
        if (!open(nonce, ciphertext, plain)) return false;
        plain.copy(out, plain.size());
        return true;
    }
};
using AeadPtr = std::unique_ptr<Aead>;

// name: aes-128-gcm, aes-192-gcm, aes-256-gcm, aes-128-ccm, aes-192-ccm,
// aes-256-ccm, chacha20-poly1305, xchacha20-poly1305, chacha8-poly1305,
// xchacha8-poly1305, aes-128-gcm-siv, aes-256-gcm-siv. Returns null for an
// unknown name or a key of the wrong size.
AeadPtr make_aead(std::string_view name, std::string_view key);
// For one ordered TCP direction only. Never share across threads or sessions.
AeadPtr make_record_aead(std::string_view name, std::string_view key);
std::size_t aead_key_size(std::string_view name);  // 0 if unknown

// ---------------------------------------------------------- stream ciphers
// A keystream cipher; process() XORs (or CFB-transforms) in place.
class StreamCipher {
public:
    virtual ~StreamCipher() = default;
    virtual void process(char* data, std::size_t n) = 0;
};
using StreamCipherPtr = std::unique_ptr<StreamCipher>;

// name: aes-{128,192,256}-{ctr,cfb,ofb}, rc4, rc4-md5 (key = md5(key||iv)),
// chacha20 (8-byte nonce), chacha20-ietf (12-byte nonce), xchacha20
// (24-byte nonce), salsa20 (8-byte nonce), camellia-{128,192,256}-cfb,
// bf-cfb, cast5-cfb, des-cfb, idea-cfb, rc2-cfb, seed-cfb when the
// OpenSSL build has them. `encrypt` matters for CFB only.
StreamCipherPtr make_stream_cipher(std::string_view name, std::string_view key, std::string_view iv, bool encrypt);
// Key and IV sizes of a stream cipher; returns false when unknown.
bool stream_cipher_sizes(std::string_view name, std::size_t& key_len, std::size_t& iv_len);

// Raw ChaCha keystream block function, exposed for protocols that need
// HChaCha20 or custom counters.
void hchacha20(const unsigned char key[32], const unsigned char nonce[16], unsigned char out[32]);

// Single-block AES (ECB) helpers.
Bytes aes_ecb_encrypt(std::string_view key, std::string_view block16);
Bytes aes_ecb_decrypt(std::string_view key, std::string_view block16);
// AES-CFB/CTR/CBC over a whole buffer.
Bytes aes_cfb(bool encrypt, std::string_view key, std::string_view iv, std::string_view data);
Bytes aes_cbc(bool encrypt, std::string_view key, std::string_view iv, std::string_view data, bool padding);
Bytes aes_ctr(std::string_view key, std::string_view iv, std::string_view data);

// ----------------------------------------------------------- public keys
struct KeyPair {
    Bytes priv;  // 32 bytes
    Bytes pub;   // 32 bytes
};
KeyPair x25519_generate();
Bytes x25519_public(std::string_view priv);
// Returns an empty string on failure (e.g. low-order point).
Bytes x25519_shared(std::string_view priv, std::string_view peer_pub);
bool ed25519_verify(std::string_view pub, std::string_view msg, std::string_view sig);

}  // namespace ms::proxy::crypto
