// SSH key handling for the native SSH outbound: the wire encoding of SSH
// messages, host key verification, and client keys (OpenSSH and PEM
// formats, including passphrase-protected ones via bcrypt_pbkdf).
#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace ms::proxy::ssh {

using Bytes = std::string;

// ------------------------------------------------------------- wire format
// Reads SSH wire types (RFC 4251 section 5). Any short read clears ok and
// returns empty values, so a caller checks ok once at the end.
struct Reader {
    std::string_view d;
    std::size_t off = 0;
    bool ok = true;

    explicit Reader(std::string_view data) : d(data) {}
    std::uint8_t u8();
    std::uint32_t u32();
    bool boolean() { return u8() != 0; }
    std::string_view str();
    std::string_view bytes(std::size_t n);
    // An mpint as an unsigned big-endian magnitude (negative values fail).
    Bytes mpint();
    std::vector<std::string> name_list();
    bool done() const { return ok && off == d.size(); }
};

void put_u8(Bytes& b, std::uint8_t v);
void put_u32(Bytes& b, std::uint32_t v);
void put_bool(Bytes& b, bool v);
void put_str(Bytes& b, std::string_view s);
// Encodes an unsigned big-endian magnitude as an mpint.
void put_mpint(Bytes& b, std::string_view magnitude);
void put_name_list(Bytes& b, const std::vector<std::string>& names);

// ------------------------------------------------------------- public keys
// Parses one authorized_keys line ("type base64 [comment]") into the key's
// wire blob. Returns false when it is not a well-formed key.
bool parse_authorized_key(std::string_view line, Bytes& blob);
// The key type named inside a public key blob ("ssh-ed25519", "ssh-rsa"...).
std::string blob_type(std::string_view blob);

// Verifies an SSH signature blob (string alg, string sig) over `data` with
// the public key blob `key`; `alg` is the negotiated host key algorithm,
// which the signature must use.
bool verify(std::string_view key, std::string_view alg, std::string_view data, std::string_view sig);

// Host key algorithms whose signatures verify() checks.
const std::vector<std::string>& host_key_algorithms();
// Signature algorithms usable with a key of this blob type, best first.
std::vector<std::string> algorithms_for(std::string_view type);

// ------------------------------------------------------------- client keys
class PrivateKey {
public:
    virtual ~PrivateKey() = default;
    virtual std::string type() const = 0;  // "ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256"...
    virtual Bytes public_blob() const = 0;
    // Returns a signature blob (string alg, string sig); alg must be one of
    // algorithms_for(type()).
    virtual Bytes sign(std::string_view alg, std::string_view data) const = 0;
};
using PrivateKeyPtr = std::shared_ptr<const PrivateKey>;

// Parses a private key: OpenSSH ("BEGIN OPENSSH PRIVATE KEY", optionally
// encrypted with bcrypt_pbkdf) or PEM (PKCS#1, PKCS#8, SEC1, legacy PEM
// encryption). Ed25519, RSA and ECDSA P-256/384/521 keys are supported.
// Returns null and sets err on failure; a passphrase-protected key without
// a passphrase yields mihomo's "passphrase protected" error.
PrivateKeyPtr parse_private_key(std::string_view text, std::string_view passphrase, std::string& err);

// bcrypt_pbkdf as used by OpenSSH for its key format (OpenBSD's
// lib/libutil/bcrypt_pbkdf.c).
Bytes bcrypt_pbkdf(std::string_view pass, std::string_view salt, unsigned rounds, std::size_t len);

}  // namespace ms::proxy::ssh
