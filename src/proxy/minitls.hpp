// A small TLS 1.3 client written for the protocols that need control over
// the handshake that OpenSSL does not give: REALITY (the session ID carries
// an authenticator computed from the ClientHello and the X25519 key share),
// and ShadowTLS v3 (HMAC-tagged session ID and records). Ordinary TLS
// goes through OpenSSL (net/tls.hpp). Both support Vision's direct mode.
//
// Supported: TLS 1.3 (TLS 1.2 on request, see MiniTlsOptions::tls12); X25519 key exchange; AES-128-GCM, AES-256-GCM
// and ChaCha20-Poly1305; certificate chain and CertificateVerify checks
// through OpenSSL; KeyUpdate. Not supported: HelloRetryRequest, PSK, 0-RTT,
// client certificates.
//
// It also sends an Encrypted Client Hello (RFC 9849) when given an
// ECHConfigList, which OpenSSL 3.5 cannot do, and authenticates with JLS.
#pragma once

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "net/tls.hpp"

namespace ms::proxy {

struct MiniTlsOptions {
    std::string sni;
    std::vector<std::string> alpn;
    bool verify = true;
    std::string pin_sha256;  // hex
    // Called with the encoded ClientHello (handshake message, session ID
    // zeroed), its random and the X25519 private key; returns the 32-byte
    // session ID to put in the hello. Default: random bytes.
    std::function<std::string(const std::string& hello, const std::string& random, const std::string& x25519_priv,
                              const std::string& x25519_pub)>
        session_id;
    // Replaces PKI chain verification and throws on rejection. TLS 1.3
    // CertificateVerify is mandatory even with a custom trust anchor.
    std::function<void(const std::vector<std::string>& chain)> verify_chain;
    // Mimic a browser's ClientHello layout (GREASE, extension order).
    bool browser_like = true;
    // A raw ECHConfigList. When set, `sni` goes in the encrypted inner
    // hello and the handshake fails unless the server accepts it.
    std::string ech_config_list;
    // JLS (ShadowQUIC's TLS authentication, also mihomo's "jls" plugin):
    // the ClientHello random is an AES-GCM tag over a random seed keyed by
    // the password, and the server proves the same in its random. Once the
    // server is authenticated its (camouflage) certificate is not checked;
    // otherwise the handshake fails with "tls: jls authentication failed".
    bool jls = false;
    std::string jls_username, jls_password;
    // Restls: given the server random, the mask the server XORs into the
    // body of its first encrypted record. When unmasking fails the record
    // is opened as it is and first_record_unmasked() stays false.
    std::function<std::string(const std::string& server_random)> first_record_mask;
    // Also complete a TLS 1.2 handshake when the server picks it (ECDHE
    // with AES-GCM or ChaCha20-Poly1305). Like Go's crypto/tls, the AES-GCM
    // explicit nonce is the record sequence number, starting at zero, which
    // TLSMirror's explicit-nonce carriers depend on (OpenSSL's is random).
    bool tls12 = false;
};

// JLS fake random over `auth_data` (the hello message with its random
// zeroed); `seed16` is the random seed. Exposed for tests.
std::string jls_fake_random(const std::string& username, const std::string& password, const std::string& seed16,
                            const std::string& auth_data);
bool jls_check_random(const std::string& username, const std::string& password, const std::string& random,
                      const std::string& auth_data);

// The ECHConfig the client uses from a list: the first version 0xfe0d
// config with an X25519 KEM, a supported HPKE suite and no mandatory
// extensions. Throws on a malformed list; empty when nothing fits.
struct EchConfigChoice {
    std::string config;  // the whole ECHConfig, version and length included
    std::uint8_t config_id = 0;
    std::uint16_t kdf = 0, aead = 0;
    std::string public_key, public_name;
    std::uint8_t max_name_length = 0;
};
std::optional<EchConfigChoice> pick_ech_config(const std::string& list);

class MiniTlsConn : public net::TlsConn {
public:
    // ShadowTLS-style access to the record layer: the shared secrets.
    virtual std::string server_random() const = 0;
    // Restls: whether the first encrypted server record was masked, the
    // client Finished record as sent (header included), and opening of a
    // raw post-handshake record with the read keys (false when it does not
    // authenticate). The caller reads raw records from inner() itself.
    virtual bool first_record_unmasked() const { return false; }
    virtual std::string client_finished_record() const { return {}; }
    virtual bool open_record(const std::string& record, std::uint8_t& type, std::string& body) {
        (void)record, (void)type, (void)body;
        return false;
    }
};

// PKI verification of a DER chain against the bundled roots; `host` is a
// DNS name or IP to match (empty: none). Throws on failure.
void tls_verify_chain(const std::vector<std::string>& chain, const std::string& host);
// Verifies a server handshake signature by the leaf certificate's key.
// TLS 1.2 (ServerKeyExchange) also allows PKCS #1 v1.5 and SHA-1 schemes.
void tls_verify_signature(const std::string& leaf_der, unsigned scheme, std::string_view content,
                          std::string_view sig, bool tls12);

net::StreamPtr minitls_client(net::StreamPtr inner, const MiniTlsOptions& opt, net::Deadline dl);

// Parses a DER certificate's Ed25519 public key and signature (for REALITY).
bool cert_ed25519_parts(const std::string& der, std::string& pub, std::string& sig);

}  // namespace ms::proxy
