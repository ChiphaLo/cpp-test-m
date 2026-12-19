// OpenVPN protocol pieces, exposed for unit tests. See openvpn.cpp.
#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "proxy/base.hpp"
#include "proxy/crypto.hpp"

namespace ms::proxy::ovpn {

using Bytes = std::string;

inline constexpr const char* kAes128Gcm = "AES-128-GCM";
inline constexpr std::uint32_t kPeerIdUnset = 0xffffff;

struct Config {
    std::string server;
    std::uint16_t port = 0;
    std::string proto, dev, cipher, auth, comp_lzo;
    std::vector<std::string> data_ciphers;
    std::string fallback_cipher;
    std::string ca, cert, key;
    std::string tls_auth, key_direction, tls_crypt, tls_crypt_v2;
    std::string username, password;
    std::map<std::string, std::string> peer_info;
    int ping = 0, ping_restart = 0;
    int tran_window = 0;
    bool tran_window_set = false;
    int handshake_timeout = 0;
    int mtu = 0;
    bool remote_dns = false;
    std::vector<std::string> dns;

    // Filled by prepare().
    Bytes tls_auth_key, tls_crypt_key, tls_crypt_v2_key, tls_crypt_v2_wrapped;

    // Normalizes and validates, with mihomo's error messages; throws.
    void prepare();
    // The data cipher for a PUSH_REPLY's data-ciphers / cipher; throws.
    std::string negotiate(const std::vector<std::string>& pushed_ciphers, const std::string& pushed_cipher) const;
};

std::string normalize_cipher(const std::string& c);
std::string normalize_auth(const std::string& a);
std::size_t cipher_key_length(const std::string& c);
Bytes decode_static_key(const std::string& block);
std::string options_string(const Config& c, const std::string& cipher);
std::string peer_info(const Config& c, const std::string& cipher);

// Key method 2.
struct KeySource {
    Bytes pre_master;  // 48
    Bytes random1;     // 32
    Bytes random2;     // 32
};
struct KeyMaterial {
    Bytes send_cipher, send_hmac, recv_cipher, recv_hmac;  // 64 bytes each
};
struct ServerKm2 {
    Bytes random1, random2;
    std::string options;
};
Bytes prf(std::string_view secret, const std::string& label, std::string_view client_seed,
          std::string_view server_seed, std::string_view client_sid, std::string_view server_sid, std::size_t n);
KeyMaterial derive_keys(const KeySource& client, std::string_view server_random1, std::string_view server_random2,
                        std::string_view client_sid, std::string_view server_sid);
Bytes km2_client_record(const KeySource& src, const std::string& options, const std::string& user,
                        const std::string& pass, const std::string& info);
// Returns bytes consumed, 0 when more data is needed, -1 on error (`err`).
int parse_server_km2(std::string_view data, ServerKm2& out, std::string& err);

struct PushReply {
    std::string ip4;
    int ip4_bits = 0;
    std::string ip6;
    std::uint32_t peer_id = kPeerIdUnset;
    std::vector<std::string> data_ciphers;
    std::string cipher;
    std::string auth_token, auth_token_user;
    int continuation = 0;
    int ping = 0, ping_restart = 0;
};
PushReply parse_push_reply(const std::string& message);  // throws
void merge_push(PushReply& into, const PushReply& more);

// Control channel wrappers. Header: opcode/key-id byte + 8-byte session id.
class TlsAuth {
public:
    TlsAuth(const Bytes& static_key, const std::string& key_direction, const std::string& auth);
    Bytes wrap(std::string_view header, std::uint32_t id, std::uint32_t t, std::string_view plain) const;
    bool unwrap(std::string_view pkt, Bytes& header, std::uint32_t& id, std::uint32_t& t, Bytes& plain) const;

private:
    const char* md_;
    std::size_t tag_;
    Bytes enc_, dec_;
};

class TlsCrypt {
public:
    TlsCrypt(const Bytes& static_key, bool client);
    Bytes wrap(std::string_view header, std::uint32_t id, std::uint32_t t, std::string_view plain) const;
    bool unwrap(std::string_view pkt, Bytes& header, std::uint32_t& id, std::uint32_t& t, Bytes& plain) const;

private:
    Bytes enc_key_, enc_mac_, dec_key_, dec_mac_;
};

// One data channel key: P_DATA_V1 (no peer id) or P_DATA_V2.
class DataKey {
public:
    DataKey(const KeyMaterial& km, const std::string& cipher, const std::string& auth, std::uint32_t peer_id,
            std::uint8_t key_id);
    // False when the packet id is exhausted.
    bool encrypt(std::string_view plain, Bytes& out);
    // False when authentication or the replay check fails.
    bool decrypt(std::string_view pkt, Bytes& plain);

private:
    static Bytes nonce(const Bytes& iv, std::uint32_t id);
    static std::size_t header_size(std::string_view pkt);
    bool accept(std::uint32_t id);

    std::uint8_t key_id_;
    Bytes header_;
    crypto::AeadPtr send_aead_, recv_aead_;
    Bytes send_iv_, recv_iv_;
    Bytes send_key_, recv_key_, send_mac_, recv_mac_;
    const char* md_ = "SHA256";
    std::size_t mac_size_ = 0;
    std::uint32_t send_id_ = 0;
    bool seen_ = false;
    std::uint32_t highest_ = 0;
    std::uint64_t window_ = 0;
};

bool is_ping(std::string_view payload);

}  // namespace ms::proxy::ovpn
