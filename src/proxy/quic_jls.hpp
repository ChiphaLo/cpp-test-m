// The TLS 1.3 client side of a QUIC handshake authenticated with JLS
// (ShadowQUIC). OpenSSL cannot choose the ClientHello random, which JLS
// derives from the rest of the hello, so this small client does the TLS
// part itself; QUIC packet protection stays with ngtcp2 (quic.cpp).
//
// Sans-I/O: the caller passes CRYPTO data per encryption level and installs
// the secrets that become available. The server must prove the JLS password
// in its ServerHello random; its certificate is a camouflage certificate and
// is not verified, as in metacubex/jls-tls. Not supported: HelloRetryRequest,
// PSK / 0-RTT, client certificates.
#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace ms::proxy {

class QuicJlsClient {
public:
    QuicJlsClient(std::string sni, std::vector<std::string> alpn, std::string username, std::string password);

    // The ClientHello handshake message carrying `transport_params` in the
    // quic_transport_parameters extension.
    std::string client_hello(std::string_view transport_params);

    // CRYPTO data received at a level: 0 Initial, 1 Handshake, 2 1-RTT.
    // Throws std::runtime_error when the handshake fails.
    void feed(int level, std::string_view data);

    // Set once the ServerHello is processed.
    bool handshake_ready() const { return !s_hs_.empty(); }
    std::uint16_t cipher_suite() const { return suite_; }
    const std::string& client_handshake_secret() const { return c_hs_; }
    const std::string& server_handshake_secret() const { return s_hs_; }
    // The server's transport parameters (from EncryptedExtensions).
    const std::string& server_transport_params() const { return server_tp_; }
    // Set once the server Finished is verified.
    bool complete() const { return !c_ap_.empty(); }
    const std::string& client_app_secret() const { return c_ap_; }
    const std::string& server_app_secret() const { return s_ap_; }
    // The client Finished message, to send at the Handshake level.
    const std::string& client_finished() const { return client_finished_; }
    const std::string& alpn() const { return selected_alpn_; }

private:
    void on_server_hello(const std::string& msg);
    void on_handshake_message(const std::string& msg);
    const char* md() const;
    std::size_t hash_len() const;

    std::string sni_;
    std::vector<std::string> alpn_;
    std::string user_, pass_;
    std::string priv_;
    std::string transcript_;
    std::string buf_[3];
    std::uint16_t suite_ = 0;
    std::string hs_secret_, c_hs_, s_hs_, c_ap_, s_ap_;
    std::string server_tp_, client_finished_, selected_alpn_;
    int expected_ = 8;  // next server handshake message type
};

}  // namespace ms::proxy
