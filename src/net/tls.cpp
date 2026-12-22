#include "net/tls.hpp"
#include "net/tls_internal.hpp"

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#if OPENSSL_VERSION_MAJOR >= 4 && !defined(OPENSSL_NO_ECH)
#include <openssl/ech.h>
#include <openssl/sslerr.h>
#define MIAOSPEED_TCP_TLS_ECH 1
#endif
#include <arpa/inet.h>

#include <cctype>
#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>

#include "resources/embedded.hpp"

namespace ms::net {

namespace {

std::string ssl_error_string() {
    unsigned long e = ERR_get_error();
    if (e == 0) return "unknown TLS error";
    char buf[256];
    ERR_error_string_n(e, buf, sizeof buf);
    ERR_clear_error();
    return buf;
}

void load_embedded_roots(X509_STORE* store) {
    const auto pem = ms::resources::ca_certificates;
    BIO* bio = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
    while (X509* cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr)) {
        X509_STORE_add_cert(store, cert);
        X509_free(cert);
    }
    ERR_clear_error();
    BIO_free(bio);
}

}  // namespace

bool tls_ech_available() {
#ifdef MIAOSPEED_TCP_TLS_ECH
    return true;
#else
    return false;
#endif
}

const char* tls13_sigalgs() {
    return "rsa_pss_rsae_sha256:ecdsa_secp256r1_sha256:ed25519:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:"
           "ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512";
}

namespace {

// Upstream's Go TLS stacks, as captured from its release build (Go 1.25,
// metacubex/tls v0.1.8): hybrid ML-KEM first with X25519MLKEM768 and X25519
// key shares, Go's signature and cipher-suite preference, OCSP and SCT
// requests, and neither session tickets nor encrypt-then-MAC.
constexpr const char* kProxyGroups =
    "*X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:*X25519:secp256r1:secp384r1:secp521r1";
// Go 1.25 crypto/tls (miaospeed's own requests) has no SecP*MLKEM hybrids.
constexpr const char* kProbeGroups = "*X25519MLKEM768:*X25519:secp256r1:secp384r1:secp521r1";
constexpr const char* kSigalgs12 =
    "rsa_pss_rsae_sha256:ecdsa_secp256r1_sha256:ed25519:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:"
    "rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512";
constexpr const char* kCiphers12 =
    "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:"
    "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:"
    "ECDHE-ECDSA-AES128-SHA:ECDHE-RSA-AES128-SHA:ECDHE-ECDSA-AES256-SHA:ECDHE-RSA-AES256-SHA";
constexpr const char* kCiphers13 = "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256";

// Certificate compression arrived in OpenSSL 3.2; Go offers none, and older
// libraries never send the extension either.
constexpr uint64_t kNoCertCompression =
#if defined(SSL_OP_NO_TX_CERTIFICATE_COMPRESSION) && defined(SSL_OP_NO_RX_CERTIFICATE_COMPRESSION)
    SSL_OP_NO_TX_CERTIFICATE_COMPRESSION | SSL_OP_NO_RX_CERTIFICATE_COMPRESSION;
#else
    0;
#endif

// The groups of `spec` that the linked libssl knows, in order. Each group is
// tried on its own, so one the library lacks (the ML-KEM hybrids before
// OpenSSL 3.5, or a build without them) is left out instead of failing the
// whole list. Key share markers ('*') arrived with OpenSSL 3.5 as well: an
// older library sends one key share, for the first group kept.
std::string filter_groups(const char* spec) {
    SSL_CTX* probe = SSL_CTX_new(TLS_client_method());
    if (!probe) throw NetError(NetError::Kind::Protocol, "tls: cannot create a context: " + ssl_error_string());
    const bool markers = SSL_CTX_set1_groups_list(probe, "*X25519") == 1;
    std::string out;
    std::string_view rest(spec);
    while (!rest.empty()) {
        const auto colon = rest.find(':');
        std::string_view item = rest.substr(0, colon);
        rest = colon == std::string_view::npos ? std::string_view{} : rest.substr(colon + 1);
        const bool share = !item.empty() && item.front() == '*';
        if (share) item.remove_prefix(1);
        const std::string name(item);
        if (name.empty() || SSL_CTX_set1_groups_list(probe, name.c_str()) != 1) continue;
        if (!out.empty()) out += ':';
        if (share && markers) out += '*';
        out += name;
    }
    SSL_CTX_free(probe);
    ERR_clear_error();
    return out;
}

void apply_go_profile(SSL_CTX* c, TlsContextKind kind) {
    const bool tls13 = kind == TlsContextKind::Quic;
    SSL_CTX_set_min_proto_version(c, tls13 ? TLS1_3_VERSION : TLS1_2_VERSION);
    SSL_CTX_set_options(c, SSL_OP_NO_TICKET | SSL_OP_NO_ENCRYPT_THEN_MAC | kNoCertCompression);
    SSL_CTX_set_session_cache_mode(c, SSL_SESS_CACHE_OFF);
    const std::string groups = tls_groups(kind);
    if (groups.empty())
        throw NetError(NetError::Kind::Protocol, "tls: the linked OpenSSL supports none of the key exchange groups");
    if (SSL_CTX_set1_groups_list(c, groups.c_str()) != 1 ||
        SSL_CTX_set1_sigalgs_list(c, tls13 ? tls13_sigalgs() : kSigalgs12) != 1 ||
        SSL_CTX_set_cipher_list(c, kCiphers12) != 1 || SSL_CTX_set_ciphersuites(c, kCiphers13) != 1)
        throw NetError(NetError::Kind::Protocol, "tls: cannot configure the client profile: " + ssl_error_string());
    // Go always asks for a stapled OCSP response and SCTs, and checks neither.
    SSL_CTX_set_tlsext_status_type(c, TLSEXT_STATUSTYPE_ocsp);
    SSL_CTX_enable_ct(c, SSL_CT_VALIDATION_PERMISSIVE);
    ERR_clear_error();
}

}  // namespace

std::string tls_groups(TlsContextKind kind) {
    static std::once_flag once[3];
    static std::string groups[3];
    const int k = static_cast<int>(kind);
    std::call_once(once[k],
                   [&] { groups[k] = filter_groups(kind == TlsContextKind::Probe ? kProbeGroups : kProxyGroups); });
    return groups[k];
}

SSL_CTX* client_tls_context(bool embedded_only, TlsContextKind kind) {
    static std::once_flag once[2][3];
    static SSL_CTX* ctx[2][3] = {};
    const int idx = embedded_only ? 1 : 0;
    const int k = static_cast<int>(kind);
    std::call_once(once[idx][k], [&] {
        SSL_CTX* c = SSL_CTX_new(TLS_client_method());
        apply_go_profile(c, kind);
        // Roots are attached per connection, and only to connections that
        // verify, as Go loads its root pool on first verification.
        (void)embedded_only;
        ctx[idx][k] = c;
    });
    return ctx[idx][k];
}

X509_STORE* shared_root_store(bool embedded_only) {
    static std::once_flag once[2];
    static X509_STORE* store[2] = {nullptr, nullptr};
    const int idx = embedded_only ? 1 : 0;
    std::call_once(once[idx], [&] {
        X509_STORE* st = X509_STORE_new();
        load_embedded_roots(st);
        if (!embedded_only) X509_STORE_set_default_paths(st);
        ERR_clear_error();
        store[idx] = st;
    });
    return store[idx];
}

void use_root_store(SSL* ssl, bool embedded_only) {
    if (SSL_set1_verify_cert_store(ssl, shared_root_store(embedded_only)) != 1)
        throw NetError(NetError::Kind::Protocol, "tls: cannot attach the trust roots");
}

void check_tls_pin(SSL* ssl, const std::string& pin) {
    if (pin.empty()) return;
    X509* peer = SSL_get0_peer_certificate(ssl);
    if (!peer) throw NetError(NetError::Kind::Protocol, "tls: no peer certificate to pin");
    unsigned char md[32];
    unsigned int n = 0;
    if (X509_digest(peer, EVP_sha256(), md, &n) != 1 || n != sizeof md)
        throw NetError(NetError::Kind::Protocol, "tls: failed to hash certificate");
    static const char* hex = "0123456789abcdef";
    std::string got;
    for (unsigned i = 0; i < n; ++i) {
        got.push_back(hex[md[i] >> 4]);
        got.push_back(hex[md[i] & 15]);
    }
    std::string want;
    for (char c : pin)
        if (c != ':' && c != ' ') want.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    if (got != want) throw NetError(NetError::Kind::Protocol, "tls: certificate fingerprint mismatch");
}

namespace {

class TlsStream final : public TlsConn {
public:
    TlsStream(StreamPtr inner, const TlsOptions& opt) : inner_(std::move(inner)) {
        auto ssl = std::unique_ptr<SSL, decltype(&SSL_free)>(
            SSL_new(client_tls_context(opt.embedded_roots_only, opt.profile == TlsProfile::Probe
                                                                   ? TlsContextKind::Probe
                                                                   : TlsContextKind::Proxy)),
            SSL_free);
        auto rbio = std::unique_ptr<BIO, decltype(&BIO_free)>(BIO_new(BIO_s_mem()), BIO_free);
        auto wbio = std::unique_ptr<BIO, decltype(&BIO_free)>(BIO_new(BIO_s_mem()), BIO_free);
        if (!ssl || !rbio || !wbio) throw NetError(NetError::Kind::Protocol, "tls: cannot allocate client");
        ssl_ = ssl.get();
        rbio_ = rbio.get();
        wbio_ = wbio.get();
        SSL_set_bio(ssl_, rbio.release(), wbio.release());
        SSL_set_connect_state(ssl_);
        ech_ = !opt.ech_config_list.empty();
        if (ech_ && (!opt.cert_pem.empty() || !opt.key_pem.empty()))
            throw NetError(NetError::Kind::Protocol, "ECH: client certificates are unsupported");
        if (ech_ && (opt.sni.empty() || opt.sni.find('\0') != std::string::npos || opt.tls12_max))
            throw NetError(NetError::Kind::Protocol, "ECH: a server name and TLS 1.3 are required");
        if (opt.tls13_only) {
            // Go drops PKCS#1 v1.5 signatures and TLS 1.2 suites with MinVersion 1.3.
            SSL_set_min_proto_version(ssl_, TLS1_3_VERSION);
            SSL_set1_sigalgs_list(ssl_, tls13_sigalgs());
        }
        if (opt.tls12_max) SSL_set_max_proto_version(ssl_, TLS1_2_VERSION);
        record_mode_ = opt.record_at_a_time;
        pin_ = opt.pin_sha256;
        if (!opt.cert_pem.empty() && !opt.key_pem.empty()) load_client_cert(opt.cert_pem, opt.key_pem);
        // Like Go (hostnameInSNI), never put an IP literal in server_name.
        in6_addr sni_ip{};
        const bool sni_literal = inet_pton(AF_INET, opt.sni.c_str(), &sni_ip) == 1 ||
                                 inet_pton(AF_INET6, opt.sni.c_str(), &sni_ip) == 1;
        if (!opt.sni.empty() && !sni_literal) {
            if (SSL_set_tlsext_host_name(ssl_, opt.sni.c_str()) != 1 && ech_)
                throw NetError(NetError::Kind::Protocol, "ECH: cannot configure the inner server name");
        }
        if (ech_) {
#ifdef MIAOSPEED_TCP_TLS_ECH
            if (SSL_set_min_proto_version(ssl_, TLS1_3_VERSION) != 1 ||
                SSL_set1_ech_config_list(ssl_, reinterpret_cast<const unsigned char*>(opt.ech_config_list.data()),
                                        opt.ech_config_list.size()) != 1)
                throw NetError(NetError::Kind::Protocol, "ECH: cannot configure the ECHConfigList");
#else
            throw NetError(NetError::Kind::Protocol, "ECH: native support requires OpenSSL 4 with ECH enabled");
#endif
        }
        if (opt.verify || !opt.verify_name.empty()) {
            SSL_set_verify(ssl_, SSL_VERIFY_PEER, nullptr);
            use_root_store(ssl_, opt.embedded_roots_only);
            const auto& name = opt.verify_name.empty() ? opt.sni : opt.verify_name;
            if (!name.empty()) {
                X509_VERIFY_PARAM* p = SSL_get0_param(ssl_);
                X509_VERIFY_PARAM_set_hostflags(p, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
                in6_addr ip{};
                const bool literal = inet_pton(AF_INET, name.c_str(), &ip) == 1 ||
                                     inet_pton(AF_INET6, name.c_str(), &ip) == 1;
                if (name.find('\0') != std::string::npos ||
                    (literal ? X509_VERIFY_PARAM_set1_ip_asc(p, name.c_str())
                             : X509_VERIFY_PARAM_set1_host(p, name.c_str(), name.size())) != 1)
                    throw NetError(NetError::Kind::Protocol, "tls: cannot configure certificate name verification");
            }
        } else {
            SSL_set_verify(ssl_, SSL_VERIFY_NONE, nullptr);
        }
        std::vector<std::string> alpns = opt.alpn_list;
        if (alpns.empty() && !opt.alpn.empty()) alpns.push_back(opt.alpn);
        if (!pin_.empty()) SSL_set_verify(ssl_, SSL_VERIFY_NONE, nullptr);  // the pin replaces chain checks
        if (!alpns.empty()) {
            std::string wire;
            for (const auto& a : alpns) {
                wire.push_back(static_cast<char>(a.size()));
                wire += a;
            }
            SSL_set_alpn_protos(ssl_, reinterpret_cast<const unsigned char*>(wire.data()),
                                static_cast<unsigned>(wire.size()));
        }
        ssl.release();
    }

    ~TlsStream() override {
        if (ssl_) SSL_free(ssl_);  // frees the BIOs too
    }

    void handshake(Deadline dl) {
        for (;;) {
            ERR_clear_error();
            int r = SSL_do_handshake(ssl_);
            const int err = SSL_get_error(ssl_, r);
#ifdef MIAOSPEED_TCP_TLS_ECH
            if (ech_ && err == SSL_ERROR_SSL && ERR_GET_REASON(ERR_peek_last_error()) == SSL_R_ECH_REQUIRED)
                throw NetError(NetError::Kind::Protocol, "ECH: the server rejected the encrypted ClientHello");
#endif
            flush(dl);
            if (r == 1) {
#ifdef MIAOSPEED_TCP_TLS_ECH
                if (ech_) require_accepted_ech();
#endif
                check_tls_pin(ssl_, pin_);
                return;
            }
            if (err == SSL_ERROR_WANT_READ) {
                if (!fill(dl)) throw NetError(NetError::Kind::Closed, "tls handshake: EOF");
                continue;
            }
            if (err == SSL_ERROR_WANT_WRITE) continue;
            long vr = SSL_get_verify_result(ssl_);
            if (vr != X509_V_OK)
                throw NetError(NetError::Kind::Protocol,
                               std::string("tls: failed to verify certificate: ") + X509_verify_cert_error_string(vr));
            throw NetError(NetError::Kind::Protocol, "tls handshake: " + ssl_error_string());
        }
    }

    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        for (;;) {
            int r = SSL_read(ssl_, buf, static_cast<int>(std::min<std::size_t>(n, INT32_MAX)));
            if (r > 0) return static_cast<std::size_t>(r);
            int err = SSL_get_error(ssl_, r);
            if (err == SSL_ERROR_ZERO_RETURN) return 0;
            if (err == SSL_ERROR_WANT_READ) {
                flush(dl);
                if (!fill(dl)) return 0;  // peer closed without close_notify
                continue;
            }
            if (err == SSL_ERROR_WANT_WRITE) {
                flush(dl);
                continue;
            }
            throw NetError(NetError::Kind::Protocol, "tls read: " + ssl_error_string());
        }
    }

    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        const char* p = static_cast<const char*>(buf);
        while (n > 0) {
            int r = SSL_write(ssl_, p, static_cast<int>(std::min<std::size_t>(n, 1 << 20)));
            if (r > 0) {
                p += r;
                n -= static_cast<std::size_t>(r);
                flush(dl);
                continue;
            }
            int err = SSL_get_error(ssl_, r);
            if (err == SSL_ERROR_WANT_READ) {
                flush(dl);
                if (!fill(dl)) throw NetError(NetError::Kind::Closed, "tls write: EOF");
                continue;
            }
            if (err == SSL_ERROR_WANT_WRITE) {
                flush(dl);
                continue;
            }
            throw NetError(NetError::Kind::Protocol, "tls write: " + ssl_error_string());
        }
    }

    void close() override {
        if (inner_) inner_->close();
    }

    std::string remote_address() const override { return inner_ ? inner_->remote_address() : std::string(); }
    bool cooperative_reads() const override { return inner_->cooperative_reads(); }

    std::string negotiated_alpn() const override {
        const unsigned char* p = nullptr;
        unsigned int n = 0;
        SSL_get0_alpn_selected(ssl_, &p, &n);
        return p ? std::string(reinterpret_cast<const char*>(p), n) : std::string();
    }
    std::string take_unconsumed() override {
        std::string out;
        char buf[16384];
        int n;
        while (SSL_pending(ssl_) > 0) {
            n = SSL_read(ssl_, buf, sizeof buf);
            if (n <= 0) throw NetError(NetError::Kind::Protocol, "tls: failed to drain pending data");
            out.append(buf, static_cast<std::size_t>(n));
        }
        while ((n = BIO_read(rbio_, buf, sizeof buf)) > 0) out.append(buf, static_cast<std::size_t>(n));
        out += pending_;
        pending_.clear();
        return out;
    }
    Stream& inner() override { return *inner_; }
    void interrupt() override { inner_->interrupt(); }
    std::vector<std::string> peer_certificates() const override {
        std::vector<std::string> out;
        STACK_OF(X509)* chain = SSL_get_peer_cert_chain(ssl_);
        for (int i = 0; chain && i < sk_X509_num(chain); ++i) {
            X509* cert = sk_X509_value(chain, i);
            const int len = i2d_X509(cert, nullptr);
            if (len <= 0) continue;
            std::string der(static_cast<std::size_t>(len), '\0');
            auto* p = reinterpret_cast<unsigned char*>(der.data());
            i2d_X509(cert, &p);
            out.push_back(std::move(der));
        }
        return out;
    }

private:
#ifdef MIAOSPEED_TCP_TLS_ECH
    void require_accepted_ech() {
        char* inner = nullptr;
        char* outer = nullptr;
        const auto status = SSL_ech_get1_status(ssl_, &inner, &outer);
        OPENSSL_free(inner);
        OPENSSL_free(outer);
        // BAD_NAME still means ECH itself succeeded. Accept it only when
        // PKI verification was explicitly disabled or replaced by a pin.
        const bool verify = SSL_get_verify_mode(ssl_) & SSL_VERIFY_PEER;
        if (status != SSL_ECH_STATUS_SUCCESS && (verify || status != SSL_ECH_STATUS_BAD_NAME))
            throw NetError(NetError::Kind::Protocol, "ECH: the server rejected the encrypted ClientHello");
    }
#endif

    void load_client_cert(const std::string& cert, const std::string& key) {
        BIO* cb = BIO_new_mem_buf(cert.data(), static_cast<int>(cert.size()));
        X509* x = PEM_read_bio_X509(cb, nullptr, nullptr, nullptr);
        BIO_free(cb);
        BIO* kb = BIO_new_mem_buf(key.data(), static_cast<int>(key.size()));
        EVP_PKEY* k = PEM_read_bio_PrivateKey(kb, nullptr, nullptr, nullptr);
        BIO_free(kb);
        if (x && k) {
            SSL_use_certificate(ssl_, x);
            SSL_use_PrivateKey(ssl_, k);
        }
        X509_free(x);
        EVP_PKEY_free(k);
        ERR_clear_error();
    }
    void flush(Deadline dl) {
        char buf[16384];
        int n;
        while ((n = BIO_read(wbio_, buf, sizeof buf)) > 0) inner_->write_all(buf, static_cast<std::size_t>(n), dl);
    }
    bool fill(Deadline dl) {
        char buf[16384];
        if (record_mode_) {
            // Exactly one TLS record: 5-byte header then the body.
            while (pending_.size() < 5) {
                std::size_t got = inner_->read_some(buf, sizeof buf, dl);
                if (got == 0) return false;
                pending_.append(buf, got);
            }
            const std::size_t len = 5 + ((static_cast<unsigned char>(pending_[3]) << 8) | static_cast<unsigned char>(pending_[4]));
            while (pending_.size() < len) {
                std::size_t got = inner_->read_some(buf, sizeof buf, dl);
                if (got == 0) return false;
                pending_.append(buf, got);
            }
            BIO_write(rbio_, pending_.data(), static_cast<int>(len));
            pending_.erase(0, len);
            return true;
        }
        std::size_t got = inner_->read_some(buf, sizeof buf, dl);
        if (got == 0) return false;
        BIO_write(rbio_, buf, static_cast<int>(got));
        return true;
    }

    StreamPtr inner_;
    SSL* ssl_ = nullptr;
    BIO* rbio_ = nullptr;
    BIO* wbio_ = nullptr;
    bool record_mode_ = false;
    bool ech_ = false;
    std::string pending_;
    std::string pin_;
};

}  // namespace

StreamPtr tls_client(StreamPtr inner, const TlsOptions& opt, Deadline dl) {
    auto s = std::make_unique<TlsStream>(std::move(inner), opt);
    s->handshake(dl);
    return s;
}

}  // namespace ms::net
