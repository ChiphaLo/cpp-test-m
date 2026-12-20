#include "service/tls_server.hpp"

#include <boost/asio/ip/address.hpp>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <boost/asio/ssl.hpp>

#include <stdexcept>
#include <vector>

#include "core/log.hpp"
#include "resources/embedded.hpp"

namespace ms::service {

namespace ssl = boost::asio::ssl;

namespace {

struct Pair {
    std::string name, cert, key;
};

std::vector<Pair> embedded_pairs() {
    std::vector<Pair> out;
    std::string_view all = resources::tls_pairs;
    std::size_t pos = 0;
    while ((pos = all.find("#pair ", pos)) != std::string_view::npos) {
        auto eol = all.find('\n', pos);
        if (eol == std::string_view::npos) break;
        auto next = all.find("#pair ", eol);
        std::string body(all.substr(eol + 1, next == std::string_view::npos ? std::string_view::npos : next - eol - 1));
        Pair p;
        p.name = std::string(all.substr(pos + 6, eol - pos - 6));
        // Certificates first, the private key block after them.
        auto key_at = body.find("-----BEGIN", body.rfind("-----END CERTIFICATE-----"));
        if (key_at == std::string::npos) throw std::runtime_error("embedded pair " + p.name + " has no key");
        p.cert = body.substr(0, key_at);
        p.key = body.substr(key_at);
        out.push_back(std::move(p));
        pos = eol;
    }
    return out;
}

std::string openssl_error() {
    unsigned long e = ERR_get_error();
    if (!e) return "unknown error";
    char buf[256];
    ERR_error_string_n(e, buf, sizeof buf);
    return buf;
}

struct CertKey {
    X509* leaf = nullptr;
    std::vector<X509*> chain;
    EVP_PKEY* key = nullptr;
    ~CertKey() {
        if (leaf) X509_free(leaf);
        for (auto* c : chain) X509_free(c);
        if (key) EVP_PKEY_free(key);
    }
};

std::unique_ptr<CertKey> parse_pair(const std::string& cert_pem, const std::string& key_pem, std::string& err) {
    auto ck = std::make_unique<CertKey>();
    BIO* b = BIO_new_mem_buf(cert_pem.data(), static_cast<int>(cert_pem.size()));
    ck->leaf = PEM_read_bio_X509(b, nullptr, nullptr, nullptr);
    while (X509* c = PEM_read_bio_X509(b, nullptr, nullptr, nullptr)) ck->chain.push_back(c);
    BIO_free(b);
    ERR_clear_error();
    if (!ck->leaf) {
        err = "tls: failed to find any PEM data in certificate input";
        return nullptr;
    }
    BIO* kb = BIO_new_mem_buf(key_pem.data(), static_cast<int>(key_pem.size()));
    ck->key = PEM_read_bio_PrivateKey(kb, nullptr, nullptr, nullptr);
    BIO_free(kb);
    if (!ck->key) {
        ERR_clear_error();
        err = "tls: failed to find any PEM data in key input";
        return nullptr;
    }
    if (X509_check_private_key(ck->leaf, ck->key) != 1) {
        ERR_clear_error();
        err = "tls: private key does not match public key";
        return nullptr;
    }
    return ck;
}

void apply(SSL_CTX* ctx, const CertKey& ck) {
    if (SSL_CTX_use_certificate(ctx, ck.leaf) != 1 || SSL_CTX_use_PrivateKey(ctx, ck.key) != 1)
        throw std::runtime_error("cannot use certificate: " + openssl_error());
    SSL_CTX_clear_chain_certs(ctx);
    for (auto* c : ck.chain) SSL_CTX_add1_chain_cert(ctx, c);
}

// With several pairs, pick by SNI like Go's getCertificate: the first pair
// whose certificate matches the requested name, else the first pair.
struct SniPicker {
    std::vector<std::unique_ptr<CertKey>> pairs;
    static int callback(SSL* s, int*, void* arg) {
        auto* self = static_cast<SniPicker*>(arg);
        const char* name = SSL_get_servername(s, TLSEXT_NAMETYPE_host_name);
        if (!name || self->pairs.empty()) return SSL_TLSEXT_ERR_OK;
        for (auto& p : self->pairs) {
            if (X509_check_host(p->leaf, name, 0, 0, nullptr) == 1) {
                SSL_use_certificate(s, p->leaf);
                SSL_use_PrivateKey(s, p->key);
                SSL_clear_chain_certs(s);
                for (auto* c : p->chain) SSL_add1_chain_cert(s, c);
                break;
            }
        }
        return SSL_TLSEXT_ERR_OK;
    }
};

}  // namespace

std::string check_key_pair(const std::string& cert_pem, const std::string& key_pem) {
    std::string err;
    parse_pair(cert_pem, key_pem, err);
    return err;
}

void generate_self_signed(const std::string& common_name, std::string& cert_pem, std::string& key_pem) {
    const auto key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>(EVP_EC_gen("P-256"), EVP_PKEY_free);
    if (!key) throw std::runtime_error("EC key generation failed: " + openssl_error());
    const auto cert = std::unique_ptr<X509, decltype(&X509_free)>(X509_new(), X509_free);
    X509* x = cert.get();
    if (!x || X509_set_version(x, 2) != 1) throw std::runtime_error("certificate allocation failed: " + openssl_error());
    unsigned char serial[16];
    if (RAND_bytes(serial, sizeof serial) != 1) throw std::runtime_error("certificate serial generation failed");
    serial[0] &= 0x7f;
    BIGNUM* bn = BN_bin2bn(serial, sizeof serial, nullptr);
    BN_to_ASN1_INTEGER(bn, X509_get_serialNumber(x));
    BN_free(bn);
    X509_gmtime_adj(X509_getm_notBefore(x), -3600);
    X509_gmtime_adj(X509_getm_notAfter(x), 10L * 365 * 24 * 3600);
    X509_set_pubkey(x, key.get());
    const auto nm = std::unique_ptr<X509_NAME, decltype(&X509_NAME_free)>(X509_NAME_new(), X509_NAME_free);
    if (!nm ||
        X509_NAME_add_entry_by_txt(nm.get(), "O", MBSTRING_ASC,
                                   reinterpret_cast<const unsigned char*>("MiaoSpeed"), -1, -1, 0) != 1 ||
        X509_NAME_add_entry_by_txt(nm.get(), "CN", MBSTRING_ASC,
                                   reinterpret_cast<const unsigned char*>(common_name.c_str()), -1, -1, 0) != 1 ||
        X509_set_subject_name(x, nm.get()) != 1 || X509_set_issuer_name(x, nm.get()) != 1)
        throw std::runtime_error("certificate name configuration failed: " + openssl_error());
    X509V3_CTX v3;
    X509V3_set_ctx_nodb(&v3);
    X509V3_set_ctx(&v3, x, x, nullptr, nullptr, 0);
    boost::system::error_code not_ip;
    boost::asio::ip::make_address(common_name, not_ip);
    const std::string san = (not_ip ? "DNS:" : "IP:") + common_name;
    for (auto [nid, val] : {std::pair{NID_subject_alt_name, san.c_str()},
                            std::pair{NID_basic_constraints, "critical,CA:FALSE"},
                            std::pair{NID_key_usage, "critical,digitalSignature"},
                            std::pair{NID_ext_key_usage, "serverAuth"}}) {
        if (X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, &v3, nid, val)) {
            X509_add_ext(x, ext, -1);
            X509_EXTENSION_free(ext);
        }
    }
    if (!X509_sign(x, key.get(), EVP_sha256())) {
        throw std::runtime_error("certificate signing failed: " + openssl_error());
    }
    auto to_pem = [](auto writer) {
        BIO* b = BIO_new(BIO_s_mem());
        writer(b);
        char* data = nullptr;
        long n = BIO_get_mem_data(b, &data);
        std::string s(data, static_cast<std::size_t>(n));
        BIO_free(b);
        return s;
    };
    cert_pem = to_pem([&](BIO* b) { PEM_write_bio_X509(b, x); });
    key_pem = to_pem([&](BIO* b) { PEM_write_bio_PrivateKey(b, key.get(), nullptr, nullptr, 0, nullptr, nullptr); });
}

std::shared_ptr<ssl::context> make_server_tls(const TlsServerConfig& cfg) {
    auto ctx = std::make_shared<ssl::context>(ssl::context::tls_server);
    SSL_CTX* native = ctx->native_handle();
    SSL_CTX_set_min_proto_version(native, TLS1_2_VERSION);  // Go's server default

    std::vector<std::unique_ptr<CertKey>> pairs;
    std::string err;
    if (!cfg.cert_pem.empty() || !cfg.key_pem.empty()) {
        auto ck = parse_pair(cfg.cert_pem, cfg.key_pem, err);
        if (!ck) throw std::runtime_error(err);
        pairs.push_back(std::move(ck));
    } else {
        for (const auto& p : embedded_pairs()) {
            auto ck = parse_pair(p.cert, p.key, err);
            if (!ck) throw std::runtime_error("cannot load the embedded certificate " + p.name + ": " + err);
            pairs.push_back(std::move(ck));
        }
        if (pairs.empty()) {
            std::string c, k;
            generate_self_signed("miaospeed", c, k);
            log::warn("MiaoSpeed Server | no TLS certificate embedded or given, serving a generated self-signed one");
            pairs.push_back(parse_pair(c, k, err));
        }
    }
    apply(native, *pairs.front());
    if (pairs.size() > 1) {
        auto* picker = new SniPicker{std::move(pairs)};  // lives as long as the process
        SSL_CTX_set_tlsext_servername_callback(native, SniPicker::callback);
        SSL_CTX_set_tlsext_servername_arg(native, picker);
    }

    if (!cfg.client_ca_pem.empty()) {
        X509_STORE* store = SSL_CTX_get_cert_store(native);
        BIO* b = BIO_new_mem_buf(cfg.client_ca_pem.data(), static_cast<int>(cfg.client_ca_pem.size()));
        int added = 0;
        while (X509* c = PEM_read_bio_X509(b, nullptr, nullptr, nullptr)) {
            if (X509_STORE_add_cert(store, c) == 1) ++added;
            X509_free(c);
        }
        BIO_free(b);
        ERR_clear_error();
        if (!added) throw std::runtime_error("no valid PEM data in client CA");
        // tls.VerifyClientCertIfGiven
        SSL_CTX_set_verify(native, SSL_VERIFY_PEER, nullptr);
    }
    return ctx;
}

}  // namespace ms::service
