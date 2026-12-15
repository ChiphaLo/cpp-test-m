#include "net/tls.hpp"

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include <mutex>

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

SSL_CTX* shared_ctx(bool embedded_only) {
    static std::once_flag once[2];
    static SSL_CTX* ctx[2] = {nullptr, nullptr};
    const int idx = embedded_only ? 1 : 0;
    std::call_once(once[idx], [&] {
        SSL_CTX* c = SSL_CTX_new(TLS_client_method());
        SSL_CTX_set_min_proto_version(c, TLS1_2_VERSION);
        X509_STORE* store = SSL_CTX_get_cert_store(c);
        load_embedded_roots(store);
        if (!embedded_only) SSL_CTX_set_default_verify_paths(c);
        ctx[idx] = c;
    });
    return ctx[idx];
}

class TlsStream final : public Stream {
public:
    TlsStream(StreamPtr inner, const TlsOptions& opt) : inner_(std::move(inner)) {
        ssl_ = SSL_new(shared_ctx(opt.embedded_roots_only));
        rbio_ = BIO_new(BIO_s_mem());
        wbio_ = BIO_new(BIO_s_mem());
        SSL_set_bio(ssl_, rbio_, wbio_);
        SSL_set_connect_state(ssl_);
        if (opt.tls13_only) SSL_set_min_proto_version(ssl_, TLS1_3_VERSION);
        if (!opt.sni.empty()) {
            SSL_set_tlsext_host_name(ssl_, opt.sni.c_str());
        }
        if (opt.verify) {
            SSL_set_verify(ssl_, SSL_VERIFY_PEER, nullptr);
            if (!opt.sni.empty()) {
                X509_VERIFY_PARAM* p = SSL_get0_param(ssl_);
                X509_VERIFY_PARAM_set_hostflags(p, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
                X509_VERIFY_PARAM_set1_host(p, opt.sni.c_str(), 0);
            }
        } else {
            SSL_set_verify(ssl_, SSL_VERIFY_NONE, nullptr);
        }
        if (!opt.alpn.empty()) {
            std::string wire;
            wire.push_back(static_cast<char>(opt.alpn.size()));
            wire += opt.alpn;
            SSL_set_alpn_protos(ssl_, reinterpret_cast<const unsigned char*>(wire.data()),
                                static_cast<unsigned>(wire.size()));
        }
    }

    ~TlsStream() override {
        if (ssl_) SSL_free(ssl_);  // frees the BIOs too
    }

    void handshake(Deadline dl) {
        for (;;) {
            int r = SSL_do_handshake(ssl_);
            flush(dl);
            if (r == 1) return;
            int err = SSL_get_error(ssl_, r);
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

private:
    void flush(Deadline dl) {
        char buf[16384];
        int n;
        while ((n = BIO_read(wbio_, buf, sizeof buf)) > 0) inner_->write_all(buf, static_cast<std::size_t>(n), dl);
    }
    bool fill(Deadline dl) {
        char buf[16384];
        std::size_t got = inner_->read_some(buf, sizeof buf, dl);
        if (got == 0) return false;
        BIO_write(rbio_, buf, static_cast<int>(got));
        return true;
    }

    StreamPtr inner_;
    SSL* ssl_ = nullptr;
    BIO* rbio_ = nullptr;
    BIO* wbio_ = nullptr;
};

}  // namespace

StreamPtr tls_client(StreamPtr inner, const TlsOptions& opt, Deadline dl) {
    auto s = std::make_unique<TlsStream>(std::move(inner), opt);
    s->handshake(dl);
    return s;
}

}  // namespace ms::net
