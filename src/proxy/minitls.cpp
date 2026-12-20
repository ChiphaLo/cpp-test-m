#include "proxy/minitls.hpp"

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <openssl/core_names.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <cstring>
#include <mutex>

#include "proxy/base.hpp"
#include "proxy/crypto.hpp"
#include "proxy/hpke.hpp"
#include "resources/embedded.hpp"

namespace ms::proxy {

namespace {

using crypto::Bytes;

constexpr std::uint8_t kHandshake = 22, kAppData = 23, kAlert = 21, kCcs = 20;

struct Suite {
    std::uint16_t id;
    const char* aead;
    const char* md;
    std::size_t key_len;
    std::size_t hash_len;
};
const Suite kSuites[] = {
    {0x1301, "aes-128-gcm", "SHA256", 16, 32},
    {0x1302, "aes-256-gcm", "SHA384", 32, 48},
    {0x1303, "chacha20-poly1305", "SHA256", 32, 32},
};

// TLS 1.2 ECDHE AEAD suites (the ones the hello offers).
struct Suite12 {
    std::uint16_t id;
    const char* aead;
    const char* md;
    std::size_t key_len, iv_len;
    bool gcm;
};
const Suite12 kSuites12[] = {
    {0xc02b, "aes-128-gcm", "SHA256", 16, 4, true},       {0xc02f, "aes-128-gcm", "SHA256", 16, 4, true},
    {0xc02c, "aes-256-gcm", "SHA384", 32, 4, true},       {0xc030, "aes-256-gcm", "SHA384", 32, 4, true},
    {0xcca9, "chacha20-poly1305", "SHA256", 32, 12, false}, {0xcca8, "chacha20-poly1305", "SHA256", 32, 12, false},
};

Bytes prf12(const char* md, const Bytes& secret, const std::string& label, const Bytes& seed, std::size_t len) {
    const Bytes ls = label + seed;
    Bytes out, a = ls;
    while (out.size() < len) {
        a = crypto::hmac(md, secret, a);
        out += crypto::hmac(md, secret, a + ls);
    }
    out.resize(len);
    return out;
}

// One direction of TLS 1.2 record protection.
struct Aead12 {
    crypto::AeadPtr key;
    Bytes iv;
    bool gcm = false;
    std::uint64_t seq = 0;
    Bytes nonce(std::string_view explicit_nonce) const {
        if (gcm) return iv + Bytes(explicit_nonce);
        Bytes n = iv;
        for (int i = 0; i < 8; ++i) n[11 - i] = static_cast<char>(n[11 - i] ^ static_cast<char>(seq >> (8 * i)));
        return n;
    }
    Bytes aad(std::uint8_t type, std::size_t len) const {
        Bytes a;
        put_be64(a, seq);
        a.push_back(static_cast<char>(type));
        put_be16(a, 0x0303);
        put_be16(a, static_cast<std::uint16_t>(len));
        return a;
    }
};

// Ephemeral ECDHE key for a TLS 1.2 ServerKeyExchange group.
Bytes ecdhe12(unsigned group, const Bytes& peer, Bytes& pub) {
    if (group == 0x001d) {
        const auto kp = crypto::x25519_generate();
        pub = kp.pub;
        Bytes s = peer.size() == 32 ? crypto::x25519_shared(kp.priv, peer) : Bytes();
        if (s.empty()) fail("tls: invalid server key share");
        return s;
    }
    if (group != 0x0017 && group != 0x0018) fail("tls: server chose an unsupported curve");
    EVP_PKEY* key = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", group == 0x0017 ? "P-256" : "P-384");
    if (!key) fail("tls: ECDHE key generation failed");
    unsigned char buf[133];
    std::size_t n = 0;
    bool ok = EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, buf, sizeof buf, &n) == 1;
    if (ok) pub.assign(reinterpret_cast<char*>(buf), n);
    EVP_PKEY* pk = ok ? EVP_PKEY_new() : nullptr;
    ok = pk && EVP_PKEY_copy_parameters(pk, key) == 1 &&
         EVP_PKEY_set1_encoded_public_key(pk, reinterpret_cast<const unsigned char*>(peer.data()), peer.size()) == 1;
    EVP_PKEY_CTX* ctx = ok ? EVP_PKEY_CTX_new(key, nullptr) : nullptr;
    Bytes out;
    n = 0;
    ok = ctx && EVP_PKEY_derive_init(ctx) == 1 && EVP_PKEY_derive_set_peer(ctx, pk) == 1 &&
         EVP_PKEY_derive(ctx, nullptr, &n) == 1;
    if (ok) {
        out.resize(n);
        ok = EVP_PKEY_derive(ctx, reinterpret_cast<unsigned char*>(out.data()), &n) == 1;
        out.resize(n);
    }
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pk);
    EVP_PKEY_free(key);
    if (!ok) fail("tls: invalid server key share");
    return out;
}

void u8put(Bytes& b, unsigned v) { b.push_back(static_cast<char>(v)); }
void u16put(Bytes& b, unsigned v) { put_be16(b, static_cast<std::uint16_t>(v)); }
void u24put(Bytes& b, std::size_t v) {
    b.push_back(static_cast<char>(v >> 16));
    b.push_back(static_cast<char>(v >> 8));
    b.push_back(static_cast<char>(v));
}
Bytes vec8(const Bytes& d) {
    Bytes o;
    u8put(o, static_cast<unsigned>(d.size()));
    return o + d;
}
Bytes vec16(const Bytes& d) {
    Bytes o;
    u16put(o, static_cast<unsigned>(d.size()));
    return o + d;
}
Bytes ext(unsigned type, const Bytes& body) {
    Bytes o;
    u16put(o, type);
    return o + vec16(body);
}

Bytes hkdf_label(const char* md, const Bytes& secret, const std::string& label, const Bytes& ctx, std::size_t len) {
    Bytes info;
    u16put(info, static_cast<unsigned>(len));
    info += vec8("tls13 " + label);
    info += vec8(ctx);
    return crypto::hkdf_expand(md, secret, info, len);
}

Bytes hash_of(const char* md, const Bytes& data) {
    if (std::strcmp(md, "SHA384") == 0) {
        unsigned char out[48];
        unsigned int n = 0;
        EVP_Digest(data.data(), data.size(), out, &n, EVP_sha384(), nullptr);
        return Bytes(reinterpret_cast<char*>(out), n);
    }
    return crypto::sha256(data);
}

// AES-256-GCM with a 32-byte nonce, as JLS uses it.
bool jls_gcm(bool seal, const Bytes& key, const Bytes& nonce, const Bytes& in, Bytes& out) {
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    bool ok = EVP_CipherInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr, seal ? 1 : 0) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(nonce.size()), nullptr) == 1 &&
              EVP_CipherInit_ex(ctx, nullptr, nullptr, reinterpret_cast<const unsigned char*>(key.data()),
                                reinterpret_cast<const unsigned char*>(nonce.data()), seal ? 1 : 0) == 1;
    const std::size_t body = seal ? in.size() : (in.size() >= 16 ? in.size() - 16 : 0);
    if (!seal && in.size() < 16) ok = false;
    out.assign(body + (seal ? 16 : 0), '\0');
    int n = 0, f = 0;
    if (ok && body)
        ok = EVP_CipherUpdate(ctx, reinterpret_cast<unsigned char*>(out.data()), &n,
                              reinterpret_cast<const unsigned char*>(in.data()), static_cast<int>(body)) == 1;
    if (ok && !seal)
        ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, const_cast<char*>(in.data() + body)) == 1;
    if (ok) ok = EVP_CipherFinal_ex(ctx, reinterpret_cast<unsigned char*>(out.data()) + n, &f) == 1;
    if (ok && seal) ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, out.data() + body) == 1;
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

// The TLS 1.2 / 1.1 downgrade canaries and the HelloRetryRequest suffix.
bool jls_forbidden_suffix(const Bytes& r) {
    static const char kHrrTail[] = "\x07\x9E\x09\xE2\xC8\xA8\x33\x9C";
    const Bytes tail = r.substr(r.size() - 8);
    return tail == Bytes("DOWNGRD\x01", 8) || tail == Bytes("DOWNGRD\x00", 8) || tail == Bytes(kHrrTail, 8);
}

}  // namespace

std::string jls_fake_random(const std::string& username, const std::string& password, const std::string& seed16,
                            const std::string& auth_data) {
    const Bytes nonce = crypto::sha256(username + auth_data);
    const Bytes key = crypto::sha256(password + auth_data);
    Bytes seed = seed16;
    for (;;) {
        Bytes out;
        if (!jls_gcm(true, key, nonce, seed, out)) throw std::runtime_error("tls: jls seal failed");
        if (!jls_forbidden_suffix(out)) return out;
        seed = crypto::random_bytes(16);
    }
}

bool jls_check_random(const std::string& username, const std::string& password, const std::string& random,
                      const std::string& auth_data) {
    if (random.size() != 32) return false;
    Bytes plain;
    return jls_gcm(false, crypto::sha256(password + auth_data), crypto::sha256(username + auth_data), random, plain) &&
           plain.size() == 16;
}

namespace {

class Reader {
public:
    explicit Reader(std::string_view d) : d_(d) {}
    bool empty() const { return off_ >= d_.size(); }
    std::size_t left() const { return d_.size() - off_; }
    std::size_t pos() const { return off_; }
    unsigned u8() {
        need(1);
        return static_cast<unsigned char>(d_[off_++]);
    }
    unsigned u16() {
        need(2);
        unsigned v = be16(d_.data() + off_);
        off_ += 2;
        return v;
    }
    std::size_t u24() {
        need(3);
        std::size_t v = (std::size_t(static_cast<unsigned char>(d_[off_])) << 16) |
                        (std::size_t(static_cast<unsigned char>(d_[off_ + 1])) << 8) | static_cast<unsigned char>(d_[off_ + 2]);
        off_ += 3;
        return v;
    }
    std::string_view bytes(std::size_t n) {
        need(n);
        auto v = d_.substr(off_, n);
        off_ += n;
        return v;
    }

private:
    void need(std::size_t n) const {
        if (off_ + n > d_.size()) fail("tls: truncated message");
    }
    std::string_view d_;
    std::size_t off_ = 0;
};

X509_STORE* root_store() {
    static std::once_flag once;
    static X509_STORE* store = nullptr;
    std::call_once(once, [] {
        store = X509_STORE_new();
        const auto pem = ms::resources::ca_certificates;
        BIO* bio = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
        while (X509* cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr)) {
            X509_STORE_add_cert(store, cert);
            X509_free(cert);
        }
        BIO_free(bio);
        X509_STORE_set_default_paths(store);
        ERR_clear_error();
    });
    return store;
}


bool is_ip(const std::string& s) {
    return s.find(':') != std::string::npos || s.find_first_not_of("0123456789.") == std::string::npos;
}

X509* der_to_x509(const Bytes& der) {
    const unsigned char* p = reinterpret_cast<const unsigned char*>(der.data());
    return d2i_X509(nullptr, &p, static_cast<long>(der.size()));
}

}  // namespace

void tls_verify_chain(const std::vector<std::string>& chain, const std::string& host) {
    if (chain.empty()) fail("tls: empty certificate chain");
    X509* leaf = der_to_x509(chain.front());
    STACK_OF(X509)* inter = sk_X509_new_null();
    for (std::size_t i = 1; i < chain.size(); ++i)
        if (X509* c = der_to_x509(chain[i])) sk_X509_push(inter, c);
    X509_STORE_CTX* ctx = X509_STORE_CTX_new();
    bool ok = leaf && X509_STORE_CTX_init(ctx, root_store(), leaf, inter) == 1;
    if (ok && !host.empty()) {
        X509_VERIFY_PARAM* p = X509_STORE_CTX_get0_param(ctx);
        if (is_ip(host)) X509_VERIFY_PARAM_set1_ip_asc(p, host.c_str());
        else X509_VERIFY_PARAM_set1_host(p, host.c_str(), 0);
    }
    int vr = X509_V_OK;
    if (ok) {
        ok = X509_verify_cert(ctx) == 1;
        if (!ok) vr = X509_STORE_CTX_get_error(ctx);
    }
    X509_STORE_CTX_free(ctx);
    sk_X509_pop_free(inter, X509_free);
    X509_free(leaf);
    ERR_clear_error();
    if (!ok) fail(std::string("tls: failed to verify certificate: ") + X509_verify_cert_error_string(vr));
}

void tls_verify_signature(const std::string& leaf_der, unsigned scheme, std::string_view content,
                          std::string_view sig, bool tls12) {
    X509* leaf = der_to_x509(leaf_der);
    if (!leaf) fail("tls: bad certificate");
    EVP_PKEY* key = X509_get_pubkey(leaf);
    X509_free(leaf);
    if (!key) fail("tls: missing certificate public key");
    if ((EVP_PKEY_get_id(key) == EVP_PKEY_ED25519) != (scheme == 0x0807)) {
        EVP_PKEY_free(key);
        fail("tls: wrong signature scheme for the certificate key");
    }
    const EVP_MD* md = nullptr;
    bool pss = false, ok_scheme = true;
    switch (scheme) {
        case 0x0403: md = EVP_sha256(); break;
        case 0x0503: md = EVP_sha384(); break;
        case 0x0603: md = EVP_sha512(); break;
        case 0x0804: md = EVP_sha256(); pss = true; break;
        case 0x0805: md = EVP_sha384(); pss = true; break;
        case 0x0806: md = EVP_sha512(); pss = true; break;
        case 0x0807: md = nullptr; break;
        // TLS 1.2 ServerKeyExchange also allows PKCS #1 v1.5 and SHA-1.
        case 0x0401: md = EVP_sha256(); ok_scheme = tls12; break;
        case 0x0501: md = EVP_sha384(); ok_scheme = tls12; break;
        case 0x0601: md = EVP_sha512(); ok_scheme = tls12; break;
        case 0x0201: case 0x0203: md = EVP_sha1(); ok_scheme = tls12; break;
        default: ok_scheme = false;
    }
    if (!ok_scheme) {
        EVP_PKEY_free(key);
        fail("tls: unsupported signature scheme");
    }
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    EVP_PKEY_CTX* pctx = nullptr;
    bool ok = EVP_DigestVerifyInit(ctx, &pctx, md, nullptr, key) == 1;
    if (ok && pss) {
        ok = EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) > 0 &&
             EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, RSA_PSS_SALTLEN_DIGEST) > 0;
    }
    ok = ok && EVP_DigestVerify(ctx, reinterpret_cast<const unsigned char*>(sig.data()), sig.size(),
                                reinterpret_cast<const unsigned char*>(content.data()), content.size()) == 1;
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(key);
    ERR_clear_error();
    if (!ok) fail(tls12 ? "tls: bad ServerKeyExchange signature" : "tls: bad CertificateVerify signature");
}

namespace {

class Conn final : public MiniTlsConn {
public:
    Conn(net::StreamPtr inner, MiniTlsOptions opt) : inner_(std::move(inner)), opt_(std::move(opt)) {}

    void handshake(Deadline dl) {
        send_client_hello(dl);
        read_server_hello(dl);
        if (v12_) return handshake12(dl);
        read_encrypted_handshake(dl);
    }

    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        if (!n) return 0;
        while (plain_pos_ >= plain_.size()) {
            plain_.clear();
            plain_pos_ = 0;
            if (eof_) return 0;
            std::uint8_t type = 0;
            Bytes body;
            if (!read_record(dl, type, body, true)) {
                eof_ = true;
                return 0;
            }
            if (type == kAppData) {
                plain_ = std::move(body);
            } else if (type == kHandshake) {
                handle_post_handshake(body, dl);
            } else if (type == kAlert) {
                eof_ = true;
                if (body.size() >= 2 && body[1] == 0) return 0;  // close_notify
                fail("tls: alert " + std::to_string(body.size() >= 2 ? static_cast<unsigned char>(body[1]) : 0));
            }
        }
        std::size_t k = std::min(n, plain_.size() - plain_pos_);
        std::memcpy(buf, plain_.data() + plain_pos_, k);
        plain_pos_ += k;
        return k;
    }

    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        const char* p = static_cast<const char*>(buf);
        Bytes out;
        while (n > 0) {
            std::size_t chunk = std::min<std::size_t>(n, 16384);
            out += seal_record(kAppData, std::string_view(p, chunk));
            p += chunk;
            n -= chunk;
        }
        inner_->write_all(out, dl);
    }

    void close() override { inner_->close(); }
    std::string remote_address() const override { return inner_->remote_address(); }
    std::string negotiated_alpn() const override { return alpn_; }
    net::Stream& inner() override { return *inner_; }
    void interrupt() override { inner_->interrupt(); }
    std::vector<std::string> peer_certificates() const override { return peer_chain_; }
    std::string take_unconsumed() override {
        // Vision may switch to the inner stream partway through a read.
        Bytes o = plain_.substr(plain_pos_);
        o += raw_;
        plain_.clear();
        plain_pos_ = 0;
        raw_.clear();
        return o;
    }
    std::string server_random() const override { return server_random_; }
    bool first_record_unmasked() const override { return first_record_unmasked_; }
    std::string client_finished_record() const override { return client_finished_record_; }
    bool open_record(const std::string& record, std::uint8_t& type, std::string& body) override {
        if (record.size() < 5 || static_cast<std::uint8_t>(record[0]) != kAppData) return false;
        Bytes plain;
        if (!rkey_->open(nonce(riv_, rseq_), std::string_view(record).substr(5), plain, std::string_view(record).substr(0, 5)))
            return false;
        ++rseq_;
        std::size_t end = plain.size();
        while (end > 0 && plain[end - 1] == 0) --end;
        if (end == 0) return false;
        type = static_cast<std::uint8_t>(plain[end - 1]);
        plain.resize(end - 1);
        // A KeyUpdate changes the read keys; no reply is sent, since the
        // caller owns the write side (Restls never writes real TLS records).
        if (type == kHandshake && plain.size() == 5 && plain[0] == 24) {
            s_ap_ = hkdf_label(suite_->md, s_ap_, "traffic upd", {}, suite_->hash_len);
            set_read_keys(s_ap_);
        }
        body = std::move(plain);
        return true;
    }

private:
    // ---------------------------------------------------------- handshake
    // A ClientHello structure (no handshake header) with the given random,
    // server name, legacy session ID and extra extensions. An inner ECH
    // hello offers TLS 1.3 only, as servers require.
    Bytes build_hello(const Bytes& random, const std::string& sni, const Bytes& sid, const std::vector<Bytes>& extra,
                      bool pad, bool tls13_only = false) const {
        const bool b = opt_.browser_like;
        Bytes suites;
        if (b) u16put(suites, grease_);
        for (unsigned s : {0x1301u, 0x1302u, 0x1303u, 0xc02bu, 0xc02fu, 0xc02cu, 0xc030u, 0xcca9u, 0xcca8u, 0xc013u,
                           0xc014u, 0x009cu, 0x009du, 0x002fu, 0x0035u})
            u16put(suites, s);

        std::vector<Bytes> exts;
        if (!sni.empty() && !is_ip(sni)) {
            Bytes sn;
            u8put(sn, 0);
            sn += vec16(sni);
            exts.push_back(ext(0x0000, vec16(sn)));
        }
        exts.push_back(ext(0x0017, {}));                  // extended_master_secret
        exts.push_back(ext(0xff01, Bytes(1, '\0')));      // renegotiation_info
        {
            Bytes g;
            if (b) u16put(g, grease_);
            for (unsigned v : {0x001du, 0x0017u, 0x0018u}) u16put(g, v);
            exts.push_back(ext(0x000a, vec16(g)));         // supported_groups
        }
        exts.push_back(ext(0x000b, vec8(Bytes(1, '\0'))));  // ec_point_formats: uncompressed
        exts.push_back(ext(0x0023, {}));                   // session_ticket
        if (!opt_.alpn.empty()) {
            Bytes a;
            for (const auto& p : opt_.alpn) {
                if (p.empty() || p.size() > 255) fail("tls: invalid ALPN length");
                a += vec8(p);
            }
            exts.push_back(ext(0x0010, vec16(a)));
        }
        {
            Bytes st;
            u8put(st, 1);
            u16put(st, 0);
            u16put(st, 0);
            exts.push_back(ext(0x0005, st));               // status_request
        }
        {
            Bytes sa;
            for (unsigned v : {0x0403u, 0x0804u, 0x0401u, 0x0503u, 0x0805u, 0x0501u, 0x0806u, 0x0601u, 0x0807u})
                u16put(sa, v);
            exts.push_back(ext(0x000d, vec16(sa)));        // signature_algorithms
        }
        exts.push_back(ext(0x0012, {}));                   // signed_certificate_timestamp
        {
            Bytes ks;
            if (b) {
                u16put(ks, grease_);
                ks += vec16(Bytes(1, '\0'));
            }
            u16put(ks, 0x001d);
            ks += vec16(kp_.pub);
            exts.push_back(ext(0x0033, vec16(ks)));        // key_share
        }
        exts.push_back(ext(0x002d, vec8(Bytes(1, '\x01'))));  // psk_key_exchange_modes: psk_dhe_ke
        {
            Bytes sv;
            if (b) u16put(sv, grease_);
            u16put(sv, 0x0304);
            if (!tls13_only) u16put(sv, 0x0303);
            exts.push_back(ext(0x002b, vec8(sv)));         // supported_versions
        }
        for (const auto& e : extra) exts.push_back(e);
        Bytes all;
        if (b) all += ext(grease_, {});
        for (auto& e : exts) all += e;
        if (b) all += ext(grease2_, Bytes(1, '\0'));

        Bytes body;
        u16put(body, 0x0303);
        body += random;
        body += vec8(sid);
        body += vec16(suites);
        body += vec8(Bytes(1, '\0'));  // null compression
        // Padding (RFC 7685) to make the hello at least 512 bytes, like browsers.
        std::size_t hello_len = 4 + body.size() + 2 + all.size();
        if (hello_len > 16384) fail("tls: ClientHello too large for one record");
        if (b && pad && hello_len < 512) {
            std::size_t p = 512 - hello_len;
            p = p >= 4 ? p - 4 : 0;
            all += ext(0x0015, Bytes(p, '\0'));
        }
        body += vec16(all);
        return body;
    }

    static Bytes handshake_message(unsigned type, const Bytes& body) {
        Bytes msg;
        u8put(msg, type);
        u24put(msg, body.size());
        return msg + body;
    }

    void send_client_hello(Deadline dl) {
        const Bytes random = crypto::random_bytes(32);
        kp_ = crypto::x25519_generate();
        const unsigned gidx = static_cast<unsigned char>(crypto::random_bytes(1)[0]) % 16;
        grease_ = 0x0a0a + 0x1010 * gidx;
        grease2_ = 0x0a0a + 0x1010 * ((gidx + 1) % 16);

        Bytes msg;
        if (!opt_.ech_config_list.empty()) {
            msg = ech_client_hello(random);
        } else {
            msg = handshake_message(1, build_hello(random, opt_.sni, Bytes(32, '\0'), {}, true));
            const std::size_t sid_off = 4 + 2 + 32 + 1;  // offset of session ID in the handshake message
            session_id_ = opt_.session_id ? opt_.session_id(msg, random, kp_.priv, kp_.pub) : crypto::random_bytes(32);
            if (session_id_.size() != 32) fail("tls: session id must be 32 bytes");
            std::memcpy(msg.data() + sid_off, session_id_.data(), 32);
            if (opt_.jls) {
                if (opt_.session_id) fail("tls: jls cannot be combined with a custom session ID");
                Bytes auth = msg;
                std::memset(auth.data() + 6, 0, 32);
                const Bytes fake = jls_fake_random(opt_.jls_username, opt_.jls_password, random.substr(0, 16), auth);
                std::memcpy(msg.data() + 6, fake.data(), 32);
            }
            transcript_ += msg;
        }

        Bytes rec;
        u8put(rec, kHandshake);
        u16put(rec, 0x0301);
        rec += vec16(msg);
        inner_->write_all(rec, dl);
    }

    // Builds ClientHelloInner (kept for the transcript) and returns the
    // ClientHelloOuter that carries it encrypted (RFC 9849 section 6.1).
    Bytes ech_client_hello(const Bytes& outer_random) {
        if (opt_.session_id) fail("tls: ECH cannot be combined with a custom session ID");
        if (opt_.jls) fail("tls: jls cannot be used with encrypted client hello");
        const auto choice = pick_ech_config(opt_.ech_config_list);
        if (!choice) fail("ECH: the ECHConfigList contains no supported config");
        session_id_ = crypto::random_bytes(32);
        inner_random_ = crypto::random_bytes(32);

        const std::vector<Bytes> inner_ext{ext(0xfe0d, Bytes(1, '\x01'))};  // ech: inner
        const Bytes inner = build_hello(inner_random_, opt_.sni, session_id_, inner_ext, false, true);
        inner_hello_ = handshake_message(1, inner);

        // EncodedClientHelloInner: no legacy session ID, then zero padding.
        Bytes encoded = inner.substr(0, 34) + Bytes(1, '\0') + inner.substr(34 + 1 + 32);
        std::size_t pad = 0;
        if (!opt_.sni.empty() && !is_ip(opt_.sni))
            pad = choice->max_name_length > opt_.sni.size() ? choice->max_name_length - opt_.sni.size() : 0;
        else
            pad = choice->max_name_length + 9u;
        pad += 31 - ((encoded.size() + pad - 1) % 32);
        encoded += Bytes(pad, '\0');

        Bytes info("tls ech");
        info.push_back('\0');
        info += choice->config;
        Bytes enc;
        auto ctx = hpke::setup_base_sender(choice->kdf, choice->aead, choice->public_key, info, enc);

        Bytes outer_ext;
        u8put(outer_ext, 0);  // outer
        u16put(outer_ext, choice->kdf);
        u16put(outer_ext, choice->aead);
        u8put(outer_ext, choice->config_id);
        outer_ext += vec16(enc);
        outer_ext += vec16(Bytes(encoded.size() + 16, '\0'));
        Bytes outer = build_hello(outer_random, choice->public_name, session_id_, {ext(0xfe0d, outer_ext)}, true);
        const auto at = outer.find(enc);
        if (at == Bytes::npos) fail("tls: ECH encoding error");
        const std::size_t payload_off = at + enc.size() + 2;
        // The AAD is the outer hello with the payload zeroed.
        const Bytes payload = ctx.seal(outer, encoded);
        if (payload_off + payload.size() > outer.size()) fail("tls: ECH encoding error");
        std::memcpy(outer.data() + payload_off, payload.data(), payload.size());
        return handshake_message(1, outer);
    }

    // Reads the next handshake message (from plaintext records before keys,
    // encrypted records after).
    Bytes next_handshake_message(Deadline dl) {
        for (;;) {
            if (hs_buf_.size() >= 4) {
                const std::size_t len = (std::size_t(static_cast<unsigned char>(hs_buf_[1])) << 16) |
                                        (std::size_t(static_cast<unsigned char>(hs_buf_[2])) << 8) |
                                        static_cast<unsigned char>(hs_buf_[3]);
                if (len > 1024 * 1024) fail("tls: handshake message too large");
                if (hs_buf_.size() >= 4 + len) {
                    Bytes m = hs_buf_.substr(0, 4 + len);
                    hs_buf_.erase(0, 4 + len);
                    return m;
                }
            }
            std::uint8_t type = 0;
            Bytes body;
            if (!read_record(dl, type, body, have_hs_keys_)) fail("tls: connection closed during handshake");
            if (type == kCcs) continue;
            if (type == kAlert) fail("tls: handshake alert " + std::to_string(body.size() >= 2 ? static_cast<unsigned char>(body[1]) : 0));
            if (type != kHandshake) fail("tls: unexpected record type " + std::to_string(type));
            hs_buf_ += body;
        }
    }

    void read_server_hello(Deadline dl) {
        Bytes msg = next_handshake_message(dl);
        if (static_cast<unsigned char>(msg[0]) != 2) fail("tls: expected ServerHello");
        Reader r(std::string_view(msg).substr(4));
        if (r.u16() != 0x0303) fail("tls: bad ServerHello legacy version");
        server_random_ = Bytes(r.bytes(32));
        static const char kHrr[] = "\xCF\x21\xAD\x74\xE5\x9A\x61\x11\xBE\x1D\x8C\x02\x1E\x65\xB8\x91\xC2\xA2\x11\x16\x7A\xBB\x8C\x5E\x07\x9E\x09\xE2\xC8\xA8\x33\x9C";
        if (server_random_ == Bytes(kHrr, 32)) fail("tls: HelloRetryRequest is not supported");
        if (opt_.jls) {
            Bytes auth = msg;
            std::memset(auth.data() + 6, 0, 32);
            if (!jls_check_random(opt_.jls_username, opt_.jls_password, server_random_, auth))
                fail("tls: jls authentication failed");
            jls_ok_ = true;
        }
        const Bytes echoed(r.bytes(r.u8()));
        const unsigned suite = r.u16();
        if (opt_.tls12 && inner_hello_.empty() && !opt_.jls && !is_tls13_hello(msg)) return server_hello12(msg, suite);
        if (echoed != session_id_) fail("tls: invalid ServerHello session id echo");
        if (r.u8() != 0) fail("tls: unsupported compression method");
        Bytes server_pub;
        unsigned version = 0;
        if (!r.empty()) {
            Reader e(r.bytes(r.u16()));
            while (!e.empty()) {
                const unsigned t = e.u16();
                Reader v(e.bytes(e.u16()));
                if (t == 0x002b) {
                    if (version || v.left() != 2) fail("tls: invalid supported_versions");
                    version = v.u16();
                } else if (t == 0x0033) {
                    if (!server_pub.empty()) fail("tls: duplicate key_share");
                    const unsigned group = v.u16();
                    if (group != 0x001d) fail("tls: server chose an unsupported key exchange group");
                    server_pub = Bytes(v.bytes(v.u16()));
                    if (!v.empty() || server_pub.size() != 32) fail("tls: invalid key_share");
                }
            }
        }
        if (!r.empty() || !hs_buf_.empty()) fail("tls: trailing ServerHello data");
        if (version != 0x0304) fail("tls: server does not speak TLS 1.3");
        for (const auto& s : kSuites)
            if (s.id == suite) suite_ = &s;
        if (!suite_ || server_pub.size() != 32) fail("tls: unsupported cipher suite or key share");
        if (!inner_hello_.empty()) {
            // The server signals acceptance in the last 8 bytes of its
            // random; the handshake then continues from ClientHelloInner.
            Bytes conf = msg;
            std::memset(conf.data() + 4 + 2 + 24, 0, 8);
            const char* md = suite_->md;
            const Bytes prk = crypto::hkdf_extract(md, {}, inner_random_);
            const Bytes expect =
                hkdf_label(md, prk, "ech accept confirmation", hash_of(md, inner_hello_ + conf), 8);
            if (CRYPTO_memcmp(expect.data(), server_random_.data() + 24, 8) != 0)
                fail("ECH: the server rejected the encrypted ClientHello");
            transcript_ = inner_hello_;
        }
        transcript_ += msg;

        const Bytes shared = crypto::x25519_shared(kp_.priv, server_pub);
        if (shared.empty()) fail("tls: bad server key share");
        const char* md = suite_->md;
        const Bytes zero(suite_->hash_len, '\0');
        const Bytes early = crypto::hkdf_extract(md, zero, zero);
        const Bytes derived = hkdf_label(md, early, "derived", hash_of(md, {}), suite_->hash_len);
        hs_secret_ = crypto::hkdf_extract(md, derived, shared);
        const Bytes th = hash_of(md, transcript_);
        c_hs_ = hkdf_label(md, hs_secret_, "c hs traffic", th, suite_->hash_len);
        s_hs_ = hkdf_label(md, hs_secret_, "s hs traffic", th, suite_->hash_len);
        set_read_keys(s_hs_);
        set_write_keys(c_hs_);
        have_hs_keys_ = true;
    }

    void read_encrypted_handshake(Deadline dl) {
        std::vector<Bytes> chain;
        // No PSK or client authentication: the full TLS 1.3 server flight
        // must include CertificateVerify, regardless of how trust is set.
        for (unsigned expected : {8u, 11u, 15u, 20u}) {
            Bytes msg = next_handshake_message(dl);
            const unsigned type = static_cast<unsigned char>(msg[0]);
            if (type == 13) fail("tls: client certificates are not supported");
            if (type == 25) fail("tls: compressed certificates are not supported");
            if (type != expected) fail("tls: unexpected handshake message " + std::to_string(type));
            Reader r(std::string_view(msg).substr(4));
            if (type == 8) {  // EncryptedExtensions
                Reader e(r.bytes(r.u16()));
                while (!e.empty()) {
                    const unsigned t = e.u16();
                    Reader v(e.bytes(e.u16()));
                    if (t == 0x0010) {
                        const unsigned n = v.u16();
                        if (n != v.left() || !alpn_.empty()) fail("tls: malformed ALPN");
                        alpn_ = Bytes(v.bytes(v.u8()));
                        if (!v.empty() || std::find(opt_.alpn.begin(), opt_.alpn.end(), alpn_) == opt_.alpn.end())
                            fail("tls: invalid ALPN selection");
                    }
                }
            } else if (type == 11) {  // Certificate
                if (r.u8() != 0) fail("tls: unexpected certificate request context");
                Reader list(r.bytes(r.u24()));
                while (!list.empty()) {
                    const auto cert = list.bytes(list.u24());
                    if (cert.empty() || chain.size() >= 64) fail("tls: invalid certificate list");
                    chain.emplace_back(cert);
                    list.bytes(list.u16());
                }
                for (const auto& c : chain) peer_chain_.emplace_back(c.begin(), c.end());
                // A JLS-authenticated server sends a camouflage certificate.
                if (!jls_ok_) check_chain(chain);
            } else if (type == 15) {  // CertificateVerify
                const unsigned scheme = r.u16();
                const std::string_view sig = r.bytes(r.u16());
                if (!jls_ok_) verify_signature(chain.front(), scheme, sig);
            } else if (type == 20) {  // Finished
                const char* md = suite_->md;
                const Bytes fk = hkdf_label(md, s_hs_, "finished", {}, suite_->hash_len);
                const Bytes expect = crypto::hmac(md, fk, hash_of(md, transcript_));
                if (expect.size() != suite_->hash_len || r.left() != expect.size() ||
                    CRYPTO_memcmp(r.bytes(expect.size()).data(), expect.data(), expect.size()) != 0)
                    fail("tls: bad server Finished");
                if (!hs_buf_.empty()) fail("tls: trailing handshake data after Finished");
            }
            if (!r.empty()) fail("tls: trailing data in handshake message");
            transcript_ += msg;
        }
        const char* md = suite_->md;
        const Bytes th = hash_of(md, transcript_);
        const Bytes derived = hkdf_label(md, hs_secret_, "derived", hash_of(md, {}), suite_->hash_len);
        const Bytes master = crypto::hkdf_extract(md, derived, Bytes(suite_->hash_len, '\0'));
        c_ap_ = hkdf_label(md, master, "c ap traffic", th, suite_->hash_len);
        s_ap_ = hkdf_label(md, master, "s ap traffic", th, suite_->hash_len);

        const Bytes fk = hkdf_label(md, c_hs_, "finished", {}, suite_->hash_len);
        Bytes fin;
        u8put(fin, 20);
        u24put(fin, suite_->hash_len);
        fin += crypto::hmac(md, fk, th);
        Bytes out("\x14\x03\x03\x00\x01\x01", 6);  // middlebox-compat ChangeCipherSpec
        client_finished_record_ = seal_record(kHandshake, fin);
        out += client_finished_record_;
        inner_->write_all(out, dl);
        set_read_keys(s_ap_);
        set_write_keys(c_ap_);
    }

    // ------------------------------------------------------------ TLS 1.2
    // Whether a ServerHello negotiates TLS 1.3 (supported_versions).
    static bool is_tls13_hello(const Bytes& msg) {
        Reader r(std::string_view(msg).substr(4));
        r.u16();
        r.bytes(32);
        r.bytes(r.u8());
        r.u16();
        r.u8();
        if (r.empty()) return false;
        Reader e(r.bytes(r.u16()));
        while (!e.empty()) {
            const unsigned t = e.u16();
            Reader v(e.bytes(e.u16()));
            if (t == 0x002b) return v.left() == 2 && v.u16() == 0x0304;
        }
        return false;
    }

    void server_hello12(const Bytes& msg, unsigned suite_id) {
        Reader r(std::string_view(msg).substr(4));
        r.u16();
        r.bytes(32);
        r.bytes(r.u8());
        r.u16();
        if (r.u8() != 0) fail("tls: unsupported compression method");
        if (!r.empty()) {
            Reader e(r.bytes(r.u16()));
            while (!e.empty()) {
                const unsigned t = e.u16();
                Reader v(e.bytes(e.u16()));
                if (t == 0x0017) {
                    ems_ = true;
                } else if (t == 0x0023) {
                    ticket_ = true;
                } else if (t == 0x0010) {
                    const unsigned n = v.u16();
                    if (n != v.left() || !alpn_.empty()) fail("tls: malformed ALPN");
                    alpn_ = Bytes(v.bytes(v.u8()));
                    if (!v.empty() || std::find(opt_.alpn.begin(), opt_.alpn.end(), alpn_) == opt_.alpn.end())
                        fail("tls: invalid ALPN selection");
                }
            }
        }
        if (!r.empty() || !hs_buf_.empty()) fail("tls: trailing ServerHello data");
        for (const auto& su : kSuites12)
            if (su.id == suite_id) suite12_ = &su;
        if (!suite12_) fail("tls: server chose an unsupported cipher suite");
        transcript_ += msg;
        v12_ = true;
    }

    Bytes seal12(std::uint8_t type, std::string_view data) {
        Bytes expl;
        if (w12_.gcm) put_be64(expl, w12_.seq);  // Go: the sequence number
        const Bytes ct = w12_.key->seal(w12_.nonce(expl), data, w12_.aad(type, data.size()));
        ++w12_.seq;
        Bytes rec;
        u8put(rec, type);
        u16put(rec, 0x0303);
        u16put(rec, static_cast<unsigned>(expl.size() + ct.size()));
        return rec + expl + ct;
    }

    bool open12(std::uint8_t type, std::string_view body, Bytes& plain) {
        std::string_view expl;
        if (r12_.gcm) {
            if (body.size() < 8) return false;
            expl = body.substr(0, 8);
            body.remove_prefix(8);
        }
        if (body.size() < 16) return false;
        if (!r12_.key->open(r12_.nonce(expl), body, plain, r12_.aad(type, body.size() - 16))) return false;
        ++r12_.seq;
        return true;
    }

    void handshake12(Deadline dl) {
        const char* md = suite12_->md;
        std::vector<Bytes> chain;
        unsigned curve = 0;
        Bytes server_pub;
        const Bytes client_random = transcript_.substr(6, 32);
        for (;;) {
            const Bytes m = next_handshake_message(dl);
            const unsigned type = static_cast<unsigned char>(m[0]);
            Reader b(std::string_view(m).substr(4));
            if (type == 11) {
                Reader list(b.bytes(b.u24()));
                while (!list.empty()) {
                    const auto cert = list.bytes(list.u24());
                    if (cert.empty() || chain.size() >= 64) fail("tls: invalid certificate list");
                    chain.emplace_back(cert);
                }
                for (const auto& c : chain) peer_chain_.emplace_back(c.begin(), c.end());
                check_chain(chain);
            } else if (type == 12) {
                const std::size_t start = b.pos();
                if (b.u8() != 3) fail("tls: unsupported ServerKeyExchange curve type");
                curve = b.u16();
                server_pub = Bytes(b.bytes(b.u8()));
                const Bytes params(std::string_view(m).substr(4 + start, b.pos() - start));
                const unsigned scheme = b.u16();
                const std::string_view sig = b.bytes(b.u16());
                if (chain.empty()) fail("tls: ServerKeyExchange before Certificate");
                tls_verify_signature(chain.front(), scheme, client_random + server_random_ + params, sig, true);
            } else if (type == 13) {
                fail("tls: client certificates are not supported");
            } else if (type == 14) {
                transcript_ += m;
                break;
            } else if (type != 22) {
                fail("tls: unexpected handshake message " + std::to_string(type));
            }
            transcript_ += m;
        }
        if (curve == 0) fail("tls: missing ServerKeyExchange");
        Bytes my_pub;
        const Bytes pms = ecdhe12(curve, server_pub, my_pub);
        const Bytes cke = handshake_message(16, vec8(my_pub));
        transcript_ += cke;
        const Bytes master = ems_ ? prf12(md, pms, "extended master secret", hash_of(md, transcript_), 48)
                                  : prf12(md, pms, "master secret", client_random + server_random_, 48);
        const std::size_t kl = suite12_->key_len, il = suite12_->iv_len;
        const Bytes kb = prf12(md, master, "key expansion", server_random_ + client_random, 2 * kl + 2 * il);
        w12_.key = crypto::make_aead(suite12_->aead, kb.substr(0, kl));
        r12_.key = crypto::make_aead(suite12_->aead, kb.substr(kl, kl));
        w12_.iv = kb.substr(2 * kl, il);
        r12_.iv = kb.substr(2 * kl + il, il);
        w12_.gcm = r12_.gcm = suite12_->gcm;
        const Bytes fin = handshake_message(20, prf12(md, master, "client finished", hash_of(md, transcript_), 12));
        transcript_ += fin;
        Bytes cke_rec;
        u8put(cke_rec, kHandshake);
        u16put(cke_rec, 0x0303);
        cke_rec += vec16(cke);
        client_finished_record_ = seal12(kHandshake, fin);
        inner_->write_all(cke_rec + Bytes("\x14\x03\x03\x00\x01\x01", 6) + client_finished_record_, dl);

        // (NewSessionTicket), ChangeCipherSpec, then the encrypted Finished.
        bool ccs = false;
        for (;;) {
            std::uint8_t type = 0;
            Bytes body;
            if (!read_record(dl, type, body, false)) fail("tls: connection closed during handshake");
            if (type == kAlert) fail("tls: handshake alert " + std::to_string(body.size() >= 2 ? static_cast<unsigned char>(body[1]) : 0));
            if (!ccs && type == kCcs) {
                if (!hs_buf_.empty()) fail("tls: partial handshake message before ChangeCipherSpec");
                ccs = true;
                continue;
            }
            if (type != kHandshake) fail("tls: unexpected record type " + std::to_string(type));
            if (!ccs) {
                hs_buf_ += body;
                while (hs_buf_.size() >= 4) {
                    const std::size_t len = (std::size_t(static_cast<unsigned char>(hs_buf_[1])) << 16) |
                                            (std::size_t(static_cast<unsigned char>(hs_buf_[2])) << 8) |
                                            static_cast<unsigned char>(hs_buf_[3]);
                    if (hs_buf_.size() < 4 + len) break;
                    if (hs_buf_[0] != 4 || !ticket_) fail("tls: unexpected handshake message before ChangeCipherSpec");
                    transcript_ += hs_buf_.substr(0, 4 + len);
                    hs_buf_.erase(0, 4 + len);
                }
                continue;
            }
            Bytes plain;
            if (!open12(kHandshake, body, plain)) fail("tls: record authentication failed");
            const Bytes expect =
                handshake_message(20, prf12(md, master, "server finished", hash_of(md, transcript_), 12));
            if (plain.size() != expect.size() || CRYPTO_memcmp(plain.data(), expect.data(), expect.size()) != 0)
                fail("tls: bad server Finished");
            break;
        }
        v12_done_ = true;
    }

    void check_chain(const std::vector<Bytes>& chain) {
        if (chain.empty()) fail("tls: empty certificate chain");
        if (opt_.verify_chain) return opt_.verify_chain(chain);
        if (!opt_.pin_sha256.empty()) {
            Bytes want;
            std::string clean;
            for (char c : opt_.pin_sha256)
                if (c != ':' && c != ' ') clean.push_back(c);
            if (!crypto::unhex(clean, want) || crypto::sha256(chain.front()) != want)
                fail("tls: certificate fingerprint mismatch");
            return;
        }
        if (!opt_.verify) return;
        tls_verify_chain(chain, opt_.sni);
    }

    void verify_signature(const Bytes& leaf_der, unsigned scheme, std::string_view sig) {
        Bytes content(64, ' ');
        content += "TLS 1.3, server CertificateVerify";
        content.push_back('\0');
        content += hash_of(suite_->md, transcript_);
        tls_verify_signature(leaf_der, scheme, content, sig, false);
    }

    void handle_post_handshake(const Bytes& body, Deadline dl) {
        if (v12_) return;  // TLS 1.2: HelloRequest (renegotiation) is ignored
        hs_buf_ += body;
        while (hs_buf_.size() >= 4) {
            const std::size_t len = (std::size_t(static_cast<unsigned char>(hs_buf_[1])) << 16) |
                                    (std::size_t(static_cast<unsigned char>(hs_buf_[2])) << 8) |
                                    static_cast<unsigned char>(hs_buf_[3]);
            if (hs_buf_.size() < 4 + len) return;
            const unsigned type = static_cast<unsigned char>(hs_buf_[0]);
            const Bytes m = hs_buf_.substr(4, len);
            hs_buf_.erase(0, 4 + len);
            if (type == 24) {  // KeyUpdate
                if (m.size() != 1 || (m[0] != 0 && m[0] != 1)) fail("tls: invalid KeyUpdate");
                s_ap_ = hkdf_label(suite_->md, s_ap_, "traffic upd", {}, suite_->hash_len);
                set_read_keys(s_ap_);
                if (m[0] == 1) {
                    Bytes ku("\x18\x00\x00\x01\x00", 5);
                    inner_->write_all(seal_record(kHandshake, ku), dl);
                    c_ap_ = hkdf_label(suite_->md, c_ap_, "traffic upd", {}, suite_->hash_len);
                    set_write_keys(c_ap_);
                }
            }
            // NewSessionTicket (4) and others are ignored.
        }
    }

    // -------------------------------------------------------------- records
    void set_read_keys(const Bytes& secret) {
        rkey_ = crypto::make_aead(suite_->aead, hkdf_label(suite_->md, secret, "key", {}, suite_->key_len));
        riv_ = hkdf_label(suite_->md, secret, "iv", {}, 12);
        rseq_ = 0;
    }
    void set_write_keys(const Bytes& secret) {
        wkey_ = crypto::make_aead(suite_->aead, hkdf_label(suite_->md, secret, "key", {}, suite_->key_len));
        wiv_ = hkdf_label(suite_->md, secret, "iv", {}, 12);
        wseq_ = 0;
    }
    static Bytes nonce(const Bytes& iv, std::uint64_t seq) {
        Bytes n = iv;
        for (int i = 0; i < 8; ++i) n[11 - i] ^= static_cast<char>(seq >> (8 * i));
        return n;
    }

    Bytes seal_record(std::uint8_t type, std::string_view data) {
        if (v12_) return seal12(type, data);
        Bytes inner(data);
        inner.push_back(static_cast<char>(type));
        Bytes hdr;
        u8put(hdr, kAppData);
        u16put(hdr, 0x0303);
        u16put(hdr, static_cast<unsigned>(inner.size() + 16));
        Bytes ct = wkey_->seal(nonce(wiv_, wseq_++), inner, hdr);
        return hdr + ct;
    }

    // Reads one record; decrypts when `encrypted`. Returns false on EOF at a
    // record boundary.
    bool read_record(Deadline dl, std::uint8_t& type, Bytes& body, bool encrypted) {
        char buf[16384];
        while (raw_.size() < 5) {
            std::size_t got = inner_->read_some(buf, sizeof buf, dl);
            if (got == 0) {
                if (raw_.empty()) return false;
                fail("tls: truncated record");
            }
            raw_.append(buf, got);
        }
        const std::size_t len = be16(raw_.data() + 3);
        if (len > 16384 + 256) fail("tls: record too large");
        while (raw_.size() < 5 + len) {
            std::size_t got = inner_->read_some(buf, sizeof buf, dl);
            if (got == 0) fail("tls: truncated record");
            raw_.append(buf, got);
        }
        type = static_cast<std::uint8_t>(raw_[0]);
        const Bytes hdr = raw_.substr(0, 5);
        body = raw_.substr(5, len);
        raw_.erase(0, 5 + len);
        if (type == kCcs) {
            if ((!s_ap_.empty() || v12_done_) || body != "\x01") fail("tls: invalid ChangeCipherSpec");
            return true;
        }
        if (!encrypted) return true;
        if (v12_) {
            Bytes plain;
            if (!open12(type, body, plain)) fail("tls: record authentication failed");
            body = std::move(plain);
            return true;
        }
        if (type != kAppData) fail("tls: unexpected plaintext record");
        Bytes plain;
        if (opt_.first_record_mask && !first_record_seen_) {
            // Restls: the server XORs a MAC into the start of its first
            // encrypted record. Unmask; if that fails, the record came from
            // an ordinary server and must open as it is.
            first_record_seen_ = true;
            const Bytes mask = opt_.first_record_mask(server_random_);
            Bytes unmasked = body;
            for (std::size_t i = 0; i < mask.size() && i < unmasked.size(); ++i) unmasked[i] ^= mask[i];
            if (rkey_->open(nonce(riv_, rseq_), unmasked, plain, hdr)) {
                first_record_unmasked_ = true;
                ++rseq_;
            } else if (!rkey_->open(nonce(riv_, rseq_++), body, plain, hdr)) {
                fail("tls: record authentication failed");
            }
        } else if (!rkey_->open(nonce(riv_, rseq_++), body, plain, hdr)) {
            fail("tls: record authentication failed");
        }
        std::size_t end = plain.size();
        while (end > 0 && plain[end - 1] == 0) --end;
        if (end == 0) fail("tls: record without content type");
        type = static_cast<std::uint8_t>(plain[end - 1]);
        if (type != kAlert && type != kAppData && type != kHandshake) fail("tls: invalid inner content type");
        plain.resize(end - 1);
        body = std::move(plain);
        return true;
    }

    net::StreamPtr inner_;
    std::vector<std::string> peer_chain_;
    MiniTlsOptions opt_;
    Bytes session_id_, server_random_;
    bool jls_ok_ = false;
    bool first_record_seen_ = false, first_record_unmasked_ = false;
    Bytes client_finished_record_;
    Bytes inner_random_, inner_hello_;  // ECH
    unsigned grease_ = 0, grease2_ = 0;
    crypto::KeyPair kp_;
    Bytes transcript_, hs_buf_, raw_;
    const Suite* suite_ = nullptr;
    Bytes hs_secret_, c_hs_, s_hs_, c_ap_, s_ap_;
    crypto::AeadPtr rkey_, wkey_;
    Bytes riv_, wiv_;
    std::uint64_t rseq_ = 0, wseq_ = 0;
    bool have_hs_keys_ = false;
    std::string alpn_;
    bool v12_ = false, v12_done_ = false, ems_ = false, ticket_ = false;
    const Suite12* suite12_ = nullptr;
    Aead12 w12_, r12_;
    Bytes plain_;
    std::size_t plain_pos_ = 0;
    bool eof_ = false;
};

}  // namespace

net::StreamPtr minitls_client(net::StreamPtr inner, const MiniTlsOptions& opt, net::Deadline dl) {
    auto c = std::make_unique<Conn>(std::move(inner), opt);
    c->handshake(dl);
    return c;
}

std::optional<EchConfigChoice> pick_ech_config(const std::string& list) {
    Reader top(list);
    Reader configs(top.bytes(top.u16()));
    if (!top.empty()) fail("ECH: malformed ECHConfigList");
    std::optional<EchConfigChoice> pick;
    while (!configs.empty()) {
        const unsigned version = configs.u16();
        const std::string_view contents = configs.bytes(configs.u16());
        if (version != 0xfe0d || pick) continue;
        Reader c(contents);
        EchConfigChoice ch;
        ch.config_id = static_cast<std::uint8_t>(c.u8());
        const unsigned kem = c.u16();
        ch.public_key = std::string(c.bytes(c.u16()));
        Reader suites(c.bytes(c.u16()));
        bool have_suite = false;
        while (!suites.empty()) {
            const unsigned kdf = suites.u16(), aead = suites.u16();
            if (!have_suite && hpke::kdf_supported(static_cast<std::uint16_t>(kdf)) &&
                hpke::aead_supported(static_cast<std::uint16_t>(aead))) {
                ch.kdf = static_cast<std::uint16_t>(kdf);
                ch.aead = static_cast<std::uint16_t>(aead);
                have_suite = true;
            }
        }
        ch.max_name_length = static_cast<std::uint8_t>(c.u8());
        ch.public_name = std::string(c.bytes(c.u8()));
        Reader exts(c.bytes(c.u16()));
        bool mandatory = false;
        while (!exts.empty()) {
            if (exts.u16() & 0x8000) mandatory = true;
            exts.bytes(exts.u16());
        }
        if (!c.empty()) fail("ECH: malformed ECHConfig");
        if (kem != hpke::kKemX25519 || ch.public_key.size() != 32 || !have_suite || mandatory ||
            ch.public_name.empty())
            continue;
        Bytes whole;
        u16put(whole, version);
        whole += vec16(Bytes(contents));
        ch.config = std::move(whole);
        pick = std::move(ch);
    }
    return pick;
}

bool cert_ed25519_parts(const std::string& der, std::string& pub, std::string& sig) {
    const unsigned char* p = reinterpret_cast<const unsigned char*>(der.data());
    X509* x = d2i_X509(nullptr, &p, static_cast<long>(der.size()));
    if (!x) return false;
    bool ok = false;
    if (EVP_PKEY* k = X509_get0_pubkey(x); k && EVP_PKEY_get_id(k) == EVP_PKEY_ED25519) {
        unsigned char raw[32];
        std::size_t n = sizeof raw;
        if (p == reinterpret_cast<const unsigned char*>(der.data() + der.size()) &&
            EVP_PKEY_get_raw_public_key(k, raw, &n) == 1 && n == sizeof raw) {
            pub.assign(reinterpret_cast<char*>(raw), n);
            const ASN1_BIT_STRING* s = nullptr;
            X509_get0_signature(&s, nullptr, x);
            if (s) {
                sig.assign(reinterpret_cast<const char*>(ASN1_STRING_get0_data(s)), static_cast<std::size_t>(ASN1_STRING_length(s)));
                ok = true;
            }
        }
    }
    X509_free(x);
    return ok;
}

}  // namespace ms::proxy
