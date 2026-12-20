#include "proxy/ssh_keys.hpp"

#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/pem.h>

#include <array>
#include <cstring>
#include <mutex>

#include "proxy/crypto.hpp"
#include "proxy/encoding.hpp"

namespace ms::proxy::ssh {

// ------------------------------------------------------------- wire format

std::uint8_t Reader::u8() {
    if (!ok || off + 1 > d.size()) {
        ok = false;
        return 0;
    }
    return static_cast<std::uint8_t>(d[off++]);
}

std::uint32_t Reader::u32() {
    if (!ok || off + 4 > d.size()) {
        ok = false;
        return 0;
    }
    const auto* p = reinterpret_cast<const unsigned char*>(d.data() + off);
    off += 4;
    return (std::uint32_t{p[0]} << 24) | (std::uint32_t{p[1]} << 16) | (std::uint32_t{p[2]} << 8) | p[3];
}

std::string_view Reader::bytes(std::size_t n) {
    if (!ok || n > d.size() - off) {
        ok = false;
        return {};
    }
    auto v = d.substr(off, n);
    off += n;
    return v;
}

std::string_view Reader::str() {
    const std::uint32_t n = u32();
    return bytes(n);
}

Bytes Reader::mpint() {
    auto v = str();
    if (!v.empty() && (static_cast<unsigned char>(v[0]) & 0x80)) {
        ok = false;
        return {};
    }
    std::size_t i = 0;
    while (i < v.size() && v[i] == 0) ++i;
    return Bytes(v.substr(i));
}

std::vector<std::string> Reader::name_list() {
    std::vector<std::string> out;
    auto v = str();
    while (!v.empty()) {
        const auto c = v.find(',');
        out.emplace_back(v.substr(0, c));
        if (c == std::string_view::npos) break;
        v.remove_prefix(c + 1);
    }
    return out;
}

void put_u8(Bytes& b, std::uint8_t v) { b.push_back(static_cast<char>(v)); }
void put_u32(Bytes& b, std::uint32_t v) {
    const char x[4] = {static_cast<char>(v >> 24), static_cast<char>(v >> 16), static_cast<char>(v >> 8),
                       static_cast<char>(v)};
    b.append(x, 4);
}
void put_bool(Bytes& b, bool v) { put_u8(b, v ? 1 : 0); }
void put_str(Bytes& b, std::string_view s) {
    put_u32(b, static_cast<std::uint32_t>(s.size()));
    b.append(s);
}
void put_mpint(Bytes& b, std::string_view m) {
    while (!m.empty() && m[0] == 0) m.remove_prefix(1);
    if (!m.empty() && (static_cast<unsigned char>(m[0]) & 0x80)) {
        put_u32(b, static_cast<std::uint32_t>(m.size() + 1));
        b.push_back(0);
        b.append(m);
    } else {
        put_str(b, m);
    }
}
void put_name_list(Bytes& b, const std::vector<std::string>& names) {
    std::string s;
    for (const auto& n : names) {
        if (!s.empty()) s += ',';
        s += n;
    }
    put_str(b, s);
}

namespace {

// ---------------------------------------------------------------- OpenSSL

struct PkeyFree {
    void operator()(EVP_PKEY* p) const { EVP_PKEY_free(p); }
};
using Pkey = std::unique_ptr<EVP_PKEY, PkeyFree>;
struct BnFree {
    void operator()(BIGNUM* p) const { BN_free(p); }
};
using Bn = std::unique_ptr<BIGNUM, BnFree>;

Bn bn(std::string_view mag) {
    return Bn(BN_bin2bn(reinterpret_cast<const unsigned char*>(mag.data()), static_cast<int>(mag.size()), nullptr));
}

Bytes bn_bytes(const BIGNUM* b) {
    Bytes out(static_cast<std::size_t>(BN_num_bytes(b)), '\0');
    BN_bn2bin(b, reinterpret_cast<unsigned char*>(out.data()));
    return out;
}

const char* curve_ossl(std::string_view nist) {
    if (nist == "nistp256") return "P-256";
    if (nist == "nistp384") return "P-384";
    if (nist == "nistp521") return "P-521";
    return nullptr;
}

const EVP_MD* curve_md(std::string_view nist) {
    if (nist == "nistp256") return EVP_sha256();
    if (nist == "nistp384") return EVP_sha384();
    return EVP_sha512();
}

// Builds an EVP_PKEY from OSSL params; selection is EVP_PKEY_PUBLIC_KEY or
// EVP_PKEY_KEYPAIR.
Pkey from_data(const char* alg, OSSL_PARAM_BLD* bld, int selection) {
    Pkey out;
    OSSL_PARAM* params = OSSL_PARAM_BLD_to_param(bld);
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(nullptr, alg, nullptr);
    EVP_PKEY* pk = nullptr;
    if (params && ctx && EVP_PKEY_fromdata_init(ctx) == 1 && EVP_PKEY_fromdata(ctx, &pk, selection, params) == 1)
        out.reset(pk);
    EVP_PKEY_CTX_free(ctx);
    OSSL_PARAM_free(params);
    return out;
}

Pkey rsa_key(std::string_view n, std::string_view e, std::string_view d = {}, std::string_view p = {},
             std::string_view q = {}, std::string_view iqmp = {}) {
    OSSL_PARAM_BLD* bld = OSSL_PARAM_BLD_new();
    auto bn_n = bn(n), bn_e = bn(e);
    OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_N, bn_n.get());
    OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_E, bn_e.get());
    Bn bn_d, bn_p, bn_q, bn_iqmp, dmp1, dmq1;
    const bool priv = !d.empty();
    if (priv) {
        bn_d = bn(d), bn_p = bn(p), bn_q = bn(q), bn_iqmp = bn(iqmp);
        dmp1.reset(BN_new());
        dmq1.reset(BN_new());
        BN_CTX* bctx = BN_CTX_new();
        Bn t(BN_dup(bn_p.get()));
        BN_sub_word(t.get(), 1);
        BN_mod(dmp1.get(), bn_d.get(), t.get(), bctx);
        BN_copy(t.get(), bn_q.get());
        BN_sub_word(t.get(), 1);
        BN_mod(dmq1.get(), bn_d.get(), t.get(), bctx);
        BN_CTX_free(bctx);
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_D, bn_d.get());
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_FACTOR1, bn_p.get());
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_FACTOR2, bn_q.get());
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_EXPONENT1, dmp1.get());
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_EXPONENT2, dmq1.get());
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_COEFFICIENT1, bn_iqmp.get());
    }
    Pkey k = from_data("RSA", bld, priv ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY);
    OSSL_PARAM_BLD_free(bld);
    return k;
}

Pkey ec_key(std::string_view nist, std::string_view point, std::string_view priv = {}) {
    const char* group = curve_ossl(nist);
    if (!group) return {};
    OSSL_PARAM_BLD* bld = OSSL_PARAM_BLD_new();
    OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, group, 0);
    OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, point.data(), point.size());
    Bn d;
    if (!priv.empty()) {
        d = bn(priv);
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PRIV_KEY, d.get());
    }
    Pkey k = from_data("EC", bld, priv.empty() ? EVP_PKEY_PUBLIC_KEY : EVP_PKEY_KEYPAIR);
    OSSL_PARAM_BLD_free(bld);
    return k;
}

bool digest_verify(EVP_PKEY* pk, const EVP_MD* md, std::string_view data, std::string_view sig) {
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    bool ok = EVP_DigestVerifyInit(ctx, nullptr, md, nullptr, pk) == 1 &&
              EVP_DigestVerify(ctx, reinterpret_cast<const unsigned char*>(sig.data()), sig.size(),
                               reinterpret_cast<const unsigned char*>(data.data()), data.size()) == 1;
    EVP_MD_CTX_free(ctx);
    return ok;
}

Bytes digest_sign(EVP_PKEY* pk, const EVP_MD* md, std::string_view data) {
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    Bytes out;
    std::size_t len = 0;
    if (EVP_DigestSignInit(ctx, nullptr, md, nullptr, pk) == 1 &&
        EVP_DigestSign(ctx, nullptr, &len, reinterpret_cast<const unsigned char*>(data.data()), data.size()) == 1) {
        out.resize(len);
        if (EVP_DigestSign(ctx, reinterpret_cast<unsigned char*>(out.data()), &len,
                           reinterpret_cast<const unsigned char*>(data.data()), data.size()) == 1)
            out.resize(len);
        else
            out.clear();
    }
    EVP_MD_CTX_free(ctx);
    return out;
}

const EVP_MD* rsa_md(std::string_view alg) {
    if (alg == "rsa-sha2-256") return EVP_sha256();
    if (alg == "rsa-sha2-512") return EVP_sha512();
    if (alg == "ssh-rsa") return EVP_sha1();
    return nullptr;
}

// ---------------------------------------------------------- client keys

class Ed25519Key final : public PrivateKey {
public:
    Ed25519Key(Pkey k, Bytes pub) : k_(std::move(k)), pub_(std::move(pub)) {}
    std::string type() const override { return "ssh-ed25519"; }
    Bytes public_blob() const override {
        Bytes b;
        put_str(b, "ssh-ed25519");
        put_str(b, pub_);
        return b;
    }
    Bytes sign(std::string_view, std::string_view data) const override {
        Bytes b;
        put_str(b, "ssh-ed25519");
        put_str(b, digest_sign(k_.get(), nullptr, data));
        return b;
    }

private:
    Pkey k_;
    Bytes pub_;
};

class RsaKey final : public PrivateKey {
public:
    explicit RsaKey(Pkey k) : k_(std::move(k)) {}
    std::string type() const override { return "ssh-rsa"; }
    Bytes public_blob() const override {
        BIGNUM *n = nullptr, *e = nullptr;
        EVP_PKEY_get_bn_param(k_.get(), OSSL_PKEY_PARAM_RSA_N, &n);
        EVP_PKEY_get_bn_param(k_.get(), OSSL_PKEY_PARAM_RSA_E, &e);
        Bytes b;
        put_str(b, "ssh-rsa");
        put_mpint(b, bn_bytes(e));
        put_mpint(b, bn_bytes(n));
        BN_free(n);
        BN_free(e);
        return b;
    }
    Bytes sign(std::string_view alg, std::string_view data) const override {
        Bytes b;
        put_str(b, alg);
        put_str(b, digest_sign(k_.get(), rsa_md(alg), data));
        return b;
    }

private:
    Pkey k_;
};

class EcdsaKey final : public PrivateKey {
public:
    EcdsaKey(Pkey k, std::string nist) : k_(std::move(k)), nist_(std::move(nist)) {}
    std::string type() const override { return "ecdsa-sha2-" + nist_; }
    Bytes public_blob() const override {
        unsigned char buf[160];
        std::size_t len = 0;
        EVP_PKEY_get_octet_string_param(k_.get(), OSSL_PKEY_PARAM_PUB_KEY, buf, sizeof buf, &len);
        Bytes b;
        put_str(b, type());
        put_str(b, nist_);
        put_str(b, std::string_view(reinterpret_cast<char*>(buf), len));
        return b;
    }
    Bytes sign(std::string_view, std::string_view data) const override {
        Bytes der = digest_sign(k_.get(), curve_md(nist_), data);
        const auto* p = reinterpret_cast<const unsigned char*>(der.data());
        ECDSA_SIG* sig = d2i_ECDSA_SIG(nullptr, &p, static_cast<long>(der.size()));
        Bytes inner;
        if (sig) {
            const BIGNUM *r = nullptr, *s = nullptr;
            ECDSA_SIG_get0(sig, &r, &s);
            put_mpint(inner, bn_bytes(r));
            put_mpint(inner, bn_bytes(s));
            ECDSA_SIG_free(sig);
        }
        Bytes b;
        put_str(b, type());
        put_str(b, inner);
        return b;
    }

private:
    Pkey k_;
    std::string nist_;
};

PrivateKeyPtr wrap_evp(Pkey k, std::string& err) {
    if (!k) {
        err = "ssh: failed to load private key";
        return nullptr;
    }
    switch (EVP_PKEY_get_base_id(k.get())) {
        case EVP_PKEY_ED25519: {
            unsigned char pub[32];
            std::size_t len = sizeof pub;
            EVP_PKEY_get_raw_public_key(k.get(), pub, &len);
            return std::make_shared<Ed25519Key>(std::move(k), Bytes(reinterpret_cast<char*>(pub), len));
        }
        case EVP_PKEY_RSA:
            return std::make_shared<RsaKey>(std::move(k));
        case EVP_PKEY_EC: {
            char name[64] = {};
            std::size_t len = 0;
            EVP_PKEY_get_utf8_string_param(k.get(), OSSL_PKEY_PARAM_GROUP_NAME, name, sizeof name, &len);
            const std::string g(name, len);
            std::string nist;
            if (g == "prime256v1" || g == "P-256") nist = "nistp256";
            else if (g == "secp384r1" || g == "P-384") nist = "nistp384";
            else if (g == "secp521r1" || g == "P-521") nist = "nistp521";
            else break;
            return std::make_shared<EcdsaKey>(std::move(k), nist);
        }
        default:
            break;
    }
    err = "ssh: unsupported key type";
    return nullptr;
}

// ------------------------------------------------------------- Blowfish

// Blowfish's initial state is the fractional part of pi in hex: P (18
// words) then four S-boxes (1024 words). Computed once with Machin's
// formula instead of carrying a 4 KiB table.
struct BlowfishInit {
    std::array<std::uint32_t, 18 + 1024> words{};
};

void add_atan_inv(BIGNUM* sum, unsigned long x, int bits, int scale) {
    // sum += scale * atan(1/x) * 2^bits
    BN_CTX* ctx = BN_CTX_new();
    Bn term(BN_new()), t(BN_new());
    BN_one(term.get());
    BN_lshift(term.get(), term.get(), bits);
    BN_div_word(term.get(), x);  // 2^bits / x
    const unsigned long x2 = x * x;
    for (unsigned long k = 0; !BN_is_zero(term.get()); ++k) {
        BN_copy(t.get(), term.get());
        BN_div_word(t.get(), 2 * k + 1);
        BN_mul_word(t.get(), static_cast<unsigned long>(scale < 0 ? -scale : scale));
        const bool neg = (k % 2 == 1) != (scale < 0);
        if (neg) BN_sub(sum, sum, t.get());
        else BN_add(sum, sum, t.get());
        BN_div_word(term.get(), x2);
    }
    BN_CTX_free(ctx);
}

const BlowfishInit& blowfish_init() {
    static BlowfishInit init;
    static std::once_flag once;
    std::call_once(once, [] {
        constexpr int kFracBits = (18 + 1024) * 32;
        constexpr int kGuard = 64;
        constexpr int kBits = kFracBits + kGuard;
        Bn pi(BN_new());
        BN_zero(pi.get());
        add_atan_inv(pi.get(), 5, kBits, 16);    // pi = 16 atan(1/5) - 4 atan(1/239)
        add_atan_inv(pi.get(), 239, kBits, -4);
        Bn three(BN_new());
        BN_set_word(three.get(), 3);
        BN_lshift(three.get(), three.get(), kBits);
        BN_sub(pi.get(), pi.get(), three.get());
        BN_rshift(pi.get(), pi.get(), kGuard);
        unsigned char buf[kFracBits / 8];
        BN_bn2binpad(pi.get(), buf, sizeof buf);
        for (std::size_t i = 0; i < init.words.size(); ++i)
            init.words[i] = (std::uint32_t{buf[4 * i]} << 24) | (std::uint32_t{buf[4 * i + 1]} << 16) |
                            (std::uint32_t{buf[4 * i + 2]} << 8) | buf[4 * i + 3];
    });
    return init;
}

struct Blowfish {
    std::uint32_t P[18];
    std::uint32_t S[4][256];

    Blowfish() {
        const auto& w = blowfish_init().words;
        std::memcpy(P, w.data(), sizeof P);
        std::memcpy(S, w.data() + 18, sizeof S);
    }

    std::uint32_t F(std::uint32_t x) const {
        return ((S[0][x >> 24] + S[1][(x >> 16) & 0xff]) ^ S[2][(x >> 8) & 0xff]) + S[3][x & 0xff];
    }

    void encipher(std::uint32_t& xl, std::uint32_t& xr) const {
        std::uint32_t l = xl ^ P[0], r = xr;
        for (int i = 1; i <= 16; i += 2) {
            r ^= F(l) ^ P[i];
            l ^= F(r) ^ P[i + 1];
        }
        xl = r ^ P[17];
        xr = l;
    }

    static std::uint32_t stream2word(const unsigned char* data, std::size_t n, std::size_t& j) {
        std::uint32_t w = 0;
        for (int i = 0; i < 4; ++i) {
            if (j >= n) j = 0;
            w = (w << 8) | data[j++];
        }
        return w;
    }

    void expandstate(const unsigned char* data, std::size_t dn, const unsigned char* key, std::size_t kn) {
        std::size_t j = 0;
        for (auto& p : P) p ^= stream2word(key, kn, j);
        j = 0;
        std::uint32_t l = 0, r = 0;
        for (int i = 0; i < 18; i += 2) {
            l ^= stream2word(data, dn, j);
            r ^= stream2word(data, dn, j);
            encipher(l, r);
            P[i] = l;
            P[i + 1] = r;
        }
        for (auto& box : S)
            for (int k = 0; k < 256; k += 2) {
                l ^= stream2word(data, dn, j);
                r ^= stream2word(data, dn, j);
                encipher(l, r);
                box[k] = l;
                box[k + 1] = r;
            }
    }

    void expand0state(const unsigned char* key, std::size_t kn) {
        std::size_t j = 0;
        for (auto& p : P) p ^= stream2word(key, kn, j);
        std::uint32_t l = 0, r = 0;
        for (int i = 0; i < 18; i += 2) {
            encipher(l, r);
            P[i] = l;
            P[i + 1] = r;
        }
        for (auto& box : S)
            for (int k = 0; k < 256; k += 2) {
                encipher(l, r);
                box[k] = l;
                box[k + 1] = r;
            }
    }
};

void bcrypt_hash(const unsigned char* sha2pass, const unsigned char* sha2salt, unsigned char out[32]) {
    Blowfish bf;
    bf.expandstate(sha2salt, 64, sha2pass, 64);
    for (int i = 0; i < 64; ++i) {
        bf.expand0state(sha2salt, 64);
        bf.expand0state(sha2pass, 64);
    }
    static const char kCipher[] = "OxychromaticBlowfishSwatDynamite";
    std::uint32_t cdata[8];
    std::size_t j = 0;
    for (auto& c : cdata) c = Blowfish::stream2word(reinterpret_cast<const unsigned char*>(kCipher), 32, j);
    for (int i = 0; i < 64; ++i)
        for (int b = 0; b < 8; b += 2) bf.encipher(cdata[b], cdata[b + 1]);
    for (int i = 0; i < 8; ++i) {
        out[4 * i + 3] = static_cast<unsigned char>(cdata[i] >> 24);
        out[4 * i + 2] = static_cast<unsigned char>(cdata[i] >> 16);
        out[4 * i + 1] = static_cast<unsigned char>(cdata[i] >> 8);
        out[4 * i + 0] = static_cast<unsigned char>(cdata[i]);
    }
}

// ------------------------------------------------------- OpenSSH format

const char* kOpenSshMagic = "openssh-key-v1";

PrivateKeyPtr parse_openssh(std::string_view text, std::string_view pass, std::string& err) {
    const std::string_view begin = "-----BEGIN OPENSSH PRIVATE KEY-----", end = "-----END OPENSSH PRIVATE KEY-----";
    auto b = text.find(begin), e = text.find(end);
    if (b == std::string_view::npos || e == std::string_view::npos || e < b) {
        err = "ssh: no key found";
        return nullptr;
    }
    std::string b64;
    for (char c : text.substr(b + begin.size(), e - b - begin.size()))
        if (!std::isspace(static_cast<unsigned char>(c))) b64 += c;
    const Bytes raw = base64_decode_any(b64);
    if (raw.size() < 15 || std::memcmp(raw.data(), kOpenSshMagic, 15) != 0) {
        err = "ssh: invalid openssh private key format";
        return nullptr;
    }
    Reader r(std::string_view(raw).substr(15));
    const std::string cipher(r.str()), kdf(r.str());
    const std::string_view kdf_opts = r.str();
    const std::uint32_t nkeys = r.u32();
    r.str();  // public key
    Bytes priv(r.str());
    if (!r.ok || nkeys != 1) {
        err = "ssh: multi-key files are not supported";
        return nullptr;
    }
    if (cipher != "none" || kdf != "none") {
        if (pass.empty()) {
            err = "ssh: this private key is passphrase protected";
            return nullptr;
        }
        if (kdf != "bcrypt") {
            err = "ssh: unknown KDF " + kdf;
            return nullptr;
        }
        std::size_t key_len = 0;
        bool ctr = true;
        if (cipher == "aes128-ctr") key_len = 16;
        else if (cipher == "aes192-ctr") key_len = 24;
        else if (cipher == "aes256-ctr") key_len = 32;
        else if (cipher == "aes128-cbc") key_len = 16, ctr = false;
        else if (cipher == "aes256-cbc") key_len = 32, ctr = false;
        else {
            err = "ssh: unknown cipher " + cipher;
            return nullptr;
        }
        Reader ko(kdf_opts);
        const std::string_view salt = ko.str();
        const std::uint32_t rounds = ko.u32();
        if (!ko.ok || rounds == 0 || priv.size() % 16 != 0) {
            err = "ssh: invalid openssh private key format";
            return nullptr;
        }
        const Bytes km = bcrypt_pbkdf(pass, salt, rounds, key_len + 16);
        const std::string_view key = std::string_view(km).substr(0, key_len), iv = std::string_view(km).substr(key_len);
        priv = ctr ? crypto::aes_ctr(key, iv, priv) : crypto::aes_cbc(false, key, iv, priv, false);
    }
    Reader p(priv);
    const std::uint32_t c1 = p.u32(), c2 = p.u32();
    if (!p.ok || c1 != c2) {
        err = cipher == "none" ? "ssh: malformed OpenSSH key" : "ssh: decryption password incorrect";
        return nullptr;
    }
    const std::string type(p.str());
    Pkey k;
    if (type == "ssh-ed25519") {
        const std::string_view pub = p.str(), sk = p.str();
        if (!p.ok || pub.size() != 32 || sk.size() != 64) {
            err = "ssh: malformed OpenSSH ed25519 key";
            return nullptr;
        }
        k.reset(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr,
                                             reinterpret_cast<const unsigned char*>(sk.data()), 32));
    } else if (type == "ssh-rsa") {
        const Bytes n = p.mpint(), e = p.mpint(), d = p.mpint(), iqmp = p.mpint(), pp = p.mpint(), q = p.mpint();
        if (p.ok) k = rsa_key(n, e, d, pp, q, iqmp);
    } else if (type.rfind("ecdsa-sha2-", 0) == 0) {
        const std::string curve(p.str());
        const std::string_view point = p.str();
        const Bytes d = p.mpint();
        if (p.ok && type == "ecdsa-sha2-" + curve) k = ec_key(curve, point, d);
    } else {
        err = "ssh: unhandled key type " + type;
        return nullptr;
    }
    if (!p.ok || !k) {
        err = "ssh: malformed OpenSSH " + type + " key";
        return nullptr;
    }
    return wrap_evp(std::move(k), err);
}

struct PassState {
    std::string pass;
    bool asked = false;
};

int pem_pass_cb(char* buf, int size, int, void* u) {
    auto* st = static_cast<PassState*>(u);
    st->asked = true;
    if (st->pass.empty() || static_cast<int>(st->pass.size()) > size) return 0;
    std::memcpy(buf, st->pass.data(), st->pass.size());
    return static_cast<int>(st->pass.size());
}

}  // namespace

// ------------------------------------------------------------- public API

Bytes bcrypt_pbkdf(std::string_view pass, std::string_view salt, unsigned rounds, std::size_t len) {
    Bytes key(len, '\0');
    if (len == 0 || rounds == 0) return key;
    const std::size_t stride = (len + 31) / 32;
    std::size_t amt = (len + stride - 1) / stride;
    const Bytes sha2pass = crypto::sha512(pass);
    std::size_t remaining = len;
    for (std::uint32_t count = 1; remaining > 0; ++count) {
        Bytes countsalt(salt);
        put_u32(countsalt, count);
        Bytes sha2salt = crypto::sha512(countsalt);
        unsigned char tmp[32], out[32];
        bcrypt_hash(reinterpret_cast<const unsigned char*>(sha2pass.data()),
                    reinterpret_cast<const unsigned char*>(sha2salt.data()), tmp);
        std::memcpy(out, tmp, 32);
        for (unsigned i = 1; i < rounds; ++i) {
            sha2salt = crypto::sha512(std::string_view(reinterpret_cast<char*>(tmp), 32));
            bcrypt_hash(reinterpret_cast<const unsigned char*>(sha2pass.data()),
                        reinterpret_cast<const unsigned char*>(sha2salt.data()), tmp);
            for (int k = 0; k < 32; ++k) out[k] ^= tmp[k];
        }
        amt = std::min(amt, remaining);
        std::size_t i = 0;
        for (; i < amt; ++i) {
            const std::size_t dest = i * stride + (count - 1);
            if (dest >= len) break;
            key[dest] = static_cast<char>(out[i]);
        }
        remaining -= i;
    }
    return key;
}

bool parse_authorized_key(std::string_view line, Bytes& blob) {
    auto skip = [&] {
        while (!line.empty() && std::isspace(static_cast<unsigned char>(line.front()))) line.remove_prefix(1);
    };
    auto word = [&] {
        skip();
        std::size_t i = 0;
        while (i < line.size() && !std::isspace(static_cast<unsigned char>(line[i]))) ++i;
        auto w = line.substr(0, i);
        line.remove_prefix(i);
        return w;
    };
    const std::string_view type = word(), b64 = word();
    if (type.empty() || b64.empty()) return false;
    blob = base64_decode_any(b64);
    return !blob.empty() && blob_type(blob) == type;
}

std::string blob_type(std::string_view blob) {
    Reader r(blob);
    auto t = r.str();
    return r.ok ? std::string(t) : std::string();
}

const std::vector<std::string>& host_key_algorithms() {
    static const std::vector<std::string> v = {"ssh-ed25519",        "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384",
                                               "ecdsa-sha2-nistp521", "rsa-sha2-512",        "rsa-sha2-256",
                                               "ssh-rsa"};
    return v;
}

std::vector<std::string> algorithms_for(std::string_view type) {
    if (type == "ssh-rsa") return {"rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"};
    return {std::string(type)};
}

bool verify(std::string_view key, std::string_view alg, std::string_view data, std::string_view sig) {
    Reader s(sig);
    const std::string_view sig_alg = s.str(), sig_body = s.str();
    if (!s.ok || sig_alg != alg) return false;
    Reader k(key);
    const std::string_view type = k.str();
    if (!k.ok) return false;
    if (type == "ssh-ed25519") {
        if (alg != "ssh-ed25519") return false;
        const std::string_view pub = k.str();
        return k.done() && pub.size() == 32 && sig_body.size() == 64 && crypto::ed25519_verify(pub, data, sig_body);
    }
    if (type == "ssh-rsa") {
        const EVP_MD* md = rsa_md(alg);
        const Bytes e = k.mpint(), n = k.mpint();
        if (!md || !k.done()) return false;
        Pkey pk = rsa_key(n, e);
        return pk && digest_verify(pk.get(), md, data, sig_body);
    }
    if (type.rfind("ecdsa-sha2-", 0) == 0) {
        if (alg != type) return false;
        const std::string_view curve = k.str(), point = k.str();
        if (!k.done() || type.substr(11) != curve) return false;
        Pkey pk = ec_key(curve, point);
        if (!pk) return false;
        Reader rs(sig_body);
        const Bytes r = rs.mpint(), sv = rs.mpint();
        if (!rs.done()) return false;
        ECDSA_SIG* es = ECDSA_SIG_new();
        ECDSA_SIG_set0(es, bn(r).release(), bn(sv).release());
        unsigned char* der = nullptr;
        const int dl = i2d_ECDSA_SIG(es, &der);
        ECDSA_SIG_free(es);
        if (dl <= 0) return false;
        const bool ok = digest_verify(pk.get(), curve_md(curve), data,
                                      std::string_view(reinterpret_cast<char*>(der), static_cast<std::size_t>(dl)));
        OPENSSL_free(der);
        return ok;
    }
    return false;
}

PrivateKeyPtr parse_private_key(std::string_view text, std::string_view passphrase, std::string& err) {
    if (text.find("BEGIN OPENSSH PRIVATE KEY") != std::string_view::npos) return parse_openssh(text, passphrase, err);
    if (text.find("PRIVATE KEY-----") == std::string_view::npos) {
        err = "ssh: no key found";
        return nullptr;
    }
    BIO* bio = BIO_new_mem_buf(text.data(), static_cast<int>(text.size()));
    PassState st{std::string(passphrase)};
    Pkey k(PEM_read_bio_PrivateKey(bio, nullptr, pem_pass_cb, &st));
    BIO_free(bio);
    if (!k) {
        if (st.asked && passphrase.empty()) err = "ssh: this private key is passphrase protected";
        else if (st.asked) err = "x509: decryption password incorrect";
        else err = "ssh: failed to parse private key";
        return nullptr;
    }
    return wrap_evp(std::move(k), err);
}

}  // namespace ms::proxy::ssh
