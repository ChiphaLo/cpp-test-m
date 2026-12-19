// Restls (restls-client-go v0.1.9, mihomo's transport/restls): a TLS
// camouflage where a real TLS handshake with the server's `dest` site is
// relayed by the Restls server, and both ends authenticate each other
// inside it with a key derived from the password:
//  - the client marks its hello: for TLS 1.3 the first 16 session-ID
//    bytes are a keyed BLAKE3 over the key shares; for TLS 1.2 the session
//    ID holds MACs over three eagerly generated ECDHE public keys (X25519,
//    P-256, P-384), one of which goes into the ClientKeyExchange;
//  - the server XORs a MAC of its random into the start of its first
//    encrypted record (TLS 1.3 flight / TLS 1.2 Finished).
// After the handshake the client never uses the TLS keys again: data goes
// in "Restls records" that look like application data, with an 8-byte MAC,
// a masked length and command, the data and random padding, shaped by the
// `restls-script` (record lengths and how many replies the peer owes).
// Records that fail the Restls MAC (relayed post-handshake records of the
// dest site, such as session tickets) are opened with the TLS keys and
// dropped. A server that does not authenticate itself fails the dial,
// where restls-client-go would carry on as plain TLS.
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>

#include <algorithm>
#include <cstring>
#include <functional>
#include <memory>
#include <mutex>

#include "proxy/crypto.hpp"
#include "proxy/minitls.hpp"
#include "proxy/plugins.hpp"

namespace ms::proxy {

namespace {

using crypto::Bytes;

constexpr std::uint8_t kCcs = 20, kAlert = 21, kHandshake = 22, kAppData = 23;
constexpr std::size_t kHeader = 5, kMacLen = 8, kAuthLen = 12, kMaxPlaintext = 16384;

std::string q(const std::string& s) { return "\"" + s + "\""; }

int rand_below(int n) { return n <= 0 ? 0 : static_cast<int>(crypto::random_u64() % static_cast<unsigned>(n)); }

// ------------------------------------------------------------------ script
struct Line {
    int base = 0, range = 0;  // target length: base + rand(range)
    int response = -1;        // -1: noop; n: ActResponse(n)
    int len() const { return range ? base + rand_below(range) : base; }
    bool interrupt() const { return response >= 0; }
};

// Reads decimal digits, like restls' getInteger.
std::string get_integer(std::string& s, int& out) {
    out = 0;
    std::size_t i = 0;
    for (; i < s.size() && s[i] >= '0' && s[i] <= '9'; ++i) {
        out = out * 10 + (s[i] - '0');
        if (out > 32768) return "target len > 32768";
    }
    s.erase(0, i);
    return {};
}

std::string parse_script(std::string script, std::vector<Line>& lines) {
    script.erase(std::remove(script.begin(), script.end(), ' '), script.end());
    std::size_t start = 0;
    while (start <= script.size()) {
        std::size_t comma = script.find(',', start);
        if (comma == std::string::npos) comma = script.size();
        const std::string raw = script.substr(start, comma - start);
        start = comma + 1;
        if (raw.empty()) continue;
        std::string b = raw;
        Line l;
        if (auto e = get_integer(b, l.base); !e.empty()) return "invalid script " + q(raw) + ": " + e;
        if (l.base > 32767) return "invalid script " + q(raw) + ": target len > 32767";
        if (!b.empty() && (b[0] == '~' || b[0] == '?')) {
            const char t = b[0];
            b.erase(0, 1);
            int r = 0;
            if (auto e = get_integer(b, r); !e.empty()) return "invalid script " + q(raw) + ": " + e;
            if (r > 32767) return "invalid script " + q(raw) + ": random target range > 32767";
            if (r + l.base > 32768) return "invalid script " + q(raw) + ": random target len > 32768";
            l.range = r;
            if (t == '?') {
                l.base = l.len();
                l.range = 0;
            }
        }
        if (!b.empty()) {
            if (b[0] != '<') return "invalid script " + q(raw) + ": unexpected content " + q(b);
            b.erase(0, 1);
            int n = 0;
            if (auto e = get_integer(b, n); !e.empty()) return "invalid script " + q(raw) + ": " + e;
            if (!b.empty()) return "invalid script " + q(raw) + ": unexpected content " + q(b);
            if (n >= 255)
                return "invalid script " + q(raw) + ": too many response in restls script, expect < 255, actual " +
                       std::to_string(n);
            l.response = n;
        }
        lines.push_back(l);
    }
    return {};
}

constexpr const char* kDefaultScript = "250?100<1,350~100<1,600~100,300~200,300~100";

std::string fingerprint_bytes(const std::string& fp, Bytes& out) {
    static const char* kBrowsers[] = {"chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq",
                                      "random", "randomized"};
    for (const char* b : kBrowsers)
        if (fp == b)
            return "`fingerprint` is used for TLS certificate pinning. If you need to specify the browser "
                   "fingerprint, use `client-fingerprint`";
    std::string clean;
    for (char c : fp)
        if (c != ':') clean.push_back(c);
    while (!clean.empty() && std::isspace(static_cast<unsigned char>(clean.back()))) clean.pop_back();
    while (!clean.empty() && std::isspace(static_cast<unsigned char>(clean.front()))) clean.erase(0, 1);
    if (!crypto::unhex(clean, out)) return "fingerprint string decode error: encoding/hex: invalid byte";
    if (out.size() != 32) return "fingerprint string length error,need sha256 fingerprint";
    return {};
}

X509* der_x509(const std::string& der) {
    const unsigned char* p = reinterpret_cast<const unsigned char*>(der.data());
    return d2i_X509(nullptr, &p, static_cast<long>(der.size()));
}

// mihomo's certificate checks for Restls: a pinned SHA-256 of any chain
// certificate (a non-leaf match becomes the only trust anchor), else
// name-cert-verify against the system roots, else skip-cert-verify, else
// the normal check against the SNI.
void verify_restls_chain(const std::vector<std::string>& chain, const RestlsOptions& o) {
    if (chain.empty()) fail("tls: empty certificate chain");
    if (!o.fingerprint.empty()) {
        Bytes want;
        if (auto e = fingerprint_bytes(o.fingerprint, want); !e.empty()) fail(e);
        const std::string name = o.name_cert_verify.empty() ? o.host : o.name_cert_verify;
        for (std::size_t i = 0; i < chain.size(); ++i) {
            if (crypto::sha256(chain[i]) != want) continue;
            if (i == 0) return;
            X509_STORE* store = X509_STORE_new();
            X509* root = der_x509(chain[i]);
            if (root) X509_STORE_add_cert(store, root);
            STACK_OF(X509)* inter = sk_X509_new_null();
            for (std::size_t k = 1; k <= i; ++k)
                if (X509* c = der_x509(chain[k])) sk_X509_push(inter, c);
            X509* leaf = der_x509(chain[0]);
            X509_STORE_CTX* ctx = X509_STORE_CTX_new();
            bool ok = leaf && root && X509_STORE_CTX_init(ctx, store, leaf, inter) == 1;
            if (ok && !name.empty()) X509_VERIFY_PARAM_set1_host(X509_STORE_CTX_get0_param(ctx), name.c_str(), 0);
            int vr = X509_V_OK;
            if (ok && X509_verify_cert(ctx) != 1) {
                ok = false;
                vr = X509_STORE_CTX_get_error(ctx);
            }
            X509_STORE_CTX_free(ctx);
            X509_free(leaf);
            sk_X509_pop_free(inter, X509_free);
            X509_free(root);
            X509_STORE_free(store);
            if (!ok) fail(std::string("tls: failed to verify certificate: ") + X509_verify_cert_error_string(vr));
            return;
        }
        fail("fingerprint mismatch");
    }
    if (!o.name_cert_verify.empty()) return tls_verify_chain(chain, o.name_cert_verify);
    if (o.skip_verify) return;
    tls_verify_chain(chain, o.host);
}

// ------------------------------------------------------------------ ECDHE
struct Ecdhe {
    std::uint16_t group = 0;
    EVP_PKEY* key = nullptr;
    Bytes priv, pub;  // X25519 keeps raw bytes; NIST curves keep `key`

    Ecdhe() = default;
    Ecdhe(const Ecdhe&) = delete;
    Ecdhe& operator=(const Ecdhe&) = delete;
    ~Ecdhe() { EVP_PKEY_free(key); }

    void generate(std::uint16_t g) {
        group = g;
        if (g == 0x001d) {
            auto kp = crypto::x25519_generate();
            priv = kp.priv;
            pub = kp.pub;
            return;
        }
        key = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", g == 0x0017 ? "P-256" : "P-384");
        if (!key) fail("restls: ECDHE key generation failed");
        unsigned char buf[133];
        std::size_t n = 0;
        if (EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, buf, sizeof buf, &n) != 1)
            fail("restls: ECDHE key encoding failed");
        pub.assign(reinterpret_cast<char*>(buf), n);
    }

    Bytes shared(const Bytes& peer) const {
        if (group == 0x001d) {
            Bytes s = peer.size() == 32 ? crypto::x25519_shared(priv, peer) : Bytes();
            if (s.empty()) fail("tls: invalid server key share");
            return s;
        }
        EVP_PKEY* pk = EVP_PKEY_new();
        bool ok = pk && EVP_PKEY_copy_parameters(pk, key) == 1 &&
                  EVP_PKEY_set1_encoded_public_key(pk, reinterpret_cast<const unsigned char*>(peer.data()),
                                                   peer.size()) == 1;
        EVP_PKEY_CTX* ctx = ok ? EVP_PKEY_CTX_new(key, nullptr) : nullptr;
        Bytes out;
        std::size_t n = 0;
        ok = ctx && EVP_PKEY_derive_init(ctx) == 1 && EVP_PKEY_derive_set_peer(ctx, pk) == 1 &&
             EVP_PKEY_derive(ctx, nullptr, &n) == 1;
        if (ok) {
            out.resize(n);
            ok = EVP_PKEY_derive(ctx, reinterpret_cast<unsigned char*>(out.data()), &n) == 1;
            out.resize(n);
        }
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(pk);
        if (!ok) fail("tls: invalid server key share");
        return out;
    }
};

// ---------------------------------------------------------------- helpers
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
Bytes handshake_msg(unsigned type, const Bytes& body) {
    Bytes o;
    u8put(o, type);
    u24put(o, body.size());
    return o + body;
}
Bytes record(std::uint8_t type, const Bytes& body) {
    Bytes o;
    u8put(o, type);
    u16put(o, 0x0303);
    u16put(o, static_cast<unsigned>(body.size()));
    return o + body;
}

class Reader {
public:
    explicit Reader(std::string_view d) : d_(d) {}
    bool empty() const { return off_ == d_.size(); }
    unsigned u8() {
        need(1);
        return static_cast<unsigned char>(d_[off_++]);
    }
    unsigned u16() {
        need(2);
        unsigned v = (static_cast<unsigned char>(d_[off_]) << 8) | static_cast<unsigned char>(d_[off_ + 1]);
        off_ += 2;
        return v;
    }
    std::size_t u24() {
        need(3);
        std::size_t v = (std::size_t(static_cast<unsigned char>(d_[off_])) << 16) |
                        (std::size_t(static_cast<unsigned char>(d_[off_ + 1])) << 8) |
                        static_cast<unsigned char>(d_[off_ + 2]);
        off_ += 3;
        return v;
    }
    std::string_view bytes(std::size_t n) {
        need(n);
        auto v = d_.substr(off_, n);
        off_ += n;
        return v;
    }
    std::size_t pos() const { return off_; }

private:
    void need(std::size_t n) const {
        if (off_ + n > d_.size()) fail("tls: truncated message");
    }
    std::string_view d_;
    std::size_t off_ = 0;
};

// Reads whole TLS records from a stream.
class RecordReader {
public:
    explicit RecordReader(net::Stream& s, Bytes pending = {}) : s_(s), buf_(std::move(pending)) {}
    // A whole record, header included; empty at EOF on a record boundary.
    Bytes next(Deadline dl) {
        fill(kHeader, dl);
        if (buf_.empty()) return {};
        const std::size_t len = be16(buf_.data() + 3);
        if (len > kMaxPlaintext + 2048) fail("tls: record too large");
        fill(kHeader + len, dl);
        Bytes r = buf_.substr(0, kHeader + len);
        buf_.erase(0, kHeader + len);
        return r;
    }

private:
    void fill(std::size_t n, Deadline dl) {
        char tmp[16384];
        while (buf_.size() < n) {
            std::size_t got = s_.read_some(tmp, sizeof tmp, dl);
            if (got == 0) {
                if (buf_.empty() && n == kHeader) return;
                fail("tls: truncated record");
            }
            buf_.append(tmp, got);
        }
    }
public:
    // Bytes read past the last whole record.
    Bytes take() { return std::move(buf_); }

private:
    net::Stream& s_;
    Bytes buf_;
};

// ------------------------------------------------------------ TLS 1.2 side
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

Bytes prf(const char* md, const Bytes& secret, const std::string& label, const Bytes& seed, std::size_t len) {
    const Bytes ls = label + seed;
    Bytes out, a = ls;
    while (out.size() < len) {
        a = crypto::hmac(md, secret, a);
        out += crypto::hmac(md, secret, a + ls);
    }
    out.resize(len);
    return out;
}

Bytes digest(const char* md, const Bytes& data) {
    return std::string(md) == "SHA384" ? [&] {
        unsigned char h[48];
        unsigned n = 0;
        EVP_Digest(data.data(), data.size(), h, &n, EVP_sha384(), nullptr);
        return Bytes(reinterpret_cast<char*>(h), n);
    }()
                                       : crypto::sha256(data);
}

// TLS 1.2 AEAD record protection for one direction.
struct Aead12 {
    const Suite12* suite = nullptr;
    crypto::AeadPtr key;
    Bytes iv;
    std::uint64_t seq = 0;

    Bytes nonce(const Bytes& explicit_nonce) const {
        if (suite->gcm) return iv + explicit_nonce;
        Bytes n = iv;
        for (int i = 0; i < 8; ++i) n[11 - i] ^= static_cast<char>(seq >> (8 * i));
        return n;
    }
    Bytes aad(std::uint8_t type, std::size_t len) const {
        Bytes a;
        put_be64(a, seq);
        u8put(a, type);
        u16put(a, 0x0303);
        u16put(a, static_cast<unsigned>(len));
        return a;
    }
    Bytes seal(std::uint8_t type, const Bytes& plain) {
        Bytes expl;
        if (suite->gcm) put_be64(expl, seq);
        Bytes body = expl + key->seal(nonce(expl), plain, aad(type, plain.size()));
        ++seq;
        return record(type, body);
    }
    // Opens a whole record; false when it does not authenticate.
    bool open(const Bytes& rec, Bytes& plain) {
        const std::uint8_t type = static_cast<std::uint8_t>(rec[0]);
        std::string_view body = std::string_view(rec).substr(kHeader);
        Bytes expl;
        if (suite->gcm) {
            if (body.size() < 8 + 16) return false;
            expl = Bytes(body.substr(0, 8));
            body.remove_prefix(8);
        }
        if (body.size() < 16) return false;
        if (!key->open(nonce(expl), body, plain, aad(type, body.size() - 16))) return false;
        ++seq;
        return true;
    }
};

struct Tls12Result {
    Bytes server_random;
    bool gcm = false, server_ctr_disabled = false;
    Aead12 read;
};

void tls12_handshake(net::Stream& s, RecordReader& rr, const RestlsOptions& o, const Bytes& secret, Deadline dl,
                     Tls12Result& res) {
    // The hello: TLS 1.2 ECDHE AEAD suites, offering TLS 1.3 too unless
    // force-tls12, like uTLS' Chrome hello with the Restls session ID.
    const bool offer13 = !o.force_tls12;
    const unsigned grease = 0x0a0a + 0x1010 * rand_below(16);
    Ecdhe eager[3];
    const std::uint16_t groups[3] = {0x001d, 0x0017, 0x0018};
    for (int i = 0; i < 3; ++i) eager[i].generate(groups[i]);
    Bytes sid(32, '\0');
    static const int layout[] = {0, 11, 22, 32};
    for (int i = 0; i < 3; ++i) {
        const Bytes mac = crypto::blake3_keyed(secret, eager[i].pub);
        std::memcpy(sid.data() + layout[i], mac.data(), static_cast<std::size_t>(layout[i + 1] - layout[i]));
    }
    const Bytes client_random = crypto::random_bytes(32);
    Bytes suites;
    u16put(suites, grease);
    if (offer13)
        for (unsigned v : {0x1301u, 0x1302u, 0x1303u}) u16put(suites, v);
    for (const auto& su : kSuites12) u16put(suites, su.id);
    std::vector<Bytes> exts;
    exts.push_back(ext(grease, {}));
    const bool ip = o.host.find(':') != std::string::npos ||
                    o.host.find_first_not_of("0123456789.") == std::string::npos;
    if (!o.host.empty() && !ip) {
        Bytes sn;
        u8put(sn, 0);
        sn += vec16(o.host);
        exts.push_back(ext(0x0000, vec16(sn)));
    }
    exts.push_back(ext(0x0017, {}));
    exts.push_back(ext(0xff01, Bytes(1, '\0')));
    {
        Bytes g;
        u16put(g, grease);
        for (auto v : groups) u16put(g, v);
        exts.push_back(ext(0x000a, vec16(g)));
    }
    exts.push_back(ext(0x000b, vec8(Bytes(1, '\0'))));
    exts.push_back(ext(0x0023, {}));
    if (!o.alpn.empty()) {
        Bytes a;
        for (const auto& p : o.alpn)
            if (!p.empty() && p.size() < 256) a += vec8(p);
        exts.push_back(ext(0x0010, vec16(a)));
    }
    exts.push_back(ext(0x0005, Bytes("\x01\x00\x00\x00\x00", 5)));
    {
        Bytes sa;
        for (unsigned v : {0x0403u, 0x0804u, 0x0401u, 0x0503u, 0x0805u, 0x0501u, 0x0806u, 0x0601u}) u16put(sa, v);
        exts.push_back(ext(0x000d, vec16(sa)));
    }
    exts.push_back(ext(0x0012, {}));
    crypto::KeyPair ks13;
    if (offer13) {
        ks13 = crypto::x25519_generate();
        Bytes ks;
        u16put(ks, grease);
        ks += vec16(Bytes(1, '\0'));
        u16put(ks, 0x001d);
        ks += vec16(ks13.pub);
        exts.push_back(ext(0x0033, vec16(ks)));
        exts.push_back(ext(0x002d, Bytes("\x01\x01", 2)));
    }
    {
        Bytes sv;
        u16put(sv, grease);
        if (offer13) u16put(sv, 0x0304);
        u16put(sv, 0x0303);
        exts.push_back(ext(0x002b, vec8(sv)));
    }
    exts.push_back(ext(grease ^ 0x1010, Bytes(1, '\0')));
    Bytes hello;
    u16put(hello, 0x0303);
    hello += client_random;
    hello += vec8(sid);
    hello += vec16(suites);
    hello += vec8(Bytes(1, '\0'));
    Bytes all;
    for (const auto& e : exts) all += e;
    hello += vec16(all);
    Bytes transcript = handshake_msg(1, hello);
    {
        Bytes r;
        u8put(r, kHandshake);
        u16put(r, 0x0301);
        u16put(r, static_cast<unsigned>(transcript.size()));
        s.write_all(r + transcript, dl);
    }

    Bytes hs_buf;
    auto next_msg = [&]() -> Bytes {
        for (;;) {
            if (hs_buf.size() >= 4) {
                const std::size_t len = (std::size_t(static_cast<unsigned char>(hs_buf[1])) << 16) |
                                        (std::size_t(static_cast<unsigned char>(hs_buf[2])) << 8) |
                                        static_cast<unsigned char>(hs_buf[3]);
                if (hs_buf.size() >= 4 + len) {
                    Bytes m = hs_buf.substr(0, 4 + len);
                    hs_buf.erase(0, 4 + len);
                    return m;
                }
            }
            Bytes rec = rr.next(dl);
            if (rec.empty()) fail("restls: connection closed during the TLS 1.2 handshake");
            const auto type = static_cast<std::uint8_t>(rec[0]);
            if (type == kAlert) fail("tls: alert " + std::to_string(rec.size() > 6 ? static_cast<unsigned char>(rec[6]) : 0));
            if (type != kHandshake) fail("tls: unexpected record during the TLS 1.2 handshake");
            hs_buf += rec.substr(kHeader);
        }
    };

    // ServerHello
    const Bytes sh = next_msg();
    if (static_cast<unsigned char>(sh[0]) != 2) fail("tls: expected ServerHello");
    Reader r(std::string_view(sh).substr(4));
    if (r.u16() != 0x0303) fail("tls: server does not speak TLS 1.2");
    res.server_random = Bytes(r.bytes(32));
    r.bytes(r.u8());
    const unsigned suite_id = r.u16();
    if (r.u8() != 0) fail("tls: unsupported compression method");
    bool ems = false, ticket = false;
    if (!r.empty()) {
        Reader e(r.bytes(r.u16()));
        while (!e.empty()) {
            const unsigned t = e.u16();
            Reader v(e.bytes(e.u16()));
            if (t == 0x002b) {
                if (v.u16() == 0x0304) fail("restls: version-hint is tls12 but the server chose TLS 1.3");
            } else if (t == 0x0017) {
                ems = true;
            } else if (t == 0x0023) {
                ticket = true;
            }
        }
    }
    const Suite12* suite = nullptr;
    for (const auto& su : kSuites12)
        if (su.id == suite_id) suite = &su;
    if (!suite) fail("tls: server chose an unsupported cipher suite");
    res.gcm = suite->gcm;
    transcript += sh;

    std::vector<std::string> chain;
    unsigned curve = 0;
    Bytes server_pub;
    for (;;) {
        const Bytes m = next_msg();
        const unsigned type = static_cast<unsigned char>(m[0]);
        Reader b(std::string_view(m).substr(4));
        if (type == 11) {
            Reader list(b.bytes(b.u24()));
            while (!list.empty()) chain.emplace_back(list.bytes(list.u24()));
        } else if (type == 12) {
            const std::size_t params_start = b.pos();
            if (b.u8() != 3) fail("tls: unsupported ServerKeyExchange curve type");
            curve = b.u16();
            server_pub = Bytes(b.bytes(b.u8()));
            const Bytes params = Bytes(std::string_view(m).substr(4 + params_start, b.pos() - params_start));
            const unsigned scheme = b.u16();
            const std::string_view sig = b.bytes(b.u16());
            if (chain.empty()) fail("tls: ServerKeyExchange before Certificate");
            tls_verify_signature(chain.front(), scheme, client_random + res.server_random + params, sig, true);
        } else if (type == 13) {
            fail("tls: client certificates are not supported");
        } else if (type == 14) {
            transcript += m;
            break;
        } else if (type != 22) {
            fail("tls: unexpected handshake message " + std::to_string(type));
        }
        transcript += m;
    }
    if (curve == 0) fail("tls: missing ServerKeyExchange (only ECDHE suites are offered)");
    verify_restls_chain(chain, o);
    const Ecdhe* mine = nullptr;
    for (const auto& k : eager)
        if (k.group == curve) mine = &k;
    if (!mine) fail("tls: server chose an unsupported curve");
    const Bytes pms = mine->shared(server_pub);

    const Bytes cke = handshake_msg(16, vec8(mine->pub));
    transcript += cke;
    const char* md = suite->md;
    const Bytes master = ems ? prf(md, pms, "extended master secret", digest(md, transcript), 48)
                             : prf(md, pms, "master secret", client_random + res.server_random, 48);
    const Bytes kb = prf(md, master, "key expansion", res.server_random + client_random,
                         2 * suite->key_len + 2 * suite->iv_len);
    Aead12 w;
    w.suite = res.read.suite = suite;
    w.key = crypto::make_aead(suite->aead, kb.substr(0, suite->key_len));
    res.read.key = crypto::make_aead(suite->aead, kb.substr(suite->key_len, suite->key_len));
    w.iv = kb.substr(2 * suite->key_len, suite->iv_len);
    res.read.iv = kb.substr(2 * suite->key_len + suite->iv_len, suite->iv_len);
    const Bytes fin = handshake_msg(20, prf(md, master, "client finished", digest(md, transcript), 12));
    transcript += fin;
    s.write_all(record(kHandshake, cke) + Bytes("\x14\x03\x03\x00\x01\x01", 6) + w.seal(kHandshake, fin), dl);

    // The server's (NewSessionTicket), ChangeCipherSpec and masked Finished.
    bool ccs = false;
    for (;;) {
        Bytes rec = rr.next(dl);
        if (rec.empty()) fail("restls: connection closed during the TLS 1.2 handshake");
        const auto type = static_cast<std::uint8_t>(rec[0]);
        if (type == kAlert) fail("tls: alert " + std::to_string(rec.size() > 6 ? static_cast<unsigned char>(rec[6]) : 0));
        if (!ccs && type == kHandshake) {
            hs_buf += rec.substr(kHeader);
            while (hs_buf.size() >= 4) {
                const std::size_t len = (std::size_t(static_cast<unsigned char>(hs_buf[1])) << 16) |
                                        (std::size_t(static_cast<unsigned char>(hs_buf[2])) << 8) |
                                        static_cast<unsigned char>(hs_buf[3]);
                if (hs_buf.size() < 4 + len) break;
                if (hs_buf[0] != 4 || !ticket) fail("tls: unexpected handshake message before ChangeCipherSpec");
                transcript += hs_buf.substr(0, 4 + len);
                hs_buf.erase(0, 4 + len);
            }
            continue;
        }
        if (!ccs && type == kCcs) {
            if (rec != Bytes("\x14\x03\x03\x00\x01\x01", 6)) fail("tls: invalid ChangeCipherSpec");
            if (!hs_buf.empty()) fail("tls: partial handshake message before ChangeCipherSpec");
            ccs = true;
            continue;
        }
        if (!ccs || type != kHandshake) fail("tls: expected the server Finished");
        const Bytes mask = crypto::blake3_keyed(secret, res.server_random).substr(0, 16);
        Bytes unmasked = rec;
        std::size_t off = kHeader;
        if (res.gcm && rec.size() >= kHeader + 8 && Bytes(rec, kHeader, 8) == Bytes(8, '\0')) {
            off += 8;
        } else {
            res.server_ctr_disabled = true;
        }
        for (std::size_t i = 0; i < 16 && off + i < unmasked.size(); ++i) unmasked[off + i] ^= mask[i];
        Bytes plain;
        const std::uint64_t seq0 = res.read.seq;
        if (!res.read.open(unmasked, plain)) {
            res.read.seq = seq0;
            if (res.read.open(rec, plain)) fail("restls: server authentication failed (not a Restls server, or a wrong password)");
            fail("tls: record authentication failed");
        }
        const Bytes expect = handshake_msg(20, prf(md, master, "server finished", digest(md, transcript), 12));
        if (plain != expect) fail("tls: bad server Finished");
        break;
    }
}

// ------------------------------------------------------------ data records
struct Params {
    Bytes secret, server_random, client_finished;
    std::vector<Line> script;
    bool gcm12 = false;               // TLS 1.2 AES-GCM: explicit 8-byte counters
    bool server_ctr_disabled = false;  // the server's records carry no counter
};

using OpenReal = std::function<bool(Bytes& record, std::uint8_t& type, Bytes& body)>;

class RestlsConn final : public net::Stream {
public:
    RestlsConn(StreamPtr owner, net::Stream& io, Bytes pending, Params p, OpenReal open_real)
        : owner_(std::move(owner)), io_(io), reader_(io, std::move(pending)), p_(std::move(p)),
          open_real_(std::move(open_real)) {}

    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        if (!n) return 0;
        std::lock_guard<std::mutex> rl(rmu_);
        while (plain_pos_ >= plain_.size()) {
            plain_.clear();
            plain_pos_ = 0;
            if (eof_) return 0;
            Bytes rec = reader_.next(dl);
            if (rec.empty() || static_cast<std::uint8_t>(rec[0]) == kAlert) {
                eof_ = true;
                return 0;
            }
            Bytes data;
            int response = -1;
            if (static_cast<std::uint8_t>(rec[0]) == kAppData && parse(rec, data, response)) {
                std::lock_guard<std::mutex> wl(wmu_);
                if (pending_) {
                    // The reply the script waited for: release held data.
                    pending_ = false;
                    write_locked({}, false, dl);
                }
                ++to_client_;
                for (int i = 0; i < response; ++i) write_locked({}, true, dl);
                plain_ = std::move(data);
                continue;
            }
            // A record of the dest site relayed as it is: open it with the
            // TLS keys (restoring the counter the server overwrote) and drop.
            if (p_.gcm12 && !p_.server_ctr_disabled && rec.size() >= kHeader + 8) {
                Bytes ctr;
                put_be64(ctr, ++real_ctr_);
                std::memcpy(rec.data() + kHeader, ctr.data(), 8);
            }
            std::uint8_t type = 0;
            Bytes body;
            if (!open_real_(rec, type, body)) fail("restls: bad record from the server");
            ++to_client_;
            if (type == kAlert) {
                eof_ = true;
                return 0;
            }
        }
        const std::size_t k = std::min(n, plain_.size() - plain_pos_);
        std::memcpy(buf, plain_.data() + plain_pos_, k);
        plain_pos_ += k;
        return k;
    }

    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        if (!n) return;
        std::lock_guard<std::mutex> wl(wmu_);
        write_locked(Bytes(static_cast<const char*>(buf), n), false, dl);
    }

    void close() override { owner_->close(); }
    void interrupt() override { io_.interrupt(); }
    std::string remote_address() const override { return owner_->remote_address(); }

private:
    Bytes hash_prefix(bool to_client) const {
        Bytes h = p_.server_random;
        h += to_client ? "server-to-client" : "client-to-server";
        put_be64(h, to_client ? to_client_ : to_server_);
        return h;
    }

    // restls-client-go's extractRestlsAppData.
    bool parse(const Bytes& rec, Bytes& data, int& response) const {
        std::size_t off = kHeader;
        if (p_.gcm12 && !p_.server_ctr_disabled) {
            if (rec.size() < kHeader + 8 + kAuthLen || be64(rec.data() + kHeader) != to_client_ + 1) return false;
            off += 8;
        }
        if (rec.size() < off + kAuthLen) return false;
        Bytes payload = rec.substr(off);
        const Bytes pre = hash_prefix(true);
        const Bytes mac = crypto::blake3_keyed(p_.secret, pre + rec.substr(0, off) + payload.substr(kMacLen));
        if (CRYPTO_memcmp(mac.data(), payload.data(), kMacLen) != 0) return false;
        const Bytes mask =
            crypto::blake3_keyed(p_.secret, pre + payload.substr(kAuthLen, std::min<std::size_t>(32, payload.size() - kAuthLen)));
        for (int i = 0; i < 4; ++i) payload[kMacLen + i] ^= mask[i];
        const std::size_t len = be16(payload.data() + kMacLen);
        const unsigned c0 = static_cast<unsigned char>(payload[kMacLen + 2]);
        const unsigned c1 = static_cast<unsigned char>(payload[kMacLen + 3]);
        if (c0 > 1 || len > payload.size() - kAuthLen) return false;
        response = c0 == 1 ? static_cast<int>(c1) : -1;
        data = payload.substr(kAuthLen, len);
        return true;
    }

    // restls-client-go's writeRestlsApplicationRecord: data is held while
    // the server owes a reply; `fake` sends one reply record.
    void write_locked(const Bytes& fresh, bool fake, Deadline dl) {
        if (fake) pending_ = false;
        if (pending_) {
            send_buf_ += fresh;
            return;
        }
        Bytes data = send_buf_.empty() ? fresh : send_buf_ + fresh;
        send_buf_.clear();
        std::size_t pos = 0;
        Bytes out;
        while (pos < data.size() || fake) {
            const std::size_t avail = data.size() - pos;
            long data_len = static_cast<long>(avail), pad = 0;
            const Line* line = to_server_ < p_.script.size() ? &p_.script[to_server_] : nullptr;
            if (line) data_len = line->len();
            if (data_len == 0) pad = 19 + rand_below(100);
            if (static_cast<long>(avail) < data_len) {
                pad = data_len - static_cast<long>(avail);
                data_len = static_cast<long>(avail);
            }
            const long hdr = static_cast<long>(kAuthLen + (p_.gcm12 ? 8 : 0));
            long payload = std::min<long>(data_len + pad + hdr, kMaxPlaintext);
            data_len = payload - hdr - pad;
            if (data_len < 0) {
                pad = payload - hdr;
                data_len = 0;
            }
            Bytes rec;
            u8put(rec, kAppData);
            u16put(rec, 0x0303);
            u16put(rec, static_cast<unsigned>(payload));
            if (p_.gcm12) put_be64(rec, to_server_ + 1);
            const std::size_t off = rec.size();
            rec.append(kAuthLen, '\0');
            rec.append(data, pos, static_cast<std::size_t>(data_len));
            rec += crypto::random_bytes(static_cast<std::size_t>(pad));
            const Bytes pre = hash_prefix(false);
            const std::size_t body = static_cast<std::size_t>(data_len + pad);
            const Bytes mask =
                crypto::blake3_keyed(p_.secret, pre + rec.substr(off + kAuthLen, std::min<std::size_t>(32, body)));
            Bytes lc;
            put_be16(lc, static_cast<std::uint16_t>(data_len));
            u8put(lc, line && line->interrupt() ? 1 : 0);
            u8put(lc, line && line->interrupt() ? static_cast<unsigned>(line->response) : 0);
            for (int i = 0; i < 4; ++i) rec[off + kMacLen + i] = static_cast<char>(lc[i] ^ mask[i]);
            Bytes auth = pre;
            if (!p_.client_finished.empty()) {
                auth += p_.client_finished;
                p_.client_finished.clear();
            }
            auth += rec.substr(0, off);
            auth += rec.substr(off + kMacLen);
            const Bytes mac = crypto::blake3_keyed(p_.secret, auth);
            std::memcpy(rec.data() + off, mac.data(), kMacLen);
            out += rec;
            ++to_server_;
            pos += static_cast<std::size_t>(data_len);
            if (line && line->interrupt() && !fake) {
                pending_ = true;
                break;
            }
            fake = false;
        }
        send_buf_ = data.substr(pos);
        if (!out.empty()) io_.write_all(out, dl);
    }

    StreamPtr owner_;
    net::Stream& io_;
    RecordReader reader_;
    Params p_;
    OpenReal open_real_;
    std::mutex rmu_, wmu_;
    std::uint64_t to_client_ = 0, to_server_ = 0, real_ctr_ = 0;
    bool pending_ = false, eof_ = false;
    Bytes send_buf_, plain_;
    std::size_t plain_pos_ = 0;
};

// The TLS 1.3 session ID: a MAC over the hello's key shares (and PSK
// identities, which this client never sends), then random bytes.
Bytes tls13_session_id(const Bytes& secret, const std::string& hello) {
    Reader r(std::string_view(hello).substr(4));
    r.u16();
    r.bytes(32);
    r.bytes(r.u8());
    r.bytes(r.u16());
    r.bytes(r.u8());
    Bytes material;
    Reader exts(r.bytes(r.u16()));
    while (!exts.empty()) {
        const unsigned t = exts.u16();
        Reader v(exts.bytes(exts.u16()));
        if (t != 0x0033) continue;
        Reader list(v.bytes(v.u16()));
        while (!list.empty()) {
            u16put(material, list.u16());
            material += Bytes(list.bytes(list.u16()));
        }
    }
    return crypto::blake3_keyed(secret, material).substr(0, 16) + crypto::random_bytes(16);
}

}  // namespace

std::string restls_check(const RestlsOptions& o) {
    const std::string hint = lower(o.version_hint);
    if (hint != "tls12" && hint != "tls13") return "invalid version hint: should be either tls12 or tls13";
    std::vector<Line> lines;
    if (auto e = parse_script(o.script.empty() ? kDefaultScript : o.script, lines); !e.empty()) return e;
    if (!o.fingerprint.empty()) {
        Bytes fp;
        if (auto e = fingerprint_bytes(o.fingerprint, fp); !e.empty()) return e;
    }
    return {};
}

StreamPtr restls_client(StreamPtr s, const RestlsOptions& o, Deadline dl) {
    if (auto e = restls_check(o); !e.empty()) fail("restls: " + e);
    Params p;
    p.secret = crypto::blake3_derive_key("restls-traffic-key", o.password, 32);
    parse_script(o.script.empty() ? kDefaultScript : o.script, p.script);
    if (lower(o.version_hint) == "tls13") {
        MiniTlsOptions m;
        m.sni = o.host;
        m.alpn = o.alpn;
        m.verify_chain = [o](const std::vector<std::string>& chain) { verify_restls_chain(chain, o); };
        const Bytes secret = p.secret;
        m.session_id = [secret](const std::string& hello, const std::string&, const std::string&, const std::string&) {
            return tls13_session_id(secret, hello);
        };
        m.first_record_mask = [secret](const std::string& server_random) {
            return crypto::blake3_keyed(secret, server_random).substr(0, 16);
        };
        StreamPtr tls = minitls_client(std::move(s), m, dl);
        auto* mini = dynamic_cast<MiniTlsConn*>(tls.get());
        if (!mini->first_record_unmasked())
            fail("restls: server authentication failed (not a Restls server, or a wrong password)");
        p.server_random = mini->server_random();
        p.client_finished = mini->client_finished_record();
        Bytes pending = mini->take_unconsumed();
        net::Stream& io = mini->inner();
        OpenReal open = [mini](Bytes& rec, std::uint8_t& type, Bytes& body) { return mini->open_record(rec, type, body); };
        return std::make_unique<RestlsConn>(std::move(tls), io, std::move(pending), std::move(p), std::move(open));
    }
    RecordReader rr(*s);
    Tls12Result res;
    tls12_handshake(*s, rr, o, p.secret, dl, res);
    p.server_random = res.server_random;
    p.gcm12 = res.gcm;
    p.server_ctr_disabled = res.server_ctr_disabled;
    auto read = std::make_shared<Aead12>(std::move(res.read));
    OpenReal open = [read](Bytes& rec, std::uint8_t& type, Bytes& body) {
        if (!read->open(rec, body)) return false;
        type = static_cast<std::uint8_t>(rec[0]);
        return true;
    };
    net::Stream& io = *s;
    Bytes pending = rr.take();
    return std::make_unique<RestlsConn>(std::move(s), io, std::move(pending), std::move(p), std::move(open));
}

}  // namespace ms::proxy
