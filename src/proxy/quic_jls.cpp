// See quic_jls.hpp. The key schedule follows RFC 8446 section 7.1; the
// extensions follow RFC 9001 (no legacy session ID, no middlebox
// compatibility mode, quic_transport_parameters).
#include "proxy/quic_jls.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include <cstring>
#include <stdexcept>

#include "proxy/base.hpp"
#include "proxy/crypto.hpp"
#include "proxy/minitls.hpp"

namespace ms::proxy {
namespace {

using Bytes = std::string;

[[noreturn]] void tls_fail(const std::string& what) { throw std::runtime_error(what); }

void u16put(Bytes& b, unsigned v) { put_be16(b, static_cast<std::uint16_t>(v)); }
void u24put(Bytes& b, std::size_t v) {
    b.push_back(static_cast<char>(v >> 16));
    b.push_back(static_cast<char>(v >> 8));
    b.push_back(static_cast<char>(v));
}
Bytes vec8(const Bytes& d) { return Bytes(1, static_cast<char>(d.size())) + d; }
Bytes vec16(const Bytes& d) {
    Bytes b;
    u16put(b, static_cast<unsigned>(d.size()));
    return b + d;
}
Bytes ext(unsigned type, const Bytes& body) {
    Bytes b;
    u16put(b, type);
    return b + vec16(body);
}

Bytes hash_of(const char* md, std::string_view data) {
    unsigned char out[64];
    unsigned int n = 0;
    EVP_Digest(data.data(), data.size(), out, &n, std::strcmp(md, "SHA384") == 0 ? EVP_sha384() : EVP_sha256(),
               nullptr);
    return Bytes(reinterpret_cast<char*>(out), n);
}

Bytes hkdf_label(const char* md, const Bytes& secret, const std::string& label, const Bytes& ctx, std::size_t len) {
    Bytes info;
    u16put(info, static_cast<unsigned>(len));
    info += vec8("tls13 " + label);
    info += vec8(ctx);
    return crypto::hkdf_expand(md, secret, info, len);
}

class Reader {
public:
    explicit Reader(std::string_view d) : d_(d) {}
    unsigned u8() { return static_cast<unsigned char>(take(1)[0]); }
    unsigned u16() {
        const auto s = take(2);
        return (static_cast<unsigned char>(s[0]) << 8) | static_cast<unsigned char>(s[1]);
    }
    std::size_t u24() {
        const auto s = take(3);
        return (static_cast<std::size_t>(static_cast<unsigned char>(s[0])) << 16) |
               (static_cast<unsigned char>(s[1]) << 8) | static_cast<unsigned char>(s[2]);
    }
    std::string_view take(std::size_t n) {
        if (n > d_.size() - off_) tls_fail("tls: truncated message");
        const auto s = d_.substr(off_, n);
        off_ += n;
        return s;
    }
    bool empty() const { return off_ == d_.size(); }

private:
    std::string_view d_;
    std::size_t off_ = 0;
};

}  // namespace

QuicJlsClient::QuicJlsClient(std::string sni, std::vector<std::string> alpn, std::string username,
                             std::string password)
    : sni_(std::move(sni)), alpn_(std::move(alpn)), user_(std::move(username)), pass_(std::move(password)) {}

const char* QuicJlsClient::md() const { return suite_ == 0x1302 ? "SHA384" : "SHA256"; }
std::size_t QuicJlsClient::hash_len() const { return suite_ == 0x1302 ? 48 : 32; }

std::string QuicJlsClient::client_hello(std::string_view transport_params) {
    const auto kp = crypto::x25519_generate();
    priv_ = kp.priv;
    Bytes exts;
    if (!sni_.empty()) {
        Bytes name(1, '\0');
        name += vec16(sni_);
        exts += ext(0x0000, vec16(name));
    }
    exts += ext(0x000a, vec16(Bytes("\x00\x1d", 2)));  // supported_groups: x25519
    {
        Bytes algs;
        for (unsigned a : {0x0403u, 0x0804u, 0x0401u, 0x0503u, 0x0805u, 0x0501u, 0x0806u, 0x0601u, 0x0807u})
            u16put(algs, a);
        exts += ext(0x000d, vec16(algs));
    }
    if (!alpn_.empty()) {
        Bytes list;
        for (const auto& a : alpn_) {
            if (a.empty() || a.size() > 255) tls_fail("tls: invalid ALPN");
            list += vec8(a);
        }
        exts += ext(0x0010, vec16(list));
    }
    exts += ext(0x002b, vec8(Bytes("\x03\x04", 2)));  // supported_versions: TLS 1.3
    {
        Bytes share;
        u16put(share, 0x001d);
        share += vec16(kp.pub);
        exts += ext(0x0033, vec16(share));
    }
    exts += ext(0x0039, Bytes(transport_params));

    Bytes body;
    u16put(body, 0x0303);
    const std::size_t random_off = body.size();
    body += Bytes(32, '\0');
    body += vec8({});  // QUIC: empty legacy_session_id
    Bytes suites;
    for (unsigned s : {0x1301u, 0x1302u, 0x1303u}) u16put(suites, s);
    body += vec16(suites);
    body += vec8(Bytes(1, '\0'));
    body += vec16(exts);

    Bytes msg(1, 1);
    u24put(msg, body.size());
    msg += body;
    // JLS: the random seals a fresh seed under keys bound to the whole
    // hello with the random zeroed.
    const Bytes fake = jls_fake_random(user_, pass_, crypto::random_bytes(16), msg);
    std::memcpy(msg.data() + 4 + random_off, fake.data(), 32);
    transcript_ = msg;
    return msg;
}

void QuicJlsClient::feed(int level, std::string_view data) {
    if (level < 0 || level > 2) tls_fail("tls: unexpected encryption level");
    auto& buf = buf_[level];
    buf.append(data);
    while (buf.size() >= 4) {
        const std::size_t len = (static_cast<std::size_t>(static_cast<unsigned char>(buf[1])) << 16) |
                                (static_cast<unsigned char>(buf[2]) << 8) | static_cast<unsigned char>(buf[3]);
        if (len > (1u << 20)) tls_fail("tls: handshake message too large");
        if (buf.size() < 4 + len) break;
        const Bytes msg = buf.substr(0, 4 + len);
        buf.erase(0, 4 + len);
        const unsigned type = static_cast<unsigned char>(msg[0]);
        if (level == 0) {
            if (type != 2 || handshake_ready()) tls_fail("tls: unexpected message in Initial packets");
            on_server_hello(msg);
        } else if (level == 1) {
            if (!handshake_ready() || complete()) tls_fail("tls: unexpected handshake message");
            on_handshake_message(msg);
        } else {
            // After the handshake: NewSessionTicket is not used; QUIC
            // forbids KeyUpdate messages.
            if (type != 4) tls_fail("tls: unexpected post-handshake message " + std::to_string(type));
        }
    }
}

void QuicJlsClient::on_server_hello(const std::string& msg) {
    Reader r(std::string_view(msg).substr(4));
    if (r.u16() != 0x0303) tls_fail("tls: bad ServerHello legacy version");
    const Bytes random(r.take(32));
    static const char kHrr[] = "\xCF\x21\xAD\x74\xE5\x9A\x61\x11\xBE\x1D\x8C\x02\x1E\x65\xB8\x91"
                               "\xC2\xA2\x11\x16\x7A\xBB\x8C\x5E\x07\x9E\x09\xE2\xC8\xA8\x33\x9C";
    // JLS v3 does not allow HelloRetryRequest.
    if (random == Bytes(kHrr, 32)) tls_fail("tls: jls authentication failed");
    if (!r.take(r.u8()).empty()) tls_fail("tls: invalid ServerHello session id echo");
    const unsigned suite = r.u16();
    if (r.u8() != 0) tls_fail("tls: unsupported compression method");
    Bytes server_pub;
    unsigned version = 0;
    if (!r.empty()) {
        Reader e(r.take(r.u16()));
        while (!e.empty()) {
            const unsigned t = e.u16();
            Reader v(e.take(e.u16()));
            if (t == 0x002b) {
                version = v.u16();
            } else if (t == 0x0033) {
                if (v.u16() != 0x001d) tls_fail("tls: server chose an unsupported key exchange group");
                server_pub = Bytes(v.take(v.u16()));
            }
        }
    }
    if (!r.empty()) tls_fail("tls: trailing ServerHello data");
    if (version != 0x0304) tls_fail("tls: server does not speak TLS 1.3");
    if (suite != 0x1301 && suite != 0x1302 && suite != 0x1303) tls_fail("tls: unsupported cipher suite");
    if (server_pub.size() != 32) tls_fail("tls: invalid key_share");

    Bytes auth = msg;
    std::memset(auth.data() + 6, 0, 32);
    if (!jls_check_random(user_, pass_, random, auth)) tls_fail("tls: jls authentication failed");

    suite_ = static_cast<std::uint16_t>(suite);
    transcript_ += msg;
    const Bytes shared = crypto::x25519_shared(priv_, server_pub);
    if (shared.empty()) tls_fail("tls: bad server key share");
    const Bytes zero(hash_len(), '\0');
    const Bytes early = crypto::hkdf_extract(md(), zero, zero);
    const Bytes derived = hkdf_label(md(), early, "derived", hash_of(md(), {}), hash_len());
    hs_secret_ = crypto::hkdf_extract(md(), derived, shared);
    const Bytes th = hash_of(md(), transcript_);
    c_hs_ = hkdf_label(md(), hs_secret_, "c hs traffic", th, hash_len());
    s_hs_ = hkdf_label(md(), hs_secret_, "s hs traffic", th, hash_len());
}

void QuicJlsClient::on_handshake_message(const std::string& msg) {
    const unsigned type = static_cast<unsigned char>(msg[0]);
    Reader r(std::string_view(msg).substr(4));
    if (type == 13) tls_fail("tls: client certificates are not supported");
    if (type != static_cast<unsigned>(expected_)) tls_fail("tls: unexpected handshake message " + std::to_string(type));
    if (type == 8) {  // EncryptedExtensions
        Reader e(r.take(r.u16()));
        bool have_tp = false;
        while (!e.empty()) {
            const unsigned t = e.u16();
            const std::string_view body = e.take(e.u16());
            if (t == 0x0010) {
                Reader v(body);
                if (v.u16() != body.size() - 2) tls_fail("tls: malformed ALPN");
                selected_alpn_ = Bytes(v.take(v.u8()));
                bool offered = false;
                for (const auto& a : alpn_) offered |= a == selected_alpn_;
                if (!v.empty() || !offered) tls_fail("tls: invalid ALPN selection");
            } else if (t == 0x0039) {
                server_tp_ = Bytes(body);
                have_tp = true;
            }
        }
        if (!have_tp) tls_fail("tls: missing QUIC transport parameters");
        expected_ = 11;
    } else if (type == 11) {
        // The camouflage certificate of a JLS-authenticated server is not
        // checked; CertificateVerify still has to follow.
        expected_ = 15;
        r = Reader("");
    } else if (type == 15) {
        expected_ = 20;
        r = Reader("");
    } else if (type == 20) {  // Finished
        const Bytes fk = hkdf_label(md(), s_hs_, "finished", {}, hash_len());
        const Bytes expect = crypto::hmac(md(), fk, hash_of(md(), transcript_));
        const auto got = r.take(hash_len());
        if (expect.size() != hash_len() || CRYPTO_memcmp(got.data(), expect.data(), expect.size()) != 0)
            tls_fail("tls: bad server Finished");
        transcript_ += msg;
        const Bytes th = hash_of(md(), transcript_);
        const Bytes derived = hkdf_label(md(), hs_secret_, "derived", hash_of(md(), {}), hash_len());
        const Bytes master = crypto::hkdf_extract(md(), derived, Bytes(hash_len(), '\0'));
        c_ap_ = hkdf_label(md(), master, "c ap traffic", th, hash_len());
        s_ap_ = hkdf_label(md(), master, "s ap traffic", th, hash_len());
        const Bytes cfk = hkdf_label(md(), c_hs_, "finished", {}, hash_len());
        const Bytes verify = crypto::hmac(md(), cfk, th);
        client_finished_ = Bytes(1, 20);
        u24put(client_finished_, verify.size());
        client_finished_ += verify;
        expected_ = -1;
        if (!r.empty()) tls_fail("tls: trailing data in Finished");
        return;
    }
    if (!r.empty()) tls_fail("tls: trailing data in handshake message");
    transcript_ += msg;
}

}  // namespace ms::proxy
