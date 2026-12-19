// OpenVPN (mihomo's "openvpn" proxy type): a client for `dev tun` servers
// over UDP or TCP, with the tunnel's TCP and UDP traffic carried by the
// userspace TCP/IP stack in netstack.hpp.
//
// Covered, as in mihomo's transport/openvpn: the reliable control channel
// with TLS (client certificate and/or auth-user-pass), key method 2 with the
// TLS 1.0 PRF, tls-auth, tls-crypt and tls-crypt-v2, PUSH_REPLY parsing
// (ifconfig, ifconfig-ipv6, peer-id, cipher / data-ciphers, auth-token),
// cipher negotiation, AES-GCM / ChaCha20-Poly1305 and AES-CBC + HMAC data
// channels with P_DATA_V1 and P_DATA_V2, comp-lzo framing (sending
// uncompressed, receiving LZO), keepalive pings, ping-restart, and keys
// renegotiated by the server (soft reset). DNS through the tunnel follows
// remote-dns-resolve with `dns`. Not covered, as in mihomo: dev tap,
// compress / lz4, and client-initiated renegotiation.
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <map>
#include <mutex>
#include <set>
#include <thread>

#include "net/dns.hpp"
#include "proxy/crypto.hpp"
#include "proxy/encoding.hpp"
#include "proxy/lzo.hpp"
#include "proxy/netstack.hpp"
#include "proxy/openvpn.hpp"
#include "proxy/protocols.hpp"

namespace ms::proxy {
namespace ovpn {

using net::Clock;
using net::NetError;
using std::chrono::milliseconds;
using std::chrono::seconds;

[[noreturn]] void fail(const std::string& what) { throw std::runtime_error(what); }

// ------------------------------------------------------------------ config

namespace {

std::string trim(std::string s) {
    const auto b = s.find_first_not_of(" \t\r\n");
    if (b == std::string::npos) return {};
    const auto e = s.find_last_not_of(" \t\r\n");
    return s.substr(b, e - b + 1);
}

std::string upper(std::string s) {
    for (auto& c : s) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    return s;
}

bool is_pem(const std::string& text) {
    BIO* b = BIO_new_mem_buf(text.data(), static_cast<int>(text.size()));
    char* name = nullptr;
    char* header = nullptr;
    unsigned char* data = nullptr;
    long len = 0;
    const bool ok = PEM_read_bio(b, &name, &header, &data, &len) == 1;
    OPENSSL_free(name);
    OPENSSL_free(header);
    OPENSSL_free(data);
    BIO_free(b);
    ERR_clear_error();
    return ok;
}

}  // namespace

std::string normalize_cipher(const std::string& c) {
    const std::string u = upper(trim(c));
    if (u.empty()) return kAes128Gcm;
    if (u == "AES-CBC") return "AES-128-CBC";
    return u;
}

std::string normalize_auth(const std::string& a) {
    const std::string u = upper(trim(a));
    if (u.empty()) return "SHA256";
    if (u == "SHA-1") return "SHA1";
    return u;
}

bool supported_cipher(const std::string& c) {
    return c == "AES-128-GCM" || c == "AES-192-GCM" || c == "AES-256-GCM" || c == "AES-128-CBC" ||
           c == "AES-192-CBC" || c == "AES-256-CBC" || c == "CHACHA20-POLY1305";
}

std::size_t cipher_key_length(const std::string& c) {
    if (c == "AES-256-GCM" || c == "AES-256-CBC" || c == "CHACHA20-POLY1305") return 32;
    if (c == "AES-192-GCM" || c == "AES-192-CBC") return 24;
    return 16;
}

bool is_aead(const std::string& c) { return c.find("GCM") != std::string::npos || c == "CHACHA20-POLY1305"; }

std::string Config::negotiate(const std::vector<std::string>& pushed_ciphers, const std::string& pushed_cipher) const {
    if (pushed_ciphers.empty() && pushed_cipher.empty()) return cipher;
    if (!data_ciphers.empty()) {
        std::vector<std::string> server = pushed_ciphers;
        if (server.empty()) server.push_back(pushed_cipher);
        for (const auto& s : server) {
            const std::string n = normalize_cipher(s);
            for (const auto& l : data_ciphers)
                if (normalize_cipher(l) == n) return n;
        }
        if (!fallback_cipher.empty()) return normalize_cipher(fallback_cipher);
        std::string a, b;
        for (const auto& x : data_ciphers) a += (a.empty() ? "" : " ") + x;
        for (const auto& x : server) b += (b.empty() ? "" : " ") + x;
        fail("no common data cipher between client [" + a + "] and server [" + b + "]");
    }
    if (!pushed_cipher.empty()) {
        const std::string n = normalize_cipher(pushed_cipher);
        if (n == cipher) return n;
        if (!fallback_cipher.empty()) return normalize_cipher(fallback_cipher);
        if (supported_cipher(n)) return n;
        fail("server pushed unsupported cipher \"" + pushed_cipher + "\"");
    }
    for (const auto& s : pushed_ciphers) {
        const std::string n = normalize_cipher(s);
        if (supported_cipher(n)) return fallback_cipher.empty() ? n : normalize_cipher(fallback_cipher);
    }
    return cipher;
}

Bytes decode_static_key(const std::string& block) {
    std::string hex;
    std::size_t pos = 0;
    while (pos <= block.size()) {
        auto nl = block.find('\n', pos);
        if (nl == std::string::npos) nl = block.size();
        const std::string line = trim(block.substr(pos, nl - pos));
        pos = nl + 1;
        if (line.empty() || line[0] == '#' || line.rfind("-----BEGIN OpenVPN Static key", 0) == 0 ||
            line.rfind("-----END OpenVPN Static key", 0) == 0)
            continue;
        hex += line;
    }
    Bytes key;
    if (!crypto::unhex(hex, key)) fail("encoding/hex: invalid byte");
    if (key.size() != 256)
        fail("invalid static key length " + std::to_string(key.size()) + ", expected 256 bytes");
    return key;
}

void decode_tls_crypt_v2(const std::string& pem, Bytes& key, Bytes& wrapped) {
    BIO* b = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
    char* name = nullptr;
    char* header = nullptr;
    unsigned char* data = nullptr;
    long len = 0;
    const bool ok = PEM_read_bio(b, &name, &header, &data, &len) == 1;
    const std::string type = ok ? name : "";
    const Bytes body = ok ? Bytes(reinterpret_cast<char*>(data), static_cast<std::size_t>(len)) : Bytes();
    OPENSSL_free(name);
    OPENSSL_free(header);
    OPENSSL_free(data);
    BIO_free(b);
    ERR_clear_error();
    if (!ok || type != "OpenVPN tls-crypt-v2 client key") fail("invalid tls-crypt-v2 client PEM");
    if (body.size() <= 256) fail("tls-crypt-v2 client PEM missing wrapped key");
    key = body.substr(0, 256);
    wrapped = body.substr(256);
}

void Config::prepare() {
    server = trim(server);
    const std::string p = lower(trim(proto));
    if (p.empty() || p == "udp" || p == "udp4") proto = "udp";
    else if (p == "tcp" || p == "tcp-client" || p == "tcp4" || p == "tcp4-client") proto = "tcp";
    else proto = p;
    dev = lower(trim(dev.empty() ? "tun" : dev));
    cipher = normalize_cipher(cipher);
    auth = normalize_auth(auth);
    const std::string lz = lower(trim(comp_lzo));
    comp_lzo = (lz == "yes" || lz == "adaptive") ? "yes" : lz;

    if (server.empty() || port == 0) fail("openvpn config requires remote host and port");
    if (dev != "tun") fail("unsupported openvpn dev \"" + dev + "\": only dev tun is supported");
    if (proto != "udp" && proto != "tcp")
        fail("unsupported openvpn proto \"" + proto + "\": only udp and tcp are supported");
    if (!supported_cipher(cipher))
        fail("unsupported openvpn cipher \"" + cipher +
             "\": only AES-128-GCM, AES-192-GCM, AES-256-GCM, AES-128-CBC, AES-192-CBC, AES-256-CBC and "
             "CHACHA20-POLY1305 are supported");
    if (auth != "MD5" && auth != "SHA1" && auth != "SHA256" && auth != "SHA384" && auth != "SHA512")
        fail("unsupported openvpn auth \"" + auth + "\": only MD5, SHA1, SHA256, SHA384 and SHA512 are supported");
    if (key_direction != "1" && key_direction != "0" && !key_direction.empty())
        fail("unsupported openvpn key-direction \"" + key_direction + "\": only '1' and '0' are supported");
    const bool has_auth = !trim(tls_auth).empty(), has_crypt = !trim(tls_crypt).empty(),
               has_v2 = !trim(tls_crypt_v2).empty();
    if (has_auth && has_crypt) fail("openvpn tls-auth and tls-crypt are mutually exclusive");
    if (has_v2 && (has_auth || has_crypt))
        fail("openvpn tls-crypt-v2 is mutually exclusive with tls-auth and tls-crypt");
    if (trim(ca).empty()) fail("openvpn config requires inline <ca> block");
    if (!is_pem(ca)) fail("inline <ca> block is not PEM");
    const bool has_cert = !trim(cert).empty() || !trim(key).empty();
    if (has_cert) {
        if (trim(cert).empty() || trim(key).empty())
            fail("openvpn cert and key must both be set when using client certificate auth");
        if (!is_pem(cert)) fail("inline <cert> block is not PEM");
        if (!is_pem(key)) fail("inline <key> block is not PEM");
    } else if (trim(username).empty()) {
        fail("openvpn requires either cert+key or username (auth-user-pass)");
    }
    if (ping < 0) fail("openvpn ping interval must be positive");
    if (ping_restart < 0) fail("openvpn ping restart must be positive");
    if (has_auth) {
        try {
            tls_auth_key = decode_static_key(tls_auth);
        } catch (const std::exception& e) {
            fail(std::string("parse tls-auth key: ") + e.what());
        }
    }
    if (has_crypt) {
        try {
            tls_crypt_key = decode_static_key(tls_crypt);
        } catch (const std::exception& e) {
            fail(std::string("parse tls-crypt key: ") + e.what());
        }
    }
    if (has_v2) {
        try {
            decode_tls_crypt_v2(tls_crypt_v2, tls_crypt_v2_key, tls_crypt_v2_wrapped);
        } catch (const std::exception& e) {
            fail(std::string("parse tls-crypt-v2 client key: ") + e.what());
        }
    }
}

std::string options_string(const Config& c, const std::string& cipher) {
    const std::string proto = c.proto == "tcp" ? "TCPv4_CLIENT" : "UDPv4";
    const std::string keysize =
        (cipher == "AES-256-GCM" || cipher == "AES-256-CBC" || cipher == "CHACHA20-POLY1305") ? "256" : "128";
    const bool lzo = c.comp_lzo == "yes";
    return std::string("V4,dev-type tun,link-mtu ") + (lzo ? "1544" : "1550") + ",tun-mtu 1500,proto " + proto +
           "," + (lzo ? "comp-lzo," : "") + "cipher " + cipher + ",auth " + c.auth + ",keysize " + keysize +
           ",key-method 2,tls-client";
}

std::string peer_info(const Config& c, const std::string& cipher) {
    std::string ver = "mihomo-openvpn";
    if (auto it = c.peer_info.find("IV_VER"); it != c.peer_info.end()) ver = it->second;
    const bool lzo = c.comp_lzo == "yes";
    std::string ciphers = cipher;
    if (!c.data_ciphers.empty()) {
        ciphers.clear();
        for (const auto& d : c.data_ciphers) ciphers += (ciphers.empty() ? "" : ":") + normalize_cipher(d);
    }
    // IV_PROTO: DATA_V2 (2), REQUEST_PUSH (4), AUTH_PENDING_KW (16).
    std::string out = "IV_VER=" + ver + "\nIV_PROTO=22\n" + (lzo ? "IV_LZO=1\n" : "") + "IV_CIPHERS=" + ciphers + "\n";
    for (const auto& [k, v] : c.peer_info) {  // std::map: sorted keys
        if (k == "IV_VER" || k == "IV_PROTO" || k == "IV_CIPHERS") continue;
        if (k == "IV_LZO" && lzo) continue;
        out += k + "=" + v + "\n";
    }
    return out;
}

// --------------------------------------------------------------- key method

namespace {

void put_string(Bytes& out, const std::string& s) {
    if (s.empty()) {
        put_be16(out, 0);
        return;
    }
    const std::string v = s.size() + 1 > 0xffff ? s.substr(0, 0xfffe) : s;
    put_be16(out, static_cast<std::uint16_t>(v.size() + 1));
    out += v;
    out.push_back('\0');
}

Bytes p_hash(const char* md, std::string_view secret, std::string_view seed, std::size_t n) {
    Bytes out;
    Bytes a = crypto::hmac(md, secret, seed);
    while (out.size() < n) {
        out += crypto::hmac(md, secret, a + std::string(seed));
        a = crypto::hmac(md, secret, a);
    }
    out.resize(n);
    return out;
}

}  // namespace

Bytes prf(std::string_view secret, const std::string& label, std::string_view client_seed,
          std::string_view server_seed, std::string_view client_sid, std::string_view server_sid, std::size_t n) {
    Bytes seed = label;
    seed.append(client_seed);
    seed.append(server_seed);
    seed.append(client_sid);
    seed.append(server_sid);
    const std::size_t split = (secret.size() + 1) / 2;
    const Bytes a = p_hash("MD5", secret.substr(0, split), seed, n);
    const Bytes b = p_hash("SHA1", secret.substr(secret.size() - split), seed, n);
    Bytes out(n, '\0');
    for (std::size_t i = 0; i < n; ++i) out[i] = static_cast<char>(a[i] ^ b[i]);
    return out;
}

KeyMaterial derive_keys(const KeySource& client, std::string_view server_random1, std::string_view server_random2,
                        std::string_view client_sid, std::string_view server_sid) {
    const Bytes master = prf(client.pre_master, "OpenVPN master secret", client.random1, server_random1, {}, {}, 48);
    const Bytes block =
        prf(master, "OpenVPN key expansion", client.random2, server_random2, client_sid, server_sid, 256);
    KeyMaterial k;
    k.send_cipher = block.substr(0, 64);
    k.send_hmac = block.substr(64, 64);
    k.recv_cipher = block.substr(128, 64);
    k.recv_hmac = block.substr(192, 64);
    return k;
}

Bytes km2_client_record(const KeySource& src, const std::string& options, const std::string& user,
                        const std::string& pass, const std::string& info) {
    Bytes out(4, '\0');
    out.push_back(2);
    out += src.pre_master;
    out += src.random1;
    out += src.random2;
    put_string(out, options);
    put_string(out, user);
    put_string(out, pass);
    put_string(out, info);
    return out;
}

namespace {

bool looks_like_control_message(std::string_view b) {
    while (!b.empty() && b.front() == '\0') b.remove_prefix(1);
    if (b.empty()) return false;
    for (const char* w : {"PUSH_REPLY", "AUTH_FAILED", "PUSH_REQUEST", "AUTH_PENDING", "INFO", "RESTART", "HALT",
                          "EXIT", "CR_RESPONSE"})
        if (b.rfind(w, 0) == 0) return true;
    return false;
}

// Reads one length-prefixed string; 1 = read, 0 = needs more data,
// -1 = absent (a control message follows instead).
int read_km2_string(std::string_view b, std::size_t& off, std::string& out, bool optional) {
    if (off + 2 > b.size()) return optional && looks_like_control_message(b.substr(off)) ? -1 : 0;
    const std::size_t n = be16(b.data() + off);
    if (n == 0) {
        off += 2;
        out.clear();
        return 1;
    }
    if (off + 2 + n > b.size()) return optional && looks_like_control_message(b.substr(off)) ? -1 : 0;
    std::string_view raw = b.substr(off + 2, n);
    if (!raw.empty() && raw.back() == '\0') raw.remove_suffix(1);
    out.assign(raw);
    off += 2 + n;
    return 1;
}

}  // namespace

int parse_server_km2(std::string_view b, ServerKm2& out, std::string& err) {
    if (b.size() < 4 + 1 + 64) return 0;
    if (be32(b.data()) != 0) {
        err = "invalid key method 2 prefix";
        return -1;
    }
    if ((static_cast<unsigned char>(b[4]) & 0x0f) != 2) {
        err = "unsupported key method " + std::to_string(static_cast<unsigned char>(b[4]));
        return -1;
    }
    out.random1 = Bytes(b.substr(5, 32));
    out.random2 = Bytes(b.substr(37, 32));
    std::size_t off = 69;
    int r = read_km2_string(b, off, out.options, false);
    if (r <= 0) return 0;
    std::string ignored;
    for (int i = 0; i < 3; ++i) {
        r = read_km2_string(b, off, ignored, true);
        if (r == 0) return 0;
        if (r < 0) break;
    }
    return static_cast<int>(off);
}

// --------------------------------------------------------------- push reply

namespace {

std::vector<std::string> split_options(std::string msg) {
    while (!msg.empty() && msg.back() == '\0') msg.pop_back();
    std::vector<std::string> out;
    std::size_t pos = 0;
    bool first = true;
    while (pos <= msg.size()) {
        auto c = msg.find(',', pos);
        if (c == std::string::npos) c = msg.size();
        std::string part = trim(msg.substr(pos, c - pos));
        pos = c + 1;
        if (first && part == "PUSH_REPLY") {
            first = false;
            continue;
        }
        first = false;
        if (!part.empty()) out.push_back(part);
    }
    return out;
}

std::vector<std::string> fields_of(const std::string& s) {
    std::vector<std::string> out;
    std::size_t i = 0;
    while (i < s.size()) {
        while (i < s.size() && std::isspace(static_cast<unsigned char>(s[i]))) ++i;
        const std::size_t b = i;
        while (i < s.size() && !std::isspace(static_cast<unsigned char>(s[i]))) ++i;
        if (i > b) out.push_back(s.substr(b, i - b));
    }
    return out;
}

bool parse_v4(const std::string& s, std::uint32_t& v) {
    in_addr a{};
    if (inet_pton(AF_INET, s.c_str(), &a) != 1) return false;
    v = ntohl(a.s_addr);
    return true;
}

int mask_bits(std::uint32_t m) {
    int ones = 0;
    bool zero = false;
    for (int i = 31; i >= 0; --i) {
        if (m & (1u << i)) {
            if (zero) return -1;
            ++ones;
        } else {
            zero = true;
        }
    }
    return ones;
}

bool valid_v6_prefix(const std::string& s, std::string& addr) {
    const auto slash = s.find('/');
    addr = s.substr(0, slash);
    in6_addr a{};
    if (inet_pton(AF_INET6, addr.c_str(), &a) != 1) return false;
    if (slash == std::string::npos) return false;
    const std::string bits = s.substr(slash + 1);
    if (bits.empty() || bits.size() > 3 || !std::all_of(bits.begin(), bits.end(), ::isdigit)) return false;
    return std::atoi(bits.c_str()) <= 128;
}

}  // namespace

PushReply parse_push_reply(const std::string& message) {
    std::string m = message;
    while (!m.empty() && m.back() == '\0') m.pop_back();
    if (m.rfind("PUSH_REPLY", 0) != 0) fail("unexpected openvpn push message \"" + m + "\"");
    PushReply r;
    for (const auto& opt : split_options(m)) {
        const auto f = fields_of(opt);
        if (f.empty()) continue;
        const std::string& k = f[0];
        if (k == "ifconfig" && f.size() >= 3) {
            std::uint32_t a = 0, mask = 0;
            if (!parse_v4(f[1], a)) fail("parse pushed ipv4 address \"" + f[1] + "\"");
            if (!parse_v4(f[2], mask)) fail("parse pushed ipv4 mask \"" + f[2] + "\"");
            int bits = mask_bits(mask);
            if (bits < 0) bits = 32;  // "ifconfig <local> <remote>" (net30 / p2p)
            r.ip4 = f[1];
            r.ip4_bits = bits;
        } else if (k == "ifconfig-ipv6" && f.size() >= 2) {
            std::string addr;
            if (!valid_v6_prefix(f[1], addr)) fail("parse pushed ipv6 address \"" + f[1] + "\"");
            r.ip6 = addr;
        } else if (k == "peer-id" && f.size() >= 2) {
            char* end = nullptr;
            const unsigned long v = std::strtoul(f[1].c_str(), &end, 10);
            if (!end || *end || f[1].empty() || v > 0xffffff) fail("parse pushed peer-id \"" + f[1] + "\"");
            r.peer_id = static_cast<std::uint32_t>(v);
        } else if ((k == "data-ciphers" || k == "ncp-ciphers") && f.size() >= 2) {
            std::size_t pos = 0;
            while (pos <= f[1].size()) {
                auto c = f[1].find(':', pos);
                if (c == std::string::npos) c = f[1].size();
                const std::string one = trim(f[1].substr(pos, c - pos));
                if (!one.empty()) r.data_ciphers.push_back(one);
                pos = c + 1;
            }
        } else if (k == "cipher" && f.size() >= 2) {
            r.cipher = f[1];
        } else if (k == "auth-token" && f.size() >= 2) {
            r.auth_token = f[1];
        } else if (k == "auth-token-user" && f.size() >= 2) {
            r.auth_token_user = base64_decode_any(f[1]);
        } else if (k == "push-continuation") {
            if (f.size() != 2 || f[1].size() != 1 || f[1][0] < '0' || f[1][0] > '2') fail("invalid push-continuation");
            r.continuation = f[1][0] - '0';
        } else if (k == "ping" && f.size() >= 2) {
            r.ping = std::atoi(f[1].c_str());
        } else if (k == "ping-restart" && f.size() >= 2) {
            r.ping_restart = std::atoi(f[1].c_str());
        }
    }
    return r;
}

void merge_push(PushReply& into, const PushReply& more) {
    if (!more.ip4.empty()) {
        into.ip4 = more.ip4;
        into.ip4_bits = more.ip4_bits;
    }
    if (!more.ip6.empty()) into.ip6 = more.ip6;
    if (more.peer_id != kPeerIdUnset) into.peer_id = more.peer_id;
    into.data_ciphers.insert(into.data_ciphers.end(), more.data_ciphers.begin(), more.data_ciphers.end());
    if (!more.cipher.empty()) into.cipher = more.cipher;
    if (!more.auth_token.empty()) into.auth_token = more.auth_token;
    if (!more.auth_token_user.empty()) into.auth_token_user = more.auth_token_user;
    if (more.ping) into.ping = more.ping;
    if (more.ping_restart) into.ping_restart = more.ping_restart;
    into.continuation = more.continuation;
}

// ----------------------------------------------------------- control crypto

namespace {

const char* auth_md(const std::string& auth) {
    if (auth == "MD5") return "MD5";
    if (auth == "SHA1") return "SHA1";
    if (auth == "SHA384") return "SHA384";
    if (auth == "SHA512") return "SHA512";
    return "SHA256";
}

std::size_t auth_size(const std::string& auth) {
    if (auth == "MD5") return 16;
    if (auth == "SHA1") return 20;
    if (auth == "SHA384") return 48;
    if (auth == "SHA512") return 64;
    return 32;
}

bool equal_ct(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    unsigned char d = 0;
    for (std::size_t i = 0; i < a.size(); ++i) d |= static_cast<unsigned char>(a[i] ^ b[i]);
    return d == 0;
}

Bytes pid_bytes(std::uint32_t id, std::uint32_t t) {
    Bytes p;
    put_be32(p, id);
    put_be32(p, t);
    return p;
}

}  // namespace

TlsAuth::TlsAuth(const Bytes& key, const std::string& dir, const std::string& auth)
    : md_(auth_md(auth)), tag_(auth_size(auth)) {
    const Bytes k0 = key.substr(0, 128), k1 = key.substr(128, 128);
    const Bytes& enc = dir == "1" ? k1 : k0;
    const Bytes& dec = dir == "0" ? k1 : k0;
    enc_ = enc.substr(64, tag_);
    dec_ = dec.substr(64, tag_);
}

Bytes TlsAuth::wrap(std::string_view header, std::uint32_t id, std::uint32_t t, std::string_view plain) const {
    const Bytes pid = pid_bytes(id, t);
    const Bytes tag = crypto::hmac(md_, enc_, pid + std::string(header) + std::string(plain));
    return std::string(header) + tag + pid + std::string(plain);
}

bool TlsAuth::unwrap(std::string_view pkt, Bytes& header, std::uint32_t& id, std::uint32_t& t, Bytes& plain) const {
    if (pkt.size() < 9 + tag_ + 8 + 1) return false;
    header = Bytes(pkt.substr(0, 9));
    const std::string_view tag = pkt.substr(9, tag_);
    const std::string_view pid = pkt.substr(9 + tag_, 8);
    plain = Bytes(pkt.substr(9 + tag_ + 8));
    if (!equal_ct(tag, crypto::hmac(md_, dec_, std::string(pid) + header + plain))) return false;
    id = be32(pid.data());
    t = be32(pid.data() + 4);
    return true;
}

TlsCrypt::TlsCrypt(const Bytes& key, bool client) {
    const Bytes k0 = key.substr(0, 128), k1 = key.substr(128, 128);
    const Bytes& enc = client ? k1 : k0;
    const Bytes& dec = client ? k0 : k1;
    enc_key_ = enc.substr(0, 32);
    enc_mac_ = enc.substr(64, 32);
    dec_key_ = dec.substr(0, 32);
    dec_mac_ = dec.substr(64, 32);
}

Bytes TlsCrypt::wrap(std::string_view header, std::uint32_t id, std::uint32_t t, std::string_view plain) const {
    const Bytes ad = std::string(header) + pid_bytes(id, t);
    const Bytes tag = crypto::hmac("SHA256", enc_mac_, ad + std::string(plain));
    return ad + tag + crypto::aes_ctr(enc_key_, tag.substr(0, 16), plain);
}

bool TlsCrypt::unwrap(std::string_view pkt, Bytes& header, std::uint32_t& id, std::uint32_t& t, Bytes& plain) const {
    if (pkt.size() < 9 + 8 + 32) return false;
    const std::string_view ad = pkt.substr(0, 17);
    const std::string_view tag = pkt.substr(17, 32);
    plain = crypto::aes_ctr(dec_key_, tag.substr(0, 16), pkt.substr(49));
    if (!equal_ct(tag, crypto::hmac("SHA256", dec_mac_, std::string(ad) + plain))) return false;
    header = Bytes(pkt.substr(0, 9));
    id = be32(pkt.data() + 9);
    t = be32(pkt.data() + 13);
    return true;
}

// ------------------------------------------------------------ data channel

DataKey::DataKey(const KeyMaterial& km, const std::string& cipher, const std::string& auth, std::uint32_t peer_id,
                 std::uint8_t key_id)
    : key_id_(key_id & 7) {
    const std::size_t klen = cipher_key_length(cipher);
    if (peer_id != kPeerIdUnset) {
        header_.push_back(static_cast<char>((9 << 3) | key_id_));
        header_.push_back(static_cast<char>(peer_id >> 16));
        header_.push_back(static_cast<char>(peer_id >> 8));
        header_.push_back(static_cast<char>(peer_id));
    } else {
        header_.push_back(static_cast<char>((6 << 3) | key_id_));
    }
    if (is_aead(cipher)) {
        const std::string name = cipher == "CHACHA20-POLY1305" ? "chacha20-poly1305" : lower(cipher);
        send_aead_ = crypto::make_aead(name, km.send_cipher.substr(0, klen));
        recv_aead_ = crypto::make_aead(name, km.recv_cipher.substr(0, klen));
        if (!send_aead_ || !recv_aead_) fail("unsupported openvpn cipher \"" + cipher + "\"");
        send_iv_ = std::string(4, '\0') + km.send_hmac.substr(0, 8);
        recv_iv_ = std::string(4, '\0') + km.recv_hmac.substr(0, 8);
    } else {
        send_key_ = km.send_cipher.substr(0, klen);
        recv_key_ = km.recv_cipher.substr(0, klen);
        md_ = auth_md(auth);
        mac_size_ = auth_size(auth);
        send_mac_ = km.send_hmac.substr(0, mac_size_);
        recv_mac_ = km.recv_hmac.substr(0, mac_size_);
    }
}

Bytes DataKey::nonce(const Bytes& iv, std::uint32_t id) {
    Bytes n = iv;
    n[0] = static_cast<char>(n[0] ^ (id >> 24));
    n[1] = static_cast<char>(n[1] ^ (id >> 16));
    n[2] = static_cast<char>(n[2] ^ (id >> 8));
    n[3] = static_cast<char>(n[3] ^ id);
    return n;
}

bool DataKey::encrypt(std::string_view plain, Bytes& out) {
    if (send_id_ >= 0xFF000000u) return false;
    const std::uint32_t id = ++send_id_;
    out = header_;
    if (send_aead_) {
        Bytes pid;
        put_be32(pid, id);
        const Bytes ad = (header_.size() == 4 ? header_ : Bytes()) + pid;
        const Bytes sealed = send_aead_->seal(nonce(send_iv_, id), plain, ad);
        out += pid;
        out.append(sealed, sealed.size() - 16, 16);
        out.append(sealed, 0, sealed.size() - 16);
        return true;
    }
    const Bytes iv = crypto::random_bytes(16);
    Bytes body;
    put_be32(body, id);
    body.append(plain);
    const Bytes ct = crypto::aes_cbc(true, send_key_, iv, body, true);
    const Bytes mac = crypto::hmac(md_, send_mac_, iv + ct);
    out += mac;
    out += iv;
    out += ct;
    return true;
}

bool DataKey::decrypt(std::string_view pkt, Bytes& plain) {
    const std::size_t hs = header_size(pkt);
    if (hs == 0) return false;
    std::uint32_t id = 0;
    if (recv_aead_) {
        if (pkt.size() < hs + 4 + 16 + 1) return false;
        const std::string_view pid = pkt.substr(hs, 4);
        id = be32(pid.data());
        const Bytes ad = (hs == 4 ? Bytes(pkt.substr(0, 4)) : Bytes()) + std::string(pid);
        const Bytes combined = std::string(pkt.substr(hs + 20)) + std::string(pkt.substr(hs + 4, 16));
        if (!recv_aead_->open(nonce(recv_iv_, id), combined, plain, ad)) return false;
    } else {
        if (pkt.size() < hs + mac_size_ + 32) return false;
        const std::string_view tag = pkt.substr(hs, mac_size_);
        const std::string_view rest = pkt.substr(hs + mac_size_);
        if (!equal_ct(tag, crypto::hmac(md_, recv_mac_, rest))) return false;
        const std::string_view iv = rest.substr(0, 16), ct = rest.substr(16);
        if (ct.empty() || ct.size() % 16) return false;
        Bytes body = crypto::aes_cbc(false, recv_key_, iv, ct, false);
        const std::size_t pad = body.empty() ? 0 : static_cast<unsigned char>(body.back());
        if (pad == 0 || pad > 16 || pad > body.size()) return false;
        for (std::size_t i = body.size() - pad; i < body.size(); ++i)
            if (static_cast<unsigned char>(body[i]) != pad) return false;
        body.resize(body.size() - pad);
        if (body.size() < 4) return false;
        id = be32(body.data());
        plain = body.substr(4);
    }
    return accept(id);
}

bool DataKey::accept(std::uint32_t id) {
    if (!seen_) {
        seen_ = true;
        highest_ = id;
        window_ = 1;
        return true;
    }
    if (id > highest_) {
        const std::uint32_t shift = id - highest_;
        window_ = shift >= 64 ? 1 : (window_ << shift) | 1;
        highest_ = id;
        return true;
    }
    const std::uint32_t diff = highest_ - id;
    if (diff >= 64) return false;
    const std::uint64_t bit = std::uint64_t{1} << diff;
    if (window_ & bit) return false;
    window_ |= bit;
    return true;
}

std::size_t DataKey::header_size(std::string_view pkt) {
    if (pkt.empty()) return 0;
    const int op = static_cast<unsigned char>(pkt[0]) >> 3;
    if (op == 6) return 1;
    if (op == 9) return pkt.size() >= 4 ? 4 : 0;
    return 0;
}

const unsigned char kPing[16] = {0x2a, 0x18, 0x7b, 0xf3, 0x64, 0x1e, 0xb4, 0xcb,
                                 0x07, 0xed, 0x2d, 0x0a, 0x98, 0x1f, 0xc7, 0x48};

bool is_ping(std::string_view p) { return p.size() == 16 && std::memcmp(p.data(), kPing, 16) == 0; }

// ---------------------------------------------------------------- session

namespace {

constexpr std::uint8_t kHardResetClientV2 = 7, kHardResetServerV2 = 8, kControlV1 = 4, kAckV1 = 5,
                       kSoftResetV1 = 3, kHardResetClientV3 = 10, kDataV1 = 6, kDataV2 = 9;
constexpr std::size_t kMaxAcks = 4;
constexpr std::size_t kSendWindow = 6;
constexpr std::size_t kRecvWindow = 12;
constexpr std::size_t kControlChunk = 1100;
constexpr auto kTransitionWindow = seconds(60);

bool reliable(std::uint8_t op) {
    return op == kHardResetClientV2 || op == kHardResetServerV2 || op == kControlV1 || op == kSoftResetV1 ||
           op == kHardResetClientV3 || op == 2 || op == 1 || op == 11;
}

Bytes openssl_error() {
    const unsigned long e = ERR_get_error();
    ERR_clear_error();
    if (!e) return "unknown TLS error";
    char buf[256];
    ERR_error_string_n(e, buf, sizeof buf);
    return buf;
}

struct SslCtxDeleter {
    void operator()(SSL_CTX* c) const { SSL_CTX_free(c); }
};

SSL_CTX* build_ctx(const Config& c) {
    SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) fail("openvpn tls: " + openssl_error());
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    X509_STORE* store = SSL_CTX_get_cert_store(ctx);
    {
        BIO* b = BIO_new_mem_buf(c.ca.data(), static_cast<int>(c.ca.size()));
        int n = 0;
        while (X509* x = PEM_read_bio_X509(b, nullptr, nullptr, nullptr)) {
            X509_STORE_add_cert(store, x);
            X509_free(x);
            ++n;
        }
        BIO_free(b);
        ERR_clear_error();
        if (!n) {
            SSL_CTX_free(ctx);
            fail("parse openvpn ca certificate");
        }
    }
    // The chain must reach the CA and the leaf must allow server auth, as in
    // mihomo (x509 VerifyOptions with ExtKeyUsageServerAuth); there is no
    // host name check.
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
    X509_VERIFY_PARAM_set_purpose(SSL_CTX_get0_param(ctx), X509_PURPOSE_SSL_SERVER);
    if (!c.cert.empty()) {
        BIO* cb = BIO_new_mem_buf(c.cert.data(), static_cast<int>(c.cert.size()));
        X509* x = PEM_read_bio_X509(cb, nullptr, nullptr, nullptr);
        BIO* kb = BIO_new_mem_buf(c.key.data(), static_cast<int>(c.key.size()));
        EVP_PKEY* k = PEM_read_bio_PrivateKey(kb, nullptr, nullptr, nullptr);
        bool ok = x && k && SSL_CTX_use_certificate(ctx, x) == 1 && SSL_CTX_use_PrivateKey(ctx, k) == 1 &&
                  SSL_CTX_check_private_key(ctx) == 1;
        // Further certificates in <cert> form the chain.
        while (ok) {
            X509* extra = PEM_read_bio_X509(cb, nullptr, nullptr, nullptr);
            if (!extra) break;
            if (SSL_CTX_add_extra_chain_cert(ctx, extra) != 1) X509_free(extra);
        }
        X509_free(x);
        EVP_PKEY_free(k);
        BIO_free(cb);
        BIO_free(kb);
        if (!ok) {
            const std::string e = openssl_error();
            SSL_CTX_free(ctx);
            fail("parse client certificate/key: " + e);
        }
        ERR_clear_error();
    }
    return ctx;
}

struct Outgoing {
    std::uint32_t id = 0;
    std::uint8_t op = 0;
    Bytes payload;
    Clock::time_point next{};
    milliseconds rto{1000};
    bool sent = false;
};

struct KeyState {
    std::uint8_t key_id = 0;
    std::uint32_t send_msg = 0;
    std::uint32_t recv_msg = 0;
    std::deque<Outgoing> queue;  // reliable messages, oldest first
    std::map<std::uint32_t, std::pair<std::uint8_t, Bytes>> rx;
    std::vector<std::uint32_t> acks;
    SSL* ssl = nullptr;
    BIO* in = nullptr;   // network -> TLS
    BIO* out = nullptr;  // TLS -> network
    bool tls_done = false;
    bool km2_sent = false;
    bool km2_done = false;
    bool push_done = false;
    KeySource src;
    Bytes app;  // TLS plaintext not yet parsed
    std::unique_ptr<DataKey> data;
    Clock::time_point retire_at{};
    Clock::time_point last_push_request{};

    ~KeyState() {
        if (ssl) SSL_free(ssl);  // frees both BIOs
    }
};

}  // namespace

// One connection to the server. The owner (the outbound, and each stream
// through the tunnel) holds it by shared_ptr; its thread never does, so the
// destructor always runs on another thread and can join it.
class Session {
public:
    explicit Session(const Config& cfg) : cfg_(cfg) {}

    ~Session() {
        stop_ = true;
        wake();
        if (thread_.joinable()) thread_.join();
        // After this no IP packet reaches send_ip().
        if (nic_) nic_->shutdown();
        if (fd_ >= 0) ::close(fd_);
        if (efd_ >= 0) ::close(efd_);
    }

    void start(Deadline dl) {
        ctx_.reset(build_ctx(cfg_));
        if (!cfg_.tls_crypt_v2_key.empty()) {
            crypt_ = std::make_unique<TlsCrypt>(cfg_.tls_crypt_v2_key, true);
        } else if (!cfg_.tls_crypt_key.empty()) {
            crypt_ = std::make_unique<TlsCrypt>(cfg_.tls_crypt_key, true);
        } else if (!cfg_.tls_auth_key.empty()) {
            auth_ = std::make_unique<TlsAuth>(cfg_.tls_auth_key, cfg_.key_direction, cfg_.auth);
        }
        local_sid_ = crypto::random_bytes(8);
        user_ = trim(cfg_.username);
        pass_ = cfg_.password;
        connect(dl);
        efd_ = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        handshake_deadline_ = dl;
        {
            std::lock_guard lk(mu_);
            keys_.push_back(std::make_unique<KeyState>());
            auto& ks = *keys_.back();
            queue_reliable(ks, cfg_.tls_crypt_v2_key.empty() ? kHardResetClientV2 : kHardResetClientV3, {});
            flush_control(ks);
        }
        thread_ = std::thread([this] { loop(); });
        std::unique_lock lk(state_mu_);
        state_cv_.wait_until(lk, dl, [&] { return state_ != State::Connecting; });
        if (state_ == State::Ready) return;
        if (state_ == State::Connecting) {
            stop_ = true;
            throw NetError(NetError::Kind::Timeout, "make OpenVPN handshake: context deadline exceeded");
        }
        throw NetError(NetError::Kind::Refused, "make OpenVPN handshake: " + error_);
    }

    bool alive() const {
        std::lock_guard lk(state_mu_);
        return state_ == State::Ready;
    }

    netstack::Nic& nic() { return *nic_; }

private:
    enum class State { Connecting, Ready, Failed };

    // ------------------------------------------------------------ link
    void connect(Deadline dl) {
        const auto ips = net::resolve_system(cfg_.server, net::Network::Tcp, dl);
        if (ips.empty()) throw NetError(NetError::Kind::Resolve, "connect OpenVPN server: cannot resolve " + cfg_.server);
        const bool tcp = cfg_.proto == "tcp";
        tcp_ = tcp;
        std::string last = "no address";
        for (const auto& ip : ips) {
            sockaddr_storage ss{};
            socklen_t len = 0;
            auto* a4 = reinterpret_cast<sockaddr_in*>(&ss);
            auto* a6 = reinterpret_cast<sockaddr_in6*>(&ss);
            if (inet_pton(AF_INET, ip.c_str(), &a4->sin_addr) == 1) {
                a4->sin_family = AF_INET;
                a4->sin_port = htons(cfg_.port);
                len = sizeof(sockaddr_in);
            } else if (inet_pton(AF_INET6, ip.c_str(), &a6->sin6_addr) == 1) {
                a6->sin6_family = AF_INET6;
                a6->sin6_port = htons(cfg_.port);
                len = sizeof(sockaddr_in6);
            } else {
                continue;
            }
            const int fd = ::socket(ss.ss_family, (tcp ? SOCK_STREAM : SOCK_DGRAM) | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
            if (fd < 0) continue;
            const int buf = 4 << 20;
            ::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf, sizeof buf);
            ::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buf, sizeof buf);
            if (tcp) {
                const int one = 1;
                ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
            }
            int r = ::connect(fd, reinterpret_cast<sockaddr*>(&ss), len);
            if (r != 0 && errno == EINPROGRESS) {
                for (;;) {
                    const auto left = std::chrono::duration_cast<milliseconds>(dl - Clock::now()).count();
                    if (left <= 0) {
                        ::close(fd);
                        throw NetError(NetError::Kind::Timeout, "connect OpenVPN server: i/o timeout");
                    }
                    pollfd p{fd, POLLOUT, 0};
                    if (::poll(&p, 1, static_cast<int>(std::min<long long>(left, 1000))) > 0) break;
                }
                int err = 0;
                socklen_t el = sizeof err;
                ::getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el);
                r = err ? -1 : 0;
                errno = err;
            }
            if (r == 0) {
                fd_ = fd;
                return;
            }
            last = std::strerror(errno);
            ::close(fd);
        }
        throw NetError(NetError::Kind::Refused, "connect OpenVPN server: " + last);
    }

    void wake() {
        if (efd_ < 0) return;
        const std::uint64_t one = 1;
        [[maybe_unused]] auto n = ::write(efd_, &one, sizeof one);
    }

    // Sends one OpenVPN packet. Any thread.
    void send_link(const Bytes& pkt) {
        if (!tcp_) {
            if (::send(fd_, pkt.data(), pkt.size(), MSG_DONTWAIT) >= 0) last_send_ = Clock::now();
            return;
        }
        if (pkt.size() > 0xffff) return;
        {
            std::lock_guard lk(out_mu_);
            if (tcp_out_.size() > (8u << 20)) return;  // drop under pressure, like a full UDP buffer
            tcp_out_.push_back(static_cast<char>(pkt.size() >> 8));
            tcp_out_.push_back(static_cast<char>(pkt.size()));
            tcp_out_ += pkt;
        }
        last_send_ = Clock::now();
        if (std::this_thread::get_id() != thread_.get_id()) wake();
    }

    void flush_tcp() {
        std::lock_guard lk(out_mu_);
        while (out_off_ < tcp_out_.size()) {
            const ssize_t n = ::send(fd_, tcp_out_.data() + out_off_, tcp_out_.size() - out_off_,
                                     MSG_DONTWAIT | MSG_NOSIGNAL);
            if (n > 0) {
                out_off_ += static_cast<std::size_t>(n);
                continue;
            }
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
            link_error_ = "write: " + std::string(std::strerror(errno));
            break;
        }
        if (out_off_ == tcp_out_.size()) {
            tcp_out_.clear();
            out_off_ = 0;
        } else if (out_off_ > (1u << 20)) {
            tcp_out_.erase(0, out_off_);
            out_off_ = 0;
        }
    }

    bool tcp_pending() {
        std::lock_guard lk(out_mu_);
        return out_off_ < tcp_out_.size();
    }

    // ------------------------------------------------------------ loop
    void loop() {
        Bytes buf(65536 + 2, '\0');
        Bytes stream;  // TCP framing buffer
        while (!stop_) {
            pollfd fds[2] = {{fd_, static_cast<short>(POLLIN | (tcp_ && tcp_pending() ? POLLOUT : 0)), 0},
                             {efd_, POLLIN, 0}};
            ::poll(fds, 2, 50);
            if (fds[1].revents & POLLIN) {
                std::uint64_t v;
                [[maybe_unused]] auto n = ::read(efd_, &v, sizeof v);
            }
            if (fds[0].revents & (POLLIN | POLLERR | POLLHUP)) {
                for (int burst = 0; burst < 256; ++burst) {
                    const ssize_t got = ::recv(fd_, buf.data(), buf.size(), MSG_DONTWAIT);
                    if (got < 0) {
                        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) break;
                        // A connected UDP socket reports ICMP errors here;
                        // they are not fatal before the server answered.
                        if (!tcp_ && (errno == ECONNREFUSED || errno == ENETUNREACH || errno == EHOSTUNREACH)) {
                            if (got_any_) link_error_ = "read: " + std::string(std::strerror(errno));
                            break;
                        }
                        link_error_ = "read: " + std::string(std::strerror(errno));
                        break;
                    }
                    if (got == 0) {
                        if (tcp_) link_error_ = "server closed the connection";
                        break;
                    }
                    if (!tcp_) {
                        incoming(std::string_view(buf.data(), static_cast<std::size_t>(got)));
                        continue;
                    }
                    stream.append(buf.data(), static_cast<std::size_t>(got));
                    std::size_t off = 0;
                    while (stream.size() - off >= 2) {
                        const std::size_t n = be16(stream.data() + off);
                        if (n == 0) {
                            link_error_ = "empty openvpn TCP packet";
                            break;
                        }
                        if (stream.size() - off - 2 < n) break;
                        incoming(std::string_view(stream.data() + off + 2, n));
                        off += 2 + n;
                    }
                    stream.erase(0, off);
                }
            }
            if (tcp_) flush_tcp();
            timers();
            if (!link_error_.empty()) {
                die(link_error_);
                return;
            }
            if (!fatal_.empty()) {
                die(fatal_);
                return;
            }
        }
    }

    void die(const std::string& why) {
        {
            std::lock_guard lk(state_mu_);
            if (state_ == State::Connecting) error_ = why;
            state_ = State::Failed;
        }
        state_cv_.notify_all();
        if (nic_) nic_->shutdown();
    }

    // ------------------------------------------------------- control I/O
    KeyState* key(std::uint8_t id) {
        for (auto& k : keys_)
            if (k->key_id == id) return k.get();
        return nullptr;
    }

    KeyState& primary() { return *keys_.back(); }

    void queue_reliable(KeyState& ks, std::uint8_t op, Bytes payload) {
        Outgoing o;
        o.id = ks.send_msg++;
        o.op = op;
        o.payload = std::move(payload);
        ks.queue.push_back(std::move(o));
    }

    Bytes encode(KeyState& ks, std::uint8_t op, const std::vector<std::uint32_t>& acks, const Outgoing* msg) {
        Bytes header(1, static_cast<char>((op << 3) | (ks.key_id & 7)));
        header += local_sid_;
        Bytes plain(1, static_cast<char>(acks.size()));
        for (auto a : acks) put_be32(plain, a);
        if (!acks.empty()) plain += remote_sid_;
        if (msg) {
            put_be32(plain, msg->id);
            plain += msg->payload;
        }
        if (!crypt_ && !auth_) return header + plain;
        if (!ctl_time_) ctl_time_ = static_cast<std::uint32_t>(::time(nullptr));
        const std::uint32_t pid = ++ctl_pid_;
        Bytes out = crypt_ ? crypt_->wrap(header, pid, ctl_time_, plain) : auth_->wrap(header, pid, ctl_time_, plain);
        if (msg && op == kHardResetClientV3 && msg->id == 0) out += cfg_.tls_crypt_v2_wrapped;
        return out;
    }

    std::vector<std::uint32_t> take_acks(KeyState& ks, std::size_t max) {
        std::vector<std::uint32_t> out;
        const std::size_t n = std::min(max, ks.acks.size());
        out.assign(ks.acks.begin(), ks.acks.begin() + static_cast<std::ptrdiff_t>(n));
        ks.acks.erase(ks.acks.begin(), ks.acks.begin() + static_cast<std::ptrdiff_t>(n));
        return out;
    }

    // Sends queued messages that fit the window, retransmits, and sends a
    // bare ACK when acknowledgements are left over. Under mu_.
    void flush_control(KeyState& ks) {
        const auto now = Clock::now();
        std::size_t inflight = 0;
        for (auto& o : ks.queue) {
            if (inflight++ >= kSendWindow) break;
            if (o.sent && (tcp_ || now < o.next)) continue;
            if (o.sent) o.rto = std::min(o.rto * 2, milliseconds(8000));
            o.sent = true;
            o.next = now + o.rto;
            send_link(encode(ks, o.op, take_acks(ks, kMaxAcks), &o));
        }
        while (!ks.acks.empty()) send_link(encode(ks, kAckV1, take_acks(ks, auth_ || crypt_ ? 8 : kMaxAcks), nullptr));
    }

    void incoming(std::string_view pkt) {
        if (pkt.empty()) return;
        got_any_ = true;
        const std::uint8_t op = static_cast<std::uint8_t>(pkt[0]) >> 3;
        const std::uint8_t kid = static_cast<std::uint8_t>(pkt[0]) & 7;
        last_recv_ = Clock::now();
        if (op == kDataV1 || op == kDataV2) {
            on_data(pkt, kid);
            return;
        }
        std::lock_guard lk(mu_);
        Bytes header, plain;
        std::uint32_t pid = 0, t = 0;
        if (crypt_ || auth_) {
            const bool ok = crypt_ ? crypt_->unwrap(pkt, header, pid, t, plain) : auth_->unwrap(pkt, header, pid, t, plain);
            if (!ok || !replay_ok(pid, t)) return;
        } else {
            if (pkt.size() < 10) return;
            header = Bytes(pkt.substr(0, 9));
            plain = Bytes(pkt.substr(9));
        }
        const Bytes peer_sid = header.substr(1, 8);
        if (plain.empty()) return;
        std::size_t off = 0;
        const std::size_t nacks = static_cast<unsigned char>(plain[off++]);
        if (nacks > 8 || plain.size() < off + nacks * 4 + (nacks ? 8 : 0)) return;
        std::vector<std::uint32_t> acks;
        for (std::size_t i = 0; i < nacks; ++i, off += 4) acks.push_back(be32(plain.data() + off));
        if (nacks) {
            if (plain.compare(off, 8, local_sid_) != 0) return;
            off += 8;
        }
        const bool has_msg = reliable(op);
        if (op != kAckV1 && !has_msg) return;
        if (!has_msg && off != plain.size()) return;
        std::uint32_t msg_id = 0;
        if (has_msg) {
            if (plain.size() < off + 4) return;
            msg_id = be32(plain.data() + off);
            off += 4;
        }
        if (remote_sid_.empty()) {
            if (op != kHardResetServerV2) return;
            remote_sid_ = peer_sid;
        } else if (peer_sid != remote_sid_) {
            return;
        }

        KeyState* ks = key(kid);
        if (ks && op == kSoftResetV1 && ks != active_ && ks->retire_at != Clock::time_point{}) {
            // Key ids cycle 1..7; a retiring key gives its id to the new one.
            drop_key(ks);
            ks = nullptr;
        }
        if (!ks && op == kSoftResetV1) ks = begin_rekey(kid);
        if (!ks) return;
        for (auto a : acks) {
            auto it = std::find_if(ks->queue.begin(), ks->queue.end(), [&](const Outgoing& o) { return o.id == a; });
            if (it != ks->queue.end()) ks->queue.erase(it);
        }
        if (has_msg) {
            // Acknowledge everything in the window, duplicates included,
            // so that lost ACKs are repaired.
            if (msg_id - ks->recv_msg < kRecvWindow || ks->recv_msg - msg_id < (1u << 31)) {
                if (std::find(ks->acks.begin(), ks->acks.end(), msg_id) == ks->acks.end()) ks->acks.push_back(msg_id);
            }
            if (msg_id - ks->recv_msg < kRecvWindow && !ks->rx.count(msg_id))
                ks->rx.emplace(msg_id, std::make_pair(op, Bytes(plain.substr(off))));
            while (true) {
                auto it = ks->rx.find(ks->recv_msg);
                if (it == ks->rx.end()) break;
                const auto [mop, payload] = it->second;
                ks->rx.erase(it);
                ++ks->recv_msg;
                on_message(*ks, mop, payload);
                if (!fatal_.empty()) return;
            }
        }
        progress(*ks);
    }

    bool replay_ok(std::uint32_t id, std::uint32_t t) {
        if (id == 0) return false;
        if (!replay_seen_ || t > replay_time_) {
            replay_seen_ = true;
            replay_time_ = t;
            replay_high_ = id;
            replay_bits_ = 1;
            return true;
        }
        if (t < replay_time_) return false;
        if (id > replay_high_) {
            const std::uint32_t shift = id - replay_high_;
            replay_bits_ = shift >= 64 ? 1 : (replay_bits_ << shift) | 1;
            replay_high_ = id;
            return true;
        }
        const std::uint32_t diff = replay_high_ - id;
        if (diff >= 64) return false;
        const std::uint64_t bit = std::uint64_t{1} << diff;
        if (replay_bits_ & bit) return false;
        replay_bits_ |= bit;
        return true;
    }

    // An in-order reliable message. Under mu_.
    void on_message(KeyState& ks, std::uint8_t op, const Bytes& payload) {
        if (op == kHardResetServerV2) {
            start_tls(ks);
            return;
        }
        if (op == kSoftResetV1) {
            start_tls(ks);
            return;
        }
        if (op == kControlV1 && ks.in) {
            BIO_write(ks.in, payload.data(), static_cast<int>(payload.size()));
        }
    }

    void drop_key(KeyState* ks) {
        keys_.erase(std::remove_if(keys_.begin(), keys_.end(),
                                   [&](const std::unique_ptr<KeyState>& k) { return k.get() == ks; }),
                    keys_.end());
    }

    KeyState* begin_rekey(std::uint8_t kid) {
        if (!primary().push_done) return nullptr;  // only after the first key works
        auto ks = std::make_unique<KeyState>();
        ks->key_id = kid;
        keys_.push_back(std::move(ks));
        auto& k = *keys_.back();
        queue_reliable(k, kSoftResetV1, {});
        return &k;
    }

    void start_tls(KeyState& ks) {
        if (ks.ssl) return;
        ks.ssl = SSL_new(ctx_.get());
        ks.in = BIO_new(BIO_s_mem());
        ks.out = BIO_new(BIO_s_mem());
        BIO_set_mem_eof_return(ks.in, -1);
        SSL_set_bio(ks.ssl, ks.in, ks.out);
        SSL_set_connect_state(ks.ssl);
    }

    // Drives TLS and the key exchange of `ks`, then sends what is due.
    void progress(KeyState& ks) {
        if (ks.ssl && !ks.tls_done) {
            const int r = SSL_do_handshake(ks.ssl);
            if (r == 1) {
                ks.tls_done = true;
            } else {
                const int e = SSL_get_error(ks.ssl, r);
                if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) {
                    const long v = SSL_get_verify_result(ks.ssl);
                    fatal_ = "openvpn tls handshake: " +
                             (v != X509_V_OK ? std::string("certificate verify failed: ") +
                                                   X509_verify_cert_error_string(v)
                                             : openssl_error());
                }
            }
        }
        if (ks.tls_done && !ks.km2_sent) {
            const std::string cipher = cfg_.data_ciphers.empty() ? cfg_.cipher : normalize_cipher(cfg_.data_ciphers[0]);
            ks.src.pre_master = crypto::random_bytes(48);
            ks.src.random1 = crypto::random_bytes(32);
            ks.src.random2 = crypto::random_bytes(32);
            const Bytes rec = km2_client_record(ks.src, options_string(cfg_, cipher), user_, pass_,
                                                peer_info(cfg_, cipher));
            SSL_write(ks.ssl, rec.data(), static_cast<int>(rec.size()));
            ks.km2_sent = true;
        }
        if (ks.tls_done) {
            char buf[16384];
            for (;;) {
                const int n = SSL_read(ks.ssl, buf, sizeof buf);
                if (n <= 0) {
                    const int e = SSL_get_error(ks.ssl, n);
                    if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE && e != SSL_ERROR_ZERO_RETURN)
                        fatal_ = "openvpn tls: " + openssl_error();
                    break;
                }
                ks.app.append(buf, static_cast<std::size_t>(n));
            }
            parse_app(ks);
        }
        // TLS output becomes P_CONTROL_V1 messages.
        if (ks.out) {
            char buf[16384];
            Bytes pending;
            for (;;) {
                const int n = BIO_read(ks.out, buf, sizeof buf);
                if (n <= 0) break;
                pending.append(buf, static_cast<std::size_t>(n));
            }
            for (std::size_t i = 0; i < pending.size(); i += kControlChunk)
                queue_reliable(ks, kControlV1, pending.substr(i, kControlChunk));
        }
        flush_control(ks);
    }

    void parse_app(KeyState& ks) {
        if (!ks.km2_done && ks.km2_sent) {
            ServerKm2 rec;
            std::string err;
            const int r = parse_server_km2(ks.app, rec, err);
            if (r < 0) {
                fatal_ = err;
                return;
            }
            if (r == 0) return;
            ks.app.erase(0, static_cast<std::size_t>(r));
            ks.km2_done = true;
            ks_material_[ks.key_id] = derive_keys(ks.src, rec.random1, rec.random2, local_sid_, remote_sid_);
            if (push_.has_value()) {
                // A renegotiated key keeps the pushed settings.
                install(ks);
            } else {
                send_push_request(ks);
            }
        }
        for (;;) {
            std::size_t start = 0;
            while (start < ks.app.size() && ks.app[start] == '\0') ++start;
            const auto end = ks.app.find('\0', start);
            if (end == std::string::npos) {
                ks.app.erase(0, start);
                return;
            }
            const std::string msg = ks.app.substr(start, end - start);
            ks.app.erase(0, end + 1);
            on_text(ks, msg);
            if (!fatal_.empty()) return;
        }
    }

    void send_push_request(KeyState& ks) {
        static const char req[] = "PUSH_REQUEST";
        SSL_write(ks.ssl, req, sizeof req);  // with the NUL
        ks.last_push_request = Clock::now();
    }

    void on_text(KeyState& ks, const std::string& msg) {
        if (msg.rfind("AUTH_FAILED", 0) == 0) {
            fatal_ = "openvpn authentication failed: " + msg;
            return;
        }
        if (msg.rfind("RESTART", 0) == 0 || msg.rfind("HALT", 0) == 0) {
            fatal_ = "openvpn server requested " + msg;
            return;
        }
        if (msg.rfind("AUTH_PENDING", 0) == 0) {
            auth_pending_ = true;
            return;
        }
        if (msg.rfind("PUSH_REPLY", 0) != 0) return;
        PushReply r;
        try {
            r = parse_push_reply(msg);
        } catch (const std::exception& e) {
            fatal_ = e.what();
            return;
        }
        if (!r.auth_token.empty()) {
            if (!r.auth_token_user.empty()) user_ = r.auth_token_user;
            pass_ = r.auth_token;
        }
        if (push_.has_value() && ks.push_done) {
            merge_push(*push_, r);  // a later auth-token update
            return;
        }
        if (!pending_push_) pending_push_ = PushReply{};
        merge_push(*pending_push_, r);
        if (r.continuation == 2) return;  // more segments follow
        PushReply full = *pending_push_;
        pending_push_.reset();
        if (full.ip4.empty() && full.ip6.empty()) {
            fatal_ = "openvpn push reply missing ifconfig address";
            return;
        }
        try {
            negotiated_ = cfg_.negotiate(full.data_ciphers, full.cipher);
        } catch (const std::exception& e) {
            fatal_ = std::string("negotiate data cipher: ") + e.what();
            return;
        }
        push_ = full;
        install(ks);
    }

    void install(KeyState& ks) {
        try {
            ks.data = std::make_unique<DataKey>(ks_material_[ks.key_id], negotiated_, cfg_.auth, push_->peer_id,
                                                ks.key_id);
        } catch (const std::exception& e) {
            fatal_ = e.what();
            return;
        }
        ks.push_done = true;
        // Older keys stay for receiving during the transition window.
        for (auto& k : keys_)
            if (k.get() != &ks && k->retire_at == Clock::time_point{})
                k->retire_at = Clock::now() + (cfg_.tran_window_set ? seconds(cfg_.tran_window) : kTransitionWindow);
        active_ = &ks;
        last_send_ = last_recv_ = Clock::now();
        if (!ready_announced_) {
            ready_announced_ = true;
            ready_pending_ = true;
        }
    }

    // ------------------------------------------------------------ data
    void on_data(std::string_view pkt, std::uint8_t kid) {
        Bytes plain;
        {
            std::lock_guard lk(mu_);
            KeyState* ks = key(kid);
            if (!ks || !ks->data || !ks->data->decrypt(pkt, plain)) return;
        }
        if (cfg_.comp_lzo == "yes") {
            if (plain.empty()) return;
            const auto mark = static_cast<unsigned char>(plain[0]);
            if (mark == 0xfa) {
                plain.erase(0, 1);
            } else if (mark == 0x66) {
                Bytes out;
                if (!lzo::decompress1x(std::string_view(plain).substr(1), out, 65536)) return;
                plain.swap(out);
            } else {
                return;
            }
        }
        if (plain.empty() || is_ping(plain)) return;
        const int v = static_cast<unsigned char>(plain[0]) >> 4;
        if (v != 4 && v != 6) return;  // OCC and other non-IP messages
        if (nic_) nic_->input(plain.data(), plain.size());
    }

    // Called by the stack (under its lock) for each outgoing IP packet.
    void send_ip(const char* pkt, std::size_t n) { send_data(std::string_view(pkt, n)); }

    void send_data(std::string_view payload) {
        Bytes framed;
        if (cfg_.comp_lzo == "yes") {
            framed.reserve(payload.size() + 1);
            framed.push_back(static_cast<char>(0xfa));
            framed.append(payload);
            payload = framed;
        }
        Bytes out;
        {
            std::lock_guard lk(mu_);
            if (!active_ || !active_->data || !active_->data->encrypt(payload, out)) return;
        }
        send_link(out);
    }

    // ---------------------------------------------------------- timers
    void timers() {
        const auto now = Clock::now();
        bool announce = false;
        {
            std::lock_guard lk(mu_);
            for (auto& k : keys_) {
                if (!k->ssl && k->queue.empty() && k->acks.empty()) continue;
                // Resend PUSH_REQUEST while the server has not answered.
                if (k->km2_done && !k->push_done && !push_.has_value() &&
                    now - k->last_push_request >= seconds(auth_pending_ ? 5 : 2)) {
                    send_push_request(*k);
                    progress(*k);
                    continue;
                }
                flush_control(*k);
            }
            keys_.erase(std::remove_if(keys_.begin(), keys_.end(),
                                       [&](const std::unique_ptr<KeyState>& k) {
                                           return k.get() != active_ && k->retire_at != Clock::time_point{} &&
                                                  now >= k->retire_at;
                                       }),
                        keys_.end());
            announce = ready_pending_;
            ready_pending_ = false;
        }
        if (announce) become_ready();
        if (state() == State::Connecting && now >= handshake_deadline_ + seconds(5)) {
            fatal_ = "handshake timeout";
            return;
        }
        if (state() != State::Ready) return;
        const int ping = cfg_.ping > 0 ? cfg_.ping : (push_ ? push_->ping : 0);
        if (ping > 0 && now - last_send_.load() >= seconds(ping)) {
            send_data(std::string_view(reinterpret_cast<const char*>(kPing), 16));
            last_send_ = now;
        }
        const int restart = cfg_.ping_restart > 0 ? cfg_.ping_restart : (push_ ? push_->ping_restart : 0);
        if (restart > 0 && now - last_recv_.load() >= seconds(restart))
            fatal_ = "ping-restart timeout: no packet received for " + std::to_string(restart) + "s";
    }

    State state() const {
        std::lock_guard lk(state_mu_);
        return state_;
    }

    void become_ready() {
        try {
            nic_ = netstack::Nic::create([this](const char* pkt, std::size_t n) { send_ip(pkt, n); }, push_->ip4,
                                         push_->ip6, cfg_.mtu > 0 ? cfg_.mtu : 1500);
        } catch (const std::exception& e) {
            fatal_ = std::string("create OpenVPN stack device: ") + e.what();
            return;
        }
        {
            std::lock_guard lk(state_mu_);
            state_ = State::Ready;
        }
        state_cv_.notify_all();
    }

    Config cfg_;
    std::unique_ptr<SSL_CTX, SslCtxDeleter> ctx_;
    std::unique_ptr<TlsCrypt> crypt_;
    std::unique_ptr<TlsAuth> auth_;
    Bytes local_sid_, remote_sid_;
    std::string user_, pass_;
    int fd_ = -1, efd_ = -1;
    bool tcp_ = false;
    bool got_any_ = false;
    std::mutex out_mu_;
    Bytes tcp_out_;
    std::size_t out_off_ = 0;

    std::mutex mu_;  // protocol state
    std::vector<std::unique_ptr<KeyState>> keys_;
    KeyState* active_ = nullptr;
    std::map<std::uint8_t, KeyMaterial> ks_material_;
    std::optional<PushReply> push_, pending_push_;
    std::string negotiated_;
    bool auth_pending_ = false;
    bool ready_announced_ = false, ready_pending_ = false;
    std::uint32_t ctl_pid_ = 0, ctl_time_ = 0;
    bool replay_seen_ = false;
    std::uint32_t replay_time_ = 0, replay_high_ = 0;
    std::uint64_t replay_bits_ = 0;

    std::atomic<Clock::time_point> last_send_{Clock::now()}, last_recv_{Clock::now()};
    Deadline handshake_deadline_{};
    std::string link_error_, fatal_;

    mutable std::mutex state_mu_;
    std::condition_variable state_cv_;
    State state_ = State::Connecting;
    std::string error_;

    netstack::NicPtr nic_;
    std::atomic<bool> stop_{false};
    std::thread thread_;
};

}  // namespace ovpn

// ---------------------------------------------------------------- outbound

namespace {

using ovpn::Session;

std::string pick_address(const std::vector<std::string>& ips, const netstack::Nic& nic) {
    for (const auto& ip : ips) {
        const bool v6 = ip.find(':') != std::string::npos;
        if (v6 ? nic.has_ip6() : nic.has_ip4()) return ip;
    }
    return {};
}

class OpenVpn;

class OvpnPacketConn final : public net::PacketConn {
public:
    OvpnPacketConn(OpenVpn& o, std::shared_ptr<Session> s, net::PacketConnPtr inner)
        : o_(o), s_(std::move(s)), inner_(std::move(inner)) {}
    void send_to(const void* buf, std::size_t n, const net::Endpoint& to, Deadline dl) override;
    std::size_t recv_from(void* buf, std::size_t n, net::Endpoint& from, Deadline dl) override {
        return inner_->recv_from(buf, n, from, dl);
    }
    void close() override { inner_->close(); }

private:
    OpenVpn& o_;
    std::shared_ptr<Session> s_;
    net::PacketConnPtr inner_;
};

class OpenVpn final : public Outbound {
public:
    OpenVpn(ovpn::Config cfg) : cfg_(std::move(cfg)) {}

    std::string type_name() const override { return "OpenVPN"; }
    bool supports_udp() const override { return true; }

    StreamPtr dial(const std::string& host, std::uint16_t p, Deadline dl) override {
        auto s = session(dl);
        const std::string ip = resolve(*s, host, dl);
        return s->nic().tcp_connect(ip, p, dl, s);
    }

    PacketConnPtr listen_packet(Deadline dl) override {
        auto s = session(dl);
        return std::make_unique<OvpnPacketConn>(*this, s, s->nic().udp_open(s));
    }

    std::string resolve(Session& s, const std::string& host, Deadline dl) {
        std::string ip;
        if (net::is_ip_literal(host)) {
            ip = host;
            if (ip.size() > 2 && ip.front() == '[') ip = ip.substr(1, ip.size() - 2);
        } else if (cfg_.remote_dns && !cfg_.dns.empty()) {
            ip = pick_address(netstack::tunnel_dns_lookup(s.nic(), cfg_.dns, host, dl), s.nic());
        } else {
            ip = pick_address(net::resolve_system(host, net::Network::Tcp, dl), s.nic());
        }
        if (ip.empty()) throw net::NetError(net::NetError::Kind::Resolve, "can't resolve ip: " + host);
        return ip;
    }

private:
    std::shared_ptr<Session> session(Deadline dl) {
        std::lock_guard lk(mu_);
        if (s_ && s_->alive()) return s_;
        s_.reset();
        Deadline hdl = dl;
        if (cfg_.handshake_timeout > 0) hdl = std::min(dl, net::after(std::chrono::seconds(cfg_.handshake_timeout)));
        auto s = std::make_shared<Session>(cfg_);
        s->start(hdl);
        s_ = s;
        return s;
    }

    ovpn::Config cfg_;
    std::mutex mu_;
    std::shared_ptr<Session> s_;
};

void OvpnPacketConn::send_to(const void* buf, std::size_t n, const net::Endpoint& to, Deadline dl) {
    const std::string ip = o_.resolve(*s_, to.host, dl);
    inner_->send_to(buf, n, {ip, to.port}, dl);
}

}  // namespace

OutboundPtr make_openvpn(const Opts& o, std::string& err) {
    try {
        ovpn::Config c;
        c.server = o.str("server");
        const auto port = o.integer("port");
        c.port = static_cast<std::uint16_t>(port);
        c.proto = o.str("proto");
        c.dev = o.str("dev");
        c.cipher = o.str("cipher");
        c.data_ciphers = o.list("data-ciphers");
        c.fallback_cipher = o.str("data-ciphers-fallback");
        c.auth = o.str("auth");
        c.comp_lzo = o.str("comp-lzo");
        c.ca = o.str("ca");
        c.cert = o.str("cert");
        c.key = o.str("key");
        c.tls_auth = o.str("tls-auth");
        c.key_direction = o.str("key-direction");
        c.tls_crypt = o.str("tls-crypt");
        c.tls_crypt_v2 = o.str("tls-crypt-v2");
        c.username = o.str("username");
        c.password = o.str("password");
        c.peer_info = o.map("peer-info");
        c.ping = static_cast<int>(o.integer("ping"));
        c.ping_restart = static_cast<int>(o.integer("ping-restart"));
        if (o.has("tran-window")) {
            const auto tw = o.integer("tran-window");
            if (tw < 0) ovpn::fail("openvpn tran-window must be non-negative");
            c.tran_window = static_cast<int>(std::min<std::int64_t>(tw, 1 << 30));
            c.tran_window_set = true;
        }
        c.handshake_timeout = static_cast<int>(o.integer("handshake-timeout"));
        if (c.handshake_timeout < 0) ovpn::fail("openvpn handshake timeout must be non-negative");
        c.mtu = static_cast<int>(o.integer("mtu"));
        c.remote_dns = o.boolean("remote-dns-resolve");
        c.dns = o.list("dns");
        const Opts stack = o.sub("ip-stack");
        if (stack.valid()) {
            const std::string mode = lower(stack.str("mode"));
            if (!mode.empty() && mode != "auto" && mode != "gvisor" && mode != "mips")
                ovpn::fail("invalid IP stack mode \"" + mode + "\"; expected auto, gvisor, or mips");
        }
        if (port <= 0 || port > 65535) c.port = 0;
        c.prepare();
        auto ob = std::make_unique<OpenVpn>(c);
        ob->server = c.server;
        ob->port = c.port;
        return ob;
    } catch (const std::exception& e) {
        err = e.what();
        return nullptr;
    }
}

}  // namespace ms::proxy
