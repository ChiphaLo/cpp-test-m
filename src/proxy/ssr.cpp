// ShadowsocksR, after mihomo's transport/ssr and
// adapter/outbound/shadowsocksr.go.
//
// A TCP connection is layered as  TCP <- obfs <- stream cipher <- protocol.
// The protocol layer authenticates with the write IV of the cipher, so the
// cipher sits between the two. "none" is mihomo's "dummy" cipher: no
// encryption, no IV, key = EVP_BytesToKey(password, 16).
//
// Obfs: plain, http_simple, http_post, random_head, tls1.2_ticket_auth,
// tls1.2_ticket_fastauth. Protocols: origin, auth_sha1_v4,
// auth_aes128_md5, auth_aes128_sha1, auth_chain_a, auth_chain_b.
//
// Every codec has a client and a server role. The server role mirrors
// the Python reference server and exists for the tests.
#include "proxy/ssr.hpp"

#include <algorithm>
#include <cstring>
#include <ctime>
#include <iterator>
#include <mutex>

#include "proxy/crypto.hpp"
#include "proxy/encoding.hpp"
#include "proxy/protocols.hpp"

namespace ms::proxy {

namespace ssr {

namespace {

// ------------------------------------------------------------- helpers

std::size_t rand_n(std::size_t n) { return n == 0 ? 0 : static_cast<std::size_t>(crypto::random_u64() % n); }
double rand_unit() { return static_cast<double>(crypto::random_u64() >> 11) * (1.0 / 9007199254740992.0); }

std::uint16_t le16(const char* p) {
    const auto* u = reinterpret_cast<const unsigned char*>(p);
    return static_cast<std::uint16_t>(u[0] | (u[1] << 8));
}
std::uint32_t le32(const char* p) {
    const auto* u = reinterpret_cast<const unsigned char*>(p);
    return static_cast<std::uint32_t>(u[0]) | (static_cast<std::uint32_t>(u[1]) << 8) |
           (static_cast<std::uint32_t>(u[2]) << 16) | (static_cast<std::uint32_t>(u[3]) << 24);
}
std::uint64_t le64(const char* p) {
    return static_cast<std::uint64_t>(le32(p)) | (static_cast<std::uint64_t>(le32(p + 4)) << 32);
}
void put_le16(std::string& s, std::uint32_t v) {
    s.push_back(static_cast<char>(v & 0xff));
    s.push_back(static_cast<char>((v >> 8) & 0xff));
}
void put_le32(std::string& s, std::uint32_t v) {
    for (int i = 0; i < 4; ++i) s.push_back(static_cast<char>((v >> (8 * i)) & 0xff));
}

std::string hmac_md5(std::string_view key, std::string_view data) { return crypto::hmac("MD5", key, data); }
std::string hmac_sha1(std::string_view key, std::string_view data) { return crypto::hmac("SHA1", key, data); }

std::uint32_t adler32(std::string_view d) {
    std::uint32_t a = 1, b = 0;
    for (unsigned char c : d) {
        a = (a + c) % 65521;
        b = (b + a) % 65521;
    }
    return (b << 16) | a;
}

bool ct_equal(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    unsigned char r = 0;
    for (std::size_t i = 0; i < a.size(); ++i) r |= static_cast<unsigned char>(a[i] ^ b[i]);
    return r == 0;
}

std::vector<std::string> split(const std::string& s, char sep) {
    std::vector<std::string> out;
    std::size_t start = 0;
    for (;;) {
        std::size_t p = s.find(sep, start);
        out.push_back(s.substr(start, p == std::string::npos ? std::string::npos : p - start));
        if (p == std::string::npos) break;
        start = p + 1;
    }
    return out;
}

std::uint32_t now32() { return static_cast<std::uint32_t>(std::time(nullptr)); }

// tools.XorShift128Plus.
struct XorShift {
    std::uint64_t s0 = 0, s1 = 0;
    std::uint64_t next() {
        std::uint64_t x = s0, y = s1;
        s0 = y;
        x ^= x << 23;
        x ^= y ^ (x >> 17) ^ (y >> 26);
        s1 = x;
        return x + y;
    }
    void init(std::string_view bin) {
        std::string full(bin.substr(0, std::min<std::size_t>(bin.size(), 16)));
        full.resize(16, '\0');
        s0 = le64(full.data());
        s1 = le64(full.data() + 8);
    }
    void init_with_length(std::string_view bin, std::size_t length) {
        std::string full(bin.substr(0, std::min<std::size_t>(bin.size(), 16)));
        full.resize(16, '\0');
        full[0] = static_cast<char>(length & 0xff);
        full[1] = static_cast<char>((length >> 8) & 0xff);
        s0 = le64(full.data());
        s1 = le64(full.data() + 8);
        for (int i = 0; i < 4; ++i) next();
    }
};

// ---------------------------------------------------------- parameters

enum class Role { Client, Server };

// The connection ids of mihomo's protocol.authData: a client id that is
// kept until the counter runs out, and a counter per connection.
struct ConnIds {
    std::string client_id;  // 4 bytes
    std::uint32_t connection_id = 0;
};

class IdSource {
public:
    ConnIds next() {
        std::lock_guard<std::mutex> lock(mu_);
        if (connection_id_ > 0xff000000u || connection_id_ == 0) {
            client_id_ = crypto::random_bytes(4);
            connection_id_ = static_cast<std::uint32_t>(crypto::random_u64() & 0xffffff);
        }
        ++connection_id_;
        return {client_id_, connection_id_};
    }

private:
    std::mutex mu_;
    std::string client_id_;
    std::uint32_t connection_id_ = 0;
};

struct Params {
    // cipher
    bool dummy = false;
    std::string stream;  // crypto::make_stream_cipher name
    std::string key;
    std::size_t iv_size = 0;
    // obfs
    std::string obfs, obfs_param, host;
    std::uint16_t port = 0;
    std::string tls_client_id;  // 32 bytes, per outbound
    // protocol
    std::string protocol, protocol_param;
    int overhead = 0;  // obfs overhead + protocol overhead
    std::string user_key;
    std::string user_id;     // 4 bytes
    bool param_user = false;  // user id and key came from protocol-param
    std::shared_ptr<IdSource> ids = std::make_shared<IdSource>();
};

bool is_aes128(const std::string& p) { return p == "auth_aes128_md5" || p == "auth_aes128_sha1"; }
bool is_chain(const std::string& p) { return p == "auth_chain_a" || p == "auth_chain_b"; }

bool build_params(const Config& c, Params& p, std::string& err) {
    std::string cipher = lower(c.cipher);
    if (cipher == "none") cipher = "dummy";
    if (cipher == "dummy") {
        p.dummy = true;
        p.key = crypto::evp_bytes_to_key(c.password, 16);
    } else {
        static const char* streams[] = {"aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "aes-128-cfb", "aes-192-cfb",
                                        "aes-256-cfb", "rc4-md5", "chacha20-ietf", "xchacha20", "chacha20"};
        bool found = false;
        for (const char* s : streams) found = found || cipher == s;
        std::size_t key_len = 0;
        if (!found || !crypto::stream_cipher_sizes(cipher, key_len, p.iv_size)) {
            err = "ssr " + c.server + " cipher: " + c.cipher + " is not none or a supported stream cipher in ssr";
            return false;
        }
        p.stream = cipher;
        p.key = crypto::evp_bytes_to_key(c.password, key_len);
    }

    static const std::pair<const char*, int> obfses[] = {{"plain", 0},       {"http_simple", 0},
                                                         {"http_post", 0},   {"random_head", 0},
                                                         {"tls1.2_ticket_auth", 5}, {"tls1.2_ticket_fastauth", 5}};
    static const std::pair<const char*, int> protocols[] = {{"origin", 0},           {"auth_sha1_v4", 7},
                                                            {"auth_aes128_md5", 9},  {"auth_aes128_sha1", 9},
                                                            {"auth_chain_a", 4},     {"auth_chain_b", 4}};
    int obfs_over = -1, proto_over = -1;
    for (const auto& [n, o] : obfses)
        if (c.obfs == n) obfs_over = o;
    if (obfs_over < 0) {
        err = "ssr " + c.server + " initialize obfs error: Obfs " + c.obfs + " not supported";
        return false;
    }
    for (const auto& [n, o] : protocols)
        if (c.protocol == n) proto_over = o;
    if (proto_over < 0) {
        err = "ssr " + c.server + " initialize protocol error: protocol " + c.protocol + " not supported";
        return false;
    }
    p.obfs = c.obfs;
    p.obfs_param = c.obfs_param;
    p.host = c.server;
    p.port = c.port;
    p.tls_client_id = crypto::random_bytes(32);
    p.protocol = c.protocol;
    p.protocol_param = c.protocol_param;
    p.overhead = obfs_over + proto_over;

    // userData: "uid:password" in protocol-param picks a multi-user account.
    if (is_aes128(p.protocol) || is_chain(p.protocol)) {
        auto parts = split(p.protocol_param, ':');
        if (parts.size() > 1 && !parts[0].empty() &&
            parts[0].find_first_not_of("0123456789") == std::string::npos && parts[0].size() <= 10) {
            const unsigned long long uid = std::stoull(parts[0]);
            if (uid <= 0xffffffffull) {
                p.user_id.clear();
                put_le32(p.user_id, static_cast<std::uint32_t>(uid));
                if (p.protocol == "auth_aes128_md5") p.user_key = crypto::md5(parts[1]);
                else if (p.protocol == "auth_aes128_sha1") p.user_key = crypto::sha1(parts[1]);
                else p.user_key = parts[1];
                p.param_user = !p.user_key.empty();
            }
        }
        if (p.user_key.empty()) {
            p.user_key = p.key;
            p.user_id = crypto::random_bytes(4);
        }
    }
    return true;
}

// Server side: the key of the account a user id names.
std::string server_user_key(const Params& p, std::string_view uid) {
    if (p.param_user && uid == p.user_id) return p.user_key;
    return p.key;
}

// getHeadSize/getDataLength: the first packet carries the SOCKS address
// and a little of the payload.
std::size_t head_size(std::string_view b, std::size_t def) {
    if (b.size() < 2) return def;
    switch (static_cast<unsigned char>(b[0]) & 7) {
    case 1: return 7;
    case 4: return 19;
    case 3: return 4 + static_cast<unsigned char>(b[1]);
    }
    return def;
}
std::size_t first_data_length(std::string_view b) {
    return std::min(b.size(), head_size(b, 30) + rand_n(32));
}

// putEncryptedData: 16 bytes of connection data under AES-128-CBC.
std::string encrypted_auth(const ConnIds& ids, const std::string& user_key, std::uint16_t a, std::uint16_t b,
                           const std::string& salt) {
    std::string plain;
    put_le32(plain, now32());
    plain += ids.client_id;
    put_le32(plain, ids.connection_id);
    put_le16(plain, a);
    put_le16(plain, b);
    const std::string key = crypto::evp_bytes_to_key(base64_encode(user_key) + salt, 16);
    return crypto::aes_cbc(true, key, std::string(16, '\0'), plain, false);
}
std::string decrypt_auth(const std::string& user_key, std::string_view enc, const std::string& salt) {
    const std::string key = crypto::evp_bytes_to_key(base64_encode(user_key) + salt, 16);
    return crypto::aes_cbc(false, key, std::string(16, '\0'), enc, false);
}

// --------------------------------------------------------- protocols

class Codec {
public:
    virtual ~Codec() = default;
    virtual void encode(std::string& out, std::string_view data) = 0;
    // Moves the payload of every complete record in `src` to `dst` and
    // erases what it used. Throws on a record that does not authenticate.
    virtual void decode(std::string& src, std::string& dst) = 0;
};
using CodecPtr = std::unique_ptr<Codec>;

class Origin final : public Codec {
public:
    void encode(std::string& out, std::string_view data) override { out.append(data); }
    void decode(std::string& src, std::string& dst) override {
        dst += src;
        src.clear();
    }
};

// The random padding prefix of auth_sha1_v4 (big-endian) and auth_aes128
// (little-endian): one byte of size + 1, or 0xff and a 16-bit size + 3.
void pack_rand_prefix(std::string& out, std::size_t size, bool big_endian) {
    if (size < 128) {
        out.push_back(static_cast<char>(size + 1));
        out += crypto::random_bytes(size);
        return;
    }
    out.push_back(static_cast<char>(0xff));
    if (big_endian) put_be16(out, static_cast<std::uint16_t>(size + 3));
    else put_le16(out, static_cast<std::uint16_t>(size + 3));
    out += crypto::random_bytes(size);
}
std::size_t rand_prefix_size(std::string_view p, bool big_endian) {
    const auto b = static_cast<unsigned char>(p[0]);
    if (b < 255) return b;
    return big_endian ? be16(p.data() + 1) : le16(p.data() + 1);
}

class AuthSha1V4 final : public Codec {
public:
    AuthSha1V4(const Params& p, Role r, std::string iv) : p_(p), role_(r), iv_(std::move(iv)) {
        if (r == Role::Client) ids_ = p.ids->next();
    }

    void encode(std::string& out, std::string_view data) override {
        if (role_ == Role::Client && !sent_header_) {
            const std::size_t n = first_data_length(data);
            pack_auth(out, data.substr(0, n));
            data.remove_prefix(n);
            sent_header_ = true;
        }
        while (data.size() > 8100) {
            pack_data(out, data.substr(0, 8100));
            data.remove_prefix(8100);
        }
        if (!data.empty()) pack_data(out, data);
    }

    void decode(std::string& src, std::string& dst) override {
        std::size_t off = 0;
        if (role_ == Role::Server && !got_header_) {
            if (src.size() < 2) return;
            const std::size_t len = be16(src.data());
            if (len < 2 + 4 + 1 + 12 + 10 || len >= 8192) fail("auth_sha1_v4 decode data wrong length");
            if (src.size() < len) return;
            std::string crc_data = src.substr(0, 2) + "auth_sha1_v4" + p_.key;
            if (le32(src.data() + 2) != crypto::crc32(crc_data)) fail("auth_sha1_v4 decode data wrong crc32");
            const std::string key = iv_ + p_.key;
            if (!ct_equal(hmac_sha1(key, std::string_view(src).substr(0, len - 10)).substr(0, 10),
                          std::string_view(src).substr(len - 10, 10)))
                fail("auth_sha1_v4 decode data wrong hmac");
            const std::size_t start = 6 + rand_prefix_size(std::string_view(src).substr(6), true) + 12;
            if (start > len - 10) fail("auth_sha1_v4 decode data wrong length");
            dst.append(src, start, len - 10 - start);
            off = len;
            got_header_ = true;
        }
        while (src.size() - off > 4) {
            const char* s = src.data() + off;
            if ((crypto::crc32(std::string_view(s, 2)) & 0xffff) != le16(s + 2))
                fail("auth_sha1_v4 decode data wrong crc32");
            const std::size_t len = be16(s);
            if (len >= 8192 || len < 7) fail("auth_sha1_v4 decode data wrong length");
            if (len > src.size() - off) break;
            if (adler32(std::string_view(s, len - 4)) != le32(s + len - 4)) fail("auth_sha1_v4 decode data wrong adler32");
            const std::size_t pos = 4 + rand_prefix_size(std::string_view(s + 4, len - 4), true);
            if (pos > len - 4) fail("auth_sha1_v4 decode data wrong length");
            dst.append(s + pos, len - 4 - pos);
            off += len;
        }
        src.erase(0, off);
    }

private:
    static std::size_t rand_length(std::size_t size) {
        if (size > 1200) return 0;
        if (size > 400) return rand_n(256);
        return rand_n(512);
    }

    void pack_data(std::string& out, std::string_view data) {
        const std::size_t r = rand_length(data.size());
        std::size_t len = 2 + 2 + 3 + r + data.size() + 4;
        if (r < 128) len -= 2;
        const std::size_t start = out.size();
        put_be16(out, static_cast<std::uint16_t>(len));
        put_le16(out, crypto::crc32(std::string_view(out).substr(start, 2)) & 0xffff);
        pack_rand_prefix(out, r, true);
        out.append(data);
        put_le32(out, adler32(std::string_view(out).substr(start)));
    }

    void pack_auth(std::string& out, std::string_view data) {
        const std::size_t r = rand_length(12 + data.size());
        std::size_t len = 2 + 4 + 3 + r + 12 + data.size() + 10;
        if (r < 128) len -= 2;
        const std::size_t start = out.size();
        std::string crc_data;
        put_be16(crc_data, static_cast<std::uint16_t>(len));
        out += crc_data;
        crc_data += "auth_sha1_v4";
        crc_data += p_.key;
        put_le32(out, crypto::crc32(crc_data));
        pack_rand_prefix(out, r, true);
        put_le32(out, now32());
        out += ids_.client_id;
        put_le32(out, ids_.connection_id);
        out.append(data);
        out += hmac_sha1(iv_ + p_.key, std::string_view(out).substr(start)).substr(0, 10);
    }

    const Params& p_;
    Role role_;
    std::string iv_;
    ConnIds ids_;
    bool sent_header_ = false, got_header_ = false;
};

class AuthAes128 final : public Codec {
public:
    AuthAes128(const Params& p, Role r, std::string iv) : p_(p), role_(r), iv_(std::move(iv)) {
        md5_ = p.protocol == "auth_aes128_md5";
        salt_ = p.protocol;
        user_key_ = p.user_key;
        if (r == Role::Client) ids_ = p.ids->next();
    }

    void encode(std::string& out, std::string_view data) override {
        const std::size_t full = data.size();
        if (role_ == Role::Client && !sent_header_) {
            const std::size_t n = first_data_length(data);
            pack_auth(out, data.substr(0, n));
            data.remove_prefix(n);
            sent_header_ = true;
        }
        while (data.size() > 8100) {
            pack_data(out, data.substr(0, 8100), full);
            data.remove_prefix(8100);
        }
        if (!data.empty()) pack_data(out, data, full);
    }

    void decode(std::string& src, std::string& dst) override {
        std::size_t off = 0;
        if (role_ == Role::Server && !got_header_) {
            if (src.size() < 31) return;
            const std::string mac_key = iv_ + p_.key;
            if (!ct_equal(hmac(mac_key, src.substr(0, 1)).substr(0, 6), std::string_view(src).substr(1, 6)))
                fail(salt_ + " decode data wrong mac");
            if (!ct_equal(hmac(mac_key, src.substr(7, 20)).substr(0, 4), std::string_view(src).substr(27, 4)))
                fail(salt_ + " decode data wrong checksum");
            user_key_ = server_user_key(p_, std::string_view(src).substr(7, 4));
            const std::string plain = decrypt_auth(user_key_, std::string_view(src).substr(11, 16), salt_);
            if (plain.size() != 16) fail(salt_ + " decode data wrong length");
            const std::size_t len = le16(plain.data() + 12), r = le16(plain.data() + 14);
            if (len < 31 + r + 4 || len >= 8192) fail(salt_ + " decode data wrong length");
            if (src.size() < len) return;
            if (!ct_equal(hmac(user_key_, src.substr(0, len - 4)).substr(0, 4), std::string_view(src).substr(len - 4, 4)))
                fail(salt_ + " decode data wrong checksum");
            dst.append(src, 31 + r, len - 4 - 31 - r);
            off = len;
            got_header_ = true;
        }
        while (src.size() - off > 4) {
            const char* s = src.data() + off;
            std::string mac_key = user_key_;
            put_le32(mac_key, recv_id_);
            if (!ct_equal(hmac(mac_key, std::string_view(s, 2)).substr(0, 2), std::string_view(s + 2, 2)))
                fail(salt_ + " decode data wrong mac");
            const std::size_t len = le16(s);
            if (len >= 8192 || len < 7) fail(salt_ + " decode data wrong length");
            if (len > src.size() - off) break;
            if (!ct_equal(hmac(mac_key, std::string_view(s, len - 4)).substr(0, 4), std::string_view(s + len - 4, 4)))
                fail(salt_ + " decode data wrong checksum");
            ++recv_id_;
            const std::size_t pos = 4 + rand_prefix_size(std::string_view(s + 4, len - 4), false);
            if (pos > len - 4) fail(salt_ + " decode data wrong length");
            dst.append(s + pos, len - 4 - pos);
            off += len;
        }
        src.erase(0, off);
    }

private:
    std::string hmac(std::string_view key, std::string_view data) const {
        return md5_ ? hmac_md5(key, data) : hmac_sha1(key, data);
    }

    std::size_t rand_length(std::size_t n, std::size_t full) const {
        if (full >= static_cast<std::size_t>(32 * 1024 - p_.overhead)) return 0;
        const long rev = 1460 - static_cast<long>(n) - 9;
        if (rev == 0) return 0;
        // trapezoidRandom with d = -0.3 is uniform in mihomo.
        if (rev < 0) {
            if (rev > -1460) return static_cast<std::size_t>(rand_unit() * static_cast<double>(rev + 1460));
            return rand_n(32);
        }
        if (n > 900) return rand_n(static_cast<std::size_t>(rev));
        return static_cast<std::size_t>(rand_unit() * static_cast<double>(rev));
    }

    void pack_data(std::string& out, std::string_view data, std::size_t full) {
        const std::size_t r = rand_length(data.size(), full);
        std::size_t len = 2 + 2 + 3 + r + data.size() + 4;
        if (r < 128) len -= 2;
        std::string mac_key = user_key_;
        put_le32(mac_key, pack_id_++);
        const std::size_t start = out.size();
        put_le16(out, static_cast<std::uint16_t>(len));
        out += hmac(mac_key, std::string_view(out).substr(start, 2)).substr(0, 2);
        pack_rand_prefix(out, r, false);
        out.append(data);
        out += hmac(mac_key, std::string_view(out).substr(start)).substr(0, 4);
    }

    void pack_auth(std::string& out, std::string_view data) {
        if (data.empty()) return;
        const std::size_t r = data.size() > 400 ? rand_n(512) : rand_n(1024);
        const std::size_t len = 7 + 4 + 16 + 4 + r + data.size() + 4;
        const std::string mac_key = iv_ + p_.key;
        std::string pkt;
        pkt.push_back(static_cast<char>(rand_n(256)));
        pkt += hmac(mac_key, pkt).substr(0, 6);
        pkt += p_.user_id;
        pkt += encrypted_auth(ids_, user_key_, static_cast<std::uint16_t>(len), static_cast<std::uint16_t>(r), salt_);
        pkt += hmac(mac_key, std::string_view(pkt).substr(7)).substr(0, 4);
        pkt += crypto::random_bytes(r);
        pkt.append(data);
        pkt += hmac(user_key_, pkt).substr(0, 4);
        out += pkt;
    }

    const Params& p_;
    Role role_;
    std::string iv_, salt_, user_key_;
    bool md5_ = false;
    ConnIds ids_;
    bool sent_header_ = false, got_header_ = false;
    std::uint32_t pack_id_ = 1, recv_id_ = 1;
};

class AuthChain final : public Codec {
public:
    AuthChain(const Params& p, Role r, std::string iv) : p_(p), role_(r), iv_(std::move(iv)) {
        chain_b_ = p.protocol == "auth_chain_b";
        salt_ = p.protocol;
        user_key_ = p.user_key;
        overhead_ = p.overhead;
        if (r == Role::Client) ids_ = p.ids->next();
        if (chain_b_) init_data_size();
    }

    void encode(std::string& out, std::string_view in) override {
        std::string data(in);
        std::size_t off = 0;
        if (role_ == Role::Client && !sent_header_) {
            const std::size_t n = first_data_length(data);
            pack_auth(out, data.substr(0, n));
            off = n;
            sent_header_ = true;
        }
        if (role_ == Role::Server && pack_id_ == 1) {
            // The server's first record starts with its TCP MSS.
            std::string mss;
            put_le16(mss, 1460);
            data.insert(0, mss);
        }
        while (data.size() - off > 2800) {
            pack_data(out, data.substr(off, 2800));
            off += 2800;
        }
        if (off < data.size()) pack_data(out, data.substr(off));
    }

    void decode(std::string& src, std::string& dst) override {
        std::size_t off = 0;
        if (role_ == Role::Server && !got_header_) {
            if (src.size() < 36) return;
            const std::string hash = hmac_md5(iv_ + p_.key, src.substr(0, 4));
            if (!ct_equal(hash.substr(0, 8), std::string_view(src).substr(4, 8))) fail(salt_ + " decode data wrong checksum");
            std::string uid;
            put_le32(uid, le32(src.data() + 12) ^ le32(hash.data() + 8));
            user_key_ = server_user_key(p_, uid);
            const std::string plain = decrypt_auth(user_key_, std::string_view(src).substr(16, 16), salt_);
            if (plain.size() != 16) fail(salt_ + " decode data wrong length");
            peer_hash_ = hmac_md5(user_key_, src.substr(12, 20));  // lastServerHash
            if (!ct_equal(peer_hash_.substr(0, 4), std::string_view(src).substr(32, 4)))
                fail(salt_ + " decode data wrong checksum");
            overhead_ = le16(plain.data() + 12);
            // Seen from the server, the client's hash is the one it decodes
            // with and the server's the one it encodes with.
            my_hash_ = peer_hash_;
            peer_hash_ = hash;
            init_rc4(hash);
            off = 36;
            got_header_ = true;
        }
        while (src.size() - off > 4) {
            const char* s = src.data() + off;
            std::string mac_key = user_key_;
            put_le32(mac_key, recv_id_);
            const std::size_t data_len = le16(s) ^ le16(peer_hash_.data() + 14);
            const std::size_t rand_len = rand_length(data_len, peer_hash_, peer_rng_);
            const std::size_t len = data_len + rand_len;
            if (len >= 4096) fail(salt_ + " decode data wrong length");
            if (4 + len > src.size() - off) break;
            const std::string hash = hmac_md5(mac_key, std::string_view(s, len + 2));
            if (!ct_equal(hash.substr(0, 2), std::string_view(s + len + 2, 2))) fail(salt_ + " decode data wrong checksum");
            peer_hash_ = hash;
            std::size_t pos = 2;
            if (data_len > 0 && rand_len > 0) pos += rand_start(rand_len, peer_rng_);
            std::string wanted(s + pos, data_len);
            dec_->process(wanted.data(), wanted.size());
            if (role_ == Role::Client && recv_id_ == 1) {
                if (wanted.size() < 2) fail(salt_ + " decode data wrong length");
                dst.append(wanted, 2);
            } else {
                dst += wanted;
            }
            ++recv_id_;
            off += len + 4;
        }
        src.erase(0, off);
    }

private:
    void init_rc4(const std::string& client_hash) {
        const std::string key =
            crypto::evp_bytes_to_key(base64_encode(user_key_) + base64_encode(client_hash), 16);
        enc_ = crypto::make_stream_cipher("rc4", key, "", true);
        dec_ = crypto::make_stream_cipher("rc4", key, "", false);
    }

    void init_data_size() {
        XorShift r;
        r.init(p_.key);
        for (std::uint64_t n = r.next() % 8 + 4; n > 0; --n)
            sizes1_.push_back(static_cast<std::size_t>(r.next() % 2340 % 2040 % 1440));
        std::sort(sizes1_.begin(), sizes1_.end());
        for (std::uint64_t n = r.next() % 16 + 8; n > 0; --n)
            sizes2_.push_back(static_cast<std::size_t>(r.next() % 2340 % 2040 % 1440));
        std::sort(sizes2_.begin(), sizes2_.end());
    }

    static std::size_t rand_start(std::size_t length, XorShift& r) {
        if (length == 0) return 0;
        return static_cast<std::size_t>(static_cast<std::int64_t>(r.next() % 8589934609ull) %
                                        static_cast<std::int64_t>(length));
    }

    static std::size_t tail_length(std::size_t length, XorShift& r) {
        if (length > 1300) return static_cast<std::size_t>(r.next() % 31);
        if (length > 900) return static_cast<std::size_t>(r.next() % 127);
        if (length > 400) return static_cast<std::size_t>(r.next() % 521);
        return static_cast<std::size_t>(r.next() % 1021);
    }

    std::size_t rand_length(std::size_t length, const std::string& hash, XorShift& r) const {
        if (!chain_b_) {
            if (length > 1440) return 0;
            r.init_with_length(hash, length);
            return tail_length(length, r);
        }
        if (length >= 1440) return 0;
        r.init_with_length(hash, length);
        const std::size_t want = length + static_cast<std::size_t>(overhead_);
        std::size_t pos = static_cast<std::size_t>(std::lower_bound(sizes1_.begin(), sizes1_.end(), want) - sizes1_.begin());
        std::size_t final_pos = pos + static_cast<std::size_t>(r.next() % sizes1_.size());
        if (final_pos < sizes1_.size()) return sizes1_[final_pos] - length - static_cast<std::size_t>(overhead_);
        pos = static_cast<std::size_t>(std::lower_bound(sizes2_.begin(), sizes2_.end(), want) - sizes2_.begin());
        final_pos = pos + static_cast<std::size_t>(r.next() % sizes2_.size());
        if (final_pos < sizes2_.size()) return sizes2_[final_pos] - length - static_cast<std::size_t>(overhead_);
        if (final_pos < pos + sizes2_.size() - 1) return 0;
        return tail_length(length, r);
    }

    void pack_auth(std::string& out, std::string_view data) {
        const std::string mac_key = iv_ + p_.key;
        const std::size_t start = out.size();
        out += crypto::random_bytes(4);
        my_hash_ = hmac_md5(mac_key, std::string_view(out).substr(start, 4));  // lastClientHash
        init_rc4(my_hash_);
        out += my_hash_.substr(0, 8);
        put_le32(out, le32(p_.user_id.data()) ^ le32(my_hash_.data() + 8));
        out += encrypted_auth(ids_, user_key_, static_cast<std::uint16_t>(overhead_), 0, salt_);
        peer_hash_ = hmac_md5(user_key_, std::string_view(out).substr(start + 12, 20));  // lastServerHash
        out += peer_hash_.substr(0, 4);
        pack_data(out, data);
    }

    void pack_data(std::string& out, std::string_view in) {
        std::string data(in);
        enc_->process(data.data(), data.size());
        std::string mac_key = user_key_;
        put_le32(mac_key, pack_id_++);
        const std::size_t start = out.size();
        put_le16(out, static_cast<std::uint32_t>(data.size() ^ le16(my_hash_.data() + 14)) & 0xffff);
        const std::size_t r = rand_length(data.size(), my_hash_, my_rng_);
        if (data.empty()) {
            out += crypto::random_bytes(r);
        } else if (r > 0) {
            const std::size_t sp = rand_start(r, my_rng_);
            out += crypto::random_bytes(sp);
            out += data;
            out += crypto::random_bytes(r - sp);
        } else {
            out += data;
        }
        my_hash_ = hmac_md5(mac_key, std::string_view(out).substr(start));
        out += my_hash_.substr(0, 2);
    }

    const Params& p_;
    Role role_;
    std::string iv_, salt_, user_key_;
    bool chain_b_ = false;
    int overhead_ = 0;
    ConnIds ids_;
    bool sent_header_ = false, got_header_ = false;
    // "my" is the side this codec encodes for, "peer" the side it decodes.
    std::string my_hash_, peer_hash_;
    XorShift my_rng_, peer_rng_;
    crypto::StreamCipherPtr enc_, dec_;
    std::vector<std::size_t> sizes1_, sizes2_;
    std::uint32_t pack_id_ = 1, recv_id_ = 1;
};

CodecPtr make_codec(const Params& p, Role r, const std::string& iv) {
    if (p.protocol == "auth_sha1_v4") return std::make_unique<AuthSha1V4>(p, r, iv);
    if (is_aes128(p.protocol)) return std::make_unique<AuthAes128>(p, r, iv);
    if (is_chain(p.protocol)) return std::make_unique<AuthChain>(p, r, iv);
    return std::make_unique<Origin>();
}

// UDP: origin and auth_sha1_v4 leave datagrams alone.
std::string encode_packet(const Params& p, Role role, std::string data) {
    if (is_aes128(p.protocol)) {
        const bool md5 = p.protocol == "auth_aes128_md5";
        auto mac = [&](std::string_view k, std::string_view d) { return md5 ? hmac_md5(k, d) : hmac_sha1(k, d); };
        if (role == Role::Client) {
            data += p.user_id;
            data += mac(p.user_key, data).substr(0, 4);
        } else {
            data += mac(p.key, data).substr(0, 4);
        }
        return data;
    }
    if (is_chain(p.protocol)) {
        const std::string auth = crypto::random_bytes(role == Role::Client ? 3 : 7);
        const std::string md5 = hmac_md5(p.key, auth);
        XorShift r;
        r.init(md5);
        const std::size_t rand_len = static_cast<std::size_t>(r.next() % 127);
        // The test server answers every account with the configured key.
        const std::string& user_key = p.user_key;
        auto rc4 = crypto::make_stream_cipher(
            "rc4", crypto::evp_bytes_to_key(base64_encode(user_key) + base64_encode(md5), 16), "", true);
        rc4->process(data.data(), data.size());
        data += crypto::random_bytes(rand_len);
        data += auth;
        if (role == Role::Client) put_le32(data, le32(p.user_id.data()) ^ le32(md5.data()));
        data += hmac_md5(user_key, data).substr(0, 1);
        return data;
    }
    return data;
}

bool decode_packet(const Params& p, Role role, const std::string& pkt, std::string& out, std::string* user_key_out = nullptr) {
    if (is_aes128(p.protocol)) {
        const bool md5 = p.protocol == "auth_aes128_md5";
        auto mac = [&](std::string_view k, std::string_view d) { return md5 ? hmac_md5(k, d) : hmac_sha1(k, d); };
        if (role == Role::Client) {
            if (pkt.size() < 4) return false;
            if (!ct_equal(mac(p.key, std::string_view(pkt).substr(0, pkt.size() - 4)).substr(0, 4),
                          std::string_view(pkt).substr(pkt.size() - 4)))
                return false;
            out = pkt.substr(0, pkt.size() - 4);
            return true;
        }
        if (pkt.size() < 8) return false;
        const std::string key = server_user_key(p, std::string_view(pkt).substr(pkt.size() - 8, 4));
        if (!ct_equal(mac(key, std::string_view(pkt).substr(0, pkt.size() - 4)).substr(0, 4),
                      std::string_view(pkt).substr(pkt.size() - 4)))
            return false;
        out = pkt.substr(0, pkt.size() - 8);
        return true;
    }
    if (is_chain(p.protocol)) {
        std::string user_key = p.user_key;
        std::string md5;
        std::size_t tail = 8;
        if (role == Role::Client) {
            if (pkt.size() < 9) return false;
            if (!ct_equal(hmac_md5(user_key, std::string_view(pkt).substr(0, pkt.size() - 1)).substr(0, 1),
                          std::string_view(pkt).substr(pkt.size() - 1)))
                return false;
            md5 = hmac_md5(p.key, std::string_view(pkt).substr(pkt.size() - 8, 7));
        } else {
            if (pkt.size() < 8) return false;
            md5 = hmac_md5(p.key, std::string_view(pkt).substr(pkt.size() - 8, 3));
            std::string uid;
            put_le32(uid, le32(pkt.data() + pkt.size() - 5) ^ le32(md5.data()));
            user_key = server_user_key(p, uid);
            if (!ct_equal(hmac_md5(user_key, std::string_view(pkt).substr(0, pkt.size() - 1)).substr(0, 1),
                          std::string_view(pkt).substr(pkt.size() - 1)))
                return false;
        }
        XorShift r;
        r.init(md5);
        const std::size_t rand_len = static_cast<std::size_t>(r.next() % 127);
        if (pkt.size() < tail + rand_len) return false;
        out = pkt.substr(0, pkt.size() - tail - rand_len);
        auto rc4 = crypto::make_stream_cipher(
            "rc4", crypto::evp_bytes_to_key(base64_encode(user_key) + base64_encode(md5), 16), "", false);
        rc4->process(out.data(), out.size());
        if (user_key_out) *user_key_out = user_key;
        return true;
    }
    out = pkt;
    return true;
}

// ------------------------------------------------------- stream layers

// Reads from `inner` into `buf`, returning false at EOF.
bool read_more(net::Stream& inner, std::string& buf, Deadline dl, std::size_t chunk = 16384) {
    const std::size_t old = buf.size();
    buf.resize(old + chunk);
    std::size_t n = inner.read_some(buf.data() + old, chunk, dl);
    buf.resize(old + n);
    return n > 0;
}

// Serves already decoded bytes from `plain`/`pos`.
std::size_t serve(std::string& plain, std::size_t& pos, void* buf, std::size_t n) {
    std::size_t k = std::min(n, plain.size() - pos);
    std::memcpy(buf, plain.data() + pos, k);
    pos += k;
    if (pos == plain.size()) {
        plain.clear();
        pos = 0;
    }
    return k;
}

class LayerStream : public net::Stream {
public:
    explicit LayerStream(StreamPtr inner) : inner_(std::move(inner)) {}
    void close() override { inner_->close(); }
    std::string remote_address() const override { return inner_->remote_address(); }

protected:
    StreamPtr inner_;
};

// The stream cipher: each side sends its IV in front of its first write.
class CipherLayer final : public LayerStream {
public:
    CipherLayer(StreamPtr inner, const Params& p)
        : LayerStream(std::move(inner)), p_(p), write_iv_(crypto::random_bytes(p.iv_size)) {}
    const std::string& write_iv() const { return write_iv_; }

    // The peer's IV, read now (the server needs it before the protocol).
    std::string read_iv(Deadline dl) {
        std::string iv(p_.iv_size, '\0');
        inner_->read_exact(iv.data(), iv.size(), dl);
        dec_ = crypto::make_stream_cipher(p_.stream, p_.key, iv, false);
        return iv;
    }

    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        std::string out;
        if (!enc_) {
            enc_ = crypto::make_stream_cipher(p_.stream, p_.key, write_iv_, true);
            out = write_iv_;
        }
        const std::size_t start = out.size();
        out.append(static_cast<const char*>(buf), n);
        enc_->process(out.data() + start, n);
        inner_->write_all(out, dl);
    }

    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        if (!dec_) {
            std::string iv(p_.iv_size, '\0');
            std::size_t got = 0;
            while (got < iv.size()) {
                std::size_t k = inner_->read_some(iv.data() + got, iv.size() - got, dl);
                if (k == 0) {
                    if (got == 0) return 0;
                    fail("ssr: unexpected EOF");
                }
                got += k;
            }
            dec_ = crypto::make_stream_cipher(p_.stream, p_.key, iv, false);
        }
        std::size_t k = inner_->read_some(buf, n, dl);
        dec_->process(static_cast<char*>(buf), k);
        return k;
    }

private:
    const Params& p_;
    std::string write_iv_;
    crypto::StreamCipherPtr enc_, dec_;
};

class ProtocolLayer final : public LayerStream {
public:
    ProtocolLayer(StreamPtr inner, CodecPtr c) : LayerStream(std::move(inner)), codec_(std::move(c)) {}

    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        std::string out;
        codec_->encode(out, std::string_view(static_cast<const char*>(buf), n));
        if (!out.empty()) inner_->write_all(out, dl);
    }

    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        while (plain_.empty()) {
            if (!read_more(*inner_, under_, dl)) {
                if (!under_.empty()) fail("ssr: connection closed inside a record");
                return 0;
            }
            codec_->decode(under_, plain_);
        }
        return serve(plain_, pos_, buf, n);
    }

private:
    CodecPtr codec_;
    std::string under_, plain_;
    std::size_t pos_ = 0;
};

// The client's SOCKS address goes out with the first payload, or alone
// before the first read.
class HeaderLayer final : public LayerStream {
public:
    HeaderLayer(StreamPtr inner, std::string header) : LayerStream(std::move(inner)), header_(std::move(header)) {}
    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        if (!header_.empty()) {
            std::string h;
            h.swap(header_);
            h.append(static_cast<const char*>(buf), n);
            inner_->write_all(h, dl);
            return;
        }
        inner_->write_all(buf, n, dl);
    }
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        if (!header_.empty()) write_all("", 0, dl);
        return inner_->read_some(buf, n, dl);
    }

private:
    std::string header_;
};

// --------------------------------------------------------------- obfs

const char* const kUserAgents[] = {
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/65.0.3325.162 Safari/537.36",
    "Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/45.0.2454.85 Safari/537.36",
    "Mozilla/5.0 (Linux; Android 7.0; Moto C Build/NRD90M.059) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/69.0.3497.100 Mobile Safari/537.36",
    "Mozilla/5.0 (Windows NT 6.3; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/62.0.3202.94 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_13_6) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/69.0.3497.100 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/68.0.3440.75 Safari/537.36",
};

// http_simple / http_post: the head of the first payload travels in the
// request path, percent-encoded.
class HttpObfsClient final : public LayerStream {
public:
    HttpObfsClient(StreamPtr inner, const Params& p, bool post) : LayerStream(std::move(inner)), p_(p), post_(post) {}

    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        if (sent_) return inner_->write_all(buf, n, dl);
        const char* b = static_cast<const char*>(buf);
        const std::size_t head_len = p_.iv_size + 30;
        std::size_t head_data = n;
        if (n > head_len + 64) head_data = head_len + rand_n(65);
        std::string body, host = p_.host;
        if (!p_.obfs_param.empty()) {
            const std::size_t hash = p_.obfs_param.find('#');
            if (hash != std::string::npos) {
                body = p_.obfs_param.substr(hash + 1);
                body = replace(replace(body, "\n", "\r\n"), "\\n", "\r\n");
                host = p_.obfs_param.substr(0, hash);
            } else {
                host = p_.obfs_param;
            }
        }
        auto hosts = split(host, ',');
        host = hosts[rand_n(hosts.size())];
        std::string out = post_ ? "POST /" : "GET /";
        static const char* hexd = "0123456789abcdef";
        for (std::size_t i = 0; i < head_data; ++i) {
            const auto c = static_cast<unsigned char>(b[i]);
            out.push_back('%');
            out.push_back(hexd[c >> 4]);
            out.push_back(hexd[c & 15]);
        }
        out += " HTTP/1.1\r\nHost: " + host;
        if (p_.port != 80) out += ":" + std::to_string(p_.port);
        out += "\r\n";
        if (!body.empty()) {
            out += body + "\r\n\r\n";
        } else {
            out += "User-Agent: ";
            out += kUserAgents[rand_n(std::size(kUserAgents))];
            out += "\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n"
                   "Accept-Language: en-US,en;q=0.8\r\nAccept-Encoding: gzip, deflate\r\n";
            if (post_) {
                static const char* set = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
                out += "Content-Type: multipart/form-data; boundary=";
                for (int i = 0; i < 32; ++i) out.push_back(set[rand_n(62)]);
                out += "\r\n";
            }
            out += "DNT: 1\r\nConnection: keep-alive\r\n\r\n";
        }
        out.append(b + head_data, n - head_data);
        inner_->write_all(out, dl);
        sent_ = true;
    }

    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        if (got_header_ && rest_.empty()) return inner_->read_some(buf, n, dl);
        while (!got_header_) {
            if (!read_more(*inner_, rest_, dl)) {
                if (rest_.empty()) return 0;
                fail("ssr http obfs: connection closed in the response header");
            }
            const std::size_t end = rest_.find("\r\n\r\n");
            if (end != std::string::npos) {
                rest_.erase(0, end + 4);
                got_header_ = true;
            } else if (rest_.size() > 65536) {
                fail("ssr http obfs: response header too long");
            }
        }
        if (rest_.empty()) return inner_->read_some(buf, n, dl);
        return serve(rest_, pos_, buf, n);
    }

private:
    static std::string replace(std::string s, const std::string& from, const std::string& to) {
        for (std::size_t p = 0; (p = s.find(from, p)) != std::string::npos; p += to.size()) s.replace(p, from.size(), to);
        return s;
    }

    const Params& p_;
    bool post_;
    bool sent_ = false, got_header_ = false;
    std::string rest_;
    std::size_t pos_ = 0;
};

// random_head: random bytes with an inverted CRC first; the payload waits
// for the server's reply, which is discarded.
class RandomHeadClient final : public LayerStream {
public:
    using LayerStream::LayerStream;

    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        if (raw_sent_) return inner_->write_all(buf, n, dl);
        pending_.append(static_cast<const char*>(buf), n);
        if (!sent_header_) send_header(dl);
    }

    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        if (!raw_recv_) {
            if (!sent_header_) send_header(dl);
            std::string discard;
            if (!read_more(*inner_, discard, dl)) return 0;
            raw_recv_ = true;
            raw_sent_ = true;
            if (!pending_.empty()) {
                inner_->write_all(pending_, dl);
                pending_.clear();
            }
        }
        return inner_->read_some(buf, n, dl);
    }

private:
    void send_header(Deadline dl) {
        sent_header_ = true;
        std::string head = crypto::random_bytes(rand_n(96) + 4);
        put_le32(head, 0xffffffffu - crypto::crc32(head));
        inner_->write_all(head, dl);
    }

    bool sent_header_ = false, raw_sent_ = false, raw_recv_ = false;
    std::string pending_;
};

std::string tls_hmac(const Params& p, const std::string& client_id, std::string_view data) {
    return hmac_sha1(p.key + client_id, data).substr(0, 10);
}

std::string tls_auth(const Params& p, const std::string& client_id) {
    std::string a;
    put_be32(a, now32());
    a += crypto::random_bytes(18);
    a += tls_hmac(p, client_id, a);
    return a;
}

void pack_tls_records(std::string& out, std::string_view data) {
    while (data.size() > 2048) {
        std::size_t size = std::min(data.size(), rand_n(4096) + 100);
        out += std::string("\x17\x03\x03", 3);
        put_be16(out, static_cast<std::uint16_t>(size));
        out.append(data.substr(0, size));
        data.remove_prefix(size);
    }
    if (!data.empty()) {
        out += std::string("\x17\x03\x03", 3);
        put_be16(out, static_cast<std::uint16_t>(data.size()));
        out.append(data);
    }
}

// Unwraps 0x17 records; shared by both roles.
class TlsRecordReader {
public:
    std::size_t read(net::Stream& inner, void* buf, std::size_t n, Deadline dl) {
        while (plain_.empty()) {
            while (under_.size() >= 5) {
                if (under_.compare(0, 3, "\x17\x03\x03", 3) != 0) fail("tls1.2_ticket_auth incorrect magic number");
                const std::size_t size = be16(under_.data() + 3);
                if (under_.size() < 5 + size) break;
                plain_.append(under_, 5, size);
                under_.erase(0, 5 + size);
            }
            if (!plain_.empty()) break;
            if (!read_more(inner, under_, dl)) {
                if (!under_.empty()) fail("tls1.2_ticket_auth: connection closed inside a record");
                return 0;
            }
        }
        return serve(plain_, pos_, buf, n);
    }
    std::string& under() { return under_; }

private:
    std::string under_, plain_;
    std::size_t pos_ = 0;
};

// Reads one TLS record (header + body).
std::string read_record(net::Stream& s, std::string& buf, Deadline dl) {
    while (buf.size() < 5 || buf.size() < 5u + be16(buf.data() + 3)) {
        if (buf.size() > 70000) fail("tls1.2_ticket_auth: record too long");
        if (!read_more(s, buf, dl)) fail("tls1.2_ticket_auth: unexpected EOF in the handshake");
    }
    const std::size_t len = 5 + be16(buf.data() + 3);
    std::string rec = buf.substr(0, len);
    buf.erase(0, len);
    return rec;
}

class Tls12TicketClient final : public LayerStream {
public:
    Tls12TicketClient(StreamPtr inner, const Params& p) : LayerStream(std::move(inner)), p_(p) {}

    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        std::string_view data(static_cast<const char*>(buf), n);
        if (done_) {
            std::string out;
            pack_tls_records(out, data);
            if (!out.empty()) inner_->write_all(out, dl);
            return;
        }
        pack_tls_records(send_buf_, data);
        if (!hello_sent_) send_hello(dl);
    }

    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        if (!done_) handshake(dl);
        return reader_.read(*inner_, buf, n, dl);
    }

private:
    std::string host() const {
        std::string h = p_.obfs_param.empty() ? p_.host : p_.obfs_param;
        if (!h.empty() && h.back() >= '0' && h.back() <= '9') h.clear();
        auto hosts = split(h, ',');
        return hosts[rand_n(hosts.size())];
    }

    void send_hello(Deadline dl) {
        hello_sent_ = true;
        const std::string& cid = p_.tls_client_id;
        std::string data("\x03\x03", 2);
        data += tls_auth(p_, cid);
        data.push_back(0x20);
        data += cid;
        static const unsigned char suites[] = {0x00, 0x1c, 0xc0, 0x2b, 0xc0, 0x2f, 0xcc, 0xa9, 0xcc, 0xa8,
                                               0xcc, 0x14, 0xcc, 0x13, 0xc0, 0x0a, 0xc0, 0x14, 0xc0, 0x09,
                                               0xc0, 0x13, 0x00, 0x9c, 0x00, 0x35, 0x00, 0x2f, 0x00, 0x0a};
        data.append(reinterpret_cast<const char*>(suites), sizeof suites);
        data.append("\x01\x00", 2);

        const std::string h = host();
        std::string ext("\xff\x01\x00\x01\x00", 5);
        ext.append("\x00\x00", 2);
        put_be16(ext, static_cast<std::uint16_t>(h.size() + 5));
        put_be16(ext, static_cast<std::uint16_t>(h.size() + 3));
        ext.push_back(0);
        put_be16(ext, static_cast<std::uint16_t>(h.size()));
        ext += h;
        ext.append("\x00\x17\x00\x00", 4);
        const std::size_t ticket = 16 * (rand_n(17) + 8);
        ext.append("\x00\x23", 2);
        put_be16(ext, static_cast<std::uint16_t>(ticket));
        ext += crypto::random_bytes(ticket);
        static const unsigned char tail[] = {
            0x00, 0x0d, 0x00, 0x16, 0x00, 0x14, 0x06, 0x01, 0x06, 0x03, 0x05, 0x01, 0x05, 0x03, 0x04, 0x01,
            0x04, 0x03, 0x03, 0x01, 0x03, 0x03, 0x02, 0x01, 0x02, 0x03, 0x00, 0x05, 0x00, 0x05, 0x01, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x12, 0x00, 0x00, 0x75, 0x50, 0x00, 0x00, 0x00, 0x0b, 0x00, 0x02, 0x01,
            0x00, 0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x17, 0x00, 0x18};
        ext.append(reinterpret_cast<const char*>(tail), sizeof tail);
        put_be16(data, static_cast<std::uint16_t>(ext.size()));
        data += ext;

        std::string out("\x16\x03\x01", 3);
        put_be16(out, static_cast<std::uint16_t>(data.size() + 4));
        out.append("\x01\x00", 2);
        put_be16(out, static_cast<std::uint16_t>(data.size()));
        out += data;
        inner_->write_all(out, dl);
    }

    void handshake(Deadline dl) {
        if (!hello_sent_) send_hello(dl);
        // ServerHello, an optional session ticket, ChangeCipherSpec and the
        // Finished record; the hmac in the server random and at the very
        // end authenticate the server.
        std::string& buf = reader_.under();
        std::string all;
        bool ccs = false;
        for (;;) {
            std::string rec = read_record(*inner_, buf, dl);
            all += rec;
            if (rec[0] == 0x14) ccs = true;
            else if (rec[0] == 0x16 && ccs) break;
            else if (rec[0] != 0x16) fail("tls1.2_ticket_auth incorrect magic number");
        }
        if (all.size() < 11 + 32 + 1 + 32) fail("tls1.2_ticket_auth too short data");
        const std::string& cid = p_.tls_client_id;
        if (!ct_equal(all.substr(33, 10), tls_hmac(p_, cid, std::string_view(all).substr(11, 22))) ||
            !ct_equal(all.substr(all.size() - 10), tls_hmac(p_, cid, std::string_view(all).substr(0, all.size() - 10))))
            fail("tls1.2_ticket_auth hmac verifying failed");
        std::string out("\x14\x03\x03\x00\x01\x01\x16\x03\x03\x00\x20", 11);
        out += crypto::random_bytes(22);
        out += tls_hmac(p_, cid, out);
        out += send_buf_;
        send_buf_.clear();
        inner_->write_all(out, dl);
        done_ = true;
    }

    const Params& p_;
    bool hello_sent_ = false, done_ = false;
    std::string send_buf_;
    TlsRecordReader reader_;
};

StreamPtr obfs_client(StreamPtr s, const Params& p) {
    if (p.obfs == "http_simple" || p.obfs == "http_post")
        return std::make_unique<HttpObfsClient>(std::move(s), p, p.obfs == "http_post");
    if (p.obfs == "random_head") return std::make_unique<RandomHeadClient>(std::move(s));
    if (p.obfs == "tls1.2_ticket_auth" || p.obfs == "tls1.2_ticket_fastauth")
        return std::make_unique<Tls12TicketClient>(std::move(s), p);
    return s;
}

// ---------------------------------------------------------- server obfs

class HttpObfsServer final : public LayerStream {
public:
    HttpObfsServer(StreamPtr inner, std::string rest) : LayerStream(std::move(inner)), rest_(std::move(rest)) {}
    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        if (!sent_) {
            sent_ = true;
            std::string out =
                "HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Encoding: gzip\r\nContent-Type: text/html\r\n"
                "Server: nginx\r\nVary: Accept-Encoding\r\n\r\n";
            out.append(static_cast<const char*>(buf), n);
            return inner_->write_all(out, dl);
        }
        inner_->write_all(buf, n, dl);
    }
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        if (!rest_.empty()) return serve(rest_, pos_, buf, n);
        return inner_->read_some(buf, n, dl);
    }

private:
    std::string rest_;
    std::size_t pos_ = 0;
    bool sent_ = false;
};

StreamPtr http_obfs_server(StreamPtr s, Deadline dl) {
    std::string buf;
    std::size_t end;
    while ((end = buf.find("\r\n\r\n")) == std::string::npos) {
        if (buf.size() > 65536 || !read_more(*s, buf, dl)) fail("ssr http obfs: bad request");
    }
    const std::size_t line_end = buf.find("\r\n");
    const std::size_t slash = buf.find('/');
    const std::size_t sp = buf.find(' ', slash);
    if (slash == std::string::npos || sp == std::string::npos || sp > line_end) fail("ssr http obfs: bad request line");
    std::string data;
    for (std::size_t i = slash + 1; i < sp; i += 3) {
        std::string byte;
        if (buf[i] != '%' || i + 3 > sp || !crypto::unhex(std::string_view(buf).substr(i + 1, 2), byte))
            fail("ssr http obfs: bad request path");
        data += byte;
    }
    data.append(buf, end + 4);
    return std::make_unique<HttpObfsServer>(std::move(s), std::move(data));
}

StreamPtr random_head_server(StreamPtr s, Deadline dl) {
    std::string buf;
    for (;;) {
        if (!read_more(*s, buf, dl)) fail("ssr random_head: unexpected EOF");
        if (buf.size() >= 8 &&
            le32(buf.data() + buf.size() - 4) == 0xffffffffu - crypto::crc32(std::string_view(buf).substr(0, buf.size() - 4)))
            break;
        if (buf.size() > 104) fail("ssr random_head: bad head");
    }
    s->write_all(crypto::random_bytes(rand_n(89) + 8), dl);
    return s;
}

class Tls12TicketServer final : public LayerStream {
public:
    Tls12TicketServer(StreamPtr inner, std::string rest) : LayerStream(std::move(inner)) {
        reader_.under() = std::move(rest);
    }
    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        std::string out;
        pack_tls_records(out, std::string_view(static_cast<const char*>(buf), n));
        if (!out.empty()) inner_->write_all(out, dl);
    }
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override { return reader_.read(*inner_, buf, n, dl); }

private:
    TlsRecordReader reader_;
};

StreamPtr tls_server(StreamPtr s, const Params& p, Deadline dl) {
    std::string buf;
    const std::string hello = read_record(*s, buf, dl);
    // 16 03 01 len | 01 00 len | 03 03 | auth(32) | 20 | client id(32) ...
    if (hello.size() < 5 + 4 + 2 + 32 + 1 + 32 || hello[0] != 0x16 || hello[5] != 0x01)
        fail("tls1.2_ticket_auth: bad ClientHello");
    const std::string auth = hello.substr(11, 32), cid = hello.substr(44, 32);
    if (static_cast<unsigned char>(hello[43]) != 0x20 || !ct_equal(auth.substr(22), tls_hmac(p, cid, auth.substr(0, 22))))
        fail("tls1.2_ticket_auth hmac verifying failed");

    std::string sh("\x03\x03", 2);
    sh += tls_auth(p, cid);
    sh.push_back(0x20);
    sh += cid;
    sh.append("\xc0\x2f\x00\x00\x05\xff\x01\x00\x01\x00", 10);
    std::string hs("\x02\x00", 2);
    put_be16(hs, static_cast<std::uint16_t>(sh.size()));
    hs += sh;
    std::string out("\x16\x03\x03", 3);
    put_be16(out, static_cast<std::uint16_t>(hs.size()));
    out += hs;
    out.append("\x14\x03\x03\x00\x01\x01", 6);
    const std::size_t finish = rand_n(2) ? 32 : 40;
    out.append("\x16\x03\x03", 3);
    put_be16(out, static_cast<std::uint16_t>(finish));
    out += crypto::random_bytes(finish - 10);
    out += tls_hmac(p, cid, out);
    s->write_all(out, dl);

    while (buf.size() < 43)
        if (!read_more(*s, buf, dl)) fail("tls1.2_ticket_auth: unexpected EOF in the handshake");
    if (buf.compare(0, 11, "\x14\x03\x03\x00\x01\x01\x16\x03\x03\x00\x20", 11) != 0 ||
        !ct_equal(buf.substr(33, 10), tls_hmac(p, cid, std::string_view(buf).substr(0, 33))))
        fail("tls1.2_ticket_auth hmac verifying failed");
    buf.erase(0, 43);
    return std::make_unique<Tls12TicketServer>(std::move(s), std::move(buf));
}

// ------------------------------------------------------------ server

class ServerImpl final : public Server {
public:
    explicit ServerImpl(Params p) : p_(std::move(p)) {}

    StreamPtr accept(StreamPtr s, Deadline dl) override {
        if (p_.obfs == "http_simple" || p_.obfs == "http_post") s = http_obfs_server(std::move(s), dl);
        else if (p_.obfs == "random_head") s = random_head_server(std::move(s), dl);
        else if (p_.obfs == "tls1.2_ticket_auth" || p_.obfs == "tls1.2_ticket_fastauth") s = tls_server(std::move(s), p_, dl);
        std::string iv;
        if (!p_.dummy) {
            auto c = std::make_unique<CipherLayer>(std::move(s), p_);
            iv = c->read_iv(dl);
            s = std::move(c);
        }
        return std::make_unique<ProtocolLayer>(std::move(s), make_codec(p_, Role::Server, iv));
    }

    bool open_packet(const std::string& pkt, std::string& plain) override {
        std::string data = pkt;
        if (!p_.dummy) {
            if (data.size() < p_.iv_size) return false;
            auto c = crypto::make_stream_cipher(p_.stream, p_.key, data.substr(0, p_.iv_size), false);
            data.erase(0, p_.iv_size);
            c->process(data.data(), data.size());
        }
        return decode_packet(p_, Role::Server, data, plain);
    }

    std::string seal_packet(const std::string& plain) override {
        std::string data = encode_packet(p_, Role::Server, plain);
        if (p_.dummy) return data;
        std::string iv = crypto::random_bytes(p_.iv_size);
        auto c = crypto::make_stream_cipher(p_.stream, p_.key, iv, true);
        c->process(data.data(), data.size());
        return iv + data;
    }

private:
    Params p_;
};

// ------------------------------------------------------------ client

class SsrUdp final : public net::PacketConn {
public:
    SsrUdp(UdpTarget t, const Params& p) : t_(std::move(t)), p_(p) {}
    void send_to(const void* buf, std::size_t n, const net::Endpoint& to, Deadline dl) override {
        std::string data = socks_addr(to.host, to.port);
        data.append(static_cast<const char*>(buf), n);
        data = encode_packet(p_, Role::Client, std::move(data));
        if (!p_.dummy) {
            std::string iv = crypto::random_bytes(p_.iv_size);
            auto c = crypto::make_stream_cipher(p_.stream, p_.key, iv, true);
            c->process(data.data(), data.size());
            data = iv + data;
        }
        t_.conn->send_to(data.data(), data.size(), t_.server, dl);
    }
    std::size_t recv_from(void* buf, std::size_t n, net::Endpoint& from, Deadline dl) override {
        for (;;) {
            std::string pkt(65536, '\0');
            net::Endpoint src;
            pkt.resize(t_.conn->recv_from(pkt.data(), pkt.size(), src, dl));
            if (!p_.dummy) {
                if (pkt.size() < p_.iv_size) continue;
                auto c = crypto::make_stream_cipher(p_.stream, p_.key, pkt.substr(0, p_.iv_size), false);
                pkt.erase(0, p_.iv_size);
                c->process(pkt.data(), pkt.size());
            }
            std::string plain;
            if (!decode_packet(p_, Role::Client, pkt, plain)) continue;
            std::size_t off = 0;
            if (!parse_socks_addr(plain, off, from.host, from.port)) continue;
            const std::size_t k = std::min(n, plain.size() - off);
            std::memcpy(buf, plain.data() + off, k);
            return k;
        }
    }
    void close() override { t_.conn->close(); }

private:
    UdpTarget t_;
    const Params& p_;
};

class SsrOutbound final : public Outbound {
public:
    std::string type_name() const override { return "ShadowsocksR"; }
    bool supports_udp() const override { return udp; }

    StreamPtr dial(const std::string& host, std::uint16_t p, Deadline dl) override {
        StreamPtr s = obfs_client(dial_server(server, port, dl, opts), params);
        std::string iv;
        if (!params.dummy) {
            auto c = std::make_unique<CipherLayer>(std::move(s), params);
            iv = c->write_iv();
            s = std::move(c);
        }
        s = std::make_unique<ProtocolLayer>(std::move(s), make_codec(params, Role::Client, iv));
        return std::make_unique<HeaderLayer>(std::move(s), socks_addr(host, p));
    }

    PacketConnPtr listen_packet(Deadline dl) override {
        if (!udp) return Outbound::listen_packet(dl);
        return std::make_unique<SsrUdp>(open_udp_to(server, port, dl, opts), params);
    }

    Opts opts;
    Params params;
    bool udp = false;
};

}  // namespace

std::unique_ptr<Server> Server::create(const Config& c, std::string& err) {
    Params p;
    if (!build_params(c, p, err)) return nullptr;
    return std::make_unique<ServerImpl>(std::move(p));
}

}  // namespace ssr

OutboundPtr make_shadowsocksr(const Opts& o, std::string& err) {
    auto ob = std::make_unique<ssr::SsrOutbound>();
    fill_common(*ob, o);
    ob->opts = o;
    ob->udp = o.boolean("udp");
    ssr::Config c;
    c.cipher = o.str("cipher");
    c.password = o.str("password");
    c.obfs = o.str("obfs");
    c.obfs_param = o.str("obfs-param");
    c.protocol = o.str("protocol");
    c.protocol_param = o.str("protocol-param");
    c.server = ob->server;
    c.port = ob->port;
    if (!ssr::build_params(c, ob->params, err)) return nullptr;
    return ob;
}

}  // namespace ms::proxy
