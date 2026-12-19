#include "proxy/protocols.hpp"

#include <arpa/inet.h>

#include <algorithm>
#include <cstring>
#include <memory>

#include "proxy/crypto.hpp"
#include "proxy/v2ray.hpp"
#include "proxy/xhttp.hpp"

namespace ms::proxy {

namespace {

class X365Stream final : public EarlyStream {
public:
    X365Stream(StreamPtr inner, std::string uuid, std::string host, std::uint16_t port)
        : EarlyStream(std::move(inner)), uuid_(std::move(uuid)), destination_(encode_destination(host, port)) {}

    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        if (!received_) {
            char response[5];
            inner_->read_exact(response, sizeof response, dl);
            if (std::memcmp(response, "X365", 4) != 0) fail("x365: unexpected response magic");
            if (static_cast<unsigned char>(response[4]) != 0) {
                fail("x365: server rejected the request with status " +
                     std::to_string(static_cast<unsigned char>(response[4])));
            }
            received_ = true;
        }
        return inner_->read_some(buf, n, dl);
    }

    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        if (sent_) {
            inner_->write_all(buf, n, dl);
            return;
        }
        sent_ = true;
        std::string request("X365", 4);
        request.push_back('\x01');  // version
        request.push_back('\x01');  // TCP command
        request += uuid_;
        request += destination_;
        request.append(static_cast<const char*>(buf), n);
        inner_->write_all(request, dl);
    }

private:
    static std::string encode_destination(const std::string& host, std::uint16_t port) {
        if (host.empty() || host.size() > 255 || !port || host.find('\0') != std::string::npos)
            fail("x365: invalid destination");
        std::string out;
        put_be16(out, port);
        unsigned char addr[16];
        if (inet_pton(AF_INET, host.c_str(), addr) == 1) {
            out.push_back('\x01');
            out.append(reinterpret_cast<const char*>(addr), 4);
        } else if (inet_pton(AF_INET6, host.c_str(), addr) == 1) {
            out.push_back('\x03');
            out.append(reinterpret_cast<const char*>(addr), 16);
        } else {
            out.push_back('\x02');
            out.push_back(static_cast<char>(host.size()));
            out += host;
        }
        return out;
    }

    std::string uuid_, destination_;
    bool sent_ = false, received_ = false;
};

YAML::Node x365_options(const Opts& o) {
    YAML::Node node = YAML::Clone(o.node());
    YAML::Node x = node["xhttp-opts"];
    if (!x.IsDefined()) {
        node["xhttp-opts"] = YAML::Node(YAML::NodeType::Map);
        x = node["xhttp-opts"];
    } else if (!x.IsMap()) {
        fail("x365: xhttp-opts must be a mapping");
    }

    const std::string mode = lower(x["mode"] && x["mode"].IsScalar() ? x["mode"].as<std::string>() : "auto");
    if (mode != "" && mode != "auto" && mode != "stream-one")
        fail("x365: only xhttp mode stream-one is supported");
    x["mode"] = "stream-one";

    YAML::Node headers = x["headers"];
    if (!headers.IsDefined()) {
        x["headers"] = YAML::Node(YAML::NodeType::Map);
        headers = x["headers"];
    } else if (!headers.IsMap()) {
        fail("x365: xhttp-opts.headers must be a mapping");
    }
    bool has_user_agent = false;
    for (const auto& entry : headers) {
        if (lower(entry.first.as<std::string>()) == "user-agent") has_user_agent = true;
    }
    if (!has_user_agent) {
        headers["User-Agent"] =
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/120.0.0.0 Safari/537.36";
    }
    return node;
}

class X365Outbound final : public Outbound {
public:
    explicit X365Outbound(const Opts& original) : opts_(x365_options(original)) {
        const std::string user = opts_.str("uuid");
        if (user.empty()) fail("x365: missing uuid");
        if (map_user_id(user).size() != 16) fail("x365: invalid uuid");
        user_id_ = user;
        const auto server = opts_.str("server");
        auto tls = parse_tls(opts_, server);
        tls.enabled = true;
        xhttp_ = std::make_unique<xhttp::Client>(
            xhttp::parse_plan(opts_, server, static_cast<std::uint16_t>(opts_.integer("port")), tls));
    }

    std::string type_name() const override { return "X365"; }
    StreamPtr dial(const std::string& host, std::uint16_t port, Deadline dl) override {
        return x365_stream(xhttp_->dial(dl), user_id_, host, port);
    }

private:
    Opts opts_;
    std::unique_ptr<xhttp::Client> xhttp_;
    std::string user_id_;
};

}  // namespace

StreamPtr x365_stream(StreamPtr inner, const std::string& uuid, const std::string& host, std::uint16_t port) {
    return std::make_unique<X365Stream>(std::move(inner), map_user_id(uuid), host, port);
}

OutboundPtr make_x365(const Opts& o, std::string&) { return std::make_unique<X365Outbound>(o); }

}  // namespace ms::proxy
