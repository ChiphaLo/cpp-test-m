#include "protocol/request.hpp"

#include <limits>

namespace ms::protocol {

using json::Value;
using json::Writer;

namespace {

void need_object(const Value& v, const char* what) {
    if (!v.is_null() && !v.is_object()) throw json::ParseError(std::string("json: ") + what + " must be an object");
}

// Applies every case-insensitive match in order (json-iterator semantics:
// later duplicates overwrite earlier ones). `fn` returns nothing.
template <class F>
void each_field(const Value& obj, std::string_view name, F&& fn) {
    if (!obj.is_object()) return;
    for (const auto& [k, v] : obj.members) {
        if (k.size() != name.size()) continue;
        bool eq = true;
        for (std::size_t i = 0; i < k.size() && eq; ++i) {
            char a = k[i], b = name[i];
            if (a >= 'A' && a <= 'Z') a = static_cast<char>(a + 32);
            if (b >= 'A' && b <= 'Z') b = static_cast<char>(b + 32);
            eq = a == b;
        }
        if (eq) fn(v);
    }
}

template <class T, class F>
void decode_slice(const Value& v, std::optional<std::vector<T>>& out, F&& elem) {
    if (v.is_null()) {
        out.reset();
        return;
    }
    if (!v.is_array()) throw json::ParseError("json: expected array");
    std::vector<T> items;
    items.reserve(v.items.size());
    for (const auto& i : v.items) items.push_back(elem(i));
    out = std::move(items);
}

MatrixEntry decode_matrix(const Value& v) {
    need_object(v, "matrix entry");
    MatrixEntry m;
    each_field(v, "Type", [&](const Value& x) { m.Type = x.as_string(); });
    each_field(v, "Params", [&](const Value& x) { m.Params = x.as_string(); });
    return m;
}

Script decode_script(const Value& v) {
    need_object(v, "script");
    Script s;
    each_field(v, "ID", [&](const Value& x) { s.ID = x.as_string(); });
    each_field(v, "Type", [&](const Value& x) { s.Type = x.as_string(); });
    each_field(v, "Content", [&](const Value& x) { s.Content = x.as_string(); });
    each_field(v, "TimeoutMillis", [&](const Value& x) { s.TimeoutMillis = x.as_uint64(); });
    return s;
}

RequestNode decode_node(const Value& v) {
    need_object(v, "node");
    RequestNode n;
    each_field(v, "Name", [&](const Value& x) { n.Name = x.as_string(); });
    each_field(v, "Payload", [&](const Value& x) { n.Payload = x.as_string(); });
    return n;
}

void decode_configs(const Value& v, RequestConfigs& c) {
    need_object(v, "Configs");
    if (!v.is_object()) return;
    // Go allocates the embedded *V2 (and *V1 through it) as soon as one of
    // their promoted fields is decoded, even when the value is null.
    auto v1 = [&](std::string_view name, auto&& fn) {
        each_field(v, name, [&](const Value& x) {
            c.has_v1 = c.has_v2 = true;
            fn(x);
        });
    };
    constexpr std::uint64_t kUint = std::numeric_limits<std::uint64_t>::max();
    v1("STUNURL", [&](const Value& x) { c.STUNURL = x.as_string(); });
    v1("DownloadURL", [&](const Value& x) { c.DownloadURL = x.as_string(); });
    v1("DownloadDuration", [&](const Value& x) { c.DownloadDuration = x.as_int64(); });
    v1("DownloadThreading", [&](const Value& x) { c.DownloadThreading = x.as_uint64(kUint); });
    v1("PingAverageOver", [&](const Value& x) { c.PingAverageOver = static_cast<std::uint16_t>(x.as_uint64(65535)); });
    v1("PingAddress", [&](const Value& x) { c.PingAddress = x.as_string(); });
    v1("TaskRetry", [&](const Value& x) { c.TaskRetry = x.as_uint64(kUint); });
    v1("DNSServers", [&](const Value& x) { decode_slice(x, c.DNSServers, [](const Value& e) { return e.as_string(); }); });
    v1("TaskTimeout", [&](const Value& x) { c.TaskTimeout = x.as_uint64(kUint); });
    v1("Scripts", [&](const Value& x) { decode_slice(x, c.Scripts, decode_script); });
    each_field(v, "ApiVersion", [&](const Value& x) {
        c.has_v2 = true;
        const auto n = x.as_int64();
        if (n < std::numeric_limits<int>::min() || n > std::numeric_limits<int>::max())
            throw json::ParseError("json: ApiVersion overflow");
        c.ApiVersion = static_cast<int>(n);
    });
    each_field(v, "UploadURL", [&](const Value& x) { c.UploadURL = x.as_string(); });
    each_field(v, "UploadDuration", [&](const Value& x) { c.UploadDuration = x.as_int64(); });
    each_field(v, "UploadThreading", [&](const Value& x) { c.UploadThreading = x.as_uint64(kUint); });
}

void write_matrix(Writer& w, const MatrixEntry& m) {
    w.begin_object().key("Type").string(m.Type).key("Params").string(m.Params).end_object();
}

void write_script(Writer& w, const Script& s) {
    w.begin_object()
        .key("ID").string(s.ID)
        .key("Type").string(s.Type)
        .key("Content").string(s.Content)
        .key("TimeoutMillis").uint64(s.TimeoutMillis)
        .end_object();
}

void write_node(Writer& w, const RequestNode& n) {
    w.begin_object().key("Name").string(n.Name).key("Payload").string(n.Payload).end_object();
}

void write_basics(Writer& w, const RequestBasics& b) {
    w.begin_object()
        .key("ID").string(b.ID)
        .key("Slave").string(b.Slave)
        .key("SlaveName").string(b.SlaveName)
        .key("Invoker").string(b.Invoker)
        .key("Version").string(b.Version)
        .end_object();
}

void write_options(Writer& w, const RequestOptions& o) {
    w.begin_object().key("Filter").string(o.Filter).key("Matrices");
    w.array(o.Matrices, write_matrix);
    w.end_object();
}

enum class ConfigShape { V1, V2, V3 };

void write_v1_fields(Writer& w, const RequestConfigs& c) {
    w.key("STUNURL").string(c.STUNURL)
        .key("DownloadURL").string(c.DownloadURL)
        .key("DownloadDuration").int64(c.DownloadDuration)
        .key("DownloadThreading").uint64(c.DownloadThreading)
        .key("PingAverageOver").uint64(c.PingAverageOver)
        .key("PingAddress").string(c.PingAddress)
        .key("TaskRetry").uint64(c.TaskRetry)
        .key("DNSServers");
    w.array(c.DNSServers, [](Writer& ww, const std::string& s) { ww.string(s); });
    w.key("TaskTimeout").uint64(c.TaskTimeout).key("Scripts");
    w.array(c.Scripts, write_script);
}

void write_configs(Writer& w, const RequestConfigs& c, ConfigShape shape) {
    w.begin_object();
    // A nil embedded pointer contributes no fields (encoding semantics).
    if (shape == ConfigShape::V1 || c.has_v1) write_v1_fields(w, c);
    if (shape != ConfigShape::V1) {
        if (shape == ConfigShape::V2 || c.has_v2) w.key("ApiVersion").int64(c.ApiVersion);
        if (shape == ConfigShape::V3) {
            w.key("UploadURL").string(c.UploadURL)
                .key("UploadDuration").int64(c.UploadDuration)
                .key("UploadThreading").uint64(c.UploadThreading);
        }
    }
    w.end_object();
}

void write_request_shape(Writer& w, const SlaveRequest& r, ConfigShape shape) {
    w.begin_object();
    w.key("Basics");
    write_basics(w, r.Basics);
    w.key("Options");
    write_options(w, r.Options);
    w.key("Configs");
    write_configs(w, r.Configs, shape);
    w.key("Vendor").string(r.Vendor);
    w.key("Nodes");
    w.array(r.Nodes, write_node);
    w.key("RandomSequence").string(r.RandomSequence);
    w.key("Challenge").string(r.Challenge);
    w.end_object();
}

}  // namespace

SlaveRequest parse_request(std::string_view text) {
    const Value root = json::parse(text);
    if (root.is_null()) return {};
    need_object(root, "request");
    SlaveRequest r;
    each_field(root, "Basics", [&](const Value& b) {
        need_object(b, "Basics");
        each_field(b, "ID", [&](const Value& x) { r.Basics.ID = x.as_string(); });
        each_field(b, "Slave", [&](const Value& x) { r.Basics.Slave = x.as_string(); });
        each_field(b, "SlaveName", [&](const Value& x) { r.Basics.SlaveName = x.as_string(); });
        each_field(b, "Invoker", [&](const Value& x) { r.Basics.Invoker = x.as_string(); });
        each_field(b, "Version", [&](const Value& x) { r.Basics.Version = x.as_string(); });
    });
    each_field(root, "Options", [&](const Value& o) {
        need_object(o, "Options");
        each_field(o, "Filter", [&](const Value& x) { r.Options.Filter = x.as_string(); });
        each_field(o, "Matrices", [&](const Value& x) { decode_slice(x, r.Options.Matrices, decode_matrix); });
    });
    each_field(root, "Configs", [&](const Value& c) { decode_configs(c, r.Configs); });
    each_field(root, "Vendor", [&](const Value& x) { r.Vendor = x.as_string(); });
    each_field(root, "Nodes", [&](const Value& x) { decode_slice(x, r.Nodes, decode_node); });
    each_field(root, "RandomSequence", [&](const Value& x) { r.RandomSequence = x.as_string(); });
    each_field(root, "Challenge", [&](const Value& x) { r.Challenge = x.as_string(); });
    return r;
}

void write_request(Writer& w, const SlaveRequest& r) { write_request_shape(w, r, ConfigShape::V3); }

std::string request_to_json(const SlaveRequest& r, json::Dialect d) {
    Writer w(d);
    write_request(w, r);
    return w.take();
}

std::string signing_payload(const SlaveRequest& req) {
    if (!req.Configs.has_v1 || !req.Configs.has_v2)
        throw MalformedRequest("request configs are incomplete (Go would nil-dereference)");
    SlaveRequest c = req;
    c.Vendor.clear();  // Clone() never copies Vendor
    c.Challenge.clear();
    ConfigShape shape;
    switch (req.Configs.ApiVersion) {
        case ApiV0:
        case ApiV1:
            shape = ConfigShape::V1;
            if (c.RandomSequence.empty()) {
                c.Configs.Scripts = std::vector<Script>{};
                c.Nodes = std::vector<RequestNode>{};
            }
            break;
        case ApiV2: shape = ConfigShape::V2; break;
        case ApiV3: shape = ConfigShape::V3; break;
        default: throw MalformedRequest("unsupported ApiVersion");
    }
    Writer w;
    write_request_shape(w, c, shape);
    return w.take();
}

}  // namespace ms::protocol
