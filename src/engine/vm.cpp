#include "engine/vm.hpp"

#include <quickjs.h>

#include <algorithm>
#include <cmath>
#include <map>

#include "core/log.hpp"
#include "core/task_stop.hpp"
#include "resources/embedded.hpp"
#include "vendors/request.hpp"

namespace ms::engine {

// ---------------------------------------------------------------- Value

struct Value::Impl {
    JSContext* ctx;
    JSValue v;
    Impl(JSContext* c, JSValue val) : ctx(c), v(val) {}
    ~Impl() { JS_FreeValue(ctx, v); }
};

namespace {
// Takes ownership of `v`.
Value wrap(JSContext* ctx, JSValue v);

std::string to_std_string(JSContext* ctx, JSValueConst v) {
    size_t len = 0;
    const char* s = JS_ToCStringLen(ctx, &len, v);
    if (!s) {
        JS_FreeValue(ctx, JS_GetException(ctx));
        return {};
    }
    std::string out(s, len);
    JS_FreeCString(ctx, s);
    return out;
}

std::string exception_message(JSContext* ctx) {
    JSValue ex = JS_GetException(ctx);
    std::string msg = to_std_string(ctx, ex);
    if (JS_IsError(ctx, ex)) {
        JSValue stack = JS_GetPropertyStr(ctx, ex, "stack");
        if (JS_IsString(stack)) {
            std::string st = to_std_string(ctx, stack);
            if (!st.empty()) msg += "\n" + st;
        }
        JS_FreeValue(ctx, stack);
    }
    JS_FreeValue(ctx, ex);
    return msg.empty() ? "script exception" : msg;
}

bool plain_object(JSContext* ctx, JSValueConst v) {
    return JS_IsObject(v) && !JS_IsArray(v) && !JS_IsFunction(ctx, v) && !JS_IsDate(v);
}

std::optional<std::int64_t> integral(JSContext* ctx, JSValueConst v) {
    if (!JS_IsNumber(v)) return std::nullopt;
    double d = 0;
    if (JS_ToFloat64(ctx, &d, v) < 0) return std::nullopt;
    if (!std::isfinite(d) || std::trunc(d) != d || std::fabs(d) > 9.2e18) return std::nullopt;
    return static_cast<std::int64_t>(d);
}

std::optional<std::string> js_string(JSContext* ctx, JSValueConst v) {
    if (!JS_IsString(v)) return std::nullopt;
    return to_std_string(ctx, v);
}

std::optional<bool> js_bool(JSValueConst v) {
    if (!JS_IsBool(v)) return std::nullopt;
    return JS_VALUE_GET_BOOL(v) != 0;
}

std::vector<std::string> own_keys(JSContext* ctx, JSValueConst v) {
    std::vector<std::string> out;
    JSPropertyEnum* tab = nullptr;
    uint32_t len = 0;
    if (JS_GetOwnPropertyNames(ctx, &tab, &len, v, JS_GPN_STRING_MASK | JS_GPN_ENUM_ONLY) < 0) {
        JS_FreeValue(ctx, JS_GetException(ctx));
        return out;
    }
    for (uint32_t i = 0; i < len; ++i) {
        const char* k = JS_AtomToCString(ctx, tab[i].atom);
        if (k) {
            out.emplace_back(k);
            JS_FreeCString(ctx, k);
        }
    }
    JS_FreePropertyEnum(ctx, tab, len);
    return out;
}
}  // namespace

Value::Value() = default;
Value::~Value() = default;
Value::Value(const Value&) = default;
Value& Value::operator=(const Value&) = default;

bool Value::is_undefined() const { return !impl_ || JS_IsUndefined(impl_->v); }
bool Value::is_null() const { return impl_ && JS_IsNull(impl_->v); }
bool Value::is_function() const { return impl_ && JS_IsFunction(impl_->ctx, impl_->v); }
std::optional<std::string> Value::as_string() const {
    if (!impl_) return std::nullopt;
    return js_string(impl_->ctx, impl_->v);
}
std::optional<bool> Value::as_bool() const {
    if (!impl_) return std::nullopt;
    return js_bool(impl_->v);
}
std::optional<std::int64_t> Value::as_int64() const {
    if (!impl_) return std::nullopt;
    return integral(impl_->ctx, impl_->v);
}
bool Value::is_plain_object() const { return impl_ && plain_object(impl_->ctx, impl_->v); }
Value Value::get(const std::string& key) const {
    if (!impl_ || !JS_IsObject(impl_->v)) return {};
    JSValue r = JS_GetPropertyStr(impl_->ctx, impl_->v, key.c_str());
    if (JS_IsException(r)) {
        JS_FreeValue(impl_->ctx, JS_GetException(impl_->ctx));
        return {};
    }
    return wrap(impl_->ctx, r);
}
std::vector<std::string> Value::keys() const {
    if (!impl_ || !JS_IsObject(impl_->v)) return {};
    return own_keys(impl_->ctx, impl_->v);
}

namespace {
Value wrap(JSContext* ctx, JSValue v) {
    Value out;
    out.impl_ = std::make_shared<Value::Impl>(ctx, v);
    return out;
}
}  // namespace

// ---------------------------------------------------------------- Vm state

struct Vm::State {
    vendors::VendorPtr vendor;
    net::Network network = net::Network::Tcp;
    bool timed = false;
    net::Deadline deadline{};
};

namespace {

Vm::State* state_of(JSContext* ctx) { return static_cast<Vm::State*>(JS_GetContextOpaque(ctx)); }

int interrupt_handler(JSRuntime*, void* opaque) {
    auto* st = static_cast<Vm::State*>(opaque);
    return core::cancelled() || (st->timed && net::Clock::now() >= st->deadline);
}

// print / debug: fmt.Sprintf(prefix + " %v"*n, args...)
std::string format_args(JSContext* ctx, const char* prefix, int argc, JSValueConst* argv) {
    std::string out = prefix;
    for (int i = 0; i < argc; ++i) {
        out += ' ';
        out += to_std_string(ctx, argv[i]);
    }
    return out;
}

JSValue js_print(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv, int magic) {
    std::string s = format_args(ctx, magic == 0 ? "Script Print |" : "Script Debug |", argc, argv);
    log::write(magic == 0 ? log::Level::Info : log::Level::Log, s);
    return JS_NewStringLen(ctx, s.data(), s.size());
}

JSValue js_console(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv, int magic) {
    std::string s;
    for (int i = 0; i < argc; ++i) {
        if (i) s += ' ';
        s += to_std_string(ctx, argv[i]);
    }
    static const log::Level levels[] = {log::Level::Info, log::Level::Warn, log::Level::Error, log::Level::Debug};
    log::write(levels[std::clamp(magic, 0, 3)], s);
    return JS_UNDEFINED;
}

void set_str(JSContext* ctx, JSValue obj, const char* k, const std::string& v) {
    JS_SetPropertyStr(ctx, obj, k, JS_NewStringLen(ctx, v.data(), v.size()));
}

JSValue expiry_method(JSContext* ctx, JSValueConst, int, JSValueConst*, int, JSValueConst* data) {
    return JS_DupValue(ctx, data[0]);
}

JSValue cookie_expiry(JSContext* ctx, const net::CookieExpiry& expiry) {
    // Goja exposes a time.Time rather than a JS Date and invokes its JSON
    // marshaler for serialization. Keep the nanosecond precision and its
    // zero value; expose a small subset of the Go methods for inspection.
    JSValue obj = JS_NewObject(ctx);
    auto method = [ctx, obj](const char* name, JSValue value, bool enumerable = true) {
        JS_DefinePropertyValueStr(ctx, obj, name, JS_NewCFunctionData(ctx, expiry_method, 0, 0, 1, &value),
                                  JS_PROP_WRITABLE | JS_PROP_CONFIGURABLE | (enumerable ? JS_PROP_ENUMERABLE : 0));
        JS_FreeValue(ctx, value);
    };
    const std::string human = expiry.to_string();
    const std::string json = expiry.rfc3339();
    method("IsZero", JS_NewBool(ctx, expiry.is_zero()));
    method("Nanosecond", JS_NewInt32(ctx, expiry.nanosecond));
    method("String", JS_NewStringLen(ctx, human.data(), human.size()));
    method("Unix", JS_NewInt64(ctx, expiry.unix_seconds));
    method("UnixMicro", JS_NewInt64(ctx, expiry.unix_seconds * 1000000 + expiry.nanosecond / 1000));
    method("UnixMilli", JS_NewInt64(ctx, expiry.unix_seconds * 1000 + expiry.nanosecond / 1000000));
    method("toString", JS_NewStringLen(ctx, human.data(), human.size()), false);
    method("toJSON", JS_NewStringLen(ctx, json.data(), json.size()), false);
    return obj;
}

std::map<std::string, std::string> string_map(JSContext* ctx, JSValueConst v) {
    std::map<std::string, std::string> out;
    if (!plain_object(ctx, v)) return out;
    for (const auto& k : own_keys(ctx, v)) {
        JSValue item = JS_GetPropertyStr(ctx, v, k.c_str());
        if (auto s = js_string(ctx, item)) out[k] = *s;
        JS_FreeValue(ctx, item);
    }
    return out;
}

// Reads an option of `params` with the given getter (VMSafe* semantics).
template <class F>
auto opt(JSContext* ctx, JSValueConst params, const char* key, F f) {
    JSValue v = JS_GetPropertyStr(ctx, params, key);
    auto r = f(v);
    JS_FreeValue(ctx, v);
    return r;
}

// fetch(url, {method, sni, body, useHost, noRedir, retry, timeout, headers, cookies})
JSValue js_fetch(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
    auto* st = state_of(ctx);
    std::string url = argc > 0 ? js_string(ctx, argv[0]).value_or("") : "";
    net::HttpRequest req;
    req.url = url;
    req.network = st->network;
    bool use_host = false;
    int retry = 0;
    std::int64_t timeout = 3000;
    std::map<std::string, std::string> headers, cookies;
    if (argc > 1 && plain_object(ctx, argv[1])) {
        JSValueConst p = argv[1];
        auto str = [ctx](JSValueConst v) { return js_string(ctx, v); };
        auto num = [ctx](JSValueConst v) { return integral(ctx, v); };
        if (auto v = opt(ctx, p, "method", str)) req.method = *v;
        if (auto v = opt(ctx, p, "sni", str)) req.sni = *v;
        if (auto v = opt(ctx, p, "body", str)) req.body = *v;
        if (auto v = opt(ctx, p, "useHost", js_bool)) use_host = *v;
        if (auto v = opt(ctx, p, "noRedir", js_bool)) req.no_redirect = *v;
        if (auto v = opt(ctx, p, "retry", num)) retry = static_cast<int>(*v);
        if (auto v = opt(ctx, p, "timeout", num)) timeout = *v;
        headers = opt(ctx, p, "headers", [ctx](JSValueConst v) { return string_map(ctx, v); });
        cookies = opt(ctx, p, "cookies", [ctx](JSValueConst v) { return string_map(ctx, v); });
    }
    if (req.method.empty()) req.method = "GET";
    for (auto& [k, v] : headers) req.headers.emplace_back(k, v);
    for (auto& [k, v] : cookies) req.cookies.emplace_back(k, v);

    vendors::VendorPtr p = use_host ? nullptr : st->vendor;
    auto resp = vendors::request_with_retry(p, retry, timeout, req);
    if (!resp) return JS_NULL;

    JSValue ret = JS_NewObject(ctx);
    set_str(ctx, ret, "status", resp->status);
    JS_SetPropertyStr(ctx, ret, "statusCode", JS_NewInt32(ctx, resp->status_code));

    JSValue jcookies = JS_NewArray(ctx);
    uint32_t ci = 0;
    for (const auto& c : resp->cookies()) {
        // Field names of Go's http.Cookie, as goja exposes them.
        JSValue o = JS_NewObject(ctx);
        set_str(ctx, o, "Name", c.name);
        set_str(ctx, o, "Value", c.value);
        JS_SetPropertyStr(ctx, o, "Quoted", JS_NewBool(ctx, c.quoted));
        set_str(ctx, o, "Path", c.path);
        set_str(ctx, o, "Domain", c.domain);
        JS_SetPropertyStr(ctx, o, "Expires", cookie_expiry(ctx, c.expires));
        set_str(ctx, o, "RawExpires", c.raw_expires);
        JS_SetPropertyStr(ctx, o, "MaxAge", JS_NewInt64(ctx, c.max_age));
        JS_SetPropertyStr(ctx, o, "Secure", JS_NewBool(ctx, c.secure));
        JS_SetPropertyStr(ctx, o, "HttpOnly", JS_NewBool(ctx, c.http_only));
        JS_SetPropertyStr(ctx, o, "SameSite", JS_NewInt32(ctx, c.same_site));
        JS_SetPropertyStr(ctx, o, "Partitioned", JS_NewBool(ctx, c.partitioned));
        set_str(ctx, o, "Raw", c.raw);
        JSValue unparsed = JS_NewArray(ctx);
        uint32_t ui = 0;
        for (const auto& s : c.unparsed)
            JS_SetPropertyUint32(ctx, unparsed, ui++, JS_NewStringLen(ctx, s.data(), s.size()));
        JS_SetPropertyStr(ctx, o, "Unparsed", unparsed);
        JS_SetPropertyUint32(ctx, jcookies, ci++, o);
    }
    JS_SetPropertyStr(ctx, ret, "cookies", jcookies);

    JSValue jheaders = JS_NewObject(ctx);
    std::map<std::string, std::vector<std::string>> grouped;
    std::vector<std::string> order;
    for (const auto& [k, v] : resp->headers) {
        if (!grouped.count(k)) order.push_back(k);
        grouped[k].push_back(v);
    }
    for (const auto& k : order) {
        JSValue arr = JS_NewArray(ctx);
        uint32_t i = 0;
        for (const auto& v : grouped[k]) JS_SetPropertyUint32(ctx, arr, i++, JS_NewStringLen(ctx, v.data(), v.size()));
        JS_SetPropertyStr(ctx, jheaders, k.c_str(), arr);
    }
    JS_SetPropertyStr(ctx, ret, "headers", jheaders);
    set_str(ctx, ret, "method", req.method);
    set_str(ctx, ret, "url", url);
    set_str(ctx, ret, "body", resp->body);
    JSValue redirs = JS_NewArray(ctx);
    uint32_t ri = 0;
    for (const auto& r : resp->redirects) JS_SetPropertyUint32(ctx, redirs, ri++, JS_NewStringLen(ctx, r.data(), r.size()));
    JS_SetPropertyStr(ctx, ret, "redirects", redirs);
    return ret;
}

// netcat(addr, data, {useHost, timeout, retry}) -> {error, data}
JSValue js_netcat(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
    auto* st = state_of(ctx);
    std::string addr = argc > 0 ? js_string(ctx, argv[0]).value_or("") : "";
    std::string data = argc > 1 ? js_string(ctx, argv[1]).value_or("") : "";
    bool use_host = false;
    int retry = 0;
    std::int64_t timeout = 3000;
    if (argc > 2 && plain_object(ctx, argv[2])) {
        auto num = [ctx](JSValueConst v) { return integral(ctx, v); };
        if (auto v = opt(ctx, argv[2], "useHost", js_bool)) use_host = *v;
        if (auto v = opt(ctx, argv[2], "timeout", num)) timeout = *v;
        if (auto v = opt(ctx, argv[2], "retry", num)) retry = static_cast<int>(*v);
    }
    vendors::VendorPtr p = use_host ? nullptr : st->vendor;
    auto r = vendors::netcat_with_retry(p, retry, timeout, addr, data, st->network);
    JSValue ret = JS_NewObject(ctx);
    set_str(ctx, ret, "error", r.error);
    set_str(ctx, ret, "data", r.data);
    return ret;
}

bool valid_identifier(const std::string& s) {
    if (s.empty() || std::isdigit(static_cast<unsigned char>(s[0]))) return false;
    return std::all_of(s.begin(), s.end(), [](char c) {
        return std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '$';
    });
}

}  // namespace

Vm::Vm() : state_(std::make_unique<State>()) { init(false); }

Vm::Vm(vendors::VendorPtr p, net::Network network) : state_(std::make_unique<State>()) {
    state_->vendor = std::move(p);
    state_->network = network;
    init(true);
}

void Vm::init(bool with_vendor) {
    rt_ = JS_NewRuntime();
    JS_SetMemoryLimit(rt_, 256u << 20);
    JS_SetMaxStackSize(rt_, 1u << 20);
    JS_SetInterruptHandler(rt_, interrupt_handler, state_.get());
    ctx_ = JS_NewContext(rt_);
    JS_SetContextOpaque(ctx_, state_.get());

    JSValue global = JS_GetGlobalObject(ctx_);
    JS_SetPropertyStr(ctx_, global, "print", JS_NewCFunctionMagic(ctx_, js_print, "print", 0, JS_CFUNC_generic_magic, 0));
    JS_SetPropertyStr(ctx_, global, "debug", JS_NewCFunctionMagic(ctx_, js_print, "debug", 0, JS_CFUNC_generic_magic, 1));
    JSValue console = JS_NewObject(ctx_);
    const char* names[] = {"log", "info", "warn", "error", "debug"};
    const int levels[] = {0, 0, 1, 2, 3};
    for (int i = 0; i < 5; ++i)
        JS_SetPropertyStr(ctx_, console, names[i],
                          JS_NewCFunctionMagic(ctx_, js_console, names[i], 0, JS_CFUNC_generic_magic, levels[i]));
    JS_SetPropertyStr(ctx_, global, "console", console);

    if (with_vendor) {
        if (state_->vendor) {
            auto pi = state_->vendor->proxy_info();
            JSValue proxy = JS_NewObject(ctx_);
            set_str(ctx_, proxy, "Name", pi.Name);
            set_str(ctx_, proxy, "Address", pi.Address);
            set_str(ctx_, proxy, "Type", pi.Type);
            JS_SetPropertyStr(ctx_, global, "proxy", proxy);
        } else {
            JS_SetPropertyStr(ctx_, global, "proxy", JS_NULL);
        }
        JS_SetPropertyStr(ctx_, global, "fetch", JS_NewCFunction(ctx_, js_fetch, "fetch", 2));
        JS_SetPropertyStr(ctx_, global, "netcat", JS_NewCFunction(ctx_, js_netcat, "netcat", 3));
    }
    JS_FreeValue(ctx_, global);
}

Vm::~Vm() {
    if (ctx_) JS_FreeContext(ctx_);
    if (rt_) JS_FreeRuntime(rt_);
}

void Vm::set_timeout(std::chrono::milliseconds timeout) {
    if (timeout.count() <= 0) {
        state_->timed = false;
        return;
    }
    timeout = std::clamp(timeout, std::chrono::milliseconds(1000), std::chrono::milliseconds(60000));
    state_->timed = true;
    state_->deadline = net::Clock::now() + timeout;
}

void Vm::run(std::string_view code) {
    std::string src(code);
    JSValue r = JS_Eval(ctx_, src.c_str(), src.size(), "<script>", JS_EVAL_TYPE_GLOBAL);
    if (JS_IsException(r)) log::debug("Engine Error | run: {}", exception_message(ctx_));
    JS_FreeValue(ctx_, r);
}

Value Vm::get(const std::string& name) {
    if (!valid_identifier(name)) return {};
    std::string src = "(() => { try { return " + name + "; } catch (e) { return undefined; } })()";
    JSValue r = JS_Eval(ctx_, src.c_str(), src.size(), "<lookup>", JS_EVAL_TYPE_GLOBAL);
    if (JS_IsException(r)) {
        JS_FreeValue(ctx_, JS_GetException(ctx_));
        return {};
    }
    return wrap(ctx_, r);
}

bool Vm::has_function(const std::string& name) { return get(name).is_function(); }

CallResult Vm::call(const std::string& name, const std::vector<Arg>& args) {
    CallResult res;
    Value fn = get(name);
    if (!fn.is_function()) {
        res.error = "cannot extract function from vm";
        return res;
    }
    std::vector<JSValue> argv;
    for (const auto& a : args) {
        if (a.is_json) {
            JSValue v = JS_ParseJSON(ctx_, a.text.c_str(), a.text.size(), "<arg>");
            if (JS_IsException(v)) {
                JS_FreeValue(ctx_, JS_GetException(ctx_));
                v = JS_UNDEFINED;
            }
            argv.push_back(v);
        } else {
            argv.push_back(JS_NewStringLen(ctx_, a.text.data(), a.text.size()));
        }
    }
    JSValue r = JS_Call(ctx_, fn.impl_->v, JS_UNDEFINED, static_cast<int>(argv.size()), argv.data());
    for (auto& v : argv) JS_FreeValue(ctx_, v);
    if (JS_IsException(r)) {
        res.error = exception_message(ctx_);
        return res;
    }
    res.value = wrap(ctx_, r);
    return res;
}

std::optional<std::string> Vm::stringify(const Value& v) {
    Value fn = get("__json_stringify");
    if (!fn.is_function()) return std::nullopt;
    JSValue arg = v.impl_ ? v.impl_->v : JS_UNDEFINED;
    JSValue r = JS_Call(ctx_, fn.impl_->v, JS_UNDEFINED, 1, &arg);
    if (JS_IsException(r)) {
        JS_FreeValue(ctx_, JS_GetException(ctx_));
        return std::nullopt;
    }
    auto s = js_string(ctx_, r);
    JS_FreeValue(ctx_, r);
    if (!s || s->empty()) return std::nullopt;
    return s;
}

bool throw_exec_task_err(const std::string& scenario, const std::string& err) {
    if (err.empty()) return false;
    if (!is_not_extract_error(err)) log::debug("Engine Error | scenario={} error={}", scenario, err);
    return true;
}

}  // namespace ms::engine
