// JavaScript runtime for miaospeed scripts (engine/engine.go).
//
// Upstream embeds goja; the port embeds QuickJS-ng. The globals offered to
// scripts are the same: print, debug, console, proxy, fetch, netcat plus the
// helpers from resources/predefined.js. Each Vm owns its own QuickJS runtime
// and must be used from one thread at a time.
#pragma once

#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "net/stream.hpp"
#include "vendors/vendor.hpp"

struct JSContext;
struct JSRuntime;

namespace ms::engine {

class Vm;

// A reference-counted handle to a JS value; valid while its Vm lives.
class Value {
public:
    Value();
    ~Value();
    Value(const Value&);
    Value& operator=(const Value&);

    bool is_undefined() const;
    bool is_null() const;
    bool is_function() const;
    // VMSafeStr: only JS strings.
    std::optional<std::string> as_string() const;
    // VMSafeBool / VMSafeInt64 (integral numbers only).
    std::optional<bool> as_bool() const;
    std::optional<std::int64_t> as_int64() const;
    // VMSafeObj: a plain object (not an array, function or date).
    bool is_plain_object() const;
    Value get(const std::string& key) const;
    std::vector<std::string> keys() const;  // own enumerable string keys

    // Implementation detail (owned QuickJS value).
    struct Impl;
    std::shared_ptr<Impl> impl_;
};

// An argument for call(): a string, or a JSON document parsed into a value.
struct Arg {
    static Arg str(std::string s) { return {false, std::move(s)}; }
    static Arg json(std::string s) { return {true, std::move(s)}; }
    bool is_json;
    std::string text;
};

struct CallResult {
    Value value;
    std::string error;  // empty on success
    bool ok() const { return error.empty(); }
};

class Vm {
public:
    // VMNew
    Vm();
    // VMNewWithVendor; `with_vendor` false means `proxy` is null and requests
    // use the host network (p must then be null).
    Vm(vendors::VendorPtr p, net::Network network);
    ~Vm();
    Vm(const Vm&) = delete;
    Vm& operator=(const Vm&) = delete;

    // RunString; errors are logged at debug level and otherwise ignored.
    void run(std::string_view code);
    // runtime.Get(name), including top-level let/const bindings.
    Value get(const std::string& name);
    bool has_function(const std::string& name);
    // ExecTaskCallback: error "cannot extract function from vm" if missing.
    CallResult call(const std::string& name, const std::vector<Arg>& args = {});
    // VMSafeMarshal's first half: __json_stringify(value). nullopt on error
    // or empty output.
    std::optional<std::string> stringify(const Value& v);

    // RunWithTimeout: when > 0 the budget is clamped to [1s, 1min] and starts
    // now; execution past it is interrupted.
    void set_timeout(std::chrono::milliseconds timeout);

    JSContext* context() { return ctx_; }

    struct State;  // implementation detail

private:
    void init(bool with_vendor);
    std::unique_ptr<State> state_;
    JSRuntime* rt_ = nullptr;
    JSContext* ctx_ = nullptr;
};

// Is the error the "missing function" one (IsNotExtractError)?
inline bool is_not_extract_error(const std::string& err) { return err == "cannot extract function from vm"; }
// ThrowExecTaskErr: logs unless it is a missing-function error; true on error.
bool throw_exec_task_err(const std::string& scenario, const std::string& err);

}  // namespace ms::engine
