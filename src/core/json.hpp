// Go-compatible JSON helpers.
//
// miaospeed signs requests by hashing the *exact bytes* that Go's
// json-iterator (ConfigDefault) produces when it re-marshals the request.
// A generic JSON library would order keys, escape characters or format
// numbers differently and break every signature, so this module implements
// a small encoder/decoder that follows the Go behaviour byte for byte:
//
//   * object keys are written in declaration order (callers control this),
//   * HTML characters are escaped (<, >, & -> <, >, &),
//   * U+2028 / U+2029 are escaped, invalid UTF-8 becomes �,
//   * \b and \f are written as \u0008 / \u000c by json-iterator but as
//     \b / \f by encoding/json (Go >= 1.22), see Dialect,
//   * floats use the shortest round-trip form with Go's 'f'/'e' cut-offs.
//
// The decoder mirrors json-iterator's lenient behaviour (case-insensitive
// struct keys are handled by the protocol layer, lone surrogates become
// U+FFFD, raw invalid UTF-8 bytes are kept and replaced on output).
#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace ms::json {

enum class Dialect {
    Jsoniter,    // github.com/json-iterator/go ConfigDefault (used for signing / payloads)
    StdlibJson,  // encoding/json (used by gorilla websocket WriteJSON)
};

// Appends a quoted, escaped JSON string to `out`.
void append_quoted(std::string& out, std::string_view s, Dialect d = Dialect::Jsoniter);

// Go's strconv.AppendFloat(v, fmt, -1, bits) with json-iterator's 'f'/'e' cut-offs.
// Throws std::domain_error for NaN / Inf (Go returns an error there).
std::string format_float64(double v);
std::string format_float32(float v);

class Writer {
public:
    explicit Writer(Dialect d = Dialect::Jsoniter) : dialect_(d) {}

    Writer& begin_object();
    Writer& end_object();
    Writer& begin_array();
    Writer& end_array();
    Writer& key(std::string_view k);

    Writer& string(std::string_view v);
    Writer& int64(std::int64_t v);
    Writer& uint64(std::uint64_t v);
    Writer& boolean(bool v);
    Writer& null();
    Writer& float64(double v);
    Writer& float32(float v);
    // Writes an already-encoded JSON value verbatim.
    Writer& raw(std::string_view encoded);

    template <class T, class F>
    Writer& array(const std::optional<std::vector<T>>& v, F&& each) {
        if (!v) return null();
        begin_array();
        for (const auto& e : *v) each(*this, e);
        return end_array();
    }
    template <class T, class F>
    Writer& array(const std::vector<T>& v, F&& each) {
        begin_array();
        for (const auto& e : v) each(*this, e);
        return end_array();
    }

    Dialect dialect() const { return dialect_; }
    const std::string& str() const { return out_; }
    std::string take() { return std::move(out_); }

private:
    void before_value();

    Dialect dialect_;
    std::string out_;
    std::vector<bool> first_;  // per open container: no element written yet
    bool after_key_ = false;
};

// ---------------------------------------------------------------------------
// Minimal DOM used for decoding requests.
// ---------------------------------------------------------------------------

class ParseError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

struct Value {
    enum class Kind { Null, Bool, Number, String, Array, Object };
    Kind kind = Kind::Null;
    bool b = false;
    std::string text;  // number literal or decoded string bytes
    std::vector<Value> items;
    std::vector<std::pair<std::string, Value>> members;  // preserves order & duplicates

    bool is_null() const { return kind == Kind::Null; }
    bool is_object() const { return kind == Kind::Object; }
    bool is_array() const { return kind == Kind::Array; }
    bool is_string() const { return kind == Kind::String; }
    bool is_number() const { return kind == Kind::Number; }

    // Go struct-field lookup: exact match wins, otherwise the last
    // case-insensitive match (json-iterator assigns sequentially, so with
    // duplicate keys the last one is the effective value).
    const Value* field(std::string_view name) const;

    // Conversions with Go-like strictness. Null leaves the default value.
    std::string as_string() const;
    std::int64_t as_int64() const;
    std::uint64_t as_uint64(std::uint64_t max = UINT64_MAX) const;
    double as_double() const;
    bool as_bool() const;
};

// Parses a single JSON document. Trailing whitespace is allowed; any other
// trailing data is rejected.
Value parse(std::string_view text);

// Encodes a DOM value (keys in stored order). Used for generic payloads.
void write_value(Writer& w, const Value& v);

}  // namespace ms::json
