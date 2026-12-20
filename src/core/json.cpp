#include "core/json.hpp"

#include <charconv>
#include <cmath>
#include <cstring>
#include <limits>

namespace ms::json {

namespace {

constexpr char kHex[] = "0123456789abcdef";

// Go's utf8.DecodeRune: returns {rune, width}; invalid -> {0xFFFD, 1}.
std::pair<char32_t, std::size_t> decode_rune(std::string_view s, std::size_t i) {
    const auto b0 = static_cast<unsigned char>(s[i]);
    if (b0 < 0x80) return {b0, 1};
    auto cont = [&](std::size_t k) -> int {
        if (i + k >= s.size()) return -1;
        const auto c = static_cast<unsigned char>(s[i + k]);
        if ((c & 0xC0) != 0x80) return -1;
        return c & 0x3F;
    };
    if (b0 >= 0xC2 && b0 <= 0xDF) {
        int c1 = cont(1);
        if (c1 < 0) return {0xFFFD, 1};
        return {static_cast<char32_t>(((b0 & 0x1F) << 6) | c1), 2};
    }
    if (b0 >= 0xE0 && b0 <= 0xEF) {
        if (i + 1 >= s.size()) return {0xFFFD, 1};
        const auto b1 = static_cast<unsigned char>(s[i + 1]);
        unsigned lo = 0x80, hi = 0xBF;
        if (b0 == 0xE0) lo = 0xA0;
        if (b0 == 0xED) hi = 0x9F;  // no surrogates
        if (b1 < lo || b1 > hi) return {0xFFFD, 1};
        int c2 = cont(2);
        if (c2 < 0) return {0xFFFD, 1};
        return {static_cast<char32_t>(((b0 & 0x0F) << 12) | ((b1 & 0x3F) << 6) | c2), 3};
    }
    if (b0 >= 0xF0 && b0 <= 0xF4) {
        if (i + 1 >= s.size()) return {0xFFFD, 1};
        const auto b1 = static_cast<unsigned char>(s[i + 1]);
        unsigned lo = 0x80, hi = 0xBF;
        if (b0 == 0xF0) lo = 0x90;
        if (b0 == 0xF4) hi = 0x8F;
        if (b1 < lo || b1 > hi) return {0xFFFD, 1};
        int c2 = cont(2), c3 = cont(3);
        if (c2 < 0 || c3 < 0) return {0xFFFD, 1};
        return {static_cast<char32_t>(((b0 & 0x07) << 18) | ((b1 & 0x3F) << 12) | (c2 << 6) | c3), 4};
    }
    return {0xFFFD, 1};
}

void append_utf8(std::string& out, char32_t r) {
    if (r > 0x10FFFF || (r >= 0xD800 && r <= 0xDFFF)) r = 0xFFFD;
    if (r < 0x80) {
        out.push_back(static_cast<char>(r));
    } else if (r < 0x800) {
        out.push_back(static_cast<char>(0xC0 | (r >> 6)));
        out.push_back(static_cast<char>(0x80 | (r & 0x3F)));
    } else if (r < 0x10000) {
        out.push_back(static_cast<char>(0xE0 | (r >> 12)));
        out.push_back(static_cast<char>(0x80 | ((r >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (r & 0x3F)));
    } else {
        out.push_back(static_cast<char>(0xF0 | (r >> 18)));
        out.push_back(static_cast<char>(0x80 | ((r >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((r >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (r & 0x3F)));
    }
}

void append_u4(std::string& out, unsigned v) {
    out += "\\u";
    out.push_back(kHex[(v >> 12) & 0xF]);
    out.push_back(kHex[(v >> 8) & 0xF]);
    out.push_back(kHex[(v >> 4) & 0xF]);
    out.push_back(kHex[v & 0xF]);
}

std::string format_float(double v, bool is32) {
    if (std::isnan(v) || std::isinf(v)) throw std::domain_error("unsupported value: NaN or Inf");
    const double a = std::fabs(v);
    bool sci = false;
    if (a != 0) {
        if (is32) {
            const float af = static_cast<float>(a);
            sci = af < 1e-6f || af >= 1e21f;
        } else {
            sci = a < 1e-6 || a >= 1e21;
        }
    }
    // Shortest round-trip digits first (like strconv with precision -1),
    // then lay them out; std::to_chars(fixed) would print exact digits.
    char buf[64];
    std::to_chars_result r{};
    if (is32)
        r = std::to_chars(buf, buf + sizeof buf, static_cast<float>(v), std::chars_format::scientific);
    else
        r = std::to_chars(buf, buf + sizeof buf, v, std::chars_format::scientific);
    std::string sciText(buf, r.ptr);
    if (sci) return sciText;
    // sciText = [-]d[.ddd]e[+-]XX
    std::string out;
    std::size_t i = 0;
    if (sciText[0] == '-') { out.push_back('-'); i = 1; }
    const auto epos = sciText.find('e');
    std::string digits;
    for (std::size_t k = i; k < epos; ++k)
        if (sciText[k] != '.') digits.push_back(sciText[k]);
    const int exp = std::stoi(sciText.substr(epos + 1));
    const int pointPos = exp + 1;  // digits before the decimal point
    if (digits == "0") return out + "0";
    if (pointPos <= 0) {
        out += "0.";
        out.append(static_cast<std::size_t>(-pointPos), '0');
        out += digits;
    } else if (static_cast<std::size_t>(pointPos) >= digits.size()) {
        out += digits;
        out.append(static_cast<std::size_t>(pointPos) - digits.size(), '0');
    } else {
        out += digits.substr(0, pointPos);
        out.push_back('.');
        out += digits.substr(pointPos);
    }
    return out;
}

}  // namespace

void append_quoted(std::string& out, std::string_view s, Dialect d) {
    out.push_back('"');
    std::size_t i = 0;
    while (i < s.size()) {
        const auto c = static_cast<unsigned char>(s[i]);
        if (c < 0x80) {
            switch (c) {
                case '"': out += "\\\""; break;
                case '\\': out += "\\\\"; break;
                case '\n': out += "\\n"; break;
                case '\r': out += "\\r"; break;
                case '\t': out += "\\t"; break;
                case '<': case '>': case '&': append_u4(out, c); break;
                case '\b':
                    if (d == Dialect::StdlibJson) out += "\\b"; else append_u4(out, c);
                    break;
                case '\f':
                    if (d == Dialect::StdlibJson) out += "\\f"; else append_u4(out, c);
                    break;
                default:
                    if (c < 0x20) append_u4(out, c);
                    else out.push_back(static_cast<char>(c));
            }
            ++i;
            continue;
        }
        auto [r, w] = decode_rune(s, i);
        if (r == 0xFFFD && w == 1) {
            out += "\\ufffd";
        } else if (r == 0x2028 || r == 0x2029) {
            append_u4(out, static_cast<unsigned>(r));
        } else {
            out.append(s.substr(i, w));
        }
        i += w;
    }
    out.push_back('"');
}

std::string format_float64(double v) { return format_float(v, false); }
std::string format_float32(float v) { return format_float(v, true); }

// ---------------------------------------------------------------- Writer ---

void Writer::before_value() {
    if (after_key_) {
        after_key_ = false;
        return;
    }
    if (!first_.empty()) {
        if (!first_.back()) out_.push_back(',');
        first_.back() = false;
    }
}

Writer& Writer::begin_object() {
    before_value();
    out_.push_back('{');
    first_.push_back(true);
    return *this;
}
Writer& Writer::end_object() {
    out_.push_back('}');
    first_.pop_back();
    return *this;
}
Writer& Writer::begin_array() {
    before_value();
    out_.push_back('[');
    first_.push_back(true);
    return *this;
}
Writer& Writer::end_array() {
    out_.push_back(']');
    first_.pop_back();
    return *this;
}
Writer& Writer::key(std::string_view k) {
    if (!first_.back()) out_.push_back(',');
    first_.back() = false;
    append_quoted(out_, k, dialect_);
    out_.push_back(':');
    after_key_ = true;
    return *this;
}
Writer& Writer::string(std::string_view v) {
    before_value();
    append_quoted(out_, v, dialect_);
    return *this;
}
Writer& Writer::int64(std::int64_t v) {
    before_value();
    out_ += std::to_string(v);
    return *this;
}
Writer& Writer::uint64(std::uint64_t v) {
    before_value();
    out_ += std::to_string(v);
    return *this;
}
Writer& Writer::boolean(bool v) {
    before_value();
    out_ += v ? "true" : "false";
    return *this;
}
Writer& Writer::null() {
    before_value();
    out_ += "null";
    return *this;
}
Writer& Writer::float64(double v) {
    before_value();
    out_ += format_float64(v);
    return *this;
}
Writer& Writer::float32(float v) {
    before_value();
    out_ += format_float32(v);
    return *this;
}
Writer& Writer::raw(std::string_view encoded) {
    before_value();
    out_ += encoded;
    return *this;
}

// ----------------------------------------------------------------- Parser ---

namespace {

bool ieq(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        char x = a[i], y = b[i];
        if (x >= 'A' && x <= 'Z') x = static_cast<char>(x - 'A' + 'a');
        if (y >= 'A' && y <= 'Z') y = static_cast<char>(y - 'A' + 'a');
        if (x != y) return false;
    }
    return true;
}

class Parser {
public:
    explicit Parser(std::string_view s) : s_(s) {}

    Value document() {
        skip_ws();
        Value v = value(0);
        skip_ws();
        if (pos_ != s_.size()) fail("trailing data");
        return v;
    }

private:
    [[noreturn]] void fail(const char* what) {
        throw ParseError(std::string("json: ") + what + " at offset " + std::to_string(pos_));
    }
    void skip_ws() {
        while (pos_ < s_.size()) {
            char c = s_[pos_];
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') ++pos_;
            else break;
        }
    }
    char peek() {
        if (pos_ >= s_.size()) fail("unexpected end");
        return s_[pos_];
    }
    void expect(std::string_view lit) {
        if (s_.substr(pos_, lit.size()) != lit) fail("invalid literal");
        pos_ += lit.size();
    }

    Value value(int depth) {
        if (depth > 512) fail("nesting too deep");
        Value v;
        switch (peek()) {
            case '{': {
                ++pos_;
                v.kind = Value::Kind::Object;
                skip_ws();
                if (peek() == '}') { ++pos_; return v; }
                for (;;) {
                    skip_ws();
                    if (peek() != '"') fail("expected key");
                    std::string k = string_lit();
                    skip_ws();
                    if (peek() != ':') fail("expected ':'");
                    ++pos_;
                    skip_ws();
                    v.members.emplace_back(std::move(k), value(depth + 1));
                    skip_ws();
                    char c = peek();
                    ++pos_;
                    if (c == '}') break;
                    if (c != ',') fail("expected ',' or '}'");
                }
                return v;
            }
            case '[': {
                ++pos_;
                v.kind = Value::Kind::Array;
                skip_ws();
                if (peek() == ']') { ++pos_; return v; }
                for (;;) {
                    skip_ws();
                    v.items.push_back(value(depth + 1));
                    skip_ws();
                    char c = peek();
                    ++pos_;
                    if (c == ']') break;
                    if (c != ',') fail("expected ',' or ']'");
                }
                return v;
            }
            case '"':
                v.kind = Value::Kind::String;
                v.text = string_lit();
                return v;
            case 't': expect("true"); v.kind = Value::Kind::Bool; v.b = true; return v;
            case 'f': expect("false"); v.kind = Value::Kind::Bool; v.b = false; return v;
            case 'n': expect("null"); return v;
            default: break;
        }
        // number
        const std::size_t start = pos_;
        if (peek() == '-') ++pos_;
        bool digits = false;
        while (pos_ < s_.size() && ((s_[pos_] >= '0' && s_[pos_] <= '9') || s_[pos_] == '.' ||
                                    s_[pos_] == 'e' || s_[pos_] == 'E' || s_[pos_] == '+' ||
                                    s_[pos_] == '-')) {
            digits = true;
            ++pos_;
        }
        if (!digits) fail("unexpected character");
        v.kind = Value::Kind::Number;
        v.text = std::string(s_.substr(start, pos_ - start));
        return v;
    }

    unsigned hex4() {
        if (pos_ + 4 > s_.size()) fail("short \\u escape");
        unsigned v = 0;
        for (int i = 0; i < 4; ++i) {
            char c = s_[pos_++];
            v <<= 4;
            if (c >= '0' && c <= '9') v |= static_cast<unsigned>(c - '0');
            else if (c >= 'a' && c <= 'f') v |= static_cast<unsigned>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') v |= static_cast<unsigned>(c - 'A' + 10);
            else fail("bad hex digit");
        }
        return v;
    }

    void escaped(char c, std::string& out) {
        switch (c) {
            case 'u': {
                unsigned r = hex4();
                if (r >= 0xD800 && r <= 0xDFFF) {
                    // json-iterator readEscapedChar semantics
                    if (pos_ >= s_.size()) fail("unexpected end");
                    if (s_[pos_] != '\\') { append_utf8(out, r); return; }
                    ++pos_;
                    if (pos_ >= s_.size()) fail("unexpected end");
                    char c2 = s_[pos_++];
                    if (c2 != 'u') { append_utf8(out, r); escaped(c2, out); return; }
                    unsigned r2 = hex4();
                    if (r >= 0xD800 && r < 0xDC00 && r2 >= 0xDC00 && r2 <= 0xDFFF) {
                        append_utf8(out, 0x10000 + ((r - 0xD800) << 10) + (r2 - 0xDC00));
                    } else {
                        append_utf8(out, r);
                        append_utf8(out, r2);
                    }
                } else {
                    append_utf8(out, r);
                }
                return;
            }
            case '"': out.push_back('"'); return;
            case '\\': out.push_back('\\'); return;
            case '/': out.push_back('/'); return;
            case 'b': out.push_back('\b'); return;
            case 'f': out.push_back('\f'); return;
            case 'n': out.push_back('\n'); return;
            case 'r': out.push_back('\r'); return;
            case 't': out.push_back('\t'); return;
            default: fail("invalid escape char after \\");
        }
    }

    std::string string_lit() {
        ++pos_;  // opening quote
        std::string out;
        for (;;) {
            if (pos_ >= s_.size()) fail("unterminated string");
            char c = s_[pos_++];
            if (c == '"') return out;
            if (c == '\\') {
                if (pos_ >= s_.size()) fail("unterminated string");
                escaped(s_[pos_++], out);
            } else {
                out.push_back(c);  // raw bytes kept (invalid UTF-8 replaced on output)
            }
        }
    }

    std::string_view s_;
    std::size_t pos_ = 0;
};

[[noreturn]] void type_error(const char* want, const Value& v) {
    static const char* names[] = {"null", "bool", "number", "string", "array", "object"};
    throw ParseError(std::string("json: cannot decode ") + names[static_cast<int>(v.kind)] + " into " + want);
}

bool is_integer_literal(const std::string& t) {
    for (char c : t)
        if (c == '.' || c == 'e' || c == 'E') return false;
    return true;
}

}  // namespace

const Value* Value::field(std::string_view name) const {
    const Value* found = nullptr;
    for (const auto& [k, v] : members)
        if (ieq(k, name)) found = &v;
    return found;
}

std::string Value::as_string() const {
    if (kind == Kind::Null) return {};
    if (kind != Kind::String) type_error("string", *this);
    return text;
}

std::int64_t Value::as_int64() const {
    if (kind == Kind::Null) return 0;
    if (kind != Kind::Number || !is_integer_literal(text)) type_error("int64", *this);
    std::int64_t v = 0;
    auto r = std::from_chars(text.data(), text.data() + text.size(), v);
    if (r.ec != std::errc() || r.ptr != text.data() + text.size()) throw ParseError("json: int64 overflow: " + text);
    return v;
}

std::uint64_t Value::as_uint64(std::uint64_t max) const {
    if (kind == Kind::Null) return 0;
    if (kind != Kind::Number || !is_integer_literal(text) || text.starts_with('-')) type_error("uint", *this);
    std::uint64_t v = 0;
    auto r = std::from_chars(text.data(), text.data() + text.size(), v);
    if (r.ec != std::errc() || r.ptr != text.data() + text.size() || v > max)
        throw ParseError("json: uint overflow: " + text);
    return v;
}

double Value::as_double() const {
    if (kind == Kind::Null) return 0;
    if (kind != Kind::Number) type_error("float64", *this);
    double v = 0;
    auto r = std::from_chars(text.data(), text.data() + text.size(), v);
    if (r.ec != std::errc()) throw ParseError("json: bad float: " + text);
    return v;
}

bool Value::as_bool() const {
    if (kind == Kind::Null) return false;
    if (kind != Kind::Bool) type_error("bool", *this);
    return b;
}

Value parse(std::string_view text) { return Parser(text).document(); }

void write_value(Writer& w, const Value& v) {
    switch (v.kind) {
        case Value::Kind::Null: w.null(); break;
        case Value::Kind::Bool: w.boolean(v.b); break;
        case Value::Kind::Number: w.raw(v.text); break;
        case Value::Kind::String: w.string(v.text); break;
        case Value::Kind::Array:
            w.begin_array();
            for (const auto& i : v.items) write_value(w, i);
            w.end_array();
            break;
        case Value::Kind::Object:
            w.begin_object();
            for (const auto& [k, m] : v.members) {
                w.key(k);
                write_value(w, m);
            }
            w.end_object();
            break;
    }
}

}  // namespace ms::json
