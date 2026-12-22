#include "core/flags.hpp"

#include <charconv>

namespace ms::core {

void FlagSet::string_var(std::string& target, const std::string& name, const std::string& def,
                         const std::string& usage) {
    target = def;
    flags_[name] = {name, usage, def, false, [&target](const std::string& v) {
                        target = v;
                        return true;
                    }, "string"};
}

void FlagSet::bool_var(bool& target, const std::string& name, bool def, const std::string& usage) {
    target = def;
    flags_[name] = {name, usage, def ? "true" : "false", true, [&target](const std::string& v) {
                        // strconv.ParseBool
                        if (v == "1" || v == "t" || v == "T" || v == "TRUE" || v == "true" || v == "True") {
                            target = true;
                            return true;
                        }
                        if (v == "0" || v == "f" || v == "F" || v == "FALSE" || v == "false" || v == "False") {
                            target = false;
                            return true;
                        }
                        return false;
                    }, ""};  // a bool flag shows no type in the usage
}

void FlagSet::uint_var(std::uint64_t& target, const std::string& name, std::uint64_t def, const std::string& usage) {
    target = def;
    flags_[name] = {name, usage, std::to_string(def), false, [&target](const std::string& v) {
                        // strconv.ParseUint(v, 0, 64): decimal, 0x, 0o, 0b and leading-0 octal
                        std::string s = v;
                        int base = 10;
                        if (s.size() > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
                            base = 16;
                            s = s.substr(2);
                        } else if (s.size() > 2 && s[0] == '0' && (s[1] == 'b' || s[1] == 'B')) {
                            base = 2;
                            s = s.substr(2);
                        } else if (s.size() > 2 && s[0] == '0' && (s[1] == 'o' || s[1] == 'O')) {
                            base = 8;
                            s = s.substr(2);
                        } else if (s.size() > 1 && s[0] == '0') {
                            base = 8;
                            s = s.substr(1);
                        }
                        std::uint64_t out = 0;
                        auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), out, base);
                        if (s.empty() || ec != std::errc() || p != s.data() + s.size()) return false;
                        target = out;
                        return true;
                    }, "uint"};
}

void FlagSet::func_var(const std::string& name, const std::string& usage,
                       std::function<void(const std::string&)> set) {
    flags_[name] = {name, usage, "", false, [set = std::move(set)](const std::string& v) {
                        set(v);
                        return true;
                    }, "value"};
}

FlagSet::Result FlagSet::parse(const std::vector<std::string>& args) {
    for (std::size_t i = 0; i < args.size(); ++i) {
        const std::string& a = args[i];
        if (a.size() < 2 || a[0] != '-') {
            rest_.assign(args.begin() + static_cast<std::ptrdiff_t>(i), args.end());
            return Result::Ok;
        }
        std::size_t dashes = (a[1] == '-') ? 2 : 1;
        if (dashes == 2 && a.size() == 2) {
            rest_.assign(args.begin() + static_cast<std::ptrdiff_t>(i) + 1, args.end());
            return Result::Ok;
        }
        std::string name = a.substr(dashes);
        if (name.empty() || name[0] == '-' || name[0] == '=') {
            error_ = "bad flag syntax: " + a;
            return Result::Error;
        }
        std::string value;
        bool has_value = false;
        if (auto eq = name.find('='); eq != std::string::npos) {
            value = name.substr(eq + 1);
            name = name.substr(0, eq);
            has_value = true;
        }
        auto it = flags_.find(name);
        if (it == flags_.end()) {
            if (name == "help" || name == "h") return Result::Help;
            error_ = "flag provided but not defined: -" + name;
            return Result::Error;
        }
        Flag& f = it->second;
        if (f.is_bool) {
            if (!has_value) value = "true";
            if (!f.set(value)) {
                error_ = "invalid boolean value \"" + value + "\" for -" + name + ": parse error";
                return Result::Error;
            }
            continue;
        }
        if (!has_value) {
            if (i + 1 >= args.size()) {
                error_ = "flag needs an argument: -" + name;
                return Result::Error;
            }
            value = args[++i];
        }
        if (!f.set(value)) {
            error_ = "invalid value \"" + value + "\" for flag -" + name + ": parse error";
            return Result::Error;
        }
    }
    rest_.clear();
    return Result::Ok;
}

std::string FlagSet::usage() const {
    std::string out = "Usage of " + name_ + ":\n";
    for (const auto& [n, f] : flags_) {
        out += "  -" + n;
        if (!f.type_name.empty()) out += " " + f.type_name;
        out += "\n    \t" + f.usage;
        if (!f.def.empty() && f.def != "false" && f.def != "0") {
            out += f.type_name == "string" ? " (default \"" + f.def + "\")" : " (default " + f.def + ")";
        }
        out += "\n";
    }
    return out;
}

}  // namespace ms::core
