// A small command line parser with Go's flag package behaviour: "-name",
// "--name", "-name=value", "-name value" (bool flags take no separate
// value), parsing stops at the first non-flag argument or "--", and
// -h/-help prints the usage.
#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <vector>

namespace ms::core {

class FlagSet {
public:
    explicit FlagSet(std::string name) : name_(std::move(name)) {}

    void string_var(std::string& target, const std::string& name, const std::string& def, const std::string& usage);
    void bool_var(bool& target, const std::string& name, bool def, const std::string& usage);
    void uint_var(std::uint64_t& target, const std::string& name, std::uint64_t def, const std::string& usage);
    // A repeatable flag; every value is handed to `set`.
    void func_var(const std::string& name, const std::string& usage, std::function<void(const std::string&)> set);

    enum class Result { Ok, Help, Error };
    // On Error, `error()` holds Go's message ("flag provided but not defined: -x").
    Result parse(const std::vector<std::string>& args);
    const std::string& error() const { return error_; }
    const std::vector<std::string>& rest() const { return rest_; }

    // "Usage of <name>:" followed by the flags in lexical order.
    std::string usage() const;

private:
    struct Flag {
        std::string name, usage, def;
        bool is_bool = false;
        std::function<bool(const std::string&)> set;
        std::string type_name;  // shown in the usage ("string", "uint", "value")
    };
    std::string name_;
    std::map<std::string, Flag> flags_;
    std::vector<std::string> rest_;
    std::string error_;
};

}  // namespace ms::core
