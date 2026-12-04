#pragma once

#include <cmath>
#include <cstdio>
#include <functional>
#include <iomanip>
#include <map>
#include <memory>
#include <sstream>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include "foundation/text/json.hpp"

namespace apparch::foundation {
namespace detail {

inline const JsonValue& null_json_value() {
  static const JsonValue value;
  return value;
}

inline void append_escaped(std::string& out, std::string_view text) {
  for (const char raw : text) {
    const auto c = static_cast<unsigned char>(raw);
    switch (c) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\b': out += "\\b"; break;
      case '\f': out += "\\f"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default:
        if (c < 0x20U) {
          char buffer[8] = {};
          std::snprintf(buffer, sizeof(buffer), "\\u%04x", c);
          out += buffer;
        } else {
          out.push_back(raw);
        }
        break;
    }
  }
}

inline void append_indent(std::string& out, int indent, int depth) {
  if (indent > 0) {
    out.append(static_cast<std::size_t>(indent * depth), ' ');
  }
}

inline void dump_json_value(const JsonValue& value, int indent, int depth,
                            std::string& out) {
  switch (value.type()) {
    case JsonValue::Type::kNull:
      out += "null";
      break;
    case JsonValue::Type::kBool:
      out += value.as_bool() ? "true" : "false";
      break;
    case JsonValue::Type::kInt:
      out += std::to_string(value.as_int());
      break;
    case JsonValue::Type::kDouble: {
      const double number_value = value.as_double();
      if (!std::isfinite(number_value)) {
        out += "null";
        break;
      }
      std::ostringstream number;
      number << std::setprecision(17) << number_value;
      std::string text = number.str();
      if (text.find_first_of(".eE") == std::string::npos) text += ".0";
      out += text;
      break;
    }
    case JsonValue::Type::kString:
      out.push_back('"');
      append_escaped(out, value.as_string());
      out.push_back('"');
      break;
    case JsonValue::Type::kArray: {
      if (value.empty()) {
        out += "[]";
        break;
      }
      out.push_back('[');
      for (std::size_t i = 0; i < value.size(); ++i) {
        if (i != 0U) out.push_back(',');
        if (indent > 0) {
          out.push_back('\n');
          append_indent(out, indent, depth + 1);
        }
        dump_json_value(value[i], indent, depth + 1, out);
      }
      if (indent > 0) {
        out.push_back('\n');
        append_indent(out, indent, depth);
      }
      out.push_back(']');
      break;
    }
    case JsonValue::Type::kObject: {
      if (value.empty()) {
        out += "{}";
        break;
      }
      out.push_back('{');
      bool first = true;
      for (const std::string& key : value.keys()) {
        if (!first) out.push_back(',');
        first = false;
        if (indent > 0) {
          out.push_back('\n');
          append_indent(out, indent, depth + 1);
        }
        out.push_back('"');
        append_escaped(out, key);
        out += indent > 0 ? "\": " : "\":";
        dump_json_value(value[key], indent, depth + 1, out);
      }
      if (indent > 0) {
        out.push_back('\n');
        append_indent(out, indent, depth);
      }
      out.push_back('}');
      break;
    }
  }
}

}  // namespace detail

struct JsonValue::Impl {
  using Array = std::vector<JsonValue>;
  using Object = std::map<std::string, JsonValue, std::less<>>;

  std::variant<std::nullptr_t, bool, std::int64_t, double, std::string, Array,
               Object>
      value;

  Impl() : value(nullptr) {}
};

}  // namespace apparch::foundation
