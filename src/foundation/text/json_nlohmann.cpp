#include "foundation/text/json.hpp"

#include "foundation/text/detail/json_tree.hpp"

#include <nlohmann/json.hpp>

#include <cstdint>
#include <exception>
#include <string>
#include <string_view>

namespace apparch::foundation {
namespace {

JsonValue from_nlohmann(const nlohmann::json& value) {
  if (value.is_null()) return JsonValue();
  if (value.is_boolean()) return JsonValue(value.get<bool>());
  if (value.is_number_integer()) {
    return JsonValue(value.get<std::int64_t>());
  }
  if (value.is_number_unsigned()) {
    const auto unsigned_value = value.get<std::uint64_t>();
    if (unsigned_value <= static_cast<std::uint64_t>(INT64_MAX)) {
      return JsonValue(static_cast<std::int64_t>(unsigned_value));
    }
    return JsonValue(static_cast<double>(unsigned_value));
  }
  if (value.is_number_float()) return JsonValue(value.get<double>());
  if (value.is_string()) return JsonValue(value.get<std::string>());
  if (value.is_array()) {
    JsonValue array = JsonValue::array();
    for (const auto& element : value) {
      array.push_back(from_nlohmann(element));
    }
    return array;
  }
  if (value.is_object()) {
    JsonValue object = JsonValue::object();
    for (auto it = value.begin(); it != value.end(); ++it) {
      object.set(it.key(), from_nlohmann(it.value()));
    }
    return object;
  }
  return JsonValue();
}

nlohmann::json to_nlohmann(const JsonValue& value) {
  switch (value.type()) {
    case JsonValue::Type::kNull:
      return nullptr;
    case JsonValue::Type::kBool:
      return value.as_bool();
    case JsonValue::Type::kInt:
      return value.as_int();
    case JsonValue::Type::kDouble:
      return value.as_double();
    case JsonValue::Type::kString:
      return value.as_string();
    case JsonValue::Type::kArray: {
      auto array = nlohmann::json::array();
      for (std::size_t i = 0; i < value.size(); ++i) {
        array.push_back(to_nlohmann(value[i]));
      }
      return array;
    }
    case JsonValue::Type::kObject: {
      auto object = nlohmann::json::object();
      for (const std::string& key : value.keys()) {
        object[key] = to_nlohmann(value[key]);
      }
      return object;
    }
  }
  return nullptr;
}

}  // namespace

std::string JsonValue::dump(int indent) const {
  return to_nlohmann(*this).dump(indent > 0 ? indent : -1);
}

Result<JsonValue> JsonValue::parse(std::string_view text) {
  try {
    const auto parsed = nlohmann::json::parse(text.begin(), text.end());
    return from_nlohmann(parsed);
  } catch (const nlohmann::json::parse_error& error) {
    return Error{foundation::ErrorCode::kFormat, std::string(__func__) + ": " + std::string("json parse error: ") + error.what()};
  } catch (const std::exception& error) {
    return Error{foundation::ErrorCode::kFormat, std::string(__func__) + ": " + std::string("json error: ") + error.what()};
  }
}

}  // namespace apparch::foundation
