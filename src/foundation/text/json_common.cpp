#include "foundation/text/json.hpp"

#include "foundation/text/detail/json_tree.hpp"

#include <cmath>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace apparch::foundation {

JsonValue::JsonValue() : impl_(new Impl()) {}
JsonValue::JsonValue(std::nullptr_t) : impl_(new Impl()) {}
JsonValue::JsonValue(bool value) : impl_(new Impl()) { impl_->value = value; }
JsonValue::JsonValue(int value) : impl_(new Impl()) {
  impl_->value = static_cast<std::int64_t>(value);
}
JsonValue::JsonValue(std::int64_t value) : impl_(new Impl()) {
  impl_->value = value;
}
JsonValue::JsonValue(double value) : impl_(new Impl()) { impl_->value = value; }
JsonValue::JsonValue(std::string value) : impl_(new Impl()) {
  impl_->value = std::move(value);
}
JsonValue::JsonValue(const char* value)
    : JsonValue(std::string(value == nullptr ? "" : value)) {}
JsonValue::~JsonValue() = default;

JsonValue JsonValue::array() {
  JsonValue value;
  value.impl_->value = Impl::Array{};
  return value;
}

JsonValue JsonValue::object() {
  JsonValue value;
  value.impl_->value = Impl::Object{};
  return value;
}

JsonValue::JsonValue(const JsonValue& other)
    : impl_(other.impl_ ? new Impl(*other.impl_) : nullptr) {}

JsonValue::JsonValue(JsonValue&& other) noexcept = default;

JsonValue& JsonValue::operator=(const JsonValue& other) {
  if (this != &other) {
    impl_.reset(other.impl_ ? new Impl(*other.impl_) : nullptr);
  }
  return *this;
}

JsonValue& JsonValue::operator=(JsonValue&& other) noexcept = default;

JsonValue::Type JsonValue::type() const noexcept {
  if (!impl_) return Type::kNull;
  // Keep this mapping in sync with the variant alternative order in Impl.
  switch (impl_->value.index()) {
    case 0: return Type::kNull;
    case 1: return Type::kBool;
    case 2: return Type::kInt;
    case 3: return Type::kDouble;
    case 4: return Type::kString;
    case 5: return Type::kArray;
    case 6: return Type::kObject;
    default: return Type::kNull;
  }
}

bool JsonValue::is_null() const noexcept { return type() == Type::kNull; }
bool JsonValue::is_bool() const noexcept { return type() == Type::kBool; }
bool JsonValue::is_int() const noexcept { return type() == Type::kInt; }
bool JsonValue::is_double() const noexcept { return type() == Type::kDouble; }
bool JsonValue::is_number() const noexcept { return is_int() || is_double(); }
bool JsonValue::is_string() const noexcept { return type() == Type::kString; }
bool JsonValue::is_array() const noexcept { return type() == Type::kArray; }
bool JsonValue::is_object() const noexcept { return type() == Type::kObject; }

bool JsonValue::as_bool(bool fallback) const noexcept {
  if (!impl_) return fallback;
  if (const auto* value = std::get_if<bool>(&impl_->value)) return *value;
  return fallback;
}

std::int64_t JsonValue::as_int(std::int64_t fallback) const noexcept {
  if (!impl_) return fallback;
  if (const auto* value = std::get_if<std::int64_t>(&impl_->value)) return *value;
  if (const auto* value = std::get_if<double>(&impl_->value)) {
    // int64 cannot be represented exactly as double at the upper bound, so
    // reject values at or above 2^63 before casting.
    constexpr double kInt64Min = -9223372036854775808.0;
    constexpr double kInt64MaxExclusive = 9223372036854775808.0;
    if (!std::isfinite(*value) || *value < kInt64Min ||
        *value >= kInt64MaxExclusive) {
      return fallback;
    }
    return static_cast<std::int64_t>(*value);
  }
  return fallback;
}

double JsonValue::as_double(double fallback) const noexcept {
  if (!impl_) return fallback;
  if (const auto* value = std::get_if<double>(&impl_->value)) return *value;
  if (const auto* value = std::get_if<std::int64_t>(&impl_->value)) {
    return static_cast<double>(*value);
  }
  return fallback;
}

std::string JsonValue::as_string(std::string_view fallback) const {
  if (impl_) {
    if (const auto* value = std::get_if<std::string>(&impl_->value)) return *value;
  }
  return std::string(fallback);
}

std::size_t JsonValue::size() const noexcept {
  if (!impl_) return 0U;
  if (const auto* value = std::get_if<Impl::Array>(&impl_->value)) {
    return value->size();
  }
  if (const auto* value = std::get_if<Impl::Object>(&impl_->value)) {
    return value->size();
  }
  if (const auto* value = std::get_if<std::string>(&impl_->value)) {
    return value->size();
  }
  return 0U;
}

bool JsonValue::empty() const noexcept { return size() == 0U; }

JsonValue& JsonValue::operator[](std::size_t index) {
  if (!impl_) impl_.reset(new Impl());
  if (!is_array()) impl_->value = Impl::Array{};
  auto& array = std::get<Impl::Array>(impl_->value);
  if (index >= array.size()) array.resize(index + 1U);
  return array[index];
}

const JsonValue& JsonValue::operator[](std::size_t index) const {
  if (!impl_ || !is_array()) return detail::null_json_value();
  const auto& array = std::get<Impl::Array>(impl_->value);
  return index < array.size() ? array[index] : detail::null_json_value();
}

void JsonValue::push_back(JsonValue value) {
  if (!impl_) impl_.reset(new Impl());
  if (!is_array()) impl_->value = Impl::Array{};
  std::get<Impl::Array>(impl_->value).push_back(std::move(value));
}

JsonValue& JsonValue::operator[](std::string_view key) {
  if (!impl_) impl_.reset(new Impl());
  if (!is_object()) impl_->value = Impl::Object{};
  auto& object = std::get<Impl::Object>(impl_->value);
  const std::string name(key);
  const auto found = object.find(name);
  if (found != object.end()) return found->second;
  return object.emplace(name, JsonValue{}).first->second;
}

const JsonValue& JsonValue::operator[](std::string_view key) const {
  if (!impl_ || !is_object()) return detail::null_json_value();
  const auto& object = std::get<Impl::Object>(impl_->value);
  const auto found = object.find(std::string(key));
  return found == object.end() ? detail::null_json_value() : found->second;
}

bool JsonValue::contains(std::string_view key) const noexcept {
  if (!impl_ || !is_object()) return false;
  const auto& object = std::get<Impl::Object>(impl_->value);
  return object.find(std::string(key)) != object.end();
}

void JsonValue::set(std::string_view key, JsonValue value) {
  (*this)[key] = std::move(value);
}

bool JsonValue::erase(std::string_view key) {
  if (!impl_ || !is_object()) return false;
  auto& object = std::get<Impl::Object>(impl_->value);
  return object.erase(std::string(key)) != 0U;
}

std::vector<std::string> JsonValue::keys() const {
  std::vector<std::string> result;
  if (!impl_ || !is_object()) return result;
  const auto& object = std::get<Impl::Object>(impl_->value);
  result.reserve(object.size());
  for (const auto& entry : object) result.push_back(entry.first);
  return result;
}

}  // namespace apparch::foundation
