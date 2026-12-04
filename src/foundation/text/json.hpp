#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "foundation/core/result.hpp"

namespace apparch::foundation {

// A small JSON value with a stable public API. The implementation is hidden so
// the backing library (builtin now, nlohmann later) can be replaced without
// touching call sites.
class JsonValue {
 public:
  enum class Type { kNull, kBool, kInt, kDouble, kString, kArray, kObject };

  JsonValue();
  JsonValue(std::nullptr_t);
  JsonValue(bool value);
  JsonValue(int value);
  JsonValue(std::int64_t value);
  JsonValue(double value);
  JsonValue(std::string value);
  JsonValue(const char* value);
  ~JsonValue();

  static JsonValue array();
  static JsonValue object();

  JsonValue(const JsonValue& other);
  JsonValue(JsonValue&& other) noexcept;
  JsonValue& operator=(const JsonValue& other);
  JsonValue& operator=(JsonValue&& other) noexcept;

  Type type() const noexcept;
  bool is_null() const noexcept;
  bool is_bool() const noexcept;
  bool is_int() const noexcept;
  bool is_double() const noexcept;
  bool is_number() const noexcept;
  bool is_string() const noexcept;
  bool is_array() const noexcept;
  bool is_object() const noexcept;

  bool as_bool(bool fallback = false) const noexcept;
  std::int64_t as_int(std::int64_t fallback = 0) const noexcept;
  double as_double(double fallback = 0.0) const noexcept;
  std::string as_string(std::string_view fallback = {}) const;

  // Array/object size. Strings return their length, scalars return 0.
  std::size_t size() const noexcept;
  bool empty() const noexcept;

  // Non-const array access converts the value to an array and grows it with
  // nulls when needed. Const access returns null for invalid indexes.
  JsonValue& operator[](std::size_t index);
  const JsonValue& operator[](std::size_t index) const;
  void push_back(JsonValue value);

  // Non-const object access converts the value to an object and inserts null
  // for missing keys. Const access returns null for missing keys.
  JsonValue& operator[](std::string_view key);
  const JsonValue& operator[](std::string_view key) const;
  bool contains(std::string_view key) const noexcept;
  void set(std::string_view key, JsonValue value);
  bool erase(std::string_view key);
  std::vector<std::string> keys() const;

  // indent <= 0 produces compact output; indent > 0 produces pretty output.
  std::string dump(int indent = 0) const;

  static Result<JsonValue> parse(std::string_view text);

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace apparch::foundation
