#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <type_traits>

namespace apparch::foundation {

// Type-erased formatting argument. Keeps third-party headers out of public
// APIs while still allowing foundation::format(pattern, args...) to accept
// ordinary ints, strings and floats.
class FormatArg {
 public:
  enum class Kind { kInt, kUInt, kDouble, kString, kBool };

  FormatArg(bool value) noexcept
      : kind_(Kind::kBool), bool_value_(value) {}

  template <typename T,
            std::enable_if_t<std::is_integral_v<std::decay_t<T>> &&
                                 !std::is_same_v<std::decay_t<T>, bool>,
                             int> = 0>
  FormatArg(T value) noexcept {
    using U = std::decay_t<T>;
    if constexpr (std::is_signed_v<U>) {
      kind_ = Kind::kInt;
      int_value_ = static_cast<std::int64_t>(value);
    } else {
      kind_ = Kind::kUInt;
      uint_value_ = static_cast<std::uint64_t>(value);
    }
  }

  template <typename T,
            std::enable_if_t<std::is_floating_point_v<std::decay_t<T>>, int> = 0>
  FormatArg(T value) noexcept
      : kind_(Kind::kDouble), double_value_(static_cast<double>(value)) {}

  FormatArg(const char* value) noexcept
      : kind_(Kind::kString),
        string_value_(value != nullptr ? value : "") {}

  FormatArg(std::string_view value) noexcept
      : kind_(Kind::kString), string_value_(value) {}

  FormatArg(const std::string& value) noexcept
      : kind_(Kind::kString), string_value_(value) {}

  Kind kind() const noexcept { return kind_; }
  std::int64_t as_int() const noexcept { return int_value_; }
  std::uint64_t as_uint() const noexcept { return uint_value_; }
  double as_double() const noexcept { return double_value_; }
  std::string_view as_string() const noexcept { return string_value_; }
  bool as_bool() const noexcept { return bool_value_; }

 private:
  Kind kind_ = Kind::kInt;
  std::int64_t int_value_ = 0;
  std::uint64_t uint_value_ = 0;
  double double_value_ = 0.0;
  std::string_view string_value_;
  bool bool_value_ = false;
};

}  // namespace apparch::foundation
