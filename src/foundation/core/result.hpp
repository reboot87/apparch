#pragma once

#include <string>
#include <type_traits>
#include <utility>
#include <variant>

namespace apparch::foundation {

struct Error {
  std::string message;
};

// A value-or-error result. Composition helpers (value_or / and_then / or_else)
// let callers chain fallible operations without manual ok() checks.
template <typename T>
class Result {
 public:
  Result(T value) : storage_(std::move(value)) {}
  Result(Error error) : storage_(std::move(error)) {}

  bool ok() const noexcept { return std::holds_alternative<T>(storage_); }
  explicit operator bool() const noexcept { return ok(); }

  T& value() { return std::get<T>(storage_); }
  const T& value() const { return std::get<T>(storage_); }
  T&& take() && { return std::get<T>(std::move(storage_)); }

  Error& error() { return std::get<Error>(storage_); }
  const Error& error() const { return std::get<Error>(storage_); }

  T value_or(T fallback) const {
    return ok() ? value() : std::move(fallback);
  }

  // Map a successful value into another Result (flat-map).
  template <typename F>
  auto and_then(F&& f) const
      -> decltype(f(std::declval<const T&>())) {
    using R = decltype(f(std::declval<const T&>()));
    if (!ok()) return R(error());
    return f(value());
  }

  // Recover from an error by producing a new Result.
  template <typename F>
  auto or_else(F&& f) const
      -> decltype(f(std::declval<const Error&>())) {
    using R = decltype(f(std::declval<const Error&>()));
    if (ok()) return R(value());
    return f(error());
  }

 private:
  std::variant<T, Error> storage_;
};

// void specialization: success carries no value.
template <>
class Result<void> {
 public:
  Result() : has_value_(true) {}
  Result(Error error) : error_(std::move(error)), has_value_(false) {}

  bool ok() const noexcept { return has_value_; }
  explicit operator bool() const noexcept { return ok(); }

  Error& error() { return error_; }
  const Error& error() const { return error_; }

  template <typename F>
  auto and_then(F&& f) const -> decltype(f()) {
    using R = decltype(f());
    if (!ok()) return R(error());
    return f();
  }

 private:
  Error error_;
  bool has_value_;
};

}  // namespace apparch::foundation
