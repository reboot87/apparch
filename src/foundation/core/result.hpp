#pragma once

#include <cstdint>
#include <string>
#include <system_error>
#include <type_traits>
#include <utility>
#include <variant>

namespace apparch::foundation {

// Internal failure class. It is NOT the public error code: Error::code is a
// plain uint so the public ABI never depends on the enumerators below. Callers
// that need to branch may compare Error::code with error_code(ErrorCode::kX).
// `Error::message` is for humans and may be any language as long as it is UTF-8.
//   kNone            default-constructed only; returning one is a bug
//   kInvalidArgument the caller passed a value that cannot be accepted
//   kNotFound        the thing being looked for does not exist
//   kAlreadyExists   the destination exists and must not be overwritten
//   kIo              a system call or read/write failed
//   kFormat          data, protocol or version does not match expectations
//   kInvalidState    the object is not in a state that allows this operation
//   kNotConfigured   a required component is not installed or enabled
//   kExternal        the failure happened inside code we call, not in ours
//   kUnsupported     not implemented on this platform or build
enum class ErrorCode : std::uint8_t {
  kNone = 0,
  kInvalidArgument,
  kNotFound,
  kAlreadyExists,
  kIo,
  kFormat,
  kInvalidState,
  kNotConfigured,
  kExternal,
  kUnsupported,
};

// Stable English token for logs, reports and tooling; never localised.
inline const char* to_string(ErrorCode code) noexcept {
  switch (code) {
    case ErrorCode::kNone:            return "none";
    case ErrorCode::kInvalidArgument: return "invalid_argument";
    case ErrorCode::kNotFound:        return "not_found";
    case ErrorCode::kAlreadyExists:   return "already_exists";
    case ErrorCode::kIo:              return "io";
    case ErrorCode::kFormat:          return "format";
    case ErrorCode::kInvalidState:    return "invalid_state";
    case ErrorCode::kNotConfigured:   return "not_configured";
    case ErrorCode::kExternal:        return "external";
    case ErrorCode::kUnsupported:     return "unsupported";
  }
  return "unknown";
}

// The one and only error code exposed to callers: a plain uint. Its numeric
// value comes from the internal ErrorCode via error_code(); no enum, no
// std::error_code and no platform-specific type crosses this boundary.
inline constexpr std::uint32_t error_code(ErrorCode code) noexcept {
  return static_cast<std::uint32_t>(code);
}

// A failure: a unified code plus UTF-8 text. `message` must start with the
// function that produced the failure and name the concrete object involved
// (path, key, plugin name). Together the code and the text must be enough to
// find the originating function. There is deliberately no message-only
// constructor: a failure without a code is a bug, so the compiler rejects it.
struct Error {
  std::uint32_t code = 0;
  std::string message;

  Error() = default;
  // Takes the internal class so call sites cannot invent numeric codes.
  Error(ErrorCode internal, std::string text)
      : code(error_code(internal)), message(std::move(text)) {}

  bool is(ErrorCode expected) const noexcept {
    return code == error_code(expected);
  }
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
