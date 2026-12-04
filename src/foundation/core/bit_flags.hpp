#pragma once

#include <type_traits>

namespace apparch::foundation {

// Type-safe bit flags. Use the APPARCH_BIT_FLAGS macro to define an enum and its
// operator overloads, then wrap values in Flags<Enum> for bitwise operations.
//
//   enum class Perm { kRead = 1, kWrite = 2, kExec = 4 };
//   APPARCH_BIT_FLAGS(Perm)
//   Flags<Perm> p = Perm::kRead | Perm::kWrite;
//   if (p & Perm::kRead) { ... }

template <typename Enum>
class Flags {
 public:
  using Underlying = std::underlying_type_t<Enum>;

  constexpr Flags() noexcept : bits_(0) {}
  constexpr Flags(Enum value) noexcept
      : bits_(static_cast<Underlying>(value)) {}
  constexpr explicit Flags(Underlying bits) noexcept : bits_(bits) {}

  constexpr bool empty() const noexcept { return bits_ == 0; }
  constexpr explicit operator bool() const noexcept { return !empty(); }
  constexpr Underlying bits() const noexcept { return bits_; }

  constexpr bool contains(Enum value) const noexcept {
    return (bits_ & static_cast<Underlying>(value)) ==
           static_cast<Underlying>(value);
  }

  constexpr Flags& operator|=(Flags other) noexcept {
    bits_ |= other.bits_;
    return *this;
  }
  constexpr Flags& operator&=(Flags other) noexcept {
    bits_ &= other.bits_;
    return *this;
  }
  constexpr Flags& operator^=(Flags other) noexcept {
    bits_ ^= other.bits_;
    return *this;
  }

  friend constexpr bool operator==(Flags a, Flags b) noexcept {
    return a.bits_ == b.bits_;
  }
  friend constexpr bool operator!=(Flags a, Flags b) noexcept {
    return !(a == b);
  }
  friend constexpr Flags operator|(Flags a, Flags b) noexcept {
    return a |= b;
  }
  friend constexpr Flags operator&(Flags a, Flags b) noexcept {
    return a &= b;
  }
  friend constexpr Flags operator^(Flags a, Flags b) noexcept {
    return a ^= b;
  }
  friend constexpr Flags operator~(Flags a) noexcept {
    return Flags(static_cast<Underlying>(~a.bits_));
  }

 private:
  Underlying bits_;
};

// Defines Enum|Enum, Enum&Enum, Flags|Enum and Flags&Enum. The Flags/Enum forms
// must go through the compound operators: writing `a | b` there would resolve
// back to the same overload, which clang reports as -Winfinite-recursion.
#define APPARCH_BIT_FLAGS(Enum)                                             \
  constexpr ::apparch::foundation::Flags<Enum> operator|(Enum a, Enum b) { \
    return ::apparch::foundation::Flags<Enum>(a) | b;                      \
  }                                                                         \
  constexpr ::apparch::foundation::Flags<Enum> operator&(Enum a, Enum b) { \
    return ::apparch::foundation::Flags<Enum>(a) & b;                      \
  }                                                                         \
  constexpr ::apparch::foundation::Flags<Enum> operator|(                 \
      ::apparch::foundation::Flags<Enum> a, Enum b) {                       \
    return a |= b;                                                          \
  }                                                                         \
  constexpr ::apparch::foundation::Flags<Enum> operator&(                 \
      ::apparch::foundation::Flags<Enum> a, Enum b) {                       \
    return a &= b;                                                          \
  }

}  // namespace apparch::foundation
