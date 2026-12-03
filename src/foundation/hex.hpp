#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

// Small numeric-formatting helpers shared by reports, logs and diagnostics.
// They are intentionally independent of APPARCH_FORMAT_BACKEND so switching
// between the builtin formatter and fmt never changes their output.

namespace apparch::foundation {

inline std::string hex(std::uint64_t value) {
  static constexpr char kDigits[] = "0123456789abcdef";
  if (value == 0U) {
    return "0x0";
  }

  char reversed[16] = {};
  std::size_t used = 0;
  while (value != 0U && used < sizeof(reversed)) {
    reversed[used++] = kDigits[value & 0xFU];
    value >>= 4;
  }

  std::string out = "0x";
  out.reserve(2U + used);
  while (used > 0U) {
    out.push_back(reversed[--used]);
  }
  return out;
}

inline std::string hex_padded(std::uint64_t value, std::size_t digits = 16U) {
  static constexpr char kDigits[] = "0123456789abcdef";

  std::string out = "0x";
  out.reserve(2U + digits);
  for (std::size_t index = 0; index < digits; ++index) {
    const std::size_t shift = (digits - 1U - index) * 4U;
    const unsigned nibble =
        shift >= 64U ? 0U
                     : static_cast<unsigned>((value >> shift) & 0xFU);
    out.push_back(kDigits[nibble]);
  }
  return out;
}

// Renders a byte range as lowercase hex with no "0x" prefix, e.g. "deadbeef".
inline std::string hex_bytes(const std::uint8_t* data, std::size_t size) {
  static constexpr char kDigits[] = "0123456789abcdef";
  std::string out;
  out.reserve(size * 2U);
  for (std::size_t index = 0; index < size; ++index) {
    out.push_back(kDigits[data[index] >> 4U]);
    out.push_back(kDigits[data[index] & 0xFU]);
  }
  return out;
}

inline std::string hex_bytes(std::string_view bytes) {
  return hex_bytes(reinterpret_cast<const std::uint8_t*>(bytes.data()),
                   bytes.size());
}

}  // namespace apparch::foundation
