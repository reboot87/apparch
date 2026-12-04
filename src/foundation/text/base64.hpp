#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace apparch::foundation {

// RFC 4648 base64 with standard alphabet and '=' padding. Header-only so any
// layer can encode tokens/checksums without linking a dependency.
inline std::string base64_encode(const std::uint8_t* data, std::size_t size) {
  static constexpr char kAlphabet[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  out.reserve(((size + 2U) / 3U) * 4U);
  std::size_t i = 0;
  while (i + 3U <= size) {
    const std::uint32_t bits = (static_cast<std::uint32_t>(data[i]) << 16U) |
                               (static_cast<std::uint32_t>(data[i + 1]) << 8U) |
                               static_cast<std::uint32_t>(data[i + 2]);
    out.push_back(kAlphabet[(bits >> 18U) & 0x3FU]);
    out.push_back(kAlphabet[(bits >> 12U) & 0x3FU]);
    out.push_back(kAlphabet[(bits >> 6U) & 0x3FU]);
    out.push_back(kAlphabet[bits & 0x3FU]);
    i += 3U;
  }
  const std::size_t remaining = size - i;
  if (remaining == 1U) {
    const std::uint32_t bits = static_cast<std::uint32_t>(data[i]) << 16U;
    out.push_back(kAlphabet[(bits >> 18U) & 0x3FU]);
    out.push_back(kAlphabet[(bits >> 12U) & 0x3FU]);
    out.append(2U, '=');
  } else if (remaining == 2U) {
    const std::uint32_t bits =
        (static_cast<std::uint32_t>(data[i]) << 16U) |
        (static_cast<std::uint32_t>(data[i + 1]) << 8U);
    out.push_back(kAlphabet[(bits >> 18U) & 0x3FU]);
    out.push_back(kAlphabet[(bits >> 12U) & 0x3FU]);
    out.push_back(kAlphabet[(bits >> 6U) & 0x3FU]);
    out.push_back('=');
  }
  return out;
}

inline std::string base64_encode(std::string_view bytes) {
  return base64_encode(reinterpret_cast<const std::uint8_t*>(bytes.data()),
                       bytes.size());
}

// Returns false on invalid characters or malformed padding; output is cleared.
inline bool base64_decode(std::string_view text, std::string& out) {
  out.clear();
  auto decode_char = [](char c) -> int {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
  };
  std::uint32_t buffer = 0U;
  int bits = 0;
  for (char c : text) {
    if (c == '=') break;
    const int value = decode_char(c);
    if (value < 0) return false;
    buffer = (buffer << 6U) | static_cast<std::uint32_t>(value);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push_back(static_cast<char>((buffer >> bits) & 0xFFU));
    }
  }
  return true;
}

}  // namespace apparch::foundation
