#pragma once

// Shared, backend-independent helpers for TLS pinning policy. OpenSSL and
// SChannel expose peer certificates differently, but both end up with DER
// bytes; normalising configured hex pins in one place keeps error behaviour
// identical across backends.

#include <string>
#include <string_view>
#include <vector>

#include "foundation/text/checksum.hpp"

namespace apparch::platform::detail {

inline bool normalise_sha256_hex(std::string_view text, std::string& out) {
  out.clear();
  out.reserve(64U);
  for (const char ch : text) {
    if (ch == ':' || ch == ' ' || ch == '-') continue;
    char digit = ch;
    if (ch >= 'A' && ch <= 'F') {
      digit = static_cast<char>(ch - 'A' + 'a');
    } else if (!((ch >= 'a' && ch <= 'f') || (ch >= '0' && ch <= '9'))) {
      return false;
    }
    out.push_back(digit);
  }
  return out.size() == 64U;
}

inline bool valid_pins(const std::vector<std::string>& pins) {
  std::string normalised;
  for (const std::string& pin : pins) {
    if (!normalise_sha256_hex(pin, normalised)) return false;
  }
  return true;
}

inline bool pin_matches(std::string_view digest_hex,
                        const std::vector<std::string>& pins) {
  std::string normalised;
  for (const std::string& pin : pins) {
    if (!normalise_sha256_hex(pin, normalised)) continue;
    if (foundation::constant_time_equal(digest_hex, normalised)) return true;
  }
  return false;
}

}  // namespace apparch::platform::detail
