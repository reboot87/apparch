#pragma once

#include <cstdint>
#include <cstdio>
#include <string>

namespace apparch::foundation {

// Human readable byte count for listings and status bars: "0 B", "1023 B",
// "1.0 KB", "1.5 MB". Header-only so a plugin can use it without linking.
inline std::string format_size(std::uintmax_t bytes) {
  static const char* const kUnits[] = {"KB", "MB", "GB", "TB"};
  constexpr std::size_t kUnitCount = sizeof(kUnits) / sizeof(kUnits[0]);

  if (bytes < 1024U) {
    return std::to_string(bytes) + " B";
  }

  double value = static_cast<double>(bytes) / 1024.0;
  std::size_t unit = 0;
  while (value >= 1024.0 && unit + 1U < kUnitCount) {
    value /= 1024.0;
    ++unit;
  }

  char buffer[32];
  std::snprintf(buffer, sizeof(buffer), "%.1f %s", value, kUnits[unit]);
  return buffer;
}

}  // namespace apparch::foundation
