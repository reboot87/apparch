#include "foundation/system/id.hpp"

#include <array>
#include <cstdio>
#include <random>

namespace apparch::foundation {

std::string new_uuid() {
  static thread_local std::mt19937_64 engine{std::random_device{}()};
  std::uniform_int_distribution<std::uint64_t> distribution;

  std::array<unsigned char, 16U> bytes{};
  for (std::size_t i = 0U; i < bytes.size(); i += 8U) {
    const std::uint64_t value = distribution(engine);
    for (std::size_t j = 0U; j < 8U; ++j) {
      bytes[i + j] = static_cast<unsigned char>((value >> (j * 8U)) & 0xFFU);
    }
  }
  bytes[6U] = static_cast<unsigned char>((bytes[6U] & 0x0FU) | 0x40U);
  bytes[8U] = static_cast<unsigned char>((bytes[8U] & 0x3FU) | 0x80U);

  char buffer[37];
  std::snprintf(buffer, sizeof(buffer),
                "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-"
                "%02x%02x%02x%02x%02x%02x",
                bytes[0U], bytes[1U], bytes[2U], bytes[3U],
                bytes[4U], bytes[5U], bytes[6U], bytes[7U],
                bytes[8U], bytes[9U], bytes[10U], bytes[11U],
                bytes[12U], bytes[13U], bytes[14U], bytes[15U]);
  return std::string(buffer);
}

}  // namespace apparch::foundation
