#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace apparch::foundation {

namespace detail {

constexpr std::array<std::uint32_t, 256> make_crc32_table() noexcept {
  std::array<std::uint32_t, 256> table{};
  for (std::uint32_t index = 0; index < 256U; ++index) {
    std::uint32_t value = index;
    for (int bit = 0; bit < 8; ++bit) {
      value = (value & 1U) != 0U ? (0xEDB88320U ^ (value >> 1U))
                                 : (value >> 1U);
    }
    table[index] = value;
  }
  return table;
}

inline constexpr std::array<std::uint32_t, 256> kCrc32Table =
    make_crc32_table();

}  // namespace detail

// CRC-32 (IEEE 802.3), the checksum used by PNG, zip and gzip. `seed` is the
// previous return value, so a stream can be checksummed in chunks.
inline std::uint32_t crc32(std::string_view data,
                           std::uint32_t seed = 0U) noexcept {
  std::uint32_t crc = ~seed;
  for (const char ch : data) {
    const std::uint8_t byte = static_cast<std::uint8_t>(ch);
    crc = detail::kCrc32Table[(crc ^ byte) & 0xFFU] ^ (crc >> 8U);
  }
  return ~crc;
}

// FNV-1a 64: cheap non-cryptographic hash for hash tables and cache keys.
// Not suitable for integrity checks against an adversary.
inline std::uint64_t fnv1a64(
    std::string_view data,
    std::uint64_t seed = 14695981039346656037ULL) noexcept {
  std::uint64_t hash = seed;
  for (const char ch : data) {
    hash ^= static_cast<std::uint8_t>(ch);
    hash *= 1099511628211ULL;
  }
  return hash;
}

// SHA-256 digest. Kept as raw bytes plus a hex view so callers can compare
// without formatting; `hex()` is lower-case, 64 characters.
struct Sha256Digest {
  std::array<std::uint8_t, 32> bytes{};

  std::string hex() const;

  bool operator==(const Sha256Digest& other) const noexcept {
    return bytes == other.bytes;
  }
  bool operator!=(const Sha256Digest& other) const noexcept {
    return !(*this == other);
  }
};

// SHA-256 over the given bytes. Implemented here rather than pulled from a
// third-party library so foundation keeps its zero-dependency guarantee.
Sha256Digest sha256(std::string_view data);

// Incremental SHA-256 for streaming data. Call update() any number of times,
// then finish() once; the object can be reused after finish().
class Sha256Stream {
 public:
  Sha256Stream();

  void update(std::string_view data);
  Sha256Digest finish();

 private:
  std::array<std::uint32_t, 8> state_{};
  std::array<std::uint8_t, 64> block_{};
  std::size_t block_used_ = 0;
  std::uint64_t total_bytes_ = 0;
};

// Convenience wrapper: lower-case hex of sha256(data).
std::string sha256_hex(std::string_view data);

// MD5 and SHA-1 are only provided for legacy protocol credentials (TURN
// long-term keys use MD5(username:realm:password) and HMAC-SHA-1). They are not
// suitable as general-purpose hashes; prefer SHA-256 for new designs.
struct Md5Digest {
  std::array<std::uint8_t, 16> bytes{};
  std::string hex() const;
};

struct Sha1Digest {
  std::array<std::uint8_t, 20> bytes{};
  std::string hex() const;
};

Md5Digest md5(std::string_view data);
Sha1Digest sha1(std::string_view data);
Sha1Digest hmac_sha1(std::string_view key, std::string_view data);

// HMAC-SHA-256 (RFC 2104) with the same raw/hex views as SHA-256. Used by the
// network handshake so a shared secret never has to appear on the wire.
Sha256Digest hmac_sha256(std::string_view key, std::string_view data);
std::string hmac_sha256_hex(std::string_view key, std::string_view data);

// Equality that does not short-circuit on the first differing byte. For MACs,
// tokens and other unguessable values; not for general-purpose string compare.
inline bool constant_time_equal(std::string_view left,
                                std::string_view right) noexcept {
  if (left.size() != right.size()) return false;
  volatile unsigned char diff = 0;
  for (std::size_t index = 0; index < left.size(); ++index) {
    diff |= static_cast<unsigned char>(left[index]) ^
            static_cast<unsigned char>(right[index]);
  }
  return diff == 0;
}

}  // namespace apparch::foundation
