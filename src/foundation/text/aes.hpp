#pragma once

// Minimal AES-128 implementation kept in foundation so SRTP and other
// protocols never need a third-party crypto library. Only the encrypt
// direction is provided: SRTP needs AES in counter mode (encryption and key
// derivation), which never calls the inverse cipher.
//
// AES here is a building block, not a complete cipher mode wrapper. Callers
// get an encrypt_block() primitive and a big-endian counter helper; the SRTP
// layer decides how the IV is derived per packet.

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace apparch::foundation {

using Aes128Key = std::array<std::uint8_t, 16>;
using Aes128Block = std::array<std::uint8_t, 16>;

// AES-128 block cipher (FIPS 197). `encrypt` is safe to call concurrently on
// the same instance: the expanded round keys are immutable after construction.
class Aes128 final {
 public:
  explicit Aes128(const Aes128Key& key) noexcept;

  Aes128Block encrypt(const Aes128Block& block) const noexcept;

  const std::array<std::uint8_t, 176>& round_keys() const noexcept {
    return round_keys_;
  }

 private:
  std::array<std::uint8_t, 176> round_keys_{};
};

// Increments a 128-bit big-endian integer by one (counter mode).
void aes128_counter_increment(Aes128Block* counter) noexcept;

// AES-128 in counter mode, big-endian increment. XORs the generated keystream
// into `data` in place and advances `counter` by ceil(size/16) blocks. This is
// the CTR variant used by SRTP: E(k, IV) || E(k, IV+1) || ...
void aes128_ctr_apply(const Aes128& cipher, Aes128Block* counter, char* data,
                      std::size_t size) noexcept;

// Convenience: returns `size` keystream bytes for the given key and IV,
// starting at `counter` and advancing it. Used by the SRTP key derivation PRF.
std::string aes128_ctr_keystream(const Aes128& cipher, Aes128Block* counter,
                                 std::size_t size);

}  // namespace apparch::foundation
