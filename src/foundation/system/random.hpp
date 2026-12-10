#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "foundation/core/result.hpp"

namespace apparch::foundation {

// Cryptographically secure random bytes. Uses RtlGenRandom on Windows and
// /dev/urandom on POSIX; no user-space PRNG state is kept between calls.
Result<std::vector<std::uint8_t>> secure_random_bytes(std::size_t size);

// Lower-case hex of `size` random bytes, handy for protocol challenges.
Result<std::string> secure_random_hex(std::size_t size);

}  // namespace apparch::foundation
