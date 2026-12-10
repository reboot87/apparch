#include "foundation/system/random.hpp"

#include <cstdio>
#include <cstdint>
#include <string>
#include <vector>

#include "foundation/text/hex.hpp"

#if defined(_WIN32)
#include <windows.h>

extern "C" BOOLEAN WINAPI SystemFunction036(PVOID buffer, ULONG length);
#endif

namespace apparch::foundation {
namespace {

Result<std::vector<std::uint8_t>> fill_random(std::size_t size) {
  std::vector<std::uint8_t> bytes(size);
  if (size == 0U) return bytes;

#if defined(_WIN32)
  // RtlGenRandom is exported by advapi32 on every supported Windows version.
  if (SystemFunction036(bytes.data(), static_cast<ULONG>(bytes.size())) ==
      FALSE) {
    return Error(ErrorCode::kIo, "secure_random_bytes: RtlGenRandom failed");
  }
  return bytes;
#else
  std::FILE* file = std::fopen("/dev/urandom", "rb");
  if (file == nullptr) {
    return Error(ErrorCode::kIo, "secure_random_bytes: cannot open /dev/urandom");
  }
  std::size_t filled = 0;
  while (filled < bytes.size()) {
    const std::size_t got =
        std::fread(bytes.data() + filled, 1U, bytes.size() - filled, file);
    if (got == 0U) {
      std::fclose(file);
      return Error(ErrorCode::kIo, "secure_random_bytes: short read");
    }
    filled += got;
  }
  std::fclose(file);
  return bytes;
#endif
}

}  // namespace

Result<std::vector<std::uint8_t>> secure_random_bytes(std::size_t size) {
  return fill_random(size);
}

Result<std::string> secure_random_hex(std::size_t size) {
  auto bytes = secure_random_bytes(size);
  if (!bytes) return bytes.error();
  std::string text;
  text.reserve(bytes.value().size() * 2U);
  for (const std::uint8_t byte : bytes.value()) {
    text.push_back("0123456789abcdef"[(byte >> 4U) & 0x0FU]);
    text.push_back("0123456789abcdef"[byte & 0x0FU]);
  }
  return text;
}

}  // namespace apparch::foundation
