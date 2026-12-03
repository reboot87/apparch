#pragma once

// A deliberately small subset of the minidump format, written by the Linux
// crash handler and read by the Linux analyzer. Layouts and stream numbers
// match the Microsoft format so Windows tools still recognise the file, but
// the thread context is our own compact record (CONTEXT on x64 is 1232 bytes
// and mostly irrelevant for symbolication).

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace apparch::platform::detail {

constexpr std::uint32_t kDumpSignature = 0x504D444DU;  // 'PMDM'
constexpr std::uint32_t kDumpVersion = 0xA793U;
constexpr std::uint32_t kDirectoryRva = 32U;

constexpr std::uint32_t kStreamThreadList = 3U;
constexpr std::uint32_t kStreamModuleList = 4U;
constexpr std::uint32_t kStreamSystemInfo = 7U;
constexpr std::uint32_t kStreamException = 6U;
constexpr std::uint32_t kStreamMemory64List = 9U;

constexpr std::uint32_t kProcessorArchitectureAmd64 = 9U;
constexpr std::uint32_t kProcessorArchitectureArm64 = 12U;

constexpr std::uint32_t kSoftDumpCode = 0xE0000001U;
constexpr std::uint32_t kAccessViolationCode = 0xC0000005U;

constexpr std::size_t kModuleCountMax = 256;
constexpr std::size_t kContextSize = 128;       // 16 x u64
constexpr std::size_t kStackBytesMax = 2 * 1024;
constexpr std::size_t kDumpBufferSize = 2 * 1024 * 1024;

// GCC 12+ can report a false -Wstringop-overflow when this fixed-size writer
// is inlined into the signal handler and the compiler loses track of the
// bounds check. Keeping the writer out of line also keeps the signal handler
// small; clang and MSVC do not need this hint.
#if defined(__GNUC__) && !defined(__clang__)
#define APPARCH_MINIDUMP_NOINLINE __attribute__((noinline, noclone))
#else
#define APPARCH_MINIDUMP_NOINLINE
#endif

// Compact register record. Offsets are part of the on-disk format.
enum ContextOffset : std::size_t {
  kCtxRip = 0,
  kCtxRsp = 8,
  kCtxRbp = 16,
  kCtxFlags = 24,
  kCtxRax = 32,
  kCtxRbx = 40,
  kCtxRcx = 48,
  kCtxRdx = 56,
  kCtxRsi = 64,
  kCtxRdi = 72,
  kCtxR8 = 80,
  kCtxR9 = 88,
  kCtxR10 = 96,
  kCtxR11 = 104,
  kCtxR12 = 112,
  kCtxR13 = 120,
};

struct MappedModule {
  std::uint64_t base = 0;
  std::uint64_t size = 0;
  std::string path;
};

// Fixed-size writer: no allocation, so it is safe to use from a signal
// handler. Overflow is recorded and makes the dump invalid.
class DumpBuffer {
 public:
  explicit DumpBuffer(std::uint8_t* data, std::size_t capacity)
      : data_(data), capacity_(capacity) {}

  std::size_t position() const { return position_; }
  bool ok() const { return ok_; }

  void skip(std::size_t count) {
    if (position_ > capacity_ || count > capacity_ - position_) {
      ok_ = false;
      return;
    }
    position_ += count;
  }

  void seek(std::size_t position) {
    if (position > capacity_) {
      ok_ = false;
      return;
    }
    position_ = position;
  }

  void u32(std::uint32_t value) {
    raw(&value, sizeof(value));
  }

  void u64(std::uint64_t value) {
    raw(&value, sizeof(value));
  }

  void bytes(const void* source, std::size_t count) { raw(source, count); }

  void zeros(std::size_t count) {
    if (position_ > capacity_ || count > capacity_ - position_) {
      ok_ = false;
      return;
    }
    std::memset(data_ + position_, 0, count);
    position_ += count;
  }

  void u32_at(std::size_t position, std::uint32_t value) {
    if (position > capacity_ || sizeof(value) > capacity_ - position) {
      ok_ = false;
      return;
    }
    const std::uint8_t* input = reinterpret_cast<const std::uint8_t*>(&value);
    for (std::size_t index = 0; index < sizeof(value); ++index) {
      data_[position + index] = input[index];
    }
  }

  void u64_at(std::size_t position, std::uint64_t value) {
    if (position > capacity_ || sizeof(value) > capacity_ - position) {
      ok_ = false;
      return;
    }
    const std::uint8_t* input = reinterpret_cast<const std::uint8_t*>(&value);
    for (std::size_t index = 0; index < sizeof(value); ++index) {
      data_[position + index] = input[index];
    }
  }

 private:
  void raw(const void* source, std::size_t count) APPARCH_MINIDUMP_NOINLINE {
    if (position_ > capacity_ || count > capacity_ - position_) {
      ok_ = false;
      return;
    }
    // Byte loop instead of memcpy: some GCC versions report a false
    // -Wstringop-overflow for this variable-size write when it is inlined.
    const std::uint8_t* input = static_cast<const std::uint8_t*>(source);
    for (std::size_t index = 0; index < count; ++index) {
      data_[position_ + index] = input[index];
    }
    position_ += count;
  }

  std::uint8_t* data_;
  std::size_t capacity_;
  std::size_t position_ = 0;
  bool ok_ = true;
};

// MINIDUMP_STRING: u32 byte length (without terminator) + UTF-16 code units.
inline std::vector<std::uint8_t> dump_string(const std::string& utf8) {
  std::vector<std::uint8_t> out;
  const std::uint32_t byte_length =
      static_cast<std::uint32_t>(utf8.size()) * 2;
  const std::uint8_t* p = reinterpret_cast<const std::uint8_t*>(&byte_length);
  out.insert(out.end(), p, p + 4);
  for (unsigned char ch : utf8) {
    const std::uint16_t code = ch;
    const std::uint8_t* q = reinterpret_cast<const std::uint8_t*>(&code);
    out.insert(out.end(), q, q + 2);
  }
  return out;
}

inline std::string dump_string_to_utf8(const std::uint8_t* data,
                                       std::uint32_t byte_length) {
  std::string out;
  for (std::uint32_t index = 0; index + 1 < byte_length; index += 2) {
    std::uint16_t code = 0;
    std::memcpy(&code, data + index, 2);
    out.push_back(static_cast<char>(code & 0x7FU));
  }
  return out;
}

}  // namespace apparch::platform::detail

#undef APPARCH_MINIDUMP_NOINLINE
