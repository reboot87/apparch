#pragma once

#include <cstddef>
#include <cstdint>

namespace apparch::foundation {

// Non-owning view over a byte range. No STL container dependency.
class ByteSpan {
 public:
  ByteSpan() noexcept = default;
  ByteSpan(const std::uint8_t* data, std::size_t size) noexcept
      : data_(data), size_(size) {}

  const std::uint8_t* data() const noexcept { return data_; }
  std::size_t size() const noexcept { return size_; }
  bool empty() const noexcept { return size_ == 0U; }

 private:
  const std::uint8_t* data_ = nullptr;
  std::size_t size_ = 0U;
};

// Bounds-checked little-endian reader. Dump/network/media headers all use
// little-endian layouts, so callers never need local memcpy helpers again.
class BinaryReader {
 public:
  BinaryReader() noexcept = default;
  BinaryReader(const std::uint8_t* data, std::size_t size) noexcept
      : bytes_(data, size) {}
  explicit BinaryReader(ByteSpan bytes) noexcept : bytes_(bytes) {}

  std::size_t position() const noexcept { return cursor_; }
  std::size_t size() const noexcept { return bytes_.size(); }

  bool seek(std::size_t position) noexcept {
    if (position > bytes_.size()) {
      return false;
    }
    cursor_ = position;
    return true;
  }

  bool read_u8(std::uint8_t& value) noexcept {
    if (cursor_ >= bytes_.size()) {
      return false;
    }
    value = bytes_.data()[cursor_++];
    return true;
  }

  bool read_u16_le(std::uint16_t& value) noexcept {
    value = u16_le_at(cursor_);
    return cursor_ + 2U <= bytes_.size() ? (cursor_ += 2U, true) : false;
  }

  bool read_u32_le(std::uint32_t& value) noexcept {
    value = u32_le_at(cursor_);
    return cursor_ + 4U <= bytes_.size() ? (cursor_ += 4U, true) : false;
  }

  bool read_u64_le(std::uint64_t& value) noexcept {
    value = u64_le_at(cursor_);
    return cursor_ + 8U <= bytes_.size() ? (cursor_ += 8U, true) : false;
  }

  std::uint16_t u16_le_at(std::size_t offset) const noexcept {
    std::uint16_t value = 0U;
    if (offset + 2U <= bytes_.size()) {
      const std::uint8_t* p = bytes_.data() + offset;
      value = static_cast<std::uint16_t>(p[0]) |
              static_cast<std::uint16_t>(static_cast<std::uint16_t>(p[1]) << 8U);
    }
    return value;
  }

  std::uint32_t u32_le_at(std::size_t offset) const noexcept {
    std::uint32_t value = 0U;
    if (offset + 4U <= bytes_.size()) {
      const std::uint8_t* p = bytes_.data() + offset;
      for (std::size_t index = 0; index < 4U; ++index) {
        value |= static_cast<std::uint32_t>(p[index]) << (index * 8U);
      }
    }
    return value;
  }

  std::uint64_t u64_le_at(std::size_t offset) const noexcept {
    std::uint64_t value = 0U;
    if (offset + 8U <= bytes_.size()) {
      const std::uint8_t* p = bytes_.data() + offset;
      for (std::size_t index = 0; index < 8U; ++index) {
        value |= static_cast<std::uint64_t>(p[index]) << (index * 8U);
      }
    }
    return value;
  }

 private:
  ByteSpan bytes_;
  std::size_t cursor_ = 0U;
};

}  // namespace apparch::foundation
