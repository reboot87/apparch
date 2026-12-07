#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string_view>

#include "foundation/core/result.hpp"

namespace apparch::foundation {

// Read-only memory mapping of a whole file. Useful for large files that are
// parsed rather than streamed: the OS pages data in on demand instead of the
// process copying the whole file into a string.
//
// The mapping stays valid until the object is destroyed or moved from. A file
// replaced on disk afterwards does not affect an existing mapping, which is
// exactly what a consistent read of a file being rewritten needs.
class MappedFile {
 public:
  MappedFile() noexcept = default;
  ~MappedFile();

  MappedFile(MappedFile&& other) noexcept;
  MappedFile& operator=(MappedFile&& other) noexcept;
  MappedFile(const MappedFile&) = delete;
  MappedFile& operator=(const MappedFile&) = delete;

  // Maps the file for reading. A missing file is kNotFound; a directory, an
  // empty path or an unreadable file is an Error carrying the platform code.
  // An empty file succeeds with size() == 0 and data() == nullptr.
  static Result<MappedFile> open(const std::filesystem::path& path);

  const std::uint8_t* data() const noexcept { return data_; }
  std::size_t size() const noexcept { return size_; }
  bool empty() const noexcept { return size_ == 0U; }

  std::string_view view() const noexcept {
    if (data_ == nullptr) return std::string_view();
    return std::string_view(reinterpret_cast<const char*>(data_), size_);
  }

  void reset() noexcept;

 private:
  void* mapping_ = nullptr;  // Windows: file mapping object; POSIX: unused
  void* handle_ = nullptr;   // Windows: file handle; POSIX: unused
  const std::uint8_t* data_ = nullptr;
  std::size_t size_ = 0;
};

}  // namespace apparch::foundation
