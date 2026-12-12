#include "foundation/system/mmap.hpp"

#include <system_error>

#include "foundation/system/error_text.hpp"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace apparch::foundation {

MappedFile::~MappedFile() { reset(); }

MappedFile::MappedFile(MappedFile&& other) noexcept
    : mapping_(other.mapping_),
      handle_(other.handle_),
      data_(other.data_),
      size_(other.size_) {
  other.mapping_ = nullptr;
  other.handle_ = nullptr;
  other.data_ = nullptr;
  other.size_ = 0;
}

MappedFile& MappedFile::operator=(MappedFile&& other) noexcept {
  if (this != &other) {
    reset();
    mapping_ = other.mapping_;
    handle_ = other.handle_;
    data_ = other.data_;
    size_ = other.size_;
    other.mapping_ = nullptr;
    other.handle_ = nullptr;
    other.data_ = nullptr;
    other.size_ = 0;
  }
  return *this;
}

void MappedFile::reset() noexcept {
#if defined(_WIN32)
  if (data_ != nullptr) {
    ::UnmapViewOfFile(data_);
  }
  if (mapping_ != nullptr) {
    ::CloseHandle(static_cast<HANDLE>(mapping_));
  }
  if (handle_ != nullptr) {
    ::CloseHandle(static_cast<HANDLE>(handle_));
  }
#else
  if (data_ != nullptr) {
    ::munmap(const_cast<std::uint8_t*>(data_), size_);
  }
#endif
  mapping_ = nullptr;
  handle_ = nullptr;
  data_ = nullptr;
  size_ = 0;
}

Result<MappedFile> MappedFile::open(const std::filesystem::path& path) {
  if (path.empty()) {
    return Result<MappedFile>(Error{ErrorCode::kInvalidArgument,
                                    std::string(__func__) +
                                        ": path is empty"});
  }

#if defined(_WIN32)
  const std::wstring native = path.native();
  const HANDLE file =
      ::CreateFileW(native.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                    OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (file == INVALID_HANDLE_VALUE) {
    const DWORD error = ::GetLastError();
    const std::error_code native_error(static_cast<int>(error),
                                       std::system_category());
    // Absent is not a failure: the caller may create the file.
    if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) {
      return Result<MappedFile>(Error{ErrorCode::kNotFound,
                                      std::string(__func__) + ": '" +
                                          path.u8string() + "' does not exist"});
    }
    return Result<MappedFile>(platform_error(
        ErrorCode::kIo,
        std::string(__func__) + ": cannot open '" + path.u8string() + "'",
        native_error));
  }

  LARGE_INTEGER file_size{};
  if (::GetFileSizeEx(file, &file_size) == FALSE) {
    const DWORD error = ::GetLastError();
    ::CloseHandle(file);
    return Result<MappedFile>(platform_error(
        ErrorCode::kIo,
        std::string(__func__) + ": cannot size '" + path.u8string() + "'",
        std::error_code(static_cast<int>(error), std::system_category())));
  }
  if (file_size.QuadPart == 0) {
    ::CloseHandle(file);
    return MappedFile{};  // empty file: valid, nothing to map
  }

  const HANDLE mapping =
      ::CreateFileMappingW(file, nullptr, PAGE_READONLY, 0, 0, nullptr);
  if (mapping == nullptr) {
    const DWORD error = ::GetLastError();
    ::CloseHandle(file);
    return Result<MappedFile>(platform_error(
        ErrorCode::kIo,
        std::string(__func__) + ": cannot map '" + path.u8string() + "'",
        std::error_code(static_cast<int>(error), std::system_category())));
  }

  void* view = ::MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0);
  if (view == nullptr) {
    const DWORD error = ::GetLastError();
    ::CloseHandle(mapping);
    ::CloseHandle(file);
    return Result<MappedFile>(platform_error(
        ErrorCode::kIo,
        std::string(__func__) + ": cannot view '" + path.u8string() + "'",
        std::error_code(static_cast<int>(error), std::system_category())));
  }

  MappedFile mapped;
  mapped.mapping_ = mapping;
  mapped.handle_ = file;
  mapped.data_ = static_cast<const std::uint8_t*>(view);
  mapped.size_ = static_cast<std::size_t>(file_size.QuadPart);
  return Result<MappedFile>(std::move(mapped));
#else
  const std::string native = path.native();
  const int descriptor = ::open(native.c_str(), O_RDONLY | O_CLOEXEC);
  if (descriptor < 0) {
    const int error = errno;
    if (error == ENOENT) {
      return Result<MappedFile>(Error{ErrorCode::kNotFound,
                                      std::string(__func__) + ": '" +
                                          path.u8string() + "' does not exist"});
    }
    return Result<MappedFile>(platform_error(
        ErrorCode::kIo,
        std::string(__func__) + ": cannot open '" + path.u8string() + "'",
        std::error_code(error, std::system_category())));
  }

  struct stat info {};
  if (::fstat(descriptor, &info) != 0) {
    const int error = errno;
    ::close(descriptor);
    return Result<MappedFile>(platform_error(
        ErrorCode::kIo,
        std::string(__func__) + ": cannot size '" + path.u8string() + "'",
        std::error_code(error, std::system_category())));
  }
  if (info.st_size == 0) {
    ::close(descriptor);
    return MappedFile{};
  }

  void* view = ::mmap(nullptr, static_cast<std::size_t>(info.st_size),
                      PROT_READ, MAP_PRIVATE, descriptor, 0);
  const int map_error = errno;
  // The descriptor is no longer needed once the mapping exists.
  ::close(descriptor);
  if (view == MAP_FAILED) {
    return Result<MappedFile>(platform_error(
        ErrorCode::kIo,
        std::string(__func__) + ": cannot map '" + path.u8string() + "'",
        std::error_code(map_error, std::system_category())));
  }

  MappedFile mapped;
  mapped.data_ = static_cast<const std::uint8_t*>(view);
  mapped.size_ = static_cast<std::size_t>(info.st_size);
  return mapped;
#endif
}

}  // namespace apparch::foundation
