#include "foundation/system/process.hpp"

#include <cstring>
#include <string>
#include <system_error>
#include <thread>

#include "foundation/system/error_text.hpp"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#elif defined(__APPLE__)
#include <mach-o/dyld.h>
#include <unistd.h>
#elif defined(__linux__)
#include <limits.h>
#include <unistd.h>
#endif

namespace apparch::foundation {

std::optional<std::uint64_t> process_id() noexcept {
#if defined(_WIN32)
  return static_cast<std::uint64_t>(::GetCurrentProcessId());
#elif defined(__linux__) || defined(__APPLE__)
  return static_cast<std::uint64_t>(::getpid());
#else
  return std::nullopt;
#endif
}

Result<std::filesystem::path> executable_path() {
#if defined(_WIN32)
  // The buffer grows until GetModuleFileNameW reports a non-truncated result.
  std::wstring buffer(MAX_PATH, L'\0');
  for (;;) {
    const DWORD length =
        ::GetModuleFileNameW(nullptr, buffer.data(),
                             static_cast<DWORD>(buffer.size()));
    if (length == 0U) {
      return Result<std::filesystem::path>(platform_error(
          ErrorCode::kIo, std::string(__func__) + ": GetModuleFileNameW failed",
          last_system_error()));
    }
    if (static_cast<std::size_t>(length) < buffer.size()) {
      buffer.resize(static_cast<std::size_t>(length));
      return Result<std::filesystem::path>(std::filesystem::path(buffer));
    }
    buffer.resize(buffer.size() * 2U);
  }
#elif defined(__linux__)
  std::string buffer(PATH_MAX, '\0');
  for (;;) {
    const ssize_t length =
        ::readlink("/proc/self/exe", buffer.data(), buffer.size());
    if (length <= 0) {
      return Result<std::filesystem::path>(platform_error(
          ErrorCode::kIo, std::string(__func__) + ": readlink failed",
          last_system_error()));
    }
    if (static_cast<std::size_t>(length) < buffer.size()) {
      buffer.resize(static_cast<std::size_t>(length));
      return Result<std::filesystem::path>(std::filesystem::path(buffer));
    }
    buffer.resize(buffer.size() * 2U);
  }
#elif defined(__APPLE__)
  // _NSGetExecutablePath reports the required size when the buffer is too small.
  std::string buffer(1024, '\0');
  std::uint32_t size = static_cast<std::uint32_t>(buffer.size());
  while (::_NSGetExecutablePath(buffer.data(), &size) != 0) {
    buffer.resize(size, '\0');
  }
  buffer.resize(std::strlen(buffer.c_str()));
  // The value may be relative or contain symlinks; resolve it when possible.
  std::error_code ec;
  const std::filesystem::path resolved =
      std::filesystem::weakly_canonical(std::filesystem::path(buffer), ec);
  return Result<std::filesystem::path>(ec ? std::filesystem::path(buffer)
                                          : resolved);
#else
  return Result<std::filesystem::path>(
      Error{ErrorCode::kUnsupported,
            std::string(__func__) + ": no executable path source on this platform"});
#endif
}

Result<std::string> process_name() {
  const Result<std::filesystem::path> path = executable_path();
  if (!path) {
    return Result<std::string>(path.error());
  }
  return Result<std::string>(path.value().filename().string());
}

std::optional<unsigned> hardware_concurrency() noexcept {
  const unsigned count = std::thread::hardware_concurrency();
  return count == 0U ? std::nullopt : std::optional<unsigned>(count);
}

}  // namespace apparch::foundation
