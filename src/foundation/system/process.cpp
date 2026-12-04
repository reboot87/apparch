#include "foundation/system/process.hpp"

#include <thread>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#elif defined(__linux__)
#include <unistd.h>
#include <limits.h>
#endif

namespace apparch::foundation {

std::uint64_t process_id() noexcept {
#if defined(_WIN32)
  return static_cast<std::uint64_t>(::GetCurrentProcessId());
#elif defined(__linux__) || defined(__APPLE__)
  return static_cast<std::uint64_t>(::getpid());
#else
  return 0U;
#endif
}

std::filesystem::path executable_path() {
#if defined(_WIN32)
  // The buffer grows until GetModuleFileNameW reports a non-truncated result.
  std::wstring buffer(MAX_PATH, L'\0');
  for (;;) {
    const DWORD length =
        ::GetModuleFileNameW(nullptr, buffer.data(),
                             static_cast<DWORD>(buffer.size()));
    if (length == 0U) {
      return {};
    }
    if (static_cast<std::size_t>(length) < buffer.size()) {
      buffer.resize(static_cast<std::size_t>(length));
      return std::filesystem::path(buffer);
    }
    buffer.resize(buffer.size() * 2U);
  }
#elif defined(__linux__)
  std::string buffer(PATH_MAX, '\0');
  for (;;) {
    const ssize_t length =
        ::readlink("/proc/self/exe", buffer.data(), buffer.size());
    if (length <= 0) {
      return {};
    }
    if (static_cast<std::size_t>(length) < buffer.size()) {
      buffer.resize(static_cast<std::size_t>(length));
      return std::filesystem::path(buffer);
    }
    buffer.resize(buffer.size() * 2U);
  }
#else
  return {};
#endif
}

std::string process_name() {
  const std::filesystem::path path = executable_path();
  return path.empty() ? std::string() : path.filename().string();
}

unsigned hardware_concurrency() noexcept {
  const unsigned count = std::thread::hardware_concurrency();
  return count;
}

}  // namespace apparch::foundation
