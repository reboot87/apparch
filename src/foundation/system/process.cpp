#include "foundation/system/process.hpp"

#include <thread>

#if defined(_WIN32)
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

std::string process_name() {
#if defined(_WIN32)
  char path[MAX_PATH] = {};
  const DWORD length = ::GetModuleFileNameA(nullptr, path, MAX_PATH);
  if (length == 0U || length >= MAX_PATH) {
    return {};
  }
  const std::string full(path, length);
  const auto slash = full.find_last_of("\\/");
  return slash == std::string::npos ? full : full.substr(slash + 1U);
#elif defined(__linux__)
  char path[PATH_MAX] = {};
  const ssize_t length = ::readlink("/proc/self/exe", path, sizeof(path) - 1U);
  if (length <= 0) {
    return {};
  }
  const std::string full(path, static_cast<std::size_t>(length));
  const auto slash = full.find_last_of('/');
  return slash == std::string::npos ? full : full.substr(slash + 1U);
#else
  return {};
#endif
}

unsigned hardware_concurrency() noexcept {
  const unsigned count = std::thread::hardware_concurrency();
  return count;
}

}  // namespace apparch::foundation
