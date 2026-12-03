#pragma once

#include <cstddef>
#include <cstdlib>
#include <string>

namespace apparch::foundation {

// Environment variables without the MSVC C4996 deprecation: /WX turns
// getenv's warning into an error, and _dupenv_s is the documented replacement
// on that compiler. Returns an empty string when the variable is unset.
inline std::string get_env(const char* name) {
#if defined(_MSC_VER)
  char* buffer = nullptr;
  std::size_t length = 0;
  if (_dupenv_s(&buffer, &length, name) != 0 || buffer == nullptr) {
    return {};
  }
  std::string value(buffer);
  std::free(buffer);
  return value;
#else
  const char* value = std::getenv(name);
  return value != nullptr ? std::string(value) : std::string();
#endif
}

}  // namespace apparch::foundation
