#include "path.hpp"

#include <cstdlib>

namespace apparch::foundation {

std::filesystem::path data_dir(std::string_view app_name) {
  const std::string name(app_name);
#if defined(_WIN32)
  if (const char* local = std::getenv("LOCALAPPDATA")) {
    return std::filesystem::path(local) / name;
  }
#else
  if (const char* home = std::getenv("HOME")) {
    return std::filesystem::path(home) / ("." + name);
  }
#endif
  return std::filesystem::path(".") / name;
}

bool ensure_dir(const std::filesystem::path& path) {
  std::error_code ec;
  std::filesystem::create_directories(path, ec);
  return !ec;
}

}  // namespace apparch::foundation
