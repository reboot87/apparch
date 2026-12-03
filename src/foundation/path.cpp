#include "path.hpp"

#include "foundation/env.hpp"

namespace apparch::foundation {

std::filesystem::path data_dir(std::string_view app_name) {
  const std::string name(app_name);
#if defined(_WIN32)
  const std::string local = get_env("LOCALAPPDATA");
  if (!local.empty()) {
    return std::filesystem::path(local) / name;
  }
#else
  const std::string home = get_env("HOME");
  if (!home.empty()) {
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
