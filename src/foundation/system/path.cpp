#include "foundation/system/path.hpp"

#include <string>

#include "foundation/system/env.hpp"
#include "foundation/system/error_text.hpp"
#include "foundation/system/process.hpp"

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

Result<void> ensure_dir(const std::filesystem::path& path) {
  std::error_code ec;
  std::filesystem::create_directories(path, ec);
  if (ec) {
    return Result<void>(platform_error(
        ErrorCode::kIo,
        std::string(__func__) + ": cannot create '" + path.u8string() + "'", ec));
  }
  return Result<void>();
}

std::filesystem::path expand_home(const std::filesystem::path& path) {
  const std::string text = path.u8string();
  if (text.empty() || text[0] != '~') return path;
  const std::size_t slash = text.find_first_of("/\\");
  const std::optional<std::filesystem::path> home = home_dir();
  if (!home) return path;
  const std::string rest = slash == std::string::npos ? std::string()
                                                      : text.substr(slash + 1U);
  // Appending an empty component would leave a trailing separator behind.
  return rest.empty() ? home.value() : home.value() / rest;
}

Result<std::filesystem::path> absolute_lexical(
    const std::filesystem::path& path) {
  std::filesystem::path result = path;
  if (!path.is_absolute()) {
    std::error_code ec;
    const std::filesystem::path current = std::filesystem::current_path(ec);
    if (ec) {
      return Result<std::filesystem::path>(platform_error(
          ErrorCode::kIo, std::string(__func__) + ": cannot read current directory",
          ec));
    }
    result = current / path;
  }
  std::filesystem::path normalized;
  for (const auto& part : result) {
    if (part == ".") continue;
    if (part == "..") {
      if (!normalized.empty() && normalized.filename() != "..") {
        normalized = normalized.parent_path();
      } else {
        normalized /= part;
      }
    } else {
      normalized /= part;
    }
  }
  return Result<std::filesystem::path>(normalized);
}

Result<std::filesystem::path> executable_dir() {
  const Result<std::filesystem::path> path = executable_path();
  if (!path) {
    return path;
  }
  return Result<std::filesystem::path>(path.value().parent_path());
}

std::optional<std::filesystem::path> home_dir() {
#if defined(_WIN32)
  const std::string profile = get_env("USERPROFILE");
  return profile.empty() ? std::nullopt
                         : std::optional<std::filesystem::path>(profile);
#else
  const std::string home = get_env("HOME");
  return home.empty() ? std::nullopt
                      : std::optional<std::filesystem::path>(home);
#endif
}

}  // namespace apparch::foundation
