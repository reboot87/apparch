#pragma once

#include <filesystem>
#include <optional>
#include <string_view>

#include "foundation/core/result.hpp"

namespace apparch::foundation {

std::filesystem::path data_dir(std::string_view app_name);
Result<void> ensure_dir(const std::filesystem::path& path);

// Expands a leading "~" (or "~/..." / "~\\...") using the home directory
// (HOME on POSIX, USERPROFILE on Windows). Unchanged when it does not start
// with '~'. Named users ("~other") are not resolved.
std::filesystem::path expand_home(const std::filesystem::path& path);

// Returns a normalized absolute path without requiring the path to exist.
Result<std::filesystem::path> absolute_lexical(
    const std::filesystem::path& path);

// Directory containing the running executable. This is where plugins and
// resources shipped next to the binary live.
Result<std::filesystem::path> executable_dir();

// User's home directory (HOME on POSIX, USERPROFILE on Windows); nullopt when
// neither is set. An unset environment variable is an absence, not an error.
std::optional<std::filesystem::path> home_dir();

}  // namespace apparch::foundation
