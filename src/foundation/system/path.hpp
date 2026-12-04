#pragma once

#include <filesystem>
#include <string_view>

namespace apparch::foundation {

std::filesystem::path data_dir(std::string_view app_name);
bool ensure_dir(const std::filesystem::path& path);

// Expands a leading "~" / "~user" using the home directory (HOME on POSIX,
// USERPROFILE on Windows). Unchanged when it does not start with '~'.
std::filesystem::path expand_home(const std::filesystem::path& path);

// Returns a normalized absolute path without requiring the path to exist.
std::filesystem::path absolute_lexical(const std::filesystem::path& path);

// Directory containing the running executable; empty when unknown. This is
// where plugins and resources shipped next to the binary live.
std::filesystem::path executable_dir();

}  // namespace apparch::foundation
