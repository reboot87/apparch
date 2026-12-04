#pragma once

#include <cstdint>
#include <filesystem>
#include <string_view>

namespace apparch::foundation {

// Reads a whole file as bytes. Returns an empty string both for an empty file
// and for a missing/unreadable file; use read_file(path, &ok) to distinguish.
std::string read_file(const std::filesystem::path& path);
std::string read_file(const std::filesystem::path& path, bool& ok);

// Writes content to a file, truncating it. Returns false on any I/O error.
bool write_file(const std::filesystem::path& target, std::string_view content);

// Writes a temporary file then renames it into place, so readers never see a
// partially written file. Returns false on any filesystem error.
bool atomic_write(const std::filesystem::path& target, std::string_view content);

// Filesystem queries and copy/move. All return false / 0 on error.
bool file_exists(const std::filesystem::path& path) noexcept;
std::uintmax_t file_size(const std::filesystem::path& path) noexcept;
bool copy_file(const std::filesystem::path& from,
               const std::filesystem::path& to, bool overwrite = false);
bool move_file(const std::filesystem::path& from,
               const std::filesystem::path& to);

}  // namespace apparch::foundation
