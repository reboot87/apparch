#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

#include "foundation/core/result.hpp"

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

// Removes a file or an empty directory. Fails for a non-empty directory, so a
// single call can never take a whole tree with it by accident.
bool remove_path(const std::filesystem::path& path);

// Removes a file or a directory with all of its contents. Deliberately a
// separate name from remove_path(): the consequence is different.
bool remove_all(const std::filesystem::path& path);

// Copies a file or an entire directory tree. `to` is the destination path
// itself, not a parent directory. Existing destinations are kept unless
// `overwrite` is set.
bool copy_path(const std::filesystem::path& from,
               const std::filesystem::path& to, bool overwrite = false);

// One entry returned by list_directory(). `size` is 0 for directories, and
// `modified` is left at its epoch value when the timestamp cannot be read.
struct DirEntry {
  std::filesystem::path path;
  std::string name;
  bool is_directory = false;
  std::uintmax_t size = 0;
  std::filesystem::file_time_type modified{};
};

// Lists one directory (non-recursive), sorted by name. Entries that cannot be
// inspected are skipped rather than failing the whole listing, so a single
// permission problem does not hide the rest of the folder.
Result<std::vector<DirEntry>> list_directory(
    const std::filesystem::path& directory);

}  // namespace apparch::foundation
