#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

#include "foundation/core/result.hpp"

namespace apparch::foundation {

// Reads a whole file as bytes. Failure (missing file, permission, I/O) is an
// Error; an empty successful result is a genuinely empty file.
Result<std::string> read_file(const std::filesystem::path& path);

// Writes content to a file, truncating it. Creates missing parent directories.
Result<void> write_file(const std::filesystem::path& target,
                        std::string_view content);

// Writes a temporary file then renames it into place, so readers never see a
// partially written file.
Result<void> atomic_write(const std::filesystem::path& target,
                          std::string_view content);

// Filesystem queries and copy/move. All fallible operations return Result so
// "absent" and "could not check" are never collapsed into one value.
Result<bool> file_exists(const std::filesystem::path& path);
Result<std::uintmax_t> file_size(const std::filesystem::path& path);
Result<void> copy_file(const std::filesystem::path& from,
                       const std::filesystem::path& to, bool overwrite = false);
Result<void> move_file(const std::filesystem::path& from,
                       const std::filesystem::path& to);

// Removes a file or an empty directory. Fails for a non-empty directory, so a
// single call can never take a whole tree with it by accident.
Result<void> remove_path(const std::filesystem::path& path);

// Removes a file or a directory with all of its contents. Deliberately a
// separate name from remove_path(): the consequence is different.
Result<void> remove_all(const std::filesystem::path& path);

// Copies a file or an entire directory tree. `to` is the destination path
// itself, not a parent directory. Existing destinations are kept unless
// `overwrite` is set.
Result<void> copy_path(const std::filesystem::path& from,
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

// Options for walk_directory().
struct WalkOptions {
  // Follow directory symlinks. Off by default: following them can loop forever
  // and escape the tree the caller asked for.
  bool follow_symlinks = false;
  // Include directory entries in the result. Files are always included.
  bool include_directories = true;
  // How many levels below the root to descend. 0 lists only the root's direct
  // children; the limit also stops symlink loops that slip past the flag.
  std::size_t max_depth = 64;
};

struct WalkResult {
  std::vector<DirEntry> entries;
  // Subdirectories that could not be read, one message each. The walk keeps
  // going so one permission problem does not hide the rest of the tree.
  std::vector<std::string> errors;
};

// Recursively lists `root`, depth-first and sorted by name at each level. The
// root itself is not included. A root that cannot be read is an Error; failures
// below it land in WalkResult::errors.
Result<WalkResult> walk_directory(const std::filesystem::path& root,
                                  const WalkOptions& options = {});

}  // namespace apparch::foundation
