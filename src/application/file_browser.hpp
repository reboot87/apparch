#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

#include "foundation/core/result.hpp"
#include "foundation/diagnostics/log.hpp"

namespace apparch::application {

enum class SortKey { kName, kSize, kModified };

// One row of the listing. `name` is UTF-8 for logs and sorting; views that need
// wide text (Win32) take it from `path.filename()` so non-ASCII names survive.
struct FileEntry {
  std::filesystem::path path;
  std::string name;
  bool is_directory = false;
  std::uintmax_t size = 0;
  std::string size_text;
  std::string modified_text;
};

// Directory browsing state, independent of any GUI toolkit: navigate, go up,
// refresh and sort all live here so the Win32 view is only a renderer.
class FileBrowser {
 public:
  FileBrowser(foundation::LoggerPtr logger, std::filesystem::path start);

  // Lists `directory` and makes it current. The previous location is kept when
  // listing fails, so a failed navigation never leaves the browser empty.
  foundation::Result<void> navigate(const std::filesystem::path& directory);

  // Re-lists the current directory.
  foundation::Result<void> refresh();

  // Moves to the parent directory. False when already at a root.
  bool go_up();

  // Write operations. `name` comes from the view as UTF-8 and is validated here
  // (no separators, no "." / ".."), so a bad name can never escape `current_`.
  // Paths are taken rather than FileEntry because a clipboard holds a path, not
  // a row from the current listing. Every operation refreshes on success and
  // sets last_error() on failure.
  foundation::Result<void> create_folder(std::string_view name);
  // Creates an empty file in the current directory. Uses the same name
  // validation as create_folder() so a name cannot escape current_.
  foundation::Result<void> create_file(std::string_view name);
  foundation::Result<void> rename_entry(const std::filesystem::path& source,
                                        std::string_view new_name);
  foundation::Result<void> remove_entry(const std::filesystem::path& target);
  foundation::Result<void> copy_into(const std::filesystem::path& source,
                                     const std::filesystem::path& target_directory);
  // Moves a file or directory into another folder. `source` is a full path so
  // it survives a refresh; a same-name target is a conflict, never an overwrite.
  foundation::Result<void> move_into(const std::filesystem::path& source,
                                     const std::filesystem::path& target_directory);
  // Removes an empty directory only. Kept separate from remove_entry() because
  // the consequence of a wrong target is very different.
  foundation::Result<void> remove_empty_directory(
      const std::filesystem::path& target);

  // Case-insensitive substring filter applied to entry names. Empty clears it.
  // Filtering does not touch the filesystem; it only narrows `entries()`.
  void set_filter(std::string_view text);
  const std::string& filter() const noexcept { return filter_; }

  // Directories always sort before files; `key` orders within each group and
  // `ascending` only flips that secondary order.
  void sort_by(SortKey key, bool ascending);
  SortKey sort_key() const noexcept { return sort_key_; }
  bool ascending() const noexcept { return ascending_; }

  const std::filesystem::path& current() const noexcept { return current_; }
  const std::vector<FileEntry>& entries() const noexcept { return entries_; }
  const std::string& last_error() const noexcept { return last_error_; }

  std::size_t directory_count() const noexcept;
  std::size_t file_count() const noexcept;

  // "12 项 · 3 个目录 · 9 个文件"
  std::string status_text() const;

 private:
  void apply_sort();
  void apply_filter();
  foundation::Result<void> load(const std::filesystem::path& directory);

  foundation::LoggerPtr logger_;
  std::filesystem::path current_;
  std::vector<FileEntry> entries_;
  std::string filter_;
  SortKey sort_key_ = SortKey::kName;
  bool ascending_ = true;
  std::string last_error_;
};

}  // namespace apparch::application
