#include "application/file_browser.hpp"

#include <algorithm>
#include <optional>
#include <utility>

#include "foundation/diagnostics/log_format.hpp"
#include "foundation/system/file.hpp"
#include "foundation/system/path.hpp"
#include "foundation/system/time.hpp"
#include "foundation/text/humanize.hpp"
#include "foundation/text/string.hpp"

namespace apparch::application {
namespace {

bool valid_entry_name(std::string_view name) {
  if (name.empty() || name == "." || name == "..") {
    return false;
  }
  return name.find_first_of("/\\") == std::string_view::npos;
}

foundation::Result<void> failure(foundation::ErrorCode code, std::string message) {
  return foundation::Result<void>(
      foundation::Error{code, std::move(message)});
}

// Preserve the lower layer's code and text while adding this function to the
// trace, so the final message still identifies both failure sites.
foundation::Error with_context(const char* function, foundation::Error error) {
  error.message = std::string(function) + ": " + std::move(error.message);
  return error;
}

}  // namespace

FileBrowser::FileBrowser(foundation::LoggerPtr logger, std::filesystem::path start)
    : logger_(std::move(logger)) {
  if (start.empty()) {
    const std::optional<std::filesystem::path> home = foundation::home_dir();
    if (home) {
      start = home.value();
    }
  }
  if (start.empty()) {
    start = std::filesystem::path(".");
  }
  const foundation::Result<std::filesystem::path> absolute =
      foundation::absolute_lexical(start);
  current_ = absolute ? absolute.value() : start;

  const foundation::Result<void> loaded = load(current_);
  if (!loaded) {
    last_error_ = loaded.error().message;
  }
}

foundation::Result<void> FileBrowser::load(
    const std::filesystem::path& directory) {
  auto listed = foundation::list_directory(directory);
  if (!listed) {
    return foundation::Result<void>(listed.error());
  }

  std::vector<FileEntry> entries;
  entries.reserve(listed.value().size());
  for (const foundation::DirEntry& item : listed.value()) {
    FileEntry entry;
    entry.path = item.path;
    entry.name = item.name;
    entry.is_directory = item.is_directory;
    entry.size = item.size;
    entry.size_text =
        item.is_directory ? std::string() : foundation::format_size(item.size);
    const std::optional<std::string> modified =
        foundation::format_local_time(item.modified);
    entry.modified_text = modified ? modified.value() : std::string();
    entries.push_back(std::move(entry));
  }

  entries_ = std::move(entries);
  current_ = directory;
  last_error_.clear();
  apply_sort();
  apply_filter();
  return foundation::Result<void>();
}

void FileBrowser::apply_filter() {
  if (filter_.empty()) {
    return;
  }
  const std::string needle = foundation::to_lower(filter_);
  entries_.erase(
      std::remove_if(entries_.begin(), entries_.end(),
                     [&needle](const FileEntry& entry) {
                       return !foundation::contains(
                           foundation::to_lower(entry.name), needle);
                     }),
      entries_.end());
}

void FileBrowser::set_filter(std::string_view text) {
  filter_ = std::string(text);
  // Re-list so narrowing and widening the filter always start from the full
  // directory rather than from an already-filtered vector.
  const foundation::Result<void> reloaded = load(current_);
  if (!reloaded) {
    last_error_ = reloaded.error().message;
  }
}

foundation::Result<void> FileBrowser::navigate(
    const std::filesystem::path& directory) {
  const foundation::Result<std::filesystem::path> absolute =
      foundation::absolute_lexical(directory);
  if (!absolute) {
    last_error_ = absolute.error().message;
    return foundation::Result<void>(with_context(__func__, absolute.error()));
  }
  const std::filesystem::path target = absolute.value();
  const foundation::Result<void> loaded = load(target);
  if (!loaded) {
    last_error_ = loaded.error().message;
    if (logger_) {
      logger_->warn(APPARCH_HERE, "cannot open {}: {}", target.u8string().c_str(),
                    last_error_.c_str());
    }
  }
  return loaded;
}

foundation::Result<void> FileBrowser::refresh() {
  const foundation::Result<void> reloaded = load(current_);
  if (!reloaded) {
    last_error_ = reloaded.error().message;
    if (logger_) {
      logger_->warn(APPARCH_HERE, "cannot refresh {}: {}",
                    current_.u8string().c_str(), last_error_.c_str());
    }
  }
  return reloaded;
}

bool FileBrowser::go_up() {
  const std::filesystem::path parent = current_.parent_path();
  if (parent.empty() || parent == current_) {
    return false;
  }
  return static_cast<bool>(navigate(parent));
}

void FileBrowser::sort_by(SortKey key, bool ascending) {
  sort_key_ = key;
  ascending_ = ascending;
  apply_sort();
}

void FileBrowser::apply_sort() {
  const SortKey key = sort_key_;
  const bool ascending = ascending_;
  std::stable_sort(
      entries_.begin(), entries_.end(),
      [key, ascending](const FileEntry& left, const FileEntry& right) {
        // Directories always lead, whichever direction the sort runs in.
        if (left.is_directory != right.is_directory) {
          return left.is_directory;
        }
        const auto less = [key](const FileEntry& first, const FileEntry& second) {
          switch (key) {
            case SortKey::kSize:
              if (first.size != second.size) {
                return first.size < second.size;
              }
              break;
            case SortKey::kModified:
              if (first.modified_text != second.modified_text) {
                return first.modified_text < second.modified_text;
              }
              break;
            case SortKey::kName:
              break;
          }
          return foundation::to_lower(first.name) <
                 foundation::to_lower(second.name);
        };
        return ascending ? less(left, right) : less(right, left);
      });
}

std::size_t FileBrowser::directory_count() const noexcept {
  return static_cast<std::size_t>(std::count_if(
      entries_.begin(), entries_.end(),
      [](const FileEntry& entry) { return entry.is_directory; }));
}

std::size_t FileBrowser::file_count() const noexcept {
  return entries_.size() - directory_count();
}

std::string FileBrowser::status_text() const {
  return std::to_string(entries_.size()) + " 项 · " +
         std::to_string(directory_count()) + " 个目录 · " +
         std::to_string(file_count()) + " 个文件";
}

foundation::Result<void> FileBrowser::create_folder(std::string_view name) {
  if (!valid_entry_name(name)) {
    return failure(foundation::ErrorCode::kInvalidArgument,
                   std::string(__func__) + ": " + "名字不能为空，也不能包含路径分隔符");
  }
  // u8path: the name arrives as UTF-8, which is not the native narrow encoding
  // on Windows; constructing a path directly would mangle non-ASCII names.
  const std::filesystem::path target =
      current_ / std::filesystem::u8path(std::string(name));
  const foundation::Result<bool> exists = foundation::file_exists(target);
  if (!exists) {
    return foundation::Result<void>(with_context(__func__, exists.error()));
  }
  if (exists.value()) {
    return failure(foundation::ErrorCode::kAlreadyExists, std::string(__func__) + ": " + "同名项已存在");
  }
  const foundation::Result<void> created = foundation::ensure_dir(target);
  if (!created) {
    return foundation::Result<void>(with_context(__func__, created.error()));
  }
  if (logger_) {
    logger_->info(APPARCH_HERE, "created {}", target.u8string().c_str());
  }
  return refresh();
}

foundation::Result<void> FileBrowser::create_file(std::string_view name) {
  if (!valid_entry_name(name)) {
    return failure(foundation::ErrorCode::kInvalidArgument,
                   std::string(__func__) + ": " + "名字不能为空，也不能包含路径分隔符");
  }
  const std::filesystem::path target =
      current_ / std::filesystem::u8path(std::string(name));
  const foundation::Result<bool> exists = foundation::file_exists(target);
  if (!exists) {
    return foundation::Result<void>(with_context(__func__, exists.error()));
  }
  if (exists.value()) {
    return failure(foundation::ErrorCode::kAlreadyExists, std::string(__func__) + ": " + "同名项已存在");
  }
  const foundation::Result<void> created = foundation::write_file(target, "");
  if (!created) {
    return foundation::Result<void>(with_context(__func__, created.error()));
  }
  if (logger_) {
    logger_->info(APPARCH_HERE, "created {}", target.u8string().c_str());
  }
  return refresh();
}

foundation::Result<void> FileBrowser::rename_entry(
    const std::filesystem::path& source, std::string_view new_name) {
  if (!valid_entry_name(new_name)) {
    return failure(foundation::ErrorCode::kInvalidArgument,
                   std::string(__func__) + ": " + "名字不能为空，也不能包含路径分隔符");
  }
  const std::filesystem::path target =
      current_ / std::filesystem::u8path(std::string(new_name));
  if (target == source) {
    return foundation::Result<void>();  // nothing to do
  }
  const foundation::Result<bool> exists = foundation::file_exists(target);
  if (!exists) {
    return foundation::Result<void>(with_context(__func__, exists.error()));
  }
  if (exists.value()) {
    return failure(foundation::ErrorCode::kAlreadyExists, std::string(__func__) + ": " + "同名项已存在");
  }
  const foundation::Result<void> renamed = foundation::move_file(source, target);
  if (!renamed) {
    return foundation::Result<void>(with_context(__func__, renamed.error()));
  }
  if (logger_) {
    logger_->info(APPARCH_HERE, "renamed {} -> {}", source.u8string().c_str(),
                  target.u8string().c_str());
  }
  return refresh();
}

foundation::Result<void> FileBrowser::remove_entry(
    const std::filesystem::path& target) {
  const foundation::Result<void> removed = foundation::remove_all(target);
  if (!removed) {
    return foundation::Result<void>(with_context(__func__, removed.error()));
  }
  if (logger_) {
    logger_->info(APPARCH_HERE, "removed {}", target.u8string().c_str());
  }
  return refresh();
}

foundation::Result<void> FileBrowser::copy_into(
    const std::filesystem::path& source,
    const std::filesystem::path& target_directory) {
  const std::filesystem::path target = target_directory / source.filename();
  const foundation::Result<bool> exists = foundation::file_exists(target);
  if (!exists) {
    return foundation::Result<void>(with_context(__func__, exists.error()));
  }
  if (exists.value()) {
    return failure(foundation::ErrorCode::kAlreadyExists, std::string(__func__) + ": " + "目标位置已有同名项");
  }
  const foundation::Result<void> copied = foundation::copy_path(source, target);
  if (!copied) {
    return foundation::Result<void>(with_context(__func__, copied.error()));
  }
  if (logger_) {
    logger_->info(APPARCH_HERE, "copied {} -> {}", source.u8string().c_str(),
                  target.u8string().c_str());
  }
  // Copying into the folder being shown must be visible immediately; copying
  // somewhere else leaves the current listing untouched.
  return target_directory == current_ ? refresh() : foundation::Result<void>();
}

foundation::Result<void> FileBrowser::move_into(
    const std::filesystem::path& source,
    const std::filesystem::path& target_directory) {
  const foundation::Result<bool> source_exists = foundation::file_exists(source);
  if (!source_exists) {
    return foundation::Result<void>(with_context(__func__, source_exists.error()));
  }
  if (!source_exists.value()) {
    return failure(foundation::ErrorCode::kNotFound,
                   std::string(__func__) + ": 源项不存在");
  }
  const std::filesystem::path target = target_directory / source.filename();
  const foundation::Result<bool> target_exists = foundation::file_exists(target);
  if (!target_exists) {
    return foundation::Result<void>(with_context(__func__, target_exists.error()));
  }
  if (target_exists.value()) {
    return failure(foundation::ErrorCode::kAlreadyExists,
                   std::string(__func__) + ": 目标位置已有同名项");
  }
  const foundation::Result<void> moved = foundation::move_file(source, target);
  if (!moved) {
    return foundation::Result<void>(with_context(__func__, moved.error()));
  }
  if (logger_) {
    logger_->info(APPARCH_HERE, "moved {} -> {}", source.u8string().c_str(),
                  target.u8string().c_str());
  }
  return target_directory == current_ ? refresh() : foundation::Result<void>();
}

foundation::Result<void> FileBrowser::remove_empty_directory(
    const std::filesystem::path& target) {
  const foundation::Result<void> removed = foundation::remove_path(target);
  if (!removed) {
    return foundation::Result<void>(with_context(__func__, removed.error()));
  }
  if (logger_) {
    logger_->info(APPARCH_HERE, "removed empty directory {}",
                  target.u8string().c_str());
  }
  return refresh();
}

}  // namespace apparch::application
