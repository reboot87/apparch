#include "foundation/system/file.hpp"

#include "foundation/system/error_text.hpp"

#include <algorithm>
#include <chrono>
#include <fstream>
#include <iterator>
#include <string>
#include <utility>

namespace apparch::foundation {

std::string read_file(const std::filesystem::path& path, bool& ok) {
  std::ifstream stream(path, std::ios::binary);
  ok = stream.good();
  if (!ok) {
    return {};
  }
  return std::string(std::istreambuf_iterator<char>(stream),
                      std::istreambuf_iterator<char>());
}

std::string read_file(const std::filesystem::path& path) {
  bool ignored = false;
  return read_file(path, ignored);
}

bool write_file(const std::filesystem::path& target, std::string_view content) {
  std::error_code ec;
  const auto parent = target.parent_path();
  if (!parent.empty()) {
    std::filesystem::create_directories(parent, ec);
    if (ec) {
      return false;
    }
  }
  std::ofstream out(target, std::ios::binary | std::ios::trunc);
  if (!out) {
    return false;
  }
  out.write(content.data(), static_cast<std::streamsize>(content.size()));
  out.flush();
  return static_cast<bool>(out);
}

bool file_exists(const std::filesystem::path& path) noexcept {
  std::error_code ec;
  return std::filesystem::exists(path, ec);
}

std::uintmax_t file_size(const std::filesystem::path& path) noexcept {
  std::error_code ec;
  const auto size = std::filesystem::file_size(path, ec);
  return ec ? 0U : size;
}

bool copy_file(const std::filesystem::path& from,
               const std::filesystem::path& to, bool overwrite) {
  std::error_code ec;
  if (const auto parent = to.parent_path(); !parent.empty()) {
    std::filesystem::create_directories(parent, ec);
    if (ec) return false;
  }
  if (!overwrite && std::filesystem::exists(to, ec)) return false;
  // Remove an existing destination first: some standard libraries (notably
  // MinGW) do not honor copy_options::overwrite_existing reliably.
  if (std::filesystem::exists(to, ec)) {
    std::filesystem::remove(to, ec);
    if (ec) return false;
  }
  std::filesystem::copy_file(from, to, std::filesystem::copy_options::none, ec);
  return !ec;
}

bool move_file(const std::filesystem::path& from,
               const std::filesystem::path& to) {
  std::error_code ec;
  if (const auto parent = to.parent_path(); !parent.empty()) {
    std::filesystem::create_directories(parent, ec);
    if (ec) return false;
  }
  std::filesystem::rename(from, to, ec);
  if (!ec) return true;
  // rename fails across filesystems; fall back to copy + remove.
  if (!copy_file(from, to, true)) return false;
  std::filesystem::remove(from, ec);
  return !ec;
}

bool remove_path(const std::filesystem::path& path) {
  std::error_code ec;
  if (!std::filesystem::exists(path, ec) || ec) {
    return false;
  }
  // std::filesystem::remove() refuses to delete a non-empty directory, which is
  // exactly the safety property this function is named after.
  std::filesystem::remove(path, ec);
  return !ec;
}

bool remove_all(const std::filesystem::path& path) {
  std::error_code ec;
  std::filesystem::remove_all(path, ec);
  return !ec;
}

bool copy_path(const std::filesystem::path& from,
               const std::filesystem::path& to, bool overwrite) {
  std::error_code ec;
  if (!std::filesystem::exists(from, ec) || ec) {
    return false;
  }

  if (!std::filesystem::is_directory(from, ec)) {
    return ec ? false : copy_file(from, to, overwrite);
  }

  if (std::filesystem::exists(to, ec) && !overwrite) {
    return false;
  }
  std::filesystem::create_directories(to, ec);
  if (ec) {
    return false;
  }

  // Walk the source tree and recreate the same shape under `to`. Directories
  // are created before their contents because the iterator is pre-order.
  std::filesystem::recursive_directory_iterator iterator(from, ec);
  if (ec) {
    return false;
  }
  const std::filesystem::recursive_directory_iterator end;
  for (; iterator != end; iterator.increment(ec)) {
    if (ec) {
      return false;
    }
    const std::filesystem::path target =
        to / iterator->path().lexically_relative(from);
    if (iterator->is_directory(ec)) {
      if (ec) {
        return false;
      }
      std::filesystem::create_directories(target, ec);
      if (ec) {
        return false;
      }
      continue;
    }
    if (!copy_file(iterator->path(), target, overwrite)) {
      return false;
    }
  }
  return true;
}

bool atomic_write(const std::filesystem::path& target, std::string_view content) {  std::error_code ec;
  const auto parent = target.parent_path();
  if (!parent.empty()) {
    std::filesystem::create_directories(parent, ec);
    if (ec) {
      return false;
    }
  }

  const std::filesystem::path temporary =
      target.string() + ".tmp-" + std::to_string(
          std::chrono::steady_clock::now().time_since_epoch().count());
  {
    std::ofstream out(temporary, std::ios::binary | std::ios::trunc);
    if (!out) {
      return false;
    }
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
    out.flush();
    if (!out) {
      return false;
    }
  }

  std::filesystem::rename(temporary, target, ec);
  if (ec) {
    std::filesystem::remove(temporary, ec);
    return false;
  }
  return true;
}

Result<std::vector<DirEntry>> list_directory(
    const std::filesystem::path& directory) {
  std::error_code ec;
  const bool is_dir = std::filesystem::is_directory(directory, ec);
  if (!is_dir || ec) {
    // "Not a directory" is the caller's mistake and has no platform code; a
    // failed probe (permission, I/O) does, and must keep it.
    if (ec) {
      return Result<std::vector<DirEntry>>(platform_error(
          ErrorCode::kIo, std::string(__func__) + ": " + "cannot inspect '" + directory.string() + "'", ec));
    }
    return Result<std::vector<DirEntry>>(
        Error{ErrorCode::kInvalidArgument,
              std::string(__func__) + ": " + "'" + directory.string() + "' is not a directory"});
  }

  std::filesystem::directory_iterator iterator(directory, ec);
  if (ec) {
    return Result<std::vector<DirEntry>>(platform_error(
        ErrorCode::kIo, std::string(__func__) + ": " + "cannot open '" + directory.string() + "'", ec));
  }

  std::vector<DirEntry> entries;
  for (const std::filesystem::directory_entry& item : iterator) {
    std::error_code item_ec;
    DirEntry entry;
    entry.path = item.path();
    // u8string() keeps non-ASCII names intact on every platform; callers that
    // need wide text (Win32) take it from path.filename() instead.
    entry.name = entry.path.filename().u8string();
    if (entry.name.empty()) {
      continue;
    }

    entry.is_directory = item.is_directory(item_ec);
    if (item_ec) {
      continue;  // vanished or unreadable between iteration and stat
    }
    if (!entry.is_directory) {
      const std::uintmax_t size = item.file_size(item_ec);
      entry.size = item_ec ? 0U : size;
      item_ec.clear();
    }
    const std::filesystem::file_time_type modified = item.last_write_time(item_ec);
    if (!item_ec) {
      entry.modified = modified;
    }
    entries.push_back(std::move(entry));
  }

  std::sort(entries.begin(), entries.end(),
            [](const DirEntry& left, const DirEntry& right) {
              return left.path.filename().native() <
                     right.path.filename().native();
            });
  return Result<std::vector<DirEntry>>(std::move(entries));
}

}  // namespace apparch::foundation
