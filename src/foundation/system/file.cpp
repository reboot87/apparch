#include "foundation/system/file.hpp"

#include "foundation/system/error_text.hpp"

#include <algorithm>
#include <chrono>
#include <fstream>
#include <functional>
#include <iterator>
#include <string>
#include <utility>

namespace apparch::foundation {
namespace {

Error stream_open_error(const char* function,
                        const std::filesystem::path& path) {
  const std::string context =
      std::string(function) + ": cannot open '" + path.u8string() + "'";
  std::error_code probe_ec;
  const bool exists = std::filesystem::exists(path, probe_ec);
  if (!probe_ec && !exists) {
    return Error{ErrorCode::kNotFound, context + ": path does not exist"};
  }
  std::error_code ec;
  const std::filesystem::file_status status =
      std::filesystem::status(path, ec);
  if (ec) {
    return platform_error(ErrorCode::kIo, context, ec);
  }
  if (!std::filesystem::exists(status)) {
    return Error{ErrorCode::kNotFound, context + ": path does not exist"};
  }
  return Error{ErrorCode::kIo, context + ": stream is not readable"};
}

Error path_error(const char* function, const char* action,
                 const std::filesystem::path& path, ErrorCode code,
                 const std::error_code& ec) {
  return platform_error(code,
                        std::string(function) + ": " + action + " '" +
                            path.u8string() + "'",
                        ec);
}

Result<void> ensure_parent(const char* function,
                           const std::filesystem::path& target) {
  const std::filesystem::path parent = target.parent_path();
  if (parent.empty()) {
    return Result<void>();
  }
  std::error_code ec;
  std::filesystem::create_directories(parent, ec);
  if (ec) {
    return Result<void>(path_error(function, "cannot create parent for", target,
                                   ErrorCode::kIo, ec));
  }
  return Result<void>();
}

}  // namespace

Result<std::string> read_file(const std::filesystem::path& path) {
  std::ifstream stream(path, std::ios::binary);
  if (!stream) {
    return Result<std::string>(stream_open_error(__func__, path));
  }
  return Result<std::string>(
      std::string(std::istreambuf_iterator<char>(stream),
                  std::istreambuf_iterator<char>()));
}

Result<void> write_file(const std::filesystem::path& target,
                        std::string_view content) {
  const Result<void> parent = ensure_parent(__func__, target);
  if (!parent) {
    return parent;
  }
  std::ofstream out(target, std::ios::binary | std::ios::trunc);
  if (!out) {
    return Result<void>(stream_open_error(__func__, target));
  }
  out.write(content.data(), static_cast<std::streamsize>(content.size()));
  out.flush();
  if (!out) {
    return Result<void>(Error{ErrorCode::kIo,
                              std::string(__func__) + ": cannot write '" +
                                  target.u8string() + "'"});
  }
  return Result<void>();
}

Result<void> atomic_write(const std::filesystem::path& target,
                          std::string_view content) {
  const Result<void> parent = ensure_parent(__func__, target);
  if (!parent) {
    return parent;
  }

  // Append in path space. Round-tripping through a narrow string would go
  // through the active code page on MSVC and lose non-ASCII names.
  std::filesystem::path temporary = target;
  temporary += ".tmp-" +
               std::to_string(std::chrono::steady_clock::now()
                                  .time_since_epoch()
                                  .count());
  {
    std::ofstream out(temporary, std::ios::binary | std::ios::trunc);
    if (!out) {
      return Result<void>(stream_open_error(__func__, temporary));
    }
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
    out.flush();
    if (!out) {
      return Result<void>(Error{ErrorCode::kIo,
                                std::string(__func__) + ": cannot write '" +
                                    temporary.u8string() + "'"});
    }
  }

  std::error_code ec;
  std::filesystem::rename(temporary, target, ec);
  if (ec) {
    std::filesystem::remove(temporary, ec);
    return Result<void>(path_error(__func__, "cannot rename temporary file for",
                                   target, ErrorCode::kIo, ec));
  }
  return Result<void>();
}

Result<bool> file_exists(const std::filesystem::path& path) {
  std::error_code ec;
  const bool exists = std::filesystem::exists(path, ec);
  if (ec) {
    return Result<bool>(path_error(__func__, "cannot check", path,
                                   ErrorCode::kIo, ec));
  }
  return Result<bool>(exists);
}

Result<std::uintmax_t> file_size(const std::filesystem::path& path) {
  std::error_code ec;
  const std::uintmax_t size = std::filesystem::file_size(path, ec);
  if (ec) {
    return Result<std::uintmax_t>(
        path_error(__func__, "cannot read size of", path, ErrorCode::kIo, ec));
  }
  return Result<std::uintmax_t>(size);
}

Result<void> copy_file(const std::filesystem::path& from,
                       const std::filesystem::path& to, bool overwrite) {
  const Result<bool> source_exists = file_exists(from);
  if (!source_exists) {
    return Result<void>(source_exists.error());
  }
  if (!source_exists.value()) {
    return Result<void>(Error{ErrorCode::kNotFound,
                              std::string(__func__) + ": source '" +
                                  from.u8string() + "' does not exist"});
  }

  const Result<void> parent = ensure_parent(__func__, to);
  if (!parent) {
    return parent;
  }

  std::error_code ec;
  const bool destination_exists = std::filesystem::exists(to, ec);
  if (ec) {
    return Result<void>(path_error(__func__, "cannot check", to,
                                   ErrorCode::kIo, ec));
  }
  if (destination_exists && !overwrite) {
    return Result<void>(Error{ErrorCode::kAlreadyExists,
                              std::string(__func__) + ": destination '" +
                                  to.u8string() + "' exists"});
  }
  if (destination_exists) {
    // Some standard libraries (notably MinGW) do not honor
    // copy_options::overwrite_existing reliably.
    std::filesystem::remove(to, ec);
    if (ec) {
      return Result<void>(path_error(__func__, "cannot replace", to,
                                     ErrorCode::kIo, ec));
    }
  }

  std::filesystem::copy_file(from, to, std::filesystem::copy_options::none, ec);
  if (ec) {
    return Result<void>(path_error(__func__, "cannot copy", to, ErrorCode::kIo,
                                   ec));
  }
  return Result<void>();
}

Result<void> move_file(const std::filesystem::path& from,
                       const std::filesystem::path& to) {
  const Result<bool> source_exists = file_exists(from);
  if (!source_exists) {
    return Result<void>(source_exists.error());
  }
  if (!source_exists.value()) {
    return Result<void>(Error{ErrorCode::kNotFound,
                              std::string(__func__) + ": source '" +
                                  from.u8string() + "' does not exist"});
  }

  const Result<void> parent = ensure_parent(__func__, to);
  if (!parent) {
    return parent;
  }

  std::error_code ec;
  std::filesystem::rename(from, to, ec);
  if (!ec) {
    return Result<void>();
  }
  // rename fails across filesystems; fall back to copy + remove.
  const Result<void> copied = copy_file(from, to, true);
  if (!copied) {
    return copied;
  }
  std::filesystem::remove(from, ec);
  if (ec) {
    return Result<void>(path_error(__func__, "cannot remove source", from,
                                   ErrorCode::kIo, ec));
  }
  return Result<void>();
}

Result<void> remove_path(const std::filesystem::path& path) {
  const Result<bool> exists = file_exists(path);
  if (!exists) {
    return Result<void>(exists.error());
  }
  if (!exists.value()) {
    return Result<void>(Error{ErrorCode::kNotFound,
                              std::string(__func__) + ": path '" +
                                  path.u8string() + "' does not exist"});
  }
  std::error_code ec;
  // std::filesystem::remove() refuses to delete a non-empty directory, which
  // is exactly the safety property this function is named after.
  const bool removed = std::filesystem::remove(path, ec);
  if (ec) {
    return Result<void>(path_error(__func__, "cannot remove", path,
                                   ErrorCode::kIo, ec));
  }
  if (!removed) {
    return Result<void>(Error{ErrorCode::kInvalidState,
                              std::string(__func__) + ": path '" +
                                  path.u8string() + "' is a non-empty directory"});
  }
  return Result<void>();
}

Result<void> remove_all(const std::filesystem::path& path) {
  std::error_code ec;
  std::filesystem::remove_all(path, ec);
  if (ec) {
    return Result<void>(path_error(__func__, "cannot remove", path,
                                   ErrorCode::kIo, ec));
  }
  return Result<void>();
}

Result<void> copy_path(const std::filesystem::path& from,
                       const std::filesystem::path& to, bool overwrite) {
  const Result<bool> source_exists = file_exists(from);
  if (!source_exists) {
    return Result<void>(source_exists.error());
  }
  if (!source_exists.value()) {
    return Result<void>(Error{ErrorCode::kNotFound,
                              std::string(__func__) + ": source '" +
                                  from.u8string() + "' does not exist"});
  }

  std::error_code ec;
  const bool is_directory = std::filesystem::is_directory(from, ec);
  if (ec) {
    return Result<void>(path_error(__func__, "cannot inspect", from,
                                   ErrorCode::kIo, ec));
  }
  if (!is_directory) {
    return copy_file(from, to, overwrite);
  }

  const bool destination_exists = std::filesystem::exists(to, ec);
  if (ec) {
    return Result<void>(path_error(__func__, "cannot check", to,
                                   ErrorCode::kIo, ec));
  }
  if (destination_exists && !overwrite) {
    return Result<void>(Error{ErrorCode::kAlreadyExists,
                              std::string(__func__) + ": destination '" +
                                  to.u8string() + "' exists"});
  }
  std::filesystem::create_directories(to, ec);
  if (ec) {
    return Result<void>(path_error(__func__, "cannot create", to,
                                   ErrorCode::kIo, ec));
  }

  // Walk the source tree and recreate the same shape under `to`. Directories
  // are created before their contents because the iterator is pre-order.
  std::filesystem::recursive_directory_iterator iterator(from, ec);
  if (ec) {
    return Result<void>(path_error(__func__, "cannot iterate", from,
                                   ErrorCode::kIo, ec));
  }
  const std::filesystem::recursive_directory_iterator end;
  for (; iterator != end; iterator.increment(ec)) {
    if (ec) {
      return Result<void>(path_error(__func__, "cannot iterate", from,
                                     ErrorCode::kIo, ec));
    }
    const std::filesystem::path target =
        to / iterator->path().lexically_relative(from);
    const bool entry_is_directory = iterator->is_directory(ec);
    if (ec) {
      return Result<void>(path_error(__func__, "cannot inspect",
                                     iterator->path(), ErrorCode::kIo, ec));
    }
    if (entry_is_directory) {
      std::filesystem::create_directories(target, ec);
      if (ec) {
        return Result<void>(path_error(__func__, "cannot create", target,
                                       ErrorCode::kIo, ec));
      }
      continue;
    }
    const Result<void> copied = copy_file(iterator->path(), target, overwrite);
    if (!copied) {
      return copied;
    }
  }
  return Result<void>();
}

Result<std::vector<DirEntry>> list_directory(
    const std::filesystem::path& directory) {
  // Probe existence first: std::filesystem::status() reports ENOENT through its
  // error_code, which would otherwise be classified as an I/O failure.
  std::error_code probe_ec;
  if (!std::filesystem::exists(directory, probe_ec)) {
    if (probe_ec) {
      return Result<std::vector<DirEntry>>(platform_error(
          ErrorCode::kIo,
          std::string(__func__) + ": cannot inspect '" + directory.u8string() +
              "'",
          probe_ec));
    }
    // Absent and "wrong type" are different answers for the caller: one may be
    // created, the other never can.
    return Result<std::vector<DirEntry>>(
        Error{ErrorCode::kNotFound,
              std::string(__func__) + ": '" + directory.u8string() +
                  "' does not exist"});
  }

  std::error_code ec;
  const std::filesystem::file_status status =
      std::filesystem::status(directory, ec);
  if (ec) {
    return Result<std::vector<DirEntry>>(platform_error(
        ErrorCode::kIo,
        std::string(__func__) + ": cannot inspect '" + directory.u8string() + "'",
        ec));
  }
  if (!std::filesystem::is_directory(status)) {
    return Result<std::vector<DirEntry>>(
        Error{ErrorCode::kInvalidArgument,
              std::string(__func__) + ": '" + directory.u8string() +
                  "' is not a directory"});
  }

  std::filesystem::directory_iterator iterator(directory, ec);
  if (ec) {
    return Result<std::vector<DirEntry>>(platform_error(
        ErrorCode::kIo,
        std::string(__func__) + ": cannot open '" + directory.u8string() + "'",
        ec));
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

Result<WalkResult> walk_directory(const std::filesystem::path& root,
                                  const WalkOptions& options) {
  WalkResult result;
  bool root_failed = false;
  Error root_error;

  std::function<void(const std::filesystem::path&, std::size_t, bool)> descend;
  descend = [&](const std::filesystem::path& directory, std::size_t depth,
                bool is_root) {
    const Result<std::vector<DirEntry>> listed = list_directory(directory);
    if (!listed) {
      if (is_root) {
        root_failed = true;
        root_error = listed.error();
      } else {
        result.errors.push_back(listed.error().message);
      }
      return;
    }
    for (const DirEntry& entry : listed.value()) {
      if (!entry.is_directory) {
        result.entries.push_back(entry);
        continue;
      }
      if (options.include_directories) {
        result.entries.push_back(entry);
      }
      if (depth >= options.max_depth) {
        continue;
      }
      if (!options.follow_symlinks) {
        std::error_code probe;
        if (std::filesystem::is_symlink(entry.path, probe)) {
          continue;
        }
      }
      descend(entry.path, depth + 1U, false);
    }
  };

  descend(root, 0U, true);
  if (root_failed) {
    return Result<WalkResult>(std::move(root_error));
  }
  return result;
}

}  // namespace apparch::foundation
