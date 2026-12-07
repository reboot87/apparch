#pragma once

#include <filesystem>
#include <memory>
#include <vector>

#include "foundation/core/result.hpp"

namespace apparch::foundation {

enum class FileChange {
  kAdded,
  kRemoved,
  kModified,
  kRenamedFrom,  // the old name of a rename
  kRenamedTo,    // the new name of a rename
};

struct FileEvent {
  FileChange change = FileChange::kModified;
  std::filesystem::path path;
};

// Watches a directory for changes. This is a poll-based API on purpose: it
// creates no thread and takes no callback, so the owner decides where events
// are drained (main loop, worker, tests). Backends:
//   Windows  ReadDirectoryChangesW with overlapped I/O
//   Linux    inotify (recursive mode adds a watch per subdirectory)
//   macOS    not implemented: create() returns kUnsupported
//
// Events are coalesced by the OS and may be missed if the internal buffer
// overflows; treat them as hints, not a journal. A watcher does not follow
// symlinked directories.
class FileWatcher {
 public:
  FileWatcher() noexcept = default;
  ~FileWatcher();

  FileWatcher(FileWatcher&& other) noexcept;
  FileWatcher& operator=(FileWatcher&& other) noexcept;
  FileWatcher(const FileWatcher&) = delete;
  FileWatcher& operator=(const FileWatcher&) = delete;

  // Starts watching `directory`. A missing directory is kNotFound, a file is
  // kInvalidArgument, and a platform without a backend is kUnsupported.
  static Result<FileWatcher> create(const std::filesystem::path& directory,
                                    bool recursive = false);

  // Returns the events that arrived since the last call, without blocking.
  // An empty vector means "nothing yet", not an error.
  Result<std::vector<FileEvent>> poll();

  bool valid() const noexcept { return impl_ != nullptr; }

  void close() noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace apparch::foundation
