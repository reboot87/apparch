#include "foundation/system/file_watch.hpp"

#include <cstring>
#include <string>
#include <system_error>
#include <utility>

#include "foundation/system/error_text.hpp"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#elif defined(__linux__)
#include <sys/inotify.h>

#include <cerrno>
#include <unordered_map>
#include <unistd.h>
#endif

namespace apparch::foundation {

#if defined(_WIN32)

struct FileWatcher::Impl {
  HANDLE handle = INVALID_HANDLE_VALUE;
  OVERLAPPED overlapped{};
  std::vector<char> buffer;
  std::filesystem::path directory;
  bool recursive = false;
  bool pending = false;

  ~Impl() { close_handle(); }

  void close_handle() noexcept {
    if (handle != INVALID_HANDLE_VALUE) {
      ::CloseHandle(handle);
      handle = INVALID_HANDLE_VALUE;
    }
    pending = false;
  }

  bool begin_read() {
    std::memset(&overlapped, 0, sizeof(overlapped));
    const DWORD filter = FILE_NOTIFY_CHANGE_FILE_NAME |
                         FILE_NOTIFY_CHANGE_DIR_NAME |
                         FILE_NOTIFY_CHANGE_LAST_WRITE |
                         FILE_NOTIFY_CHANGE_SIZE |
                         FILE_NOTIFY_CHANGE_CREATION;
    if (::ReadDirectoryChangesW(handle, buffer.data(),
                                static_cast<DWORD>(buffer.size()),
                                recursive ? TRUE : FALSE, filter, nullptr,
                                &overlapped, nullptr) == FALSE) {
      return false;
    }
    pending = true;
    return true;
  }
};

#elif defined(__linux__)

struct FileWatcher::Impl {
  int descriptor = -1;
  bool recursive = false;
  std::filesystem::path directory;
  std::unordered_map<int, std::filesystem::path> watches;

  ~Impl() { close_descriptor(); }

  void close_descriptor() noexcept {
    if (descriptor >= 0) {
      ::close(descriptor);
      descriptor = -1;
    }
    watches.clear();
  }

  bool add_watch(const std::filesystem::path& directory_path) {
    const int wd = ::inotify_add_watch(
        descriptor, directory_path.c_str(),
        IN_CREATE | IN_DELETE | IN_MODIFY | IN_ATTRIB | IN_MOVED_FROM |
            IN_MOVED_TO);
    if (wd < 0) return false;
    watches[wd] = directory_path;
    return true;
  }

  void add_tree(const std::filesystem::path& directory_path) {
    add_watch(directory_path);
    if (!recursive) return;
    std::error_code ec;
    std::filesystem::recursive_directory_iterator iterator(directory_path, ec);
    const std::filesystem::recursive_directory_iterator end;
    while (iterator != end) {
      std::error_code entry_ec;
      if (iterator->is_directory(entry_ec) && !entry_ec) {
        add_watch(iterator->path());
      }
      iterator.increment(ec);
      if (ec) break;
    }
  }
};

#else

// No backend on this platform; create() reports kUnsupported.
struct FileWatcher::Impl {};

#endif

FileWatcher::~FileWatcher() = default;
FileWatcher::FileWatcher(FileWatcher&& other) noexcept = default;
FileWatcher& FileWatcher::operator=(FileWatcher&& other) noexcept = default;

void FileWatcher::close() noexcept { impl_.reset(); }

Result<FileWatcher> FileWatcher::create(const std::filesystem::path& directory,
                                        bool recursive) {
  if (directory.empty()) {
    return Result<FileWatcher>(Error{ErrorCode::kInvalidArgument,
                                     std::string(__func__) +
                                         ": path is empty"});
  }
  // Keeps the parameter referenced on platforms whose backend is a stub.
  (void)recursive;

  // Same error semantics on every platform, before the backend is touched.
  std::error_code probe;
  if (!std::filesystem::exists(directory, probe)) {
    if (probe) {
      return Result<FileWatcher>(platform_error(
          ErrorCode::kIo,
          std::string(__func__) + ": cannot inspect '" + directory.u8string() +
              "'",
          probe));
    }
    return Result<FileWatcher>(Error{ErrorCode::kNotFound,
                                     std::string(__func__) + ": '" +
                                         directory.u8string() +
                                         "' does not exist"});
  }
  if (!std::filesystem::is_directory(directory, probe) || probe) {
    return Result<FileWatcher>(Error{ErrorCode::kInvalidArgument,
                                     std::string(__func__) + ": '" +
                                         directory.u8string() +
                                         "' is not a directory"});
  }

#if defined(_WIN32)
  const std::wstring native = directory.native();
  const HANDLE handle = ::CreateFileW(
      native.c_str(), FILE_LIST_DIRECTORY,
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
      OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
      nullptr);
  if (handle == INVALID_HANDLE_VALUE) {
    return Result<FileWatcher>(platform_error(
        ErrorCode::kIo,
        std::string(__func__) + ": cannot open '" + directory.u8string() + "'",
        last_system_error()));
  }

  auto impl = std::make_unique<Impl>();
  impl->handle = handle;
  impl->directory = directory;
  impl->recursive = recursive;
  impl->buffer.resize(64U * 1024U);
  if (!impl->begin_read()) {
    const DWORD error = ::GetLastError();
    ::CloseHandle(handle);
    return Result<FileWatcher>(platform_error(
        ErrorCode::kIo,
        std::string(__func__) + ": ReadDirectoryChangesW failed",
        std::error_code(static_cast<int>(error), std::system_category())));
  }

  FileWatcher watcher;
  watcher.impl_ = std::move(impl);
  return Result<FileWatcher>(std::move(watcher));
#elif defined(__linux__)
  const int descriptor = ::inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
  if (descriptor < 0) {
    return Result<FileWatcher>(platform_error(
        ErrorCode::kIo, std::string(__func__) + ": inotify_init1 failed",
        last_system_error()));
  }

  auto impl = std::make_unique<Impl>();
  impl->descriptor = descriptor;
  impl->directory = directory;
  impl->recursive = recursive;
  impl->add_tree(directory);
  if (impl->watches.empty()) {
    const int error = errno;
    ::close(descriptor);
    return Result<FileWatcher>(platform_error(
        ErrorCode::kIo,
        std::string(__func__) + ": inotify_add_watch failed for '" +
            directory.u8string() + "'",
        std::error_code(error, std::system_category())));
  }

  FileWatcher watcher;
  watcher.impl_ = std::move(impl);
  return watcher;
#else
  return Result<FileWatcher>(
      Error{ErrorCode::kUnsupported,
            std::string(__func__) +
                ": no file watching backend on this platform"});
#endif
}

Result<std::vector<FileEvent>> FileWatcher::poll() {
  if (impl_ == nullptr) {
    return Result<std::vector<FileEvent>>(
        Error{ErrorCode::kInvalidState,
              std::string(__func__) + ": watcher is not open"});
  }

#if defined(_WIN32)
  std::vector<FileEvent> events;
  if (!impl_->pending) {
    if (!impl_->begin_read()) {
      return Result<std::vector<FileEvent>>(platform_error(
          ErrorCode::kIo,
          std::string(__func__) + ": ReadDirectoryChangesW failed",
          last_system_error()));
    }
  }

  DWORD transferred = 0;
  if (::GetOverlappedResult(impl_->handle, &impl_->overlapped, &transferred,
                            FALSE) == FALSE) {
    const DWORD error = ::GetLastError();
    if (error == ERROR_IO_INCOMPLETE) {
      return events;  // nothing yet: not an error
    }
    return Result<std::vector<FileEvent>>(platform_error(
        ErrorCode::kIo,
        std::string(__func__) + ": GetOverlappedResult failed",
        std::error_code(static_cast<int>(error), std::system_category())));
  }
  impl_->pending = false;

  DWORD offset = 0;
  for (;;) {
    const auto* info = reinterpret_cast<const FILE_NOTIFY_INFORMATION*>(
        impl_->buffer.data() + offset);
    FileEvent event;
    event.path = impl_->directory /
                 std::wstring(info->FileName,
                              info->FileNameLength / sizeof(WCHAR));
    switch (info->Action) {
      case FILE_ACTION_ADDED:
        event.change = FileChange::kAdded;
        break;
      case FILE_ACTION_REMOVED:
        event.change = FileChange::kRemoved;
        break;
      case FILE_ACTION_RENAMED_OLD_NAME:
        event.change = FileChange::kRenamedFrom;
        break;
      case FILE_ACTION_RENAMED_NEW_NAME:
        event.change = FileChange::kRenamedTo;
        break;
      default:
        event.change = FileChange::kModified;
        break;
    }
    events.push_back(std::move(event));
    if (info->NextEntryOffset == 0U) break;
    offset += info->NextEntryOffset;
  }

  // Re-arm for the next batch; a failure here surfaces on the next poll().
  impl_->begin_read();
  return events;
#elif defined(__linux__)
  std::vector<FileEvent> events;
  alignas(inotify_event) char buffer[64U * 1024U];
  for (;;) {
    const ssize_t length = ::read(impl_->descriptor, buffer, sizeof(buffer));
    if (length < 0) {
      if (errno == EAGAIN || errno == EWOULDBLOCK) break;
      if (errno == EINTR) continue;
      return Result<std::vector<FileEvent>>(platform_error(
          ErrorCode::kIo,
          std::string(__func__) + ": read on inotify descriptor failed",
          last_system_error()));
    }
    if (length == 0) break;

    for (ssize_t offset = 0; offset < length;) {
      const auto* entry =
          reinterpret_cast<const inotify_event*>(buffer + offset);
      offset += static_cast<ssize_t>(sizeof(inotify_event) + entry->len);

      // The kernel dropped events because our buffer was full. There is no
      // path to report, so the caller must rescan; we skip the record.
      if ((entry->mask & IN_Q_OVERFLOW) != 0) continue;
      if ((entry->mask & IN_IGNORED) != 0) {
        impl_->watches.erase(entry->wd);
        continue;
      }

      const auto found = impl_->watches.find(entry->wd);
      if (found == impl_->watches.end()) continue;
      const std::filesystem::path base = found->second;
      const std::filesystem::path path =
          entry->len > 0U ? base / entry->name : base;

      FileEvent event;
      event.path = path;
      if ((entry->mask & IN_CREATE) != 0) {
        event.change = FileChange::kAdded;
        if (impl_->recursive && (entry->mask & IN_ISDIR) != 0) {
          impl_->add_tree(path);
        }
      } else if ((entry->mask & IN_DELETE) != 0) {
        event.change = FileChange::kRemoved;
      } else if ((entry->mask & IN_MOVED_FROM) != 0) {
        event.change = FileChange::kRenamedFrom;
      } else if ((entry->mask & IN_MOVED_TO) != 0) {
        event.change = FileChange::kRenamedTo;
      } else {
        event.change = FileChange::kModified;
      }
      events.push_back(std::move(event));
    }
  }
  return events;
#else
  return Result<std::vector<FileEvent>>(
      Error{ErrorCode::kUnsupported,
            std::string(__func__) +
                ": no file watching backend on this platform"});
#endif
}

}  // namespace apparch::foundation
