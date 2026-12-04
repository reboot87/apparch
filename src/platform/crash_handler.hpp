#pragma once

#include "foundation/diagnostics/log.hpp"
#include "foundation/core/result.hpp"

#include <cstddef>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace apparch::platform {

// Where dumps go and what metadata is attached to them.
//
// The backend is chosen at build time (APPARCH_CRASH_BACKEND):
//   0 = builtin  -> Windows MiniDumpWriteDump, no external dependency
//   1 = crashpad -> Crashpad client + crashpad_handler sidecar process
// Both produce a standard .dmp that analyze_minidump() can read, so the
// analysis and reporting code never depends on the backend.
struct CrashOptions {
  std::filesystem::path dump_dir;
  std::string app_name = "apparch";
  std::string app_version;

  // Multi-process / multi-library deployments: role identifies which process
  // produced the dump (renderer, downloader, player, ...). build_id links the
  // dump to the exact symbol archive produced by the same build.
  std::string process_role;
  std::string build_id;

  // Old dumps (and their .json sidecars) beyond this count are removed when a
  // new dump is written. Zero keeps everything.
  std::size_t max_dumps = 20;

  // Builtin backend: include the whole address space in the dump. Much bigger,
  // but lets the analyzer read heap objects referenced by the stack.
  bool full_memory = false;

  // Crashpad backend only: path to crashpad_handler(.exe) and an optional
  // upload URL. Ignored by the builtin backend.
  std::filesystem::path handler_path;
  std::string upload_url;
};

// "minidump", "crashpad" or "none" (platform without crash support).
std::string_view crash_backend_name() noexcept;

// Installs process-wide handlers (unhandled exception filter, std::terminate,
// abort, purecall, invalid parameter). Safe to call once at startup; returns
// false when the platform or backend cannot capture crashes.
bool install_crash_handler(const CrashOptions& options,
                           foundation::LoggerPtr logger);

void uninstall_crash_handler();
bool crash_handler_installed() noexcept;

// Empty until install_crash_handler() succeeded.
std::filesystem::path crash_dump_dir();

// Extra key/value pairs stored in the <dump>.json sidecar, so a report can show
// application state such as the open document or the last user command.
void set_crash_annotation(std::string_view key, std::string_view value);
void clear_crash_annotations();

// Writes a dump on demand, without crashing. Useful for hangs, watchdog
// timeouts and tests. The file lands in crash_dump_dir().
foundation::Result<std::filesystem::path> write_crash_dump(
    std::string_view reason);

// Newest first. An empty dir means crash_dump_dir().
std::vector<std::filesystem::path> list_crash_dumps(
    const std::filesystem::path& dir = {});
foundation::Result<std::filesystem::path> latest_crash_dump(
    const std::filesystem::path& dir = {});

}  // namespace apparch::platform
