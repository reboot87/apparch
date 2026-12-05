#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <mutex>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "foundation/core/result.hpp"

namespace apparch::platform {
struct CrashOptions;
}

// Shared between the crash backend (crash_handler_*.cpp) and the dump
// bookkeeping helpers (crash_files.cpp). Not part of the public API: nothing
// here leaks a platform type.
namespace apparch::platform::detail {

struct CrashState {
  std::filesystem::path dump_dir;
  std::string app_name = "apparch";
  std::string app_version;
  std::string process_role;
  std::string build_id;
  std::size_t max_dumps = 20;
  bool full_memory = false;
  bool installed = false;

  // On-demand dumps carry a synthesized exception in the sidecar when the
  // platform refuses to write a hand-built EXCEPTION_POINTERS.
  std::uint32_t synthetic_code = 0;
  std::uint64_t synthetic_address = 0;
  unsigned long last_write_error = 0;
};

CrashState& state();

// Copies the public install options into shared state and fills role/build_id
// from environment variables when the caller did not provide them.
void apply_options(const CrashOptions& options);

constexpr std::size_t kAnnotationSnapshotSize = 2048U;

struct AnnotationStore {
  std::mutex mutex;
  std::vector<std::pair<std::string, std::string>> items;

  // Seqlock-protected JSON object body. Signal handlers read the snapshot
  // without taking the mutex and retry/tolerate a torn update.
  std::atomic<unsigned> snapshot_version{0U};
  char snapshot[kAnnotationSnapshotSize] = {};
};

AnnotationStore& annotations();

// Must be called with annotations().mutex held after items change.
void rebuild_annotation_snapshot_locked();

// Signal-safe reader. Returns false when writers kept changing the snapshot;
// callers may skip annotations in that case.
bool read_annotation_snapshot(char* output, std::size_t capacity,
                              std::size_t& used) noexcept;

// "crash_<app>_<yyyymmddThhmmss>_<pid>[_reason].dmp", made filename safe.
std::string make_dump_name(std::string_view app_name, unsigned long pid,
                           std::string_view reason);

// Writes <dump>.json with app metadata, annotations and the reason. Best
// effort: returns false when the file cannot be written.
bool write_sidecar(const std::filesystem::path& dump_path,
                   std::string_view reason);

// Removes the oldest crash_*.dmp and sidecars beyond `keep`. Ignores errors.
void prune_dumps(const std::filesystem::path& dir, std::size_t keep);

// Reads a file fully; empty on error.
foundation::Result<std::string> read_file(const std::filesystem::path& path);

}  // namespace apparch::platform::detail
