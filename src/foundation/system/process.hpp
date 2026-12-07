#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

#include "foundation/core/result.hpp"

namespace apparch::foundation {

// Process identity, used by crash sidecars, multi-process diagnostics and
// locating resources next to the binary. Platform headers stay out of this
// public header (pimpl-style free functions).

// Nullopt only on platforms where the OS does not expose a process id.
std::optional<std::uint64_t> process_id() noexcept;

// Full path of the running executable. Error carries the platform message
// when the OS cannot report it.
Result<std::filesystem::path> executable_path();

// Executable file name without its directory.
Result<std::string> process_name();

// Nullopt when the runtime cannot report a CPU count.
std::optional<unsigned> hardware_concurrency() noexcept;

// Options for run_process().
struct ProcessOptions {
  // Empty means "inherit the current working directory".
  std::filesystem::path working_directory;
  // Per-stream cap. Output beyond it is dropped and ProcessResult::truncated
  // is set; the child keeps running, so a chatty process cannot exhaust memory.
  std::size_t max_output_bytes = 8U * 1024U * 1024U;
};

struct ProcessResult {
  int exit_code = 0;
  std::string stdout_text;
  std::string stderr_text;
  bool truncated = false;
};

// Runs `executable` with `arguments` and captures both streams. No shell is
// involved, so there is no quoting, globbing or variable expansion to escape.
// Blocks until the child exits.
//
// A missing executable is kNotFound; a failure to start it is kIo carrying the
// platform code. On POSIX a failed exec() inside the child surfaces as exit
// code 127, because the parent cannot see the child's errno.
Result<ProcessResult> run_process(const std::filesystem::path& executable,
                                  const std::vector<std::string>& arguments,
                                  const ProcessOptions& options = {});

}  // namespace apparch::foundation
