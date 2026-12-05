#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>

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

}  // namespace apparch::foundation
