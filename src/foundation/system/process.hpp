#pragma once

#include <cstdint>
#include <filesystem>
#include <string>

namespace apparch::foundation {

// Process identity, used by crash sidecars, multi-process diagnostics and
// locating resources next to the binary. Platform headers stay out of this
// public header (pimpl-style free functions).

// Returns the OS process id; 0 on failure (should not happen on supported OS).
std::uint64_t process_id() noexcept;

// Full path of the running executable; empty when the platform cannot report
// it. Windows: GetModuleFileNameW, Linux: /proc/self/exe.
std::filesystem::path executable_path();

// Executable file name without its directory. Empty on failure.
std::string process_name();

// Returns the number of logical CPUs, or 0 if unknown. Useful for sizing pools.
unsigned hardware_concurrency() noexcept;

}  // namespace apparch::foundation
