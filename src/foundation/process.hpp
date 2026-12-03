#pragma once

#include <cstdint>
#include <memory>
#include <string>

namespace apparch::foundation {

// Process identity, used by crash sidecars and multi-process diagnostics.
// Platform headers stay out of this public header (pimpl-style free functions).

// Returns the OS process id; 0 on failure (should not happen on supported OS).
std::uint64_t process_id() noexcept;

// Returns the process executable name (no path). Empty on failure.
std::string process_name();

// Returns the number of logical CPUs, or 0 if unknown. Useful for sizing pools.
unsigned hardware_concurrency() noexcept;

}  // namespace apparch::foundation
