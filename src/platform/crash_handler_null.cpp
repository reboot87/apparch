#include "crash_handler.hpp"

#include "detail/crash_state.hpp"

#include "foundation/diagnostics/log_format.hpp"

// Fallback backend for platforms without a crash capture implementation yet
// (Linux, macOS, Android). The API stays identical, so call sites do not need
// #ifdefs; install_crash_handler() simply reports that nothing is captured.

namespace apparch::platform {

std::string_view crash_backend_name() noexcept { return "none"; }

bool install_crash_handler(const CrashOptions& options,
                           foundation::LoggerPtr logger) {
  (void)options;
  if (logger) {
    logger->warn(
        "crash capture is not implemented on this platform; "
        "dumps will not be written");
  }
  return false;
}

void uninstall_crash_handler() {}

bool crash_handler_installed() noexcept { return false; }

foundation::Result<std::filesystem::path> write_crash_dump(
    std::string_view reason) {
  (void)reason;
  return foundation::Error{foundation::ErrorCode::kUnsupported, std::string(__func__) + ": " + "crash capture is not implemented on this platform"};
}

}  // namespace apparch::platform
