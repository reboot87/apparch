#include "crash_analyzer.hpp"

// Minidump parsing is Windows specific. Other platforms keep the same API so
// call sites compile everywhere; analysis reports that it is unavailable.

namespace apparch::platform {

foundation::Result<CrashReport> analyze_minidump(
    const std::filesystem::path& dump_path) {
  (void)dump_path;
  return foundation::Error{foundation::ErrorCode::kUnsupported, std::string(__func__) + ": " + "minidump analysis is only implemented on Windows"};
}

}  // namespace apparch::platform
