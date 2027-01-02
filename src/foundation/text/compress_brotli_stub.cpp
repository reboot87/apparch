#include "foundation/text/compress.hpp"

// Backend-less stub: brotli is optional (APPARCH_BROTLI_BACKEND), so a build
// without it reports kNotConfigured like the other optional backends.

namespace apparch::foundation {

Result<std::string> brotli_compress(std::string_view /*input*/, int /*level*/) {
  return Result<std::string>(
      Error{ErrorCode::kNotConfigured,
            std::string(__func__) +
                ": built without the brotli backend (APPARCH_BROTLI_BACKEND=0)"});
}

Result<std::string> brotli_decompress(std::string_view /*input*/,
                                      std::size_t /*max_output_bytes*/) {
  return Result<std::string>(
      Error{ErrorCode::kNotConfigured,
            std::string(__func__) +
                ": built without the brotli backend (APPARCH_BROTLI_BACKEND=0)"});
}

bool brotli_available() noexcept { return false; }

}  // namespace apparch::foundation
