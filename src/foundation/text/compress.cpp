#include "foundation/text/compress.hpp"

namespace apparch::foundation {
namespace {

Result<std::string> not_configured() {
  return Result<std::string>(Error{
      ErrorCode::kNotConfigured,
      std::string(__func__) +
          ": built without a compression backend "
          "(APPARCH_COMPRESS_BACKEND=0)"});
}

}  // namespace

Result<std::string> compress(std::string_view input, CompressionFormat format,
                             int level) {
  if (format == CompressionFormat::kBrotli) {
    return brotli_compress(input, level);
  }
  return not_configured();
}

Result<std::string> decompress(std::string_view input, CompressionFormat format,
                               std::size_t max_output_bytes) {
  if (format == CompressionFormat::kBrotli) {
    return brotli_decompress(input, max_output_bytes);
  }
  return not_configured();
}

bool compression_available() noexcept { return false; }

}  // namespace apparch::foundation
