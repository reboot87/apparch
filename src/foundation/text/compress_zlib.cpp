#include "foundation/text/compress.hpp"

#include <zlib.h>

#include <algorithm>
#include <cstddef>
#include <string>

namespace apparch::foundation {
namespace {

constexpr std::size_t kChunk = 64U * 1024U;

int window_bits(CompressionFormat format) noexcept {
  switch (format) {
    case CompressionFormat::kZlib:
      return 15;  // zlib wrapper
    case CompressionFormat::kGzip:
      return 15 + 16;  // gzip wrapper
    case CompressionFormat::kDeflate:
      return -15;  // raw deflate
    case CompressionFormat::kBrotli:
      break;  // handled by the brotli backend, never reaches zlib
  }
  return 15;
}

const char* format_name(CompressionFormat format) noexcept {
  switch (format) {
    case CompressionFormat::kZlib:
      return "zlib";
    case CompressionFormat::kGzip:
      return "gzip";
    case CompressionFormat::kDeflate:
      return "deflate";
    case CompressionFormat::kBrotli:
      break;
  }
  return "unknown";
}

Error zlib_failure(const char* function, const char* what, int status,
                   CompressionFormat format) {
  return Error{ErrorCode::kExternal,
               std::string(function) + ": " + what + " (" + format_name(format) +
                   ", zlib status " + std::to_string(status) + ")"};
}

}  // namespace

Result<std::string> compress(std::string_view input, CompressionFormat format,
                             int level) {
  if (format == CompressionFormat::kBrotli) {
    return brotli_compress(input, level);
  }
  if (level < 0 || level > 9) {
    return Result<std::string>(
        Error{ErrorCode::kInvalidArgument,
              std::string(__func__) + ": level " + std::to_string(level) +
                  " is outside 0..9"});
  }

  z_stream stream{};
  int status = ::deflateInit2(&stream, level, Z_DEFLATED, window_bits(format),
                              8, Z_DEFAULT_STRATEGY);
  if (status != Z_OK) {
    return Result<std::string>(
        zlib_failure(__func__, "deflateInit2 failed", status, format));
  }

  std::string output;
  char buffer[kChunk];
  std::size_t consumed = 0;
  int flush = Z_NO_FLUSH;
  do {
    if (stream.avail_in == 0U && consumed < input.size()) {
      const std::size_t take =
          std::min(kChunk, input.size() - consumed);
      stream.next_in = reinterpret_cast<Bytef*>(
          const_cast<char*>(input.data() + consumed));
      stream.avail_in = static_cast<uInt>(take);
      consumed += take;
    }
    if (consumed == input.size() && stream.avail_in == 0U) {
      flush = Z_FINISH;
    }
    stream.next_out = reinterpret_cast<Bytef*>(buffer);
    stream.avail_out = static_cast<uInt>(sizeof(buffer));

    status = ::deflate(&stream, flush);
    if (status != Z_OK && status != Z_STREAM_END) {
      ::deflateEnd(&stream);
      return Result<std::string>(
          zlib_failure(__func__, "deflate failed", status, format));
    }
    output.append(buffer, sizeof(buffer) - stream.avail_out);
  } while (status != Z_STREAM_END);

  ::deflateEnd(&stream);
  return output;
}

Result<std::string> decompress(std::string_view input, CompressionFormat format,
                               std::size_t max_output_bytes) {
  if (format == CompressionFormat::kBrotli) {
    return brotli_decompress(input, max_output_bytes);
  }
  z_stream stream{};
  int status =
      ::inflateInit2(&stream, window_bits(format));
  if (status != Z_OK) {
    return Result<std::string>(
        zlib_failure(__func__, "inflateInit2 failed", status, format));
  }

  std::string output;
  char buffer[kChunk];
  std::size_t consumed = 0;
  for (;;) {
    if (stream.avail_in == 0U) {
      if (consumed == input.size()) {
        // Ran out of input before the stream ended.
        ::inflateEnd(&stream);
        return Result<std::string>(
            Error{ErrorCode::kFormat,
                  std::string(__func__) + ": truncated " + format_name(format) +
                      " stream"});
      }
      const std::size_t take = std::min(kChunk, input.size() - consumed);
      stream.next_in = reinterpret_cast<Bytef*>(
          const_cast<char*>(input.data() + consumed));
      stream.avail_in = static_cast<uInt>(take);
      consumed += take;
    }

    stream.next_out = reinterpret_cast<Bytef*>(buffer);
    stream.avail_out = static_cast<uInt>(sizeof(buffer));

    status = ::inflate(&stream, Z_NO_FLUSH);
    if (status == Z_STREAM_END) {
      output.append(buffer, sizeof(buffer) - stream.avail_out);
      // Small inputs finish in one call, so the cap must be checked here too.
      if (output.size() > max_output_bytes) {
        ::inflateEnd(&stream);
        return Result<std::string>(Error{
            ErrorCode::kFormat,
            std::string(__func__) + ": output exceeds " +
                std::to_string(max_output_bytes) + " bytes"});
      }
      break;
    }
    if (status != Z_OK) {
      ::inflateEnd(&stream);
      return Result<std::string>(
          zlib_failure(__func__, "inflate failed", status, format));
    }
    output.append(buffer, sizeof(buffer) - stream.avail_out);
    if (output.size() > max_output_bytes) {
      ::inflateEnd(&stream);
      return Result<std::string>(Error{
          ErrorCode::kFormat,
          std::string(__func__) + ": output exceeds " +
              std::to_string(max_output_bytes) + " bytes"});
    }
  }

  // Anything left over means the caller handed us more than one stream; that
  // is usually a framing bug, so report it instead of ignoring the tail.
  const bool trailing =
      stream.avail_in > 0U || consumed < input.size();
  ::inflateEnd(&stream);
  if (trailing) {
    return Result<std::string>(
        Error{ErrorCode::kFormat,
              std::string(__func__) + ": trailing data after " +
                  format_name(format) + " stream"});
  }
  return output;
}

bool compression_available() noexcept { return true; }

}  // namespace apparch::foundation
