#pragma once

#include <cstddef>
#include <memory>
#include <string>
#include <string_view>

#include "foundation/core/result.hpp"

namespace apparch::foundation {

// Compression formats. The three zlib formats are the same deflate stream
// with different framing, which is why one backend covers all of them; Brotli
// is an independent codec (RFC 7932) with its own optional backend.
enum class CompressionFormat {
  kZlib,     // RFC 1950: zlib header + adler32
  kGzip,     // RFC 1952: gzip header + crc32
  kDeflate,  // RFC 1951: raw deflate, no header or checksum
  kBrotli,   // RFC 7932: brotli, requires APPARCH_BROTLI_BACKEND=1
};

// True when `format` can be compressed and decompressed by this build:
// the zlib formats need APPARCH_COMPRESS_BACKEND=1, kBrotli needs
// APPARCH_BROTLI_BACKEND=1. Callers that treat a format as optional can check
// this once instead of probing with a call.
bool format_available(CompressionFormat format) noexcept;

// Compresses `input` as brotli (RFC 7932). Requires the brotli backend;
// otherwise kNotConfigured. `level` is 0 (store) to 11 (best); 6 is the usual
// speed/size trade-off.
Result<std::string> brotli_compress(std::string_view input, int level = 6);

// Decompresses a brotli stream produced by brotli_compress(). Error semantics
// match decompress(): corrupt or truncated input, trailing garbage or output
// above `max_output_bytes` is kFormat; a build without the backend is
// kNotConfigured.
Result<std::string> brotli_decompress(
    std::string_view input,
    std::size_t max_output_bytes = 256U * 1024U * 1024U);

// True when the brotli backend is compiled in.
bool brotli_available() noexcept;

// Incremental decompression for streaming consumers such as HttpResponseStream.
// Feed compressed bytes to push(); the decoded bytes produced by that chunk
// come back. When the compressed stream is complete (end of the HTTP body),
// call finish() once: it flushes buffered output and verifies stream
// integrity -- truncation, corruption and trailing garbage are kFormat errors.
//
// The combined size of everything push() and finish() return is capped at
// `max_output_bytes`; exceeding the cap is kFormat, so a few kilobytes of
// compressed input cannot expand to gigabytes of memory. After an error the
// stream must be discarded.
class DecompressStream {
 public:
  // Abstract backend interface, defined (with the concrete backends) in
  // decompress_stream.cpp. Opaque to consumers.
  struct Impl;

  static Result<std::unique_ptr<DecompressStream>> create(
      CompressionFormat format,
      std::size_t max_output_bytes = 256U * 1024U * 1024U);
  ~DecompressStream();

  DecompressStream(const DecompressStream&) = delete;
  DecompressStream& operator=(const DecompressStream&) = delete;

  Result<std::string> push(std::string_view chunk);
  Result<std::string> finish();
  bool finished() const noexcept;

 private:
  explicit DecompressStream(std::unique_ptr<Impl> impl);
  std::unique_ptr<Impl> impl_;
};

// Compresses `input` with the backend selected at build time
// (APPARCH_COMPRESS_BACKEND: 0 = none, 1 = zlib). `level` is 0 (store) to 9
// (best); 6 is the usual speed/size trade-off.
//
// A build without a backend returns kNotConfigured rather than silently
// storing the data uncompressed, so callers can decide what to do.
Result<std::string> compress(
    std::string_view input,
    CompressionFormat format = CompressionFormat::kZlib, int level = 6);

// Decompresses a stream produced by compress(). Corrupt input, a truncated
// stream, trailing garbage or output above `max_output_bytes` is kFormat; a
// build without a backend is kNotConfigured.
//
// The output cap exists because decompressing untrusted data is otherwise a
// memory bomb: a few kilobytes can expand to gigabytes.
Result<std::string> decompress(
    std::string_view input,
    CompressionFormat format = CompressionFormat::kZlib,
    std::size_t max_output_bytes = 256U * 1024U * 1024U);

// True when a compression backend is compiled in. Callers that treat
// compression as optional can check this once instead of probing with a call.
bool compression_available() noexcept;

}  // namespace apparch::foundation
