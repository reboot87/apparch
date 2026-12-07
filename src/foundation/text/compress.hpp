#pragma once

#include <cstddef>
#include <string>
#include <string_view>

#include "foundation/core/result.hpp"

namespace apparch::foundation {

// Compression formats. The three are the same deflate stream with different
// framing, which is why one backend covers all of them.
enum class CompressionFormat {
  kZlib,     // RFC 1950: zlib header + adler32
  kGzip,     // RFC 1952: gzip header + crc32
  kDeflate,  // RFC 1951: raw deflate, no header or checksum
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
