#pragma once

// Stateful raw DEFLATE context for protocols that compress one message at a
// time while keeping the LZ77 sliding window across messages, such as RFC 7692
// WebSocket permessage-deflate. Requires APPARCH_COMPRESS_BACKEND=1; without
// it create() returns kNotConfigured.

#include <cstddef>
#include <memory>
#include <string>
#include <string_view>

#include "foundation/core/result.hpp"

namespace apparch::foundation {

class DeflateStream {
 public:
  struct Impl;

  // `window_bits` is the base-2 logarithm of the LZ77 window (8..15). It is
  // applied to compression and, for decompression, as the maximum window the
  // peer is allowed to reference.
  static Result<std::unique_ptr<DeflateStream>> create(int window_bits = 15);

  ~DeflateStream();
  DeflateStream(const DeflateStream&) = delete;
  DeflateStream& operator=(const DeflateStream&) = delete;

  // Compresses one message with Z_SYNC_FLUSH (RFC 7692 section 7.2.1) and
  // removes the trailing 00 00 ff ff sync marker so consecutive messages can
  // be concatenated in separate frames while sharing this context.
  Result<std::string> compress(std::string_view input);

  // Decompresses one message (RFC 7692 section 7.2.2): the 00 00 ff ff marker
  // is appended before inflating with Z_SYNC_FLUSH. `max_output_bytes` caps the
  // decompressed message to prevent compression bombs.
  Result<std::string> decompress(std::string_view input,
                                 std::size_t max_output_bytes =
                                     8U * 1024U * 1024U);

  // Discards the LZ77 history (used when the peer negotiated
  // *_no_context_takeover).
  void reset_context();

  int window_bits() const noexcept;

 private:
  explicit DeflateStream(std::unique_ptr<Impl> impl);
  std::unique_ptr<Impl> impl_;
};

}  // namespace apparch::foundation
