#include "foundation/text/deflate_stream.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>
#include <utility>

#if APPARCH_COMPRESS_BACKEND == 1
#include <zlib.h>
#endif

namespace apparch::foundation {

struct DeflateStream::Impl {
  int bits = 15;
#if APPARCH_COMPRESS_BACKEND == 1
  z_stream deflate_stream{};
  z_stream inflate_stream{};
  bool deflate_ready = false;
  bool inflate_ready = false;
#endif
};

#if APPARCH_COMPRESS_BACKEND == 1
namespace {

constexpr std::size_t kChunk = 64U * 1024U;
constexpr unsigned char kSyncTail[4] = {0x00U, 0x00U, 0xFFU, 0xFFU};

Error zlib_error(const char* function, const char* what, int status) {
  return Error{ErrorCode::kExternal,
               std::string(function) + ": " + what + " (zlib status " +
                   std::to_string(status) + ")"};
}

}  // namespace
#endif

DeflateStream::DeflateStream(std::unique_ptr<Impl> impl)
    : impl_(std::move(impl)) {}

DeflateStream::~DeflateStream() {
#if APPARCH_COMPRESS_BACKEND == 1
  if (impl_ != nullptr) {
    if (impl_->deflate_ready) ::deflateEnd(&impl_->deflate_stream);
    if (impl_->inflate_ready) ::inflateEnd(&impl_->inflate_stream);
  }
#endif
}

Result<std::unique_ptr<DeflateStream>> DeflateStream::create(int window_bits) {
  if (window_bits < 8 || window_bits > 15) {
    return Result<std::unique_ptr<DeflateStream>>(Error{
        ErrorCode::kInvalidArgument,
        "DeflateStream::create: window_bits must be in 8..15"});
  }
#if APPARCH_COMPRESS_BACKEND == 1
  auto impl = std::make_unique<Impl>();
  impl->bits = window_bits;
  int status = ::deflateInit2(&impl->deflate_stream, Z_DEFAULT_COMPRESSION,
                              Z_DEFLATED, -window_bits, 8, Z_DEFAULT_STRATEGY);
  if (status != Z_OK) {
    return Result<std::unique_ptr<DeflateStream>>(
        zlib_error(__func__, "deflateInit2 failed", status));
  }
  impl->deflate_ready = true;
  status = ::inflateInit2(&impl->inflate_stream, -window_bits);
  if (status != Z_OK) {
    return Result<std::unique_ptr<DeflateStream>>(
        zlib_error(__func__, "inflateInit2 failed", status));
  }
  impl->inflate_ready = true;
  return Result<std::unique_ptr<DeflateStream>>(
      std::unique_ptr<DeflateStream>(new DeflateStream(std::move(impl))));
#else
  (void)window_bits;
  return Result<std::unique_ptr<DeflateStream>>(Error{
      ErrorCode::kNotConfigured,
      std::string(__func__) +
          ": built without a compression backend (APPARCH_COMPRESS_BACKEND=0)"});
#endif
}

int DeflateStream::window_bits() const noexcept {
  return impl_ != nullptr ? impl_->bits : 15;
}

void DeflateStream::reset_context() {
#if APPARCH_COMPRESS_BACKEND == 1
  if (impl_ == nullptr) return;
  if (impl_->deflate_ready) {
    ::deflateReset(&impl_->deflate_stream);
  }
  if (impl_->inflate_ready) {
    ::inflateReset(&impl_->inflate_stream);
  }
#endif
}

Result<std::string> DeflateStream::compress(std::string_view input) {
#if APPARCH_COMPRESS_BACKEND == 1
  if (impl_ == nullptr || !impl_->deflate_ready) {
    return Result<std::string>(Error{
        ErrorCode::kInvalidState, "DeflateStream::compress: invalid stream"});
  }
  z_stream& stream = impl_->deflate_stream;
  std::string output;
  char buffer[kChunk];
  std::size_t consumed = 0U;
  for (;;) {
    if (stream.avail_in == 0U && consumed < input.size()) {
      const std::size_t take = std::min(kChunk, input.size() - consumed);
      stream.next_in = reinterpret_cast<Bytef*>(
          const_cast<char*>(input.data() + consumed));
      stream.avail_in = static_cast<uInt>(take);
      consumed += take;
    }
    stream.next_out = reinterpret_cast<Bytef*>(buffer);
    stream.avail_out = static_cast<uInt>(sizeof(buffer));
    const int status = ::deflate(&stream, Z_SYNC_FLUSH);
    // With an empty message and no pending bits left from earlier flushes,
    // zlib returns Z_BUF_ERROR to say it produced nothing; the compressed
    // payload is then empty and the peer restores the 00 00 ff ff marker.
    if (status == Z_BUF_ERROR && stream.avail_in == 0U &&
        consumed == input.size() && stream.avail_out != 0U) {
      break;
    }
    if (status != Z_OK) {
      return Result<std::string>(
          zlib_error(__func__, "deflate(Z_SYNC_FLUSH) failed", status));
    }
    output.append(buffer, sizeof(buffer) - stream.avail_out);
    // Z_SYNC_FLUSH completes once zlib produced all pending output and still
    // has room in the output buffer; the final 4 bytes are 00 00 ff ff.
    if (stream.avail_out != 0U && stream.avail_in == 0U &&
        consumed == input.size()) {
      break;
    }
  }
  if (output.empty()) return output;
  if (output.size() < 4U ||
      std::memcmp(output.data() + output.size() - 4U, kSyncTail, 4U) != 0) {
    return Result<std::string>(Error{
        ErrorCode::kFormat,
        "DeflateStream::compress: missing Z_SYNC_FLUSH tail"});
  }
  output.resize(output.size() - 4U);
  return output;
#else
  (void)input;
  return Result<std::string>(Error{
      ErrorCode::kNotConfigured,
      "DeflateStream::compress: built without a compression backend "
      "(APPARCH_COMPRESS_BACKEND=0)"});
#endif
}

Result<std::string> DeflateStream::decompress(std::string_view input,
                                              std::size_t max_output_bytes) {
#if APPARCH_COMPRESS_BACKEND == 1
  if (impl_ == nullptr || !impl_->inflate_ready) {
    return Result<std::string>(Error{
        ErrorCode::kInvalidState, "DeflateStream::decompress: invalid stream"});
  }
  std::string framed(input);
  framed.append(reinterpret_cast<const char*>(kSyncTail), sizeof(kSyncTail));

  z_stream& stream = impl_->inflate_stream;
  std::string output;
  char buffer[kChunk];
  std::size_t consumed = 0U;
  for (;;) {
    if (stream.avail_in == 0U) {
      if (consumed == framed.size()) {
        return Result<std::string>(Error{
            ErrorCode::kFormat,
            "DeflateStream::decompress: truncated deflate stream"});
      }
      const std::size_t take = std::min(kChunk, framed.size() - consumed);
      stream.next_in = reinterpret_cast<Bytef*>(
          const_cast<char*>(framed.data() + consumed));
      stream.avail_in = static_cast<uInt>(take);
      consumed += take;
    }
    stream.next_out = reinterpret_cast<Bytef*>(buffer);
    stream.avail_out = static_cast<uInt>(sizeof(buffer));
    const int status = ::inflate(&stream, Z_SYNC_FLUSH);
    if (status != Z_OK && status != Z_STREAM_END) {
      return Result<std::string>(
          zlib_error(__func__, "inflate(Z_SYNC_FLUSH) failed", status));
    }
    output.append(buffer, sizeof(buffer) - stream.avail_out);
    if (output.size() > max_output_bytes) {
      return Result<std::string>(Error{
          ErrorCode::kFormat,
          "DeflateStream::decompress: output exceeds " +
              std::to_string(max_output_bytes) + " bytes"});
    }
    if (status == Z_STREAM_END) {
      return Result<std::string>(Error{
          ErrorCode::kFormat,
          "DeflateStream::decompress: unexpected end of deflate stream"});
    }
    if (stream.avail_in == 0U && consumed == framed.size() &&
        stream.avail_out != 0U) {
      break;
    }
  }
  if (output.empty() && !input.empty()) {
    return Result<std::string>(Error{
        ErrorCode::kFormat,
        "DeflateStream::decompress: no output produced"});
  }
  return output;
#else
  (void)input;
  (void)max_output_bytes;
  return Result<std::string>(Error{
      ErrorCode::kNotConfigured,
      "DeflateStream::decompress: built without a compression backend "
      "(APPARCH_COMPRESS_BACKEND=0)"});
#endif
}

}  // namespace apparch::foundation
