#include "foundation/text/compress.hpp"

// Incremental decompression. Compiled in every configuration; the zlib and
// brotli parts are guarded by the backend macros passed from CMake, so a
// backend-less build reports kNotConfigured from create() instead of failing
// at the call site of a consumer such as HttpResponseStream.

#include <cstddef>
#include <memory>
#include <string>
#include <string_view>
#include <utility>

#if APPARCH_COMPRESS_BACKEND == 1
#include <zlib.h>
#endif

#if APPARCH_BROTLI_BACKEND == 1
#include <brotli/decode.h>
#endif

namespace apparch::foundation {
namespace {

#if APPARCH_COMPRESS_BACKEND == 1 || APPARCH_BROTLI_BACKEND == 1
constexpr std::size_t kChunk = 64U * 1024U;
#endif

const char* format_name(CompressionFormat format) noexcept {
  switch (format) {
    case CompressionFormat::kZlib:
      return "zlib";
    case CompressionFormat::kGzip:
      return "gzip";
    case CompressionFormat::kDeflate:
      return "deflate";
    case CompressionFormat::kBrotli:
      return "brotli";
  }
  return "unknown";
}

Error cap_error(std::size_t max_output_bytes) {
  return Error{ErrorCode::kFormat,
               "DecompressStream: output exceeds " +
                   std::to_string(max_output_bytes) + " bytes"};
}

Error format_error(CompressionFormat format, const char* what) {
  return Error{ErrorCode::kFormat,
               std::string("DecompressStream: ") + what + " " +
                   format_name(format) + " stream"};
}

}  // namespace

// Abstract backend interface. Defined out of line so the header keeps hiding
// zlib and brotli types from consumers; the concrete backends below derive
// from it.
struct DecompressStream::Impl {
  virtual ~Impl() = default;
  virtual Result<std::string> push(std::string_view chunk) = 0;
  virtual Result<std::string> finish() = 0;
  virtual bool finished() const noexcept = 0;
};

namespace {

#if APPARCH_COMPRESS_BACKEND == 1

// zlib-flavoured incremental inflation (also raw deflate via window bits).
class ZlibStream final : public DecompressStream::Impl {
 public:
  ZlibStream(CompressionFormat format, std::size_t max_output_bytes)
      : format_(format), max_output_bytes_(max_output_bytes) {
    int bits = 15;  // zlib wrapper
    if (format == CompressionFormat::kGzip) bits = 15 + 16;
    if (format == CompressionFormat::kDeflate) bits = -15;
    valid_ = ::inflateInit2(&stream_, bits) == Z_OK;
  }

  ~ZlibStream() override {
    if (valid_) ::inflateEnd(&stream_);
  }

  Result<std::string> push(std::string_view chunk) override {
    if (ended_) {
      if (!chunk.empty()) return format_error(format_, "trailing data after");
      return std::string{};
    }
    if (!valid_) return zlib_error("inflateInit2 failed");
    return run(chunk, false);
  }

  Result<std::string> finish() override {
    if (ended_) {
      if (stream_.avail_in > 0U) return format_error(format_, "trailing data after");
      return std::string{};
    }
    if (!valid_) return zlib_error("inflateInit2 failed");
    auto outcome = run(std::string_view{}, true);
    if (!outcome) return outcome.error();
    if (!ended_) return format_error(format_, "truncated");
    if (stream_.avail_in > 0U) return format_error(format_, "trailing data after");
    return std::move(outcome).take();
  }

  bool finished() const noexcept override { return ended_; }

 private:
  Result<std::string> zlib_error(const char* what) {
    valid_ = false;
    return Error{ErrorCode::kExternal,
                 std::string("DecompressStream: ") + what + " (" +
                     format_name(format_) + ", zlib status " +
                     std::to_string(status_) + ")"};
  }

  Result<std::string> run(std::string_view chunk, bool finish) {
    stream_.next_in =
        reinterpret_cast<Bytef*>(const_cast<char*>(chunk.data()));
    stream_.avail_in = static_cast<uInt>(chunk.size());

    std::string output;
    char buffer[kChunk];
    for (;;) {
      stream_.next_out = reinterpret_cast<Bytef*>(buffer);
      stream_.avail_out = static_cast<uInt>(sizeof(buffer));
      status_ = ::inflate(&stream_, finish ? Z_FINISH : Z_NO_FLUSH);
      const std::size_t produced = sizeof(buffer) - stream_.avail_out;
      output.append(buffer, produced);
      produced_ += produced;
      if (produced_ > max_output_bytes_) {
        valid_ = false;
        return cap_error(max_output_bytes_);
      }
      if (status_ == Z_STREAM_END) {
        ended_ = true;
        break;
      }
      if (status_ != Z_OK && status_ != Z_BUF_ERROR) {
        return zlib_error("inflate failed");
      }
      if (stream_.avail_in == 0U && stream_.avail_out == sizeof(buffer)) {
        // No input left and nothing came out: push() waits for more input,
        // finish() reports the end of input before the stream terminated.
        break;
      }
    }
    return output;
  }

  z_stream stream_{};
  CompressionFormat format_;
  std::size_t max_output_bytes_;
  std::size_t produced_ = 0;
  int status_ = Z_OK;
  bool valid_ = false;
  bool ended_ = false;
};

#endif  // APPARCH_COMPRESS_BACKEND == 1

#if APPARCH_BROTLI_BACKEND == 1

class BrotliStream final : public DecompressStream::Impl {
 public:
  explicit BrotliStream(std::size_t max_output_bytes)
      : max_output_bytes_(max_output_bytes),
        state_(BrotliDecoderCreateInstance(nullptr, nullptr, nullptr)) {}

  ~BrotliStream() override {
    if (state_ != nullptr) BrotliDecoderDestroyInstance(state_);
  }

  Result<std::string> push(std::string_view chunk) override {
    if (ended_) {
      if (!chunk.empty()) return trailing_error();
      return std::string{};
    }
    if (state_ == nullptr) {
      return Error{ErrorCode::kExternal,
                   "DecompressStream: brotli decoder unavailable"};
    }
    return run(chunk, false);
  }

  Result<std::string> finish() override {
    if (ended_) {
      if (pending_input_) return trailing_error();
      return std::string{};
    }
    if (state_ == nullptr) {
      return Error{ErrorCode::kExternal,
                   "DecompressStream: brotli decoder unavailable"};
    }
    auto outcome = run(std::string_view{}, true);
    if (!outcome) return outcome.error();
    if (!ended_) return format_error(format_, "truncated");
    if (pending_input_) return trailing_error();
    return std::move(outcome).take();
  }

  bool finished() const noexcept override { return ended_; }

 private:
  Result<std::string> trailing_error() {
    ended_ = true;
    return format_error(format_, "trailing data after");
  }

  Result<std::string> run(std::string_view chunk, bool finish) {
    const std::uint8_t* next_in =
        reinterpret_cast<const std::uint8_t*>(chunk.data());
    std::size_t avail_in = chunk.size();
    pending_input_ = avail_in > 0U;

    std::string output;
    char buffer[kChunk];
    for (;;) {
      std::uint8_t* next_out = reinterpret_cast<std::uint8_t*>(buffer);
      std::size_t avail_out = sizeof(buffer);
      const BrotliDecoderResult status = BrotliDecoderDecompressStream(
          state_, &avail_in, &next_in, &avail_out, &next_out, nullptr);
      const std::size_t produced = sizeof(buffer) - avail_out;
      output.append(buffer, produced);
      produced_ += produced;
      pending_input_ = avail_in > 0U;
      if (produced_ > max_output_bytes_) {
        ended_ = true;
        return cap_error(max_output_bytes_);
      }
      if (status == BROTLI_DECODER_RESULT_SUCCESS) {
        if (avail_in > 0U) return trailing_error();
        ended_ = true;
        break;
      }
      if (status == BROTLI_DECODER_RESULT_ERROR) {
        ended_ = true;
        const BrotliDecoderErrorCode detail = BrotliDecoderGetErrorCode(state_);
        return Error{
            ErrorCode::kFormat,
            "DecompressStream: corrupt brotli stream (error " +
                std::to_string(static_cast<int>(detail)) + ")"};
      }
      if (status == BROTLI_DECODER_RESULT_NEEDS_MORE_INPUT) {
        if (finish) return format_error(format_, "truncated");
        break;  // wait for the caller's next chunk
      }
      // NEEDS_MORE_OUTPUT: loop again with the same remaining input.
    }
    return output;
  }

  CompressionFormat format_ = CompressionFormat::kBrotli;
  std::size_t max_output_bytes_;
  std::size_t produced_ = 0;
  bool pending_input_ = false;
  bool ended_ = false;
  BrotliDecoderState* state_ = nullptr;
};

#endif  // APPARCH_BROTLI_BACKEND == 1

}  // namespace

DecompressStream::DecompressStream(std::unique_ptr<Impl> impl)
    : impl_(std::move(impl)) {}

DecompressStream::~DecompressStream() = default;

Result<std::unique_ptr<DecompressStream>> DecompressStream::create(
    CompressionFormat format, std::size_t max_output_bytes) {
#if APPARCH_COMPRESS_BACKEND != 1 && APPARCH_BROTLI_BACKEND != 1
  (void)format;
  (void)format_name(format);
  (void)format_error(format, "");
  (void)cap_error(0U);
  (void)max_output_bytes;
  return Result<std::unique_ptr<DecompressStream>>(
      Error{ErrorCode::kNotConfigured,
            "DecompressStream::create: built without a compression backend"});
#else
  if (format == CompressionFormat::kBrotli) {
#if APPARCH_BROTLI_BACKEND == 1
    return std::unique_ptr<DecompressStream>(new DecompressStream(
        std::unique_ptr<Impl>(new BrotliStream(max_output_bytes))));
#else
    (void)format_name(format);
    (void)cap_error(0U);
    return Result<std::unique_ptr<DecompressStream>>(
        Error{ErrorCode::kNotConfigured,
              "DecompressStream::create: built without the brotli backend "
              "(APPARCH_BROTLI_BACKEND=0)"});
#endif
  }
#if APPARCH_COMPRESS_BACKEND == 1
  return std::unique_ptr<DecompressStream>(new DecompressStream(
      std::unique_ptr<Impl>(new ZlibStream(format, max_output_bytes))));
#else
  (void)format_name(format);
  (void)cap_error(0U);
  return Result<std::unique_ptr<DecompressStream>>(
      Error{ErrorCode::kNotConfigured,
            "DecompressStream::create: built without a compression backend"});
#endif
#endif
}

Result<std::string> DecompressStream::push(std::string_view chunk) {
  return impl_->push(chunk);
}

Result<std::string> DecompressStream::finish() { return impl_->finish(); }

bool DecompressStream::finished() const noexcept { return impl_->finished(); }

bool format_available(CompressionFormat format) noexcept {
#if APPARCH_COMPRESS_BACKEND != 1 && APPARCH_BROTLI_BACKEND != 1
  (void)format;
  return false;
#else
  if (format == CompressionFormat::kBrotli) {
#if APPARCH_BROTLI_BACKEND == 1
    return true;
#else
    return false;
#endif
  }
#if APPARCH_COMPRESS_BACKEND == 1
  return compression_available();
#else
  return false;
#endif
#endif
}

}  // namespace apparch::foundation
