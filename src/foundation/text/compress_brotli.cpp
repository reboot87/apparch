#include "foundation/text/compress.hpp"

// Brotli (RFC 7932) backend: libbrotlienc + libbrotlidec, selected by
// APPARCH_BROTLI_BACKEND=1 in foundation/CMakeLists.txt. Kept as a replaceable
// detail backend so the public compress.hpp API stays backend-free.

#include <brotli/encode.h>
#include <brotli/decode.h>

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>

namespace apparch::foundation {
namespace {

constexpr std::size_t kChunk = 64U * 1024U;

}  // namespace

Result<std::string> brotli_compress(std::string_view input, int level) {
  if (level < 0 || level > 11) {
    return Result<std::string>(
        Error{ErrorCode::kInvalidArgument,
              std::string(__func__) + ": level " + std::to_string(level) +
                  " is outside 0..11"});
  }

  std::string output;
  std::size_t encoded_size = 0;
  char buffer[kChunk];
  BrotliEncoderState* state =
      BrotliEncoderCreateInstance(nullptr, nullptr, nullptr);
  if (state == nullptr) {
    return Result<std::string>(Error{
        ErrorCode::kExternal, "brotli_compress: BrotliEncoderCreateInstance failed"});
  }
  BrotliEncoderSetParameter(state, BROTLI_PARAM_QUALITY,
                            static_cast<std::uint32_t>(level));
  BrotliEncoderSetParameter(state, BROTLI_PARAM_SIZE_HINT,
                            static_cast<std::uint32_t>(input.size()));

  const std::uint8_t* next_in =
      reinterpret_cast<const std::uint8_t*>(input.data());
  std::size_t avail_in = input.size();
  bool done = false;
  while (!done) {
    std::uint8_t* next_out = reinterpret_cast<std::uint8_t*>(buffer);
    std::size_t avail_out = sizeof(buffer);
    if (!BrotliEncoderCompressStream(
            state,
            avail_in == 0U ? BROTLI_OPERATION_FINISH : BROTLI_OPERATION_PROCESS,
            &avail_in, &next_in, &avail_out, &next_out, &encoded_size)) {
      BrotliEncoderDestroyInstance(state);
      return Result<std::string>(
          Error{ErrorCode::kExternal, "brotli_compress: encode failed"});
    }
    output.append(buffer, sizeof(buffer) - avail_out);
    done = BrotliEncoderIsFinished(state) == BROTLI_TRUE;
  }
  BrotliEncoderDestroyInstance(state);
  return output;
}

Result<std::string> brotli_decompress(std::string_view input,
                                      std::size_t max_output_bytes) {
  BrotliDecoderState* state =
      BrotliDecoderCreateInstance(nullptr, nullptr, nullptr);
  if (state == nullptr) {
    return Result<std::string>(Error{
        ErrorCode::kExternal, "brotli_decompress: BrotliDecoderCreateInstance failed"});
  }

  const std::uint8_t* next_in =
      reinterpret_cast<const std::uint8_t*>(input.data());
  std::size_t avail_in = input.size();
  std::string output;
  char buffer[kChunk];
  bool done = false;
  std::optional<Error> failure;
  while (!done) {
    std::uint8_t* next_out = reinterpret_cast<std::uint8_t*>(buffer);
    std::size_t avail_out = sizeof(buffer);
    const BrotliDecoderResult status = BrotliDecoderDecompressStream(
        state, &avail_in, &next_in, &avail_out, &next_out, nullptr);
    output.append(buffer, sizeof(buffer) - avail_out);
    if (output.size() > max_output_bytes) {
      failure = Error{
          ErrorCode::kFormat,
          std::string(__func__) + ": output exceeds " +
              std::to_string(max_output_bytes) + " bytes"};
      break;
    }
    if (status == BROTLI_DECODER_RESULT_SUCCESS) {
      if (avail_in > 0U) {
        failure = Error{
            ErrorCode::kFormat,
            std::string(__func__) + ": trailing data after brotli stream"};
      }
      done = true;
      break;
    }
    if (status == BROTLI_DECODER_RESULT_ERROR) {
      const BrotliDecoderErrorCode detail = BrotliDecoderGetErrorCode(state);
      failure = Error{
          ErrorCode::kFormat,
          std::string(__func__) + ": corrupt brotli stream (error " +
              std::to_string(static_cast<int>(detail)) + ")"};
      break;
    }
    // NEEDS_MORE_OUTPUT loops for more room; NEEDS_MORE_INPUT with no input
    // left is handled below as truncation.
    if (status == BROTLI_DECODER_RESULT_NEEDS_MORE_INPUT && avail_in == 0U) {
      failure = Error{ErrorCode::kFormat,
                      std::string(__func__) + ": truncated brotli stream"};
      break;
    }
  }
  BrotliDecoderDestroyInstance(state);
  if (failure) return Result<std::string>(std::move(*failure));
  return output;
}

bool brotli_available() noexcept { return true; }

}  // namespace apparch::foundation
