#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "foundation/core/result.hpp"

namespace apparch::domain {

// Wire framing for the stream transports (TCP, named pipes). A stream gives no
// message boundaries, so every application message travels as:
//
//   +--------+--------+--------+--------+------------------+
//   | len[0] | len[1] | len[2] | len[3] | len bytes payload |
//   +--------+--------+--------+--------+------------------+
//
// `len` is the payload size in bytes, unsigned, big-endian (network order). It
// never counts the four header bytes. Big-endian is chosen because it is what
// every packet analyser and every other protocol on the wire shows first.
//
// Everything here is pure: no socket, no clock, no allocation beyond the buffer
// the caller asks for. That makes half packets, sticky packets and hostile
// lengths exhaustively testable.

// Hard limits applied while decoding. `max_frame_size` exists so a peer cannot
// make us allocate an arbitrary amount of memory by claiming a 4 GiB payload.
struct FrameLimits {
  std::size_t max_frame_size = 1u << 20;  // 1 MiB per message
  // A zero-length payload is legal on the wire but almost always a bug in the
  // sender; the console rejects it by default.
  bool allow_empty = false;
};

// Result of asking the decoder for one frame.
//   kFrame     a complete message was produced
//   kNeedMore  the buffer does not hold a full message yet; feed more bytes
//   kError     the stream is corrupt; the connection must be dropped
enum class DecodeStatus { kFrame, kNeedMore, kError };

// Appends one framed message to `out`. Returns false and leaves `out`
// untouched when `size` exceeds `limits.max_frame_size` or when an empty
// payload is rejected by `limits`.
inline bool append_frame(std::vector<std::uint8_t>& out,
                         const void* data,
                         std::size_t size,
                         const FrameLimits& limits = {}) {
  if (size > limits.max_frame_size) return false;
  if (size == 0 && !limits.allow_empty) return false;
  if (size != 0 && data == nullptr) return false;

  const std::uint32_t declared = static_cast<std::uint32_t>(size);
  out.push_back(static_cast<std::uint8_t>((declared >> 24) & 0xFF));
  out.push_back(static_cast<std::uint8_t>((declared >> 16) & 0xFF));
  out.push_back(static_cast<std::uint8_t>((declared >> 8) & 0xFF));
  out.push_back(static_cast<std::uint8_t>(declared & 0xFF));

  if (size != 0) {
    const auto* bytes = static_cast<const std::uint8_t*>(data);
    out.insert(out.end(), bytes, bytes + size);
  }
  return true;
}

// Convenience overload for text payloads.
inline bool append_frame(std::vector<std::uint8_t>& out,
                         std::string_view payload,
                         const FrameLimits& limits = {}) {
  return append_frame(out, payload.data(), payload.size(), limits);
}

// Builds a standalone framed message. An empty result means the payload was
// rejected by the limits; prefer try_encode_frame in production code so the
// rejection cannot be mistaken for a valid zero-length frame.
inline std::vector<std::uint8_t> encode_frame(std::string_view payload,
                                              const FrameLimits& limits = {}) {
  std::vector<std::uint8_t> out;
  out.reserve(payload.size() + 4);
  append_frame(out, payload, limits);
  return out;
}

inline foundation::Result<std::vector<std::uint8_t>> try_encode_frame(
    std::string_view payload, const FrameLimits& limits = {}) {
  std::vector<std::uint8_t> out;
  out.reserve(payload.size() + 4);
  if (!append_frame(out, payload, limits)) {
    return foundation::Error(
        foundation::ErrorCode::kInvalidArgument,
        "try_encode_frame: payload rejected by frame limits");
  }
  return out;
}

// Incremental decoder. Feed whatever `receive()` returned, then pull frames in
// a loop until kNeedMore. The decoder owns a single byte buffer that is
// compacted as frames are consumed, so steady-state cost is linear in the
// number of bytes seen, not quadratic.
//
// After kError the decoder latches: every later call returns kError and the
// caller is expected to close the connection.
class FrameDecoder {
 public:
  explicit FrameDecoder(FrameLimits limits = {}) : limits_(limits) {}

  // Appends bytes to the pending buffer. Ignored after an error.
  void feed(const void* data, std::size_t size) {
    if (failed_ || size == 0 || data == nullptr) return;
    const auto* bytes = static_cast<const std::uint8_t*>(data);
    buffer_.insert(buffer_.end(), bytes, bytes + size);
  }

  void feed(std::string_view chunk) { feed(chunk.data(), chunk.size()); }

  // Pops one complete message into `payload`.
  // On kError, `error_text()` explains which invariant was violated.
  DecodeStatus next(std::vector<std::uint8_t>* payload) {
    if (payload == nullptr) return fail("next: payload is null");
    if (failed_) return DecodeStatus::kError;

    if (buffer_.size() - read_ < 4) return DecodeStatus::kNeedMore;

    const std::uint32_t declared =
        (static_cast<std::uint32_t>(buffer_[read_]) << 24) |
        (static_cast<std::uint32_t>(buffer_[read_ + 1]) << 16) |
        (static_cast<std::uint32_t>(buffer_[read_ + 2]) << 8) |
        static_cast<std::uint32_t>(buffer_[read_ + 3]);

    if (declared > limits_.max_frame_size) {
      return fail("next: frame of " + std::to_string(declared) +
                  " bytes exceeds the " +
                  std::to_string(limits_.max_frame_size) + " byte limit");
    }
    if (declared == 0 && !limits_.allow_empty) {
      return fail("next: empty frame rejected by policy");
    }

    const std::size_t total = 4 + static_cast<std::size_t>(declared);
    if (buffer_.size() - read_ < total) return DecodeStatus::kNeedMore;

    payload->assign(buffer_.begin() + static_cast<std::ptrdiff_t>(read_ + 4),
                    buffer_.begin() + static_cast<std::ptrdiff_t>(read_ + total));
    read_ += total;
    ++frames_;
    compact();
    return DecodeStatus::kFrame;
  }

  // Same as above, as text. The payload is treated as UTF-8 by convention but
  // is not validated here.
  DecodeStatus next(std::string* payload) {
    if (payload == nullptr) return fail("next: payload is null");
    std::vector<std::uint8_t> bytes;
    const DecodeStatus status = next(&bytes);
    if (status == DecodeStatus::kFrame) {
      payload->assign(bytes.begin(), bytes.end());
    }
    return status;
  }

  void reset() {
    buffer_.clear();
    read_ = 0;
    frames_ = 0;
    failed_ = false;
    error_.clear();
  }

  bool failed() const noexcept { return failed_; }
  const std::string& error_text() const noexcept { return error_; }

  // Bytes received but not yet consumed. Useful for backlog warnings.
  std::size_t buffered() const noexcept { return buffer_.size() - read_; }
  std::size_t frames_decoded() const noexcept { return frames_; }
  const FrameLimits& limits() const noexcept { return limits_; }

 private:
  DecodeStatus fail(std::string text) {
    failed_ = true;
    error_ = std::move(text);
    return DecodeStatus::kError;
  }

  // Drop consumed bytes once they dominate the buffer. Amortised O(1) per byte
  // and keeps peak memory at roughly one frame plus the last read chunk.
  void compact() {
    if (read_ == 0) return;
    if (read_ == buffer_.size()) {
      buffer_.clear();
      read_ = 0;
      return;
    }
    if (read_ >= 4096 && read_ * 2 >= buffer_.size()) {
      buffer_.erase(buffer_.begin(),
                    buffer_.begin() + static_cast<std::ptrdiff_t>(read_));
      read_ = 0;
    }
  }

  FrameLimits limits_{};
  std::vector<std::uint8_t> buffer_;
  std::size_t read_ = 0;
  std::size_t frames_ = 0;
  bool failed_ = false;
  std::string error_;
};

}  // namespace apparch::domain
