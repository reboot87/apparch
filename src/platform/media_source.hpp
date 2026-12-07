#pragma once

#include <cstdint>
#include <filesystem>
#include <memory>
#include <vector>

#include "foundation/core/result.hpp"

namespace apparch::platform {

// A decoded video frame. `pixels` is top-down RGB32 (BGRA byte order, which is
// what both GDI and D3D expect on Windows), tightly packed at width * 4 bytes
// per row.
struct VideoFrame {
  std::vector<std::uint8_t> pixels;
  int width = 0;
  int height = 0;
  std::int64_t timestamp_ms = 0;
};

// A decoded audio frame: interleaved signed 16-bit PCM.
struct AudioFrame {
  std::vector<std::uint8_t> samples;
  int sample_rate = 0;
  int channels = 0;
  std::int64_t timestamp_ms = 0;
};

struct MediaInfo {
  std::int64_t duration_ms = 0;
  int width = 0;
  int height = 0;
  int sample_rate = 0;
  int channels = 0;
  bool has_video = false;
  bool has_audio = false;
};

enum class SampleKind { kVideo, kAudio, kEndOfStream, kTimeout };

// A synchronous read_next() can still return kTimeout while an asynchronous
// decode is pending. Callers just continue their loop; this keeps a damaged
// source from blocking a UI thread that needs to join the decoder.

struct MediaSample {
  SampleKind kind = SampleKind::kEndOfStream;
  VideoFrame video;
  AudioFrame audio;
};

// A decoded media file. Samples come back in stream order, so one thread can
// drive playback with a single loop:
//
//   while (playing) {
//     auto sample = source->read_next();
//     if (sample.kind == kVideo) render(sample.video);
//     else if (sample.kind == kAudio) audio->write(sample.audio);
//     else break;
//   }
//
// The Windows backend uses Media Foundation (system decoders, no third-party
// dependency); other platforms report kUnsupported.
class MediaSource {
 public:
  virtual ~MediaSource() = default;

  virtual const MediaInfo& info() const noexcept = 0;

  // The next decoded sample. kEndOfStream marks the end; an error means the
  // stream broke and playback should stop with that message.
  virtual foundation::Result<MediaSample> read_next() = 0;

  // Best-effort unblock of a pending read_next(). Used by the player when a
  // damaged file makes a synchronously blocking decoder stall.
  virtual void cancel() noexcept {}

  // Repositions to `position_ms`. Decoders flush, so samples already returned
  // are not re-delivered.
  virtual foundation::Result<void> seek(std::int64_t position_ms) = 0;

  static foundation::Result<std::unique_ptr<MediaSource>> open(
      const std::filesystem::path& path);
};

}  // namespace apparch::platform
