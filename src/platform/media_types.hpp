#pragma once

// Plain data shared by every layer that touches media: the decoder produces
// it, the application schedules it, the view draws it. These types carry no
// platform handles and no behaviour, so any layer may include this header
// without pulling in a port (MediaSource / AudioOutput) or a decoder backend.

#include <cstdint>
#include <vector>

namespace apparch::platform {

// A decoded video frame. `pixels` is top-down RGB32 (BGRA byte order, which is
// what both GDI and D3D expect on Windows), tightly packed at width * 4 bytes
// per row.
//
// `timestamp_ms` belongs here because the player schedules frames against the
// audio clock. A view may ignore it; it cannot use it to decide what to show,
// since the player has already made that decision.
struct MediaFrame {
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
  // Which path actually decoded the video. Data only: callers can show it or
  // log it, but it grants no access to the GPU device behind it.
  bool hardware_decoding = false;
};

// Which video decoder to use. kAuto tries the hardware path and falls back to
// software; kHardware fails instead of falling back, so callers can tell that
// hardware decoding was requested but unavailable.
enum class VideoDecoderBackend { kAuto, kSoftware, kHardware };

struct MediaSourceOptions {
  VideoDecoderBackend video_backend = VideoDecoderBackend::kAuto;
};

enum class SampleKind { kVideo, kAudio, kEndOfStream, kTimeout };

struct MediaSample {
  SampleKind kind = SampleKind::kEndOfStream;
  MediaFrame video;
  AudioFrame audio;
};

}  // namespace apparch::platform
