#pragma once

#include <cstdint>
#include <filesystem>
#include <memory>

#include "foundation/core/result.hpp"
#include "platform/media_types.hpp"

namespace apparch::platform {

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

  // Options are plain data so callers outside platform can select a decoder
  // backend without including any GPU header. The default tries hardware and
  // falls back to software.
  static foundation::Result<std::unique_ptr<MediaSource>> open(
      const std::filesystem::path& path,
      const MediaSourceOptions& options = {});
};

}  // namespace apparch::platform
