#pragma once

#include <cstdint>
#include <memory>

#include "foundation/core/result.hpp"
#include "platform/media_source.hpp"

namespace apparch::platform {

// PCM sink for decoded audio. The Windows backend is WASAPI in shared mode with
// automatic format conversion, so any rate and channel count the decoder
// produces can be written without a resampler in this project.
class AudioOutput {
 public:
  virtual ~AudioOutput() = default;

  // Opens the default render device for the given format; later writes must
  // match it. The call is expected on the playback thread, because COM is
  // initialised per thread.
  virtual foundation::Result<void> open(int sample_rate, int channels) = 0;

  // Blocks until the device has room for the frame. Returns an error when the
  // device disappeared or the format does not match.
  virtual foundation::Result<void> write(const AudioFrame& frame) = 0;

  // Milliseconds actually played since open(). This is the master clock for
  // video: it reflects what the user hears, not what was queued.
  virtual std::int64_t position_ms() const = 0;

  // Buffered-but-not-yet-played audio, in milliseconds. Video deadlines must
  // be compared against position_ms() + latency_ms(), otherwise every frame
  // arrives late by one device buffer.
  virtual std::int64_t latency_ms() const = 0;

  // Drops queued audio and restarts the clock; used after a seek.
  virtual void reset() = 0;

  virtual void pause() = 0;
  virtual void resume() = 0;

  // Linear [0, 1] UI volume; the WASAPI backend applies it to the session.
  virtual void set_volume(double value) = 0;

  // Nullopt-equivalent on platforms without a backend: the Result carries
  // kUnsupported, so the caller can still play video without sound.
  static foundation::Result<std::unique_ptr<AudioOutput>> create();
};

}  // namespace apparch::platform
