#pragma once

#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <string>

#include "foundation/core/result.hpp"
#include "foundation/diagnostics/log.hpp"
#include "platform/audio_output.hpp"
#include "platform/media_source.hpp"

namespace apparch::application {

enum class PlaybackState { kStopped, kPlaying, kPaused, kEnded, kError };

// Application-level player state machine. It owns the decoding thread and the
// audio sink; views only call these methods and receive video frames through a
// callback, so the same player can be driven by a GUI or by unit tests.
class MediaPlayer final {
 public:
  // Takes the frame by value so a view can move the pixels into its own
  // renderer instead of copying a multi-megabyte buffer.
  using VideoFrameHandler = std::function<void(platform::VideoFrame frame)>;
  using StateHandler = std::function<void(PlaybackState state)>;

  explicit MediaPlayer(foundation::LoggerPtr logger = nullptr);

  // Test seam: inject a scripted source and sink instead of opening a file.
  MediaPlayer(std::unique_ptr<platform::MediaSource> source,
              std::unique_ptr<platform::AudioOutput> audio,
              foundation::LoggerPtr logger = nullptr);

  ~MediaPlayer();

  MediaPlayer(const MediaPlayer&) = delete;
  MediaPlayer& operator=(const MediaPlayer&) = delete;

  // Opens a file and stops any current playback. The source is created on the
  // calling thread; decoding starts only when play() is called.
  foundation::Result<void> open(const std::filesystem::path& path);

  foundation::Result<void> play();
  void pause();
  void stop();
  foundation::Result<void> seek(std::int64_t position_ms);

  // Volume is in [0, 1]. It is stored here because neither WASAPI stream nor
  // the decoder owns a UI-level volume control.
  void set_volume(double volume);
  double volume() const noexcept;

  PlaybackState state() const noexcept;
  std::int64_t position_ms() const noexcept;
  std::int64_t duration_ms() const noexcept;
  std::string last_error() const;
  bool has_video() const noexcept;
  bool has_audio() const noexcept;

  // Video frames older than the audio clock by more than the sync tolerance
  // are skipped while a newer frame is already queued. This keeps picture and
  // sound aligned when decoding or the view falls behind. Enabled by default.
  void set_frame_drop_enabled(bool enabled) noexcept;
  bool frame_drop_enabled() const noexcept;
  // Frames skipped since the last open/seek/stop.
  std::uint64_t dropped_frames() const noexcept;

  // Callbacks are invoked from the playback thread. A GUI must marshal them
  // onto its own message loop (e.g. PostMessage) before touching controls.
  void set_video_frame_handler(VideoFrameHandler handler);
  void set_state_handler(StateHandler handler);

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace apparch::application
