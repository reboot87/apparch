#pragma once

#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <string>

#include "domain/playback.hpp"
#include "foundation/core/result.hpp"
#include "foundation/diagnostics/log.hpp"
#include "platform/media_types.hpp"

// The ports themselves are only needed by the implementation and by callers
// that inject a fake (tests). Forward-declaring them keeps decoder and audio
// backend headers out of every translation unit that includes this one.
namespace apparch::platform {
class AudioOutput;
class MediaSource;
}  // namespace apparch::platform

namespace apparch::application {

// The state machine's vocabulary lives in the domain layer; the alias keeps
// existing callers (views, tests) spelled the same way.
using PlaybackState = domain::PlaybackState;

// Everything a view needs to paint itself. The player fills this in; a view
// assigns the fields to its widgets and must not read playback state through
// the query methods below (those exist for tests and one-off diagnostics).
struct PlayerView {
  PlaybackState state = PlaybackState::kStopped;
  std::int64_t position_ms = 0;
  std::int64_t duration_ms = 0;
  // A network stream may not know its length up front.
  bool duration_known = false;
  // False when the source cannot be repositioned (live or unseekable stream).
  bool seekable = true;
  double volume = 1.0;
  bool has_video = false;
  bool has_audio = false;
  // Bumped on open/seek/stop. Frames carry the session they belong to, so a
  // view can drop frames posted before the last seek without knowing anything
  // about playback state.
  std::uint64_t session = 0;
  // Display name of the current source, without any window decoration.
  std::string media_name;
  // Ready-to-display decoder label ("硬件解码" / "软件解码"). The view only
  // prints it; deciding which path won is the player's job.
  std::string decoder_text;
  // Ready-to-display clock strings: "mm:ss", and "--:--" when unknown.
  std::string position_text;
  std::string duration_text;
  std::string error;
};

// Application-level player state machine. It owns the decoding thread and the
// audio sink; views only call the action methods, receive a PlayerView for
// their widgets and frames for their renderer, so the same player can be driven
// by a GUI or by unit tests.
class MediaPlayer final {
 public:
  // Frames carry the session they were produced for; see PlayerView::session.
  using VideoFrameHandler = std::function<void(platform::MediaFrame frame,
                                               std::uint64_t session)>;
  using StateHandler = std::function<void(PlaybackState state)>;
  using ViewHandler = std::function<void(const PlayerView& view)>;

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
  foundation::Result<void> open(
      const std::filesystem::path& path,
      const platform::MediaSourceOptions& options = {});

  // Installs an already-created source (for example a live RTP source). The
  // player still owns it and creates the platform audio output, treating an
  // unavailable output as audio-free playback rather than an error.
  foundation::Result<void> open(std::unique_ptr<platform::MediaSource> source,
                                std::string name);

  foundation::Result<void> play();
  void pause();
  void stop();
  foundation::Result<void> seek(std::int64_t position_ms);

  // Volume is in [0, 1]. It is stored here because neither WASAPI stream nor
  // the decoder owns a UI-level volume control.
  void set_volume(double volume);
  double volume() const noexcept;

  // Snapshot of what a view should show right now.
  PlayerView view() const;

  // Token of the current playback session; compare it against the session that
  // arrives with each frame. Bumped by open(), seek() and stop().
  std::uint64_t session() const noexcept;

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
  // Pushed on every state change and, at most every 100 ms, while the position
  // advances. This is the only thing a view should render from.
  void set_view_handler(ViewHandler handler);

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace apparch::application
