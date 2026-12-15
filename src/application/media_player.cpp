#include "application/media_player.hpp"

#include <algorithm>
#include <chrono>
#include <deque>
#include <mutex>
#include <optional>
#include <thread>
#include <utility>

#include "foundation/diagnostics/log_format.hpp"
// The ports are forward-declared in the public header; Impl owns them, so the
// implementation needs their complete definitions.
#include "platform/audio_output.hpp"
#include "platform/media_source.hpp"

namespace apparch::application {
namespace {

using Clock = std::chrono::steady_clock;

// Frame scheduling thresholds live in domain::SyncPolicy; see domain/playback.hpp.

foundation::Error invalid_state(const char* function, std::string_view what) {
  return foundation::Error{foundation::ErrorCode::kInvalidState,
                           std::string(function) + ": " + std::string(what)};
}

// "mm:ss". Lives here rather than in a view so every front end shows the same
// format and the view has nothing left to compute.
std::string format_clock(std::int64_t milliseconds) {
  const std::int64_t total_seconds =
      std::max<std::int64_t>(0, milliseconds) / 1000;
  const std::int64_t minutes = total_seconds / 60;
  const int seconds = static_cast<int>(total_seconds % 60);
  std::string text = std::to_string(minutes);
  text += seconds < 10 ? ":0" : ":";
  text += std::to_string(seconds);
  return text;
}

}  // namespace

struct MediaPlayer::Impl {
  explicit Impl(foundation::LoggerPtr player_logger)
      : logger(std::move(player_logger)) {}

  foundation::LoggerPtr logger;
  std::unique_ptr<platform::MediaSource> source;
  std::unique_ptr<platform::AudioOutput> audio;

  mutable std::mutex mutex;
  PlaybackState state = PlaybackState::kStopped;
  std::int64_t position = 0;
  std::int64_t duration = 0;
  // Audio output clocks restart at zero after a seek; add this base to get the
  // absolute media time. Without audio the same role is played by wall_base.
  std::int64_t audio_base = 0;
  std::int64_t wall_base = 0;
  Clock::time_point wall_epoch = Clock::now();
  double volume = 1.0;
  bool has_video = false;
  bool has_audio = false;
  bool hardware_decoding = false;
  std::string last_error;
  bool audio_opened = false;
  bool audio_paused = false;
  domain::SyncPolicy sync_policy;
  std::uint64_t dropped_frames = 0;
  // While playing, seek() only records the target and returns; the playback
  // thread applies it after the current read finishes so a blocking decoder
  // cannot freeze the UI.
  std::optional<std::int64_t> pending_seek;
  VideoFrameHandler video_handler;
  StateHandler state_handler;
  ViewHandler view_handler;
  std::thread playback_thread;

  // Bumped by open/seek/stop. Every frame and every PlayerView carries it, so a
  // view can drop stale frames by comparing tokens instead of inventing its own
  // generation counter.
  std::uint64_t session = 0;
  std::string media_name;
  Clock::time_point last_view_push{};

  void join_thread() {
    if (playback_thread.joinable()) {
      playback_thread.join();
    }
  }

  // Must be called with `mutex` held.
  PlayerView make_view_locked() const {
    PlayerView result;
    result.state = state;
    result.position_ms = state == PlaybackState::kPlaying
                             ? std::max(position, clock_ms_locked())
                             : position;
    result.duration_ms = duration;
    result.duration_known = duration > 0;
    // A source without a known length cannot be repositioned reliably.
    result.seekable = duration > 0;
    result.volume = volume;
    result.has_video = has_video;
    result.has_audio = has_audio;
    result.session = session;
    result.media_name = media_name;
    result.decoder_text = hardware_decoding ? "硬件解码" : "软件解码";
    result.position_text = format_clock(result.position_ms);
    result.duration_text =
        result.duration_known ? format_clock(duration) : "--:--";
    result.error = last_error;
    return result;
  }

  // Pushes the view to whoever is rendering. Forced pushes happen on state
  // changes; position updates are throttled so a fast decode loop does not
  // flood the view's message queue. Never call this with `mutex` held.
  void publish_view(bool force) {
    PlayerView snapshot;
    ViewHandler handler;
    {
      std::lock_guard<std::mutex> lock(mutex);
      const Clock::time_point now = Clock::now();
      if (!force && now - last_view_push < std::chrono::milliseconds(100)) {
        return;
      }
      last_view_push = now;
      snapshot = make_view_locked();
      handler = view_handler;
    }
    if (handler) {
      handler(snapshot);
    }
  }

  void notify(PlaybackState value) {
    StateHandler handler;
    {
      std::lock_guard<std::mutex> lock(mutex);
      handler = state_handler;
    }
    if (handler) {
      handler(value);
    }
  }

  void change_state(PlaybackState value) {
    {
      std::lock_guard<std::mutex> lock(mutex);
      state = value;
    }
    notify(value);
    publish_view(true);
  }

  void fail(const foundation::Error& error) {
    {
      std::lock_guard<std::mutex> lock(mutex);
      state = PlaybackState::kError;
      last_error = error.message;
    }
    if (logger) {
      logger->error(APPARCH_HERE, "媒体播放失败: {}", error.message);
    }
    notify(PlaybackState::kError);
    publish_view(true);
  }

  // Must be called with `mutex` held.
  std::int64_t clock_ms_locked() const {
    if (pending_seek.has_value()) {
      return position;
    }
    if (audio && has_audio) {
      return audio_base + audio->position_ms();
    }
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                             Clock::now() - wall_epoch)
                             .count();
    return wall_base + static_cast<std::int64_t>(elapsed);
  }

  // Decoder timestamps follow the submitted audio timeline, while position_ms()
  // reports what the device has already played. Add the buffered amount so a
  // frame is shown when its audio reaches the speaker, not one buffer later.
  // Must be called with `mutex` held.
  std::int64_t schedule_clock_ms_locked() const {
    if (audio && has_audio) {
      return clock_ms_locked() + audio->latency_ms();
    }
    return clock_ms_locked();
  }

  void wait_for_timestamp(std::int64_t target_ms) {
    for (;;) {
      std::int64_t now = 0;
      PlaybackState current = PlaybackState::kStopped;
      {
        std::lock_guard<std::mutex> lock(mutex);
        current = state;
        now = clock_ms_locked();
      }
      if (current != PlaybackState::kPlaying) {
        return;
      }
      const std::int64_t remaining = target_ms - now;
      if (remaining <= 0) {
        return;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(
          std::min<std::int64_t>(remaining, 20)));
    }
  }

  void playback_loop() {
    // A video frame must not block the loop: the audio clock only advances
    // while more audio is written. Hold the frame and keep draining audio
    // until it is due, then hand it to the view.
    std::deque<platform::MediaFrame> pending_videos;

    auto deliver_due = [this, &pending_videos](bool force) {
      for (;;) {
        if (pending_videos.empty()) {
          return;
        }
        platform::MediaFrame frame;
        VideoFrameHandler handler;
        std::uint64_t frame_session = 0;
        {
          std::lock_guard<std::mutex> lock(mutex);
          if (state != PlaybackState::kPlaying) {
            return;
          }
          const std::int64_t now = schedule_clock_ms_locked();
          // All sync rules live in the domain layer so they can be tested
          // without a decoder, a clock or a queue.
          const domain::FrameDecision decision =
              domain::decide_frame(pending_videos.front().timestamp_ms, now,
                                   pending_videos.size(), sync_policy, force);
          if (decision == domain::FrameDecision::kDropStale ||
              decision == domain::FrameDecision::kDropFuture) {
            pending_videos.pop_front();
            ++dropped_frames;
            continue;
          }
          if (decision == domain::FrameDecision::kWait) {
            return;
          }
          frame = std::move(pending_videos.front());
          pending_videos.pop_front();
          position = std::max(position, frame.timestamp_ms);
          handler = video_handler;
          frame_session = session;
        }
        if (handler) {
          handler(std::move(frame), frame_session);
        }
        publish_view(false);
      }
    };

    for (;;) {
      std::optional<std::int64_t> seek_target;
      {
        std::lock_guard<std::mutex> lock(mutex);
        if (state == PlaybackState::kPlaying && pending_seek.has_value()) {
          seek_target = *pending_seek;
          pending_seek.reset();
        }
      }
      if (seek_target.has_value()) {
        foundation::Result<void> moved = source->seek(*seek_target);
        if (!moved.ok()) {
          fail(moved.error());
          return;
        }
        if (audio) {
          audio->reset();
        }
        {
          std::lock_guard<std::mutex> lock(mutex);
          position = *seek_target;
          audio_base = *seek_target;
          wall_base = *seek_target;
          wall_epoch = Clock::now();
          dropped_frames = 0;
          audio_paused = false;
        }
        continue;
      }

      deliver_due(false);
      {
        std::lock_guard<std::mutex> lock(mutex);
        if (state != PlaybackState::kPlaying || source == nullptr) {
          return;
        }
      }

      foundation::Result<platform::MediaSample> next = source->read_next();
      if (!next.ok()) {
        fail(next.error());
        return;
      }
      platform::MediaSample sample = std::move(next.value());

      // An asynchronous decode is still pending; check state and pending seek
      // on the next iteration instead of blocking here.
      if (sample.kind == platform::SampleKind::kTimeout) {
        continue;
      }

      if (sample.kind == platform::SampleKind::kEndOfStream) {
        deliver_due(true);
        // Let the sound card drain before declaring the end; otherwise the
        // last half second is cut off for short clips.
        if (audio && has_audio && duration > 0) {
          for (int attempt = 0; attempt < 60; ++attempt) {
            {
              std::lock_guard<std::mutex> lock(mutex);
              if (state != PlaybackState::kPlaying) {
                return;
              }
              position = std::max(position, clock_ms_locked());
            }
            if (position >= duration) {
              break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
          }
        }
        {
          std::lock_guard<std::mutex> lock(mutex);
          if (duration > 0) {
            position = duration;
          }
        }
        change_state(PlaybackState::kEnded);
        return;
      }

      if (sample.kind == platform::SampleKind::kVideo) {
        if (audio && has_audio) {
          {
            std::lock_guard<std::mutex> lock(mutex);
            if (sync_policy.drop_enabled) {
              const std::int64_t now = schedule_clock_ms_locked();
              // The incoming frame is newer, so nothing needs the stale ones.
              while (!pending_videos.empty() &&
                     pending_videos.front().timestamp_ms +
                             sync_policy.late_tolerance_ms <
                         now) {
                pending_videos.pop_front();
                ++dropped_frames;
              }
            }
          }
          pending_videos.push_back(std::move(sample.video));
          // Bounded queue: a slow view must not let frames grow without end.
          if (pending_videos.size() > 2) {
            pending_videos.pop_front();
            std::lock_guard<std::mutex> lock(mutex);
            ++dropped_frames;
          }
        } else {
          // Without audio the wall clock advances on its own, so it is safe
          // to wait here instead of buffering.
          wait_for_timestamp(sample.video.timestamp_ms);
          pending_videos.push_back(std::move(sample.video));
          deliver_due(true);
        }
        continue;
      }

      if (audio && has_audio) {
        foundation::Result<void> written = audio->write(sample.audio);
        if (!written.ok()) {
          fail(written.error());
          return;
        }
        {
          std::lock_guard<std::mutex> lock(mutex);
          position = std::max(position, clock_ms_locked());
        }
        deliver_due(false);
        // Audio is what advances the clock, so this is the main position
        // update path. Throttled inside publish_view.
        publish_view(false);
      }
    }
  }

  void install(std::unique_ptr<platform::MediaSource> new_source,
               std::unique_ptr<platform::AudioOutput> new_audio,
               std::string name) {
    {
      std::lock_guard<std::mutex> lock(mutex);
      state = PlaybackState::kStopped;
    }
    join_thread();
    {
      std::lock_guard<std::mutex> lock(mutex);
      source = std::move(new_source);
      audio = std::move(new_audio);
      duration = source == nullptr ? 0 : source->info().duration_ms;
      has_video = source != nullptr && source->info().has_video;
      has_audio = source != nullptr && source->info().has_audio && audio != nullptr;
      hardware_decoding = source != nullptr && source->info().hardware_decoding;
      position = 0;
      audio_base = 0;
      wall_base = 0;
      wall_epoch = Clock::now();
      last_error.clear();
      dropped_frames = 0;
      pending_seek.reset();
      audio_opened = false;
      audio_paused = false;
      media_name = std::move(name);
      ++session;
    }
    notify(PlaybackState::kStopped);
    publish_view(true);
  }
};

MediaPlayer::MediaPlayer(foundation::LoggerPtr logger)
    : impl_(new Impl(std::move(logger))) {}

MediaPlayer::MediaPlayer(std::unique_ptr<platform::MediaSource> source,
                         std::unique_ptr<platform::AudioOutput> audio,
                         foundation::LoggerPtr logger)
    : impl_(new Impl(std::move(logger))) {
  impl_->install(std::move(source), std::move(audio), {});
}

MediaPlayer::~MediaPlayer() {
  {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->state = PlaybackState::kStopped;
  }
  impl_->join_thread();
}

foundation::Result<void> MediaPlayer::open(
    const std::filesystem::path& path,
    const platform::MediaSourceOptions& options) {
  foundation::Result<std::unique_ptr<platform::MediaSource>> opened =
      platform::MediaSource::open(path, options);
  if (!opened.ok()) {
    impl_->fail(opened.error());
    return foundation::Result<void>(opened.error());
  }

  // u8string(), not string(): on Windows the latter returns the active code
  // page, while every consumer of PlayerView::media_name (and the logger)
  // expects UTF-8. A Chinese file name would otherwise reach the view as
  // mojibake.
  return open(std::move(opened.value()), path.filename().u8string());
}

foundation::Result<void> MediaPlayer::open(
    std::unique_ptr<platform::MediaSource> source, std::string name) {
  if (source == nullptr) {
    const foundation::Error error(
        foundation::ErrorCode::kInvalidArgument,
        "MediaPlayer::open: source must not be null");
    impl_->fail(error);
    return foundation::Result<void>(error);
  }

  std::unique_ptr<platform::AudioOutput> audio;
  foundation::Result<std::unique_ptr<platform::AudioOutput>> created =
      platform::AudioOutput::create();
  if (created.ok()) {
    audio = std::move(created.value());
  } else if (!created.error().is(foundation::ErrorCode::kUnsupported)) {
    impl_->fail(created.error());
    return foundation::Result<void>(created.error());
  }

  impl_->install(std::move(source), std::move(audio), std::move(name));
  return foundation::Result<void>();
}

foundation::Result<void> MediaPlayer::play() {
  bool restart = false;
  {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    restart = impl_->state == PlaybackState::kEnded && impl_->duration > 0 &&
              impl_->position >= impl_->duration;
  }
  if (restart) {
    foundation::Result<void> rewound = seek(0);
    if (!rewound.ok()) {
      return rewound;
    }
  }

  {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (impl_->source == nullptr) {
      return invalid_state(__func__, "no media is open");
    }
    if (impl_->state == PlaybackState::kPlaying) {
      return foundation::Result<void>();
    }
    impl_->state = PlaybackState::kPlaying;
    impl_->wall_base = impl_->position;
    impl_->wall_epoch = Clock::now();
    impl_->last_error.clear();
  }

  if (impl_->audio && impl_->has_audio) {
    // Re-opening the WASAPI client on every play/seek restarts the device and
    // makes seeking feel stuck. Keep one stream for the lifetime of the file.
    if (!impl_->audio_opened) {
      const platform::MediaInfo& info = impl_->source->info();
      foundation::Result<void> opened =
          impl_->audio->open(info.sample_rate, info.channels);
      if (!opened.ok()) {
        impl_->fail(opened.error());
        return opened;
      }
      impl_->audio_opened = true;
      impl_->audio_paused = false;
    } else if (impl_->audio_paused) {
      impl_->audio->resume();
      impl_->audio_paused = false;
    }
    std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->audio_base = impl_->position;
    impl_->audio->set_volume(impl_->volume);
  }

  impl_->playback_thread = std::thread([this]() { impl_->playback_loop(); });
  impl_->notify(PlaybackState::kPlaying);
  impl_->publish_view(true);
  return foundation::Result<void>();
}

void MediaPlayer::pause() {
  {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (impl_->state != PlaybackState::kPlaying) {
      return;
    }
    impl_->state = PlaybackState::kPaused;
    impl_->pending_seek.reset();
  }
  impl_->join_thread();
  if (impl_->audio) {
    impl_->audio->pause();
  }
  {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->wall_base = impl_->position;
    impl_->wall_epoch = Clock::now();
    impl_->audio_paused = true;
  }
  impl_->notify(PlaybackState::kPaused);
  impl_->publish_view(true);
}

void MediaPlayer::stop() {
  {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->state = PlaybackState::kStopped;
    impl_->pending_seek.reset();
    // Frames already queued in the view belong to the old session.
    ++impl_->session;
  }
  impl_->join_thread();
  if (impl_->source != nullptr) {
    impl_->source->seek(0);
  }
  if (impl_->audio != nullptr) {
    impl_->audio->pause();
    impl_->audio->reset();
  }
  {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->position = 0;
    impl_->audio_base = 0;
    impl_->wall_base = 0;
    impl_->wall_epoch = Clock::now();
    impl_->dropped_frames = 0;
    impl_->audio_paused = false;
  }
  impl_->notify(PlaybackState::kStopped);
  impl_->publish_view(true);
}

foundation::Result<void> MediaPlayer::seek(std::int64_t position_ms) {
  PlaybackState previous = PlaybackState::kStopped;
  std::int64_t target = 0;
  bool deferred = false;
  {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (impl_->source == nullptr) {
      return invalid_state(__func__, "no media is open");
    }
    previous = impl_->state;
    target = std::max<std::int64_t>(0, position_ms);
    if (impl_->duration > 0) {
      target = std::min(target, impl_->duration);
    }
    impl_->position = target;
    impl_->wall_base = target;
    impl_->wall_epoch = Clock::now();
    impl_->dropped_frames = 0;
    // Invalidates every frame the view may still be holding. Bumped here on the
    // calling thread, so the caller can read session() right after seek()
    // returns and discard queued frames before the decoder even wakes up.
    ++impl_->session;

    // While playing, hand the target to the decoder thread and return. A
    // synchronous join would block the UI for as long as ReadSample takes on
    // a sparse or damaged file (several seconds on some MP4s).
    if (previous == PlaybackState::kPlaying) {
      impl_->pending_seek = target;
      deferred = true;
    } else {
      impl_->state = PlaybackState::kStopped;
    }
  }

  if (deferred) {
    impl_->publish_view(true);
    return foundation::Result<void>();
  }

  impl_->join_thread();

  foundation::Result<void> moved = impl_->source->seek(target);
  if (!moved.ok()) {
    impl_->fail(moved.error());
    return moved;
  }
  if (impl_->audio != nullptr) {
    impl_->audio->reset();
  }
  {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->audio_base = target;
    impl_->wall_base = target;
    impl_->wall_epoch = Clock::now();
    impl_->audio_paused = previous == PlaybackState::kPaused;
  }
  if (impl_->audio != nullptr && previous == PlaybackState::kPaused) {
    impl_->audio->pause();
  }

  // change_state() publishes the view.
  impl_->change_state(previous == PlaybackState::kPaused
                          ? PlaybackState::kPaused
                          : PlaybackState::kStopped);
  return foundation::Result<void>();
}

void MediaPlayer::set_volume(double value) {
  {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->volume = std::max(0.0, std::min(1.0, value));
    if (impl_->audio != nullptr) {
      impl_->audio->set_volume(impl_->volume);
    }
  }
  impl_->publish_view(true);
}

double MediaPlayer::volume() const noexcept {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  return impl_->volume;
}

PlayerView MediaPlayer::view() const {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  return impl_->make_view_locked();
}

std::uint64_t MediaPlayer::session() const noexcept {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  return impl_->session;
}

PlaybackState MediaPlayer::state() const noexcept {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  return impl_->state;
}

std::int64_t MediaPlayer::position_ms() const noexcept {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  if (impl_->state == PlaybackState::kPlaying) {
    return std::max(impl_->position, impl_->clock_ms_locked());
  }
  return impl_->position;
}

std::int64_t MediaPlayer::duration_ms() const noexcept {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  return impl_->duration;
}

std::string MediaPlayer::last_error() const {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  return impl_->last_error;
}

bool MediaPlayer::has_video() const noexcept {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  return impl_->has_video;
}

bool MediaPlayer::has_audio() const noexcept {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  return impl_->has_audio;
}

void MediaPlayer::set_frame_drop_enabled(bool enabled) noexcept {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  impl_->sync_policy.drop_enabled = enabled;
}

bool MediaPlayer::frame_drop_enabled() const noexcept {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  return impl_->sync_policy.drop_enabled;
}

std::uint64_t MediaPlayer::dropped_frames() const noexcept {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  return impl_->dropped_frames;
}

void MediaPlayer::set_video_frame_handler(VideoFrameHandler handler) {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  impl_->video_handler = std::move(handler);
}

void MediaPlayer::set_state_handler(StateHandler handler) {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  impl_->state_handler = std::move(handler);
}

void MediaPlayer::set_view_handler(ViewHandler handler) {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  impl_->view_handler = std::move(handler);
}

}  // namespace apparch::application
