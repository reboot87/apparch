// Split from the former monolithic test_core.cpp. Every file registers its own
// cases through APPARCH_TEST_CASE; the binary has a single main().
#include "support/test_helpers.hpp"
#include "support/media_fakes.hpp"

#include "application/file_browser.hpp"
#include "application/media_player.hpp"
#include "application/kv_note_repository.hpp"
#include "application/workspace.hpp"
#include "foundation/core/bit_flags.hpp"
#include "foundation/core/bytes.hpp"
#include "foundation/core/noncopyable.hpp"
#include "foundation/system/config.hpp"
#include "foundation/diagnostics/event.hpp"
#include "foundation/diagnostics/metrics.hpp"
#include "foundation/diagnostics/stopwatch.hpp"
#include "foundation/system/file.hpp"
#include "foundation/system/file_watch.hpp"
#include "foundation/system/error_text.hpp"
#include "foundation/system/env.hpp"
#include "foundation/system/mmap.hpp"
#include "foundation/text/format.hpp"
#include "foundation/text/base64.hpp"
#include "foundation/text/hex.hpp"
#include "foundation/text/humanize.hpp"
#include "foundation/system/id.hpp"
#include "foundation/system/path.hpp"
#include "foundation/system/plugin.hpp"
#include "foundation/system/shared_library.hpp"
#include "foundation/text/json.hpp"
#include "foundation/diagnostics/log.hpp"
#include "foundation/diagnostics/log_format.hpp"
#include "foundation/system/process.hpp"
#include "foundation/core/result.hpp"
#include "foundation/core/scope.hpp"
#include "foundation/text/string.hpp"
#include "foundation/text/checksum.hpp"
#include "foundation/text/compress.hpp"
#include "foundation/text/glob.hpp"
#include "foundation/text/regex.hpp"
#include "foundation/text/unicode.hpp"
#include "foundation/diagnostics/test.hpp"
#include "foundation/system/thread.hpp"
#include "foundation/system/time.hpp"
#include "platform/http.hpp"
#include "platform/store_factory.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

#include <mutex>

using namespace apparch;
using namespace apparch::platform;
using namespace apparch::test_support;

APPARCH_TEST_CASE("media player playback") {
  auto frames = std::make_shared<std::vector<std::int64_t>>();
  auto states = std::make_shared<std::vector<application::PlaybackState>>();
  std::mutex log_mutex;

  application::MediaPlayer player(std::make_unique<FakeMediaSource>(),
                                  std::make_unique<FakeAudioOutput>());
  player.set_video_frame_handler([&](const platform::MediaFrame& frame,
                                    std::uint64_t /*session*/) {
    std::lock_guard<std::mutex> lock(log_mutex);
    frames->push_back(frame.timestamp_ms);
  });
  player.set_state_handler([&](application::PlaybackState value) {
    std::lock_guard<std::mutex> lock(log_mutex);
    states->push_back(value);
  });

  APPARCH_CHECK_EQ(player.duration_ms(), std::int64_t(600));
  const foundation::Result<void> started = player.play();
  APPARCH_CHECK(started.ok());
  APPARCH_CHECK(wait_for_state(player, application::PlaybackState::kEnded));
  APPARCH_CHECK_EQ(player.position_ms(), std::int64_t(600));

  std::vector<std::int64_t> seen;
  {
    std::lock_guard<std::mutex> lock(log_mutex);
    seen = *frames;
    APPARCH_CHECK(!states->empty());
    APPARCH_CHECK(states->front() == application::PlaybackState::kPlaying);
    APPARCH_CHECK(states->back() == application::PlaybackState::kEnded);
  }
  APPARCH_CHECK_EQ(seen.size(), std::size_t(3));
  if (seen.size() == 3) {
    APPARCH_CHECK_EQ(seen[0], std::int64_t(0));
    APPARCH_CHECK_EQ(seen[1], std::int64_t(200));
    APPARCH_CHECK_EQ(seen[2], std::int64_t(400));
  }
  APPARCH_CHECK_EQ(player.dropped_frames(), std::uint64_t(0));
}

APPARCH_TEST_CASE("media player tolerates async decode timeouts") {
  auto frames = std::make_shared<std::vector<std::int64_t>>();
  std::mutex log_mutex;
  application::MediaPlayer player(std::make_unique<TimeoutMediaSource>(),
                                  std::make_unique<FakeAudioOutput>());
  player.set_video_frame_handler([&](const platform::MediaFrame& frame,
                                    std::uint64_t /*session*/) {
    std::lock_guard<std::mutex> lock(log_mutex);
    frames->push_back(frame.timestamp_ms);
  });

  APPARCH_CHECK(player.play().ok());
  APPARCH_CHECK(wait_for_state(player, application::PlaybackState::kEnded));
  std::lock_guard<std::mutex> lock(log_mutex);
  APPARCH_CHECK_EQ(frames->size(), std::size_t(3));
  APPARCH_CHECK_EQ(player.dropped_frames(), std::uint64_t(0));
}

APPARCH_TEST_CASE("media player keeps audio flowing while video is late") {
  auto frames = std::make_shared<std::vector<std::int64_t>>();
  std::mutex log_mutex;
  application::MediaPlayer player(std::make_unique<FakeLateVideoSource>(),
                                  std::make_unique<FakeAudioOutput>());
  player.set_video_frame_handler([&](const platform::MediaFrame& frame,
                                    std::uint64_t /*session*/) {
    std::lock_guard<std::mutex> lock(log_mutex);
    frames->push_back(frame.timestamp_ms);
  });

  const foundation::Result<void> started = player.play();
  APPARCH_CHECK(started.ok());
  APPARCH_CHECK(wait_for_state(player, application::PlaybackState::kEnded));
  APPARCH_CHECK_EQ(frames->size(), std::size_t(1));
  APPARCH_CHECK_EQ(player.position_ms(), std::int64_t(500));
}

APPARCH_TEST_CASE("media player drops stale video frames") {
  auto observe = [](bool enabled) {
    auto frames = std::make_shared<std::vector<std::int64_t>>();
    std::mutex log_mutex;
    application::MediaPlayer player(std::make_unique<FakeBurstVideoSource>(),
                                    std::make_unique<FakeAudioOutput>());
    player.set_frame_drop_enabled(enabled);
    player.set_video_frame_handler([&](const platform::MediaFrame& frame,
                                    std::uint64_t /*session*/) {
      std::lock_guard<std::mutex> lock(log_mutex);
      frames->push_back(frame.timestamp_ms);
    });
    const foundation::Result<void> started = player.play();
    APPARCH_CHECK(started.ok());
    APPARCH_CHECK(wait_for_state(player, application::PlaybackState::kEnded));
    std::vector<std::int64_t> seen;
    {
      std::lock_guard<std::mutex> lock(log_mutex);
      seen = *frames;
    }
    return std::make_pair(seen, player.dropped_frames());
  };

  application::MediaPlayer defaults(std::make_unique<FakeBurstVideoSource>(),
                                    std::make_unique<FakeAudioOutput>());
  APPARCH_CHECK(defaults.frame_drop_enabled());
  APPARCH_CHECK_EQ(defaults.dropped_frames(), std::uint64_t(0));

  // Frame 0 is due immediately and is shown; the queue then holds 50/100/150.
  // The overflow drops frame 50. When the audio block jumps the clock to 200,
  // frame 100 is stale and must be skipped in favour of frame 150.
  const auto dropped = observe(true);
  APPARCH_CHECK_EQ(dropped.first.size(), std::size_t(2));
  if (dropped.first.size() == 2) {
    APPARCH_CHECK_EQ(dropped.first[0], std::int64_t(0));
    APPARCH_CHECK_EQ(dropped.first[1], std::int64_t(150));
  }
  APPARCH_CHECK(dropped.second >= std::uint64_t(2));

  const auto kept = observe(false);
  APPARCH_CHECK_EQ(kept.first.size(), std::size_t(3));
  if (kept.first.size() == 3) {
    APPARCH_CHECK_EQ(kept.first[0], std::int64_t(0));
    APPARCH_CHECK_EQ(kept.first[1], std::int64_t(100));
    APPARCH_CHECK_EQ(kept.first[2], std::int64_t(150));
  }
  APPARCH_CHECK_EQ(kept.second, std::uint64_t(1));
}

APPARCH_TEST_CASE("media player seeks without reopening audio") {
  auto audio = std::make_unique<SlowAudioOutput>();
  FakeAudioOutput* audio_observer = audio.get();
  std::atomic<int> frames{0};
  application::MediaPlayer player(std::make_unique<FakeMediaSource>(),
                                  std::move(audio));
  player.set_video_frame_handler(
      [&](const platform::MediaFrame&, std::uint64_t /*session*/) { ++frames; });

  APPARCH_CHECK(player.play().ok());
  APPARCH_CHECK_EQ(audio_observer->open_count(), 1);

  // Forward/backward seeks while playing must not restart the audio device.
  APPARCH_CHECK(player.seek(200).ok());
  APPARCH_CHECK(player.seek(0).ok());
  APPARCH_CHECK_EQ(audio_observer->open_count(), 1);
  APPARCH_CHECK(player.state() == application::PlaybackState::kPlaying);
  APPARCH_CHECK(wait_for_state(player, application::PlaybackState::kEnded));
  APPARCH_CHECK(frames.load() > 0);

  // Seek while paused, then resume: the stream is reused and frames resume.
  APPARCH_CHECK(player.play().ok());
  player.pause();
  APPARCH_CHECK(player.state() == application::PlaybackState::kPaused);
  const int before = frames.load();
  APPARCH_CHECK(player.seek(400).ok());
  APPARCH_CHECK(player.state() == application::PlaybackState::kPaused);
  APPARCH_CHECK_EQ(frames.load(), before);
  APPARCH_CHECK(player.play().ok());
  APPARCH_CHECK(wait_for_state(player, application::PlaybackState::kEnded));
  APPARCH_CHECK(frames.load() > before);
  APPARCH_CHECK_EQ(audio_observer->open_count(), 1);
}

APPARCH_TEST_CASE("media player seek returns while decoder is blocked") {
  auto source = std::make_unique<BlockingReadSource>();
  BlockingReadSource* source_observer = source.get();
  application::MediaPlayer player(std::move(source),
                                  std::make_unique<FakeAudioOutput>());
  APPARCH_CHECK(player.play().ok());
  APPARCH_CHECK(source_observer->wait_until_reading());

  const auto start = std::chrono::steady_clock::now();
  const auto seeked = player.seek(200);
  const auto elapsed =
      std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::steady_clock::now() - start)
          .count();
  APPARCH_CHECK(seeked.ok());
  APPARCH_CHECK(elapsed < 200);
  APPARCH_CHECK_EQ(player.position_ms(), std::int64_t(200));
  APPARCH_CHECK(player.state() == application::PlaybackState::kPlaying);
  APPARCH_CHECK(wait_for_state(player, application::PlaybackState::kEnded));
}

APPARCH_TEST_CASE("media player seek stop and volume") {
  auto frames = std::make_shared<std::vector<std::int64_t>>();
  std::mutex log_mutex;
  auto audio = std::make_unique<FakeAudioOutput>();
  FakeAudioOutput* audio_observer = audio.get();

  application::MediaPlayer player(std::make_unique<FakeMediaSource>(),
                                  std::move(audio));
  player.set_video_frame_handler([&](const platform::MediaFrame& frame,
                                    std::uint64_t /*session*/) {
    std::lock_guard<std::mutex> lock(log_mutex);
    frames->push_back(frame.timestamp_ms);
  });

  player.set_volume(0.25);
  APPARCH_CHECK_EQ(player.volume(), 0.25);
  APPARCH_CHECK_EQ(audio_observer->volume(), 0.25);

  const foundation::Result<void> started = player.play();
  APPARCH_CHECK(started.ok());
  APPARCH_CHECK(wait_for_state(player, application::PlaybackState::kEnded));

  const foundation::Result<void> moved = player.seek(200);
  APPARCH_CHECK(moved.ok());
  APPARCH_CHECK_EQ(player.position_ms(), std::int64_t(200));
  APPARCH_CHECK(player.state() == application::PlaybackState::kStopped);

  const foundation::Result<void> replayed = player.play();
  APPARCH_CHECK(replayed.ok());
  APPARCH_CHECK(wait_for_state(player, application::PlaybackState::kEnded));
  std::vector<std::int64_t> replayed_frames;
  {
    std::lock_guard<std::mutex> lock(log_mutex);
    replayed_frames = *frames;
  }
  APPARCH_CHECK_EQ(replayed_frames.size(), std::size_t(5));
  if (replayed_frames.size() == 5) {
    APPARCH_CHECK_EQ(replayed_frames[3], std::int64_t(200));
    APPARCH_CHECK_EQ(replayed_frames[4], std::int64_t(400));
  }

  player.stop();
  APPARCH_CHECK_EQ(player.position_ms(), std::int64_t(0));
  APPARCH_CHECK(player.state() == application::PlaybackState::kStopped);
}

// The view is the only thing a front end should render from: it must carry the
// state, ready-to-display text, and a session token that matches the frames.
APPARCH_TEST_CASE("media player publishes view and session tokens") {
  application::MediaPlayer player(std::make_unique<FakeMediaSource>(),
                                  std::make_unique<FakeAudioOutput>());

  std::mutex mutex;
  std::vector<application::PlayerView> views;
  std::vector<std::uint64_t> frame_sessions;
  player.set_view_handler([&](const application::PlayerView& state) {
    std::lock_guard<std::mutex> lock(mutex);
    views.push_back(state);
  });
  player.set_video_frame_handler(
      [&](const platform::MediaFrame&, std::uint64_t session) {
        std::lock_guard<std::mutex> lock(mutex);
        frame_sessions.push_back(session);
      });

  // install() already bumped the session once.
  const std::uint64_t initial_session = player.session();
  APPARCH_CHECK(initial_session > 0);

  APPARCH_CHECK(player.play().ok());
  APPARCH_CHECK(wait_for_state(player, application::PlaybackState::kEnded));

  {
    std::lock_guard<std::mutex> lock(mutex);
    APPARCH_CHECK(!views.empty());
    APPARCH_CHECK(!frame_sessions.empty());
    if (!views.empty()) {
      const application::PlayerView& last = views.back();
      APPARCH_CHECK(last.state == application::PlaybackState::kEnded);
      APPARCH_CHECK(last.duration_known);
      APPARCH_CHECK(!last.position_text.empty());
      APPARCH_CHECK_EQ(last.duration_text, std::string("0:00"));
      APPARCH_CHECK_EQ(last.session, initial_session);
    }
    // Frames produced before any seek carry the session the view expects.
    for (const std::uint64_t session : frame_sessions) {
      APPARCH_CHECK_EQ(session, initial_session);
    }
  }

  // A seek invalidates queued frames by bumping the token.
  APPARCH_CHECK(player.seek(200).ok());
  APPARCH_CHECK(player.session() != initial_session);

  player.set_view_handler(nullptr);
  player.set_video_frame_handler(nullptr);
}
