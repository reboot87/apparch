#pragma once

// Deterministic media sources and audio sinks for the player tests. They
// implement the platform ports so the player can be driven without a decoder,
// a sound device or real time.

#include <atomic>
#include <chrono>
#include <cstdint>
#include <thread>

#include "application/media_player.hpp"
#include "foundation/core/result.hpp"
#include "platform/audio_output.hpp"
#include "platform/media_source.hpp"

namespace apparch::test_support {

// Short names keep the fixtures readable; the using-declarations stay local to
// this namespace instead of leaking a using-directive into every test file.
using platform::AudioFrame;
using platform::AudioOutput;
using platform::MediaInfo;
using platform::MediaSample;
using platform::MediaSource;
using platform::SampleKind;

// Deterministic media source: three video frames and three 200 ms audio
// frames. Using a fake clock keeps the player tests fast and offline.
class FakeMediaSource : public MediaSource {
 public:
  FakeMediaSource() {
    info_.duration_ms = 600;
    info_.width = 16;
    info_.height = 16;
    info_.sample_rate = 1000;
    info_.channels = 2;
    info_.has_video = true;
    info_.has_audio = true;
  }

  const MediaInfo& info() const noexcept override { return info_; }

  foundation::Result<MediaSample> read_next() override {
    if (index_ >= 6) {
      MediaSample done;
      done.kind = SampleKind::kEndOfStream;
      return done;
    }
    MediaSample sample;
    if (index_ % 2 == 0) {
      sample.kind = SampleKind::kVideo;
      sample.video.timestamp_ms = (index_ / 2) * 200;
      sample.video.width = info_.width;
      sample.video.height = info_.height;
      sample.video.pixels.assign(
          static_cast<std::size_t>(info_.width * info_.height * 4), 0x40);
    } else {
      sample.kind = SampleKind::kAudio;
      sample.audio.timestamp_ms = (index_ / 2) * 200;
      sample.audio.sample_rate = info_.sample_rate;
      sample.audio.channels = info_.channels;
      sample.audio.samples.assign(
          static_cast<std::size_t>(200 * info_.sample_rate / 1000 *
                                   info_.channels * 2),
          0);
    }
    ++index_;
    return sample;
  }

  foundation::Result<void> seek(std::int64_t position_ms) override {
    if (position_ms < 0) {
      position_ms = 0;
    }
    index_ = static_cast<std::size_t>(
        std::min<std::int64_t>(6, (position_ms / 200) * 2));
    return foundation::Result<void>();
  }

 private:
  MediaInfo info_;
  std::size_t index_ = 0;
};

// Simulates the asynchronous Source Reader returning "no sample yet" before
// the first real frame.
class TimeoutMediaSource final : public FakeMediaSource {
 public:
  foundation::Result<MediaSample> read_next() override {
    if (timeouts_ > 0) {
      --timeouts_;
      MediaSample sample;
      sample.kind = SampleKind::kTimeout;
      return sample;
    }
    return FakeMediaSource::read_next();
  }

 private:
  int timeouts_ = 5;
};

// Simulates a decoder blocked in ReadSample (seen on sparse MP4 files).
class BlockingReadSource final : public FakeMediaSource {
 public:
  foundation::Result<MediaSample> read_next() override {
    in_read_.store(true);
    if (block_once_.exchange(false)) {
      std::this_thread::sleep_for(std::chrono::milliseconds(400));
    }
    in_read_.store(false);
    return FakeMediaSource::read_next();
  }

  bool wait_until_reading() {
    for (int attempt = 0; attempt < 200; ++attempt) {
      if (in_read_.load()) return true;
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    return false;
  }

 private:
  std::atomic<bool> block_once_{true};
  std::atomic<bool> in_read_{false};
};

// Regression source: a video frame whose deadline is beyond the audio data
// available so far. Waiting for that deadline before reading more audio would
// deadlock the clock, because the fake (and WASAPI) clock only advances when
// another audio frame is written.
class FakeLateVideoSource final : public MediaSource {
 public:
  FakeLateVideoSource() {
    info_.duration_ms = 500;
    info_.sample_rate = 1000;
    info_.channels = 2;
    info_.has_video = true;
    info_.has_audio = true;
  }

  const MediaInfo& info() const noexcept override { return info_; }

  foundation::Result<MediaSample> read_next() override {
    if (index_ == 0) {
      ++index_;
      MediaSample sample;
      sample.kind = SampleKind::kVideo;
      sample.video.timestamp_ms = 300;
      sample.video.width = 4;
      sample.video.height = 4;
      sample.video.pixels.assign(4U * 4U * 4U, 0);
      return sample;
    }
    if (index_ <= 5) {
      const std::int64_t position =
          static_cast<std::int64_t>(index_ - 1) * 100;
      ++index_;
      MediaSample sample;
      sample.kind = SampleKind::kAudio;
      sample.audio.timestamp_ms = position;
      sample.audio.sample_rate = info_.sample_rate;
      sample.audio.channels = info_.channels;
      sample.audio.samples.assign(
          static_cast<std::size_t>(100 * info_.sample_rate / 1000 *
                                   info_.channels * 2),
          0);
      return sample;
    }
    MediaSample done;
    done.kind = SampleKind::kEndOfStream;
    return done;
  }

  foundation::Result<void> seek(std::int64_t position_ms) override {
    index_ = position_ms <= 0 ? 0 : 6;
    return foundation::Result<void>();
  }

 private:
  MediaInfo info_;
  std::size_t index_ = 0;
};

// Burst source: all video frames are decoded before any audio is written. A
// large audio block then jumps the clock past several queued frames, so the
// player must skip stale frames instead of replaying them after the sound.
class FakeBurstVideoSource final : public MediaSource {
 public:
  FakeBurstVideoSource() {
    info_.duration_ms = 200;
    info_.width = 4;
    info_.height = 4;
    info_.sample_rate = 1000;
    info_.channels = 2;
    info_.has_video = true;
    info_.has_audio = true;
  }

  const MediaInfo& info() const noexcept override { return info_; }

  foundation::Result<MediaSample> read_next() override {
    if (index_ < 4) {
      MediaSample sample;
      sample.kind = SampleKind::kVideo;
      sample.video.timestamp_ms = static_cast<std::int64_t>(index_) * 50;
      sample.video.width = info_.width;
      sample.video.height = info_.height;
      sample.video.pixels.assign(4U * 4U * 4U, 0);
      ++index_;
      return sample;
    }
    if (index_ == 4) {
      MediaSample sample;
      sample.kind = SampleKind::kAudio;
      sample.audio.timestamp_ms = 0;
      sample.audio.sample_rate = info_.sample_rate;
      sample.audio.channels = info_.channels;
      sample.audio.samples.assign(
          static_cast<std::size_t>(200 * info_.sample_rate / 1000 *
                                   info_.channels * 2),
          0);
      ++index_;
      return sample;
    }
    MediaSample done;
    done.kind = SampleKind::kEndOfStream;
    return done;
  }

  foundation::Result<void> seek(std::int64_t position_ms) override {
    index_ = position_ms <= 0 ? 0 : 5;
    return foundation::Result<void>();
  }

 private:
  MediaInfo info_;
  std::size_t index_ = 0;
};

class FakeAudioOutput : public AudioOutput {
 public:
  foundation::Result<void> open(int sample_rate, int channels) override {
    ++open_count_;
    sample_rate_ = sample_rate;
    channels_ = channels;
    written_frames_ = 0;
    return foundation::Result<void>();
  }

  foundation::Result<void> write(const AudioFrame& frame) override {
    if (frame.samples.empty() || channels_ == 0) {
      return foundation::Result<void>();
    }
    written_frames_ +=
        frame.samples.size() / (static_cast<std::size_t>(channels_) * 2U);
    return foundation::Result<void>();
  }

  std::int64_t position_ms() const override {
    if (sample_rate_ == 0) return 0;
    return static_cast<std::int64_t>(
        written_frames_ * 1000ULL / static_cast<std::uint64_t>(sample_rate_));
  }

  std::int64_t latency_ms() const override { return 0; }

  void reset() override { written_frames_ = 0; }
  void pause() override {}
  void resume() override {}
  void set_volume(double value) override { volume_ = value; }

  double volume() const noexcept { return volume_; }
  int open_count() const noexcept { return open_count_; }

 private:
  int sample_rate_ = 0;
  int channels_ = 0;
  int open_count_ = 0;
  std::uint64_t written_frames_ = 0;
  double volume_ = 1.0;
};

// Fake audio that takes real time to write, so seek/pause state checks cannot
// race with a playback that finishes in microseconds.
class SlowAudioOutput final : public FakeAudioOutput {
 public:
  foundation::Result<void> write(const AudioFrame& frame) override {
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    return FakeAudioOutput::write(frame);
  }
};

inline bool wait_for_state(application::MediaPlayer& player,
                           application::PlaybackState target) {
  for (int attempt = 0; attempt < 400; ++attempt) {
    if (player.state() == target) return true;
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  return false;
}

}  // namespace apparch::test_support
