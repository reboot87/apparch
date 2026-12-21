// Caller-driven playout buffer: ordering, delay, late drops and concealment.
#include "support/test_helpers.hpp"

#include <cstdint>

#include "foundation/diagnostics/test.hpp"
#include "platform/jitter_buffer.hpp"

namespace {

using apparch::platform::JitterBuffer;
using apparch::platform::JitterBufferOptions;
using apparch::platform::MediaSample;
using apparch::platform::SampleKind;

MediaSample video(std::int64_t timestamp_ms, int tag) {
  MediaSample sample;
  sample.kind = SampleKind::kVideo;
  sample.video.timestamp_ms = timestamp_ms;
  sample.video.width = 4;
  sample.video.height = 4;
  sample.video.pixels.assign(static_cast<std::size_t>(tag), 0U);
  return sample;
}

MediaSample audio(std::int64_t timestamp_ms) {
  MediaSample sample;
  sample.kind = SampleKind::kAudio;
  sample.audio.timestamp_ms = timestamp_ms;
  sample.audio.sample_rate = 8000;
  sample.audio.channels = 1;
  sample.audio.samples = {1, 2, 3, 4};
  return sample;
}

}  // namespace

APPARCH_TEST_CASE("JitterBuffer orders samples by timestamp and applies target delay") {
  JitterBufferOptions options;
  options.target_delay_ms = 40;
  options.frame_interval_ms = 100;
  JitterBuffer buffer(options);
  buffer.push(video(200, 2), 200);
  buffer.push(video(100, 1), 100);  // arrives late but before playout
  APPARCH_CHECK_EQ(buffer.pending(), std::size_t{2});

  // First next() establishes the wall-clock base at t=1000; the head (ts=100)
  // is due at 1000+40=1040.
  APPARCH_CHECK(!buffer.next(1000).has_value());
  APPARCH_CHECK(!buffer.next(1039).has_value());
  auto first = buffer.next(1040);
  APPARCH_CHECK(first.has_value());
  if (first) APPARCH_CHECK_EQ(first->video.pixels.size(), std::size_t{1});
  // Second sample (ts=200) is due 100ms later.
  auto second = buffer.next(1139);
  APPARCH_CHECK(!second.has_value());
  second = buffer.next(1140);
  APPARCH_CHECK(second.has_value());
  if (second) APPARCH_CHECK_EQ(second->video.pixels.size(), std::size_t{2});
}

APPARCH_TEST_CASE("JitterBuffer drops late arrivals") {
  JitterBufferOptions options;
  options.target_delay_ms = 0;
  options.frame_interval_ms = 100;
  JitterBuffer buffer(options);
  buffer.push(video(100, 1), 100);
  auto first = buffer.next(1000);
  APPARCH_CHECK(first.has_value());
  // A sample older than the last played timestamp is discarded.
  APPARCH_CHECK(!buffer.push(video(50, 0), 50));
  APPARCH_CHECK_EQ(buffer.dropped_late(), std::uint64_t{1});
  APPARCH_CHECK(buffer.push(video(150, 2), 150));
}

APPARCH_TEST_CASE("JitterBuffer conceals a missing video frame") {
  JitterBufferOptions options;
  options.target_delay_ms = 0;
  options.frame_interval_ms = 33;
  JitterBuffer buffer(options);
  buffer.push(video(0, 1), 0);
  buffer.push(video(200, 2), 200);  // gap of 200ms => one concealed frame
  APPARCH_CHECK(buffer.next(1000).has_value());  // ts=0, establishes base
  APPARCH_CHECK(!buffer.next(1032).has_value());  // filler ts=33 not due yet
  auto concealed = buffer.next(1033);
  APPARCH_CHECK(concealed.has_value());
  if (concealed) {
    APPARCH_CHECK_EQ(concealed->kind, SampleKind::kVideo);
    APPARCH_CHECK_EQ(concealed->video.timestamp_ms, 33);
  }
  auto real = buffer.next(1200);
  APPARCH_CHECK(real.has_value());
  if (real) APPARCH_CHECK_EQ(real->video.timestamp_ms, 200);
  APPARCH_CHECK_EQ(buffer.concealed(), std::uint64_t{1});
}

APPARCH_TEST_CASE("JitterBuffer inserts silence for a missing audio frame") {
  JitterBufferOptions options;
  options.target_delay_ms = 0;
  options.frame_interval_ms = 20;
  JitterBuffer buffer(options);
  buffer.push(audio(0), 0);
  buffer.push(audio(100), 100);
  APPARCH_CHECK(buffer.next(1000).has_value());  // establishes base
  APPARCH_CHECK(!buffer.next(1019).has_value());
  auto silence = buffer.next(1020);  // filler ts=20
  APPARCH_CHECK(silence.has_value());
  if (silence) {
    APPARCH_CHECK_EQ(silence->kind, SampleKind::kAudio);
    APPARCH_CHECK_EQ(silence->audio.timestamp_ms, 20);
    // 8000 Hz, 1 channel, 20 ms => 320 bytes of zeroed PCM.
    APPARCH_CHECK_EQ(silence->audio.samples.size(), std::size_t{320});
    bool all_zero = true;
    for (std::uint8_t value : silence->audio.samples) all_zero &= value == 0U;
    APPARCH_CHECK(all_zero);
  }
}

APPARCH_TEST_CASE("JitterBuffer enforces capacity and reset") {
  JitterBufferOptions options;
  options.target_delay_ms = 0;
  options.capacity = 3U;
  JitterBuffer buffer(options);
  for (int index = 0; index < 5; ++index) {
    buffer.push(video(index * 10, index), index * 10);
  }
  APPARCH_CHECK_EQ(buffer.pending(), std::size_t{3});
  APPARCH_CHECK_EQ(buffer.dropped_overflow(), std::uint64_t{2});
  buffer.reset();
  APPARCH_CHECK_EQ(buffer.pending(), std::size_t{0});
  APPARCH_CHECK_EQ(buffer.dropped_overflow(), std::uint64_t{0});
}
