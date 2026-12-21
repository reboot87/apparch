#pragma once

// Bounded, caller-driven playout buffer for decoded media samples. It absorbs
// network jitter by holding the first sample for `target_delay_ms`, orders
// samples by their media timestamp, drops late arrivals, and conceals a single
// missing frame by repeating the previous video frame or inserting silence.
//
// No threads and no wall-clock reads: the caller passes the current monotonic
// time to next(), which makes the whole component deterministic to test. Both
// MediaSource and its tests drive it in the same way.

#include <cstddef>
#include <cstdint>
#include <deque>
#include <optional>

#include "platform/media_types.hpp"

namespace apparch::platform {

struct JitterBufferOptions {
  // Extra delay applied before the first sample plays, giving late packets a
  // chance to arrive. 0 disables deliberate buffering (pure ordering).
  int target_delay_ms = 40;
  // Samples whose timestamp is older than the last played sample are dropped.
  int max_delay_ms = 200;
  // Upper bound on queued samples. Overflow drops the oldest sample.
  std::size_t capacity = 64U;
  // Nominal spacing used to synthesize a concealed frame after a gap.
  int frame_interval_ms = 33;
  bool conceal_video = true;
  bool conceal_audio = true;
};

class JitterBuffer final {
 public:
  explicit JitterBuffer(JitterBufferOptions options = {});

  // Inserts a sample stamped with `timestamp_ms`. Returns false when the
  // sample is older than the last played timestamp (a late arrival) and is
  // therefore discarded. End-of-stream samples are rejected by push().
  bool push(const MediaSample& sample, std::int64_t timestamp_ms);

  // Returns the next sample that is due at `now_ms` (monotonic milliseconds),
  // or nullopt when the buffer is empty or the head is still too early.
  std::optional<MediaSample> next(std::int64_t now_ms);

  // Wall-clock time (same monotonic ms clock passed to next()) at which the
  // head sample becomes due, or nullopt when the buffer is empty. Lets a
  // blocking caller cap its receive timeout so it wakes up to play out.
  std::optional<std::int64_t> next_due_ms() const noexcept;

  // Clears all queued and concealed samples and resets timing/estimates.
  void reset();

  std::size_t pending() const noexcept;
  std::uint64_t dropped_late() const noexcept { return dropped_late_; }
  std::uint64_t dropped_overflow() const noexcept { return dropped_overflow_; }
  std::uint64_t concealed() const noexcept { return concealed_; }

 private:
  struct Entry {
    MediaSample sample;
    std::int64_t timestamp_ms = 0;
  };

  JitterBufferOptions options_;
  std::deque<Entry> queue_;
  bool have_base_ = false;
  std::int64_t base_wall_ms_ = 0;
  std::int64_t base_timestamp_ms_ = 0;
  bool have_played_ = false;
  std::int64_t last_played_timestamp_ms_ = 0;
  std::uint64_t dropped_late_ = 0U;
  std::uint64_t dropped_overflow_ = 0U;
  std::uint64_t concealed_ = 0U;
};

}  // namespace apparch::platform
