#pragma once

#include <cstddef>
#include <cstdint>

namespace apparch::domain {

// Playback state machine vocabulary. It lives in the domain layer because it is
// pure policy: no decoder, no audio device, no window.
enum class PlaybackState { kStopped, kPlaying, kPaused, kEnded, kError };

// What the player should do with the frame at the front of its queue.
enum class FrameDecision { kDeliver, kWait, kDropStale, kDropFuture };

// Tuning for audio/video synchronisation. Defaults match the player: a frame
// more than 50 ms behind the audio clock is stale, one more than 2 s ahead is
// bogus (seen after long seeks on some MP4 sources).
struct SyncPolicy {
  std::int64_t late_tolerance_ms = 50;
  std::int64_t max_lead_ms = 2000;
  bool drop_enabled = true;
};

// Pure decision: no clock, no queue, no I/O. `queued` counts the frames
// waiting, including the one at the front. `force` is used at end of stream to
// flush the last frame even when it is still early.
//
// Rules, in order:
//  1. far ahead of the clock         -> drop, it cannot belong to this position
//  2. stale and another frame queued -> drop, a newer frame will cover it
//  3. still in the future            -> wait
//  4. otherwise                      -> deliver
//
// The last available frame is always shown even when stale, so the view never
// goes black while audio keeps playing.
inline FrameDecision decide_frame(std::int64_t frame_ms,
                                  std::int64_t clock_ms,
                                  std::size_t queued,
                                  const SyncPolicy& policy,
                                  bool force) noexcept {
  if (frame_ms > clock_ms + policy.max_lead_ms) {
    return FrameDecision::kDropFuture;
  }
  if (policy.drop_enabled && queued > 1 &&
      frame_ms + policy.late_tolerance_ms < clock_ms) {
    return FrameDecision::kDropStale;
  }
  if (!force && clock_ms < frame_ms) {
    return FrameDecision::kWait;
  }
  return FrameDecision::kDeliver;
}

}  // namespace apparch::domain
