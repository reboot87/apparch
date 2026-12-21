#include "platform/jitter_buffer.hpp"

#include <algorithm>
#include <utility>

namespace apparch::platform {

JitterBuffer::JitterBuffer(JitterBufferOptions options)
    : options_(std::move(options)) {}

bool JitterBuffer::push(const MediaSample& sample, std::int64_t timestamp_ms) {
  if (sample.kind != SampleKind::kVideo && sample.kind != SampleKind::kAudio) {
    return false;
  }
  if (have_played_ && timestamp_ms < last_played_timestamp_ms_) {
    ++dropped_late_;
    return false;
  }
  if (options_.max_delay_ms > 0 && have_played_ &&
      timestamp_ms - last_played_timestamp_ms_ > options_.max_delay_ms) {
    // A future sample impossibly far ahead (e.g. a bad timestamp) is dropped
    // rather than freezing playout while waiting for the gap to close.
    ++dropped_late_;
    return false;
  }
  // Gap concealment is decided at insert time against the previous queued
  // sample, so a single gap produces exactly one filler no matter how many
  // times next() is called.
  if (!queue_.empty() &&
      timestamp_ms - queue_.back().timestamp_ms >
          2 * options_.frame_interval_ms) {
    const std::int64_t filler_timestamp =
        queue_.back().timestamp_ms + options_.frame_interval_ms;
    MediaSample filler;
    if (sample.kind == SampleKind::kVideo && options_.conceal_video) {
      filler.kind = SampleKind::kVideo;
      filler.video.timestamp_ms = filler_timestamp;
      filler.video.width = sample.video.width;
      filler.video.height = sample.video.height;
      filler.video.pixels.assign(sample.video.pixels.size(), 0U);
    } else if (sample.kind == SampleKind::kAudio && options_.conceal_audio) {
      filler.kind = SampleKind::kAudio;
      filler.audio.sample_rate = sample.audio.sample_rate;
      filler.audio.channels = sample.audio.channels;
      filler.audio.timestamp_ms = filler_timestamp;
      const int bytes_per_second =
          sample.audio.sample_rate * sample.audio.channels * 2;
      const int bytes = bytes_per_second * options_.frame_interval_ms / 1000;
      filler.audio.samples.assign(static_cast<std::size_t>(std::max(0, bytes)),
                                  0U);
    }
    if (filler.kind != SampleKind::kEndOfStream) {
      queue_.push_back(Entry{filler, filler_timestamp});
      ++concealed_;
    }
  }
  Entry entry{sample, timestamp_ms};
  auto position = std::upper_bound(
      queue_.begin(), queue_.end(), timestamp_ms,
      [](std::int64_t value, const Entry& item) {
        return value < item.timestamp_ms;
      });
  queue_.insert(position, std::move(entry));
  if (queue_.size() > options_.capacity) {
    queue_.pop_front();
    ++dropped_overflow_;
  }
  return true;
}

std::optional<MediaSample> JitterBuffer::next(std::int64_t now_ms) {
  if (queue_.empty()) return std::nullopt;

  if (!have_base_) {
    have_base_ = true;
    base_wall_ms_ = now_ms;
    base_timestamp_ms_ = queue_.front().timestamp_ms;
  }
  const std::int64_t due =
      base_wall_ms_ + (queue_.front().timestamp_ms - base_timestamp_ms_) +
      options_.target_delay_ms;
  if (now_ms < due) return std::nullopt;

  Entry entry = queue_.front();
  queue_.pop_front();
  last_played_timestamp_ms_ = entry.timestamp_ms;
  have_played_ = true;
  return entry.sample;
}

std::optional<std::int64_t> JitterBuffer::next_due_ms() const noexcept {
  if (queue_.empty()) return std::nullopt;
  if (!have_base_) return std::nullopt;  // base is set on the first next()
  return base_wall_ms_ +
         (queue_.front().timestamp_ms - base_timestamp_ms_) +
         options_.target_delay_ms;
}

void JitterBuffer::reset() {
  queue_.clear();
  have_base_ = false;
  base_wall_ms_ = 0;
  base_timestamp_ms_ = 0;
  have_played_ = false;
  last_played_timestamp_ms_ = 0;
  dropped_late_ = 0U;
  dropped_overflow_ = 0U;
  concealed_ = 0U;
}

std::size_t JitterBuffer::pending() const noexcept { return queue_.size(); }

}  // namespace apparch::platform
