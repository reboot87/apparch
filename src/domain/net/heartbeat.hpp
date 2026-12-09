#pragma once

#include <algorithm>
#include <cstdint>

namespace apparch::domain {

// Liveness policy for a connected peer. TCP tells you when the peer's machine
// vanishes only after minutes of retransmits, so a link that carries
// interactive traffic needs its own keepalive: send a ping when the link has
// been quiet, and declare the peer dead when nothing at all has arrived for
// several intervals.
//
// Time is always passed in by the caller (a monotonic millisecond counter), so
// the monitor is a pure state machine and tests can walk it by hand.
struct HeartbeatPolicy {
  // Quiet time after which we send a ping.
  std::int64_t interval_ms = 1000;
  // Hard deadline for declaring the peer dead, measured from the last inbound
  // byte of any kind. 0 means "derive it from interval_ms * missed_limit".
  std::int64_t timeout_ms = 0;
  // When timeout_ms is 0, the deadline is interval_ms * missed_limit.
  int missed_limit = 5;
};

// What the owner of the link should do after poll().
//   kNone        nothing; either the link is fresh or we are waiting
//   kSendPing    the link has been quiet for one interval
//   kPeerDead    nothing arrived within the deadline; close and reconnect
enum class HeartbeatAction { kNone, kSendPing, kPeerDead };

// Pure liveness state machine.
//
// Two clocks matter and they are deliberately separate:
//   * `last_inbound_` -- any byte from the peer, including application data.
//     Application traffic proves the peer is alive just as well as a pong does,
//     so a busy chat session never sends needless pings.
//   * `last_ping_`    -- when we last sent a ping, used only to avoid flooding.
class HeartbeatMonitor {
 public:
  explicit HeartbeatMonitor(HeartbeatPolicy policy = {}) : policy_(policy) {}

  // Arms the monitor. Call once the link is established.
  void start(std::int64_t now_ms) {
    started_ = true;
    last_inbound_ = now_ms;
    last_ping_ = now_ms;
    rtt_ms_ = -1;
    pings_ = 0;
    pongs_ = 0;
  }

  void stop() { started_ = false; }

  // Any inbound byte. Refreshes the deadline and, if we had a ping outstanding,
  // records the round trip.
  void on_inbound(std::int64_t now_ms) {
    last_inbound_ = now_ms;
    if (ping_outstanding_) {
      ping_outstanding_ = false;
      rtt_ms_ = static_cast<std::int64_t>(now_ms - last_ping_);
      ++pongs_;
    }
  }

  // Inbound application payload. Same effect as on_inbound; separate name so
  // the caller's intent is visible at the call site.
  void on_activity(std::int64_t now_ms) { on_inbound(now_ms); }

  // Evaluates the link. Returns at most one action per call; callers loop on
  // their own timer tick.
  HeartbeatAction poll(std::int64_t now_ms) {
    if (!started_) return HeartbeatAction::kNone;

    const std::int64_t deadline = timeout_ms();
    if (deadline > 0 && now_ms - last_inbound_ >= deadline) {
      return HeartbeatAction::kPeerDead;
    }

    const std::int64_t interval = std::max<std::int64_t>(policy_.interval_ms, 1);
    if (now_ms - last_inbound_ >= interval && now_ms - last_ping_ >= interval) {
      last_ping_ = now_ms;
      ping_outstanding_ = true;
      ++pings_;
      return HeartbeatAction::kSendPing;
    }
    return HeartbeatAction::kNone;
  }

  // Effective deadline in milliseconds; 0 disables the timeout entirely.
  std::int64_t timeout_ms() const {
    if (policy_.timeout_ms > 0) return policy_.timeout_ms;
    if (policy_.missed_limit <= 0) return 0;
    return std::max<std::int64_t>(policy_.interval_ms, 1) *
           static_cast<std::int64_t>(policy_.missed_limit);
  }

  bool started() const noexcept { return started_; }
  std::int64_t last_inbound_ms() const noexcept { return last_inbound_; }
  std::int64_t last_rtt_ms() const noexcept { return rtt_ms_; }
  int pings_sent() const noexcept { return pings_; }
  int pongs_seen() const noexcept { return pongs_; }
  const HeartbeatPolicy& policy() const noexcept { return policy_; }

 private:
  HeartbeatPolicy policy_{};
  bool started_ = false;
  bool ping_outstanding_ = false;
  std::int64_t last_inbound_ = 0;
  std::int64_t last_ping_ = 0;
  std::int64_t rtt_ms_ = -1;
  int pings_ = 0;
  int pongs_ = 0;
};

}  // namespace apparch::domain
