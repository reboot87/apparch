#pragma once

#include <algorithm>
#include <cmath>
#include <cstdint>

namespace apparch::domain {

// Reconnect policy for outbound links. A client that loses its peer should not
// hammer the host in a tight loop, and it should not wait five minutes either.
// Exponential growth with a cap and a symmetric jitter is the standard answer:
// the cap bounds the recovery latency, the jitter stops a fleet of clients from
// retrying in lockstep after a host restart.
struct BackoffPolicy {
  std::int64_t initial_ms = 250;
  std::int64_t max_ms = 30000;
  // Growth factor per failed attempt. 2.0 doubles: 250, 500, 1000, ...
  double multiplier = 2.0;
  // Symmetric jitter as a fraction of the nominal delay: 0.2 means +/- 20%.
  double jitter = 0.2;
  // Give up after this many consecutive failures. 0 means retry forever.
  int max_attempts = 0;
};

// Pure backoff calculator. It holds a failure counter and nothing else, so the
// delay for any (policy, attempt) pair can be asserted exactly in tests.
//
// The jitter input is a caller-supplied number in [0, 1). Keeping the random
// source outside the domain layer means the policy stays deterministic and the
// same code runs under a fixed sequence in tests and under a real RNG at
// runtime.
class Backoff {
 public:
  explicit Backoff(BackoffPolicy policy = {}) : policy_(policy) {}

  // Nominal delay for the given zero-based attempt, before jitter.
  std::int64_t base_delay_ms(int attempt) const {
    if (attempt < 0) attempt = 0;
    const std::int64_t initial = std::max<std::int64_t>(policy_.initial_ms, 0);
    const std::int64_t cap = std::max<std::int64_t>(policy_.max_ms, initial);
    const double factor =
        std::pow(std::max(policy_.multiplier, 1.0), static_cast<double>(attempt));
    const double scaled = static_cast<double>(initial) * factor;
    if (!(scaled < static_cast<double>(cap))) return cap;
    return std::max<std::int64_t>(static_cast<std::int64_t>(scaled), 0);
  }

  // Delay with jitter applied. `random_unit` must be in [0, 1); values outside
  // are clamped so a sloppy caller cannot produce a negative or runaway delay.
  std::int64_t delay_ms(int attempt, double random_unit) const {
    const std::int64_t base = base_delay_ms(attempt);
    if (policy_.jitter <= 0.0) return base;

    double unit = random_unit;
    if (!(unit >= 0.0)) unit = 0.0;  // also catches NaN
    if (unit > 0.999999) unit = 0.999999;

    const double span = std::min(policy_.jitter, 1.0);
    // unit in [0,1) -> factor in [1 - span, 1 + span)
    const double factor = 1.0 - span + 2.0 * span * unit;
    const double value = static_cast<double>(base) * factor;
    if (value < 0.0) return 0;
    const std::int64_t cap =
        std::max<std::int64_t>(policy_.max_ms, policy_.initial_ms);
    // Jitter must not push the delay above the cap by more than its own span,
    // otherwise a capped link would still back off to absurd numbers.
    const std::int64_t ceiling =
        static_cast<std::int64_t>(static_cast<double>(cap) * (1.0 + span));
    return std::min<std::int64_t>(static_cast<std::int64_t>(value), ceiling);
  }

  // Delay for the next retry using the internal counter.
  std::int64_t next_delay_ms(double random_unit) const {
    return delay_ms(attempts_, random_unit);
  }

  // Called after a failed attempt.
  void record_failure() { ++attempts_; }
  // Called after a successful connection: the next outage starts from scratch.
  void reset() { attempts_ = 0; }

  int attempts() const noexcept { return attempts_; }

  bool exhausted() const noexcept {
    return policy_.max_attempts > 0 && attempts_ >= policy_.max_attempts;
  }

  const BackoffPolicy& policy() const noexcept { return policy_; }

 private:
  BackoffPolicy policy_{};
  int attempts_ = 0;
};

}  // namespace apparch::domain
