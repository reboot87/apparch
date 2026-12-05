#pragma once

#include <chrono>
#include <cstdint>
#include <utility>

namespace apparch::foundation {

// RAII wall-clock timer. Captures elapsed milliseconds on construction and can
// be queried mid-life; a ScopedStopwatch also logs/flushes on destruction via
// a user-supplied callback (no logging dependency in this header).
class Stopwatch {
 public:
  Stopwatch() : start_(now()) {}

  std::int64_t elapsed_millis() const { return now() - start_; }
  double elapsed_seconds() const {
    return static_cast<double>(elapsed_millis()) / 1000.0;
  }
  void reset() { start_ = now(); }

 private:
  static std::int64_t now() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
  }
  std::int64_t start_;
};

template <typename F>
class ScopedStopwatch {
 public:
  explicit ScopedStopwatch(F on_finish) : on_finish_(std::move(on_finish)) {}
  ~ScopedStopwatch() { on_finish_(watch_.elapsed_millis()); }
  ScopedStopwatch(const ScopedStopwatch&) = delete;
  ScopedStopwatch& operator=(const ScopedStopwatch&) = delete;

 private:
  Stopwatch watch_;
  F on_finish_;
};

template <typename F>
ScopedStopwatch<F> make_scoped_stopwatch(F on_finish) {
  return ScopedStopwatch<F>(std::move(on_finish));
}

}  // namespace apparch::foundation
