#pragma once

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace apparch::foundation {

namespace detail {
// Observation state shared by histogram and summary series. Updated under a
// per-counter mutex; a snapshot copies it out for lock-free export.
struct HistogramState {
  std::mutex mutex;
  std::vector<double> bounds;    // explicit upper bounds, ascending
  std::vector<std::uint64_t> counts;  // cumulative counts, size == bounds.size()
  double sum = 0.0;
  std::uint64_t count = 0U;
};

// shared_ptr so the registry can rehash without moving an atomic (non-movable).
struct MetricCounter {
  std::atomic<std::int64_t> value{0};
  enum class Kind : std::uint8_t { kCounter, kGauge, kHistogram, kSummary };
  Kind kind = Kind::kCounter;
  std::string name;
  std::vector<std::pair<std::string, std::string>> labels;
  std::shared_ptr<HistogramState> histogram;
};
using MetricCounterPtr = std::shared_ptr<MetricCounter>;
}  // namespace detail

// Instrument kind used by exporters. `increment()` creates a counter, `set()`
// marks a gauge, `observe()` creates a histogram. The last operation on an
// existing metric family determines its kind.
enum class MetricKind : std::uint8_t {
  kCounter,
  kGauge,
  kHistogram,
  kSummary
};

// Point-in-time view of a histogram/summary series: cumulative bucket counts
// (`counts[i]` = observations <= bounds[i]), plus sum and total count.
struct HistogramSnapshot {
  std::vector<double> bounds;
  std::vector<std::uint64_t> counts;
  double sum = 0.0;
  std::uint64_t count = 0U;
};

// One dimension of a labelled metric, e.g. {method, GET}. Labels are
// sorted by key before storage and export so snapshots are deterministic.
struct MetricLabel {
  std::string key;
  std::string value;
};
using MetricLabels = std::vector<MetricLabel>;

// Thread-safe named counters/gauges for lightweight instrumentation. Ownership
// is explicit: create one instance at a composition root and inject it where
// metrics are needed. Snapshots give consistent point-in-time views. No
// third-party dependency and no dynamic allocation on the hot increment path.
class MetricsRegistry {
 public:
  struct Snapshot {
    std::string name;
    std::int64_t value;
    MetricKind kind = MetricKind::kCounter;
    MetricLabels labels;
    // Set only for kHistogram/kSummary series.
    std::optional<HistogramSnapshot> histogram;
  };

  void increment(std::string_view name, std::int64_t by = 1);
  void set(std::string_view name, std::int64_t value);
  std::int64_t get(std::string_view name);
  std::vector<Snapshot> snapshot();
  void clear();

  // Labelled variants. Each distinct (name, labels) pair is its own series;
  // labels are sorted by key. Callers that need no dimensions use the plain
  // overloads above and get a label-less series with the same key as before.
  void increment(std::string_view name, const MetricLabels& labels,
                 std::int64_t by = 1);
  void set(std::string_view name, const MetricLabels& labels,
           std::int64_t value);
  std::int64_t get(std::string_view name, const MetricLabels& labels);

  // Histogram/summary observations. `observe` records a value into explicit
  // buckets; `observe_summary` records into φ buckets for quantile estimation.
  // Both use a default bucket set unless `define_buckets` was called first.
  void observe(std::string_view name, double value, bool summary = false);
  void observe(std::string_view name, const MetricLabels& labels, double value,
               bool summary = false);
  // Sets the bucket boundaries for a (name, labels) series. Call before the
  // first observation; later calls replace the bounds and reset counts.
  void define_buckets(std::string_view name, const MetricLabels& labels,
                      std::vector<double> bounds);

 private:
  detail::MetricCounterPtr counter_for(
      std::string_view name, const MetricLabels& labels,
      detail::MetricCounter::Kind kind, bool update_kind);
  std::mutex mutex_;
  std::unordered_map<std::string, detail::MetricCounterPtr> counters_;
};

}  // namespace apparch::foundation
