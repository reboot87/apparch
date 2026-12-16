#pragma once

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace apparch::foundation {

namespace detail {
// shared_ptr so the registry can rehash without moving an atomic (non-movable).
struct MetricCounter {
  std::atomic<std::int64_t> value{0};
  enum class Kind : std::uint8_t { kCounter, kGauge };
  Kind kind = Kind::kCounter;
  std::string name;
  std::vector<std::pair<std::string, std::string>> labels;
};
using MetricCounterPtr = std::shared_ptr<MetricCounter>;
}  // namespace detail

// Instrument kind used by exporters. `increment()` creates a counter and
// `set()` marks a gauge; the last operation on an existing metric wins.
enum class MetricKind : std::uint8_t { kCounter, kGauge };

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

 private:
  detail::MetricCounterPtr counter_for(
      std::string_view name, const MetricLabels& labels,
      detail::MetricCounter::Kind kind, bool update_kind);
  std::mutex mutex_;
  std::unordered_map<std::string, detail::MetricCounterPtr> counters_;
};

}  // namespace apparch::foundation
