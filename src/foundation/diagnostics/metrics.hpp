#pragma once

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace apparch::foundation {

namespace detail {
// shared_ptr so the registry can rehash without moving an atomic (non-movable).
struct MetricCounter {
  std::atomic<std::int64_t> value{0};
};
using MetricCounterPtr = std::shared_ptr<MetricCounter>;
}  // namespace detail

// Thread-safe named counters/gauges for lightweight instrumentation. Registry
// is process-wide; snapshots give consistent point-in-time views. No third-party
// dependency and no dynamic allocation on the hot increment path.
class Metrics {
 public:
  struct Snapshot {
    std::string name;
    std::int64_t value;
  };

  static void increment(std::string_view name, std::int64_t by = 1);
  static void set(std::string_view name, std::int64_t value);
  static std::int64_t get(std::string_view name);
  static std::vector<Snapshot> snapshot();
  static void clear();
};

}  // namespace apparch::foundation
