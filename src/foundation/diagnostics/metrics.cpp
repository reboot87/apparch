#include "foundation/diagnostics/metrics.hpp"

#include <utility>

namespace apparch::foundation {

detail::MetricCounterPtr MetricsRegistry::counter_for(
    std::string_view name, detail::MetricCounter::Kind kind,
    bool update_kind) {
  const std::string key(name);
  std::lock_guard<std::mutex> lock(mutex_);
  auto found = counters_.find(key);
  if (found == counters_.end()) {
    auto counter = std::make_shared<detail::MetricCounter>();
    counter->kind = kind;
    found = counters_.emplace(key, std::move(counter)).first;
  } else if (update_kind) {
    found->second->kind = kind;
  }
  return found->second;
}

void MetricsRegistry::increment(std::string_view name, std::int64_t by) {
  counter_for(name, detail::MetricCounter::Kind::kCounter, false)
      ->value.fetch_add(by, std::memory_order_relaxed);
}

void MetricsRegistry::set(std::string_view name, std::int64_t value) {
  counter_for(name, detail::MetricCounter::Kind::kGauge, true)
      ->value.store(value, std::memory_order_relaxed);
}

std::int64_t MetricsRegistry::get(std::string_view name) {
  return counter_for(name, detail::MetricCounter::Kind::kCounter, false)
      ->value.load(std::memory_order_relaxed);
}

std::vector<MetricsRegistry::Snapshot> MetricsRegistry::snapshot() {
  // Read names and values under the lock; a concurrent clear() cannot invalidate
  // them because we copy out immediately.
  std::lock_guard<std::mutex> lock(mutex_);
  std::vector<Snapshot> result;
  result.reserve(counters_.size());
  for (const auto& entry : counters_) {
    result.push_back(
        {entry.first, entry.second->value.load(std::memory_order_relaxed),
         entry.second->kind == detail::MetricCounter::Kind::kCounter
             ? MetricKind::kCounter
             : MetricKind::kGauge});
  }
  return result;
}

void MetricsRegistry::clear() {
  std::lock_guard<std::mutex> lock(mutex_);
  counters_.clear();
}

}  // namespace apparch::foundation
