#include "foundation/diagnostics/metrics.hpp"

#include <algorithm>
#include <utility>

namespace apparch::foundation {

namespace {

// Control characters cannot appear in a metric name or label under normal
// use, so they keep the composite key unambiguous without escaping.
constexpr char kLabelGroup = '\x1F';
constexpr char kLabelPair = '\x1E';
constexpr char kLabelSep = '\x1D';

std::vector<std::pair<std::string, std::string>> sorted_labels(
    const MetricLabels& labels) {
  std::vector<std::pair<std::string, std::string>> out;
  out.reserve(labels.size());
  for (const MetricLabel& label : labels) {
    out.emplace_back(label.key, label.value);
  }
  std::sort(out.begin(), out.end());
  return out;
}

std::string composite_key(
    std::string_view name,
    const std::vector<std::pair<std::string, std::string>>& labels) {
  if (labels.empty()) return std::string(name);
  std::string key(name);
  key.push_back(kLabelGroup);
  for (const auto& label : labels) {
    key += label.first;
    key.push_back(kLabelSep);
    key += label.second;
    key.push_back(kLabelPair);
  }
  return key;
}

}  // namespace

detail::MetricCounterPtr MetricsRegistry::counter_for(
    std::string_view name, const MetricLabels& labels,
    detail::MetricCounter::Kind kind, bool update_kind) {
  const auto sorted = sorted_labels(labels);
  const std::string key = composite_key(name, sorted);
  std::lock_guard<std::mutex> lock(mutex_);
  auto found = counters_.find(key);
  if (found == counters_.end()) {
    auto counter = std::make_shared<detail::MetricCounter>();
    counter->kind = kind;
    counter->name = std::string(name);
    counter->labels = sorted;
    found = counters_.emplace(key, std::move(counter)).first;
  } else if (update_kind) {
    found->second->kind = kind;
  }
  return found->second;
}

void MetricsRegistry::increment(std::string_view name, std::int64_t by) {
  increment(name, MetricLabels{}, by);
}

void MetricsRegistry::set(std::string_view name, std::int64_t value) {
  set(name, MetricLabels{}, value);
}

std::int64_t MetricsRegistry::get(std::string_view name) {
  return get(name, MetricLabels{});
}

void MetricsRegistry::increment(std::string_view name,
                                const MetricLabels& labels, std::int64_t by) {
  counter_for(name, labels, detail::MetricCounter::Kind::kCounter, false)
      ->value.fetch_add(by, std::memory_order_relaxed);
}

void MetricsRegistry::set(std::string_view name, const MetricLabels& labels,
                          std::int64_t value) {
  counter_for(name, labels, detail::MetricCounter::Kind::kGauge, true)
      ->value.store(value, std::memory_order_relaxed);
}

std::int64_t MetricsRegistry::get(std::string_view name,
                                  const MetricLabels& labels) {
  return counter_for(name, labels, detail::MetricCounter::Kind::kCounter, false)
      ->value.load(std::memory_order_relaxed);
}

std::vector<MetricsRegistry::Snapshot> MetricsRegistry::snapshot() {
  // Read names and values under the lock; a concurrent clear() cannot invalidate
  // them because we copy out immediately.
  std::lock_guard<std::mutex> lock(mutex_);
  std::vector<Snapshot> result;
  result.reserve(counters_.size());
  for (const auto& entry : counters_) {
    MetricLabels labels;
    labels.reserve(entry.second->labels.size());
    for (const auto& label : entry.second->labels) {
      labels.push_back(MetricLabel{label.first, label.second});
    }
    result.push_back(Snapshot{
        entry.second->name,
        entry.second->value.load(std::memory_order_relaxed),
        entry.second->kind == detail::MetricCounter::Kind::kCounter
            ? MetricKind::kCounter
            : MetricKind::kGauge,
        std::move(labels)});
  }
  return result;
}

void MetricsRegistry::clear() {
  std::lock_guard<std::mutex> lock(mutex_);
  counters_.clear();
}

}  // namespace apparch::foundation
