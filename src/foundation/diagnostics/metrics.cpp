#include "foundation/diagnostics/metrics.hpp"

namespace apparch::foundation {
namespace {

std::unordered_map<std::string, detail::MetricCounterPtr>& registry() {
  static std::unordered_map<std::string, detail::MetricCounterPtr> instance;
  return instance;
}

std::mutex& registry_mutex() {
  static std::mutex instance;
  return instance;
}

detail::MetricCounterPtr counter_for(std::string_view name) {
  const std::string key(name);
  std::lock_guard<std::mutex> lock(registry_mutex());
  auto& map = registry();
  auto found = map.find(key);
  if (found == map.end()) {
    found = map.emplace(key, std::make_shared<detail::MetricCounter>()).first;
  }
  return found->second;
}

}  // namespace

void Metrics::increment(std::string_view name, std::int64_t by) {
  counter_for(name)->value.fetch_add(by, std::memory_order_relaxed);
}

void Metrics::set(std::string_view name, std::int64_t value) {
  counter_for(name)->value.store(value, std::memory_order_relaxed);
}

std::int64_t Metrics::get(std::string_view name) {
  return counter_for(name)->value.load(std::memory_order_relaxed);
}

std::vector<Metrics::Snapshot> Metrics::snapshot() {
  // Read names and values under the lock; a concurrent clear() cannot invalidate
  // them because we copy out immediately.
  std::lock_guard<std::mutex> lock(registry_mutex());
  std::vector<Snapshot> result;
  result.reserve(registry().size());
  for (const auto& entry : registry()) {
    result.push_back(
        {entry.first, entry.second->value.load(std::memory_order_relaxed)});
  }
  return result;
}

void Metrics::clear() {
  std::lock_guard<std::mutex> lock(registry_mutex());
  registry().clear();
}

}  // namespace apparch::foundation
