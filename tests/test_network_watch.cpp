// Network change detection with an injected sampler so CI can simulate NIC
// changes deterministically. Snapshot comparison and debounce are covered.
#include "support/test_helpers.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "foundation/diagnostics/test.hpp"
#include "platform/network_watch.hpp"

namespace {

using apparch::platform::Endpoint;
using apparch::platform::NetworkSnapshot;
using apparch::platform::NetworkWatchOptions;
using apparch::platform::NetworkWatcher;

NetworkSnapshot snapshot_of(std::vector<std::string> hosts) {
  NetworkSnapshot snapshot;
  for (const std::string& host : hosts) snapshot.addresses.push_back({host, 0U});
  return snapshot;
}

}  // namespace

APPARCH_TEST_CASE("network snapshot sorts addresses and compares equal") {
  auto real = apparch::platform::network_snapshot();
  APPARCH_CHECK(real.ok());
  if (real.ok()) {
    // Sorted by host then port.
    for (std::size_t i = 1U; i < real.value().addresses.size(); ++i) {
      APPARCH_CHECK(real.value().addresses[i - 1U].host <=
                    real.value().addresses[i].host);
    }
  }

  NetworkSnapshot a = snapshot_of({"10.0.0.2", "192.168.1.5"});
  NetworkSnapshot b = snapshot_of({"192.168.1.5", "10.0.0.2"});
  // Not equal until sorted; network_snapshot() sorts, helper does not.
  APPARCH_CHECK(a != b);
  std::sort(a.addresses.begin(), a.addresses.end(),
            [](const Endpoint& l, const Endpoint& r) { return l.host < r.host; });
  std::sort(b.addresses.begin(), b.addresses.end(),
            [](const Endpoint& l, const Endpoint& r) { return l.host < r.host; });
  APPARCH_CHECK(a == b);
}

APPARCH_TEST_CASE("network watcher fires once after debounced address change") {
  NetworkSnapshot baseline = snapshot_of({"10.0.0.2"});
  NetworkSnapshot changed = snapshot_of({"10.0.0.2", "192.168.1.5"});
  std::atomic<int> sample_index{0};
  std::atomic<int> callbacks{0};

  NetworkWatchOptions options;
  options.debounce_samples = 2;
  options.sampler = [&]() -> apparch::foundation::Result<NetworkSnapshot> {
    // First call (constructor baseline) returns baseline; later calls return
    // the changed set.
    return sample_index.fetch_add(1U) == 0 ? baseline : changed;
  };

  NetworkWatcher watcher(
      [&](const NetworkSnapshot& previous, const NetworkSnapshot& current) {
        APPARCH_CHECK(previous.addresses.size() == 1U);
        APPARCH_CHECK(current.addresses.size() == 2U);
        callbacks.fetch_add(1U);
      },
      options);

  APPARCH_CHECK(watcher.snapshot().addresses.size() == 1U);
  APPARCH_CHECK(!watcher.check_now());  // first differing sample: debounce 1/2
  APPARCH_CHECK(callbacks.load() == 0);
  APPARCH_CHECK(watcher.check_now());   // second differing sample: fires
  APPARCH_CHECK(callbacks.load() == 1);
  APPARCH_CHECK(watcher.snapshot().addresses.size() == 2U);
  APPARCH_CHECK(!watcher.check_now());  // no further change
  APPARCH_CHECK(callbacks.load() == 1);
}

APPARCH_TEST_CASE("network watcher fires immediately with debounce 1") {
  NetworkSnapshot baseline = snapshot_of({"10.0.0.2"});
  NetworkSnapshot changed = snapshot_of({"172.16.0.9"});
  std::atomic<int> sample_index{0};
  std::atomic<int> callbacks{0};

  NetworkWatchOptions options;
  options.debounce_samples = 1;
  options.sampler = [&]() -> apparch::foundation::Result<NetworkSnapshot> {
    return sample_index.fetch_add(1U) == 0 ? baseline : changed;
  };
  NetworkWatcher watcher(
      [&](const NetworkSnapshot&, const NetworkSnapshot&) {
        callbacks.fetch_add(1U);
      },
      options);

  APPARCH_CHECK(watcher.check_now());
  APPARCH_CHECK(callbacks.load() == 1);
}

APPARCH_TEST_CASE("network watcher background thread detects a simulated change") {
  NetworkSnapshot baseline = snapshot_of({"10.0.0.2"});
  NetworkSnapshot changed = snapshot_of({"10.0.0.2", "192.168.1.5"});
  std::atomic<bool> flip{false};
  std::atomic<int> callbacks{0};

  NetworkWatchOptions options;
  options.poll_interval_ms = 10;
  options.debounce_samples = 1;
  options.sampler = [&]() -> apparch::foundation::Result<NetworkSnapshot> {
    return flip.load() ? changed : baseline;
  };
  NetworkWatcher watcher(
      [&](const NetworkSnapshot&, const NetworkSnapshot&) {
        callbacks.fetch_add(1U);
      },
      options);

  APPARCH_CHECK(!watcher.running());
  watcher.start();
  APPARCH_CHECK(watcher.running());
  flip.store(true);
  // Two polls with debounce 1 and a 10ms interval; wait generously.
  std::this_thread::sleep_for(std::chrono::milliseconds(120));
  watcher.stop();
  APPARCH_CHECK(!watcher.running());
  APPARCH_CHECK(callbacks.load() >= 1);
}

APPARCH_TEST_CASE("network watcher keeps baseline on sampler failure") {
  NetworkSnapshot baseline = snapshot_of({"10.0.0.2"});
  std::atomic<int> sample_index{0};
  NetworkWatchOptions options;
  options.debounce_samples = 1;
  options.sampler = [&]() -> apparch::foundation::Result<NetworkSnapshot> {
    if (sample_index.fetch_add(1U) == 0) return baseline;
    return apparch::foundation::Error(apparch::foundation::ErrorCode::kIo,
                                      "simulated enumeration failure");
  };
  NetworkWatcher watcher([](const NetworkSnapshot&, const NetworkSnapshot&) {},
                         options);
  APPARCH_CHECK(!watcher.check_now());
  APPARCH_CHECK(watcher.snapshot().addresses.size() == 1U);
}
