#pragma once

// Cross-platform network change detection.
//
// The portable signal is the set of local unicast addresses reported by
// local_interfaces(): it changes when a NIC goes up/down, DHCP renews, a VPN
// connects or a Wi-Fi roam assigns a new address. A watcher samples that set
// on a background thread and invokes a callback when it changes, so callers
// can rebind sockets, re-announce services and rebuild TURN allocations.
//
// Polling (rather than per-OS netlink/NotifyAddrChange) keeps one implementation
// for Windows, Linux, macOS and Android and needs no extra dependencies. The
// default interval is a few seconds; the callback runs on the watcher thread,
// so it must be quick and thread-safe. No callback is fired for the initial
// baseline -- callers that need current state call local_interfaces() directly.
//
// Boundaries: address-set polling cannot see route-metric changes that leave
// addresses untouched, and it does not detect link speed or DNS server changes.

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "foundation/core/result.hpp"
#include "platform/socket.hpp"

namespace apparch::platform {

struct NetworkSnapshot {
  std::vector<Endpoint> addresses;  // sorted for stable comparison
  bool operator==(const NetworkSnapshot& other) const;
  bool operator!=(const NetworkSnapshot& other) const {
    return !(*this == other);
  }
};

// Samples local_interfaces() once. Useful as a baseline and in tests.
foundation::Result<NetworkSnapshot> network_snapshot();

struct NetworkWatchOptions {
  int poll_interval_ms = 2000;
  // Two consecutive differing samples are required before firing, so a flaky
  // interface does not generate a storm. 1 fires on the first change.
  int debounce_samples = 2;
  // Injectable sampler, mainly for tests that cannot change real NICs. Empty
  // uses network_snapshot(). The function must be cheap and thread-safe.
  std::function<foundation::Result<NetworkSnapshot>()> sampler = {};
};

// Owns one worker thread. Construction takes the baseline snapshot; start()
// begins polling and stop() joins the thread. Callbacks fire only between
// start() and stop().
class NetworkWatcher final {
 public:
  using Callback = std::function<void(const NetworkSnapshot& previous,
                                      const NetworkSnapshot& current)>;

  explicit NetworkWatcher(Callback callback,
                          NetworkWatchOptions options = {});
  ~NetworkWatcher();

  NetworkWatcher(const NetworkWatcher&) = delete;
  NetworkWatcher& operator=(const NetworkWatcher&) = delete;

  void start();
  void stop();
  bool running() const noexcept;

  // Forces one synchronous sample and dispatches the callback if the address
  // set changed. Threads and start() share the same state, so this is safe to
  // call while the watcher is running. Returns true when a change was observed.
  bool check_now();

  NetworkSnapshot snapshot() const;
  NetworkWatchOptions options() const;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace apparch::platform
