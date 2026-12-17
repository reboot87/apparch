#include "platform/network_watch.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace apparch::platform {

bool NetworkSnapshot::operator==(const NetworkSnapshot& other) const {
  return addresses.size() == other.addresses.size() &&
         std::equal(addresses.begin(), addresses.end(),
                    other.addresses.begin(),
                    [](const Endpoint& left, const Endpoint& right) {
                      return left.host == right.host &&
                             left.port == right.port;
                    });
}

namespace {

NetworkSnapshot sorted_snapshot(std::vector<Endpoint> addresses) {
  std::sort(addresses.begin(), addresses.end(),
            [](const Endpoint& left, const Endpoint& right) {
              if (left.host != right.host) return left.host < right.host;
              return left.port < right.port;
            });
  return NetworkSnapshot{std::move(addresses)};
}

}  // namespace

foundation::Result<NetworkSnapshot> network_snapshot() {
  auto interfaces = local_interfaces();
  if (!interfaces) return interfaces.error();
  return sorted_snapshot(std::move(interfaces.value()));
}

struct NetworkWatcher::Impl {
  Callback callback;
  NetworkWatchOptions options;
  NetworkSnapshot baseline;
  std::thread worker;
  std::mutex mutex;
  std::condition_variable cv;
  bool running = false;
  bool stop_requested = false;
  int pending_changes = 0;

  Impl(Callback cb, NetworkWatchOptions opts)
      : callback(std::move(cb)), options(std::move(opts)) {
    auto initial = sample_snapshot();
    if (initial) baseline = std::move(initial.value());
  }

  foundation::Result<NetworkSnapshot> sample_snapshot() {
    if (options.sampler) return options.sampler();
    return network_snapshot();
  }

  // Samples once and, if changed, updates the baseline and fires. Returns
  // true when a change was observed. `notify` controls callback dispatch;
  // the polling thread suppresses dispatch until debounce_samples agree.
  bool sample(bool notify) {
    auto current = sample_snapshot();
    if (!current) return false;  // transient enumeration failure: keep baseline
    std::unique_lock<std::mutex> lock(mutex);
    if (current.value() == baseline) {
      pending_changes = 0;
      return false;
    }
    ++pending_changes;
    if (pending_changes < std::max(1, options.debounce_samples)) return false;

    NetworkSnapshot previous = baseline;
    baseline = std::move(current.value());
    pending_changes = 0;
    Callback to_call = callback;
    NetworkSnapshot now = baseline;
    lock.unlock();
    if (notify && to_call) to_call(previous, now);
    return true;
  }

  void loop() {
    while (true) {
      {
        std::unique_lock<std::mutex> lock(mutex);
        if (stop_requested) break;
        cv.wait_for(lock,
                    std::chrono::milliseconds(
                        std::max(1, options.poll_interval_ms)),
                    [&] { return stop_requested; });
        if (stop_requested) break;
      }
      sample(true);
    }
  }
};

NetworkWatcher::NetworkWatcher(Callback callback, NetworkWatchOptions options)
    : impl_(std::make_unique<Impl>(std::move(callback), std::move(options))) {}

NetworkWatcher::~NetworkWatcher() { stop(); }

void NetworkWatcher::start() {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  if (impl_->running) return;
  impl_->running = true;
  impl_->stop_requested = false;
  impl_->worker = std::thread([this] { impl_->loop(); });
}

void NetworkWatcher::stop() {
  {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!impl_->running) return;
    impl_->stop_requested = true;
  }
  impl_->cv.notify_all();
  if (impl_->worker.joinable()) impl_->worker.join();
  std::lock_guard<std::mutex> lock(impl_->mutex);
  impl_->running = false;
}

bool NetworkWatcher::running() const noexcept {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  return impl_->running;
}

bool NetworkWatcher::check_now() { return impl_->sample(true); }

NetworkSnapshot NetworkWatcher::snapshot() const {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  return impl_->baseline;
}

NetworkWatchOptions NetworkWatcher::options() const { return impl_->options; }

}  // namespace apparch::platform
