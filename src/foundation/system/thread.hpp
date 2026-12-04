#pragma once

#include <condition_variable>
#include <cstddef>
#include <functional>
#include <future>
#include <mutex>
#include <queue>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

namespace apparch::foundation {

class ThreadPool {
 public:
  explicit ThreadPool(std::size_t thread_count);
  ~ThreadPool();

  ThreadPool(const ThreadPool&) = delete;
  ThreadPool& operator=(const ThreadPool&) = delete;

  // Queues a fire-and-forget task. After shutdown() tasks are dropped.
  void post(std::function<void()> task);

  // Queues a task and returns its future. Returns an invalid future if the
  // pool has been shut down.
  template <typename F, typename R = std::invoke_result_t<F>>
  std::future<R> submit(F&& task) {
    auto promise = std::make_shared<std::promise<R>>();
    std::future<R> future = promise->get_future();
    post([promise, task = std::forward<F>(task)]() mutable {
      try {
        if constexpr (std::is_void_v<R>) {
          task();
          promise->set_value();
        } else {
          promise->set_value(task());
        }
      } catch (...) {
        promise->set_exception(std::current_exception());
      }
    });
    return future;
  }

  // Stops accepting tasks and waits for all workers to finish. Idempotent.
  void shutdown();

  bool stopped() const noexcept;

 private:
  std::vector<std::thread> workers_;
  std::queue<std::function<void()>> tasks_;
  mutable std::mutex mutex_;
  std::condition_variable cv_;
  bool stop_ = false;
};

}  // namespace apparch::foundation
