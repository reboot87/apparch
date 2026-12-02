#pragma once

#include <utility>

namespace apparch::foundation {

template <typename F>
class ScopeGuard {
 public:
  explicit ScopeGuard(F action) : action_(std::move(action)) {}

  ~ScopeGuard() {
    if (active_) {
      action_();
    }
  }

  ScopeGuard(const ScopeGuard&) = delete;
  ScopeGuard& operator=(const ScopeGuard&) = delete;

  void dismiss() noexcept { active_ = false; }

 private:
  F action_;
  bool active_ = true;
};

template <typename F>
ScopeGuard<F> make_scope_guard(F action) {
  return ScopeGuard<F>(std::move(action));
}

}  // namespace apparch::foundation
