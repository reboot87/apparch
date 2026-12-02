#pragma once

#include <functional>
#include <vector>

namespace apparch::foundation {

// Minimal observer list. Handlers are called in connection order.
template <typename... Args>
class Event {
 public:
  using Handler = std::function<void(Args...)>;

  void connect(Handler handler) {
    handlers_.push_back(std::move(handler));
  }

  void emit(Args... args) const {
    for (const Handler& handler : handlers_) {
      handler(args...);
    }
  }

  std::size_t size() const noexcept { return handlers_.size(); }

 private:
  std::vector<Handler> handlers_;
};

}  // namespace apparch::foundation
