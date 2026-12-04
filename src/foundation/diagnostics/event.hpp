#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <utility>
#include <vector>

namespace apparch::foundation {

// Thread-safe observer list. Handlers are called in connection order.
//
// emit() snapshots the handler list under the lock, then invokes handlers
// WITHOUT holding the lock. That makes it safe to connect/disconnect from a
// handler, and prevents a handler from deadlocking by touching the same Event.
// A handler disconnected during an in-flight emit may still be called once
// for that emit; a connection removed before emit starts gets no call.
//
// Following boost::signals2 semantics: connect() returns a plain Connection
// whose destructor does NOT disconnect (safe to ignore the return value);
// connect_scoped() returns a ScopedConnection that disconnects on destruction.
template <typename... Args>
class Event {
 private:
  struct State;

 public:
  using Handler = std::function<void(Args...)>;
  using Id = std::uint64_t;

  // Move-only token. Destruction does NOT disconnect; call disconnect()
  // explicitly, or use ScopedConnection for RAII.
  class Connection {
   public:
    Connection() noexcept = default;

    bool connected() const noexcept {
      return id_ != 0U && !owner_.expired();
    }

    void disconnect() noexcept {
      if (id_ != 0U) {
        if (std::shared_ptr<State> state = owner_.lock()) {
          std::lock_guard<std::mutex> lock(state->mutex);
          state->remove(id_);
        }
        owner_.reset();
        id_ = 0U;
      }
    }

    Connection(Connection&& other) noexcept
        : owner_(std::move(other.owner_)), id_(other.id_) {
      other.id_ = 0U;
    }
    Connection& operator=(Connection&& other) noexcept {
      if (this != &other) {
        disconnect();
        owner_ = std::move(other.owner_);
        id_ = other.id_;
        other.id_ = 0U;
      }
      return *this;
    }
    Connection(const Connection&) = delete;
    Connection& operator=(const Connection&) = delete;

   protected:
    friend class Event;
    Connection(std::weak_ptr<State> owner, Id id) noexcept
        : owner_(std::move(owner)), id_(id) {}
    std::weak_ptr<State> owner_;
    Id id_ = 0U;
  };

  // RAII connection: disconnects on destruction.
  class ScopedConnection : public Connection {
   public:
    ScopedConnection() noexcept = default;
    ScopedConnection(ScopedConnection&&) noexcept = default;
    ScopedConnection& operator=(ScopedConnection&& other) noexcept {
      if (this != &other) {
        Connection::disconnect();
        Connection::operator=(std::move(other));
      }
      return *this;
    }
    ScopedConnection(const ScopedConnection&) = delete;
    ScopedConnection& operator=(const ScopedConnection&) = delete;
    ~ScopedConnection() { Connection::disconnect(); }

   private:
    friend class Event;
    using Connection::Connection;
  };

  Event() : state_(std::make_shared<State>()) {}
  Event(const Event&) = delete;
  Event& operator=(const Event&) = delete;
  Event(Event&&) noexcept = default;
  Event& operator=(Event&&) noexcept = default;

  Connection connect(Handler handler) {
    const Id id = add(std::move(handler));
    return Connection(state_, id);
  }

  ScopedConnection connect_scoped(Handler handler) {
    const Id id = add(std::move(handler));
    return ScopedConnection(state_, id);
  }

  bool disconnect(Id id) noexcept {
    std::lock_guard<std::mutex> lock(state_->mutex);
    return state_->remove(id);
  }
  void disconnect_all() noexcept {
    std::lock_guard<std::mutex> lock(state_->mutex);
    state_->handlers.clear();
  }

  // Snapshot-then-call: never invoke handlers while holding the lock.
  void emit(Args... args) const {
    std::vector<Handler> snapshot;
    {
      std::lock_guard<std::mutex> lock(state_->mutex);
      snapshot.reserve(state_->handlers.size());
      for (const Entry& entry : state_->handlers) {
        snapshot.push_back(entry.handler);
      }
    }
    for (Handler& handler : snapshot) {
      if (handler) handler(args...);
    }
  }

  std::size_t size() const noexcept {
    std::lock_guard<std::mutex> lock(state_->mutex);
    return state_->handlers.size();
  }
  bool empty() const noexcept { return size() == 0U; }

 private:
  struct Entry {
    Id id;
    Handler handler;
  };
  struct State {
    std::mutex mutex;
    std::vector<Entry> handlers;
    Id next_id = 1U;

    bool remove(Id id) noexcept {
      for (auto it = handlers.begin(); it != handlers.end(); ++it) {
        if (it->id == id) {
          handlers.erase(it);
          return true;
        }
      }
      return false;
    }
  };
  Id add(Handler handler) {
    if (!handler) return 0U;
    std::lock_guard<std::mutex> lock(state_->mutex);
    const Id id = state_->next_id++;
    state_->handlers.push_back({id, std::move(handler)});
    return id;
  }
  std::shared_ptr<State> state_;
};

}  // namespace apparch::foundation
