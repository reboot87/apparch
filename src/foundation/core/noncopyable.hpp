#pragma once

namespace apparch::foundation {

// Inheriting from Noncopyable makes a type move-only by deleting copy ctor and
// copy assignment. Use `= default` in derived classes to opt back into move.
class Noncopyable {
 public:
  Noncopyable() noexcept = default;
  ~Noncopyable() = default;
  Noncopyable(const Noncopyable&) = delete;
  Noncopyable& operator=(const Noncopyable&) = delete;
  Noncopyable(Noncopyable&&) noexcept = default;
  Noncopyable& operator=(Noncopyable&&) noexcept = default;
};

}  // namespace apparch::foundation
