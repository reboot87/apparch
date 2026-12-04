#pragma once

#include <string_view>
#include <utility>

#include "foundation/text/format.hpp"
#include "foundation/diagnostics/log.hpp"

namespace apparch::foundation {

// Formatted logging sugar. Include this header only where formatted calls are
// used; log.hpp itself stays independent of the formatting backend.
template <typename... Args>
void Logger::debug(std::string_view pattern, Args&&... args) const {
  log_at(LogLevel::kDebug, format(pattern, std::forward<Args>(args)...),
         SourceLocation{});
}

template <typename... Args>
void Logger::debug(SourceLocation location, std::string_view pattern,
                   Args&&... args) const {
  log_at(LogLevel::kDebug, format(pattern, std::forward<Args>(args)...), location);
}

template <typename... Args>
void Logger::info(std::string_view pattern, Args&&... args) const {
  log_at(LogLevel::kInfo, format(pattern, std::forward<Args>(args)...),
         SourceLocation{});
}

template <typename... Args>
void Logger::info(SourceLocation location, std::string_view pattern,
                  Args&&... args) const {
  log_at(LogLevel::kInfo, format(pattern, std::forward<Args>(args)...), location);
}

template <typename... Args>
void Logger::warn(std::string_view pattern, Args&&... args) const {
  log_at(LogLevel::kWarn, format(pattern, std::forward<Args>(args)...),
         SourceLocation{});
}

template <typename... Args>
void Logger::warn(SourceLocation location, std::string_view pattern,
                  Args&&... args) const {
  log_at(LogLevel::kWarn, format(pattern, std::forward<Args>(args)...), location);
}

template <typename... Args>
void Logger::error(std::string_view pattern, Args&&... args) const {
  log_at(LogLevel::kError, format(pattern, std::forward<Args>(args)...),
         SourceLocation{});
}

template <typename... Args>
void Logger::error(SourceLocation location, std::string_view pattern,
                   Args&&... args) const {
  log_at(LogLevel::kError, format(pattern, std::forward<Args>(args)...), location);
}

}  // namespace apparch::foundation
