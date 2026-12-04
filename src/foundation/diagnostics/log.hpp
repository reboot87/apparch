#pragma once

#include <cstddef>
#include <memory>
#include <string>
#include <string_view>

namespace apparch::foundation {

enum class LogLevel { kDebug, kInfo, kWarn, kError };

struct SourceLocation {
  std::string_view file;
  int line = 0;
  std::string_view function;
};

// Used as a default argument, so the compiler builtins resolve at the call
// site. GCC/Clang capture file/line/function; other compilers fall back to no
// source information and can use the APPARCH_LOG_*_TO macros instead.
#if defined(__GNUC__) || defined(__clang__) || \
    (defined(_MSC_VER) && _MSC_VER >= 1911)
#define APPARCH_CURRENT_LOCATION                                            \
  ::apparch::foundation::SourceLocation{__builtin_FILE(), __builtin_LINE(), \
                                        __builtin_FUNCTION()}
#else
#define APPARCH_CURRENT_LOCATION ::apparch::foundation::SourceLocation{}
#endif

// Expands at the call site, so it works on every compiler. Use it when a
// formatted call needs an explicit source location:
//   logger->warn(APPARCH_HERE, "value={}", value);
#define APPARCH_HERE \
  ::apparch::foundation::SourceLocation{__FILE__, __LINE__, __func__}

// A named logger owns its own sinks, pattern, level and flush policy.
// Use create_logger()/get_logger() to obtain one; the global functions below
// operate on the default logger only.
// Pattern flags: %v message, %l level, %L level letter, %f full source path,
// %s source basename, %# line, %! function, %@ file:line, %n logger name,
// %% literal percent, plus \n and \t escapes.
class Logger {
 public:
  using Ptr = std::shared_ptr<Logger>;

  // Prefer create_logger(); a directly constructed Logger is not registered.
  explicit Logger(std::string name);
  ~Logger();

  Logger(const Logger&) = delete;
  Logger& operator=(const Logger&) = delete;

  std::string_view name() const noexcept;

  void log(LogLevel level, std::string_view message) const;
  void log_at(LogLevel level, std::string_view message, SourceLocation location) const;

  // Convenience methods. On GCC/Clang the default argument captures the call
  // site automatically, so logger->warn("...") keeps file/line/function.
  void debug(std::string_view message,
             SourceLocation location = APPARCH_CURRENT_LOCATION) const;
  void info(std::string_view message,
            SourceLocation location = APPARCH_CURRENT_LOCATION) const;
  void warn(std::string_view message,
            SourceLocation location = APPARCH_CURRENT_LOCATION) const;
  void error(std::string_view message,
             SourceLocation location = APPARCH_CURRENT_LOCATION) const;

  // Formatted overloads. Definitions live in foundation/log_format.hpp so this
  // header stays free of the formatting backend. C++17 cannot combine a
  // parameter pack with a default source location, so formatting calls either
  // omit source information or pass APPARCH_HERE explicitly.
  template <typename... Args>
  void debug(std::string_view pattern, Args&&... args) const;
  template <typename... Args>
  void debug(SourceLocation location, std::string_view pattern, Args&&... args) const;

  template <typename... Args>
  void info(std::string_view pattern, Args&&... args) const;
  template <typename... Args>
  void info(SourceLocation location, std::string_view pattern, Args&&... args) const;

  template <typename... Args>
  void warn(std::string_view pattern, Args&&... args) const;
  template <typename... Args>
  void warn(SourceLocation location, std::string_view pattern, Args&&... args) const;

  template <typename... Args>
  void error(std::string_view pattern, Args&&... args) const;
  template <typename... Args>
  void error(SourceLocation location, std::string_view pattern, Args&&... args) const;

  void set_min_level(LogLevel level);
  LogLevel min_level() const;

  void add_console_sink(bool to_stderr = true);
  bool add_file_sink(std::string_view path, bool truncate = false);
  bool add_rotating_file_sink(std::string_view path, std::size_t max_size,
                              std::size_t max_files);
  void set_pattern(std::string_view pattern);
  void flush_on(LogLevel level);
  void flush();

  // Drops every configured sink, including the default console sink. Logging
  // becomes a no-op until a sink is added again. Useful in tests.
  void remove_all_sinks();

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

using LoggerPtr = Logger::Ptr;

// Returns the existing logger with this name, or creates a new one.
LoggerPtr create_logger(std::string_view name);
LoggerPtr get_logger(std::string_view name);

LoggerPtr default_logger();
void set_default_logger(LoggerPtr logger);

// Global helpers: forwarded to the default logger.
void set_min_level(LogLevel level);
LogLevel min_level();
void log(LogLevel level, std::string_view message);
void log_at(LogLevel level, std::string_view message, SourceLocation location);

void add_console_sink(bool to_stderr = true);
bool add_file_sink(std::string_view path, bool truncate = false);
bool add_rotating_file_sink(std::string_view path, std::size_t max_size,
                            std::size_t max_files);
void set_pattern(std::string_view pattern);
void flush_on(LogLevel level);
void remove_all_sinks();

}  // namespace apparch::foundation

// Default-logger macros.
#define APPARCH_LOG_AT(level, message)                                     \
  ::apparch::foundation::log_at(                                           \
      level, message,                                                      \
      ::apparch::foundation::SourceLocation{__FILE__, __LINE__, __func__})

#define APPARCH_LOG_DEBUG(message) \
  APPARCH_LOG_AT(::apparch::foundation::LogLevel::kDebug, message)
#define APPARCH_LOG_INFO(message) \
  APPARCH_LOG_AT(::apparch::foundation::LogLevel::kInfo, message)
#define APPARCH_LOG_WARN(message) \
  APPARCH_LOG_AT(::apparch::foundation::LogLevel::kWarn, message)
#define APPARCH_LOG_ERROR(message) \
  APPARCH_LOG_AT(::apparch::foundation::LogLevel::kError, message)

// Named-logger macros. Prefer logger->warn("...") etc.; these remain for
// compilers without __builtin_FILE/__builtin_LINE/__builtin_FUNCTION.
#define APPARCH_LOG_TO(logger, level, message)                             \
  (logger)->log_at(level, message,                                         \
                   ::apparch::foundation::SourceLocation{__FILE__, __LINE__, \
                                                         __func__})

#define APPARCH_LOG_DEBUG_TO(logger, message) \
  APPARCH_LOG_TO(logger, ::apparch::foundation::LogLevel::kDebug, message)
#define APPARCH_LOG_INFO_TO(logger, message) \
  APPARCH_LOG_TO(logger, ::apparch::foundation::LogLevel::kInfo, message)
#define APPARCH_LOG_WARN_TO(logger, message) \
  APPARCH_LOG_TO(logger, ::apparch::foundation::LogLevel::kWarn, message)
#define APPARCH_LOG_ERROR_TO(logger, message) \
  APPARCH_LOG_TO(logger, ::apparch::foundation::LogLevel::kError, message)
