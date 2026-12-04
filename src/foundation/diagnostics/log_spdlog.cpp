#include "foundation/diagnostics/log.hpp"

#include <spdlog/sinks/basic_file_sink.h>
#include <spdlog/sinks/null_sink.h>
#include <spdlog/sinks/rotating_file_sink.h>
#include <spdlog/sinks/stdout_color_sinks.h>
#include <spdlog/spdlog.h>

#include <algorithm>
#include <exception>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace apparch::foundation {
namespace {

constexpr const char* kPlainPattern = "[%l] %v";
constexpr const char* kSourcePattern = "[%l] %@ %! %v";

spdlog::level::level_enum to_spdlog_level(LogLevel level) {
  switch (level) {
    case LogLevel::kDebug: return spdlog::level::debug;
    case LogLevel::kInfo:  return spdlog::level::info;
    case LogLevel::kWarn:  return spdlog::level::warn;
    case LogLevel::kError: return spdlog::level::err;
  }
  return spdlog::level::info;
}

LogLevel from_spdlog_level(spdlog::level::level_enum level) {
  switch (level) {
    case spdlog::level::debug: return LogLevel::kDebug;
    case spdlog::level::info:  return LogLevel::kInfo;
    case spdlog::level::warn:  return LogLevel::kWarn;
    case spdlog::level::err:   return LogLevel::kError;
    default:                   return LogLevel::kInfo;
  }
}

std::string copy(std::string_view text) {
  return std::string(text.data(), text.size());
}

}  // namespace

// Each Logger owns a private sink set and two spdlog loggers sharing it:
// plain log() calls stay concise, while APPARCH_LOG_* calls carry source
// location by default. set_pattern() makes both use the user-supplied pattern.
struct Logger::Impl {
  std::string name;
  std::mutex mutex;
  std::vector<spdlog::sink_ptr> sinks;
  std::shared_ptr<spdlog::logger> plain_logger;
  std::shared_ptr<spdlog::logger> source_logger;
  std::string pattern = kPlainPattern;
  bool pattern_custom = false;
  spdlog::level::level_enum level = spdlog::level::debug;
  spdlog::level::level_enum flush_level = spdlog::level::off;

  explicit Impl(std::string n) : name(std::move(n)) {
    sinks.push_back(std::make_shared<spdlog::sinks::stderr_color_sink_mt>());
    rebuild();
  }

  void rebuild() {
    std::vector<spdlog::sink_ptr> effective = sinks;
    if (effective.empty()) {
      effective.push_back(std::make_shared<spdlog::sinks::null_sink_mt>());
    }
    const std::string plain_pattern = pattern_custom ? pattern : kPlainPattern;
    const std::string source_pattern = pattern_custom ? pattern : kSourcePattern;

    // Use the same logger name for both loggers so %n resolves to the
    // component name injected by the caller.
    plain_logger = std::make_shared<spdlog::logger>(
        name, effective.begin(), effective.end());
    source_logger = std::make_shared<spdlog::logger>(
        name, effective.begin(), effective.end());

    for (const auto& logger : {plain_logger, source_logger}) {
      logger->set_level(level);
      logger->flush_on(flush_level);
    }
    plain_logger->set_pattern(plain_pattern);
    source_logger->set_pattern(source_pattern);
  }
};

Logger::Logger(std::string name) : impl_(new Impl(std::move(name))) {}
Logger::~Logger() = default;

std::string_view Logger::name() const noexcept { return impl_->name; }

void Logger::log(LogLevel level, std::string_view message) const {
  log_at(level, message, SourceLocation{});
}

void Logger::debug(std::string_view message, SourceLocation location) const {
  log_at(LogLevel::kDebug, message, location);
}

void Logger::info(std::string_view message, SourceLocation location) const {
  log_at(LogLevel::kInfo, message, location);
}

void Logger::warn(std::string_view message, SourceLocation location) const {
  log_at(LogLevel::kWarn, message, location);
}

void Logger::error(std::string_view message, SourceLocation location) const {
  log_at(LogLevel::kError, message, location);
}

void Logger::log_at(LogLevel level, std::string_view message,
                    SourceLocation location) const {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  const std::string file = copy(location.file);
  const std::string function = copy(location.function);
  const std::string text = copy(message);
  impl_->source_logger->log(
      spdlog::source_loc{file.c_str(), location.line, function.c_str()},
      to_spdlog_level(level), "{}", text);
}

void Logger::set_min_level(LogLevel level) {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  impl_->level = to_spdlog_level(level);
  impl_->plain_logger->set_level(impl_->level);
  impl_->source_logger->set_level(impl_->level);
}

LogLevel Logger::min_level() const {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  return from_spdlog_level(impl_->plain_logger->level());
}

void Logger::add_console_sink(bool to_stderr) {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  if (to_stderr) {
    impl_->sinks.push_back(std::make_shared<spdlog::sinks::stderr_color_sink_mt>());
  } else {
    impl_->sinks.push_back(std::make_shared<spdlog::sinks::stdout_color_sink_mt>());
  }
  impl_->rebuild();
}

bool Logger::add_file_sink(std::string_view path, bool truncate) {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  try {
    auto sink =
        std::make_shared<spdlog::sinks::basic_file_sink_mt>(copy(path), truncate);
    impl_->sinks.push_back(std::move(sink));
    impl_->rebuild();
    return true;
  } catch (const std::exception&) {
    return false;
  }
}

bool Logger::add_rotating_file_sink(std::string_view path, std::size_t max_size,
                                    std::size_t max_files) {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  try {
    auto sink = std::make_shared<spdlog::sinks::rotating_file_sink_mt>(
        copy(path), max_size, std::max<std::size_t>(max_files, 1U));
    impl_->sinks.push_back(std::move(sink));
    impl_->rebuild();
    return true;
  } catch (const std::exception&) {
    return false;
  }
}

void Logger::set_pattern(std::string_view pattern) {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  impl_->pattern = copy(pattern);
  impl_->pattern_custom = true;
  impl_->plain_logger->set_pattern(impl_->pattern);
  impl_->source_logger->set_pattern(impl_->pattern);
}

void Logger::flush_on(LogLevel level) {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  impl_->flush_level = to_spdlog_level(level);
  impl_->plain_logger->flush_on(impl_->flush_level);
  impl_->source_logger->flush_on(impl_->flush_level);
}

void Logger::flush() {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  impl_->plain_logger->flush();
  impl_->source_logger->flush();
}

void Logger::remove_all_sinks() {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  impl_->sinks.clear();
  impl_->rebuild();
}

namespace {

struct Registry {
  std::mutex mutex;
  std::unordered_map<std::string, LoggerPtr> loggers;
  LoggerPtr default_logger;

  Registry() {
    default_logger = std::make_shared<Logger>("default");
    loggers.emplace(std::string(default_logger->name()), default_logger);
  }
};

Registry& registry() {
  static Registry instance;
  return instance;
}

}  // namespace

LoggerPtr create_logger(std::string_view name) {
  Registry& r = registry();
  const std::string key(name);
  std::lock_guard<std::mutex> lock(r.mutex);
  const auto found = r.loggers.find(key);
  if (found != r.loggers.end()) return found->second;
  auto logger = std::make_shared<Logger>(key);
  r.loggers.emplace(key, logger);
  return logger;
}

LoggerPtr get_logger(std::string_view name) {
  Registry& r = registry();
  const std::string key(name);
  std::lock_guard<std::mutex> lock(r.mutex);
  const auto found = r.loggers.find(key);
  return found == r.loggers.end() ? nullptr : found->second;
}

LoggerPtr default_logger() {
  Registry& r = registry();
  std::lock_guard<std::mutex> lock(r.mutex);
  return r.default_logger;
}

void set_default_logger(LoggerPtr logger) {
  if (!logger) return;
  Registry& r = registry();
  std::lock_guard<std::mutex> lock(r.mutex);
  r.default_logger = std::move(logger);
}

void set_min_level(LogLevel level) { default_logger()->set_min_level(level); }
LogLevel min_level() { return default_logger()->min_level(); }
void log(LogLevel level, std::string_view message) {
  default_logger()->log(level, message);
}
void log_at(LogLevel level, std::string_view message, SourceLocation location) {
  default_logger()->log_at(level, message, location);
}
void add_console_sink(bool to_stderr) { default_logger()->add_console_sink(to_stderr); }
bool add_file_sink(std::string_view path, bool truncate) {
  return default_logger()->add_file_sink(path, truncate);
}
bool add_rotating_file_sink(std::string_view path, std::size_t max_size,
                            std::size_t max_files) {
  return default_logger()->add_rotating_file_sink(path, max_size, max_files);
}
void set_pattern(std::string_view pattern) { default_logger()->set_pattern(pattern); }
void flush_on(LogLevel level) { default_logger()->flush_on(level); }
void remove_all_sinks() { default_logger()->remove_all_sinks(); }

}  // namespace apparch::foundation
