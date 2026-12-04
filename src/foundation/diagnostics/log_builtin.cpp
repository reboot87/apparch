#include "foundation/diagnostics/log.hpp"

#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <string>
#include <unordered_map>
#include <utility>

namespace apparch::foundation {
namespace {

constexpr const char* kPlainPattern = "[%l] %v";
constexpr const char* kSourcePattern = "[%l] %@ %! %v";

struct RingSink {
  std::filesystem::path path;
  std::size_t max_size = 0;
  std::size_t max_files = 0;
  std::ofstream stream;
};

struct CoreState {
  std::string name;
  LogLevel minimum_level = LogLevel::kDebug;
  LogLevel flush_level = LogLevel::kError;
  bool console_enabled = true;
  bool console_to_stderr = true;
  std::string pattern = kPlainPattern;
  bool pattern_custom = false;
  std::ofstream file;
  RingSink ring;
  std::mutex mutex;
};

const char* level_tag(LogLevel level) {
  switch (level) {
    case LogLevel::kDebug: return "DEBUG";
    case LogLevel::kInfo:  return "INFO";
    case LogLevel::kWarn:  return "WARN";
    case LogLevel::kError: return "ERROR";
  }
  return "INFO";
}

char level_letter(LogLevel level) {
  switch (level) {
    case LogLevel::kDebug: return 'D';
    case LogLevel::kInfo:  return 'I';
    case LogLevel::kWarn:  return 'W';
    case LogLevel::kError: return 'E';
  }
  return 'I';
}

std::string_view base_name(std::string_view path) {
  const auto slash = path.find_last_of("/\\");
  return slash == std::string_view::npos ? path : path.substr(slash + 1);
}

void append_source(std::string& out, SourceLocation location) {
  // Matches spdlog's %@ flag: source file and line, without brackets.
  const bool has_file = !location.file.empty();
  const bool has_line = location.line > 0;
  if (!has_file && !has_line) return;
  if (has_file) out.append(base_name(location.file));
  if (has_line) {
    if (has_file) out.push_back(':');
    out += std::to_string(location.line);
  }
}

std::string format_message(LogLevel level, std::string_view message,
                           SourceLocation location, const std::string& pattern,
                           std::string_view logger_name) {
  std::string out;
  out.reserve(pattern.size() + message.size() + 64U);

  const std::string source_line =
      location.line > 0 ? std::to_string(location.line) : std::string();

  for (std::size_t i = 0; i < pattern.size(); ++i) {
    if (pattern[i] != '%') {
      if (pattern[i] == '\\' && i + 1U < pattern.size()) {
        const char next = pattern[++i];
        out.push_back(next == 'n' ? '\n' : next == 't' ? '\t' : next);
      } else {
        out.push_back(pattern[i]);
      }
      continue;
    }
    if (i + 1U >= pattern.size()) {
      out.push_back('%');
      break;
    }
    const char flag = pattern[++i];
    switch (flag) {
      case '%': out.push_back('%'); break;
      case 'v': out.append(message.data(), message.size()); break;
      case 'l': out.append(level_tag(level)); break;
      case 'L': out.push_back(level_letter(level)); break;
      case 'n': out.append(logger_name.data(), logger_name.size()); break;
      case 'f': out.append(location.file.data(), location.file.size()); break;
      case 's': out.append(base_name(location.file)); break;
      case '#': out.append(source_line); break;
      case '!': out.append(location.function.data(), location.function.size()); break;
      case '@': append_source(out, location); break;
      default:
        out.push_back('%');
        out.push_back(flag);
        break;
    }
  }
  out.push_back('\n');
  return out;
}

void rotate_if_needed(RingSink& ring) {
  if (ring.max_size == 0 ||
      ring.stream.tellp() < static_cast<std::streamoff>(ring.max_size)) {
    return;
  }
  ring.stream.close();
  for (std::size_t i = ring.max_files; i > 1U; --i) {
    const auto from = ring.path.string() + "." + std::to_string(i - 1U);
    const auto to = ring.path.string() + "." + std::to_string(i);
    std::error_code ec;
    std::filesystem::remove(to, ec);
    std::filesystem::rename(from, to, ec);
  }
  std::error_code ec;
  std::filesystem::rename(ring.path, ring.path.string() + ".1", ec);
  ring.stream.open(ring.path, std::ios::out | std::ios::trunc);
}

void close_sinks(CoreState& s) {
  if (s.file.is_open()) s.file.close();
  if (s.ring.stream.is_open()) s.ring.stream.close();
}

void flush_sinks(CoreState& s) {
  if (s.console_enabled) {
    if (s.console_to_stderr) std::fflush(stderr);
    else std::fflush(stdout);
  }
  if (s.file.is_open()) s.file.flush();
  if (s.ring.stream.is_open()) s.ring.stream.flush();
}

void write_log(CoreState& s, LogLevel level, std::string_view message,
               SourceLocation location) {
  std::lock_guard<std::mutex> lock(s.mutex);
  if (static_cast<int>(level) < static_cast<int>(s.minimum_level)) return;

  const bool has_source = !location.file.empty() || location.line > 0 ||
                          !location.function.empty();
  const std::string active_pattern =
      (s.pattern_custom || !has_source) ? s.pattern : std::string(kSourcePattern);
  const std::string line =
      format_message(level, message, location, active_pattern, s.name);

  if (s.console_enabled) {
    if (s.console_to_stderr) {
      std::fwrite(line.data(), 1, line.size(), stderr);
    } else {
      std::fwrite(line.data(), 1, line.size(), stdout);
    }
  }
  if (s.file.is_open()) {
    s.file.write(line.data(), static_cast<std::streamsize>(line.size()));
  }
  if (s.ring.stream.is_open()) {
    rotate_if_needed(s.ring);
    s.ring.stream.write(line.data(), static_cast<std::streamsize>(line.size()));
  }
  if (static_cast<int>(level) >= static_cast<int>(s.flush_level)) {
    flush_sinks(s);
  }
}

}  // namespace

struct Logger::Impl {
  std::string name;
  CoreState state;

  explicit Impl(std::string n) : name(std::move(n)) { state.name = name; }
};

Logger::Logger(std::string name) : impl_(new Impl(std::move(name))) {}
Logger::~Logger() = default;

std::string_view Logger::name() const noexcept { return impl_->name; }

void Logger::log(LogLevel level, std::string_view message) const {
  log_at(level, message, SourceLocation{});
}

void Logger::log_at(LogLevel level, std::string_view message,
                    SourceLocation location) const {
  write_log(impl_->state, level, message, location);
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

void Logger::set_min_level(LogLevel level) {
  std::lock_guard<std::mutex> lock(impl_->state.mutex);
  impl_->state.minimum_level = level;
}

LogLevel Logger::min_level() const {
  std::lock_guard<std::mutex> lock(impl_->state.mutex);
  return impl_->state.minimum_level;
}

void Logger::add_console_sink(bool to_stderr) {
  std::lock_guard<std::mutex> lock(impl_->state.mutex);
  impl_->state.console_enabled = true;
  impl_->state.console_to_stderr = to_stderr;
}

bool Logger::add_file_sink(std::string_view path, bool truncate) {
  std::lock_guard<std::mutex> lock(impl_->state.mutex);
  auto& s = impl_->state;
  if (s.file.is_open()) s.file.close();
  s.file.open(std::string(path), truncate ? std::ios::out | std::ios::trunc
                                          : std::ios::out | std::ios::app);
  return s.file.is_open();
}

bool Logger::add_rotating_file_sink(std::string_view path, std::size_t max_size,
                                    std::size_t max_files) {
  std::lock_guard<std::mutex> lock(impl_->state.mutex);
  auto& s = impl_->state;
  if (s.ring.stream.is_open()) s.ring.stream.close();
  s.ring.path = std::string(path);
  s.ring.max_size = max_size;
  s.ring.max_files = std::max<std::size_t>(max_files, 1U);
  s.ring.stream.open(s.ring.path, std::ios::out | std::ios::app);
  return s.ring.stream.is_open();
}

void Logger::set_pattern(std::string_view pattern) {
  std::lock_guard<std::mutex> lock(impl_->state.mutex);
  impl_->state.pattern = std::string(pattern);
  impl_->state.pattern_custom = true;
}

void Logger::flush_on(LogLevel level) {
  std::lock_guard<std::mutex> lock(impl_->state.mutex);
  impl_->state.flush_level = level;
}

void Logger::flush() {
  std::lock_guard<std::mutex> lock(impl_->state.mutex);
  flush_sinks(impl_->state);
}

void Logger::remove_all_sinks() {
  std::lock_guard<std::mutex> lock(impl_->state.mutex);
  auto& s = impl_->state;
  close_sinks(s);
  s.console_enabled = false;
  s.ring = RingSink{};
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
