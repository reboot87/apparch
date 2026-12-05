#include "foundation/diagnostics/log.hpp"

#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>

namespace apparch::foundation {

struct LoggerRegistry::Impl {
  std::mutex mutex;
  std::unordered_map<std::string, LoggerPtr> loggers;
  LoggerPtr default_logger;
};

LoggerRegistry::LoggerRegistry() : impl_(std::make_unique<Impl>()) {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  impl_->default_logger = std::make_shared<Logger>("default");
  impl_->loggers.emplace(std::string(impl_->default_logger->name()),
                         impl_->default_logger);
}

LoggerRegistry::~LoggerRegistry() = default;

LoggerPtr LoggerRegistry::create(std::string_view name) {
  const std::string key(name);
  std::lock_guard<std::mutex> lock(impl_->mutex);
  const auto found = impl_->loggers.find(key);
  if (found != impl_->loggers.end()) {
    return found->second;
  }
  LoggerPtr logger = std::make_shared<Logger>(key);
  impl_->loggers.emplace(key, logger);
  return logger;
}

LoggerPtr LoggerRegistry::get(std::string_view name) const {
  const std::string key(name);
  std::lock_guard<std::mutex> lock(impl_->mutex);
  const auto found = impl_->loggers.find(key);
  return found != impl_->loggers.end() ? found->second : nullptr;
}

LoggerPtr LoggerRegistry::default_logger() const {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  return impl_->default_logger;
}

void LoggerRegistry::set_default_logger(LoggerPtr logger) {
  if (!logger) {
    return;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  impl_->default_logger = std::move(logger);
  impl_->loggers.emplace(std::string(logger->name()), std::move(logger));
}

}  // namespace apparch::foundation
