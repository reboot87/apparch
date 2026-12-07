#include "foundation/system/config.hpp"

#include <cerrno>
#include <cstdlib>
#include <utility>

#include "foundation/system/file.hpp"
#include "foundation/text/string.hpp"

namespace apparch::foundation {
namespace {

Error missing_key(const char* function, std::string_view key) {
  return Error{ErrorCode::kNotFound,
               std::string(function) + ": key '" + std::string(key) +
                   "' is not set"};
}

Error bad_value(const char* function, std::string_view key,
                std::string_view value) {
  return Error{ErrorCode::kFormat,
               std::string(function) + ": value '" + std::string(value) +
                   "' for key '" + std::string(key) + "' is not valid"};
}

}  // namespace

Result<Config> Config::load(const std::filesystem::path& path) {
  const Result<std::string> content = read_file(path);
  if (!content) {
    return Result<Config>(content.error());
  }

  Config config;
  for (const std::string& raw : split(content.value(), '\n')) {
    const std::string line = trim(raw);
    if (line.empty() || line.front() == '#') {
      continue;
    }
    const std::size_t equals = line.find('=');
    if (equals == std::string::npos) {
      continue;
    }
    const std::string key = trim(line.substr(0U, equals));
    if (key.empty()) {
      continue;
    }
    config.values_[key] = trim(line.substr(equals + 1U));
  }
  return config;
}

Result<void> Config::save(const std::filesystem::path& path) const {
  std::string text = "# apparch config\n";
  for (const auto& entry : values_) {
    text += entry.first;
    text += '=';
    text += entry.second;
    text += '\n';
  }
  return atomic_write(path, text);
}

std::optional<std::string> Config::find(std::string_view key) const {
  const auto found = values_.find(std::string(key));
  if (found == values_.end()) {
    return std::nullopt;
  }
  return found->second;
}

std::string Config::get(std::string_view key,
                        std::string_view fallback) const {
  const std::optional<std::string> value = find(key);
  return value ? *value : std::string(fallback);
}

Result<std::int64_t> Config::get_int(std::string_view key) const {
  const std::optional<std::string> value = find(key);
  if (!value) {
    return Result<std::int64_t>(missing_key(__func__, key));
  }
  if (value->empty()) {
    return Result<std::int64_t>(bad_value(__func__, key, *value));
  }
  errno = 0;
  char* end = nullptr;
  const long long parsed = std::strtoll(value->c_str(), &end, 10);
  if (errno == ERANGE || end != value->c_str() + value->size()) {
    return Result<std::int64_t>(bad_value(__func__, key, *value));
  }
  return static_cast<std::int64_t>(parsed);
}

Result<double> Config::get_double(std::string_view key) const {
  const std::optional<std::string> value = find(key);
  if (!value) {
    return Result<double>(missing_key(__func__, key));
  }
  if (value->empty()) {
    return Result<double>(bad_value(__func__, key, *value));
  }
  errno = 0;
  char* end = nullptr;
  const double parsed = std::strtod(value->c_str(), &end);
  if (errno == ERANGE || end != value->c_str() + value->size()) {
    return Result<double>(bad_value(__func__, key, *value));
  }
  return parsed;
}

Result<bool> Config::get_bool(std::string_view key) const {
  const std::optional<std::string> value = find(key);
  if (!value) {
    return Result<bool>(missing_key(__func__, key));
  }
  const std::string lowered = to_lower(trim(*value));
  if (lowered == "true" || lowered == "1" || lowered == "yes" ||
      lowered == "on") {
    return true;
  }
  if (lowered == "false" || lowered == "0" || lowered == "no" ||
      lowered == "off") {
    return false;
  }
  return Result<bool>(bad_value(__func__, key, *value));
}

void Config::set(std::string_view key, std::string_view value) {
  values_[std::string(key)] = std::string(value);
}

bool Config::erase(std::string_view key) {
  return values_.erase(std::string(key)) != 0U;
}

std::vector<std::string> Config::keys() const {
  std::vector<std::string> result;
  result.reserve(values_.size());
  for (const auto& entry : values_) {
    result.push_back(entry.first);
  }
  return result;
}

}  // namespace apparch::foundation
