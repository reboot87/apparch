#include "foundation/system/config.hpp"

#include <fstream>

namespace apparch::foundation {

Result<Config> Config::load(const std::filesystem::path& path) {
  Config config;
  std::ifstream in(path);
  if (!in) {
    return foundation::Error{foundation::ErrorCode::kIo, std::string(__func__) + ": " + "cannot open config file: " + path.string()};
  }
  std::string line;
  while (std::getline(in, line)) {
    const std::size_t equals = line.find('=');
    if (equals == std::string::npos || line.empty() || line.front() == '#') {
      continue;
    }
    std::string key = line.substr(0U, equals);
    std::string value = line.substr(equals + 1U);
    if (!key.empty() && key.back() == '\r') {
      key.pop_back();
    }
    if (!value.empty() && value.back() == '\r') {
      value.pop_back();
    }
    if (key == "storage.backend") {
      config.storage_backend_ = value;
    }
  }
  return config;
}

std::string Config::get(std::string_view key, std::string_view fallback) const {
  if (key == "storage.backend") {
    return storage_backend_;
  }
  return std::string(fallback);
}

}  // namespace apparch::foundation
