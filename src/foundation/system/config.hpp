#pragma once

#include <filesystem>
#include <string>
#include <string_view>

#include "foundation/core/result.hpp"

namespace apparch::foundation {

class Config {
 public:
  static Result<Config> load(const std::filesystem::path& path);

  std::string get(std::string_view key, std::string_view fallback) const;

 private:
  std::string storage_backend_ = "file";
};

}  // namespace apparch::foundation
