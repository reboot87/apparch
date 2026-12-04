#pragma once

#include <filesystem>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "foundation/core/result.hpp"

namespace apparch::platform {

struct KvEntry {
  std::string key;
  std::string value;
};

class KvStore {
 public:
  virtual ~KvStore() = default;

  virtual foundation::Result<bool> put(std::string_view key, std::string_view value) = 0;
  virtual foundation::Result<std::string> get(std::string_view key) const = 0;
  virtual foundation::Result<bool> remove(std::string_view key) = 0;
  virtual foundation::Result<std::vector<KvEntry>> all() const = 0;
};

std::shared_ptr<KvStore> make_file_kv_store(const std::filesystem::path& root);

}  // namespace apparch::platform
