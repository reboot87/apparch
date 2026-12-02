#include "kv_store.hpp"

#include <fstream>
#include <sstream>

namespace apparch::platform {
namespace {

std::filesystem::path key_path(const std::filesystem::path& root,
                               std::string_view key) {
  std::string safe;
  safe.reserve(key.size());
  for (char c : key) {
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                    (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
    safe.push_back(ok ? c : '_');
  }
  return root / (safe + ".kv");
}

class FileKvStore final : public KvStore {
 public:
  explicit FileKvStore(std::filesystem::path root) : root_(std::move(root)) {}

  foundation::Result<bool> put(std::string_view key,
                               std::string_view value) override {
    std::error_code ec;
    std::filesystem::create_directories(root_, ec);
    if (ec) {
      return foundation::Error{"cannot create kv directory: " + ec.message()};
    }
    std::ofstream out(key_path(root_, key), std::ios::binary | std::ios::trunc);
    if (!out) {
      return foundation::Error{"cannot open kv file for write"};
    }
    out.write(value.data(), static_cast<std::streamsize>(value.size()));
    return true;
  }

  foundation::Result<std::string> get(std::string_view key) const override {
    std::ifstream in(key_path(root_, key), std::ios::binary);
    if (!in) {
      return foundation::Error{"key not found: " + std::string(key)};
    }
    std::ostringstream buffer;
    buffer << in.rdbuf();
    return buffer.str();
  }

  foundation::Result<bool> remove(std::string_view key) override {
    std::error_code ec;
    const std::size_t count = std::filesystem::remove(key_path(root_, key), ec);
    if (ec) {
      return foundation::Error{"cannot remove kv file: " + ec.message()};
    }
    return count > 0U;
  }

  foundation::Result<std::vector<KvEntry>> all() const override {
    std::vector<KvEntry> entries;
    std::error_code ec;
    if (!std::filesystem::exists(root_, ec)) {
      return entries;
    }
    for (const auto& item : std::filesystem::directory_iterator(root_, ec)) {
      if (!item.is_regular_file() || item.path().extension() != ".kv") {
        continue;
      }
      std::ifstream in(item.path(), std::ios::binary);
      std::ostringstream buffer;
      buffer << in.rdbuf();
      std::string key = item.path().stem().string();
      entries.push_back({std::move(key), buffer.str()});
    }
    if (ec) {
      return foundation::Error{"cannot list kv directory: " + ec.message()};
    }
    return entries;
  }

 private:
  std::filesystem::path root_;
};

}  // namespace

std::shared_ptr<KvStore> make_file_kv_store(const std::filesystem::path& root) {
  return std::make_shared<FileKvStore>(root);
}

}  // namespace apparch::platform
