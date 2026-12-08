#include "kv_store.hpp"

#include "foundation/system/error_text.hpp"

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
      return foundation::platform_error(foundation::ErrorCode::kIo, std::string(__func__) + ": " + "cannot create kv directory: " + root_.u8string(), ec);
    }
    std::ofstream out(key_path(root_, key), std::ios::binary | std::ios::trunc);
    if (!out) {
      // fstream does not reliably publish which OS code caused the failure;
      // attaching a stale GetLastError() would be worse than no code at all.
      return foundation::Error{foundation::ErrorCode::kIo,
                               std::string(__func__) + ": " + "cannot open kv file for write: " +
                                   key_path(root_, key).u8string()};
    }
    out.write(value.data(), static_cast<std::streamsize>(value.size()));
    return true;
  }

  foundation::Result<std::string> get(std::string_view key) const override {
    std::ifstream in(key_path(root_, key), std::ios::binary);
    if (!in) {
      return foundation::Error{foundation::ErrorCode::kNotFound, std::string(__func__) + ": " + "key not found: " + std::string(key)};
    }
    std::ostringstream buffer;
    buffer << in.rdbuf();
    return buffer.str();
  }

  foundation::Result<bool> remove(std::string_view key) override {
    std::error_code ec;
    const std::size_t count = std::filesystem::remove(key_path(root_, key), ec);
    if (ec) {
      return foundation::platform_error(foundation::ErrorCode::kIo, std::string(__func__) + ": " + "cannot remove kv file: " + key_path(root_, key).u8string(), ec);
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
      std::string key = item.path().stem().u8string();
      entries.push_back({std::move(key), buffer.str()});
    }
    if (ec) {
      return foundation::platform_error(foundation::ErrorCode::kIo, std::string(__func__) + ": " + "cannot list kv directory: " + root_.u8string(), ec);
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
