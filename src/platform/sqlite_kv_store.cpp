#include "sqlite_kv_store.hpp"

#include <sqlite3.h>

#include <string>
#include <utility>
#include <vector>

#include "foundation/core/result.hpp"

namespace apparch::platform {
namespace {

class SqliteKvStore final : public KvStore {
 public:
  explicit SqliteKvStore(sqlite3* db) : db_(db) {}

  ~SqliteKvStore() override {
    if (db_ != nullptr) {
      sqlite3_close(db_);
      db_ = nullptr;
    }
  }

  foundation::Result<bool> put(std::string_view key,
                               std::string_view value) override {
    sqlite3_stmt* stmt = nullptr;
    const int rc = sqlite3_prepare_v2(
        db_, "INSERT INTO kv(key,value) VALUES(?1,?2) "
             "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        -1, &stmt, nullptr);
    if (rc != SQLITE_OK) {
      return foundation::Error{foundation::ErrorCode::kExternal, std::string(__func__) + ": " + sqlite3_errmsg(db_)};
    }
    sqlite3_bind_text(stmt, 1, key.data(), static_cast<int>(key.size()), SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, value.data(), static_cast<int>(value.size()), SQLITE_TRANSIENT);
    const int step = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (step != SQLITE_DONE) {
      return foundation::Error{foundation::ErrorCode::kExternal, std::string(__func__) + ": " + sqlite3_errmsg(db_)};
    }
    return true;
  }

  foundation::Result<std::string> get(std::string_view key) const override {
    sqlite3_stmt* stmt = nullptr;
    const int rc = sqlite3_prepare_v2(db_, "SELECT value FROM kv WHERE key=?1", -1,
                                      &stmt, nullptr);
    if (rc != SQLITE_OK) {
      return foundation::Error{foundation::ErrorCode::kExternal, std::string(__func__) + ": " + sqlite3_errmsg(db_)};
    }
    sqlite3_bind_text(stmt, 1, key.data(), static_cast<int>(key.size()), SQLITE_TRANSIENT);
    const int step = sqlite3_step(stmt);
    if (step != SQLITE_ROW) {
      sqlite3_finalize(stmt);
      return foundation::Error{foundation::ErrorCode::kNotFound, std::string(__func__) + ": " + "key not found: " + std::string(key)};
    }
    const auto* text = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0));
    const int bytes = sqlite3_column_bytes(stmt, 0);
    std::string value(text == nullptr ? "" : text,
                      static_cast<std::size_t>(bytes < 0 ? 0 : bytes));
    sqlite3_finalize(stmt);
    return value;
  }

  foundation::Result<bool> remove(std::string_view key) override {
    sqlite3_stmt* stmt = nullptr;
    const int rc = sqlite3_prepare_v2(db_, "DELETE FROM kv WHERE key=?1", -1, &stmt,
                                      nullptr);
    if (rc != SQLITE_OK) {
      return foundation::Error{foundation::ErrorCode::kExternal, std::string(__func__) + ": " + sqlite3_errmsg(db_)};
    }
    sqlite3_bind_text(stmt, 1, key.data(), static_cast<int>(key.size()), SQLITE_TRANSIENT);
    const int step = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (step != SQLITE_DONE) {
      return foundation::Error{foundation::ErrorCode::kExternal, std::string(__func__) + ": " + sqlite3_errmsg(db_)};
    }
    return true;
  }

  foundation::Result<std::vector<KvEntry>> all() const override {
    sqlite3_stmt* stmt = nullptr;
    const int rc = sqlite3_prepare_v2(db_, "SELECT key,value FROM kv", -1, &stmt,
                                      nullptr);
    if (rc != SQLITE_OK) {
      return foundation::Error{foundation::ErrorCode::kExternal, std::string(__func__) + ": " + sqlite3_errmsg(db_)};
    }
    std::vector<KvEntry> entries;
    while (sqlite3_step(stmt) == SQLITE_ROW) {
      const auto* key = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0));
      const auto* value = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 1));
      const int key_bytes = sqlite3_column_bytes(stmt, 0);
      const int value_bytes = sqlite3_column_bytes(stmt, 1);
      entries.push_back({
          std::string(key == nullptr ? "" : key, static_cast<std::size_t>(key_bytes < 0 ? 0 : key_bytes)),
          std::string(value == nullptr ? "" : value, static_cast<std::size_t>(value_bytes < 0 ? 0 : value_bytes))});
    }
    sqlite3_finalize(stmt);
    return entries;
  }

 private:
  sqlite3* db_ = nullptr;
};

}  // namespace

std::shared_ptr<KvStore> make_sqlite_kv_store(const std::string& path) {
  sqlite3* db = nullptr;
  if (sqlite3_open(path.c_str(), &db) != SQLITE_OK) {
    if (db != nullptr) {
      sqlite3_close(db);
    }
    return nullptr;
  }
  char* message = nullptr;
  const int rc = sqlite3_exec(db,
                              "CREATE TABLE IF NOT EXISTS kv("
                              "key TEXT PRIMARY KEY, value TEXT NOT NULL)",
                              nullptr, nullptr, &message);
  if (rc != SQLITE_OK) {
    sqlite3_free(message);
    sqlite3_close(db);
    return nullptr;
  }
  return std::make_shared<SqliteKvStore>(db);
}

}  // namespace apparch::platform
