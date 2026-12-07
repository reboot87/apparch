#pragma once

#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "foundation/core/result.hpp"

namespace apparch::foundation {

// A flat "key=value" configuration file. '#' starts a comment, blank lines and
// lines without '=' are ignored, and there are no sections. Keys and values are
// trimmed, so "a = b" and "a=b" are the same entry.
//
// Values are stored as text and parsed on demand: a malformed number is
// reported as Error(kFormat) instead of silently becoming 0.
class Config {
 public:
  // Missing file is Error(kNotFound); an unreadable file is kIo. A file that
  // exists but contains no usable line yields an empty Config.
  static Result<Config> load(const std::filesystem::path& path);

  // Writes every key in sorted order through atomic_write(), so a crash in the
  // middle of a save never leaves a half-written config on disk.
  Result<void> save(const std::filesystem::path& path) const;

  // Absent key returns nullopt, never an empty string masquerading as a value.
  std::optional<std::string> find(std::string_view key) const;
  std::string get(std::string_view key, std::string_view fallback = {}) const;

  // kNotFound when the key is absent, kFormat when the value does not parse.
  Result<std::int64_t> get_int(std::string_view key) const;
  Result<double> get_double(std::string_view key) const;
  // Accepts true/false, 1/0, yes/no, on/off (case-insensitive).
  Result<bool> get_bool(std::string_view key) const;

  void set(std::string_view key, std::string_view value);
  bool erase(std::string_view key);

  std::size_t size() const noexcept { return values_.size(); }
  bool empty() const noexcept { return values_.empty(); }
  // Sorted, which is also the order save() writes.
  std::vector<std::string> keys() const;

 private:
  std::map<std::string, std::string> values_;
};

}  // namespace apparch::foundation
