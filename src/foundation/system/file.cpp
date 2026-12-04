#include "foundation/system/file.hpp"

#include <chrono>
#include <fstream>
#include <iterator>
#include <string>

namespace apparch::foundation {

std::string read_file(const std::filesystem::path& path, bool& ok) {
  std::ifstream stream(path, std::ios::binary);
  ok = stream.good();
  if (!ok) {
    return {};
  }
  return std::string(std::istreambuf_iterator<char>(stream),
                      std::istreambuf_iterator<char>());
}

std::string read_file(const std::filesystem::path& path) {
  bool ignored = false;
  return read_file(path, ignored);
}

bool write_file(const std::filesystem::path& target, std::string_view content) {
  std::error_code ec;
  const auto parent = target.parent_path();
  if (!parent.empty()) {
    std::filesystem::create_directories(parent, ec);
    if (ec) {
      return false;
    }
  }
  std::ofstream out(target, std::ios::binary | std::ios::trunc);
  if (!out) {
    return false;
  }
  out.write(content.data(), static_cast<std::streamsize>(content.size()));
  out.flush();
  return static_cast<bool>(out);
}

bool file_exists(const std::filesystem::path& path) noexcept {
  std::error_code ec;
  return std::filesystem::exists(path, ec);
}

std::uintmax_t file_size(const std::filesystem::path& path) noexcept {
  std::error_code ec;
  const auto size = std::filesystem::file_size(path, ec);
  return ec ? 0U : size;
}

bool copy_file(const std::filesystem::path& from,
               const std::filesystem::path& to, bool overwrite) {
  std::error_code ec;
  if (const auto parent = to.parent_path(); !parent.empty()) {
    std::filesystem::create_directories(parent, ec);
    if (ec) return false;
  }
  if (!overwrite && std::filesystem::exists(to, ec)) return false;
  // Remove an existing destination first: some standard libraries (notably
  // MinGW) do not honor copy_options::overwrite_existing reliably.
  if (std::filesystem::exists(to, ec)) {
    std::filesystem::remove(to, ec);
    if (ec) return false;
  }
  std::filesystem::copy_file(from, to, std::filesystem::copy_options::none, ec);
  return !ec;
}

bool move_file(const std::filesystem::path& from,
               const std::filesystem::path& to) {
  std::error_code ec;
  if (const auto parent = to.parent_path(); !parent.empty()) {
    std::filesystem::create_directories(parent, ec);
    if (ec) return false;
  }
  std::filesystem::rename(from, to, ec);
  if (!ec) return true;
  // rename fails across filesystems; fall back to copy + remove.
  if (!copy_file(from, to, true)) return false;
  std::filesystem::remove(from, ec);
  return !ec;
}

bool atomic_write(const std::filesystem::path& target, std::string_view content) {
  std::error_code ec;
  const auto parent = target.parent_path();
  if (!parent.empty()) {
    std::filesystem::create_directories(parent, ec);
    if (ec) {
      return false;
    }
  }

  const std::filesystem::path temporary =
      target.string() + ".tmp-" + std::to_string(
          std::chrono::steady_clock::now().time_since_epoch().count());
  {
    std::ofstream out(temporary, std::ios::binary | std::ios::trunc);
    if (!out) {
      return false;
    }
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
    out.flush();
    if (!out) {
      return false;
    }
  }

  std::filesystem::rename(temporary, target, ec);
  if (ec) {
    std::filesystem::remove(temporary, ec);
    return false;
  }
  return true;
}

}  // namespace apparch::foundation
