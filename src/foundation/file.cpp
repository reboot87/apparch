#include "file.hpp"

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
