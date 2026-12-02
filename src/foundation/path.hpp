#pragma once

#include <filesystem>
#include <string_view>

namespace apparch::foundation {

std::filesystem::path data_dir(std::string_view app_name);
bool ensure_dir(const std::filesystem::path& path);

}  // namespace apparch::foundation
