#pragma once

#include <filesystem>
#include <string_view>

namespace apparch::foundation {

// Writes a temporary file then renames it into place, so readers never see a
// partially written file. Returns false on any filesystem error.
bool atomic_write(const std::filesystem::path& target, std::string_view content);

}  // namespace apparch::foundation
