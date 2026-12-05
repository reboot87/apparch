#pragma once

#include <filesystem>

#include <windows.h>

namespace apparch::ui::win32 {

// Modeless tool windows. Each one opens over the file manager and exercises
// existing foundation capabilities; none of them owns browsing state.
void show_properties(HWND owner, const std::filesystem::path& path,
                     bool is_directory);
void show_path_tool(HWND owner, const std::filesystem::path& current);
void show_editor(HWND owner, const std::filesystem::path& path);

}  // namespace apparch::ui::win32
