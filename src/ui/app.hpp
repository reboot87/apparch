#pragma once

#include <string>

#include "application/file_browser.hpp"

namespace apparch::ui {

struct FileManagerOptions {
  std::string title = "apparch 文件管理";
};

// Runs the platform's file manager view until the user closes it and returns
// the process exit code. Windows opens a Win32 window with a report-mode list
// view; every other platform prints a notice and returns 2, so the executable
// stays buildable (and CI stays green) everywhere.
int run_file_manager(application::FileBrowser& browser,
                     const FileManagerOptions& options);

}  // namespace apparch::ui
