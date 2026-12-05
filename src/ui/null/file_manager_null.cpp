// Fallback view for platforms without a GUI implementation yet.
//
// It keeps apparch_files buildable everywhere (Linux, macOS, Android CI) and
// tells the user how to browse headlessly instead of failing silently.

#include "ui/app.hpp"

#include <cstdio>

namespace apparch::ui {

int run_file_manager(application::FileBrowser& browser,
                     const FileManagerOptions& options) {
  std::fprintf(stderr,
               "%s: no GUI implementation on this platform yet.\n",
               options.title.c_str());
  std::fprintf(stderr, "current directory: %s\n",
               browser.current().string().c_str());
  std::fprintf(stderr, "try: apparch_files --list <directory>\n");
  return 2;
}

}  // namespace apparch::ui
