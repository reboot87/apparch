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
               browser.current().u8string().c_str());
  std::fprintf(stderr, "try: apparch_files --list <directory>\n");
  return 2;
}

int run_media_player(application::MediaPlayer& player,
                     const MediaPlayerOptions& options) {
  std::fprintf(stderr,
               "%s: no GUI implementation on this platform yet.\n",
               options.title.c_str());
  if (!options.initial_path.empty()) {
    const foundation::Result<void> opened = player.open(options.initial_path);
    if (!opened.ok()) {
      std::fprintf(stderr, "open failed: %s\n", opened.error().message.c_str());
    }
  }
  return 2;
}

int run_net_console(application::NetConsole& console,
                    const NetConsoleOptions& options) {
  std::fprintf(stderr, "%s: no GUI implementation on this platform yet.\n",
               options.title.c_str());
  std::fprintf(stderr, "transport: %s\n",
               application::to_string(console.transport()));
  std::fprintf(stderr, "try: apparch_net --serve <port> or --connect <host:port>\n");
  return 2;
}

}  // namespace apparch::ui
