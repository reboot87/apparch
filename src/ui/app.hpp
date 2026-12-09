#pragma once

#include <filesystem>
#include <string>

#include "application/file_browser.hpp"
#include "application/media_player.hpp"
#include "application/net_console.hpp"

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

struct MediaPlayerOptions {
  std::string title = "apparch 播放器";
  // Empty means the user picks a file from the menu. A non-empty path is
  // opened on startup so the executable can be launched from a shell.
  std::filesystem::path initial_path;
};

// Runs the platform's media player view until the window closes. On platforms
// without a GUI this prints a notice and returns 2, keeping the executable
// buildable everywhere; the playback state machine itself is tested headlessly.
int run_media_player(application::MediaPlayer& player,
                     const MediaPlayerOptions& options);

struct NetConsoleOptions {
  std::string title = "apparch 网络控制台";
};

// Runs the platform's network console view until the window closes. The
// console owns its I/O threads; this function only turns its NetView into
// widgets and forwards clicks back as commands.
int run_net_console(application::NetConsole& console,
                    const NetConsoleOptions& options);

}  // namespace apparch::ui
