// Desktop media player entry point. The GUI is Win32-only; --info exercises the
// same MediaPlayer open path headlessly so CI and shell users get a useful
// answer instead of silently starting an unavailable window.

#include <cstdio>
#include <filesystem>
#include <string>

#include "application/media_player.hpp"
#include "foundation/diagnostics/log.hpp"
#include "foundation/system/command_line.hpp"
#include "ui/app.hpp"

namespace {

void print_usage() {
  std::printf(
      "用法:\n"
      "  apparch_player [文件]        打开播放器窗口\n"
      "  apparch_player --info 文件   只打印媒体信息\n"
      "  apparch_player --help\n");
}

}  // namespace

int main(int argc, char** argv) {
  bool info_only = false;
  std::filesystem::path path;

  // Not argv[i] directly: see foundation/system/command_line.hpp — the C
  // runtime's bytes go through the locale when turned into a path, which throws
  // for any non-ASCII name.
  const apparch::foundation::CommandLine line =
      apparch::foundation::command_line(argc, argv);

  for (std::size_t index = 1; index < line.size(); ++index) {
    const std::string& argument = line.text[index];
    if (argument == "--info") {
      info_only = true;
    } else if (argument == "--help" || argument == "-h") {
      print_usage();
      return 0;
    } else if (!argument.empty() && argument[0] == '-') {
      std::fprintf(stderr, "未知选项: %s\n", argument.c_str());
      print_usage();
      return 1;
    } else {
      path = line.paths[index];
    }
  }

  apparch::foundation::LoggerRegistry loggers;
  auto logger = loggers.create("player");
  logger->set_pattern("[%n][%l] %v");

  apparch::application::MediaPlayer player(logger);

  if (info_only) {
    if (path.empty()) {
      std::fprintf(stderr, "--info 需要指定文件\n");
      return 1;
    }
    const apparch::foundation::Result<void> opened = player.open(path);
    if (!opened.ok()) {
      std::fprintf(stderr, "%s\n", opened.error().message.c_str());
      return 1;
    }
    std::printf("时长(ms): %lld\n",
                static_cast<long long>(player.duration_ms()));
    std::printf("视频: %s\n", player.has_video() ? "是" : "否");
    std::printf("解码: %s\n", player.view().decoder_text.c_str());
    std::printf("音频: %s\n", player.has_audio() ? "是" : "否");
    return 0;
  }

  apparch::ui::MediaPlayerOptions options;
  options.initial_path = path;
  return apparch::ui::run_media_player(player, options);
}
