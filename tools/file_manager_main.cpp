// Desktop file manager: a thin shell around application::FileBrowser.
//
// GUI mode opens the platform view; --list renders the same state as text,
// which is what the tests and the non-Windows CI jobs exercise.

#include <cstdio>
#include <filesystem>
#include <string>

#include "application/file_browser.hpp"
#include "foundation/diagnostics/log.hpp"
#include "foundation/system/command_line.hpp"
#include "ui/app.hpp"

namespace {

void print_usage() {
  std::printf(
      "用法:\n"
      "  apparch_files [目录]          打开文件管理窗口\n"
      "  apparch_files --list [目录]   无界面列出目录内容\n"
      "  apparch_files --help\n");
}

int list_directory(const apparch::application::FileBrowser& browser) {
  std::printf("%s\n", browser.current().u8string().c_str());
  for (const apparch::application::FileEntry& entry : browser.entries()) {
    std::printf("%-40s %10s  %s%s\n", entry.name.c_str(),
                entry.size_text.c_str(), entry.modified_text.c_str(),
                entry.is_directory ? "  <DIR>" : "");
  }
  std::printf("%s\n", browser.status_text().c_str());
  if (!browser.last_error().empty()) {
    std::fprintf(stderr, "%s\n", browser.last_error().c_str());
    return 1;
  }
  return 0;
}

}  // namespace

int main(int argc, char** argv) {
  bool list_mode = false;
  std::filesystem::path start;

  // See foundation/system/command_line.hpp: argv bytes are not a valid path.
  const apparch::foundation::CommandLine line =
      apparch::foundation::command_line(argc, argv);

  for (std::size_t index = 1; index < line.size(); ++index) {
    const std::string& argument = line.text[index];
    if (argument == "--list") {
      list_mode = true;
    } else if (argument == "--help" || argument == "-h") {
      print_usage();
      return 0;
    } else if (!argument.empty() && argument[0] == '-') {
      std::fprintf(stderr, "未知选项: %s\n", argument.c_str());
      print_usage();
      return 1;
    } else {
      start = line.paths[index];
    }
  }

  // Named logger: %n shows up as "files" in every line, and the pattern stays
  // in one place instead of being repeated at each call site.
  apparch::foundation::LoggerRegistry loggers;
  auto logger = loggers.create("files");
  logger->set_pattern("[%n][%l] %v");

  apparch::application::FileBrowser browser(logger, start);
  if (list_mode) {
    return list_directory(browser);
  }

  apparch::ui::FileManagerOptions options;
  return apparch::ui::run_file_manager(browser, options);
}
