#include "foundation/system/command_line.hpp"
#include "foundation/system/file.hpp"
#include "platform/crash_analyzer.hpp"
#include "platform/crash_handler.hpp"

#include <cstdio>
#include <filesystem>
#include <string>

// apparch_crash_report - turn a .dmp into something a human can read.
//
//   apparch_crash_report <dump.dmp>
//   apparch_crash_report --latest [dump-dir]
//   options: --html <path> | --no-html | --json <path> | --quiet

namespace {

void print_usage() {
  std::printf(
      "usage: apparch_crash_report <dump.dmp> [options]\n"
      "       apparch_crash_report --latest [dump-dir] [options]\n"
      "\n"
      "options:\n"
      "  --html <path>   write the HTML report to <path>\n"
      "  --no-html       skip the HTML report\n"
      "  --json <path>   write a machine readable report\n"
      "  --quiet         do not print the text report\n"
      "  -h, --help      show this help\n"
      "\n"
      "environment:\n"
      "  APPARCH_ADDR2LINE  addr2line executable used for MinGW/DWARF symbols\n"
      "  _NT_SYMBOL_PATH    PDB search path used by dbghelp\n");
}

}  // namespace

int main(int argc, char** argv) {
  using namespace apparch;

  std::filesystem::path dump;
  std::filesystem::path html;
  std::filesystem::path json;
  bool want_html = true;
  bool quiet = false;
  bool latest = false;
  std::filesystem::path latest_dir{"."};

  // See foundation/system/command_line.hpp: argv bytes are not a valid path.
  const foundation::CommandLine line = foundation::command_line(argc, argv);

  for (std::size_t index = 1; index < line.size(); ++index) {
    const std::string& argument = line.text[index];
    if (argument == "-h" || argument == "--help") {
      print_usage();
      return 0;
    }
    if (argument == "--no-html") {
      want_html = false;
      continue;
    }
    if (argument == "--quiet") {
      quiet = true;
      continue;
    }
    if (argument == "--latest") {
      latest = true;
      const std::size_t next = index + 1;
      if (next < line.size() && !line.text[next].empty() &&
          line.text[next][0] != '-') {
        latest_dir = line.paths[next];
        index = next;
      }
      continue;
    }
    if (argument == "--html" || argument == "--json") {
      const std::size_t next = index + 1;
      if (next >= line.size()) {
        std::fprintf(stderr, "missing value for %s\n", argument.c_str());
        return 2;
      }
      if (argument == "--html") {
        html = line.paths[next];
      } else {
        json = line.paths[next];
      }
      index = next;
      continue;
    }
    if (!argument.empty() && argument[0] == '-') {
      std::fprintf(stderr, "unknown option: %s\n", argument.c_str());
      print_usage();
      return 2;
    }
    if (!dump.empty()) {
      std::fprintf(stderr, "only one dump can be analyzed at a time\n");
      return 2;
    }
    dump = line.paths[index];
  }

  if (latest) {
    auto newest = platform::latest_crash_dump(latest_dir);
    if (!newest.ok()) {
      std::fprintf(stderr, "no dump in %s\n", latest_dir.u8string().c_str());
      return 1;
    }
    dump = newest.value();
  }
  if (dump.empty()) {
    print_usage();
    return 2;
  }

  auto report = platform::analyze_minidump(dump);
  if (!report.ok()) {
    std::fprintf(stderr, "analysis failed: %s\n", report.error().message.c_str());
    return 1;
  }

  if (!quiet) {
    std::fputs(platform::render_text_report(report.value()).c_str(), stdout);
  }

  if (want_html) {
    std::filesystem::path target = html;
    if (target.empty()) {
      target = dump;
      target.replace_extension(".html");
    }
    const foundation::Result<void> written =
        platform::write_html_report(report.value(), target);
    if (!written) {
      std::fprintf(stderr, "cannot write %s: %s\n", target.u8string().c_str(),
                   written.error().message.c_str());
      return 1;
    }
    std::printf("\nHTML report: %s\n", target.u8string().c_str());
  }

  if (!json.empty()) {
    const foundation::Result<void> written = foundation::atomic_write(
        json, platform::render_json_report(report.value()));
    if (!written) {
      std::fprintf(stderr, "cannot write %s: %s\n", json.u8string().c_str(),
                   written.error().message.c_str());
      return 1;
    }
    std::printf("JSON report: %s\n", json.u8string().c_str());
  }
  return 0;
}
