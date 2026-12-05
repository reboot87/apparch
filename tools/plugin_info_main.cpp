#include "foundation/system/path.hpp"
#include "foundation/system/plugin.hpp"

#include <cstddef>
#include <cstdio>
#include <filesystem>
#include <string>

// apparch_plugin_info - list the plugins found in a directory.
//
//   apparch_plugin_info [plugin-dir]
//
// With no argument the directory next to this executable is used, which is
// where a deployment drops its plugin libraries. Libraries that fail to load
// are reported on stderr instead of being silently ignored.

namespace {

void print_usage() {
  std::printf(
      "usage: apparch_plugin_info [plugin-dir]\n"
      "\n"
      "Lists every plugin library in <plugin-dir> (default: the directory of\n"
      "this executable) with its ABI-validated metadata and features.\n");
}

}  // namespace

int main(int argc, char** argv) {
  using namespace apparch;

  for (int i = 1; i < argc; ++i) {
    const std::string arg(argv[i]);
    if (arg == "-h" || arg == "--help") {
      print_usage();
      return 0;
    }
  }

  std::filesystem::path directory;
  if (argc > 1) {
    directory = argv[1];
  } else {
    const foundation::Result<std::filesystem::path> located =
        foundation::executable_dir();
    if (!located) {
      std::fprintf(stderr, "cannot determine the plugin directory: %s\n",
                   located.error().message.c_str());
      return 2;
    }
    directory = located.value();
  }

  foundation::PluginHost host;
  const foundation::Result<foundation::ScanReport> scan = host.scan(directory);
  if (!scan) {
    std::fprintf(stderr, "cannot scan plugins: %s\n",
                 scan.error().message.c_str());
    return 2;
  }

  std::printf("plugin directory: %s\n", directory.string().c_str());
  std::printf("loaded: %zu\n", scan.value().loaded);
  for (const foundation::Plugin& plugin : host.plugins()) {
    const std::optional<foundation::PluginInfo> info = plugin.info();
    if (!info) {
      continue;
    }
    std::printf("  %s %s\n", info.value().name.c_str(),
                info.value().version.c_str());
    if (!info.value().description.empty()) {
      std::printf("    %s\n", info.value().description.c_str());
    }
    std::printf("    path: %s\n", info.value().path.string().c_str());
    for (const std::string& feature : info.value().features) {
      std::printf("    feature: %s\n", feature.c_str());
    }
  }
  for (const std::string& error : scan.value().errors) {
    std::fprintf(stderr, "skipped: %s\n", error.c_str());
  }

  return host.empty() ? 1 : 0;
}
