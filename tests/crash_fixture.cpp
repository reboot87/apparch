#include "foundation/diagnostics/log.hpp"
#include "platform/crash_handler.hpp"

#include <cstdio>
#include <cstring>
#include <filesystem>

// Child process used by test_crash.cpp. It installs the crash handler, then
// either crashes for real or writes an on-demand dump, so the analyzer has a
// genuine minidump to read.

namespace {

// Volatile so the compiler cannot prove the pointer is null and fold the store
// away: the load and store really happen and the store faults.
int* volatile g_null_pointer = nullptr;

#if defined(_MSC_VER)
#define APPARCH_NOINLINE __declspec(noinline)
#else
#define APPARCH_NOINLINE __attribute__((noinline))
#endif

APPARCH_NOINLINE void crash_leaf(int value) { *g_null_pointer = value; }

APPARCH_NOINLINE void crash_middle(int value) { crash_leaf(value + 1); }

APPARCH_NOINLINE void crash_outer(int value) { crash_middle(value + 1); }

}  // namespace

int main(int argc, char** argv) {
  using namespace apparch;

  const std::filesystem::path dump_dir =
      argc > 1 ? std::filesystem::path(argv[1])
               : std::filesystem::path(".");
  const bool on_demand =
      argc > 2 && std::strcmp(argv[2], "--soft") == 0;

  platform::CrashOptions options;
  options.dump_dir = dump_dir;
  options.app_name = "crash_fixture";
  options.app_version = "1.2.3";
  options.process_role = "crash-fixture";
  options.max_dumps = 5;

  foundation::LoggerRegistry loggers;
  auto logger = loggers.create("crash");
  logger->set_pattern("[%n][%l] %v");

  if (!platform::install_crash_handler(options, logger)) {
    std::fprintf(stderr, "install_crash_handler failed\n");
    return 2;
  }
  platform::set_crash_annotation("scenario",
                                 on_demand ? "on-demand" : "null-write");
  platform::set_crash_annotation("fixture_version", "1");

  if (on_demand) {
    auto written = platform::write_crash_dump("watchdog");
    if (!written.ok()) {
      std::fprintf(stderr, "write_crash_dump failed: %s\n",
                   written.error().message.c_str());
      return 3;
    }
    std::printf("soft dump: %s\n", written.value().string().c_str());
    return 0;
  }

  crash_outer(41);
  std::fprintf(stderr, "crash_outer returned unexpectedly\n");
  return 0;
}
