#include "crash_handler.hpp"

#include "detail/crash_state.hpp"

#include "foundation/log_format.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <client/crashpad_client.h>

#include <map>
#include <memory>
#include <string>
#include <system_error>
#include <vector>

// Optional Crashpad backend, selected with -DAPPARCH_CRASH_BACKEND=1 and a
// crashpad package on the include path (Conan: crashpad/cci.20220219, which
// builds crashpad_handler and crashpad_handler_com from source with GN+Ninja).
//
// Crashpad runs crashpad_handler as a sidecar process, so the dump is written
// out of process and survives heap corruption. The dump format is a minidump,
// so crash_analyzer works unchanged.

namespace apparch::platform {
namespace {

std::unique_ptr<crashpad::CrashpadClient> g_client;

}  // namespace

std::string_view crash_backend_name() noexcept { return "crashpad"; }

bool install_crash_handler(const CrashOptions& options,
                           foundation::LoggerPtr logger) {
  detail::CrashState& current = detail::state();
  if (current.installed) {
    return true;
  }
  if (options.dump_dir.empty() || options.handler_path.empty()) {
    if (logger) {
      logger->error(
          "crashpad backend needs dump_dir and handler_path "
          "(path to crashpad_handler.exe)");
    }
    return false;
  }

  std::error_code error;
  std::filesystem::create_directories(options.dump_dir, error);

  std::vector<std::string> arguments{"--no-rate-limit"};
  if (!options.upload_url.empty()) {
    arguments.push_back("--url=" + options.upload_url);
  }
  const std::map<std::string, std::string> environment;
  const std::map<std::string, std::string> annotations;

  auto client = std::make_unique<crashpad::CrashpadClient>();
  const bool started = client->StartHandler(
      base::FilePath(options.handler_path.string()),
      base::FilePath(options.dump_dir.string()),
      base::FilePath(), options.upload_url, annotations, arguments,
      environment, /*restartable=*/true, /*asynchronous_start=*/false);
  if (!started) {
    if (logger) {
      logger->error("crashpad StartHandler failed: handler={}",
                    options.handler_path.string());
    }
    return false;
  }

  current.dump_dir = options.dump_dir;
  current.app_name = options.app_name.empty() ? "apparch" : options.app_name;
  current.app_version = options.app_version;
  current.max_dumps = options.max_dumps;
  current.full_memory = options.full_memory;
  current.installed = true;
  g_client = std::move(client);

  if (logger) {
    logger->info("crash handler installed: backend={} dir={}",
                 std::string(crash_backend_name()), options.dump_dir.string());
  }
  return true;
}

void uninstall_crash_handler() {
  if (!detail::state().installed) {
    return;
  }
  g_client.reset();
  detail::state().installed = false;
}

bool crash_handler_installed() noexcept { return detail::state().installed; }

foundation::Result<std::filesystem::path> write_crash_dump(
    std::string_view reason) {
  if (!detail::state().installed || !g_client) {
    return foundation::Error{"crash handler is not installed"};
  }
  CONTEXT context{};
  RtlCaptureContext(&context);
  if (!g_client->DumpWithoutCrash(context)) {
    return foundation::Error{"crashpad DumpWithoutCrash failed"};
  }
  // Crashpad names the dump itself; report the newest one in the database.
  auto latest = latest_crash_dump(detail::state().dump_dir);
  if (!latest.ok()) {
    return foundation::Error{std::string("crashpad did not report a dump for ") +
                             std::string(reason)};
  }
  return latest.value();
}

}  // namespace apparch::platform
