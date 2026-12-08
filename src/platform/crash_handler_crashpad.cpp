#include "crash_handler.hpp"

#include "detail/crash_state.hpp"

#include "foundation/diagnostics/log_format.hpp"
#include "foundation/system/path.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <client/crashpad_client.h>

#include <chrono>
#include <map>
#include <memory>
#include <string>
#include <system_error>
#include <thread>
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

// Crashpad wants base::FilePath, which is UTF-16 on Windows. Going through
// string() would mangle non-ASCII install paths.
base::FilePath to_file_path(const std::filesystem::path& path) {
  return base::FilePath(path.wstring());
}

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

  const foundation::Result<void> prepared =
      foundation::ensure_dir(options.dump_dir);
  if (!prepared) {
    if (logger) {
      logger->error("cannot create crash dump directory {}: {}",
                    options.dump_dir.u8string(), prepared.error().message.c_str());
    }
    return false;
  }

  std::vector<std::string> arguments{"--no-rate-limit"};
  if (!options.upload_url.empty()) {
    arguments.push_back("--url=" + options.upload_url);
  }
  const std::map<std::string, std::string> annotations;

  auto client = std::make_unique<crashpad::CrashpadClient>();
  const bool started = client->StartHandler(
      to_file_path(options.handler_path), to_file_path(options.dump_dir),
      base::FilePath(),  // no separate metrics directory
      options.upload_url, annotations, arguments,
      /*restartable=*/true, /*asynchronous_start=*/false);
  if (!started) {
    if (logger) {
      logger->error("crashpad StartHandler failed: handler={}",
                    options.handler_path.u8string());
    }
    return false;
  }

  detail::apply_options(options);
  current.installed = true;
  g_client = std::move(client);

  if (logger) {
    logger->info("crash handler installed: backend={} dir={}",
                 std::string(crash_backend_name()), options.dump_dir.u8string());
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
    return foundation::Error{foundation::ErrorCode::kNotConfigured, std::string(__func__) + ": " + "crash handler is not installed"};
  }
  // Crashpad writes the dump in the handler process, so the file shows up
  // asynchronously: snapshot the directory, ask for a dump, then wait.
  const std::size_t before = list_crash_dumps(detail::state().dump_dir).size();
  CONTEXT context{};
  RtlCaptureContext(&context);
  g_client->DumpWithoutCrash(context);

  for (int attempt = 0; attempt < 40; ++attempt) {
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    const auto dumps = list_crash_dumps(detail::state().dump_dir);
    if (dumps.size() > before) {
      return dumps.front();
    }
  }
  return foundation::Error{foundation::ErrorCode::kIo, std::string(__func__) + ": " + std::string("crashpad did not write a dump for ") +
                           std::string(reason)};
}

}  // namespace apparch::platform
