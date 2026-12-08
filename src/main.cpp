#include "application/kv_note_repository.hpp"
#include "application/workspace.hpp"
#include "foundation/system/config.hpp"
#include "foundation/diagnostics/log.hpp"
#include "foundation/diagnostics/log_format.hpp"
#include "foundation/system/path.hpp"
#if APPARCH_ENABLE_CRASH
#include "platform/crash_handler.hpp"
#endif
#include "platform/store_factory.hpp"

int main() {
  using namespace apparch;

  // Loggers are created once at the composition root and injected explicitly.
  // The registry itself is injected by ownership here, not a process-wide global.
  foundation::LoggerRegistry loggers;
  auto app_log = loggers.create("app");
  auto storage_log = loggers.create("storage");
  auto workspace_log = loggers.create("workspace");
  auto repository_log = loggers.create("repository");
  const auto configure = [](const foundation::LoggerPtr& logger) {
    logger->set_pattern("[%n][%l] %v");
  };
  configure(app_log);
  configure(storage_log);
  configure(workspace_log);
  configure(repository_log);

  const auto root = foundation::data_dir("apparch") / "data";
  const foundation::Result<void> prepared = foundation::ensure_dir(root);
  if (!prepared) {
    app_log->error("cannot create data directory: {}",
                   prepared.error().message.c_str());
    return 1;
  }

#if APPARCH_ENABLE_CRASH
  // Crash capture goes in before anything else can fail. The dump directory
  // lives next to the data so a user can find it and attach it to a report.
  platform::CrashOptions crash;
  crash.dump_dir = root / "crashes";
  crash.app_name = "apparch";
  crash.app_version = "0.2.0";
  if (!platform::install_crash_handler(crash, app_log)) {
    app_log->warn("crash handler was not installed; continuing without dumps");
  } else {
    platform::set_crash_annotation("data_dir", root.u8string());
  }
#endif

  const auto config = foundation::Config::load(root / "apparch.ini");
  if (!config.ok()) {
    app_log->error(config.error().message);
    return 1;
  }

  auto store = platform::make_store(storage_log, config.value(), root);
  if (!store.ok()) {
    app_log->error(store.error().message);
    return 1;
  }

  auto repository = std::make_shared<application::KvNoteRepository>(
      store.value(), repository_log);
  application::Workspace workspace(repository, workspace_log);

  auto added = workspace.add_note("hello", "config-driven storage works");
  if (!added.ok()) {
    app_log->error(added.error().message);
    return 1;
  }

  auto notes = workspace.list_notes();
  if (!notes.ok()) {
    app_log->error(notes.error().message);
    return 1;
  }
  app_log->info(APPARCH_HERE, "notes={}", notes.value().size());
  return 0;
}
