// Split from the former monolithic test_core.cpp. Every file registers its own
// cases through APPARCH_TEST_CASE; the binary has a single main().
#include "support/test_helpers.hpp"
#include "support/media_fakes.hpp"

#include "application/file_browser.hpp"
#include "application/media_player.hpp"
#include "application/kv_note_repository.hpp"
#include "application/workspace.hpp"
#include "foundation/core/bit_flags.hpp"
#include "foundation/core/bytes.hpp"
#include "foundation/core/noncopyable.hpp"
#include "foundation/system/config.hpp"
#include "foundation/diagnostics/event.hpp"
#include "foundation/diagnostics/metrics.hpp"
#include "foundation/diagnostics/stopwatch.hpp"
#include "foundation/system/file.hpp"
#include "foundation/system/file_watch.hpp"
#include "foundation/system/error_text.hpp"
#include "foundation/system/env.hpp"
#include "foundation/system/mmap.hpp"
#include "foundation/text/format.hpp"
#include "foundation/text/base64.hpp"
#include "foundation/text/hex.hpp"
#include "foundation/text/humanize.hpp"
#include "foundation/system/id.hpp"
#include "foundation/system/path.hpp"
#include "foundation/system/plugin.hpp"
#include "foundation/system/shared_library.hpp"
#include "foundation/text/json.hpp"
#include "foundation/diagnostics/log.hpp"
#include "foundation/diagnostics/log_format.hpp"
#include "foundation/system/process.hpp"
#include "foundation/core/result.hpp"
#include "foundation/core/scope.hpp"
#include "foundation/text/string.hpp"
#include "foundation/text/checksum.hpp"
#include "foundation/text/compress.hpp"
#include "foundation/text/glob.hpp"
#include "foundation/text/regex.hpp"
#include "foundation/text/unicode.hpp"
#include "foundation/diagnostics/test.hpp"
#include "foundation/system/thread.hpp"
#include "foundation/system/time.hpp"
#include "platform/http.hpp"
#include "platform/store_factory.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

#include <mutex>

using namespace apparch;
using namespace apparch::platform;
using namespace apparch::test_support;

APPARCH_TEST_CASE("event and scope") {
  int seen = 0;
  foundation::Event<int> event;
  event.connect([&seen](int value) { seen += value; });
  event.emit(3);
  APPARCH_CHECK_EQ(seen, 3);

  int cleanup = 0;
  {
    auto guard = foundation::make_scope_guard([&cleanup]() { cleanup = 1; });
  }
  APPARCH_CHECK_EQ(cleanup, 1);
}

APPARCH_TEST_CASE("event scoped connection and reentrancy") {
  foundation::Event<int> event;
  int a = 0;
  int b = 0;

  // connect()'s return can be ignored (connection stays alive);
  // connect_scoped() disconnects on destruction / move.
  event.connect([&a](int value) { a += value; });
  APPARCH_CHECK_EQ(event.size(), 1U);
  {
    auto scoped = event.connect_scoped([&a](int value) { a += value; });
    APPARCH_CHECK(scoped.connected());
    APPARCH_CHECK_EQ(event.size(), 2U);
    event.emit(5);
    APPARCH_CHECK_EQ(a, 10);
  }
  APPARCH_CHECK_EQ(event.size(), 1U);
  event.disconnect_all();
  APPARCH_CHECK_EQ(event.size(), 0U);
  event.emit(5);
  APPARCH_CHECK_EQ(a, 10);  // no further calls after disconnect_all

  // Connecting/disconnecting from inside a handler must not invalidate
  // iteration, and the new handler fires on the NEXT emit only.
  foundation::Event<int>::ScopedConnection late;
  event.connect([&](int value) {
    b += value;
    if (b == 2) {
      event.disconnect_all();
      late = event.connect_scoped([&a](int v) { a += v; });
    }
  });
  event.emit(2);  // handler runs, disconnects all, connects 'late'
  APPARCH_CHECK_EQ(b, 2);
  APPARCH_CHECK_EQ(event.size(), 1U);
  event.emit(7);  // only 'late' handler fires now (a was 10)
  APPARCH_CHECK_EQ(a, 17);
  late.disconnect();
  APPARCH_CHECK_EQ(event.size(), 0U);
}

APPARCH_TEST_CASE("event concurrent emit and connect") {
  foundation::Event<> event;
  std::atomic<int> calls{0};
  // Keep a connection alive for the whole test.
  auto keep = event.connect([&calls]() { ++calls; });

  constexpr int kThreads = 4;
  constexpr int kRounds = 200;
  std::vector<std::thread> threads;
  for (int t = 0; t < kThreads; ++t) {
    threads.emplace_back([&]() {
      for (int i = 0; i < kRounds; ++i) {
        event.emit();
      }
    });
  }
  // Another thread churns connections while emits are in flight.
  threads.emplace_back([&]() {
    for (int i = 0; i < kRounds; ++i) {
      auto temp = event.connect([]() {});
      event.emit();
      temp.disconnect();
    }
  });
  for (auto& thread : threads) thread.join();
  APPARCH_CHECK(calls.load() > 0);
  APPARCH_CHECK(event.size() == 1U);  // only 'keep' remains
}

APPARCH_TEST_CASE("logging source location and sinks") {
  const auto root = std::filesystem::temp_directory_path() / "apparch-log-tests";
  std::filesystem::remove_all(root);
  std::filesystem::create_directories(root);
  auto cleanup = foundation::make_scope_guard(
      [&root]() { std::filesystem::remove_all(root); });

  const auto log_path = root / "app.log";
  foundation::LoggerRegistry loggers;
  const foundation::LoggerPtr default_log = loggers.default_logger();
  default_log->set_pattern("[%l][%s:%#][%!] %v");
  default_log->flush_on(foundation::LogLevel::kDebug);
  APPARCH_CHECK(default_log->add_file_sink(log_path.string(), true));

  const int expected_line = __LINE__ + 1;
  default_log->info(APPARCH_HERE, "hello log");
  default_log->remove_all_sinks();

  std::ifstream input(log_path);
  const std::string content((std::istreambuf_iterator<char>(input)),
                            std::istreambuf_iterator<char>());
  APPARCH_CHECK(content.find("hello log") != std::string::npos);
  // spdlog's %l is lowercase ("info"), the builtin backend uses uppercase
  // ("INFO"); both are valid, so compare level names case-insensitively.
  {
    const std::string level_needle = "[info]";
    const auto found = content.find("[INFO]") != std::string::npos ||
                       content.find(level_needle) != std::string::npos;
    APPARCH_CHECK(found);
  }
    // Derive the expected file name from __FILE__ instead of hard-coding
  // it, so moving these cases cannot break the check.
  const std::string this_file =
      std::filesystem::path(__FILE__).filename().string();
  APPARCH_CHECK(content.find(this_file) != std::string::npos);
  APPARCH_CHECK(content.find(std::to_string(expected_line)) != std::string::npos);
  APPARCH_CHECK(content.find("test_case_") != std::string::npos);

  const auto rotating_path = root / "rotating.log";
  APPARCH_CHECK(
      default_log->add_rotating_file_sink(rotating_path.string(), 64U, 2U));
  default_log->set_pattern("%v");
  // Both backends roll once cumulative output exceeds max_size.
  for (int i = 0; i < 20; ++i) {
    default_log->log(foundation::LogLevel::kInfo, "rotate payload");
  }
  default_log->remove_all_sinks();
  APPARCH_CHECK(std::filesystem::exists(rotating_path));
  // Builtin backend names rotated files "rotating.log.1"; spdlog names them
  // "rotating.1.log" (index before extension). Accept either.
  bool rotated = std::filesystem::exists(rotating_path.string() + ".1");
  if (!rotated) {
    auto stem = rotating_path.stem().string();
    auto ext = rotating_path.extension().string();
    auto indexed = rotating_path.parent_path() / (stem + ".1" + ext);
    rotated = std::filesystem::exists(indexed);
  }
  APPARCH_CHECK(rotated);

  default_log->set_pattern("[%l] %v");
  default_log->add_console_sink(true);
}

APPARCH_TEST_CASE("multiple named loggers") {
  const auto root =
      std::filesystem::temp_directory_path() / "apparch-multi-log-tests";
  std::filesystem::remove_all(root);
  std::filesystem::create_directories(root);
  auto cleanup = foundation::make_scope_guard(
      [&root]() { std::filesystem::remove_all(root); });

  foundation::LoggerRegistry loggers;
  auto audit = loggers.create("audit");
  auto app = loggers.create("app");
  APPARCH_CHECK(audit && app);
  APPARCH_CHECK(audit.get() != app.get());
  APPARCH_CHECK(loggers.get("audit") == audit);
  APPARCH_CHECK(loggers.get("missing") == nullptr);
  APPARCH_CHECK_EQ(loggers.default_logger()->name(), std::string_view("default"));
  APPARCH_CHECK(loggers.create("audit") == audit);

  const auto audit_path = root / "audit.log";
  const auto app_path = root / "app.log";
  audit->remove_all_sinks();
  app->remove_all_sinks();
  audit->add_file_sink(audit_path.string(), true);
  app->add_file_sink(app_path.string(), true);
  audit->set_pattern("%v");
  app->set_pattern("%v");
  audit->flush_on(foundation::LogLevel::kDebug);
  app->flush_on(foundation::LogLevel::kDebug);

  audit->info("audit event");
  audit->info("count={}", 3);
  app->info("app event");
  loggers.default_logger()->info("default event");

  audit->remove_all_sinks();
  app->remove_all_sinks();

  std::ifstream audit_input(audit_path);
  const std::string audit_content((std::istreambuf_iterator<char>(audit_input)),
                                  std::istreambuf_iterator<char>());
  std::ifstream app_input(app_path);
  const std::string app_content((std::istreambuf_iterator<char>(app_input)),
                                std::istreambuf_iterator<char>());

  APPARCH_CHECK(audit_content.find("audit event") != std::string::npos);
  APPARCH_CHECK(audit_content.find("count=3") != std::string::npos);
  APPARCH_CHECK(audit_content.find("app event") == std::string::npos);
  APPARCH_CHECK(audit_content.find("default event") == std::string::npos);
  APPARCH_CHECK(app_content.find("app event") != std::string::npos);
  APPARCH_CHECK(app_content.find("audit event") == std::string::npos);
  APPARCH_CHECK(app_content.find("default event") == std::string::npos);
}

APPARCH_TEST_CASE("dependency injected logging") {
  const auto root =
      std::filesystem::temp_directory_path() / "apparch-di-log-tests";
  std::filesystem::remove_all(root);
  std::filesystem::create_directories(root);
  auto cleanup = foundation::make_scope_guard(
      [&root]() { std::filesystem::remove_all(root); });

  foundation::LoggerRegistry loggers;
  auto workspace_log = loggers.create("di-workspace");
  auto storage_log = loggers.create("di-storage");
  workspace_log->remove_all_sinks();
  storage_log->remove_all_sinks();
  workspace_log->set_pattern("[%n][%s:%#][%!] %v");
  storage_log->set_pattern("[%n][%s:%#][%!] %v");

  const auto workspace_path = root / "workspace.log";
  const auto storage_path = root / "storage.log";
  APPARCH_CHECK(workspace_log->add_file_sink(workspace_path.string(), true));
  APPARCH_CHECK(storage_log->add_file_sink(storage_path.string(), true));

  const auto config_path = root / "apparch.ini";
  std::ofstream(config_path) << "storage.backend=unknown\n";
  const auto config = foundation::Config::load(config_path);
  APPARCH_CHECK(config.ok());

  auto store = platform::make_store(storage_log, config.value(), root);
  APPARCH_CHECK(store.ok());
  auto repository = std::make_shared<application::KvNoteRepository>(
      store.value(), workspace_log);
  application::Workspace workspace(repository, workspace_log);

  auto invalid = workspace.add_note("", "body");
  APPARCH_CHECK(!invalid.ok());

  workspace_log->remove_all_sinks();
  storage_log->remove_all_sinks();

  std::ifstream workspace_input(workspace_path);
  const std::string workspace_content(
      (std::istreambuf_iterator<char>(workspace_input)),
      std::istreambuf_iterator<char>());
  std::ifstream storage_input(storage_path);
  const std::string storage_content((std::istreambuf_iterator<char>(storage_input)),
                                    std::istreambuf_iterator<char>());

  APPARCH_CHECK(workspace_content.find("[di-workspace]") != std::string::npos);
  APPARCH_CHECK(workspace_content.find("workspace.cpp") != std::string::npos);
  APPARCH_CHECK(workspace_content.find("add_note") != std::string::npos);
  APPARCH_CHECK(workspace_content.find("empty title") != std::string::npos);
  APPARCH_CHECK(workspace_content.find("unknown storage backend") ==
                std::string::npos);
  APPARCH_CHECK(storage_content.find("[di-storage]") != std::string::npos);
  APPARCH_CHECK(storage_content.find("store_factory.cpp") != std::string::npos);
  APPARCH_CHECK(storage_content.find("make_store") != std::string::npos);
  APPARCH_CHECK(storage_content.find("unknown storage backend: unknown") !=
                std::string::npos);
  APPARCH_CHECK(storage_content.find("empty title") == std::string::npos);
}

APPARCH_TEST_CASE("diagnostics stopwatch and metrics") {
  foundation::Stopwatch watch;
  APPARCH_CHECK(watch.elapsed_millis() >= 0);
  watch.reset();

  int finished = 0;
  {
    auto sw = foundation::make_scoped_stopwatch(
        [&finished](std::int64_t) { finished = 1; });
    APPARCH_CHECK_EQ(finished, 0);
  }
  APPARCH_CHECK_EQ(finished, 1);

  foundation::MetricsRegistry metrics;
  metrics.clear();
  metrics.increment("events", 3);
  metrics.increment("events", 2);
  metrics.set("gauge", 10);
  APPARCH_CHECK_EQ(metrics.get("events"), 5);
  APPARCH_CHECK_EQ(metrics.get("gauge"), 10);
  const auto snap = metrics.snapshot();
  APPARCH_CHECK_EQ(snap.size(), 2U);
  metrics.clear();
  APPARCH_CHECK(metrics.snapshot().empty());
}
