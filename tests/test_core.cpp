#include "application/file_browser.hpp"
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
#include "foundation/system/error_text.hpp"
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
#include "foundation/diagnostics/test.hpp"
#include "foundation/system/thread.hpp"
#include "foundation/system/time.hpp"
#include "platform/store_factory.hpp"

#include <algorithm>
#include <atomic>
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

namespace {

bool path_exists(const std::filesystem::path& path) {
  const apparch::foundation::Result<bool> result =
      apparch::foundation::file_exists(path);
  return result.ok() && result.value();
}

std::uintmax_t path_size(const std::filesystem::path& path) {
  const apparch::foundation::Result<std::uintmax_t> result =
      apparch::foundation::file_size(path);
  return result.ok() ? result.value() : 0U;
}

}  // namespace

using namespace apparch;

// File-scope enum so APPARCH_BIT_FLAGS' free operators are found by ADL.
enum class TestPerm : unsigned { kRead = 1U, kWrite = 2U, kExec = 4U };
APPARCH_BIT_FLAGS(TestPerm)

APPARCH_TEST_CASE("string helpers") {
  APPARCH_CHECK_EQ(foundation::trim("  hi \n"), std::string("hi"));
  APPARCH_CHECK_EQ(foundation::to_lower("AbC"), std::string("abc"));
  APPARCH_CHECK_EQ(foundation::split("a,b,c", ',').size(), 3U);
}

APPARCH_TEST_CASE("binary reader") {
  const std::vector<std::uint8_t> bytes = {0x78U, 0x56U, 0x34U, 0x12U,
                                           0xEFU, 0xBEU, 0xADU, 0xDEU};
  foundation::BinaryReader reader(bytes.data(), bytes.size());
  APPARCH_CHECK_EQ(reader.u32_le_at(0U), 0x12345678U);
  APPARCH_CHECK_EQ(reader.u64_le_at(0U), 0xDEADBEEF12345678ULL);

  std::uint32_t value = 0U;
  APPARCH_CHECK(reader.seek(0U) && reader.read_u32_le(value));
  APPARCH_CHECK_EQ(value, 0x12345678U);
  APPARCH_CHECK(reader.seek(bytes.size()) && !reader.read_u32_le(value));
}

APPARCH_TEST_CASE("extended string helpers") {
  APPARCH_CHECK(foundation::contains("hello", "ell"));
  APPARCH_CHECK(foundation::starts_with("hello", "he"));
  APPARCH_CHECK(foundation::ends_with("hello", "lo"));
  APPARCH_CHECK_EQ(
      foundation::join(std::vector<std::string>{"a", "b", "c"}, ","),
      std::string("a,b,c"));
  APPARCH_CHECK_EQ(foundation::replace("a-b-c", "-", "_"),
                   std::string("a_b_c"));
  APPARCH_CHECK(foundation::utf8_valid("中文abc"));
  APPARCH_CHECK_EQ(foundation::utf8_length("中文abc"), 5U);
  APPARCH_CHECK(!foundation::utf8_valid("\xff"));
  APPARCH_CHECK_EQ(foundation::url_encode("a b&c"),
                   std::string("a%20b%26c"));
  APPARCH_CHECK_EQ(foundation::url_decode("a+b%20c"),
                   std::string("a b c"));
}

APPARCH_TEST_CASE("config load reports missing file") {
  const auto path = std::filesystem::temp_directory_path() /
                    ("apparch-missing-" + foundation::new_uuid() + ".ini");
  const auto config = foundation::Config::load(path);
  APPARCH_CHECK(!config.ok());
  // Branch on the code, not the text: the message may be reworded at any time.
  APPARCH_CHECK(config.error().is(foundation::ErrorCode::kIo));
  // ...but it must still name the file, otherwise the code is all we know.
  APPARCH_CHECK(config.error().message.find(path.string()) !=
                std::string::npos);
}

APPARCH_TEST_CASE("error code tokens") {
  using foundation::ErrorCode;
  APPARCH_CHECK_EQ(std::string(foundation::to_string(ErrorCode::kNone)),
                   std::string("none"));
  APPARCH_CHECK_EQ(std::string(foundation::to_string(ErrorCode::kIo)),
                   std::string("io"));
  APPARCH_CHECK_EQ(std::string(foundation::to_string(ErrorCode::kNotConfigured)),
                   std::string("not_configured"));
  APPARCH_CHECK_EQ(std::string(foundation::to_string(ErrorCode::kUnsupported)),
                   std::string("unsupported"));

  // A default-constructed Error has no code. Nothing in the codebase may return
  // one; kNone exists so the mistake is visible instead of silently kIo.
  const foundation::Error unset{};
  APPARCH_CHECK(unset.is(ErrorCode::kNone));
  APPARCH_CHECK(unset.message.empty());

  const foundation::Error classified{ErrorCode::kNotFound, "key not found: a"};
  APPARCH_CHECK(classified.is(ErrorCode::kNotFound));
  APPARCH_CHECK(!classified.is(ErrorCode::kIo));
  APPARCH_CHECK(classified.message == "key not found: a");
  // The public code is a plain uint derived from the internal class.
  APPARCH_CHECK(classified.code == foundation::error_code(ErrorCode::kNotFound));
  static_assert(std::is_same_v<decltype(classified.code), std::uint32_t>);
}

APPARCH_TEST_CASE("platform errors keep their own code and text") {
  const std::filesystem::path scratch =
      std::filesystem::temp_directory_path() / "apparch-native-error-tests";
  std::filesystem::remove_all(scratch);
  APPARCH_CHECK(foundation::ensure_dir(scratch));
  const std::filesystem::path file = scratch / "a-file";
  APPARCH_CHECK(foundation::write_file(file, "x"));

  // A path whose component is a file makes the OS report ENOTDIR / ERROR_*
  // through std::filesystem; that is the real platform code path.
  const std::filesystem::path impossible = file / "child";
  std::error_code ec;
  const bool is_dir = std::filesystem::is_directory(impossible, ec);
  APPARCH_CHECK(!is_dir && static_cast<bool>(ec));

  const std::string text = foundation::system_error_text(ec);
  APPARCH_CHECK(!text.empty());
  // This is the bug the helper exists for: on Windows error_code::message()
  // returns the ANSI codepage, which is not valid UTF-8 on a Chinese system.
  APPARCH_CHECK(foundation::utf8_valid(text));

  const foundation::Error wrapped = foundation::platform_error(
      foundation::ErrorCode::kIo, "func: cannot inspect '" + impossible.string() + "'", ec);
  APPARCH_CHECK(wrapped.is(foundation::ErrorCode::kIo));
  APPARCH_CHECK(wrapped.message.find(text) != std::string::npos);
  APPARCH_CHECK(wrapped.message.find("(code=" + std::to_string(ec.value()) +
                                     ")") != std::string::npos);

  const auto listed = foundation::list_directory(impossible);
  APPARCH_CHECK(!listed.ok());
  APPARCH_CHECK(listed.error().is(foundation::ErrorCode::kIo));
  APPARCH_CHECK(listed.error().message.find("list_directory") !=
                std::string::npos);
  APPARCH_CHECK(listed.error().message.find(text) != std::string::npos);

  std::filesystem::remove_all(scratch);
}

APPARCH_TEST_CASE("hex and padding helpers") {
  APPARCH_CHECK_EQ(foundation::hex(0U), std::string("0x0"));
  APPARCH_CHECK_EQ(foundation::hex(0xabcdefU), std::string("0xabcdef"));
  APPARCH_CHECK_EQ(foundation::hex_padded(1U),
                   std::string("0x0000000000000001"));
  APPARCH_CHECK_EQ(foundation::hex_padded(0xabcdefU, 8U),
                   std::string("0x00abcdef"));
  APPARCH_CHECK_EQ(foundation::pad_left("7", 3U), std::string("  7"));
  APPARCH_CHECK_EQ(foundation::pad_right("7", 3U), std::string("7  "));
  APPARCH_CHECK_EQ(foundation::pad_left("abcd", 2U), std::string("abcd"));
}

APPARCH_TEST_CASE("result and format") {
  foundation::Result<int> ok(42);
  APPARCH_CHECK(ok.ok() && ok.value() == 42);
  foundation::Result<int> bad(
      foundation::Error{foundation::ErrorCode::kInvalidArgument, "nope"});
  APPARCH_CHECK(!bad.ok() && bad.error().message == "nope");
  APPARCH_CHECK(bad.error().is(foundation::ErrorCode::kInvalidArgument));
  APPARCH_CHECK_EQ(foundation::format("{} {:.2f}", std::string("x"), 3.14159),
                   std::string("x 3.14"));
}

APPARCH_TEST_CASE("id and time") {
  const std::string id_a = foundation::new_uuid();
  const std::string id_b = foundation::new_uuid();
  APPARCH_CHECK_EQ(id_a.size(), 36U);
  APPARCH_CHECK(id_a != id_b);
  APPARCH_CHECK_EQ(id_a.at(14U), '4');
  APPARCH_CHECK(foundation::iso8601(0).rfind("1970-01-01T00:00:00", 0U) == 0U);
  APPARCH_CHECK(foundation::unix_millis() > 0);
  const auto formatted =
      foundation::format_local_time(std::filesystem::file_time_type::clock::now());
  APPARCH_CHECK(formatted && formatted.value().size() == 16U);
}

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

APPARCH_TEST_CASE("storage and workspace") {
  const auto root = std::filesystem::temp_directory_path() / "apparch-tests";
  std::filesystem::remove_all(root);
  std::filesystem::create_directories(root);
  auto cleanup = foundation::make_scope_guard(
      [&root]() { std::filesystem::remove_all(root); });

  const auto atomic_path = root / "atomic.txt";
  APPARCH_CHECK(foundation::atomic_write(atomic_path, "first"));
  APPARCH_CHECK(foundation::atomic_write(atomic_path, "second"));
  APPARCH_CHECK(!std::filesystem::exists(atomic_path.string() + ".tmp-1"));

  const auto config_path = root / "apparch.ini";
  std::ofstream(config_path) << "storage.backend=file\n";
  const auto config = foundation::Config::load(config_path);
  APPARCH_CHECK(config.ok());
  APPARCH_CHECK_EQ(config.value().get("storage.backend", "wrong"),
                   std::string("file"));

  foundation::LoggerRegistry loggers;
  auto test_log = loggers.create("tests-storage");
  test_log->remove_all_sinks();

  auto store = platform::make_store(test_log, config.value(), root);
  APPARCH_CHECK(store.ok());
  auto repository = std::make_shared<application::KvNoteRepository>(
      store.value(), test_log);
  application::Workspace workspace(repository, test_log);

  auto added = workspace.add_note("title", "body");
  APPARCH_CHECK(added.ok());
  auto listed = workspace.list_notes();
  APPARCH_CHECK(listed.ok() && listed.value().size() == 1U);
  APPARCH_CHECK_EQ(listed.value().at(0U).title, std::string("title"));
  APPARCH_CHECK_EQ(listed.value().at(0U).body, std::string("body"));

  auto invalid = workspace.add_note("", "body");
  APPARCH_CHECK(!invalid.ok());

  std::ofstream(config_path) << "storage.backend=sqlite\n";
  const auto sqlite_config = foundation::Config::load(config_path);
  const auto previous_level = test_log->min_level();
  test_log->set_min_level(foundation::LogLevel::kError);
  auto fallback = platform::make_store(test_log, sqlite_config.value(), root);
  test_log->set_min_level(previous_level);
  APPARCH_CHECK(fallback.ok());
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
  APPARCH_CHECK(content.find("test_core.cpp") != std::string::npos);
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

APPARCH_TEST_CASE("json parse and access") {
  const auto parsed = foundation::JsonValue::parse(R"({
    "name": "apparch",
    "version": 1,
    "ratio": 1.5,
    "active": true,
    "tags": ["a", "b"],
    "nested": {"x": null}
  })");
  APPARCH_CHECK(parsed.ok());
  const auto& root = parsed.value();
  APPARCH_CHECK(root.is_object());
  APPARCH_CHECK_EQ(root["name"].as_string(), std::string("apparch"));
  APPARCH_CHECK_EQ(root["version"].as_int(), 1);
  APPARCH_CHECK_EQ(root["ratio"].as_double(), 1.5);
  APPARCH_CHECK(root["active"].as_bool());
  APPARCH_CHECK_EQ(root["tags"].size(), 2U);
  APPARCH_CHECK_EQ(root["tags"][1].as_string(), std::string("b"));
  APPARCH_CHECK(root["nested"]["x"].is_null());
  APPARCH_CHECK(root.contains("name"));
  APPARCH_CHECK(!root.contains("missing"));
  APPARCH_CHECK_EQ(root["missing"].as_string("fallback"), std::string("fallback"));
}

APPARCH_TEST_CASE("json build and roundtrip") {
  foundation::JsonValue root = foundation::JsonValue::object();
  root["name"] = "apparch";
  root["count"] = 3;
  root["enabled"] = true;
  root["items"] = foundation::JsonValue::array();
  root["items"].push_back("a");
  root["items"].push_back(2);
  root["items"].push_back(foundation::JsonValue::object());
  root["items"][2]["id"] = 7;
  root["unicode"] = "\xE4\xB8\xAD\xE6\x96\x87";

  const std::string compact = root.dump();
  APPARCH_CHECK(compact.find("\"name\":\"apparch\"") != std::string::npos);
  APPARCH_CHECK(compact.find("\"count\":3") != std::string::npos);

  const auto reparsed = foundation::JsonValue::parse(compact);
  APPARCH_CHECK(reparsed.ok());
  APPARCH_CHECK_EQ(reparsed.value()["items"][2]["id"].as_int(), 7);
  APPARCH_CHECK_EQ(reparsed.value()["unicode"].as_string(),
                   std::string("\xE4\xB8\xAD\xE6\x96\x87"));

  const std::string pretty = root.dump(2);
  APPARCH_CHECK(pretty.find('\n') != std::string::npos);
  APPARCH_CHECK(pretty.find("  \"name\"") != std::string::npos);
}

APPARCH_TEST_CASE("json escapes and errors") {
  const auto escaped =
      foundation::JsonValue::parse(R"("line\n\"quote\"\\slash\u4e2d")");
  APPARCH_CHECK(escaped.ok());
  APPARCH_CHECK_EQ(escaped.value().as_string(),
                   std::string("line\n\"quote\"\\slash\xE4\xB8\xAD"));

  APPARCH_CHECK_EQ(foundation::JsonValue("a\nb").dump(), std::string("\"a\\nb\""));

  APPARCH_CHECK(!foundation::JsonValue::parse("{").ok());
  APPARCH_CHECK(!foundation::JsonValue::parse("{\"a\":}").ok());
  APPARCH_CHECK(!foundation::JsonValue::parse("[1,]").ok());
  APPARCH_CHECK(!foundation::JsonValue::parse("true false").ok());
  APPARCH_CHECK(!foundation::JsonValue::parse("\"\\uD800\"").ok());
}

APPARCH_TEST_CASE("foundation file read write and hex bytes") {
  const auto root = std::filesystem::temp_directory_path() / "apparch-file-tests";
  std::filesystem::remove_all(root);
  std::filesystem::create_directories(root);
  auto cleanup = foundation::make_scope_guard(
      [&root]() { std::filesystem::remove_all(root); });

  const auto text_path = root / "nested" / "text.bin";
  // 13 bytes: "hello" + NUL + 0xff + " bytes"
  const std::string payload("hello\x00\xff bytes", 13);
  const auto missing_read = foundation::read_file(text_path);
  APPARCH_CHECK(!missing_read);  // missing file reports failure
  APPARCH_CHECK(missing_read.error().is(foundation::ErrorCode::kNotFound));
  APPARCH_CHECK(foundation::write_file(text_path, payload).ok());
  const auto read_back = foundation::read_file(text_path);
  APPARCH_CHECK(read_back.ok());
  APPARCH_CHECK_EQ(read_back.ok() ? read_back.value() : std::string(), payload);
  APPARCH_CHECK_EQ(foundation::hex_bytes(payload),
                   std::string("68656c6c6f00ff206279746573"));

  const std::uint8_t raw[3] = {0x00U, 0xABU, 0xFFU};
  APPARCH_CHECK_EQ(foundation::hex_bytes(raw, 3U), std::string("00abff"));
}

APPARCH_TEST_CASE("foundation process info") {
  const std::optional<std::uint64_t> pid = foundation::process_id();
  APPARCH_CHECK(pid && pid.value() > 0U);
  // On Linux the executable is the test binary; on other platforms the name
  // may be unavailable, so only check it is not a path.
  const foundation::Result<std::string> name = foundation::process_name();
  APPARCH_CHECK(name.ok());
  if (name.ok()) {
    APPARCH_CHECK(name.value().find('/') == std::string::npos);
    APPARCH_CHECK(name.value().find('\\') == std::string::npos);
  }
  const std::optional<unsigned> cpus = foundation::hardware_concurrency();
  APPARCH_CHECK(cpus && cpus.value() <= 1024U);
}

APPARCH_TEST_CASE("thread pool submit and shutdown") {
  {
    foundation::ThreadPool pool(2U);
    auto a = pool.submit([]() { return 6 * 7; });
    auto b = pool.submit([]() { return std::string("ok"); });
    // The return statement has to stay reachable: a lambda that only throws
    // makes MSVC report C4702 (unreachable code) here and inside submit().
    bool should_throw = true;
    auto c = pool.submit([&should_throw]() {
      if (should_throw) {
        throw std::runtime_error("expected");
      }
      return 1;
    });
    APPARCH_CHECK_EQ(a.get(), 42);
    APPARCH_CHECK_EQ(b.get(), std::string("ok"));
    bool threw = false;
    try {
      (void)c.get();
    } catch (const std::runtime_error&) {
      threw = true;
    }
    APPARCH_CHECK(threw);
    APPARCH_CHECK(!pool.stopped());
    pool.shutdown();
    APPARCH_CHECK(pool.stopped());
    pool.shutdown();  // idempotent
  }
  // Tasks posted after shutdown are dropped, not hung.
  foundation::ThreadPool stopped(1U);
  stopped.shutdown();
  bool ran = false;
  stopped.post([&ran]() { ran = true; });
  APPARCH_CHECK(!ran);
}

APPARCH_TEST_CASE("core noncopyable and bit flags") {
  static_assert(!std::is_copy_constructible_v<foundation::Noncopyable>);
  static_assert(!std::is_copy_assignable_v<foundation::Noncopyable>);

  foundation::Flags<TestPerm> p = TestPerm::kRead | TestPerm::kWrite;
  APPARCH_CHECK(p.contains(TestPerm::kRead));
  APPARCH_CHECK(p.contains(TestPerm::kWrite));
  APPARCH_CHECK(!p.contains(TestPerm::kExec));
  // Flags|Enum and Flags&Enum used to resolve back to themselves; clang flags
  // that as -Winfinite-recursion, so keep a runtime assertion on them.
  const foundation::Flags<TestPerm> with_exec = p | TestPerm::kExec;
  APPARCH_CHECK(with_exec.contains(TestPerm::kExec));
  APPARCH_CHECK(with_exec.contains(TestPerm::kRead));
  const foundation::Flags<TestPerm> only_read = p & TestPerm::kRead;
  APPARCH_CHECK(only_read.contains(TestPerm::kRead));
  APPARCH_CHECK((p & TestPerm::kExec).empty());
  p |= TestPerm::kExec;
  APPARCH_CHECK(p.contains(TestPerm::kExec));
  p &= ~(TestPerm::kWrite | TestPerm::kExec);
  APPARCH_CHECK(p.contains(TestPerm::kRead));
  APPARCH_CHECK(!p.contains(TestPerm::kWrite));
}

APPARCH_TEST_CASE("result combinators") {
  foundation::Result<int> good(42);
  foundation::Result<int> bad(
      foundation::Error{foundation::ErrorCode::kInvalidArgument, "nope"});
  APPARCH_CHECK(good.ok());
  APPARCH_CHECK_EQ(good.value_or(0), 42);
  APPARCH_CHECK_EQ(bad.value_or(7), 7);

  auto doubled = good.and_then([](int v) -> foundation::Result<int> {
    return foundation::Result<int>(v * 2);
  });
  APPARCH_CHECK(doubled.ok());
  APPARCH_CHECK_EQ(doubled.value(), 84);
  auto still_bad = bad.and_then([](int v) -> foundation::Result<int> {
    return foundation::Result<int>(v * 2);
  });
  APPARCH_CHECK(!still_bad.ok());

  auto recovered = bad.or_else([](const foundation::Error&) {
    return foundation::Result<int>(99);
  });
  APPARCH_CHECK(recovered.ok());
  APPARCH_CHECK_EQ(recovered.value(), 99);

  foundation::Result<void> void_ok;
  APPARCH_CHECK(void_ok.ok());
  foundation::Result<void> void_err(
      foundation::Error{foundation::ErrorCode::kIo, "e"});
  APPARCH_CHECK(!void_err.ok());
}

APPARCH_TEST_CASE("text extras: case, trim, replace_all, base64") {
  APPARCH_CHECK_EQ(foundation::to_upper("aBc"), std::string("ABC"));
  APPARCH_CHECK_EQ(foundation::ltrim("  hi \t"), std::string("hi \t"));
  APPARCH_CHECK_EQ(foundation::rtrim("  hi \t"), std::string("  hi"));
  std::string text = "a-b-a-b";
  APPARCH_CHECK_EQ(foundation::replace_all(text, "a", "X"), 2U);
  APPARCH_CHECK_EQ(text, std::string("X-b-X-b"));
  APPARCH_CHECK_EQ(foundation::replace_all(text, "", "z"), 0U);

  APPARCH_CHECK_EQ(foundation::base64_encode("Man"), std::string("TWFu"));
  APPARCH_CHECK_EQ(foundation::base64_encode("Ma"), std::string("TWE="));
  APPARCH_CHECK_EQ(foundation::base64_encode("M"), std::string("TQ=="));
  std::string decoded;
  APPARCH_CHECK(foundation::base64_decode("TWFu", decoded));
  APPARCH_CHECK_EQ(decoded, std::string("Man"));
  APPARCH_CHECK(!foundation::base64_decode("TWF@", decoded));  // invalid char
}

APPARCH_TEST_CASE("system file queries and path helpers") {
  const auto root = std::filesystem::temp_directory_path() / "apparch-sys-tests";
  std::filesystem::remove_all(root);
  std::filesystem::create_directories(root);
  auto cleanup = foundation::make_scope_guard(
      [&root]() { std::filesystem::remove_all(root); });

  const auto a = root / "a.txt";
  APPARCH_CHECK(foundation::write_file(a, "hello").ok());
  const auto a_exists = foundation::file_exists(a);
  APPARCH_CHECK(a_exists.ok() && a_exists.value());
  const auto missing_exists = foundation::file_exists(root / "missing");
  APPARCH_CHECK(missing_exists.ok() && !missing_exists.value());
  const auto a_size = foundation::file_size(a);
  APPARCH_CHECK(a_size.ok() && a_size.value() == 5U);

  const auto b = root / "sub" / "b.txt";
  APPARCH_CHECK(foundation::copy_file(a, b).ok());
  const auto b_read = foundation::read_file(b);
  APPARCH_CHECK(b_read.ok());
  APPARCH_CHECK_EQ(b_read.ok() ? b_read.value() : std::string(),
                   std::string("hello"));
  const auto clash = foundation::copy_file(a, b);  // exists, no overwrite
  APPARCH_CHECK(!clash.ok());
  APPARCH_CHECK(clash.error().is(foundation::ErrorCode::kAlreadyExists));
  APPARCH_CHECK(foundation::copy_file(a, b, true).ok());
  const auto c = root / "moved.txt";
  APPARCH_CHECK(foundation::move_file(b, c).ok());
  const auto b_after_move = foundation::file_exists(b);
  APPARCH_CHECK(b_after_move.ok() && !b_after_move.value());
  const auto c_exists = foundation::file_exists(c);
  APPARCH_CHECK(c_exists.ok() && c_exists.value());

  const auto p = foundation::expand_home("~/apparch-test");
  APPARCH_CHECK(p.is_absolute());
  const foundation::Result<std::filesystem::path> absolute =
      foundation::absolute_lexical("a/../b");
  APPARCH_CHECK(absolute.ok());
  APPARCH_CHECK(absolute.ok() && absolute.value().filename() == "b");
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

APPARCH_TEST_CASE("shared library and plugin host") {
  // Platform naming helpers drive the scan filter.
  const std::string library_name = foundation::shared_library_name("demo");
  APPARCH_CHECK(library_name.find("demo") != std::string::npos);
  APPARCH_CHECK(foundation::ends_with(library_name,
                                      foundation::shared_library_extension()));

  // A missing file reports an error instead of aborting.
  APPARCH_CHECK(
      !foundation::SharedLibrary::open("apparch-no-such-library-42").ok());

  const foundation::Result<std::filesystem::path> exe_dir =
      foundation::executable_dir();
  APPARCH_CHECK(exe_dir.ok());
  APPARCH_CHECK(exe_dir.ok() && !exe_dir.value().empty());

  // A plain text file is neither a library nor a plugin.
  const std::filesystem::path scratch =
      std::filesystem::temp_directory_path() / "apparch-plugin-tests";
  std::filesystem::remove_all(scratch);
  APPARCH_CHECK(foundation::ensure_dir(scratch));
  const std::filesystem::path text_file = scratch / "not-a-plugin.txt";
  APPARCH_CHECK(foundation::write_file(text_file, "hello"));
  APPARCH_CHECK(!foundation::SharedLibrary::open(text_file).ok());
  APPARCH_CHECK(!foundation::Plugin::load(text_file).ok());

#if defined(APPARCH_TEST_PLUGIN_PATH)
  const std::filesystem::path plugin_path(APPARCH_TEST_PLUGIN_PATH);

  // The primitive: open the library and find the documented entry symbol.
  auto library = foundation::SharedLibrary::open(plugin_path);
  APPARCH_CHECK(library.ok());
  if (library.ok()) {
    APPARCH_CHECK(library.value().has_symbol(APPARCH_PLUGIN_ENTRY_SYMBOL));
    APPARCH_CHECK(!library.value().has_symbol("apparch_no_such_symbol"));
  }

  // Loading through the ABI validates the descriptor and exposes metadata.
  auto plugin = foundation::Plugin::load(plugin_path);
  APPARCH_CHECK(plugin.ok());
  if (plugin.ok()) {
    const std::optional<foundation::PluginInfo> info = plugin.value().info();
    APPARCH_CHECK(info && info.value().name == "test");
    APPARCH_CHECK(info && info.value().version == "1.0.0");
    APPARCH_CHECK(info && info.value().features.size() == 1U);
    APPARCH_CHECK(plugin.value().has_feature("counter"));
    APPARCH_CHECK(!plugin.value().has_feature("missing"));

    const foundation::Result<void*> instance = plugin.value().create("counter");
    APPARCH_CHECK(instance.ok() && instance.value() != nullptr);
    if (instance.ok()) {
      plugin.value().destroy("counter", instance.value());
    }
    const foundation::Result<void*> missing = plugin.value().create("missing");
    APPARCH_CHECK(!missing.ok());
    APPARCH_CHECK(missing.error().is(foundation::ErrorCode::kNotFound));

    // The RAII handle releases the instance through the plugin's own destroy().
    foundation::Result<foundation::FeatureHandle> created =
        plugin.value().create_handle("counter");
    APPARCH_CHECK(created.ok());
    if (created.ok()) {
      foundation::FeatureHandle handle = std::move(created).take();
      APPARCH_CHECK(handle);
      APPARCH_CHECK(handle.get() != nullptr);
      foundation::FeatureHandle moved = std::move(handle);
      APPARCH_CHECK(moved);
      APPARCH_CHECK(!handle);
      moved.reset();
      APPARCH_CHECK(!moved);
    }
    const foundation::Result<foundation::FeatureHandle> missing_handle =
        plugin.value().create_handle("missing");
    APPARCH_CHECK(!missing_handle.ok());
  }

  // An ABI mismatch is rejected before any plugin code runs.
  auto bad =
      foundation::Plugin::load(std::filesystem::path(APPARCH_TEST_BAD_PLUGIN_PATH));
  APPARCH_CHECK(!bad.ok());
  APPARCH_CHECK(bad.error().is(foundation::ErrorCode::kFormat));
  APPARCH_CHECK(bad.error().message.find("ABI") != std::string::npos);

  // Scanning the plugin folder loads the valid plugin and reports the rejected
  // one, so a broken drop-in never takes the host down.
  foundation::PluginHost host;
  const foundation::Result<foundation::ScanReport> scan =
      host.scan(plugin_path.parent_path());
  APPARCH_CHECK(scan.ok());
  if (scan.ok()) {
    APPARCH_CHECK(scan.value().loaded >= 1U);
    APPARCH_CHECK(!scan.value().errors.empty());
  }
  APPARCH_CHECK(host.find("test") != nullptr);
  APPARCH_CHECK(host.find_feature("counter") != nullptr);

  const std::vector<std::string> features = host.feature_names();
  APPARCH_CHECK(std::find(features.begin(), features.end(), "counter") !=
                features.end());

  const foundation::Result<void*> from_host = host.create("counter");
  APPARCH_CHECK(from_host.ok() && from_host.value() != nullptr);
  if (from_host.ok()) {
    if (const foundation::Plugin* owner = host.find_feature("counter")) {
      owner->destroy("counter", from_host.value());
    }
  }
  const foundation::Result<void*> absent = host.create("absent");
  APPARCH_CHECK(!absent.ok());

  // Handles must be released before the library is unloaded: destroy() runs
  // code inside the plugin, so the scope block is load-bearing, not style.
  {
    const foundation::Result<foundation::FeatureHandle> handle =
        host.create_handle("counter");
    APPARCH_CHECK(handle.ok());
    const foundation::Result<foundation::FeatureHandle> absent_handle =
        host.create_handle("absent");
    APPARCH_CHECK(!absent_handle.ok());
  }

  host.unload_all();
  APPARCH_CHECK(host.empty());
#endif

  std::filesystem::remove_all(scratch);
}

APPARCH_TEST_CASE("path helpers") {
  // home_dir() and expand_home() must agree, whatever the environment is, and
  // expanding "~" must not leave a trailing separator behind.
  const std::optional<std::filesystem::path> home = foundation::home_dir();
  if (!home) {
    return;  // neither HOME nor USERPROFILE is set
  }
  APPARCH_CHECK_EQ(foundation::expand_home("~"), home.value());
  APPARCH_CHECK_EQ(foundation::expand_home("~/notes"), home.value() / "notes");
  APPARCH_CHECK_EQ(foundation::expand_home("notes"), std::filesystem::path("notes"));
}

APPARCH_TEST_CASE("directory listing") {
  const std::filesystem::path scratch =
      std::filesystem::temp_directory_path() / "apparch-file-tests";
  std::filesystem::remove_all(scratch);
  APPARCH_CHECK(foundation::ensure_dir(scratch));

  APPARCH_CHECK(foundation::write_file(scratch / "a.txt", "hello"));
  APPARCH_CHECK(foundation::write_file(scratch / "b.txt", "0123456789"));
  APPARCH_CHECK(foundation::ensure_dir(scratch / "sub"));

  auto listed = foundation::list_directory(scratch);
  APPARCH_CHECK(listed.ok());
  if (listed.ok()) {
    APPARCH_CHECK_EQ(listed.value().size(), 3U);
    // Sorted by name, so the order is stable without the caller sorting again.
    APPARCH_CHECK_EQ(listed.value()[0].name, std::string("a.txt"));
    APPARCH_CHECK_EQ(listed.value()[0].size, static_cast<std::uintmax_t>(5U));
    APPARCH_CHECK(!listed.value()[0].is_directory);
    APPARCH_CHECK_EQ(listed.value()[1].name, std::string("b.txt"));
    APPARCH_CHECK_EQ(listed.value()[1].size, static_cast<std::uintmax_t>(10U));
    APPARCH_CHECK_EQ(listed.value()[2].name, std::string("sub"));
    APPARCH_CHECK(listed.value()[2].is_directory);
    APPARCH_CHECK_EQ(listed.value()[2].size, static_cast<std::uintmax_t>(0U));
  }

  // A missing directory is an error, not an empty listing.
  APPARCH_CHECK(!foundation::list_directory(scratch / "missing").ok());
  // A file is not a directory either.
  APPARCH_CHECK(!foundation::list_directory(scratch / "a.txt").ok());

  std::filesystem::remove_all(scratch);
}

APPARCH_TEST_CASE("format size") {
  APPARCH_CHECK_EQ(foundation::format_size(0U), std::string("0 B"));
  APPARCH_CHECK_EQ(foundation::format_size(1023U), std::string("1023 B"));
  APPARCH_CHECK_EQ(foundation::format_size(1024U), std::string("1.0 KB"));
  APPARCH_CHECK_EQ(foundation::format_size(1536U), std::string("1.5 KB"));
  APPARCH_CHECK_EQ(foundation::format_size(1024U * 1024U), std::string("1.0 MB"));
}

APPARCH_TEST_CASE("file browser") {
  const std::filesystem::path scratch =
      std::filesystem::temp_directory_path() / "apparch-browser-tests";
  std::filesystem::remove_all(scratch);
  APPARCH_CHECK(foundation::ensure_dir(scratch));
  APPARCH_CHECK(foundation::write_file(scratch / "zeta.txt", "z"));
  APPARCH_CHECK(foundation::write_file(scratch / "alpha.txt", "aaaa"));
  APPARCH_CHECK(foundation::ensure_dir(scratch / "folder"));

  foundation::LoggerRegistry loggers;
  const auto logger = loggers.create("browser-tests");
  application::FileBrowser browser(logger, scratch);
  APPARCH_CHECK_EQ(browser.entries().size(), 3U);
  APPARCH_CHECK_EQ(browser.directory_count(), 1U);
  APPARCH_CHECK_EQ(browser.file_count(), 2U);

  // Directories lead, then names in ascending order.
  APPARCH_CHECK_EQ(browser.entries()[0].name, std::string("folder"));
  APPARCH_CHECK_EQ(browser.entries()[1].name, std::string("alpha.txt"));
  APPARCH_CHECK_EQ(browser.entries()[2].name, std::string("zeta.txt"));

  // Size sorting keeps the directory pinned to the top.
  browser.sort_by(application::SortKey::kSize, true);
  APPARCH_CHECK_EQ(browser.entries()[0].name, std::string("folder"));
  APPARCH_CHECK_EQ(browser.entries()[1].name, std::string("zeta.txt"));

  APPARCH_CHECK(browser.navigate(scratch / "folder").ok());
  APPARCH_CHECK_EQ(browser.entries().size(), 0U);
  APPARCH_CHECK(browser.go_up());
  APPARCH_CHECK_EQ(browser.entries().size(), 3U);

  // A failed navigation keeps the previous listing on screen.
  APPARCH_CHECK(!browser.navigate(scratch / "missing").ok());
  APPARCH_CHECK_EQ(browser.entries().size(), 3U);
  APPARCH_CHECK(!browser.last_error().empty());

  std::filesystem::remove_all(scratch);
}

APPARCH_TEST_CASE("file removal and copy") {
  const std::filesystem::path scratch =
      std::filesystem::temp_directory_path() / "apparch-copy-tests";
  std::filesystem::remove_all(scratch);
  APPARCH_CHECK(foundation::ensure_dir(scratch / "tree" / "inner"));
  APPARCH_CHECK(foundation::write_file(scratch / "tree" / "a.txt", "alpha"));
  APPARCH_CHECK(
      foundation::write_file(scratch / "tree" / "inner" / "b.txt", "beta"));

  // A directory copy recreates the whole tree, not just the top level.
  APPARCH_CHECK(foundation::copy_path(scratch / "tree", scratch / "copy"));
  APPARCH_CHECK(path_exists(scratch / "copy" / "a.txt"));
  APPARCH_CHECK(path_exists(scratch / "copy" / "inner" / "b.txt"));
  APPARCH_CHECK_EQ(path_size(scratch / "copy" / "inner" / "b.txt"),
                   static_cast<std::uintmax_t>(4U));

  // An existing destination is kept unless overwrite is requested.
  APPARCH_CHECK(!foundation::copy_path(scratch / "tree", scratch / "copy"));

  // remove_path() must refuse a non-empty directory: that is its safety net.
  APPARCH_CHECK(!foundation::remove_path(scratch / "copy"));
  APPARCH_CHECK(path_exists(scratch / "copy"));

  APPARCH_CHECK(foundation::remove_path(scratch / "copy" / "a.txt"));
  APPARCH_CHECK(!path_exists(scratch / "copy" / "a.txt"));

  // remove_all() is the recursive one.
  APPARCH_CHECK(foundation::remove_all(scratch / "copy"));
  APPARCH_CHECK(!path_exists(scratch / "copy"));

  std::filesystem::remove_all(scratch);
}

APPARCH_TEST_CASE("file browser write operations") {
  const std::filesystem::path scratch =
      std::filesystem::temp_directory_path() / "apparch-write-tests";
  std::filesystem::remove_all(scratch);
  APPARCH_CHECK(foundation::ensure_dir(scratch));

  foundation::LoggerRegistry loggers;
  const auto logger = loggers.create("write-tests");
  application::FileBrowser browser(logger, scratch);
  const auto find = [&browser](std::string_view name)
      -> const application::FileEntry* {
    for (const application::FileEntry& entry : browser.entries()) {
      if (entry.name == name) {
        return &entry;
      }
    }
    return nullptr;
  };

  APPARCH_CHECK(browser.create_folder("docs").ok());
  APPARCH_CHECK(path_exists(scratch / "docs"));
  const auto duplicate = browser.create_folder("docs");
  APPARCH_CHECK(!duplicate.ok());
  APPARCH_CHECK(duplicate.error().is(foundation::ErrorCode::kAlreadyExists));
  const auto separator = browser.create_folder("a/b");
  APPARCH_CHECK(!separator.ok());
  APPARCH_CHECK(separator.error().is(foundation::ErrorCode::kInvalidArgument));
  const auto traversal = browser.create_folder("..");
  APPARCH_CHECK(!traversal.ok());
  APPARCH_CHECK(traversal.error().is(foundation::ErrorCode::kInvalidArgument));

  APPARCH_CHECK(browser.create_file("empty.txt").ok());
  APPARCH_CHECK(path_exists(scratch / "empty.txt"));
  APPARCH_CHECK(path_size(scratch / "empty.txt") == 0U);
  APPARCH_CHECK(find("empty.txt") != nullptr);
  const auto fileDuplicate = browser.create_file("empty.txt");
  APPARCH_CHECK(!fileDuplicate.ok());
  APPARCH_CHECK(fileDuplicate.error().is(foundation::ErrorCode::kAlreadyExists));
  const auto fileSeparator = browser.create_file("x/y.txt");
  APPARCH_CHECK(!fileSeparator.ok());
  APPARCH_CHECK(fileSeparator.error().is(foundation::ErrorCode::kInvalidArgument));

  const application::FileEntry* docs = find("docs");
  APPARCH_CHECK(docs != nullptr);
  if (docs != nullptr) {
    APPARCH_CHECK(browser.rename_entry(docs->path, "archive").ok());
    APPARCH_CHECK(path_exists(scratch / "archive"));
    APPARCH_CHECK(!path_exists(scratch / "docs"));
  }

  APPARCH_CHECK(foundation::write_file(scratch / "note.txt", "hi"));
  APPARCH_CHECK(browser.refresh().ok());
  const application::FileEntry* note = find("note.txt");
  APPARCH_CHECK(note != nullptr);
  if (note != nullptr) {
    // Copy into a sibling directory; the current listing stays as it is.
    APPARCH_CHECK(browser.copy_into(note->path, scratch / "archive").ok());
    APPARCH_CHECK(path_exists(scratch / "archive" / "note.txt"));
    // Copying the same name again must not silently overwrite.
    const auto clash = browser.copy_into(note->path, scratch / "archive");
    APPARCH_CHECK(!clash.ok());
    APPARCH_CHECK(clash.error().is(foundation::ErrorCode::kAlreadyExists));

    APPARCH_CHECK(browser.remove_entry(note->path).ok());
    APPARCH_CHECK(!path_exists(scratch / "note.txt"));
    APPARCH_CHECK(find("note.txt") == nullptr);
  }

  std::filesystem::remove_all(scratch);
}

APPARCH_TEST_CASE("file browser move, empty directory and filter") {
  const std::filesystem::path scratch =
      std::filesystem::temp_directory_path() / "apparch-move-tests";
  std::filesystem::remove_all(scratch);
  APPARCH_CHECK(foundation::ensure_dir(scratch));
  foundation::LoggerRegistry loggers;
  application::FileBrowser browser(loggers.create("move-tests"), scratch);

  APPARCH_CHECK(browser.create_folder("src").ok());
  APPARCH_CHECK(browser.create_folder("dst").ok());
  // Files live in the listed directory; src stays non-empty for the
  // remove_path test at the end.
  APPARCH_CHECK(foundation::write_file(scratch / "a.txt", "a"));
  APPARCH_CHECK(foundation::write_file(scratch / "Abc.txt", "b"));
  APPARCH_CHECK(foundation::write_file(scratch / "src" / "keep.txt", "k"));
  APPARCH_CHECK(browser.refresh().ok());

  const auto moved = browser.move_into(scratch / "a.txt", scratch / "dst");
  APPARCH_CHECK(moved.ok());
  APPARCH_CHECK(path_exists(scratch / "dst" / "a.txt"));
  APPARCH_CHECK(!path_exists(scratch / "a.txt"));

  // A same-name target is never overwritten; a vanished source is not found.
  const auto again = browser.move_into(scratch / "a.txt", scratch / "dst");
  APPARCH_CHECK(!again.ok());
  APPARCH_CHECK(again.error().is(foundation::ErrorCode::kNotFound));

  // Filter is case-insensitive and does not mutate the filesystem.
  browser.set_filter("abc");
  APPARCH_CHECK_EQ(browser.entries().size(), std::size_t(1));
  APPARCH_CHECK(path_exists(scratch / "Abc.txt"));
  browser.set_filter("");
  APPARCH_CHECK(browser.entries().size() > 1U);

  APPARCH_CHECK(browser.sort_key() == application::SortKey::kName);
  browser.sort_by(application::SortKey::kSize, false);
  APPARCH_CHECK(browser.sort_key() == application::SortKey::kSize);
  APPARCH_CHECK(!browser.ascending());

  // remove_path only takes an empty directory; remove_all is the explicit
  // "take the whole tree" operation and is tested separately.
  APPARCH_CHECK(browser.create_folder("empty").ok());
  const auto emptied = browser.remove_empty_directory(scratch / "empty");
  APPARCH_CHECK(emptied.ok());
  APPARCH_CHECK(!path_exists(scratch / "empty"));
  const auto non_empty = browser.remove_empty_directory(scratch / "src");
  APPARCH_CHECK(!non_empty.ok());
  APPARCH_CHECK(non_empty.error().is(foundation::ErrorCode::kIo));
  APPARCH_CHECK(path_exists(scratch / "src"));

  std::filesystem::remove_all(scratch);
}

int main() { return foundation::test::run_all(); }
