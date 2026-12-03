#include "application/kv_note_repository.hpp"
#include "application/workspace.hpp"
#include "foundation/bytes.hpp"
#include "foundation/config.hpp"
#include "foundation/event.hpp"
#include "foundation/file.hpp"
#include "foundation/format.hpp"
#include "foundation/hex.hpp"
#include "foundation/id.hpp"
#include "foundation/json.hpp"
#include "foundation/log.hpp"
#include "foundation/log_format.hpp"
#include "foundation/result.hpp"
#include "foundation/scope.hpp"
#include "foundation/string.hpp"
#include "foundation/test.hpp"
#include "foundation/time.hpp"
#include "platform/store_factory.hpp"

#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>

using namespace apparch;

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
  APPARCH_CHECK(config.error().message.find("cannot open config file") !=
                std::string::npos);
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
  foundation::Result<int> bad(foundation::Error{"nope"});
  APPARCH_CHECK(!bad.ok() && bad.error().message == "nope");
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

  auto test_log = foundation::create_logger("tests-storage");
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
  foundation::set_pattern("[%l][%s:%#][%!] %v");
  foundation::flush_on(foundation::LogLevel::kDebug);
  APPARCH_CHECK(foundation::add_file_sink(log_path.string(), true));

  const int expected_line = __LINE__ + 1;
  APPARCH_LOG_INFO("hello log");
  foundation::remove_all_sinks();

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
      foundation::add_rotating_file_sink(rotating_path.string(), 64U, 2U));
  foundation::set_pattern("%v");
  // Both backends roll once cumulative output exceeds max_size.
  for (int i = 0; i < 20; ++i) {
    foundation::log(foundation::LogLevel::kInfo, "rotate payload");
  }
  foundation::remove_all_sinks();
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

  foundation::set_pattern("[%l] %v");
  foundation::add_console_sink(true);
}

APPARCH_TEST_CASE("multiple named loggers") {
  const auto root =
      std::filesystem::temp_directory_path() / "apparch-multi-log-tests";
  std::filesystem::remove_all(root);
  std::filesystem::create_directories(root);
  auto cleanup = foundation::make_scope_guard(
      [&root]() { std::filesystem::remove_all(root); });

  auto audit = foundation::create_logger("audit");
  auto app = foundation::create_logger("app");
  APPARCH_CHECK(audit && app);
  APPARCH_CHECK(audit.get() != app.get());
  APPARCH_CHECK(foundation::get_logger("audit") == audit);
  APPARCH_CHECK(foundation::get_logger("missing") == nullptr);
  APPARCH_CHECK_EQ(foundation::default_logger()->name(), std::string_view("default"));
  APPARCH_CHECK(foundation::create_logger("audit") == audit);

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
  foundation::log(foundation::LogLevel::kInfo, "default event");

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

  auto workspace_log = foundation::create_logger("di-workspace");
  auto storage_log = foundation::create_logger("di-storage");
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

int main() { return foundation::test::run_all(); }
