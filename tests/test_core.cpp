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
#include "foundation/text/format.hpp"
#include "foundation/text/base64.hpp"
#include "foundation/text/hex.hpp"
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
#include "platform/image.hpp"
#include "platform/store_factory.hpp"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

using namespace apparch;

// File-scope enum so APPARCH_BIT_FLAGS' free operators are found by ADL.
enum class TestPerm : unsigned { kRead = 1U, kWrite = 2U, kExec = 4U };
APPARCH_BIT_FLAGS(TestPerm)

namespace {

void put_u16(std::vector<std::uint8_t>& out, std::size_t offset,
             std::uint16_t value) {
  out[offset] = static_cast<std::uint8_t>(value & 0xFFU);
  out[offset + 1] = static_cast<std::uint8_t>((value >> 8U) & 0xFFU);
}

void put_u32(std::vector<std::uint8_t>& out, std::size_t offset,
             std::uint32_t value) {
  out[offset] = static_cast<std::uint8_t>(value & 0xFFU);
  out[offset + 1] = static_cast<std::uint8_t>((value >> 8U) & 0xFFU);
  out[offset + 2] = static_cast<std::uint8_t>((value >> 16U) & 0xFFU);
  out[offset + 3] = static_cast<std::uint8_t>((value >> 24U) & 0xFFU);
}

// Builds an uncompressed 24-bit BMP in memory so the test needs no fixture.
// Pixel (x, y) carries R = 200 + x, G = 20 * y, B = 30 * x, which makes a wrong
// row order or a channel swap visible in the assertions.
std::vector<std::uint8_t> make_test_bmp(std::uint32_t width,
                                        std::uint32_t height, bool top_down) {
  constexpr std::uint32_t kBytesPerPixel = 3U;
  constexpr std::uint32_t kPixelOffset = 54U;
  const std::uint32_t stride = ((width * kBytesPerPixel) + 3U) / 4U * 4U;
  std::vector<std::uint8_t> bytes(
      kPixelOffset + static_cast<std::size_t>(stride) * height, 0U);

  bytes[0] = 'B';
  bytes[1] = 'M';
  put_u32(bytes, 2U, static_cast<std::uint32_t>(bytes.size()));
  put_u32(bytes, 10U, kPixelOffset);
  put_u32(bytes, 14U, 40U);  // BITMAPINFOHEADER
  put_u32(bytes, 18U, width);
  put_u32(bytes, 22U,
          top_down ? static_cast<std::uint32_t>(
                         -static_cast<std::int32_t>(height))
                   : height);
  put_u16(bytes, 26U, 1U);   // planes
  put_u16(bytes, 28U, 24U);  // bits per pixel
  put_u32(bytes, 30U, 0U);   // BI_RGB
  put_u32(bytes, 34U, stride * height);

  for (std::uint32_t y = 0; y < height; ++y) {
    const std::uint32_t stored_y = top_down ? y : (height - 1U - y);
    for (std::uint32_t x = 0; x < width; ++x) {
      const std::size_t offset =
          kPixelOffset + static_cast<std::size_t>(stored_y) * stride + x * 3U;
      bytes[offset + 0] = static_cast<std::uint8_t>(30U * x);   // B
      bytes[offset + 1] = static_cast<std::uint8_t>(20U * y);   // G
      bytes[offset + 2] = static_cast<std::uint8_t>(200U + x);  // R
    }
  }
  return bytes;
}

}  // namespace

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

APPARCH_TEST_CASE("foundation file read write and hex bytes") {
  const auto root = std::filesystem::temp_directory_path() / "apparch-file-tests";
  std::filesystem::remove_all(root);
  std::filesystem::create_directories(root);
  auto cleanup = foundation::make_scope_guard(
      [&root]() { std::filesystem::remove_all(root); });

  const auto text_path = root / "nested" / "text.bin";
  // 13 bytes: "hello" + NUL + 0xff + " bytes"
  const std::string payload("hello\x00\xff bytes", 13);
  bool ok = false;
  (void)foundation::read_file(text_path, ok);
  APPARCH_CHECK(!ok);  // missing file reports failure
  APPARCH_CHECK(foundation::write_file(text_path, payload));
  APPARCH_CHECK_EQ(foundation::read_file(text_path, ok), payload);
  APPARCH_CHECK(ok);
  APPARCH_CHECK_EQ(foundation::hex_bytes(payload),
                   std::string("68656c6c6f00ff206279746573"));

  const std::uint8_t raw[3] = {0x00U, 0xABU, 0xFFU};
  APPARCH_CHECK_EQ(foundation::hex_bytes(raw, 3U), std::string("00abff"));
}

APPARCH_TEST_CASE("foundation process info") {
  APPARCH_CHECK(foundation::process_id() > 0U);
  // On Linux the executable is the test binary; on other platforms the name
  // may be unavailable, so only check it is not a path.
  const std::string name = foundation::process_name();
  APPARCH_CHECK(name.find('/') == std::string::npos);
  APPARCH_CHECK(name.find('\\') == std::string::npos);
  APPARCH_CHECK(foundation::hardware_concurrency() <= 1024U);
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
  foundation::Result<int> bad(foundation::Error{"nope"});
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
  foundation::Result<void> void_err(foundation::Error{"e"});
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
  APPARCH_CHECK(foundation::write_file(a, "hello"));
  APPARCH_CHECK(foundation::file_exists(a));
  APPARCH_CHECK(!foundation::file_exists(root / "missing"));
  APPARCH_CHECK_EQ(foundation::file_size(a), 5U);

  const auto b = root / "sub" / "b.txt";
  APPARCH_CHECK(foundation::copy_file(a, b));
  APPARCH_CHECK_EQ(foundation::read_file(b), std::string("hello"));
  APPARCH_CHECK(!foundation::copy_file(a, b));  // exists, no overwrite
  APPARCH_CHECK(foundation::copy_file(a, b, true));
  const auto c = root / "moved.txt";
  APPARCH_CHECK(foundation::move_file(b, c));
  APPARCH_CHECK(!foundation::file_exists(b));
  APPARCH_CHECK(foundation::file_exists(c));

  const auto p = foundation::expand_home("~/apparch-test");
  APPARCH_CHECK(p.is_absolute());
  APPARCH_CHECK(foundation::absolute_lexical("a/../b").filename() == "b");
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

  foundation::Metrics::clear();
  foundation::Metrics::increment("events", 3);
  foundation::Metrics::increment("events", 2);
  foundation::Metrics::set("gauge", 10);
  APPARCH_CHECK_EQ(foundation::Metrics::get("events"), 5);
  APPARCH_CHECK_EQ(foundation::Metrics::get("gauge"), 10);
  const auto snap = foundation::Metrics::snapshot();
  APPARCH_CHECK_EQ(snap.size(), 2U);
  foundation::Metrics::clear();
  APPARCH_CHECK(foundation::Metrics::snapshot().empty());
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

  const std::filesystem::path exe_dir = foundation::executable_dir();
  APPARCH_CHECK(!exe_dir.empty());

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
    APPARCH_CHECK_EQ(plugin.value().info().name, std::string("test"));
    APPARCH_CHECK_EQ(plugin.value().info().version, std::string("1.0.0"));
    APPARCH_CHECK_EQ(plugin.value().info().features.size(), 1U);
    APPARCH_CHECK(plugin.value().has_feature("counter"));
    APPARCH_CHECK(!plugin.value().has_feature("missing"));

    void* instance = plugin.value().create("counter");
    APPARCH_CHECK(instance != nullptr);
    plugin.value().destroy("counter", instance);
    APPARCH_CHECK(plugin.value().create("missing") == nullptr);

    // The RAII handle releases the instance through the plugin's own destroy().
    {
      foundation::FeatureHandle handle = plugin.value().create_handle("counter");
      APPARCH_CHECK(handle);
      APPARCH_CHECK(handle.get() != nullptr);
      foundation::FeatureHandle moved = std::move(handle);
      APPARCH_CHECK(moved);
      APPARCH_CHECK(!handle);
      moved.reset();
      APPARCH_CHECK(!moved);
    }
    APPARCH_CHECK(!plugin.value().create_handle("missing"));
  }

  // An ABI mismatch is rejected before any plugin code runs.
  auto bad =
      foundation::Plugin::load(std::filesystem::path(APPARCH_TEST_BAD_PLUGIN_PATH));
  APPARCH_CHECK(!bad.ok());
  APPARCH_CHECK(bad.error().message.find("ABI") != std::string::npos);

  // Scanning the plugin folder loads the valid plugin and reports the rejected
  // one, so a broken drop-in never takes the host down.
  foundation::PluginHost host;
  APPARCH_CHECK(host.scan(plugin_path.parent_path()) >= 1U);
  APPARCH_CHECK(host.find("test") != nullptr);
  APPARCH_CHECK(host.find_feature("counter") != nullptr);
  APPARCH_CHECK(!host.errors().empty());

  const std::vector<std::string> features = host.feature_names();
  APPARCH_CHECK(std::find(features.begin(), features.end(), "counter") !=
                features.end());

  void* from_host = host.create("counter");
  APPARCH_CHECK(from_host != nullptr);
  if (const foundation::Plugin* owner = host.find_feature("counter")) {
    owner->destroy("counter", from_host);
  }
  APPARCH_CHECK(host.create("absent") == nullptr);

  // Handles must be released before the library is unloaded.
  {
    foundation::FeatureHandle handle = host.create_handle("counter");
    APPARCH_CHECK(handle);
    APPARCH_CHECK(!host.create_handle("absent"));
  }

  host.unload_all();
  APPARCH_CHECK(host.empty());
#endif

  std::filesystem::remove_all(scratch);
}

APPARCH_TEST_CASE("image decoder plugin") {
#if defined(APPARCH_TEST_IMAGE_PLUGIN_PATH)
  const std::filesystem::path plugin_path(APPARCH_TEST_IMAGE_PLUGIN_PATH);

  const std::vector<std::uint8_t> bottom_up = make_test_bmp(4U, 3U, false);
  const std::vector<std::uint8_t> top_down = make_test_bmp(4U, 3U, true);

  platform::ImageDecoders decoders =
      platform::ImageDecoders::scan(plugin_path.parent_path());
  APPARCH_CHECK(decoders.size() >= 1U);
  // The non-image plugin in the same directory is loaded but offers no decoder.
  APPARCH_CHECK(decoders.host().find("test") != nullptr);
  APPARCH_CHECK(decoders.find("counter") == nullptr);

  const platform::ImageDecoder* decoder = decoders.find("bmp");
  APPARCH_CHECK(decoder != nullptr);
  if (decoder == nullptr) {
    return;
  }
  APPARCH_CHECK(decoder->can_decode(bottom_up.data(), bottom_up.size()));

  auto image = decoder->decode(bottom_up);
  APPARCH_CHECK(image.ok());
  if (!image.ok()) {
    return;
  }
  APPARCH_CHECK_EQ(image.value().width, 4U);
  APPARCH_CHECK_EQ(image.value().height, 3U);
  APPARCH_CHECK_EQ(image.value().channels, 3U);
  APPARCH_CHECK_EQ(image.value().pixels.size(), 36U);

  const std::uint8_t* origin = image.value().at(0U, 0U);
  APPARCH_CHECK(origin != nullptr);
  if (origin != nullptr) {
    APPARCH_CHECK(origin[0] == 200U);  // R
    APPARCH_CHECK(origin[1] == 0U);    // G
    APPARCH_CHECK(origin[2] == 0U);    // B
  }
  const std::uint8_t* far_corner = image.value().at(3U, 2U);
  APPARCH_CHECK(far_corner != nullptr);
  if (far_corner != nullptr) {
    APPARCH_CHECK(far_corner[0] == 203U);
    APPARCH_CHECK(far_corner[1] == 40U);
    APPARCH_CHECK(far_corner[2] == 90U);
  }

  // A negative height means top-down storage; the result must be identical.
  auto flipped = decoder->decode(top_down);
  APPARCH_CHECK(flipped.ok());
  if (flipped.ok()) {
    APPARCH_CHECK(flipped.value().pixels == image.value().pixels);
  }

  // Content sniffing picks the decoder without naming it.
  APPARCH_CHECK(decoders.detect(bottom_up.data(), bottom_up.size()) != nullptr);
  APPARCH_CHECK(decoders.decode(bottom_up).ok());

  // Garbage is rejected with a message instead of a crash.
  const std::vector<std::uint8_t> garbage(64U, 0x7FU);
  APPARCH_CHECK(!decoder->can_decode(garbage.data(), garbage.size()));
  APPARCH_CHECK(!decoder->decode(garbage).ok());
  APPARCH_CHECK(!decoders.decode(garbage).ok());
#endif
}

int main() { return foundation::test::run_all(); }
