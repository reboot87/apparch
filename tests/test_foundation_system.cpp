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
#include "foundation/system/command_line.hpp"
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
#include "foundation/system/random.hpp"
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

APPARCH_TEST_CASE("config load reports missing file") {
  const auto path = std::filesystem::temp_directory_path() /
                    ("apparch-missing-" + foundation::new_uuid() + ".ini");
  const auto config = foundation::Config::load(path);
  APPARCH_CHECK(!config.ok());
  // Branch on the code, not the text: the message may be reworded at any time.
  // An absent file is kNotFound, not kIo: the caller can create it.
  APPARCH_CHECK(config.error().is(foundation::ErrorCode::kNotFound));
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
  APPARCH_CHECK(listed.error().message.find("list_directory") !=
                std::string::npos);
  // Platform split: Windows reports ERROR_PATH_NOT_FOUND for "file/child" and
  // the standard library clears the code, so the honest answer is kNotFound.
  // POSIX keeps ENOTDIR, which must survive as kIo with its platform text.
  if (listed.error().is(foundation::ErrorCode::kNotFound)) {
    APPARCH_CHECK(listed.error().message.find("does not exist") !=
                  std::string::npos);
  } else {
    APPARCH_CHECK(listed.error().is(foundation::ErrorCode::kIo));
    APPARCH_CHECK(listed.error().message.find(text) != std::string::npos);
  }

  std::filesystem::remove_all(scratch);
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

APPARCH_TEST_CASE("command line keeps text and paths aligned") {
  char program[] = "apparch_tests";
  char* argv[] = {program, nullptr};
  // On Windows the entry point reads GetCommandLineW() rather than these
  // values; either way every argument must have both a UTF-8 view and a path
  // view at the same index, otherwise option values get paired with the wrong
  // file name.
  const foundation::CommandLine line = foundation::command_line(1, argv);
  APPARCH_CHECK(!line.empty());
  APPARCH_CHECK_EQ(line.text.size(), line.paths.size());
  for (std::size_t index = 0; index < line.size(); ++index) {
    APPARCH_CHECK_EQ(line.paths[index].u8string(), line.text[index]);
  }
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

APPARCH_TEST_CASE("config typed access and save") {
  const auto root =
      std::filesystem::temp_directory_path() / "apparch-config-tests";
  std::filesystem::remove_all(root);
  std::filesystem::create_directories(root);
  auto cleanup = foundation::make_scope_guard(
      [&root]() { std::filesystem::remove_all(root); });

  const auto path = root / "apparch.ini";
  {
    std::ofstream out(path);
    out << "# comment\n";
    out << "storage.backend = file\n";
    out << "retries=3\n";
    out << "ratio=1.5\n";
    out << "verbose=yes\n";
    out << "broken=abc\n";
    out << "no equals sign\n";
  }

  const auto config = foundation::Config::load(path);
  APPARCH_CHECK(config.ok());
  APPARCH_CHECK_EQ(config.value().size(), std::size_t(5));
  APPARCH_CHECK_EQ(config.value().get("storage.backend"), std::string("file"));
  APPARCH_CHECK_EQ(config.value().get("missing", "fallback"),
                   std::string("fallback"));
  APPARCH_CHECK(!config.value().find("missing").has_value());
  const auto retries = config.value().get_int("retries");
  APPARCH_CHECK(retries.ok());
  const std::int64_t retries_value = retries.value();
  APPARCH_CHECK_EQ(retries_value, std::int64_t(3));
  const auto ratio = config.value().get_double("ratio");
  APPARCH_CHECK(ratio.ok());
  const double ratio_value = ratio.value();
  APPARCH_CHECK_EQ(ratio_value, 1.5);
  APPARCH_CHECK(config.value().get_bool("verbose").value());
  APPARCH_CHECK(!config.value().get_bool("storage.backend").ok());
  APPARCH_CHECK(config.value().get_int("broken").error().is(
      foundation::ErrorCode::kFormat));
  APPARCH_CHECK(config.value().get_int("missing").error().is(
      foundation::ErrorCode::kNotFound));

  // save() round-trips and writes keys in sorted order.
  foundation::Config edited = config.value();
  edited.set("retries", "5");
  edited.erase("broken");
  const auto saved = edited.save(path);
  APPARCH_CHECK(saved.ok());
  const auto reloaded = foundation::Config::load(path);
  APPARCH_CHECK(reloaded.ok());
  const auto reloaded_retries = reloaded.value().get_int("retries");
  APPARCH_CHECK(reloaded_retries.ok());
  const std::int64_t reloaded_retries_value = reloaded_retries.value();
  APPARCH_CHECK_EQ(reloaded_retries_value, std::int64_t(5));
  APPARCH_CHECK(!reloaded.value().find("broken").has_value());
  const std::vector<std::string> reloaded_keys = reloaded.value().keys();
  APPARCH_CHECK_EQ(reloaded_keys.front(), std::string("ratio"));
}

APPARCH_TEST_CASE("walk directory") {
  const auto root =
      std::filesystem::temp_directory_path() / "apparch-walk-tests";
  std::filesystem::remove_all(root);
  std::filesystem::create_directories(root / "a" / "b");
  std::ofstream(root / "top.txt") << "x";
  std::ofstream(root / "a" / "one.txt") << "x";
  std::ofstream(root / "a" / "b" / "two.txt") << "x";
  auto cleanup = foundation::make_scope_guard(
      [&root]() { std::filesystem::remove_all(root); });

  const auto all = foundation::walk_directory(root);
  APPARCH_CHECK(all.ok());
  APPARCH_CHECK(all.value().errors.empty());
  // 3 files plus the directories a and a/b.
  APPARCH_CHECK_EQ(all.value().entries.size(), std::size_t(5));

  foundation::WalkOptions files_only;
  files_only.include_directories = false;
  const auto files = foundation::walk_directory(root, files_only);
  APPARCH_CHECK(files.ok());
  APPARCH_CHECK_EQ(files.value().entries.size(), std::size_t(3));

  foundation::WalkOptions shallow;
  shallow.max_depth = 0;
  const auto shallow_result = foundation::walk_directory(root, shallow);
  APPARCH_CHECK(shallow_result.ok());
  // Only the direct children: top.txt and the directory a.
  APPARCH_CHECK_EQ(shallow_result.value().entries.size(), std::size_t(2));

  const auto missing = foundation::walk_directory(root / "absent");
  APPARCH_CHECK(!missing.ok());
  APPARCH_CHECK(missing.error().is(foundation::ErrorCode::kNotFound));
}

APPARCH_TEST_CASE("memory mapped file") {
  const auto root =
      std::filesystem::temp_directory_path() / "apparch-mmap-tests";
  std::filesystem::remove_all(root);
  std::filesystem::create_directories(root);
  auto cleanup = foundation::make_scope_guard(
      [&root]() { std::filesystem::remove_all(root); });

  const auto path = root / "data.txt";
  APPARCH_CHECK(foundation::write_file(path, "hello mmap").ok());

  auto mapped = foundation::MappedFile::open(path);
  APPARCH_CHECK(mapped.ok());
  APPARCH_CHECK_EQ(mapped.value().size(), std::size_t(10));
  const std::string_view view = mapped.value().view();
  APPARCH_CHECK_EQ(std::string(view), std::string("hello mmap"));

  // Moving keeps the mapping valid and empties the source.
  foundation::MappedFile moved = std::move(mapped).take();
  APPARCH_CHECK_EQ(moved.size(), std::size_t(10));
  APPARCH_CHECK_EQ(std::string(moved.view()), std::string("hello mmap"));
  moved.reset();
  APPARCH_CHECK_EQ(moved.size(), std::size_t(0));

  // An empty file is a valid mapping with nothing in it.
  const auto empty_path = root / "empty.bin";
  APPARCH_CHECK(foundation::write_file(empty_path, "").ok());
  const auto empty = foundation::MappedFile::open(empty_path);
  APPARCH_CHECK(empty.ok());
  APPARCH_CHECK_EQ(empty.value().size(), std::size_t(0));
  APPARCH_CHECK(empty.value().data() == nullptr);

  const auto missing = foundation::MappedFile::open(root / "absent.bin");
  APPARCH_CHECK(!missing.ok());
  APPARCH_CHECK(missing.error().is(foundation::ErrorCode::kNotFound));

  // A directory cannot be mapped on either platform.
  const auto directory = foundation::MappedFile::open(root);
  APPARCH_CHECK(!directory.ok());
}

APPARCH_TEST_CASE("run process") {
#if defined(_WIN32)
  const std::string comspec = foundation::get_env("COMSPEC");
  const std::filesystem::path shell =
      comspec.empty() ? std::filesystem::path("cmd.exe")
                      : std::filesystem::path(comspec);
  const std::vector<std::string> echo_args = {"/c", "echo hello"};
  const std::vector<std::string> exit_args = {"/c", "exit 3"};
#else
  const std::filesystem::path shell = "/bin/sh";
  const std::vector<std::string> echo_args = {"-c", "echo hello"};
  const std::vector<std::string> exit_args = {"-c", "exit 3"};
#endif

  const auto echoed = foundation::run_process(shell, echo_args);
  APPARCH_CHECK(echoed.ok());
  APPARCH_CHECK_EQ(echoed.value().exit_code, 0);
  APPARCH_CHECK(echoed.value().stdout_text.find("hello") != std::string::npos);

  const auto failed = foundation::run_process(shell, exit_args);
  APPARCH_CHECK(failed.ok());
  APPARCH_CHECK_EQ(failed.value().exit_code, 3);

  foundation::ProcessOptions capped;
  capped.max_output_bytes = 4U;
  const auto truncated = foundation::run_process(shell, echo_args, capped);
  APPARCH_CHECK(truncated.ok());
  APPARCH_CHECK(truncated.value().truncated);
  APPARCH_CHECK(truncated.value().stdout_text.size() <= 4U);

  const auto missing = foundation::run_process(
      std::filesystem::path("definitely-not-a-real-program-xyz"), {});
#if defined(_WIN32)
  APPARCH_CHECK(!missing.ok());
  APPARCH_CHECK(missing.error().is(foundation::ErrorCode::kNotFound));
#else
  // POSIX cannot see the child's exec() failure, so 127 is the contract.
  APPARCH_CHECK(missing.ok());
  APPARCH_CHECK_EQ(missing.value().exit_code, 127);
#endif
}

APPARCH_TEST_CASE("file watcher") {
  const auto root =
      std::filesystem::temp_directory_path() / "apparch-watch-tests";
  std::filesystem::remove_all(root);
  std::filesystem::create_directories(root);
  auto cleanup = foundation::make_scope_guard(
      [&root]() { std::filesystem::remove_all(root); });

  auto watcher = foundation::FileWatcher::create(root);
  if (!watcher.ok()) {
    // macOS has no backend; that must be kUnsupported, not a vague failure.
    APPARCH_CHECK(watcher.error().is(foundation::ErrorCode::kUnsupported));
    return;
  }
  APPARCH_CHECK(watcher.value().valid());

  APPARCH_CHECK(foundation::write_file(root / "new.txt", "x").ok());

  bool saw_added = false;
  for (int attempt = 0; attempt < 200 && !saw_added; ++attempt) {
    const auto events = watcher.value().poll();
    APPARCH_CHECK(events.ok());
    for (const foundation::FileEvent& event : events.value()) {
      if (event.path.filename() == "new.txt") {
        saw_added = true;
      }
    }
    if (!saw_added) {
      std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
  }
  APPARCH_CHECK(saw_added);

  APPARCH_CHECK(foundation::remove_path(root / "new.txt").ok());
  bool saw_removed = false;
  for (int attempt = 0; attempt < 200 && !saw_removed; ++attempt) {
    const auto events = watcher.value().poll();
    APPARCH_CHECK(events.ok());
    for (const foundation::FileEvent& event : events.value()) {
      if (event.path.filename() == "new.txt" &&
          event.change == foundation::FileChange::kRemoved) {
        saw_removed = true;
      }
    }
    if (!saw_removed) {
      std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
  }
  APPARCH_CHECK(saw_removed);
}

APPARCH_TEST_CASE("secure random bytes are fresh and correctly encoded") {
  const auto first = foundation::secure_random_bytes(32U);
  const auto second = foundation::secure_random_bytes(32U);
  APPARCH_CHECK(first.ok());
  APPARCH_CHECK(second.ok());
  APPARCH_CHECK_EQ(first.value().size(), std::size_t(32));
  APPARCH_CHECK(first.value() != second.value());

  const auto hex = foundation::secure_random_hex(16U);
  APPARCH_CHECK(hex.ok());
  APPARCH_CHECK_EQ(hex.value().size(), std::size_t(32));
  for (const char c : hex.value()) {
    APPARCH_CHECK((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'));
  }
}
