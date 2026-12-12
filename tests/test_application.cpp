// Split from the former monolithic test_core.cpp. Every file registers its own
// cases through APPARCH_TEST_CASE; the binary has a single main().
#include "support/test_helpers.hpp"
#include "support/media_fakes.hpp"

#include "application/file_browser.hpp"
#include "application/media_player.hpp"
#include "application/net_console.hpp"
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
#include "platform/secret_store.hpp"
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

APPARCH_TEST_CASE("net console settings round trip") {
  const auto root =
      std::filesystem::temp_directory_path() / "apparch-net-settings";
  std::filesystem::remove_all(root);
  APPARCH_CHECK(foundation::ensure_dir(root).ok());
  const auto path = root / "net_console.ini";

  application::NetConsoleSettings settings;
  settings.transport = application::TransportKind::kPipeClient;
  settings.host = "localhost";
  settings.port = "5000";
  settings.name = "tester";
  settings.channel = "lab";
  settings.token = "secret";
  settings.http_method = "HEAD";
  settings.http_url = "http://localhost/health";
  settings.tls_enable = true;
  settings.tls_verify = false;
  settings.tls_ca = "ca.pem";
  settings.tls_cert = "cert.pem";
  settings.tls_key = "key.pem";
  settings.tls_server = "example.test";
  settings.tls_pfx_file = "device.pfx";
  settings.tls_pfx_password = "p@ss";

  APPARCH_CHECK(application::save_net_console_settings(path, settings).ok());
  const auto loaded = application::load_net_console_settings(path);
  APPARCH_CHECK(loaded.ok());
  APPARCH_CHECK(loaded.value().transport == settings.transport);
  APPARCH_CHECK_EQ(loaded.value().host, settings.host);
  APPARCH_CHECK_EQ(loaded.value().port, settings.port);
  APPARCH_CHECK_EQ(loaded.value().name, settings.name);
  APPARCH_CHECK_EQ(loaded.value().channel, settings.channel);
  APPARCH_CHECK_EQ(loaded.value().token, settings.token);
  APPARCH_CHECK_EQ(loaded.value().http_method, settings.http_method);
  APPARCH_CHECK_EQ(loaded.value().http_url, settings.http_url);
  APPARCH_CHECK(loaded.value().tls_enable == settings.tls_enable);
  APPARCH_CHECK(loaded.value().tls_verify == settings.tls_verify);
  APPARCH_CHECK_EQ(loaded.value().tls_ca, settings.tls_ca);
  APPARCH_CHECK_EQ(loaded.value().tls_cert, settings.tls_cert);
  APPARCH_CHECK_EQ(loaded.value().tls_key, settings.tls_key);
  APPARCH_CHECK_EQ(loaded.value().tls_server, settings.tls_server);
  APPARCH_CHECK_EQ(loaded.value().tls_pfx_file, settings.tls_pfx_file);
  if (platform::secret_store_available()) {
    APPARCH_CHECK_EQ(loaded.value().tls_pfx_password, settings.tls_pfx_password);
  } else {
    APPARCH_CHECK(loaded.value().tls_pfx_password.empty());
  }

  // The password must never appear in the ini, on any platform.
  {
    std::ifstream saved(path, std::ios::in);
    const std::string text((std::istreambuf_iterator<char>(saved)),
                           std::istreambuf_iterator<char>());
    APPARCH_CHECK(text.find(settings.tls_pfx_password) == std::string::npos);
    APPARCH_CHECK(text.find("tls_pfx_password=") == std::string::npos);
  }

  // Old ini files stored UI combo indices; those still load with the same
  // mapping the view used before the persistence moved into the application.
  {
    std::ofstream legacy(path, std::ios::out | std::ios::trunc);
    legacy << "transport=2\n"
           << "http_method=1\n"
           << "name=legacy\n"
           << "tls_pfx_password=legacy-secret\n";
  }
  const auto migrated = application::load_net_console_settings(path);
  APPARCH_CHECK(migrated.ok());
  APPARCH_CHECK(migrated.value().transport ==
                application::TransportKind::kUdp);
  APPARCH_CHECK_EQ(migrated.value().http_method, std::string("POST"));
  APPARCH_CHECK_EQ(migrated.value().name, std::string("legacy"));
  APPARCH_CHECK_EQ(migrated.value().tls_pfx_password,
                   std::string("legacy-secret"));

  // Rewriting a migrated config must drop the plaintext key.
  const auto rewritten_path = root / "net_console_rewritten.ini";
  APPARCH_CHECK(
      application::save_net_console_settings(rewritten_path, migrated.value())
          .ok());
  {
    std::ifstream rewritten(rewritten_path, std::ios::in);
    const std::string text((std::istreambuf_iterator<char>(rewritten)),
                           std::istreambuf_iterator<char>());
    APPARCH_CHECK(text.find("legacy-secret") == std::string::npos);
    APPARCH_CHECK(text.find("tls_pfx_password=") == std::string::npos);
  }

  std::filesystem::remove_all(root);
}
