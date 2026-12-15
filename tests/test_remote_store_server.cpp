// Tests the bundled HTTP remote-store server against the real client.
#include "support/test_helpers.hpp"

#include <filesystem>
#include <string>

#include "foundation/diagnostics/test.hpp"
#include "foundation/system/file.hpp"
#include "platform/remote_store.hpp"
#include "platform/remote_store_server.hpp"

namespace {

using apparch::platform::RemoteFileStore;
using apparch::platform::RemoteStoreOptions;
using apparch::platform::RemoteStoreServer;
using apparch::platform::RemoteStoreServerOptions;

std::filesystem::path test_directory(std::string_view name) {
  const std::filesystem::path dir =
      std::filesystem::temp_directory_path() /
      (std::string("apparch-remote-server-") + std::string(name));
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
  std::filesystem::create_directories(dir, ec);
  return dir;
}

RemoteStoreOptions client_options(std::uint16_t port,
                                  std::string_view token = "secret") {
  RemoteStoreOptions options;
  options.base_url = "http://127.0.0.1:" + std::to_string(port);
  options.bearer_token = std::string(token);
  return options;
}

}  // namespace

APPARCH_TEST_CASE("remote store server round-trips files with authorization") {
  const std::filesystem::path dir = test_directory("roundtrip");
  const std::filesystem::path root = dir / "store";
  RemoteStoreServerOptions options;
  options.root = root;
  options.bearer_token = "secret";
  auto created = RemoteStoreServer::create(options);
  APPARCH_CHECK(created.ok());
  if (!created.ok()) return;
  RemoteStoreServer server = std::move(created).take();

  const std::filesystem::path source = dir / "source.txt";
  const std::string contents = "hello remote store";
  APPARCH_CHECK(apparch::foundation::write_file(source, contents).ok());

  RemoteFileStore store(client_options(server.port()));
  auto uploaded = store.upload(source, "docs/a.txt");
  APPARCH_CHECK(uploaded.ok());
  if (uploaded.ok()) {
    APPARCH_CHECK_EQ(uploaded.value().path, std::string("docs/a.txt"));
    APPARCH_CHECK_EQ(uploaded.value().size, contents.size());
    APPARCH_CHECK(!uploaded.value().sha256.empty());
  }

  auto listed = store.list("docs/");
  APPARCH_CHECK(listed.ok());
  if (listed.ok()) {
    APPARCH_CHECK_EQ(listed.value().size(), std::size_t{1});
    if (!listed.value().empty()) {
      APPARCH_CHECK_EQ(listed.value()[0].path, std::string("docs/a.txt"));
    }
  }
  auto stat = store.stat("docs/a.txt");
  APPARCH_CHECK(stat.ok());

  const std::filesystem::path downloaded = dir / "downloaded.txt";
  auto received = store.download("docs/a.txt", downloaded);
  APPARCH_CHECK(received.ok());
  auto text = apparch::foundation::read_file(downloaded);
  APPARCH_CHECK(text.ok());
  if (text.ok()) APPARCH_CHECK_EQ(text.value(), contents);

  RemoteFileStore bad_store(client_options(server.port(), "wrong"));
  auto denied = bad_store.stat("docs/a.txt");
  APPARCH_CHECK(!denied.ok());
  auto traversal = store.stat("../outside.txt");
  APPARCH_CHECK(!traversal.ok());

  auto removed = store.remove("docs/a.txt");
  APPARCH_CHECK(removed.ok());
  auto missing = store.stat("docs/a.txt");
  APPARCH_CHECK(!missing.ok());
  server.stop();
}

APPARCH_TEST_CASE("remote store server resumes downloads from a part file") {
  const std::filesystem::path dir = test_directory("resume");
  const std::filesystem::path root = dir / "store";
  RemoteStoreServerOptions options;
  options.root = root;
  options.bearer_token = "secret";
  auto created = RemoteStoreServer::create(options);
  APPARCH_CHECK(created.ok());
  if (!created.ok()) return;
  RemoteStoreServer server = std::move(created).take();

  const std::filesystem::path source = dir / "source.bin";
  const std::string contents = "0123456789abcdef";
  APPARCH_CHECK(apparch::foundation::write_file(source, contents).ok());
  RemoteFileStore store(client_options(server.port()));
  APPARCH_CHECK(store.upload(source, "range.bin").ok());

  const std::filesystem::path target = dir / "resume.bin";
  const std::filesystem::path part = dir / "resume.bin.part";
  APPARCH_CHECK(apparch::foundation::write_file(part, contents.substr(0U, 8U))
                    .ok());
  auto downloaded = store.download("range.bin", target);
  APPARCH_CHECK(downloaded.ok());
  auto text = apparch::foundation::read_file(target);
  APPARCH_CHECK(text.ok());
  if (text.ok()) APPARCH_CHECK_EQ(text.value(), contents);
  APPARCH_CHECK(!std::filesystem::exists(part));
  server.stop();
}
