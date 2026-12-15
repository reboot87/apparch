// HTTP remote file store client tests. Separate translation unit to keep the
// main socket suite compilable on memory-constrained agents.
#include "support/test_helpers.hpp"

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

#include "foundation/diagnostics/test.hpp"
#include "foundation/system/file.hpp"
#include "foundation/text/checksum.hpp"
#include "platform/remote_store.hpp"

namespace {

using apparch::platform::RemoteFileStore;
using apparch::platform::RemoteStoreOptions;

std::string response(int status, std::string_view reason,
                     const std::string& body,
                     const std::vector<std::string>& headers = {}) {
  std::string out = "HTTP/1.1 " + std::to_string(status) + " ";
  out += reason;
  out += "\r\nContent-Length: ";
  out += std::to_string(body.size());
  out += "\r\nConnection: close\r\n";
  for (const std::string& header : headers) {
    out += header;
    out += "\r\n";
  }
  out += "\r\n";
  out += body;
  return out;
}

std::filesystem::path test_directory(std::string_view name) {
  const std::filesystem::path dir =
      std::filesystem::temp_directory_path() /
      (std::string("apparch-remote-store-") + std::string(name));
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
  std::filesystem::create_directories(dir, ec);
  return dir;
}

std::string base_url(int port) {
  return "http://127.0.0.1:" + std::to_string(port);
}

}  // namespace

APPARCH_TEST_CASE("remote store lists and stats entries with bearer auth") {
  const std::string entry =
      "{\"path\":\"docs/a.txt\",\"size\":3,\"sha256\":\"abc\","
      "\"modified_ms\":123}";
  apparch::test_support::ScriptedHttpServer server;
  APPARCH_CHECK(server.start({
      response(200, "OK", "{\"files\":[" + entry + "]}"),
      response(200, "OK", entry),
  }));
  if (!server.port()) return;

  RemoteStoreOptions options;
  options.base_url = base_url(server.port()) + "/";
  options.bearer_token = "secret";
  RemoteFileStore store(options);

  auto listed = store.list("docs/");
  APPARCH_CHECK(listed.ok());
  if (listed.ok()) {
    APPARCH_CHECK_EQ(listed.value().size(), std::size_t{1});
    if (!listed.value().empty()) {
      APPARCH_CHECK_EQ(listed.value()[0].path, std::string("docs/a.txt"));
      APPARCH_CHECK_EQ(listed.value()[0].size, std::uint64_t{3});
      APPARCH_CHECK_EQ(listed.value()[0].sha256, std::string("abc"));
      APPARCH_CHECK_EQ(listed.value()[0].modified_ms, std::int64_t{123});
    }
  }
  auto info = store.stat("docs/a.txt");
  APPARCH_CHECK(info.ok());
  if (info.ok()) APPARCH_CHECK_EQ(info.value().path, std::string("docs/a.txt"));

  const auto requests = server.requests();
  APPARCH_CHECK_EQ(requests.size(), std::size_t{2});
  if (requests.size() >= 2U) {
    APPARCH_CHECK_EQ(
        requests[0].find("GET /list?prefix=docs%2F HTTP/1.1\r\n"),
        std::size_t{0});
    APPARCH_CHECK(requests[0].find("Authorization: Bearer secret\r\n") !=
                  std::string::npos);
    APPARCH_CHECK_EQ(
        requests[1].find("GET /stat?path=docs%2Fa.txt HTTP/1.1\r\n"),
        std::size_t{0});
  }
  server.stop();
}

APPARCH_TEST_CASE("remote store uploads a file as streaming multipart") {
  apparch::test_support::ScriptedHttpServer server;
  APPARCH_CHECK(server.start({response(
      201, "Created",
      "{\"path\":\"dir/upload.txt\",\"size\":11,\"sha256\":\"x\","
      "\"modified_ms\":0}")}));
  if (!server.port()) return;
  const std::filesystem::path dir = test_directory("upload");
  const std::filesystem::path file = dir / "upload.txt";
  APPARCH_CHECK(apparch::foundation::write_file(file, "upload-body").ok());

  RemoteStoreOptions options;
  options.base_url = base_url(server.port());
  RemoteFileStore store(options);
  auto uploaded = store.upload(file, "dir/upload.txt");
  APPARCH_CHECK(uploaded.ok());
  if (uploaded.ok()) {
    APPARCH_CHECK_EQ(uploaded.value().path, std::string("dir/upload.txt"));
  }
  const auto requests = server.requests();
  APPARCH_CHECK_EQ(requests.size(), std::size_t{1});
  if (!requests.empty()) {
    APPARCH_CHECK_EQ(
        requests[0].find("POST /upload?path=dir%2Fupload.txt HTTP/1.1\r\n"),
        std::size_t{0});
    APPARCH_CHECK(requests[0].find("multipart/form-data; boundary=") !=
                  std::string::npos);
    APPARCH_CHECK(requests[0].find("filename=\"upload.txt\"") !=
                  std::string::npos);
    APPARCH_CHECK(requests[0].find("upload-body") != std::string::npos);
  }
  server.stop();
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
}

APPARCH_TEST_CASE("remote store resumes download and verifies SHA-256") {
  const std::string full = "hello world";
  const std::string digest = apparch::foundation::sha256_hex(full);
  const std::string entry =
      "{\"path\":\"dir/target.bin\",\"size\":11,\"sha256\":\"" + digest +
      "\",\"modified_ms\":0}";
  apparch::test_support::ScriptedHttpServer server;
  APPARCH_CHECK(server.start({
      response(200, "OK", entry),
      response(206, "Partial Content", " world",
               {"Content-Range: bytes 5-10/11"}),
  }));
  if (!server.port()) return;
  const std::filesystem::path dir = test_directory("download");
  const std::filesystem::path target = dir / "target.bin";
  std::filesystem::path part = target;
  part += ".part";
  APPARCH_CHECK(apparch::foundation::write_file(part, "hello").ok());

  RemoteStoreOptions options;
  options.base_url = base_url(server.port());
  RemoteFileStore store(options);
  auto downloaded = store.download("dir/target.bin", target);
  APPARCH_CHECK(downloaded.ok());
  auto content = apparch::foundation::read_file(target);
  APPARCH_CHECK(content.ok());
  if (content.ok()) APPARCH_CHECK_EQ(content.value(), full);
  APPARCH_CHECK(!std::filesystem::exists(part));

  const auto requests = server.requests();
  APPARCH_CHECK_EQ(requests.size(), std::size_t{2});
  if (requests.size() >= 2U) {
    APPARCH_CHECK(requests[1].find("Range: bytes=5-\r\n") != std::string::npos);
  }
  server.stop();
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
}

APPARCH_TEST_CASE("remote store removes an entry") {
  apparch::test_support::ScriptedHttpServer server;
  APPARCH_CHECK(server.start({response(204, "No Content", "")}));
  if (!server.port()) return;
  RemoteStoreOptions options;
  options.base_url = base_url(server.port());
  RemoteFileStore store(options);
  auto removed = store.remove("dir/a.txt");
  APPARCH_CHECK(removed.ok());
  const auto requests = server.requests();
  APPARCH_CHECK_EQ(requests.size(), std::size_t{1});
  if (!requests.empty()) {
    APPARCH_CHECK_EQ(
        requests[0].find("DELETE /file?path=dir%2Fa.txt HTTP/1.1\r\n"),
        std::size_t{0});
  }
  server.stop();
}

APPARCH_TEST_CASE("remote store rejects a bad download digest") {
  const std::string entry =
      "{\"path\":\"dir/bad.bin\",\"size\":3,\"sha256\":\"deadbeef\","
      "\"modified_ms\":0}";
  apparch::test_support::ScriptedHttpServer server;
  APPARCH_CHECK(server.start({
      response(200, "OK", entry),
      response(200, "OK", "bad"),
  }));
  if (!server.port()) return;
  const std::filesystem::path dir = test_directory("bad-digest");
  const std::filesystem::path target = dir / "bad.bin";

  RemoteStoreOptions options;
  options.base_url = base_url(server.port());
  RemoteFileStore store(options);
  auto downloaded = store.download("dir/bad.bin", target);
  APPARCH_CHECK(!downloaded.ok());
  APPARCH_CHECK(!std::filesystem::exists(target));
  server.stop();
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
}
