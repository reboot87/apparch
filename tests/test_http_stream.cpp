// Incremental HTTP response body streaming tests. Separate translation unit
// to keep the large socket suite compilable on memory-constrained agents.
#include "support/test_helpers.hpp"

#include "foundation/diagnostics/test.hpp"
#include "foundation/text/compress.hpp"
#include "platform/http.hpp"

#include <sstream>
#include <string>
#include <vector>

namespace {

using apparch::platform::HttpRequest;
using apparch::platform::HttpSession;
using apparch::platform::HttpResponseStream;

std::string read_all(HttpResponseStream& stream, std::size_t chunk) {
  std::string out;
  std::string buffer(chunk, '\0');
  for (;;) {
    auto read = stream.read(buffer.data(), buffer.size());
    if (!read) return {};
    if (read.value() == 0U) break;
    out.append(buffer.data(), read.value());
  }
  return out;
}

}  // namespace

APPARCH_TEST_CASE("http stream reads a content-length body in small chunks") {
  apparch::test_support::ScriptedHttpServer server;
  const bool started = server.start(
      {"HTTP/1.1 200 OK\r\n"
       "Content-Length: 11\r\n"
       "Connection: close\r\n\r\nhello world"});
  APPARCH_CHECK(started);
  if (!started) return;

  HttpRequest request;
  request.url = "http://127.0.0.1:" + std::to_string(server.port()) + "/s";
  HttpSession session;
  auto opened = session.open_stream(request);
  APPARCH_CHECK(opened.ok());
  if (!opened.ok()) {
    server.stop();
    return;
  }
  HttpResponseStream stream = std::move(opened).take();
  APPARCH_CHECK_EQ(stream.response().status, 200);

  // Deliberately read in tiny pieces so multiple read() calls are exercised.
  APPARCH_CHECK_EQ(read_all(stream, 3U), std::string("hello world"));
  // End of stream is idempotent.
  char extra[4] = {};
  auto again = stream.read(extra, sizeof(extra));
  APPARCH_CHECK(again.ok());
  if (again.ok()) APPARCH_CHECK_EQ(again.value(), std::size_t{0});
  server.stop();
}

APPARCH_TEST_CASE("http stream decodes chunked bodies incrementally") {
  apparch::test_support::ScriptedHttpServer server;
  const bool started = server.start(
      {"HTTP/1.1 200 OK\r\n"
       "Transfer-Encoding: chunked\r\n"
       "Connection: close\r\n\r\n"
       "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"});
  APPARCH_CHECK(started);
  if (!started) return;

  HttpRequest request;
  request.url = "http://127.0.0.1:" + std::to_string(server.port()) + "/c";
  HttpSession session;
  auto opened = session.open_stream(request);
  APPARCH_CHECK(opened.ok());
  if (!opened.ok()) {
    server.stop();
    return;
  }
  HttpResponseStream stream = std::move(opened).take();
  APPARCH_CHECK_EQ(read_all(stream, 4U), std::string("hello world"));
  server.stop();
}

APPARCH_TEST_CASE("http stream reads a close-delimited body") {
  apparch::test_support::ScriptedHttpServer server;
  const bool started = server.start(
      {"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nuntil-close-body"});
  APPARCH_CHECK(started);
  if (!started) return;

  HttpRequest request;
  request.url = "http://127.0.0.1:" + std::to_string(server.port()) + "/u";
  HttpSession session;
  auto opened = session.open_stream(request);
  APPARCH_CHECK(opened.ok());
  if (!opened.ok()) {
    server.stop();
    return;
  }
  HttpResponseStream stream = std::move(opened).take();
  APPARCH_CHECK_EQ(read_all(stream, 5U), std::string("until-close-body"));
  server.stop();
}

APPARCH_TEST_CASE("http stream rejects unsupported content-encoding") {
  apparch::test_support::ScriptedHttpServer compressed;
  const bool started = compressed.start(
      {"HTTP/1.1 200 OK\r\nContent-Encoding: zstd\r\n"
       "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n"});
  APPARCH_CHECK(started);
  if (!started) return;
  HttpRequest request;
  request.url = "http://127.0.0.1:" + std::to_string(compressed.port()) + "/g";
  HttpSession session;
  auto opened = session.open_stream(request);
  // An encoding the client cannot decode must fail at open time, never
  // deliver mangled bytes.
  APPARCH_CHECK(!opened.ok());
  compressed.stop();
}

APPARCH_TEST_CASE("http stream decodes gzip and deflate bodies") {
  if (!apparch::foundation::compression_available()) return;
  using apparch::foundation::CompressionFormat;

  const std::string body = "compressed stream payload " + std::string(200, 'z');
  struct Case {
    const char* header;
    CompressionFormat format;
  };
  // "deflate" has two flavors on the wire; the stream sniffs the zlib
  // wrapper and falls back to raw deflate.
  const std::vector<Case> cases = {
      {"gzip", CompressionFormat::kGzip},
      {"deflate", CompressionFormat::kZlib},
      {"deflate", CompressionFormat::kDeflate},
  };
  for (const Case& item : cases) {
    const auto packed =
        apparch::foundation::compress(body, item.format);
    APPARCH_CHECK(packed.ok());
    if (!packed.ok()) return;

    apparch::test_support::ScriptedHttpServer server;
    const bool started = server.start(
        {"HTTP/1.1 200 OK\r\nContent-Encoding: " + std::string(item.header) +
         "\r\nContent-Length: " + std::to_string(packed.value().size()) +
         "\r\nConnection: close\r\n\r\n" + packed.value()});
    APPARCH_CHECK(started);
    if (!started) return;
    HttpRequest request;
    request.url = "http://127.0.0.1:" + std::to_string(server.port()) + "/d";
    HttpSession session;
    auto opened = session.open_stream(request);
    APPARCH_CHECK(opened.ok());
    if (!opened.ok()) {
      server.stop();
      return;
    }
    HttpResponseStream stream = std::move(opened).take();
    // Tiny reads exercise incremental decompression across chunk boundaries.
    APPARCH_CHECK_EQ(read_all(stream, 2U), body);
    server.stop();
  }
}

APPARCH_TEST_CASE("http stream decodes chunked gzip bodies") {
  if (!apparch::foundation::compression_available()) return;
  const std::string body = "chunked compressed body " + std::string(50, 'q');
  const auto packed = apparch::foundation::compress(
      body, apparch::foundation::CompressionFormat::kGzip);
  APPARCH_CHECK(packed.ok());
  if (!packed.ok()) return;
  const std::string& payload = packed.value();

  apparch::test_support::ScriptedHttpServer server;
  // Chunk sizes are hexadecimal on the wire.
  const std::string size_line = [&payload] {
    std::ostringstream text;
    text << std::hex << payload.size();
    return text.str();
  }();
  const bool started = server.start(
      {"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n"
       "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n" +
       size_line + "\r\n" + payload + "\r\n0\r\n\r\n"});
  APPARCH_CHECK(started);
  if (!started) return;
  HttpRequest request;
  request.url = "http://127.0.0.1:" + std::to_string(server.port()) + "/c";
  HttpSession session;
  auto opened = session.open_stream(request);
  APPARCH_CHECK(opened.ok());
  if (!opened.ok()) {
    server.stop();
    return;
  }
  HttpResponseStream stream = std::move(opened).take();
  APPARCH_CHECK_EQ(read_all(stream, 7U), body);
  server.stop();
}

APPARCH_TEST_CASE("http stream decodes brotli bodies") {
  if (!apparch::foundation::brotli_available()) return;
  const std::string body = "brotli stream body " + std::string(100, 'b');
  const auto packed = apparch::foundation::compress(
      body, apparch::foundation::CompressionFormat::kBrotli);
  APPARCH_CHECK(packed.ok());
  if (!packed.ok()) return;

  apparch::test_support::ScriptedHttpServer server;
  const bool started = server.start(
      {"HTTP/1.1 200 OK\r\nContent-Encoding: br\r\n"
       "Content-Length: " + std::to_string(packed.value().size()) +
       "\r\nConnection: close\r\n\r\n" + packed.value()});
  APPARCH_CHECK(started);
  if (!started) return;
  HttpRequest request;
  request.url = "http://127.0.0.1:" + std::to_string(server.port()) + "/b";
  HttpSession session;
  auto opened = session.open_stream(request);
  APPARCH_CHECK(opened.ok());
  if (!opened.ok()) {
    server.stop();
    return;
  }
  HttpResponseStream stream = std::move(opened).take();
  APPARCH_CHECK_EQ(read_all(stream, 6U), body);
  server.stop();
}

APPARCH_TEST_CASE("http stream fails on corrupt gzip bodies") {
  if (!apparch::foundation::compression_available()) return;
  const auto packed = apparch::foundation::compress(
      "payload for corruption", apparch::foundation::CompressionFormat::kGzip);
  APPARCH_CHECK(packed.ok());
  if (!packed.ok()) return;
  std::string payload = packed.value();
  payload[payload.size() / 2U] ^= 0xFF;

  apparch::test_support::ScriptedHttpServer server;
  const bool started = server.start(
      {"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n"
       "Content-Length: " + std::to_string(payload.size()) +
       "\r\nConnection: close\r\n\r\n" + payload});
  APPARCH_CHECK(started);
  if (!started) return;
  HttpRequest request;
  request.url = "http://127.0.0.1:" + std::to_string(server.port()) + "/x";
  HttpSession session;
  auto opened = session.open_stream(request);
  APPARCH_CHECK(opened.ok());
  if (!opened.ok()) {
    server.stop();
    return;
  }
  HttpResponseStream stream = std::move(opened).take();
  char buffer[64] = {};
  auto read = stream.read(buffer, sizeof(buffer));
  // The corruption surfaces as an explicit error, never as garbage bytes.
  APPARCH_CHECK(!read.ok());
  server.stop();
}

APPARCH_TEST_CASE("http stream follows redirects before handing out a stream") {
  apparch::test_support::ScriptedHttpServer server;
  const bool started = server.start(
      {"HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 0\r\n"
       "Connection: close\r\n\r\n",
       "HTTP/1.1 200 OK\r\nContent-Length: 11\r\n"
       "Connection: close\r\n\r\nhello world"});
  APPARCH_CHECK(started);
  if (!started) return;

  HttpRequest request;
  request.url = "http://127.0.0.1:" + std::to_string(server.port()) + "/r";
  HttpSession session;
  auto opened = session.open_stream(request);
  APPARCH_CHECK(opened.ok());
  if (opened.ok()) {
    HttpResponseStream stream = std::move(opened).take();
    APPARCH_CHECK_EQ(stream.response().status, 200);
    APPARCH_CHECK_EQ(stream.response().final_url,
                     "http://127.0.0.1:" + std::to_string(server.port()) +
                         "/next");
    APPARCH_CHECK_EQ(stream.response().redirect_chain.size(), std::size_t{1});
    APPARCH_CHECK_EQ(read_all(stream, 4U), std::string("hello world"));
  }
  server.stop();
}

APPARCH_TEST_CASE("http stream can leave redirects to the caller") {
  apparch::test_support::ScriptedHttpServer server;
  const bool started = server.start(
      {"HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 0\r\n"
       "Connection: close\r\n\r\n"});
  APPARCH_CHECK(started);
  if (!started) return;
  HttpRequest request;
  request.url = "http://127.0.0.1:" + std::to_string(server.port()) + "/r";
  request.follow_redirects = false;
  HttpSession session;
  auto opened = session.open_stream(request);
  APPARCH_CHECK(opened.ok());
  if (opened.ok()) {
    HttpResponseStream stream = std::move(opened).take();
    APPARCH_CHECK_EQ(stream.response().status, 302);
    APPARCH_CHECK_EQ(read_all(stream, 8U), std::string());
  }
  server.stop();
}
