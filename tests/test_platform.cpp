// Split from the former monolithic test_core.cpp. Every file registers its own
// cases through APPARCH_TEST_CASE; the binary has a single main().
#include "support/test_helpers.hpp"
#include "support/media_fakes.hpp"
#include "support/tls_fixture.hpp"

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
#include "platform/media_source.hpp"
#include "platform/store_factory.hpp"
#include "platform/tls.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <stdexcept>
#include <string>
#include <future>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

#include <mutex>

using namespace apparch;
using namespace apparch::platform;
using namespace apparch::test_support;

APPARCH_TEST_CASE("media source options select a decoder backend") {
  // Plain-data options: selecting a backend must not require a GPU header, and
  // the default is the resilient path (try hardware, fall back to software).
  MediaSourceOptions defaults;
  APPARCH_CHECK(defaults.video_backend == VideoDecoderBackend::kAuto);
  defaults.video_backend = VideoDecoderBackend::kSoftware;
  APPARCH_CHECK(defaults.video_backend != VideoDecoderBackend::kAuto);

  MediaInfo info;
  APPARCH_CHECK(!info.hardware_decoding);
  info.hardware_decoding = true;
  APPARCH_CHECK(info.hardware_decoding);
}

APPARCH_TEST_CASE("hardware and software decoding produce the same frame shape") {
  // Optional integration test: set APPARCH_TEST_MEDIA_FILE to a short video.
  // CI runners without a GPU or media sample simply skip it.
  const char* configured = std::getenv("APPARCH_TEST_MEDIA_FILE");
  if (configured == nullptr || *configured == '\0') return;
  const std::filesystem::path media(configured);
  std::error_code probe;
  if (!std::filesystem::exists(media, probe)) return;

  const VideoDecoderBackend modes[] = {VideoDecoderBackend::kSoftware,
                                       VideoDecoderBackend::kHardware};
  int checked = 0;
  for (VideoDecoderBackend mode : modes) {
    MediaSourceOptions options;
    options.video_backend = mode;
    auto opened = MediaSource::open(media, options);
    if (!opened.ok()) {
      // kHardware reports a clear error when the device has no DXVA decoder;
      // Auto would have fallen back, so an explicit request may legitimately
      // fail here. Software, however, must always open a valid sample.
      APPARCH_CHECK(mode == VideoDecoderBackend::kHardware);
      continue;
    }
    auto source = std::move(opened.value());
    if (!source->info().has_video) continue;
    if (mode == VideoDecoderBackend::kHardware) {
      APPARCH_CHECK(source->info().hardware_decoding);
    }
    for (int i = 0; i < 10; ++i) {
      auto sample = source->read_next();
      if (!sample.ok()) break;
      if (sample.value().kind == SampleKind::kEndOfStream) break;
      if (sample.value().kind != SampleKind::kVideo) continue;
      const MediaFrame& frame = sample.value().video;
      APPARCH_CHECK(frame.width > 0 && frame.height > 0);
      APPARCH_CHECK_EQ(frame.pixels.size(),
                       static_cast<std::size_t>(frame.width) * 4U *
                           static_cast<std::size_t>(frame.height));
      ++checked;
      break;
    }
  }
  APPARCH_CHECK(checked > 0);
}

APPARCH_TEST_CASE("http client") {
  // URL parsing needs no network.
  const auto parsed = platform::parse_http_url("http://example.com:8080/a?b=1");
  APPARCH_CHECK(parsed.ok());
  const std::string parsed_host = parsed.value().host;
  const std::string parsed_port = parsed.value().port;
  const std::string parsed_target = parsed.value().target;
  APPARCH_CHECK_EQ(parsed_host, std::string("example.com"));
  APPARCH_CHECK_EQ(parsed_port, std::string("8080"));
  APPARCH_CHECK_EQ(parsed_target, std::string("/a?b=1"));

  const auto default_port = platform::parse_http_url("http://example.com/");
  APPARCH_CHECK(default_port.ok());
  const std::string default_port_text = default_port.value().port;
  APPARCH_CHECK_EQ(default_port_text, std::string("80"));

  APPARCH_CHECK(!platform::parse_http_url("example.com").ok());
  const auto v6 = platform::parse_http_url("http://[::1]:8080/a");
  APPARCH_CHECK(v6.ok());
  if (v6.ok()) {
    APPARCH_CHECK_EQ(v6.value().host, std::string("::1"));
    APPARCH_CHECK_EQ(v6.value().port, std::string("8080"));
    APPARCH_CHECK_EQ(v6.value().target, std::string("/a"));
  }
  APPARCH_CHECK(!platform::parse_http_url("http://[::1").ok());
  APPARCH_CHECK(!platform::parse_http_url("http://[::1]x/").ok());

  LoopbackServer server;
  const bool started = server.start(
      "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello");
  APPARCH_CHECK(started);
  if (started) {
    platform::HttpRequest request;
    request.url =
        "http://127.0.0.1:" + std::to_string(server.port()) + "/test";
    const auto response = platform::http_request(request);
    APPARCH_CHECK(response.ok());
    APPARCH_CHECK_EQ(response.value().status, 200);
    const std::string body = response.value().body;
    APPARCH_CHECK_EQ(body, std::string("hello"));
    server.stop();
  }

  // https must fail loudly instead of silently falling back to plaintext.
  // A closed local port keeps the assertion offline in every backend build.
  platform::HttpRequest secure;
  secure.url = "https://127.0.0.1:1/";
  secure.timeout_millis = 200;
  const auto rejected = platform::http_request(secure);
  APPARCH_CHECK(!rejected.ok());
  APPARCH_CHECK(!rejected.error().is(foundation::ErrorCode::kUnsupported));
}

APPARCH_TEST_CASE("http session follows redirects and carries cookies") {
  ScriptedHttpServer server;
  const bool started = server.start({
      "HTTP/1.1 302 Found\r\nLocation: /final\r\n"
      "Set-Cookie: sid=abc123; Path=/; HttpOnly\r\n"
      "Content-Length: 0\r\nConnection: close\r\n\r\n",
      "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n"
      "Connection: close\r\n\r\ncookie=ok",
  });
  APPARCH_CHECK(started);
  if (!started) return;

  platform::HttpSession session;
  platform::HttpRequest request;
  request.url =
      "http://127.0.0.1:" + std::to_string(server.port()) + "/start";
  auto response = session.request(request);
  APPARCH_CHECK(response.ok());
  if (response.ok()) {
    APPARCH_CHECK_EQ(response.value().status, 200);
    APPARCH_CHECK_EQ(response.value().body, std::string("cookie=ok"));
    APPARCH_CHECK_EQ(response.value().final_url,
                     "http://127.0.0.1:" + std::to_string(server.port()) +
                         "/final");
    APPARCH_CHECK_EQ(response.value().redirect_chain.size(), std::size_t(1));
  }
  APPARCH_CHECK_EQ(session.cookies().size(), std::size_t(1));
  const auto captured = server.requests();
  APPARCH_CHECK_EQ(captured.size(), std::size_t(2));
  if (captured.size() == 2U) {
    APPARCH_CHECK(captured[0].find("GET /start ") != std::string::npos);
    APPARCH_CHECK(captured[1].find("GET /final ") != std::string::npos);
    APPARCH_CHECK(captured[1].find("Cookie: sid=abc123") != std::string::npos);
  }
  server.stop();
}

APPARCH_TEST_CASE("http client decodes gzip and deflate responses") {
  if (!foundation::compression_available()) return;  // optional backend
  const std::string original(4096, 'x');
  const foundation::CompressionFormat formats[] = {
      foundation::CompressionFormat::kGzip,
      foundation::CompressionFormat::kZlib,
  };
  const char* const encodings[] = {"gzip", "deflate"};
  for (int index = 0; index < 2; ++index) {
    auto compressed = foundation::compress(original, formats[index]);
    APPARCH_CHECK(compressed.ok());
    if (!compressed.ok()) continue;
    const std::string body = std::move(compressed).take();

    LoopbackServer server;
    const bool started = server.start(
        "HTTP/1.1 200 OK\r\nContent-Encoding: " +
        std::string(encodings[index]) + "\r\nContent-Length: " +
        std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body);
    APPARCH_CHECK(started);
    if (!started) continue;
    platform::HttpRequest request;
    request.url =
        "http://127.0.0.1:" + std::to_string(server.port()) + "/compressed";
    const auto response = platform::http_request(request);
    APPARCH_CHECK(response.ok());
    if (response.ok()) APPARCH_CHECK_EQ(response.value().body, original);
    server.stop();
  }
}

APPARCH_TEST_CASE("http session reuses a keep-alive connection") {
  ScriptedHttpServer server;
  const bool started = server.start(
      {"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\none",
       "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ntwo"},
      true);
  APPARCH_CHECK(started);
  if (!started) return;

  platform::HttpSession session;
  platform::HttpRequest request;
  request.url = "http://127.0.0.1:" + std::to_string(server.port()) + "/one";
  const auto first = session.request(request);
  APPARCH_CHECK(first.ok());
  request.url = "http://127.0.0.1:" + std::to_string(server.port()) + "/two";
  const auto second = session.request(request);
  APPARCH_CHECK(second.ok());
  if (first.ok()) APPARCH_CHECK_EQ(first.value().body, std::string("one"));
  if (second.ok()) APPARCH_CHECK_EQ(second.value().body, std::string("two"));

  const auto captured = server.requests();
  APPARCH_CHECK_EQ(captured.size(), std::size_t(2));
  if (captured.size() == 2U) {
    APPARCH_CHECK(captured[0].find("GET /one ") != std::string::npos);
    APPARCH_CHECK(captured[1].find("GET /two ") != std::string::npos);
    APPARCH_CHECK(captured[1].find("Connection: keep-alive") !=
                  std::string::npos);
  }
  server.stop();
}

APPARCH_TEST_CASE("http proxy sends the request in absolute form") {
  ScriptedHttpServer proxy;
  const bool started = proxy.start(
      {"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"});
  APPARCH_CHECK(started);
  if (!started) return;

  platform::HttpRequest request;
  request.url = "http://example.invalid/path?q=1";
  request.proxy_url =
      "http://127.0.0.1:" + std::to_string(proxy.port()) + "/";
  const auto response = platform::http_request(request);
  APPARCH_CHECK(response.ok());
  if (response.ok()) APPARCH_CHECK_EQ(response.value().body, std::string("ok"));
  const auto captured = proxy.requests();
  APPARCH_CHECK_EQ(captured.size(), std::size_t(1));
  if (!captured.empty()) {
    APPARCH_CHECK(captured[0].find(
                      "GET http://example.invalid/path?q=1 HTTP/1.1") !=
                  std::string::npos);
    APPARCH_CHECK(captured[0].find("Host: example.invalid") !=
                  std::string::npos);
  }
  proxy.stop();
}

APPARCH_TEST_CASE("tls wraps a loopback tcp channel with a real handshake") {
  if (!platform::tls_available()) return;  // null backend builds stay offline

  auto listener = platform::TcpListener::bind({"127.0.0.1", 0});
  APPARCH_CHECK(listener.ok());
  if (!listener.ok()) return;
  const std::uint16_t port = listener.value()->port();

  auto tcp_listener = std::move(listener).take();
  std::promise<bool> server_done;
  auto server_result = server_done.get_future();
  std::thread server([tcp_listener = std::move(tcp_listener),
                      &server_done]() mutable {
    auto accepted = tcp_listener->accept(5000);
    if (accepted.status != platform::AcceptStatus::kAccepted ||
        !accepted.connection) {
      server_done.set_value(false);
      return;
    }
    platform::TlsOptions options;
    options.certificate_pem = test_support::kTlsTestCertificate;
    options.private_key_pem = test_support::kTlsTestPrivateKey;
    auto tls = platform::tls_wrap_server(std::move(accepted.connection), options);
    if (!tls) {
      server_done.set_value(false);
      return;
    }
    char buffer[64] = {};
    const auto read = tls.value()->receive(buffer, sizeof(buffer), 5000);
    const bool okay = read.status == platform::IoStatus::kOk &&
                      std::string(buffer, read.bytes) == "ping" &&
                      tls.value()->send("pong", 4).ok();
    server_done.set_value(okay);
  });

  auto connection = platform::tcp_connect({"127.0.0.1", port}, 5000);
  APPARCH_CHECK(connection.ok());
  bool client_ok = false;
  if (connection.ok()) {
    platform::TlsOptions options;
    options.verify_peer = false;  // self-signed fixture
    options.server_name = "localhost";
    auto tls = platform::tls_wrap_client(std::move(connection).take(), options);
    APPARCH_CHECK(tls.ok());
    if (tls.ok()) {
      client_ok = tls.value()->send("ping", 4).ok();
      char buffer[64] = {};
      const auto read = tls.value()->receive(buffer, sizeof(buffer), 5000);
      client_ok = client_ok && read.status == platform::IoStatus::kOk &&
                  std::string(buffer, read.bytes) == "pong";
      tls.value()->close();
    }
  }
  const bool server_ok = server_result.wait_for(std::chrono::seconds(10)) ==
                             std::future_status::ready &&
                         server_result.get();
  server.join();
  APPARCH_CHECK(client_ok);
  APPARCH_CHECK(server_ok);
}

APPARCH_TEST_CASE("tls backend reports availability consistently") {
  const bool available = platform::tls_available();
  const std::string backend = platform::tls_backend_name();
  if (available) {
    APPARCH_CHECK(backend != "none");
    auto invalid = platform::tls_wrap_client(nullptr, platform::TlsOptions{});
    APPARCH_CHECK(!invalid.ok());
    APPARCH_CHECK(invalid.error().is(foundation::ErrorCode::kInvalidArgument));
  } else {
    APPARCH_CHECK_EQ(backend, std::string("none"));
    auto disabled = platform::tls_wrap_client(nullptr, platform::TlsOptions{});
    APPARCH_CHECK(!disabled.ok());
    APPARCH_CHECK(
        disabled.error().is(foundation::ErrorCode::kNotConfigured));
  }
}
