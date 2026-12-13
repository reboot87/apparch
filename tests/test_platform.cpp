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
  const std::string configured =
      foundation::get_env("APPARCH_TEST_MEDIA_FILE");
  if (configured.empty()) return;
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

APPARCH_TEST_CASE("http multipart form encodes and decodes") {
  platform::HttpFormField field;
  field.name = R"(note "quoted"; with semicolon)";
  field.value = "line one\r\nline two";
  platform::HttpFormFile file;
  file.name = "upload";
  file.filename = R"(dir\file name.txt)";
  file.content_type = "text/plain";
  const char raw[] = "binary\0data\r\n--boundary-looking-data";
  file.data.assign(raw, sizeof(raw) - 1U);

  std::string boundary;
  auto encoded = platform::encode_multipart_form({field}, {file}, &boundary);
  APPARCH_CHECK(encoded.ok());
  if (!encoded.ok()) return;
  APPARCH_CHECK(!boundary.empty());

  auto type = platform::multipart_content_type(boundary);
  APPARCH_CHECK(type.ok());
  if (!type.ok()) return;

  auto decoded =
      platform::decode_multipart_form(type.value(), encoded.value());
  APPARCH_CHECK(decoded.ok());
  if (decoded.ok()) {
    const auto& parts = decoded.value();
    APPARCH_CHECK_EQ(parts.size(), std::size_t(2));
    if (parts.size() == 2U) {
      APPARCH_CHECK_EQ(parts[0].name, field.name);
      APPARCH_CHECK(parts[0].filename.empty());
      APPARCH_CHECK_EQ(parts[0].data, field.value);
      APPARCH_CHECK_EQ(parts[1].name, std::string("upload"));
      APPARCH_CHECK_EQ(parts[1].filename, file.filename);
      APPARCH_CHECK_EQ(parts[1].content_type, file.content_type);
      APPARCH_CHECK(parts[1].data == file.data);
    }
  }

  // A boundary-looking byte sequence inside binary data is data, not a part
  // boundary, unless it starts a line and is followed by CRLF or "--".
  platform::HttpFormFile tricky;
  tricky.name = "f";
  tricky.filename = "x.bin";
  tricky.data = std::string("prefix\r\n--") + boundary + "suffix";
  std::string second_boundary;
  auto second_encoded =
      platform::encode_multipart_form({}, {tricky}, &second_boundary);
  APPARCH_CHECK(second_encoded.ok());
  if (second_encoded.ok()) {
    auto second_type = platform::multipart_content_type(second_boundary);
    APPARCH_CHECK(second_type.ok());
    if (second_type.ok()) {
      auto second_decoded = platform::decode_multipart_form(
          second_type.value(), second_encoded.value());
      APPARCH_CHECK(second_decoded.ok());
      if (second_decoded.ok() && second_decoded.value().size() == 1U) {
        APPARCH_CHECK(second_decoded.value()[0].data == tricky.data);
      }
    }
  }

  // Quoted boundary parameters and stricter failure modes.
  APPARCH_CHECK(platform::decode_multipart_form(
                    "multipart/form-data; boundary=\"" + boundary + "\"",
                    encoded.value())
                    .ok());
  APPARCH_CHECK(!platform::decode_multipart_form("text/plain", encoded.value())
                     .ok());
  APPARCH_CHECK(
      !platform::decode_multipart_form("multipart/form-data", encoded.value())
           .ok());
  APPARCH_CHECK(!platform::decode_multipart_form(
                    "multipart/form-data; boundary=abc", encoded.value())
                     .ok());
  APPARCH_CHECK(!platform::encode_multipart_form({}, {}, nullptr).ok());
  APPARCH_CHECK(!platform::multipart_content_type("bad\nboundary").ok());
  platform::HttpFormField bad;
  bad.name = "x\r\nX-Evil: 1";
  APPARCH_CHECK(!platform::encode_multipart_form({bad}, {}, nullptr).ok());
  platform::HttpFormFile path_only;
  path_only.name = "f";
  path_only.path = "payload.bin";
  APPARCH_CHECK(!platform::encode_multipart_form({}, {path_only}, nullptr).ok());
}

APPARCH_TEST_CASE("http session streams multipart files from disk") {
  const auto root =
      std::filesystem::temp_directory_path() / "apparch-http-stream-tests";
  std::error_code error;
  std::filesystem::remove_all(root, error);
  std::filesystem::create_directories(root, error);
  std::string payload;
  payload.reserve(200000U);
  for (std::size_t i = 0; i < 200000U; ++i) {
    payload.push_back(static_cast<char>((i * 31U) % 251U));
  }
  const auto file = root / "payload.bin";
  APPARCH_CHECK(foundation::write_file(file, payload).ok());

  ScriptedHttpServer server;
  const bool started = server.start({
      "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"});
  APPARCH_CHECK(started);
  if (!started) {
    std::filesystem::remove_all(root, error);
    return;
  }

  platform::HttpRequest request;
  request.method = "POST";
  request.url =
      "http://127.0.0.1:" + std::to_string(server.port()) + "/upload";
  platform::HttpFormField title;
  title.name = "title";
  title.value = "streamed";
  request.form_fields.push_back(title);
  platform::HttpFormFile upload;
  upload.name = "file";
  upload.filename = "payload.bin";
  upload.content_type = "application/octet-stream";
  upload.path = file.string();
  request.form_files.push_back(upload);

  const auto response = platform::http_request(request);
  APPARCH_CHECK(response.ok());
  if (response.ok()) APPARCH_CHECK_EQ(response.value().body, std::string("ok"));

  const auto captured = server.requests();
  APPARCH_CHECK_EQ(captured.size(), std::size_t(1));
  if (!captured.empty()) {
    std::string content_type;
    std::size_t body_start = std::string::npos;
    std::size_t line = 0;
    while (line < captured[0].size()) {
      const std::size_t eol = captured[0].find("\r\n", line);
      const std::string line_text = captured[0].substr(
          line, eol == std::string::npos ? std::string::npos : eol - line);
      if (line_text.empty()) {
        body_start = eol + 2U;
        break;
      }
      if (line_text.rfind("Content-Type:", 0U) == 0U) {
        content_type = line_text.substr(std::string("Content-Type: ").size());
      }
      if (eol == std::string::npos) break;
      line = eol + 2U;
    }
    APPARCH_CHECK(!content_type.empty());
    APPARCH_CHECK(body_start != std::string::npos);
    if (!content_type.empty() && body_start != std::string::npos) {
      auto parsed = platform::decode_multipart_form(
          content_type, captured[0].substr(body_start));
      APPARCH_CHECK(parsed.ok());
      if (parsed.ok()) {
        APPARCH_CHECK_EQ(parsed.value().size(), std::size_t(2));
        if (parsed.value().size() == 2U) {
          APPARCH_CHECK_EQ(parsed.value()[1].filename,
                           std::string("payload.bin"));
          APPARCH_CHECK(parsed.value()[1].data == payload);
        }
      }
    }
  }
  server.stop();
  std::filesystem::remove_all(root, error);
}

APPARCH_TEST_CASE("http client sends Range requests and returns 206") {
  ScriptedHttpServer server;
  const bool started = server.start(
      {"HTTP/1.1 206 Partial Content\r\n"
       "Content-Length: 10\r\n"
       "Content-Range: bytes 10-19/100\r\n"
       "Connection: close\r\n\r\n0123456789",
       "HTTP/1.1 206 Partial Content\r\n"
       "Content-Length: 4\r\n"
       "Content-Range: bytes 20-23/100\r\n"
       "Connection: close\r\n\r\ntail"});
  APPARCH_CHECK(started);
  if (!started) return;

  platform::HttpRequest first;
  first.url =
      "http://127.0.0.1:" + std::to_string(server.port()) + "/range";
  first.range_enabled = true;
  first.range_first = 10;
  first.range_last = 19;
  first.range_has_last = true;
  const auto first_response = platform::http_request(first);
  APPARCH_CHECK(first_response.ok());
  if (first_response.ok()) {
    APPARCH_CHECK_EQ(first_response.value().status, 206);
    APPARCH_CHECK_EQ(first_response.value().body, std::string("0123456789"));
  }

  platform::HttpRequest second;
  second.url =
      "http://127.0.0.1:" + std::to_string(server.port()) + "/range";
  second.range_enabled = true;
  second.range_first = 20;
  const auto second_response = platform::http_request(second);
  APPARCH_CHECK(second_response.ok());
  if (second_response.ok()) {
    APPARCH_CHECK_EQ(second_response.value().status, 206);
    APPARCH_CHECK_EQ(second_response.value().body, std::string("tail"));
  }

  const auto captured = server.requests();
  APPARCH_CHECK_EQ(captured.size(), std::size_t(2));
  if (captured.size() == 2U) {
    APPARCH_CHECK(captured[0].find("Range: bytes=10-19\r\n") !=
                  std::string::npos);
    APPARCH_CHECK(captured[1].find("Range: bytes=20-\r\n") !=
                  std::string::npos);
  }
  server.stop();
}

APPARCH_TEST_CASE("http session posts multipart form") {
  ScriptedHttpServer server;
  const bool started = server.start({
      "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"});
  APPARCH_CHECK(started);
  if (!started) return;

  platform::HttpRequest request;
  request.method = "POST";
  request.url =
      "http://127.0.0.1:" + std::to_string(server.port()) + "/upload";
  platform::HttpFormField title;
  title.name = "title";
  title.value = "sample";
  request.form_fields.push_back(title);
  platform::HttpFormFile upload;
  upload.name = "file";
  upload.filename = "data.bin";
  upload.content_type = "application/octet-stream";
  const char payload[] = "\0\1\2payload\377";
  upload.data.assign(payload, sizeof(payload) - 1U);
  request.form_files.push_back(upload);

  const auto response = platform::http_request(request);
  APPARCH_CHECK(response.ok());
  if (response.ok()) APPARCH_CHECK_EQ(response.value().body, std::string("ok"));

  const auto captured = server.requests();
  APPARCH_CHECK_EQ(captured.size(), std::size_t(1));
  if (captured.empty()) {
    server.stop();
    return;
  }

  std::string content_type;
  std::size_t body_start = std::string::npos;
  std::size_t line = 0;
  while (line < captured[0].size()) {
    const std::size_t eol = captured[0].find("\r\n", line);
    const std::string line_text = captured[0].substr(
        line, eol == std::string::npos ? std::string::npos : eol - line);
    if (line_text.empty()) {
      body_start = eol + 2U;
      break;
    }
    if (line_text.rfind("Content-Type:", 0U) == 0U) {
      content_type = line_text.substr(std::string("Content-Type: ").size());
    }
    if (eol == std::string::npos) break;
    line = eol + 2U;
  }
  APPARCH_CHECK(!content_type.empty());
  APPARCH_CHECK(body_start != std::string::npos);
  if (!content_type.empty() && body_start != std::string::npos) {
    auto parsed = platform::decode_multipart_form(
        content_type, captured[0].substr(body_start));
    APPARCH_CHECK(parsed.ok());
    if (parsed.ok()) {
      const auto& parts = parsed.value();
      APPARCH_CHECK_EQ(parts.size(), std::size_t(2));
      if (parts.size() == 2U) {
        APPARCH_CHECK_EQ(parts[0].name, std::string("title"));
        APPARCH_CHECK_EQ(parts[0].data, std::string("sample"));
        APPARCH_CHECK_EQ(parts[1].filename, std::string("data.bin"));
        APPARCH_CHECK(parts[1].data == upload.data);
      }
    }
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

namespace {

TlsOptions tls_test_server_options() {
  TlsOptions options;
  if (std::string(tls_backend_name()) == "schannel") {
    if (!foundation::base64_decode(kTlsTestPfxBase64,
                                   options.certificate_pfx)) {
      options.certificate_pfx.clear();
    }
  } else {
    options.certificate_pem = kTlsTestCertificate;
    options.private_key_pem = kTlsTestPrivateKey;
  }
  return options;
}

bool tls_handshake_roundtrip(const TlsOptions& client_options) {
  if (!tls_available()) return true;
  auto listener = TcpListener::bind({"127.0.0.1", 0});
  if (!listener.ok()) return false;
  const std::uint16_t port = listener.value()->port();
  auto tcp_listener = std::move(listener).take();

  std::promise<bool> server_done;
  auto server_result = server_done.get_future();
  std::thread server([tcp_listener = std::move(tcp_listener), &server_done]()
                         mutable {
                           auto accepted = tcp_listener->accept(5000);
                           if (accepted.status != AcceptStatus::kAccepted ||
                               !accepted.connection) {
                             server_done.set_value(false);
                             return;
                           }
                           auto tls = tls_wrap_server(
                               std::move(accepted.connection),
                               tls_test_server_options());
                           if (!tls) {
                             server_done.set_value(false);
                             return;
                           }
                           char buffer[16] = {};
                           const auto read = tls.value()->receive(
                               buffer, sizeof(buffer), 1500);
                           const bool okay =
                               read.status == IoStatus::kOk &&
                               std::string(buffer, read.bytes) == "ping" &&
                               tls.value()->send("pong", 4).ok();
                           server_done.set_value(okay);
                         });

  auto connection = tcp_connect({"127.0.0.1", port}, 5000);
  bool client_ok = false;
  if (connection.ok()) {
    TlsOptions options = client_options;
    if (options.server_name.empty()) options.server_name = "localhost";
    auto tls = tls_wrap_client(std::move(connection).take(), options);
    if (tls.ok()) {
      client_ok = tls.value()->send("ping", 4).ok();
      char buffer[16] = {};
      const auto read = tls.value()->receive(buffer, sizeof(buffer), 1500);
      client_ok = client_ok && read.status == IoStatus::kOk &&
                  std::string(buffer, read.bytes) == "pong";
      tls.value()->close();
    }
  }
  const bool server_ok =
      server_result.wait_for(std::chrono::seconds(8)) ==
          std::future_status::ready &&
      server_result.get();
  server.join();
  return client_ok && server_ok;
}

bool tls_client_config_rejected(const TlsOptions& client_options) {
  auto listener = TcpListener::bind({"127.0.0.1", 0});
  if (!listener.ok()) return false;
  const std::uint16_t port = listener.value()->port();
  auto connection = tcp_connect({"127.0.0.1", port}, 2000);
  if (!connection.ok()) return false;
  auto tls = tls_wrap_client(std::move(connection).take(), client_options);
  return !tls.ok();
}

}  // namespace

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
    if (std::string(platform::tls_backend_name()) == "schannel") {
      // SChannel cannot consume a detached PEM key; import the same fixture
      // from its PKCS#12 export instead.
      std::string pfx;
      if (!foundation::base64_decode(test_support::kTlsTestPfxBase64, pfx)) {
        server_done.set_value(false);
        return;
      }
      options.certificate_pfx = pfx;
    } else {
      options.certificate_pem = test_support::kTlsTestCertificate;
      options.private_key_pem = test_support::kTlsTestPrivateKey;
    }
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

APPARCH_TEST_CASE("tls pinning accepts matching leaf and public key digests") {
  if (!tls_available()) return;
  constexpr const char* kCertificatePin =
      "930e16f005b2adf642e7366b565f6e1b3cd55ad30e4bed1b12eb898e2966407d";
  constexpr const char* kPublicKeyPin =
      "7b58bf1ad89b7a4ba55979b8728da074b210d4c1b826a777f6f4e35ada060350";

  TlsOptions options;
  options.verify_peer = false;  // pin itself authenticates the fixture
  options.pinned_certificate_sha256 = {kCertificatePin};
  options.pinned_public_key_sha256 = {kPublicKeyPin};
  APPARCH_CHECK(tls_handshake_roundtrip(options));

  options.pinned_certificate_sha256 = {
      "0000000000000000000000000000000000000000000000000000000000000000"};
  APPARCH_CHECK(!tls_handshake_roundtrip(options));
}

APPARCH_TEST_CASE("tls revocation policy distinguishes best effort from required") {
  if (!tls_available()) return;

  // The in-memory CA fixture is trusted by OpenSSL but SChannel expects a
  // system root store. On SChannel, verify with pin/manual mode instead; the
  // configuration-error check below still covers kRequired.
  const bool schannel = std::string(tls_backend_name()) == "schannel";
  TlsOptions options;
  options.verify_peer = !schannel;
  if (!schannel) options.ca_certificate_pem = kTlsTestCertificate;
  options.revocation_policy = TlsRevocationPolicy::kBestEffort;
  APPARCH_CHECK(tls_handshake_roundtrip(options));

  if (!schannel) {
    options.revocation_policy = TlsRevocationPolicy::kRequired;
    APPARCH_CHECK(!tls_handshake_roundtrip(options));
  }

  options.verify_peer = false;
  APPARCH_CHECK(tls_client_config_rejected(options));
}

APPARCH_TEST_CASE("tls session resumption exports and reuses a session") {
  if (!platform::tls_available()) return;  // null backend builds stay offline
  const bool schannel =
      std::string(platform::tls_backend_name()) == "schannel";
  auto shared = platform::tls_create_session_context();
  if (!schannel) APPARCH_CHECK(shared != nullptr);

  auto listener = platform::TcpListener::bind({"127.0.0.1", 0});
  APPARCH_CHECK(listener.ok());
  if (!listener.ok()) return;
  const std::uint16_t port = listener.value()->port();
  auto tcp_listener = std::move(listener).take();

  std::promise<bool> server_done;
  auto server_result = server_done.get_future();
  std::thread server([tcp_listener = std::move(tcp_listener), &server_done,
                      schannel, shared]() mutable {
    bool ok = true;
    for (int index = 0; index < 2 && ok; ++index) {
      auto accepted = tcp_listener->accept(5000);
      if (accepted.status != platform::AcceptStatus::kAccepted ||
          !accepted.connection) {
        ok = false;
        break;
      }
      platform::TlsOptions options;
      options.session_context = shared;
      if (schannel) {
        std::string pfx;
        if (!foundation::base64_decode(test_support::kTlsTestPfxBase64, pfx)) {
          ok = false;
          break;
        }
        options.certificate_pfx = pfx;
      } else {
        options.certificate_pem = test_support::kTlsTestCertificate;
        options.private_key_pem = test_support::kTlsTestPrivateKey;
      }
      auto tls =
          platform::tls_wrap_server(std::move(accepted.connection), options);
      if (!tls) {
        ok = false;
        break;
      }
      char buffer[64] = {};
      const auto read = tls.value()->receive(buffer, sizeof(buffer), 5000);
      ok = read.status == platform::IoStatus::kOk &&
           std::string(buffer, read.bytes) == "ping" &&
           tls.value()->send("pong", 4).ok();
    }
    server_done.set_value(ok);
  });

  auto exchange = [](platform::TlsChannel& channel) {
    if (!channel.send("ping", 4).ok()) return false;
    char buffer[64] = {};
    const auto read = channel.receive(buffer, sizeof(buffer), 5000);
    return read.status == platform::IoStatus::kOk &&
           std::string(buffer, read.bytes) == "pong";
  };

  platform::TlsSession exported;
  bool first_ok = false;
  {
    auto connection = platform::tcp_connect({"127.0.0.1", port}, 5000);
    APPARCH_CHECK(connection.ok());
    if (connection.ok()) {
      platform::TlsOptions options;
      options.verify_peer = false;  // self-signed fixture
      options.server_name = "localhost";
      auto tls =
          platform::tls_wrap_client(std::move(connection).take(), options);
      APPARCH_CHECK(tls.ok());
      if (tls.ok()) {
        first_ok = exchange(*tls.value());
        auto session = platform::tls_export_session(*tls.value());
        if (session.ok()) {
          exported = std::move(session).take();
        } else if (!schannel) {
          first_ok = false;  // OpenSSL must export a resumable session
        }
        tls.value()->close();
      }
    }
  }

  bool second_ok = false;
  bool resumed = false;
  {
    auto connection = platform::tcp_connect({"127.0.0.1", port}, 5000);
    APPARCH_CHECK(connection.ok());
    if (connection.ok()) {
      platform::TlsOptions options;
      options.verify_peer = false;  // self-signed fixture
      options.server_name = "localhost";
      options.resume_session = exported.ticket;
      auto tls =
          platform::tls_wrap_client(std::move(connection).take(), options);
      APPARCH_CHECK(tls.ok());
      if (tls.ok()) {
        second_ok = exchange(*tls.value());
        resumed = platform::tls_session_resumed(*tls.value());
        tls.value()->close();
      }
    }
  }

  const bool server_ok =
      server_result.wait_for(std::chrono::seconds(10)) ==
          std::future_status::ready &&
      server_result.get();
  server.join();
  APPARCH_CHECK(first_ok);
  APPARCH_CHECK(second_ok);
  APPARCH_CHECK(server_ok);
  if (!schannel) {
    APPARCH_CHECK(!exported.empty());
    APPARCH_CHECK_EQ(exported.backend, std::string("openssl"));
    APPARCH_CHECK(resumed);
  }
  // SChannel reports the OS result through session_resumed(). Its cache is
  // governed by machine-wide policy (ServerCacheTime / ticket settings) and
  // is not guaranteed for a short-lived process, so only the OpenSSL path
  // asserts an actual resumption. Both backends already proved the second
  // handshake succeeds and the API returns a value.
}

APPARCH_TEST_CASE("tls supports mutual authentication with a client certificate") {
  if (!platform::tls_available()) return;

  auto listener = platform::TcpListener::bind({"127.0.0.1", 0});
  APPARCH_CHECK(listener.ok());
  if (!listener.ok()) return;
  const std::uint16_t port = listener.value()->port();
  const bool schannel = std::string(platform::tls_backend_name()) == "schannel";

  auto tcp_listener = std::move(listener).take();
  std::promise<bool> server_done;
  auto server_result = server_done.get_future();
  std::thread server([tcp_listener = std::move(tcp_listener), &server_done,
                      schannel]() mutable {
    auto accepted = tcp_listener->accept(5000);
    if (accepted.status != platform::AcceptStatus::kAccepted ||
        !accepted.connection) {
      server_done.set_value(false);
      return;
    }
    platform::TlsOptions options;
    if (schannel) {
      std::string pfx;
      if (!foundation::base64_decode(test_support::kTlsTestPfxBase64, pfx)) {
        server_done.set_value(false);
        return;
      }
      options.certificate_pfx = pfx;
    } else {
      options.certificate_pem = test_support::kTlsTestCertificate;
      options.private_key_pem = test_support::kTlsTestPrivateKey;
    }
    options.request_client_cert = true;
    options.verify_peer = false;  // self-signed client fixture
    auto tls = platform::tls_wrap_server(std::move(accepted.connection), options);
    if (!tls) {
      server_done.set_value(false);
      return;
    }
    const bool client_cert_seen = tls.value()->peer_certificate_present();
    char buffer[64] = {};
    const auto read = tls.value()->receive(buffer, sizeof(buffer), 5000);
    const bool okay = client_cert_seen &&
                      read.status == platform::IoStatus::kOk &&
                      std::string(buffer, read.bytes) == "ping" &&
                      tls.value()->send("pong", 4).ok();
    server_done.set_value(okay);
  });

  auto connection = platform::tcp_connect({"127.0.0.1", port}, 5000);
  APPARCH_CHECK(connection.ok());
  bool client_ok = false;
  if (connection.ok()) {
    platform::TlsOptions options;
    options.verify_peer = false;
    options.server_name = "localhost";
    if (schannel) {
      std::string pfx;
      if (foundation::base64_decode(test_support::kTlsTestPfxBase64, pfx)) {
        options.certificate_pfx = pfx;
      }
    } else {
      options.certificate_pem = test_support::kTlsTestCertificate;
      options.private_key_pem = test_support::kTlsTestPrivateKey;
    }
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
