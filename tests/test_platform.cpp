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
  APPARCH_CHECK(!platform::parse_http_url("http://[::1]/").ok());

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
  platform::HttpRequest secure;
  secure.url = "https://example.com/";
  const auto unsupported = platform::http_request(secure);
  APPARCH_CHECK(!unsupported.ok());
  APPARCH_CHECK(unsupported.error().is(foundation::ErrorCode::kUnsupported));
}
