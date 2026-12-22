#pragma once

// Minimal RFC 7540 HTTP/2 framing and a caller-driven client session.
//
// The session sits on any ByteChannel (plain TCP for h2c prior knowledge, or
// a TlsChannel whose ALPN negotiated "h2"). Header compression uses the local
// RFC 7541 HPACK implementation (http2_hpack.hpp). The design is strictly
// caller-driven: no background thread, no executor, no stream multiplexing.
//
// Boundaries: one request at a time (serialised on the connection); no server
// push, no PRIORITY tree, no h2c upgrade from HTTP/1.1, no dynamic peer table
// size changes beyond those signalled in SETTINGS, no trailers surfaced
// separately (trailing HEADERS are appended to the response header list).
// Flow control is honoured in both directions for DATA frames.

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "foundation/core/result.hpp"
#include "platform/http2_hpack.hpp"
#include "platform/socket.hpp"

namespace apparch::platform {

// RFC 7540 frame types.
enum class Http2FrameType : std::uint8_t {
  kData = 0x0,
  kHeaders = 0x1,
  kPriority = 0x2,
  kRstStream = 0x3,
  kSettings = 0x4,
  kPushPromise = 0x5,
  kPing = 0x6,
  kGoAway = 0x7,
  kWindowUpdate = 0x8,
  kContinuation = 0x9,
};

// Frame flags (type-specific).
constexpr std::uint8_t kHttp2FlagEndStream = 0x01;
constexpr std::uint8_t kHttp2FlagAck = 0x01;
constexpr std::uint8_t kHttp2FlagEndHeaders = 0x04;
constexpr std::uint8_t kHttp2FlagPadded = 0x08;
constexpr std::uint8_t kHttp2FlagPriority = 0x20;

// Settings identifiers (RFC 7540 section 6.5.2).
constexpr std::uint16_t kHttp2SettingHeaderTableSize = 0x1;
constexpr std::uint16_t kHttp2SettingEnablePush = 0x2;
constexpr std::uint16_t kHttp2SettingMaxConcurrentStreams = 0x3;
constexpr std::uint16_t kHttp2SettingInitialWindowSize = 0x4;
constexpr std::uint16_t kHttp2SettingMaxFrameSize = 0x5;
constexpr std::uint16_t kHttp2SettingMaxHeaderListSize = 0x6;

constexpr std::uint32_t kHttp2DefaultMaxFrameSize = 16384;
constexpr std::uint32_t kHttp2InitialWindowSize = 65535;
constexpr std::size_t kHttp2ClientPrefaceSize = 24;
extern const char kHttp2ClientPreface[];

struct Http2Frame {
  std::uint32_t length = 0;
  std::uint8_t type = 0;
  std::uint8_t flags = 0;
  std::uint32_t stream_id = 0;  // reserved bit already masked off
  std::string payload;
};

// Encodes one 9-byte frame header + payload. Length and stream_id are
// validated (max_frame_size defaults to 16 KiB but may be raised by SETTINGS).
foundation::Result<std::string> http2_encode_frame(
    std::uint8_t type, std::uint8_t flags, std::uint32_t stream_id,
    std::string_view payload,
    std::uint32_t max_frame_size = 0x7FFFFFU);

// Reads one complete frame, blocking up to `timeout_ms` (<0 waits forever).
// Rejects a frame whose length exceeds `max_frame_size` or whose stream_id has
// the reserved high bit set.
foundation::Result<Http2Frame> http2_read_frame(ByteChannel& channel,
                                                int timeout_ms,
                                                std::uint32_t max_frame_size =
                                                    kHttp2DefaultMaxFrameSize);

// Encodes/decodes a SETTINGS payload as (id, value) pairs.
std::string http2_encode_settings(
    const std::vector<std::pair<std::uint16_t, std::uint32_t>>& settings);
foundation::Result<std::vector<std::pair<std::uint16_t, std::uint32_t>>>
http2_decode_settings(std::string_view payload);

struct Http2Request {
  std::string method = "GET";
  std::string scheme = "https";
  std::string authority;  // :authority (empty omits the pseudo-header)
  std::string path = "/";
  std::vector<HpackHeader> headers;
  std::string body;
};

struct Http2Response {
  int status = 0;
  std::vector<HpackHeader> headers;
  std::string body;
};

struct Http2Options {
  // Advertised SETTINGS values. max_frame_size is the largest frame we accept.
  std::uint32_t header_table_size = 4096;
  std::uint32_t initial_window_size = kHttp2InitialWindowSize;
  std::uint32_t max_frame_size = kHttp2DefaultMaxFrameSize;
  std::uint32_t max_concurrent_streams = 1;
  // Response body cap; a larger body is an error instead of an allocation.
  std::size_t max_body_bytes = 16U * 1024U * 1024U;
  int timeout_ms = 10000;
};

// A caller-driven HTTP/2 client session. `create()` sends the client preface
// and initial SETTINGS, then waits for the peer's SETTINGS and acknowledges it.
// Each `request()` runs one request/response exchange on stream 1, 3, 5, ...
// The session is not thread-safe.
class Http2Session final {
 public:
  Http2Session();
  ~Http2Session();

  Http2Session(const Http2Session&) = delete;
  Http2Session& operator=(const Http2Session&) = delete;
  Http2Session(Http2Session&&) noexcept;
  Http2Session& operator=(Http2Session&&) noexcept;

  static foundation::Result<Http2Session> create(
      std::unique_ptr<ByteChannel> transport, Http2Options options = {});

  foundation::Result<Http2Response> request(const Http2Request& request);

  // Sends a GOAWAY frame and closes the transport. Destruction closes it too.
  void close();

  const Http2Options& options() const noexcept;
  std::uint32_t peer_max_frame_size() const noexcept;
  std::uint32_t peer_initial_window_size() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace apparch::platform
