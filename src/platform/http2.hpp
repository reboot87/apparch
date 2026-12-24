#pragma once

// Minimal RFC 7540 HTTP/2 framing and caller-driven client/server sessions.
//
// A session sits on any ByteChannel (plain TCP for h2c prior knowledge or
// h2c upgrade, or a TlsChannel whose ALPN negotiated "h2"). Header compression
// uses the local RFC 7541 HPACK implementation (http2_hpack.hpp). The design is
// strictly caller-driven: no background thread, no executor.
//
// Client side: `request()` runs one serialised exchange for compatibility,
// while `submit()` / `poll()` / `response()` support interleaved concurrent
// streams, server push (PUSH_PROMISE) and separate response trailers.
// Server side: `Http2ServerSession::accept()` reads the client preface and
// SETTINGS, `read_request()` returns one completed request stream (including
// trailers), and `send_response()` writes a response with optional trailers.
//
// Boundaries: no dynamic peer table size changes beyond SETTINGS, no automatic
// TLS/ALPN management, no background flow-control or keep-alive timer, and no
// automatic retry of pushed streams. Flow control is honoured in both
// directions for DATA frames.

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
constexpr std::size_t kHttp2PriorityFieldSize = 5;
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

// RFC 7540 section 6.3 PRIORITY / 5.3 priority tree. `weight` is 1..256
// (the wire value is weight-1); `stream_dependency` is 0 for the root.
struct Http2Priority {
  bool exclusive = false;
  std::uint32_t stream_dependency = 0;
  std::uint32_t weight = 16;
};

std::string http2_encode_priority(const Http2Priority& priority);
foundation::Result<Http2Priority> http2_decode_priority(
    std::string_view payload);

// RFC 7540 section 5.3: caller-side priority tree. There is no scheduler here;
// `ordered_streams()` exposes a deterministic send order derived from ancestor
// weights so a multiplexing caller can interleave frames accordingly.
class Http2PriorityTree final {
 public:
  Http2PriorityTree();
  ~Http2PriorityTree();
  Http2PriorityTree(const Http2PriorityTree&) = delete;
  Http2PriorityTree& operator=(const Http2PriorityTree&) = delete;
  Http2PriorityTree(Http2PriorityTree&&) noexcept;
  Http2PriorityTree& operator=(Http2PriorityTree&&) noexcept;

  // Inserts or reprioritises `stream_id` (RFC 7540 5.3.3). Rejects stream 0,
  // self-dependency, out-of-range weights and dependency cycles.
  foundation::Result<void> set(std::uint32_t stream_id,
                               const Http2Priority& priority);
  // Removes a stream and redistributes its children to its parent (5.3.4).
  foundation::Result<void> remove(std::uint32_t stream_id);
  bool contains(std::uint32_t stream_id) const noexcept;
  std::size_t size() const noexcept;
  // Mean of the weights on the path from root to `stream_id` (5.3.2).
  double effective_weight(std::uint32_t stream_id) const;
  // Descending effective weight, then ascending stream id.
  std::vector<std::uint32_t> ordered_streams() const;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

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
  std::vector<HpackHeader> trailers;
};

// A server-pushed response (RFC 7540 section 8.2).
struct Http2PushedResponse {
  std::uint32_t stream_id = 0;
  std::uint32_t associated_stream_id = 0;
  std::vector<HpackHeader> headers;
  std::string body;
  std::vector<HpackHeader> trailers;
};

struct Http2Options {
  // Advertised SETTINGS values. max_frame_size is the largest frame we accept.
  std::uint32_t header_table_size = 4096;
  std::uint32_t initial_window_size = kHttp2InitialWindowSize;
  std::uint32_t max_frame_size = kHttp2DefaultMaxFrameSize;
  std::uint32_t max_concurrent_streams = 1;
  // Whether the peer is allowed to push (SETTINGS_ENABLE_PUSH).
  bool enable_push = false;
  // Response body cap per stream; a larger body is an error, not an allocation.
  std::size_t max_body_bytes = 16U * 1024U * 1024U;
  int timeout_ms = 10000;
};

// A caller-driven HTTP/2 client session. `create()` sends the client preface
// and initial SETTINGS, then waits for the peer's SETTINGS and acknowledges it.
//
// `request()` runs one serialised exchange on stream 1, 3, 5, ... while
// `submit()` queues a stream and returns immediately, `poll()` processes one
// incoming frame (distributing it to the matching stream or pushed stream),
// and `response()` collects a completed response. This lets a single thread
// interleave several in-flight requests on one connection.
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

  // Submits a request without waiting for its response; returns its stream id.
  foundation::Result<std::uint32_t> submit(const Http2Request& request);
  // Processes one incoming frame (handling connection control frames and
  // dispatching stream data). Returns the number of frames consumed.
  foundation::Result<std::size_t> poll(int timeout_ms = -1);
  // Returns the response for a completed submitted stream. Returns
  // kInvalidState while the stream is still in flight.
  foundation::Result<Http2Response> response(std::uint32_t stream_id);
  // Drains and returns server-pushed responses accumulated by poll().
  std::vector<Http2PushedResponse> take_pushed();
  // Sends a PRIORITY frame (RFC 7540 section 6.3) for `stream_id`.
  foundation::Result<void> send_priority(std::uint32_t stream_id,
                                         const Http2Priority& priority);
  // Updates SETTINGS_ENABLE_PUSH on the connection (ACKs peer SETTINGS).
  foundation::Result<void> set_enable_push(bool enabled);

  // Sends a GOAWAY frame and closes the transport. Destruction closes it too.
  void close();

  const Http2Options& options() const noexcept;
  std::uint32_t peer_max_frame_size() const noexcept;
  std::uint32_t peer_initial_window_size() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

// RFC 7540 section 3.2 h2c upgrade from HTTP/1.1. `http2_upgrade_headers()`
// produces the HTTP/1.1 header lines (Connection, Upgrade, HTTP2-Settings)
// carrying the base64url-encoded SETTINGS payload. `http2_upgrade()` sends the
// HTTP/1.1 upgrade request, verifies a 101 response, then sends the HTTP/2
// client preface and SETTINGS and completes the SETTINGS handshake. Any bytes
// already buffered after the 101 response head are preserved for the HTTP/2
// handshake. `response_head` optionally receives the raw 101 response head.
foundation::Result<std::string> http2_upgrade_headers(
    const std::vector<std::pair<std::uint16_t, std::uint32_t>>& settings);
foundation::Result<Http2Session> http2_upgrade(
    std::unique_ptr<ByteChannel> transport, const Http2Request& request,
    std::string* response_head = nullptr, Http2Options options = {});

struct Http2ServerOptions {
  std::uint32_t header_table_size = 4096;
  std::uint32_t initial_window_size = kHttp2InitialWindowSize;
  std::uint32_t max_frame_size = kHttp2DefaultMaxFrameSize;
  std::uint32_t max_concurrent_streams = 100;
  std::uint32_t enable_push = 0;
  std::size_t max_body_bytes = 16U * 1024U * 1024U;
  int timeout_ms = 10000;
};

struct Http2ServerRequest {
  std::uint32_t stream_id = 0;
  std::vector<HpackHeader> headers;
  std::string body;
  std::vector<HpackHeader> trailers;
};

// A caller-driven HTTP/2 server session over one accepted connection.
// `accept()` validates the client preface and completes the SETTINGS
// handshake; `read_request()` returns one completed request (END_STREAM);
// `send_response()` writes HEADERS + DATA + optional trailing HEADERS while
// honouring flow control. The session is not thread-safe.
class Http2ServerSession final {
 public:
  Http2ServerSession();
  ~Http2ServerSession();

  Http2ServerSession(const Http2ServerSession&) = delete;
  Http2ServerSession& operator=(const Http2ServerSession&) = delete;
  Http2ServerSession(Http2ServerSession&&) noexcept;
  Http2ServerSession& operator=(Http2ServerSession&&) noexcept;

  static foundation::Result<Http2ServerSession> accept(
      std::unique_ptr<ByteChannel> transport, Http2ServerOptions options = {});

  foundation::Result<Http2ServerRequest> read_request();
  foundation::Result<void> send_response(
      std::uint32_t stream_id, int status,
      const std::vector<HpackHeader>& headers, std::string_view body,
      const std::vector<HpackHeader>& trailers = {});
  // Reads and handles inbound control frames (WINDOW_UPDATE, SETTINGS ACK,
  // PING ACK) until `timeout_ms` of silence or EOF. Useful before close() so
  // trailing flow-control credits are consumed instead of triggering a TCP RST.
  foundation::Result<void> drain(int timeout_ms = 200);
  void close();

  std::uint32_t peer_max_frame_size() const noexcept;
  std::uint32_t peer_initial_window_size() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace apparch::platform
