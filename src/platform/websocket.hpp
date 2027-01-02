#pragma once

// RFC 6455 WebSocket: frame codec, opening-handshake helpers and a
// caller-driven connection over an existing ByteChannel.
//
// The module is deliberately transport-agnostic: the caller establishes the
// channel (plain TCP or TLS) and performs the HTTP upgrade exchange with the
// helpers below, then hands the channel to WebSocketConnection. Like the rest
// of the platform there is no background thread: reads happen in read(),
// writes in the send/close calls, and control frames (ping -> pong, close)
// are handled while read() pumps the stream.

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "foundation/core/result.hpp"
#include "platform/socket.hpp"

namespace apparch::platform {

// RFC 6455 section 5.2 opcodes.
enum class WsOpcode : std::uint8_t {
  kContinuation = 0x0,
  kText = 0x1,
  kBinary = 0x2,
  kClose = 0x8,
  kPing = 0x9,
  kPong = 0xA,
};

// Close codes used by this module (RFC 6455 section 7.4).
constexpr std::uint16_t kWsNormalClosure = 1000;
constexpr std::uint16_t kWsProtocolError = 1002;
constexpr std::uint16_t kWsInvalidPayloadData = 1007;
constexpr std::uint16_t kWsNoStatusReceived = 1005;

struct WsFrame {
  bool fin = true;
  WsOpcode opcode = WsOpcode::kBinary;
  std::string payload;
  // RSV1 is set by RFC 7692 permessage-deflate on the first frame of a
  // compressed message. Control frames must never set it.
  bool rsv1 = false;
};

// Encodes one frame. `client` masks the payload with a fresh random key per
// RFC 6455 section 5.3; server frames are never masked.
std::string ws_encode_frame(const WsFrame& frame, bool client);

// Decodes one complete frame from the head of `buffer`. Returns the number of
// bytes consumed (0 when the buffer does not yet hold a whole frame -- keep
// feeding bytes). `out.payload` arrives unmasked and `out.rsv1` reports RSV1.
// RSV2/RSV3, RSV1 on control frames, unknown opcodes, un-FINed control frames,
// control payloads over 125 bytes and non-minimal length encodings are kFormat
// per RFC 6455 section 5.2 and RFC 7692 section 6.
foundation::Result<std::size_t> ws_decode_frame(
    std::string_view buffer, WsFrame& out,
    std::size_t max_payload_bytes = 16U * 1024U * 1024U,
    bool allow_rsv1 = false);

// RFC 6455 section 4.2.2: base64(SHA-1(key + GUID)); the fixed GUID makes the
// response proof that the peer really speaks WebSocket.
std::string websocket_accept_key(std::string_view client_key);

// Builds the client's opening GET request (section 4.1). `host` is the Host
// header value (authority, possibly with port); `key` is a client-chosen,
// base64, 16-byte-nonce Sec-WebSocket-Key. Extra header lines are appended
// verbatim (no CRLF is added around them).
std::string websocket_client_request(
    std::string_view host, std::string_view path, std::string_view key,
    const std::vector<std::string>& extra_headers = {});

// Client-side check of the server's 101 response (section 4.1): status must
// be 101, Upgrade/Connection tokens must be present and Sec-WebSocket-Accept
// must match `key`. Headers are (name, value) pairs, matched
// case-insensitively.
foundation::Result<void> websocket_client_validate_response(
    int status, const std::vector<std::pair<std::string, std::string>>& headers,
    std::string_view key);

// Server-side helpers: extracts Sec-WebSocket-Key from request headers
// (case-insensitive; kFormat when missing or empty) and builds the 101
// response that completes the handshake.
foundation::Result<std::string> websocket_server_key(
    const std::vector<std::pair<std::string, std::string>>& headers);
std::string websocket_server_response(std::string_view client_key);

// RFC 7692 permessage-deflate negotiation. Requires APPARCH_COMPRESS_BACKEND=1
// (zlib); when the backend is absent the client makes no offer and the server
// declines any offer.
struct WsPerMessageDeflate {
  bool enabled = false;
  int client_max_window_bits = 15;  // 8..15, compressor window on the client
  int server_max_window_bits = 15;  // 8..15, compressor window on the server
  bool client_no_context_takeover = false;
  bool server_no_context_takeover = false;
};

// Builds the client's Sec-WebSocket-Extensions offer line value. `window_bits`
// (8..15) is advertised as client_max_window_bits; if `no_context_takeover` is
// set, client_no_context_takeover is offered too. Returns "" when compression
// is unavailable in this build.
std::string websocket_permessage_deflate_offer(
    int window_bits = 15, bool no_context_takeover = false);

// Validates the server's Sec-WebSocket-Extensions response against our offer.
// Returns disabled (ok) when the server declined the extension; kFormat on
// illegal or unsolicited parameters (RFC 7692 section 7.1.2.2).
foundation::Result<WsPerMessageDeflate> websocket_accept_permessage_deflate(
    const std::vector<std::pair<std::string, std::string>>& headers,
    int offered_window_bits = 15, bool offered_no_context_takeover = false);

// Server side: parses the client's Sec-WebSocket-Extensions header lines and
// returns the Sec-WebSocket-Extensions response value ("" when declining).
foundation::Result<std::pair<WsPerMessageDeflate, std::string>>
websocket_negotiate_permessage_deflate(
    const std::vector<std::pair<std::string, std::string>>& headers,
    int server_window_bits = 15, bool server_no_context_takeover = false);

// One delivered message: a data frame or a reassembled fragmented message.
struct WsMessage {
  WsOpcode opcode = WsOpcode::kText;
  std::string payload;
};

// Caller-driven WebSocket over an owned ByteChannel. The channel must already
// carry completed frames, i.e. the opening handshake must be done before
// adopt(); the handshake helpers above perform it.
class WebSocketConnection final {
 public:
  // Takes ownership of `channel`. `client` masks outgoing frames; servers do
  // not (RFC 6455 section 5.1). `max_message_bytes` bounds reassembled
  // messages; a peer that exceeds it fails the connection with
  // kWsInvalidPayloadData. `deflate` is the negotiated RFC 7692
  // permessage-deflate configuration; when enabled but the zlib backend is
  // absent, adopt returns kNotConfigured.
  static foundation::Result<WebSocketConnection> adopt(
      std::unique_ptr<ByteChannel> channel, bool client,
      std::size_t max_message_bytes = 8U * 1024U * 1024U,
      WsPerMessageDeflate deflate = {});

  WebSocketConnection(WebSocketConnection&&) noexcept;
  WebSocketConnection& operator=(WebSocketConnection&&) noexcept;
  ~WebSocketConnection();

  WebSocketConnection(const WebSocketConnection&) = delete;
  WebSocketConnection& operator=(const WebSocketConnection&) = delete;

  foundation::Result<void> send_text(std::string_view text);
  foundation::Result<void> send_binary(std::string_view bytes);
  // Sends one fragment of a fragmented message (section 5.4): start with
  // kText/kBinary and fin=false, continue with kContinuation, finish with
  // fin=true. The caller owns the sequence; interleaving other sends inside
  // an open fragment chain is a protocol violation on the wire.
  foundation::Result<void> send_fragment(WsOpcode opcode,
                                         std::string_view data, bool fin);
  foundation::Result<void> send_ping(std::string_view data = {});
  foundation::Result<void> send_pong(std::string_view data = {});

  // Starts the closing handshake with a close frame. The transport stays
  // open so the peer's close frame can arrive; destroying the connection
  // closes the channel. Sending twice is a no-op.
  foundation::Result<void> close(std::uint16_t code = kWsNormalClosure,
                                 std::string_view reason = {});

  // Reads the next message, reassembling fragmented data frames and
  // transparently answering pings with pongs. The peer's pong frames are
  // delivered as messages (opcode kPong) so keep-alive bookkeeping can check
  // the echoed payload. Returns nullopt once the connection is closed (peer
  // close frame, our close answered by the peer, or a transport failure);
  // inspect close_code()/close_reason(). `timeout_ms` bounds the wait for
  // each transport read; <0 waits forever.
  foundation::Result<std::optional<WsMessage>> read(int timeout_ms = 30000);

  bool closed() const noexcept;
  std::uint16_t close_code() const noexcept;
  const std::string& close_reason() const noexcept;

 private:
  WebSocketConnection();
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace apparch::platform
