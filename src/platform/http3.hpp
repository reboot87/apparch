#pragma once

// Minimal RFC 9114 HTTP/3 framing and caller-driven request/response session.
//
// Built on the RFC 9000 QUIC framing (quic.hpp) and the RFC 9204 QPACK codec
// (qpack.hpp). Frames are encoded with QUIC variable-length integers; field
// sections are QPACK-encoded. Traffic keys are supplied explicitly through
// QuicConnectionOptions (no TLS 1.3 / QUIC handshake integration here).
// When Http3SessionOptions::qpack_max_table_capacity is non-zero, dedicated
// QPACK encoder/decoder unidirectional streams carry dynamic-table instructions
// and field sections use dynamic references with blocked decoding, Section
// Acknowledgment emission and Known Received Count tracking on the decoder
// stream.
//
// Boundaries: no server push, no CONNECT / extended CONNECT, no Alt-Svc, no
// automatic GOAWAY or idle timeout, no congestion control or loss recovery
// beyond QuicConnection.

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "foundation/core/result.hpp"
#include "platform/http2_hpack.hpp"
#include "platform/quic.hpp"

namespace apparch::platform {

// RFC 9114 section 7.2 frame types.
enum class Http3FrameType : std::uint64_t {
  kData = 0x00,
  kHeaders = 0x01,
  kCancelPush = 0x03,
  kSettings = 0x04,
  kPushPromise = 0x05,
  kGoaway = 0x07,
  kMaxPushId = 0x0D,
};

// RFC 9114 section 6.2 unidirectional stream types.
constexpr std::uint64_t kHttp3ControlStreamType = 0x00;
constexpr std::uint64_t kHttp3PushStreamType = 0x01;
// RFC 9204 section 4.2 unidirectional stream types (QPACK).
constexpr std::uint64_t kQpackEncoderStreamType = 0x02;
constexpr std::uint64_t kQpackDecoderStreamType = 0x03;

// RFC 9114 section 7.2.4.1 / RFC 9204 section 5 SETTINGS parameters.
constexpr std::uint64_t kHttp3SettingQpackMaxTableCapacity = 0x01;
constexpr std::uint64_t kHttp3SettingQpackBlockedStreams = 0x02;
constexpr std::uint64_t kHttp3SettingMaxFieldSectionSize = 0x06;

// RFC 9114 section 8.1 error codes.
constexpr std::uint64_t kHttp3NoError = 0x0100;
constexpr std::uint64_t kHttp3GeneralProtocolError = 0x0101;
constexpr std::uint64_t kHttp3InternalError = 0x0102;
constexpr std::uint64_t kHttp3FrameUnexpected = 0x0105;
constexpr std::uint64_t kHttp3FrameError = 0x0106;
constexpr std::uint64_t kHttp3SettingsError = 0x0107;
constexpr std::uint64_t kHttp3IdError = 0x010A;

struct Http3Frame {
  std::uint64_t type = 0;  // Http3FrameType value
  std::string payload;
};

// RFC 9114 section 7.1 frame layout: Type (i), Length (i), Payload (..).
foundation::Result<std::string> http3_encode_frame(const Http3Frame& frame);
foundation::Result<Http3Frame> http3_decode_frame(std::string_view data,
                                                  std::size_t* consumed = nullptr);
// Decodes a sequence of frames from one stream segment; rejects any trailing
// partial frame.
foundation::Result<std::vector<Http3Frame>> http3_decode_frames(
    std::string_view data);

// SETTINGS payload (identifier/value varint pairs).
foundation::Result<std::string> http3_encode_settings(
    const std::vector<std::pair<std::uint64_t, std::uint64_t>>& settings);
foundation::Result<std::vector<std::pair<std::uint64_t, std::uint64_t>>>
http3_decode_settings(std::string_view payload);

// Control stream helpers (stream-type varint prefix + frames).
foundation::Result<std::string> http3_encode_control_stream(
    const std::vector<Http3Frame>& frames);

// Pseudo-header helpers (RFC 9114 section 4.3).
foundation::Result<std::vector<HpackHeader>> http3_encode_request_headers(
    std::string_view method, std::string_view scheme, std::string_view authority,
    std::string_view path, const std::vector<HpackHeader>& fields = {});
foundation::Result<std::vector<HpackHeader>> http3_encode_response_headers(
    int status, const std::vector<HpackHeader>& fields = {});

struct Http3Request {
  std::string method = "GET";
  std::string scheme = "https";
  std::string authority;
  std::string path = "/";
  std::vector<HpackHeader> fields;
  std::string body;
};

struct Http3Response {
  int status = 0;
  std::vector<HpackHeader> fields;
  std::string body;
};

struct Http3SessionOptions {
  std::uint64_t max_field_section_size = 16384U;
  std::uint64_t max_response_body = 1U << 20;
  // 0 keeps the static-table-only codec with no QPACK streams; a positive
  // value enables the dynamic table, advertises SETTINGS_QPACK_MAX_TABLE_
  // CAPACITY, and opens client QPACK encoder (stream 6) and decoder (10).
  std::uint64_t qpack_max_table_capacity = 0U;
};

// Caller-driven HTTP/3 client session over one QuicConnection. Sends a
// request on a client-initiated bidirectional QUIC stream (0, 4, 8, ...)
// using HEADERS + DATA frames; responses are collected by feeding incoming
// QUIC datagrams through receive_packet() and reading completed streams with
// take_response(). A client unidirectional control stream (id 2) with stream
// type 0x00 and SETTINGS is emitted on create(). When dynamic QPACK is enabled,
// client encoder (id 6) and decoder (id 10) streams are emitted too, and
// inbound peer QPACK streams feed the decoder/encoder contexts.
class Http3Session final {
 public:
  Http3Session();
  ~Http3Session();

  Http3Session(const Http3Session&) = delete;
  Http3Session& operator=(const Http3Session&) = delete;
  Http3Session(Http3Session&&) noexcept;
  Http3Session& operator=(Http3Session&&) noexcept;

  static foundation::Result<Http3Session> create(
      QuicConnection connection, Http3SessionOptions options = {});

  // Sends the request HEADERS (+ DATA if body is non-empty) and returns the
  // QUIC datagrams to write. The request stream is finished (FIN) with the
  // last frame.
  foundation::Result<std::vector<std::string>> submit(const Http3Request& request);

  // Feeds one protected QUIC datagram; parses any HTTP/3 frames on inbound
  // unidirectional and bidirectional streams. Returns frames processed.
  foundation::Result<std::size_t> receive_packet(std::string_view packet);

  // Takes a completed response (HEADERS + DATA) for `stream_id`, if any.
  foundation::Result<std::optional<Http3Response>> take_response(
      std::uint64_t stream_id);

  // Takes the peer's SETTINGS parameters once received on its control stream.
  foundation::Result<std::optional<
      std::vector<std::pair<std::uint64_t, std::uint64_t>>>>
  take_peer_settings();

  // Serializes the client control stream (type 0x00 + SETTINGS).
  static foundation::Result<std::string> client_control_stream(
      const Http3SessionOptions& options = {});

  // Returns the QUIC datagrams needed to drive the underlying connection:
  // ACKs for received packets, then control frames, then RTO retransmissions.
  foundation::Result<std::vector<std::string>> drain(std::int64_t now_ms);

  std::uint64_t next_stream_id() const noexcept;

  // QPACK encoder Known Received Count (0 when dynamic QPACK is disabled).
  std::uint64_t qpack_known_received_count() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace apparch::platform
