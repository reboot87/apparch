#pragma once

// RFC 9114 HTTP/3 framing and caller-driven client/server sessions.
//
// Built on the RFC 9000 QUIC framing (quic.hpp) and the RFC 9204 QPACK codec
// (qpack.hpp). Frames are encoded with QUIC variable-length integers; field
// sections are QPACK-encoded. Sessions run either over an explicit-key
// QuicConnection or over any external stream transport via
// Http3StreamTransport (see http3_tls.hpp for TLS 1.3 over QUIC).
// When Http3SessionOptions::qpack_max_table_capacity is non-zero, dedicated
// QPACK encoder/decoder unidirectional streams carry dynamic-table instructions
// and field sections use dynamic references with blocked decoding, Section
// Acknowledgment emission and Known Received Count tracking on the decoder
// stream.
//
// CONNECT (RFC 9114 section 4.4) and Extended CONNECT (RFC 9220) are supported
// through bidirectional DATA tunneling on the request stream once SETTINGS_
// ENABLE_CONNECT_PROTOCOL (0x08) has been negotiated for :protocol requests.
//
// Server push (RFC 9114 sections 4.6, 6.2.2, 7.2.3, 7.2.5, 7.2.7) is supported
// via client MAX_PUSH_ID, server PUSH_PROMISE on request streams, server-
// initiated push streams (type 0x01) and CANCEL_PUSH from either endpoint,
// including QPACK dynamic-table encoding of promised request and pushed
// response field sections.
//
// Graceful shutdown (RFC 9114 sections 5.2 and 7.2.6) is driven by an
// explicit GOAWAY state machine: initiate_shutdown() advertises the last
// accepted request stream ID, lets in-flight requests finish, and drain()
// emits CONNECTION_CLOSE once drained or after the grace period.
//
// Boundaries: no Alt-Svc, no congestion control or loss recovery beyond
// QuicConnection.

#include <cstddef>
#include <cstdint>
#include <functional>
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

// RFC 9297 section 2.1.1: SETTINGS_H3_DATAGRAM (0x33), value 0 or 1.
constexpr std::uint64_t kHttp3SettingH3Datagram = 0x33;
// RFC 9297 section 5.2: H3_DATAGRAM_ERROR, used for malformed HTTP Datagrams
// and datagrams associated with requests that do not support them.
constexpr std::uint64_t kHttp3DatagramError = 0x33;
// RFC 9297 section 2.1: Quarter Stream ID = client bidi stream ID / 4 <= 2^60-1.
constexpr std::uint64_t kHttp3MaxQuarterStreamId = (1ULL << 60) - 1ULL;

// RFC 9114 section 7.2 frame types.
enum class Http3FrameType : std::uint64_t {
  kData = 0x00,
  kHeaders = 0x01,
  kCancelPush = 0x03,
  kSettings = 0x04,
  kPushPromise = 0x05,
  kGoaway = 0x07,
  kMaxPushId = 0x0D,
  // RFC 9218 section 4.1: PRIORITY_UPDATE (request / push variants).
  kPriorityUpdateRequest = 0xF0700,
  kPriorityUpdatePush = 0xF0701,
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
// RFC 9220 section 3: server advertises 1 to permit Extended CONNECT.
constexpr std::uint64_t kHttp3SettingEnableConnectProtocol = 0x08;

// RFC 9114 section 8.1 error codes.
constexpr std::uint64_t kHttp3NoError = 0x0100;
constexpr std::uint64_t kHttp3GeneralProtocolError = 0x0101;
constexpr std::uint64_t kHttp3InternalError = 0x0102;
constexpr std::uint64_t kHttp3StreamCreationError = 0x0103;
constexpr std::uint64_t kHttp3ClosedCriticalStream = 0x0104;
constexpr std::uint64_t kHttp3FrameUnexpected = 0x0105;
constexpr std::uint64_t kHttp3FrameError = 0x0106;
constexpr std::uint64_t kHttp3ExcessiveLoad = 0x0107;
constexpr std::uint64_t kHttp3IdError = 0x0108;
constexpr std::uint64_t kHttp3SettingsError = 0x0109;
constexpr std::uint64_t kHttp3MissingSettings = 0x010A;
constexpr std::uint64_t kHttp3RequestRejected = 0x010B;
constexpr std::uint64_t kHttp3RequestCancelled = 0x010C;

struct Http3Frame {
  std::uint64_t type = 0;  // Http3FrameType value
  std::string payload;
};

// RFC 9297 section 2.1: HTTP Datagram carried in the Datagram Data field of a
// QUIC DATAGRAM frame: Quarter Stream ID (i) + HTTP Datagram Payload (..).
struct Http3Datagram {
  std::uint64_t quarter_stream_id = 0U;
  std::string payload;
};

// Encoding/decoding of the HTTP/3 Datagram payload (QUIC DATAGRAM frame data).
// Rejects Quarter Stream IDs above 2^60-1 and payloads too short to hold the
// varint; RFC 9297 requires H3_DATAGRAM_ERROR on either condition.
foundation::Result<std::string> http3_encode_datagram(
    const Http3Datagram& datagram);
foundation::Result<Http3Datagram> http3_decode_datagram(
    std::string_view data, std::size_t* consumed = nullptr);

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

// GOAWAY frame helpers (section 7.2.6: single varint identifier, stream ID for
// servers or push ID for clients).
foundation::Result<Http3Frame> http3_encode_goaway(std::uint64_t id);
foundation::Result<std::uint64_t> http3_decode_goaway(std::string_view payload);

// Server push frame helpers (RFC 9114 sections 7.2.3, 7.2.5, 7.2.7, 6.2.2).
foundation::Result<Http3Frame> http3_encode_push_promise(
    std::uint64_t push_id, std::string_view encoded_field_section);
foundation::Result<std::pair<std::uint64_t, std::string_view>>
http3_decode_push_promise(std::string_view payload);
foundation::Result<Http3Frame> http3_encode_cancel_push(std::uint64_t push_id);
foundation::Result<std::uint64_t> http3_decode_cancel_push(
    std::string_view payload);
foundation::Result<Http3Frame> http3_encode_max_push_id(
    std::uint64_t max_push_id);
foundation::Result<std::uint64_t> http3_decode_max_push_id(
    std::string_view payload);
// Push stream: stream type 0x01, push ID varint, then HTTP/3 frames.
foundation::Result<std::string> http3_encode_push_stream(
    std::uint64_t push_id, const std::vector<Http3Frame>& frames);

// Pseudo-header helpers (RFC 9114 section 4.3, section 4.4, RFC 9220).
// For CONNECT, scheme and path must be empty, authority non-empty, and an
// optional non-empty `protocol` emits `:protocol` for Extended CONNECT.
foundation::Result<std::vector<HpackHeader>> http3_encode_request_headers(
    std::string_view method, std::string_view scheme, std::string_view authority,
    std::string_view path, const std::vector<HpackHeader>& fields = {},
    std::string_view protocol = {});
foundation::Result<std::vector<HpackHeader>> http3_encode_connect_headers(
    std::string_view authority, std::string_view protocol = {},
    const std::vector<HpackHeader>& fields = {});
foundation::Result<std::vector<HpackHeader>> http3_encode_response_headers(
    int status, const std::vector<HpackHeader>& fields = {});

// RFC 9218 section 4: Extensible Prioritization Scheme for HTTP.
// `urgency` is 0..7 (lower is higher, default 3); `incremental` indicates the
// response can be processed incrementally as chunks arrive (default false).
struct Http3Priority {
  std::uint8_t urgency = 3U;
  bool incremental = false;
};
// Parses a Structured Fields Dictionary Priority field value / PRIORITY_UPDATE
// Priority Field Value. Unknown parameters and out-of-range or wrongly typed
// values are ignored (RFC 9218 section 4.1); malformed dictionary syntax
// returns kFormat.
foundation::Result<Http3Priority> http3_decode_priority_field(
    std::string_view field_value);
foundation::Result<std::string> http3_encode_priority_field(
    const Http3Priority& priority);
// RFC 9218 section 4.1: PRIORITY_UPDATE frame payload is
// Prioritized Element ID (i) + Priority Field Value (..).
foundation::Result<Http3Frame> http3_encode_priority_update(
    std::uint64_t frame_type, std::uint64_t element_id,
    std::string_view priority_field_value);
foundation::Result<std::pair<std::uint64_t, std::string_view>>
http3_decode_priority_update(std::uint64_t frame_type,
                             std::string_view payload);

struct Http3Request {
  std::string method = "GET";
  std::string scheme = "https";
  std::string authority;
  std::string path = "/";
  // RFC 9220 `:protocol` value; only valid with method == "CONNECT".
  std::string protocol;
  std::vector<HpackHeader> fields;
  std::string body;
};

struct Http3Response {
  int status = 0;
  std::vector<HpackHeader> fields;
  std::string body;
};

// A fulfilled server push (RFC 9114 section 4.6): the promised request fields
// from PUSH_PROMISE plus the final response from the matching push stream.
struct Http3PushResponse {
  std::uint64_t push_id = 0U;
  Http3Request request;
  Http3Response response;
  std::vector<std::uint64_t> associated_request_streams;
};

struct Http3SessionOptions {
  std::uint64_t max_field_section_size = 16384U;
  std::uint64_t max_response_body = 1U << 20;
  // 0 keeps the static-table-only codec with no QPACK streams; a positive
  // value enables the dynamic table, advertises SETTINGS_QPACK_MAX_TABLE_
  // CAPACITY, and opens client QPACK encoder (stream 6) and decoder (10).
  std::uint64_t qpack_max_table_capacity = 0U;
  // Advertised SETTINGS_QPACK_BLOCKED_STREAMS and the maximum number of
  // inbound field sections this session allows to block at once (default 16;
  // 0 forbids blocking altogether).
  std::uint64_t qpack_blocked_streams = 16U;
  // Server-side request body cap (bytes).
  std::uint64_t max_request_body = 1U << 20;
  // Server advertises SETTINGS_ENABLE_CONNECT_PROTOCOL (0x08 = 1) and accepts
  // Extended CONNECT requests carrying `:protocol` (RFC 9220).
  bool enable_connect_protocol = false;
  // RFC 9297 section 2.1.1: advertise SETTINGS_H3_DATAGRAM (0x33 = 1) on the
  // control stream and permit sending/receiving HTTP/3 Datagrams once the peer
  // has also advertised 1. When false, no QUIC DATAGRAM frames are emitted.
  bool enable_datagram = false;
  // Client: when set, sends MAX_PUSH_ID(value) on its control stream, allowing
  // the server to promise push IDs <= value (RFC 9114 section 7.2.7).
  // nullopt leaves push disabled (no MAX_PUSH_ID frame is sent).
  std::optional<std::uint64_t> max_push_id;
  // Client: when > 0, receiving a peer GOAWAY starts a graceful drain;
  // drain(now_ms) emits CONNECTION_CLOSE once in-flight requests finish or
  // after this many milliseconds. 0 leaves closing to the caller.
  std::int64_t shutdown_grace_ms = 0;
};

// RFC 9114 section 5.2 graceful shutdown state machine phases.
enum class Http3ShutdownPhase : int {
  kActive = 0,
  kDraining = 1,  // GOAWAY sent/received; in-flight exchanges may finish
  kClosed = 2,    // CONNECTION_CLOSE emitted by the graceful drain
};

// External stream transport adapter (RFC 9114 section 3: HTTP/3 runs over
// reliable ordered QUIC streams). Supplying this to create_with_transport()
// runs the HTTP/3 + QPACK state machine over an external stream transport
// (e.g. QuicTlsSession 1-RTT streams) instead of owning a QuicConnection.
// Packet protection, ACKs and retransmission belong to that transport.
struct Http3StreamTransport {
  // Writes stream bytes / FIN. Must deliver in stream order.
  std::function<foundation::Result<void>(std::uint64_t stream_id,
                                         std::string_view data, bool fin)>
      write_stream;
  // Reads and consumes newly arrived contiguous bytes on a stream. `fin` is
  // set once FIN has been observed. Missing stream -> kNotFound error.
  std::function<foundation::Result<QuicStreamData>(std::uint64_t stream_id)>
      read_stream;
  // Stream IDs with unread contiguous data.
  std::function<std::vector<std::uint64_t>()> inbound_streams;
  // RFC 9297 HTTP Datagrams over QUIC DATAGRAM frames (optional).
  // `write_datagram` receives the HTTP/3 Datagram payload (Quarter Stream ID +
  // application data) and returns the protected datagrams to write, or an empty
  // list when the transport queues them itself.
  std::function<foundation::Result<std::vector<std::string>>(std::string_view)>
      write_datagram;
  // Reads and consumes newly arrived QUIC DATAGRAM frame payloads.
  std::function<std::vector<std::string>()> take_datagrams;
  // Optional: transport-level closed state (default false when null).
  std::function<bool()> is_closed;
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

  // Creates a client session over an external stream transport. Control and
  // QPACK streams are written immediately through `transport.write_stream`;
  // submit()/submit_response()/goaway() write streams directly and return an
  // empty datagram list. Feed inbound data by calling poll_streams() after the
  // external transport has received packets.
  static foundation::Result<Http3Session> create_with_transport(
      Http3StreamTransport transport, Http3SessionOptions options = {});
  // Polls inbound_streams/read_stream and feeds the HTTP/3 + QPACK state
  // machine. Returns the number of streams consumed. In external transport
  // mode receive_packet() delegates to poll_streams() and ignores packet bytes.
  foundation::Result<std::size_t> poll_streams();

  // Sends the request HEADERS (+ DATA if body is non-empty) and returns the
  // QUIC datagrams to write. The request stream is finished (FIN) with the
  // last frame.
  foundation::Result<std::vector<std::string>> submit(const Http3Request& request);

  // RFC 9114 section 4.4 / RFC 9220: opens a CONNECT (or Extended CONNECT when
  // `protocol` is non-empty) tunnel on the next client bidirectional stream,
  // sending HEADERS without FIN. Requires peer SETTINGS_ENABLE_CONNECT_PROTOCOL
  // when `protocol` is non-empty. Returns the stream ID.
  foundation::Result<std::uint64_t> submit_connect(
      std::string_view authority, std::string_view protocol = {},
      const std::vector<HpackHeader>& fields = {});

  // Takes the 2xx CONNECT response headers (or a non-2xx response with FIN).
  // Once established, inbound DATA frames belong to the tunnel and are read
  // with take_connect_data() rather than appearing in Http3Response::body.
  foundation::Result<std::optional<Http3Response>> take_connect_response(
      std::uint64_t stream_id);

  // Writes tunnel DATA frames on an established CONNECT stream. `fin = true`
  // half-closes the sending direction (RFC 9114 section 4.4).
  foundation::Result<std::vector<std::string>> send_connect_data(
      std::uint64_t stream_id, std::string_view data, bool fin = false);
  // Takes buffered inbound tunnel DATA frames.
  std::string take_connect_data(std::uint64_t stream_id);
  // Half-closes the sending direction with a FIN and no DATA frame.
  foundation::Result<std::vector<std::string>> finish_connect(
      std::uint64_t stream_id);
  // True once a FIN has been observed from the peer on this stream.
  bool connect_closed(std::uint64_t stream_id) const noexcept;

  // RFC 9114 section 7.2.7: raises the maximum push ID advertised to the
  // server (never decreases) and returns the control-stream datagrams.
  foundation::Result<std::vector<std::string>> increase_max_push_id(
      std::uint64_t max_push_id);
  // RFC 9114 section 7.2.3: asks the server to cancel a promised push and
  // drops any buffered push state for `push_id`.
  foundation::Result<std::vector<std::string>> cancel_push(
      std::uint64_t push_id);
  // Takes a fulfilled push once both PUSH_PROMISE and the final push stream
  // have been received; returns nullopt otherwise.
  foundation::Result<std::optional<Http3PushResponse>> take_push_response(
      std::uint64_t push_id);
  std::vector<std::uint64_t> pending_push_ids() const noexcept;
  std::vector<std::uint64_t> promised_push_ids() const noexcept;

  // RFC 9297 HTTP Datagrams (requires SETTINGS_H3_DATAGRAM=1 from both peers).
  // `stream_id` is the client-initiated bidirectional request stream ID;
  // encoded as Quarter Stream ID = stream_id / 4 in the QUIC DATAGRAM frame.
  bool datagram_enabled() const noexcept;
  foundation::Result<std::vector<std::string>> send_datagram(
      std::uint64_t stream_id, std::string_view payload);
  // Decodes and buffers inbound HTTP/3 Datagrams; returns the number accepted.
  // Owned-QUIC receive_packet() drains QUIC DATAGRAM frames automatically.
  foundation::Result<std::size_t> receive_datagram(std::string_view data);
  foundation::Result<std::vector<Http3Datagram>> take_datagrams();

  // RFC 9218: sends PRIORITY_UPDATE (0xF0700 for request streams, 0xF0701 for
  // promised push streams) on the client control stream. Leading `?` is not
  // part of the priority field value; e.g. "u=0, i" or "u=5, i=?0".
  foundation::Result<std::vector<std::string>> set_priority(
      std::uint64_t stream_id, std::string_view priority_field_value);
  foundation::Result<std::vector<std::string>> set_push_priority(
      std::uint64_t push_id, std::string_view priority_field_value);
  Http3Priority priority_for_stream(std::uint64_t stream_id) const noexcept;
  Http3Priority priority_for_push(std::uint64_t push_id) const noexcept;

  // Feeds one protected QUIC datagram; parses any HTTP/3 frames on inbound
  // unidirectional and bidirectional streams. Returns frames processed.
  foundation::Result<std::size_t> receive_packet(std::string_view packet,
                                                std::int64_t now_ms = -1);

  // Takes a completed response (HEADERS + DATA) for `stream_id`, if any.
  // Sets the next client bidirectional stream ID (multiple of 4). Used when
  // resetting HTTP/3 state after rejected 0-RTT to avoid reusing early stream
  // IDs on the 1-RTT connection (RFC 9001 section 4.6.2).
  void set_next_bidi_stream_id(std::uint64_t stream_id) noexcept;

  foundation::Result<std::optional<Http3Response>> take_response(
      std::uint64_t stream_id);

  // Cancels `stream_id`: drops its response state and emits a QPACK Stream
  // Cancellation instruction on the decoder stream when dynamic QPACK is
  // active (RFC 9204 section 4.4.2).
  foundation::Result<std::vector<std::string>> cancel_stream(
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

  // Initiates application CONNECTION_CLOSE carrying the HTTP/3 error code and
  // returns the protected datagram(s) to write.
  foundation::Result<std::vector<std::string>> close(
      std::uint64_t error_code = kHttp3NoError, std::string_view reason = {});
  std::optional<std::uint64_t> peer_goaway() const noexcept;
  // Submitted streams whose ID is >= the peer's GOAWAY ID and therefore will
  // not be processed; callers should retry them on a new connection.
  std::vector<std::uint64_t> retryable_streams() const noexcept;
  Http3ShutdownPhase shutdown_phase() const noexcept;
  bool shutdown_complete() const noexcept;  // external transport close signal
  bool shutdown_timed_out() const noexcept;
  std::uint64_t shutdown_close_error_code() const noexcept;
  bool connection_closed() const noexcept;
  bool idle_timed_out() const noexcept;  // triggered during drain(now_ms)
  std::uint64_t close_error_code() const noexcept;
  std::string close_reason() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

// Caller-driven HTTP/3 server session over one server-side QuicConnection.
// Opens server control stream (id 3, type 0x00, SETTINGS, never FINned on open)
// and, when dynamic QPACK is enabled, server QPACK encoder stream (id 7, type
// 0x02) and decoder stream (id 11, type 0x03). Parses client-initiated
// bidirectional request streams (0, 4, 8, ...) and client unidirectional
// control (2) and QPACK (6 / 10) streams. Completed requests (HEADERS decoded
// and FIN received) are read with take_request(); responses are sent with
// submit_response(). Dynamic QPACK uses the same blocked-section limit,
// retry-on-insert, Insert Count Increment and Section Acknowledgment logic as
// Http3Session.
class Http3ServerSession final {
 public:
  Http3ServerSession();
  ~Http3ServerSession();

  Http3ServerSession(const Http3ServerSession&) = delete;
  Http3ServerSession& operator=(const Http3ServerSession&) = delete;
  Http3ServerSession(Http3ServerSession&&) noexcept;
  Http3ServerSession& operator=(Http3ServerSession&&) noexcept;

  static foundation::Result<Http3ServerSession> create(
      QuicConnection connection, Http3SessionOptions options = {});

  // Same external-stream-transport mode as Http3Session::create_with_transport.
  static foundation::Result<Http3ServerSession> create_with_transport(
      Http3StreamTransport transport, Http3SessionOptions options = {});
  foundation::Result<std::size_t> poll_streams();

  // Sends response HEADERS (+ DATA if body non-empty) with FIN on `stream_id`.
  // For an accepted CONNECT request (2xx status), HEADERS is sent WITHOUT FIN
  // and subsequent bytes are exchanged via send_connect_data() /
  // take_connect_data(); a non-2xx response still closes the stream.
  foundation::Result<std::vector<std::string>> submit_response(
      std::uint64_t stream_id, int status, std::string_view body = {},
      const std::vector<HpackHeader>& fields = {},
      std::int64_t now_ms = -1);

  // Bidirectional tunnel DATA API for accepted CONNECT streams.
  foundation::Result<std::vector<std::string>> send_connect_data(
      std::uint64_t stream_id, std::string_view data, bool fin = false);
  std::string take_connect_data(std::uint64_t stream_id);
  foundation::Result<std::vector<std::string>> finish_connect(
      std::uint64_t stream_id);
  bool connect_closed(std::uint64_t stream_id) const noexcept;

  // RFC 9114 sections 4.6 / 7.2.5: sends PUSH_PROMISE on `request_stream_id`
  // and returns the allocated push ID (sequential from 0, bounded by the
  // client's MAX_PUSH_ID). Passing `push_id` associates the same push with an
  // additional request stream; its promised request fields must match exactly.
  foundation::Result<std::uint64_t> promise_push(
      std::uint64_t request_stream_id, const Http3Request& pushed_request,
      const std::optional<std::uint64_t>& push_id = {});
  // RFC 9114 section 6.2.2: fulfills a promise on a server-initiated push
  // stream (type 0x01 + push ID + HEADERS [+ DATA] + FIN).
  foundation::Result<std::vector<std::string>> submit_push_response(
      std::uint64_t push_id, int status, std::string_view body = {},
      const std::vector<HpackHeader>& fields = {});
  // RFC 9114 section 7.2.3: tells the client the promise will not be fulfilled
  // and drops local push state.
  foundation::Result<std::vector<std::string>> cancel_push(
      std::uint64_t push_id);
  std::optional<std::uint64_t> client_max_push_id() const noexcept;

  // RFC 9297 HTTP Datagrams (requires SETTINGS_H3_DATAGRAM=1 from both peers).
  bool datagram_enabled() const noexcept;
  foundation::Result<std::vector<std::string>> send_datagram(
      std::uint64_t stream_id, std::string_view payload);
  foundation::Result<std::size_t> receive_datagram(std::string_view data);
  foundation::Result<std::vector<Http3Datagram>> take_datagrams();

  foundation::Result<std::size_t> receive_packet(std::string_view packet,
                                                std::int64_t now_ms = -1);

  foundation::Result<std::optional<Http3Request>> take_request(
      std::uint64_t stream_id);
  std::vector<std::uint64_t> pending_request_streams() const noexcept;

  // RFC 9218: effective priority for a request stream (from its `Priority`
  // request header, overridden by the latest client PRIORITY_UPDATE) or a
  // promised push stream (from PUSH_PROMISE `Priority`, overridden by the
  // client's push PRIORITY_UPDATE). Unspecified streams return u=3, i=false.
  Http3Priority priority_for_stream(std::uint64_t stream_id) const noexcept;
  Http3Priority priority_for_push(std::uint64_t push_id) const noexcept;
  // Chooses the next ready response stream per RFC 9218 section 4.3: lowest
  // urgency first; among non-incremental responses of equal urgency, lowest
  // stream ID first; incremental responses share bandwidth via round robin.
  std::optional<std::uint64_t> next_response_stream() const noexcept;

  // Cancels `stream_id`: drops its request state and emits a QPACK Stream
  // Cancellation instruction on the decoder stream when dynamic QPACK is
  // active (RFC 9204 section 4.4.2).
  foundation::Result<std::vector<std::string>> cancel_stream(
      std::uint64_t stream_id);

  foundation::Result<std::optional<
      std::vector<std::pair<std::uint64_t, std::uint64_t>>>>
  take_peer_settings();

  // Sends GOAWAY on server control stream 3. Repeated GOAWAY cannot increase
  // the maximum stream ID. New request HEADERS on streams >= max_stream_id
  // after GOAWAY are ignored rather than surfaced via take_request().
  foundation::Result<std::vector<std::string>> goaway(
      std::uint64_t max_stream_id, std::int64_t now_ms = -1);

  // RFC 9114 section 5.2 / 7.2.6: starts graceful shutdown by sending GOAWAY
  // with the next unused client request stream ID and entering kDraining.
  // drain(now_ms) emits CONNECTION_CLOSE once all accepted requests have been
  // answered, or after grace_ms (with timeout_error_code). grace_ms <= 0 waits
  // indefinitely for in-flight requests.
  foundation::Result<std::vector<std::string>> initiate_shutdown(
      std::int64_t now_ms = -1, std::int64_t grace_ms = 5000,
      std::uint64_t timeout_error_code = kHttp3NoError);

  foundation::Result<std::vector<std::string>> drain(std::int64_t now_ms);
  foundation::Result<std::vector<std::string>> close(
      std::uint64_t error_code = kHttp3NoError, std::string_view reason = {});

  std::optional<std::uint64_t> peer_goaway() const noexcept;
  Http3ShutdownPhase shutdown_phase() const noexcept;
  std::size_t draining_request_count() const noexcept;
  bool shutdown_complete() const noexcept;  // external transport close signal
  bool shutdown_timed_out() const noexcept;
  std::uint64_t shutdown_close_error_code() const noexcept;
  std::uint64_t qpack_known_received_count() const noexcept;
  bool connection_closed() const noexcept;
  bool idle_timed_out() const noexcept;
  std::uint64_t close_error_code() const noexcept;
  std::string close_reason() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace apparch::platform
