#pragma once

// End-to-end HTTP/3 (RFC 9114) over QUIC TLS 1.3 (`QuicTlsSession`).
//
// Bridges the caller-driven HTTP/3 + QPACK sessions (`Http3Session` and
// `Http3ServerSession`) onto the 1-RTT streams of a TLS 1.3-secured
// `QuicTlsSession` through `Http3StreamTransport`. Packet protection, ACKs,
// loss recovery, flow control and ALPN belong to `QuicTlsSession`; this layer
// owns stream framing, control streams (2/3), QPACK unidirectional streams
// (6/10 or 7/11) and request/response state.
//
// Like `QuicTlsSession`, these wrappers are caller-driven with no background
// threads or sockets. Drive `start()` on the client, then exchange datagrams
// with `receive()` and call `retransmit(now_ms)` periodically for PTO / loss
// recovery. Once TLS is connected, the HTTP/3 control and QPACK streams are
// opened automatically and `submit()` / `submit_response()` become available.
// With a resumable TLS session that permits early data, `submit_early()` sends
// control/QPACK/request streams in 0-RTT; if 0-RTT is rejected the request is
// automatically retried on a fresh 1-RTT stream (RFC 9114 section 7.2.6).
//
// Public headers expose no OpenSSL types and compile under every TLS backend.
// When `QuicTlsSession` is a non-OpenSSL stub, `start()`/`receive()` fail with
// the transport's `kNotConfigured` error.

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "foundation/core/result.hpp"
#include "platform/http3.hpp"
#include "platform/quic_tls.hpp"

namespace apparch::platform {

// Result of an HTTP/3 0-RTT submit: the stream ID that carried the early
// request and the Initial + 0-RTT datagrams to deliver to the server.
struct Http3EarlySubmit {
  std::uint64_t stream_id = 0U;
  std::vector<std::string> packets;
};

// Caller-driven encrypted HTTP/3 client over QuicTlsSession.
class Http3TlsClient final {
 public:
  Http3TlsClient();
  ~Http3TlsClient();

  Http3TlsClient(const Http3TlsClient&) = delete;
  Http3TlsClient& operator=(const Http3TlsClient&) = delete;
  Http3TlsClient(Http3TlsClient&&) noexcept;
  Http3TlsClient& operator=(Http3TlsClient&&) noexcept;

  static foundation::Result<Http3TlsClient> create(
      QuicTlsSession tls, Http3SessionOptions http3_options = {});

  // Starts the TLS 1.3 handshake and returns initial datagrams (ClientHello).
  foundation::Result<std::vector<std::string>> start(std::int64_t now_ms = -1);

  // Feeds one protected UDP datagram (or empty string_view to pump local
  // state / flush ACKs). Returns protected datagrams to write to the peer.
  foundation::Result<std::vector<std::string>> receive(
      std::string_view datagram = {}, std::int64_t now_ms = -1,
      QuicEcnCodepoint ecn = QuicEcnCodepoint::kNotEct);

  // Drives handshake CRYPTO PTO and 1-RTT loss recovery / retransmission.
  foundation::Result<std::vector<std::string>> retransmit(std::int64_t now_ms);

  // Submits an HTTP/3 request (HEADERS + optional DATA, FIN) on the next
  // client bidirectional stream. Requires connected() == true.
  foundation::Result<std::vector<std::string>> submit(
      const Http3Request& request, std::int64_t now_ms = -1);

  // RFC 9297 HTTP Datagrams over QUIC DATAGRAM frames (requires
  // Http3SessionOptions::enable_datagram and peer SETTINGS_H3_DATAGRAM=1).
  bool datagram_enabled() const noexcept;
  foundation::Result<std::vector<std::string>> send_datagram(
      std::uint64_t stream_id, std::string_view payload,
      std::int64_t now_ms = -1);
  foundation::Result<std::vector<Http3Datagram>> take_datagrams();

  // RFC 9218 Extensible Priorities: PRIORITY_UPDATE signals on the control
  // stream and local priority view.
  foundation::Result<std::vector<std::string>> set_priority(
      std::uint64_t stream_id, std::string_view priority_field_value,
      std::int64_t now_ms = -1);
  foundation::Result<std::vector<std::string>> set_push_priority(
      std::uint64_t push_id, std::string_view priority_field_value,
      std::int64_t now_ms = -1);
  Http3Priority priority_for_stream(std::uint64_t stream_id) const noexcept;
  Http3Priority priority_for_push(std::uint64_t push_id) const noexcept;

  // Sends an HTTP/3 request in 0-RTT using a resumption ticket that advertised
  // early data (transport().resumption_session() must be populated before
  // start()). Starts the handshake if needed and returns the 0-RTT stream ID
  // plus ClientHello Initial and 0-RTT control/QPACK/request packets. If 0-RTT
  // is rejected by the server, the request is retried on a 1-RTT stream once
  // the handshake completes. Call response_stream_id(result.stream_id) to find
  // the stream carrying the response, and take_response() on that ID once
  // connected().
  foundation::Result<Http3EarlySubmit> submit_early(
      const Http3Request& request, std::int64_t now_ms = -1);
  bool early_data_ready() const noexcept;
  bool early_data_accepted() const noexcept;
  std::uint64_t response_stream_id(std::uint64_t early_stream_id) const noexcept;

  // RFC 9114 section 4.4 / RFC 9220 CONNECT tunnel API passthroughs.
  foundation::Result<std::uint64_t> submit_connect(
      std::string_view authority, std::string_view protocol = {},
      const std::vector<HpackHeader>& fields = {}, std::int64_t now_ms = -1);
  foundation::Result<std::optional<Http3Response>> take_connect_response(
      std::uint64_t stream_id);
  foundation::Result<std::vector<std::string>> send_connect_data(
      std::uint64_t stream_id, std::string_view data, bool fin = false);
  std::string take_connect_data(std::uint64_t stream_id);
  foundation::Result<std::vector<std::string>> finish_connect(
      std::uint64_t stream_id);
  bool connect_closed(std::uint64_t stream_id) const noexcept;

  // RFC 9114 server push API passthroughs (client side).
  foundation::Result<std::vector<std::string>> increase_max_push_id(
      std::uint64_t max_push_id);
  foundation::Result<std::vector<std::string>> cancel_push(
      std::uint64_t push_id);
  foundation::Result<std::optional<Http3PushResponse>> take_push_response(
      std::uint64_t push_id);
  std::vector<std::uint64_t> pending_push_ids() const noexcept;
  std::vector<std::uint64_t> promised_push_ids() const noexcept;

  foundation::Result<std::optional<Http3Response>> take_response(
      std::uint64_t stream_id);
  std::uint64_t next_stream_id() const noexcept;
  foundation::Result<std::vector<std::string>> cancel_stream(
      std::uint64_t stream_id);
  foundation::Result<std::optional<
      std::vector<std::pair<std::uint64_t, std::uint64_t>>>>
  take_peer_settings();
  std::optional<std::uint64_t> peer_goaway() const noexcept;
  // Submitted request streams rejected by the peer's GOAWAY (retry elsewhere).
  std::vector<std::uint64_t> retryable_streams() const noexcept;
  Http3ShutdownPhase shutdown_phase() const noexcept;
  bool shutdown_timed_out() const noexcept;

  // Sends application CONNECTION_CLOSE carrying the HTTP/3 error code on 1-RTT
  // (or transport close on handshake levels when not yet connected).
  foundation::Result<std::vector<std::string>> close(
      std::uint64_t error_code = kHttp3NoError, std::string_view reason = {});

  bool connected() const noexcept;  // TLS 1.3 handshake finished locally
  bool closed() const noexcept;
  bool peer_closed() const noexcept;

  // RFC 9000 section 9 connection migration / path validation on the 1-RTT
  // transport of this HTTP/3 session. Deliver returned datagrams to the peer;
  // HTTP/3 control/QPACK/request streams continue unchanged across migration.
  foundation::Result<std::vector<std::string>> migrate_to(
      std::string new_dcid, std::int64_t now_ms = -1);
  foundation::Result<std::optional<std::string>> on_peer_address_change(
      std::int64_t now_ms = -1);
  bool rebinding_detected() const noexcept;
  bool path_validated() const noexcept;
  // RFC 9000 section 10.3: true when an undecryptable short-header packet
  // matched a peer Stateless Reset token and terminated the session.
  bool stateless_reset_received() const noexcept;
  foundation::Result<std::vector<std::string>> issue_connection_id(
      std::string connection_id, std::string reset_token,
      std::uint64_t retire_prior_to = 0U, std::int64_t now_ms = -1);
  foundation::Result<std::vector<std::string>> retire_connection_id(
      std::uint64_t sequence_number);
  foundation::Result<std::vector<std::string>> rotate_peer_dcid();
  std::uint64_t current_peer_dcid_sequence() const noexcept;
  std::vector<std::string> peer_connection_ids() const noexcept;
  std::vector<std::string> local_connection_ids() const noexcept;

  // RFC 9000 section 19.4/19.5 stream abort forwarded to the 1-RTT transport.
  foundation::Result<std::vector<std::string>> reset_stream(
      std::uint64_t stream_id, std::uint64_t error_code,
      std::int64_t final_size = -1, std::int64_t now_ms = -1);
  foundation::Result<std::vector<std::string>> stop_sending(
      std::uint64_t stream_id, std::uint64_t error_code,
      std::int64_t now_ms = -1);
  // RFC 9000 section 4.6 / 19.7 stream-count credit and NEW_TOKEN forwarding.
  foundation::Result<std::vector<std::string>> increase_max_streams(
      std::uint64_t bidi_limit, std::uint64_t uni_limit,
      std::int64_t now_ms = -1);
  std::vector<std::string> take_new_tokens();
  std::string issued_new_token() const noexcept;

  // Direct access to the underlying TLS / QUIC session (ALPN, peer certificate
  // fingerprint, transport parameters, congestion stats via 1-RTT options).
  QuicTlsSession& transport() noexcept;
  const QuicTlsSession& transport() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

// Caller-driven encrypted HTTP/3 server over QuicTlsSession.
class Http3TlsServer final {
 public:
  Http3TlsServer();
  ~Http3TlsServer();

  Http3TlsServer(const Http3TlsServer&) = delete;
  Http3TlsServer& operator=(const Http3TlsServer&) = delete;
  Http3TlsServer(Http3TlsServer&&) noexcept;
  Http3TlsServer& operator=(Http3TlsServer&&) noexcept;

  static foundation::Result<Http3TlsServer> create(
      QuicTlsSession tls, Http3SessionOptions http3_options = {});

  // Server TLS start prepares state; returns empty until first client Initial.
  foundation::Result<std::vector<std::string>> start(std::int64_t now_ms = -1);
  foundation::Result<std::vector<std::string>> receive(
      std::string_view datagram = {}, std::int64_t now_ms = -1,
      QuicEcnCodepoint ecn = QuicEcnCodepoint::kNotEct);
  foundation::Result<std::vector<std::string>> retransmit(std::int64_t now_ms);

  // RFC 9297 HTTP Datagrams over QUIC DATAGRAM frames.
  bool datagram_enabled() const noexcept;
  foundation::Result<std::vector<std::string>> send_datagram(
      std::uint64_t stream_id, std::string_view payload,
      std::int64_t now_ms = -1);
  foundation::Result<std::vector<Http3Datagram>> take_datagrams();

  // RFC 9218 Extensible Priorities: effective priority view and response
  // scheduling for accepted requests.
  Http3Priority priority_for_stream(std::uint64_t stream_id) const noexcept;
  Http3Priority priority_for_push(std::uint64_t push_id) const noexcept;
  std::optional<std::uint64_t> next_response_stream() const noexcept;

  foundation::Result<std::vector<std::string>> submit_response(
      std::uint64_t stream_id, int status, std::string_view body = {},
      const std::vector<HpackHeader>& fields = {},
      std::int64_t now_ms = -1);

  foundation::Result<std::optional<Http3Request>> take_request(
      std::uint64_t stream_id);
  std::vector<std::uint64_t> pending_request_streams() const noexcept;
  // RFC 9114 section 4.4 / RFC 9220 CONNECT tunnel API passthroughs.
  foundation::Result<std::vector<std::string>> send_connect_data(
      std::uint64_t stream_id, std::string_view data, bool fin = false);
  std::string take_connect_data(std::uint64_t stream_id);
  foundation::Result<std::vector<std::string>> finish_connect(
      std::uint64_t stream_id);
  bool connect_closed(std::uint64_t stream_id) const noexcept;
  // RFC 9114 server push API passthroughs (server side).
  foundation::Result<std::uint64_t> promise_push(
      std::uint64_t request_stream_id, const Http3Request& pushed_request,
      const std::optional<std::uint64_t>& push_id = {}, std::int64_t now_ms = -1);
  foundation::Result<std::vector<std::string>> submit_push_response(
      std::uint64_t push_id, int status, std::string_view body = {},
      const std::vector<HpackHeader>& fields = {}, std::int64_t now_ms = -1);
  foundation::Result<std::vector<std::string>> cancel_push(
      std::uint64_t push_id);
  std::optional<std::uint64_t> client_max_push_id() const noexcept;
  foundation::Result<std::vector<std::string>> cancel_stream(
      std::uint64_t stream_id);
  foundation::Result<std::optional<
      std::vector<std::pair<std::uint64_t, std::uint64_t>>>>
  take_peer_settings();
  foundation::Result<std::vector<std::string>> goaway(
      std::uint64_t max_stream_id, std::int64_t now_ms = -1);
  // RFC 9114 section 5.2 graceful shutdown; drain()/retransmit() emit
  // CONNECTION_CLOSE once in-flight requests finish or grace_ms elapses.
  foundation::Result<std::vector<std::string>> initiate_shutdown(
      std::int64_t now_ms = -1, std::int64_t grace_ms = 5000,
      std::uint64_t timeout_error_code = kHttp3NoError);
  Http3ShutdownPhase shutdown_phase() const noexcept;
  std::size_t draining_request_count() const noexcept;
  bool shutdown_timed_out() const noexcept;

  foundation::Result<std::vector<std::string>> close(
      std::uint64_t error_code = kHttp3NoError, std::string_view reason = {});

  bool connected() const noexcept;
  bool closed() const noexcept;
  bool peer_closed() const noexcept;
  bool early_data_accepted() const noexcept;

  // RFC 9000 section 9 connection migration / path validation passthroughs.
  foundation::Result<std::vector<std::string>> migrate_to(
      std::string new_dcid, std::int64_t now_ms = -1);
  foundation::Result<std::optional<std::string>> on_peer_address_change(
      std::int64_t now_ms = -1);
  bool rebinding_detected() const noexcept;
  bool path_validated() const noexcept;
  // RFC 9000 section 10.3: true when an undecryptable short-header packet
  // matched a peer Stateless Reset token and terminated the session.
  bool stateless_reset_received() const noexcept;
  foundation::Result<std::vector<std::string>> issue_connection_id(
      std::string connection_id, std::string reset_token,
      std::uint64_t retire_prior_to = 0U, std::int64_t now_ms = -1);
  foundation::Result<std::vector<std::string>> retire_connection_id(
      std::uint64_t sequence_number);
  foundation::Result<std::vector<std::string>> rotate_peer_dcid();
  std::uint64_t current_peer_dcid_sequence() const noexcept;
  std::vector<std::string> peer_connection_ids() const noexcept;
  std::vector<std::string> local_connection_ids() const noexcept;

  // RFC 9000 section 19.4/19.5 stream abort forwarded to the 1-RTT transport.
  foundation::Result<std::vector<std::string>> reset_stream(
      std::uint64_t stream_id, std::uint64_t error_code,
      std::int64_t final_size = -1, std::int64_t now_ms = -1);
  foundation::Result<std::vector<std::string>> stop_sending(
      std::uint64_t stream_id, std::uint64_t error_code,
      std::int64_t now_ms = -1);
  foundation::Result<std::vector<std::string>> increase_max_streams(
      std::uint64_t bidi_limit, std::uint64_t uni_limit,
      std::int64_t now_ms = -1);
  std::vector<std::string> take_new_tokens();
  std::string issued_new_token() const noexcept;

  QuicTlsSession& transport() noexcept;
  const QuicTlsSession& transport() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace apparch::platform
