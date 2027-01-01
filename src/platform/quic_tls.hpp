#pragma once

// TLS 1.3 handshake integration for QUIC v1 (RFC 9001 + RFC 9000 section 7/18).
//
// `QuicTlsSession` drives a real TLS 1.3 handshake carried in QUIC CRYPTO
// frames across the Initial and Handshake packet number spaces and derives
// 1-RTT packet protection keys from the negotiated TLS traffic secrets. After
// the handshake, 1-RTT STREAM / DATAGRAM traffic and congestion control are
// delegated to an internal `QuicConnection` built from the negotiated 1-RTT
// keys and peer transport parameters.
//
// Only the OpenSSL backend runs TLS 1.3 (`quic_tls_available()` returns true,
// TLS cipher suites are pinned to TLS_AES_128_GCM_SHA256). SChannel and no-TLS
// builds compile a stub that returns `kNotConfigured` from `create()`. Public
// headers expose no OpenSSL types. Callers drive the session explicitly with
// `start()`, `receive()` and `retransmit()` — no background threads or sockets.
//
// Supports RFC 9001 section 6 Key Update (`initiate_key_update`), TLS peer
// leaf certificate / SPKI public-key pinning (`TlsOptions::pinned_certificate_
// sha256` and `pinned_public_key_sha256`), RFC 9000 section 8.1.2 Retry
// address validation (`QuicTlsOptions::require_address_validation`, client
// Retry handling with Retry Integrity Tag verification) and RFC 9000 section 6
// Version Negotiation (servers answer unsupported versions with a Version
// Negotiation packet; clients abandon the attempt or discard invalid replies).
//
// Supports RFC 9001 section 4.6 0-RTT early data: TLS early-data records on
// stream 0 (`send_early_data`), QUIC application 0-RTT streams
// (`send_early_stream` / `read_early_stream` for HTTP/3 over 0-RTT), server
// anti-replay via `QuicEarlyDataReplayCache`, and 1-RTT fallback on rejection.
//
// Supports RFC 9000 section 13.4 / RFC 9002 section 7.4 Explicit Congestion
// Notification (`QuicTlsOptions::ecn_enabled`): callers read the received IP
// ECN codepoint from the UDP datagram and pass it to receive(), and set the IP
// ECN field of emitted datagrams from outgoing_ecn_codepoint(). ACK_ECN frames
// are emitted per encryption level (including the shared 0-RTT/1-RTT space),
// and ECN-CE increases trigger congestion control on the 1-RTT connection.
//
// Supports RFC 9000 section 12.2 send-side packet coalescing
// (`QuicTlsOptions::coalesce_packets`), in addition to receiving coalesced
// long-header packets plus a trailing short-header packet.
//
// Supports RFC 9000 section 9 connection migration and path validation on the
// 1-RTT session (`migrate_to`, `on_peer_address_change`, `path_validated`,
// `rebinding_detected`, `issue_connection_id`, `retire_connection_id`,
// `rotate_peer_dcid`, `peer_connection_ids`). Servers proactively issue spare
// local CIDs once 1-RTT is ready so the peer can migrate to a fresh DCID.
//
// Supports RFC 9000 section 10.3 Stateless Reset: the server advertises its
// initial-SCID reset token in transport parameter 0x02, undecryptable
// short-header packets matching a known peer token close the session, and
// stateless_reset_for() builds a reset packet from the local token.
//
// Boundaries: TLS_AES_128_GCM_SHA256 only; per-space Initial/Handshake loss
// detection uses RFC 9002 packet/time thresholds and PTO probing without
// handshake-space congestion control (cwnd/pacing apply to 1-RTT only).

#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

#include "foundation/core/result.hpp"
#include "platform/quic.hpp"
#include "platform/quic_crypto.hpp"
#include "platform/tls.hpp"

namespace apparch::platform {

// True when the OpenSSL TLS 1.3 backend is compiled in.
bool quic_tls_available() noexcept;

// RFC 9000 section 18.2 transport parameters plus RFC 9221
// max_datagram_frame_size (0x20). Fields with a default are always encoded;
// optional byte-string parameters are encoded only when populated.
struct QuicTransportParameters {
  std::optional<std::string> original_destination_connection_id;
  std::optional<std::string> initial_source_connection_id;
  std::optional<std::string> retry_source_connection_id;
  std::optional<std::string> stateless_reset_token;
  std::uint64_t max_idle_timeout_ms = 30000U;              // 0x01 (ms)
  std::uint64_t max_udp_payload_size = 65527U;             // 0x03 (>= 1200)
  std::uint64_t initial_max_data = 1048576U;               // 0x04
  std::uint64_t initial_max_stream_data_bidi_local = 1048576U;   // 0x05
  std::uint64_t initial_max_stream_data_bidi_remote = 1048576U;  // 0x06
  std::uint64_t initial_max_stream_data_uni = 1048576U;          // 0x07
  std::uint64_t initial_max_streams_bidi = 16U;            // 0x08
  std::uint64_t initial_max_streams_uni = 16U;             // 0x09
  std::uint64_t ack_delay_exponent = 3U;                   // 0x0a (0..20)
  std::uint64_t max_ack_delay_ms = 25U;                    // 0x0b (< 2^14 ms)
  std::uint64_t active_connection_id_limit = 2U;           // 0x0e (>= 2)
  std::uint64_t max_datagram_frame_size = 0U;              // 0x20 (0 = off)
};

// Pure wire codec for transport parameter bytes (no OpenSSL dependency).
// Rejects duplicate IDs, invalid values, unknown non-GREASE IDs and trailing
// truncation. GREASE parameters (27 + 31*N) are ignored on decode.
foundation::Result<std::string> quic_encode_transport_parameters(
    const QuicTransportParameters& params);
foundation::Result<QuicTransportParameters> quic_decode_transport_parameters(
    std::string_view encoded);

// Thread-safe server-side anti-replay cache for 0-RTT early data (RFC 9001
// section 5.6). Share one instance across server sessions that use the same
// `session_ticket_key`; `check_and_record()` returns false the first time a
// ticket identity is seen and true for replays. A server accepts 0-RTT only
// when a cache is supplied and `check_and_record()` returns false.
class QuicEarlyDataReplayCache {
 public:
  bool check_and_record(std::string_view ticket_id);
  void clear();
  std::size_t size() const;

 private:
  mutable std::mutex mutex_;
  std::unordered_set<std::string> seen_;
};

// RFC 9002 section 5.2 / 5.3 / 6.2 per-space loss detection and PTO snapshot
// for the Initial and Handshake packet number spaces. 1-RTT recovery metrics
// remain in QuicCongestionStats.
struct QuicHandshakeLossStats {
  std::int64_t initial_smoothed_rtt_ms = 0;
  std::int64_t initial_min_rtt_ms = 0;
  std::int64_t initial_pto_ms = 0;
  int initial_pto_count = 0;
  std::uint64_t initial_lost_packets = 0;
  std::uint64_t initial_pto_probes = 0;
  std::int64_t handshake_smoothed_rtt_ms = 0;
  std::int64_t handshake_min_rtt_ms = 0;
  std::int64_t handshake_pto_ms = 0;
  int handshake_pto_count = 0;
  std::uint64_t handshake_lost_packets = 0;
  std::uint64_t handshake_pto_probes = 0;
};

// RFC 9002 section 7 per-space congestion control and pacing metrics for the
// Initial and Handshake packet number spaces (independent of the 1-RTT
// QuicConnection congestion controller).
struct QuicHandshakeCongestionStats {
  std::uint64_t initial_cwnd_bytes = 0U;
  std::uint64_t initial_bytes_in_flight = 0U;
  std::uint64_t initial_pacing_rate_bytes_per_sec = 0U;
  std::uint64_t initial_congestion_events = 0U;
  std::uint64_t initial_cwnd_limited_packets = 0U;
  std::uint64_t initial_pacing_limited_packets = 0U;
  bool initial_in_recovery = false;
  std::uint64_t handshake_cwnd_bytes = 0U;
  std::uint64_t handshake_bytes_in_flight = 0U;
  std::uint64_t handshake_pacing_rate_bytes_per_sec = 0U;
  std::uint64_t handshake_congestion_events = 0U;
  std::uint64_t handshake_cwnd_limited_packets = 0U;
  std::uint64_t handshake_pacing_limited_packets = 0U;
  bool handshake_in_recovery = false;
};

// RFC 9000 section 8.1 server anti-amplification limit before client address
// validation (at most 3x the bytes received from an unvalidated address).
struct QuicAmplificationStats {
  std::uint64_t received_bytes = 0U;
  std::uint64_t sent_bytes = 0U;
  std::uint64_t limit_bytes = 0U;
  std::uint64_t limited_packets = 0U;
  bool address_validated = false;
};

struct QuicTlsOptions {
  bool is_server = false;
  // Client: Initial Destination Connection ID (0x1..0x14 bytes; an 8-byte
  // random CID is generated when empty). Server: ignored before the first
  // packet; the Initial DCID is learned from the client's first Initial packet.
  std::string dcid;
  // Our own Source Connection ID (1..20 bytes; 8-byte random generated when
  // empty). Advertised in long headers and initial_source_connection_id.
  std::string scid;
  // TLS settings: `server_name` (SNI + client hostname check), `verify_peer`,
  // `ca_file`/`ca_certificate_pem`, `cert_file`/`key_file` or PEM equivalents,
  // `request_client_cert`, `pinned_certificate_sha256` /
  // `pinned_public_key_sha256` (independent of `verify_peer`), `crl_file` /
  // `revocation_policy` (OpenSSL CRL and OCSP stapling; kRequired needs
  // `verify_peer` and mTLS on the server), and `alpn_protocols` (RFC 9001
  // requires ALPN; an empty list defaults to `{"h3"}`).
  TlsOptions tls;
  // Local transport parameters to advertise in the TLS handshake.
  QuicTransportParameters transport_parameters;
  int handshake_timeout_ms = 5000;
  // Initial PTO interval in ms for retransmitting unacked handshake CRYPTO
  // (doubles on each retransmission, capped at 16x).
  std::int64_t initial_pto_ms = 200;
  // Maximum plaintext frame payload per emitted QUIC packet (>= 128).
  std::size_t max_packet_payload = 1200U;
  // Server only: require address validation via Retry (RFC 9000 section 8.1.2)
  // before running the TLS handshake. The first Initial with an empty Token is
  // answered with a Retry packet (fresh server CID and token); the client must
  // repeat the token in subsequent Initial packets. An Initial carrying an
  // invalid token is closed with INVALID_TOKEN (0x0B).
  bool require_address_validation = false;
  // Server: number of TLS 1.3 NewSessionTicket messages to issue after the
  // handshake, carried in 1-RTT CRYPTO frames (0 disables session resumption).
  int session_tickets = 0;
  // Server: optional 48-byte session ticket key (name[16] || hmac[16] ||
  // aes[16]) shared across server instances so tickets issued by one session
  // can be resumed on another. Empty uses OpenSSL's per-SSL_CTX random key.
  std::string session_ticket_key;
  // Client: DER-encoded SSL_SESSION captured via resumption_session() from an
  // earlier connection; enables TLS 1.3 PSK resumption and, when the ticket
  // advertised early data, 0-RTT.
  std::string resumption_session;
  // Server: maximum 0-RTT early data bytes advertised in tickets (0 disables
  // 0-RTT). Acceptance additionally requires early_data_replay_cache.
  std::uint32_t max_early_data = 0;
  // Server: shared anti-replay cache for 0-RTT (required to accept early data).
  std::shared_ptr<QuicEarlyDataReplayCache> early_data_replay_cache;
  // When true, 0-RTT STREAM bytes carry application streams (e.g. HTTP/3
  // control/QPACK/request streams) via send_early_stream() / read_early_stream()
  // instead of TLS early-data records on stream 0. The server feeds a minimal
  // TLS early record to advance OpenSSL and leaves stream 0 for the application;
  // accepted 0-RTT streams are seeded into the 1-RTT QuicConnection.
  bool early_stream_transport = false;
  // RFC 9000 section 13.4 / RFC 9002 section 7.4 ECN. Pass the IP ECN
  // codepoint of each incoming UDP datagram to receive(), and mark outgoing
  // datagrams with outgoing_ecn_codepoint().
  bool ecn_enabled = false;
  // RFC 9000 section 12.2: coalesce emitted QUIC packets into UDP datagrams up
  // to max_datagram_size (0 = 4 * max_packet_payload). Only long-header packets
  // with a Length field can precede another packet; short-header, Retry and
  // Version Negotiation packets always end their datagram.
  bool coalesce_packets = false;
  std::size_t max_datagram_size = 0;
  // RFC 9000 section 5.1.1 / 9.3: server automatically issues spare local
  // connection IDs via NEW_CONNECTION_ID once 1-RTT is ready, so the client
  // has a fresh CID available for active migration. Set false to manage CID
  // issuance entirely through issue_connection_id().
  bool proactive_connection_ids = true;
  // RFC 9000 section 10.3 Stateless Reset. `stateless_reset_key` (optional
  // shared secret) derives our initial-SCID reset token as
  // HMAC-SHA-256(key, scid)[0..16); `stateless_reset_token` sets the 16-byte
  // token explicitly. When both are empty a random token is generated.
  // Servers advertise their token in transport parameter 0x02.
  std::string stateless_reset_key;
  std::string stateless_reset_token;
  // RFC 9000 section 8.2.1 / 19.7 address validation tokens. Server:
  // `address_token_key` is the shared HMAC secret for tokens issued in
  // NEW_TOKEN frames and accepted in subsequent Initial packets (random per
  // session when empty); `issue_new_token` emits one NEW_TOKEN frame once
  // 1-RTT is ready. Client: `initial_token` is included in Initial packets
  // (typically a token previously received via take_new_tokens()).
  std::string address_token_key;
  bool issue_new_token = false;
  std::string initial_token;
  // RFC 9000 section 8.1: server enforces the 3x anti-amplification limit on
  // datagrams sent to an unvalidated client address until the client proves
  // address ownership (valid Retry/NEW_TOKEN token or Handshake/1-RTT packet).
  // Enabled by default; disable only for controlled test environments.
  bool enforce_anti_amplification = true;
  // RFC 9002 section 7: enforce an independent slow-start congestion window
  // (10 * max_datagram_size, floor 2 * max_datagram_size) and loss-triggered
  // multiplicative decrease on Initial and Handshake CRYPTO packets. PTO
  // probes bypass the window (section 6.2.4). Enabled by default.
  bool enable_handshake_congestion_control = true;
  // Pace handshake CRYPTO transmissions with a token bucket refilled at
  // cwnd / max(smoothed_rtt, initial_pto_ms). Requires
  // enable_handshake_congestion_control; enabled by default.
  bool enable_handshake_pacing = true;
};

// Caller-driven TLS 1.3 + QUIC handshake and 1-RTT stream session.
class QuicTlsSession final {
 public:
  QuicTlsSession();
  ~QuicTlsSession();

  QuicTlsSession(const QuicTlsSession&) = delete;
  QuicTlsSession& operator=(const QuicTlsSession&) = delete;
  QuicTlsSession(QuicTlsSession&&) noexcept;
  QuicTlsSession& operator=(QuicTlsSession&&) noexcept;

  static foundation::Result<QuicTlsSession> create(QuicTlsOptions options);

  // Starts the handshake. Client returns initial protected Initial datagrams
  // carrying ClientHello. Server prepares state and returns an empty vector
  // until it receives its first Initial datagram. `now_ms < 0` uses the steady
  // clock; when explicit `now_ms` is used, keep passing values on that clock.
  foundation::Result<std::vector<std::string>> start(std::int64_t now_ms = -1);

  // Feeds one incoming UDP datagram. Coalesced Initial/Handshake long-header
  // packets and a trailing short-header 1-RTT packet are supported. Returns
  // protected datagrams to send back to the peer (handshake CRYPTO/ACKs and any
  // immediate 1-RTT ACKs/flow-control frames). Pass an empty string_view to
  // pump local TLS state without new network input.
  foundation::Result<std::vector<std::string>> receive(
      std::string_view datagram = {}, std::int64_t now_ms = -1,
      QuicEcnCodepoint ecn = QuicEcnCodepoint::kNotEct);

  // Recovers lost Initial/Handshake CRYPTO via RFC 9002 packet/time thresholds
  // and exponential-backoff PTO probes, and runs 1-RTT loss recovery once
  // 1-RTT state is established.
  foundation::Result<std::vector<std::string>> retransmit(std::int64_t now_ms);

  // 1-RTT application streams (require connected() == true).
  foundation::Result<std::vector<std::string>> send_stream(
      std::uint64_t stream_id, std::string_view data, bool fin = false,
      std::int64_t now_ms = -1);
  foundation::Result<QuicStreamData> read_stream(std::uint64_t stream_id);
  std::vector<std::uint64_t> inbound_streams() const noexcept;

  // RFC 9000 section 3.5 / 19.4 / 19.5 stream abort on 1-RTT (requires
  // connected() == true): RESET_STREAM / STOP_SENDING with PTO retransmission
  // and final-size validation, forwarded from the internal QuicConnection.
  foundation::Result<std::vector<std::string>> reset_stream(
      std::uint64_t stream_id, std::uint64_t error_code,
      std::int64_t final_size = -1, std::int64_t now_ms = -1);
  foundation::Result<std::vector<std::string>> stop_sending(
      std::uint64_t stream_id, std::uint64_t error_code,
      std::int64_t now_ms = -1);
  bool stream_reset_sent(std::uint64_t stream_id) const noexcept;
  bool stream_reset_received(std::uint64_t stream_id) const noexcept;
  std::uint64_t stream_reset_error_code(std::uint64_t stream_id) const noexcept;
  bool stop_sending_sent(std::uint64_t stream_id) const noexcept;
  bool stop_sending_received(std::uint64_t stream_id) const noexcept;
  std::uint64_t stop_sending_error_code(std::uint64_t stream_id) const noexcept;
  std::size_t pending_stream_control_frames() const noexcept;

  // RFC 9000 section 4.6 / 19.6: raise local stream-count limits on 1-RTT.
  foundation::Result<std::vector<std::string>> increase_max_streams(
      std::uint64_t bidi_limit, std::uint64_t uni_limit,
      std::int64_t now_ms = -1);
  // RFC 9000 section 19.7: NEW_TOKEN frame payloads received from the peer.
  std::vector<std::string> take_new_tokens();
  // Server's address validation token issued after handshake (empty if none).
  std::string issued_new_token() const noexcept;

  // Drains pending 1-RTT ACK, flow-control (MAX_DATA/MAX_STREAM_DATA) and
  // STREAM packets flushed internally (e.g. queued data unblocked by a received
  // window update). Call after read_stream() when not immediately calling
  // receive()/retransmit(), or use it to flush read-triggered credit updates.
  foundation::Result<std::vector<std::string>> take_aux_datagrams();

  // Read-only metrics from the internal 1-RTT QuicConnection. Returns default
  // (zero / not validated) values before 1-RTT state is established.
  QuicCongestionStats congestion_stats() const noexcept;
  // RFC 9002 loss/PTO state of the Initial and Handshake packet number spaces.
  QuicHandshakeLossStats handshake_loss_stats() const noexcept;
  QuicHandshakeCongestionStats handshake_congestion_stats() const noexcept;
  // RFC 9000 section 8.1 server anti-amplification accounting.
  QuicAmplificationStats anti_amplification_stats() const noexcept;
  QuicFlowControlStats flow_stats() const noexcept;
  QuicEcnStats ecn_stats() const noexcept;
  // ECN codepoint for the IP header of datagrams emitted by this session.
  QuicEcnCodepoint outgoing_ecn_codepoint() const noexcept;
  bool coalesce_packets_enabled() const noexcept;
  std::size_t max_datagram_size() const noexcept;

  // RFC 9001 section 6 Key Update over 1-RTT (requires connected() == true).
  // Derives next-generation write keys via "quic ku" HKDF-Expand-Label, flips
  // the Key Phase bit and returns immediate protected datagrams (a PING plus
  // pending ACK/control frames) using the new keys. Consecutive updates are
  // rejected with kInvalidState until the peer ACKs a packet sent with the
  // current write keys (and handshake completion is required).
  foundation::Result<std::vector<std::string>> initiate_key_update(
      std::int64_t now_ms = -1);
  bool key_phase() const noexcept;           // current 1-RTT send Key Phase bit
  bool key_update_pending() const noexcept;  // awaiting ACK of current phase
  std::uint64_t key_update_count() const noexcept;  // completed KU generations

  // RFC 9000 section 9 / 5.1: 1-RTT connection migration, path validation and
  // Connection ID management. Callers drive UDP endpoints explicitly: deliver
  // returned datagrams to the peer, and call on_peer_address_change() when a
  // datagram arrives from a changed peer address with the same DCID (NAT
  // rebinding). Do not switch the UDP destination address until
  // path_validated() becomes true after the matching PATH_RESPONSE arrives.
  foundation::Result<std::vector<std::string>> migrate_to(
      std::string new_dcid, std::int64_t now_ms = -1);
  foundation::Result<std::optional<std::string>> on_peer_address_change(
      std::int64_t now_ms = -1);
  bool rebinding_detected() const noexcept;
  bool path_validated() const noexcept;
  foundation::Result<std::vector<std::string>> issue_connection_id(
      std::string connection_id, std::string reset_token,
      std::uint64_t retire_prior_to = 0U, std::int64_t now_ms = -1);
  foundation::Result<std::vector<std::string>> retire_connection_id(
      std::uint64_t sequence_number);
  foundation::Result<std::vector<std::string>> rotate_peer_dcid();
  int path_challenge_retries() const noexcept;
  std::size_t pending_cid_frames() const noexcept;

  // RFC 9000 section 10.3 Stateless Reset: true when an undecryptable
  // short-header packet matched a peer reset token and terminated the session
  // (closed() also becomes true; no further packets are sent).
  bool stateless_reset_received() const noexcept;
  // 16-byte Stateless Reset token assigned to our initial SCID.
  std::string local_stateless_reset_token() const;
  // Builds a Stateless Reset packet for an undecryptable short-header
  // `triggering_packet` (nullopt when the packet is too short or not
  // short-header form).
  foundation::Result<std::optional<std::string>> stateless_reset_for(
      std::string_view triggering_packet) const;
  std::uint64_t current_peer_dcid_sequence() const noexcept;
  // Active peer CIDs usable as migrate_to() targets (after NEW_CONNECTION_ID
  // frames from the peer have been received) and current local CIDs.
  std::vector<std::string> peer_connection_ids() const noexcept;
  std::vector<std::string> local_connection_ids() const noexcept;

  // RFC 9221 DATAGRAM over 1-RTT (requires max_datagram_frame_size configured
  // on both peers' transport parameters). Never retransmitted.
  foundation::Result<std::vector<std::string>> send_datagram(
      std::string_view data);
  foundation::Result<std::vector<std::string>> take_datagrams();

  // TLS 1.3 session resumption (RFC 8446 / RFC 9001 section 4.6). The server
  // issues NewSessionTicket messages (options.session_tickets > 0) as 1-RTT
  // CRYPTO frames; the client captures the resulting session and can pass it
  // to a later session via QuicTlsOptions::resumption_session.
  std::string resumption_session() const;
  bool session_resumed() const noexcept;
  // Client 0-RTT: sends early application data on stream 0 in 0-RTT packets
  // before the handshake completes (requires a resumption_session whose ticket
  // advertised early data and options.max_early_data on the server). If the
  // server rejects early data, the same bytes are retransmitted on stream 0 as
  // 1-RTT STREAM data once the handshake completes.
  foundation::Result<std::vector<std::string>> send_early_data(
      std::string_view data, bool fin = false, std::int64_t now_ms = -1);
  bool early_data_accepted() const noexcept;
  // Client: true when a resumption ticket is loaded and 0-RTT may be offered.
  bool early_data_ready() const noexcept;

  // Client 0-RTT application streams (RFC 9001 section 4.6 / RFC 9114 section
  // 7.2.6). Requires start() (or submit_early() on Http3TlsClient) so 0-RTT
  // keys are derived. Emits STREAM frames in 0-RTT packets on `stream_id`,
  // independent of the TLS early-data record channel used by send_early_data().
  // When early data is rejected, accepted/seed offsets continue in 1-RTT and
  // rejected bytes are retransmitted on the same stream ID in 1-RTT.
  foundation::Result<std::vector<std::string>> send_early_stream(
      std::uint64_t stream_id, std::string_view data, bool fin = false,
      std::int64_t now_ms = -1);
  // Server: takes contiguous received early bytes on `stream_id` (empties the
  // stream buffer); returns kNotFound when no such early stream exists.
  foundation::Result<std::string> read_early_stream(std::uint64_t stream_id);
  // Stream IDs with buffered contiguous early bytes ready to read.
  std::vector<std::uint64_t> early_streams() const noexcept;

  // Closes the session with CONNECTION_CLOSE (transport 0x1C or application
  // 0x1D on 1-RTT when established, otherwise on active handshake levels).
  foundation::Result<std::vector<std::string>> close(
      std::uint64_t error_code = 0, std::string_view reason = {},
      bool application_close = false);

  bool connected() const noexcept;  // TLS 1.3 handshake finished locally
  // RFC 9000 section 19.20 / RFC 9001 section 4.1.1 HANDSHAKE_DONE:
  // the server sends it once its handshake is confirmed (client ACKed a
  // Handshake packet); the client discards Handshake keys and stops
  // retransmitting Handshake packets when it receives it.
  bool handshake_done_sent() const noexcept;
  bool handshake_done_received() const noexcept;
  bool handshake_keys_discarded() const noexcept;
  std::string alpn() const;         // negotiated ALPN protocol or ""
  // Lower-case hex SHA-256 of the peer's leaf DER certificate, or "" when the
  // peer sent no certificate (e.g. unverified server-side client with mTLS off).
  std::string peer_certificate_sha256_hex() const;
  // Lower-case hex SHA-256 of the peer's leaf SubjectPublicKeyInfo (SPKI) DER,
  // matching `TlsOptions::pinned_public_key_sha256` pins; "" when unavailable.
  std::string peer_public_key_sha256_hex() const;

  const QuicTransportParameters& local_transport_parameters() const noexcept;
  std::optional<QuicTransportParameters> peer_transport_parameters() const;
  // Client's original Initial DCID (ODCID), echoed by the server in
  // original_destination_connection_id and used for the Retry Integrity Tag.
  std::string initial_dcid() const;
  std::string local_scid() const;
  std::string peer_scid() const;     // peer's SCID learned from its packets
  std::string current_dcid() const;  // active outgoing 1-RTT DCID (peer SCID)
  bool closed() const noexcept;      // close() called or peer CONNECTION_CLOSE
  bool peer_closed() const noexcept;
  // True when a Retry exchange happened on this session: the server sent a
  // Retry packet, or the client validated and accepted one.
  bool retry_used() const noexcept;
  std::string last_error() const;    // detailed TLS/TP failure reason
  bool handshake_timed_out(std::int64_t now_ms) const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace apparch::platform
