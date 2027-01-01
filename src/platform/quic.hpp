#pragma once

// Minimal RFC 9000 QUIC framing and a caller-driven connection state machine.
//
// Built on the zero-dependency RFC 9001 packet protection in quic_crypto.hpp.
// Traffic keys are supplied explicitly by the caller (from any TLS 1.3 stack or
// from a test fixture); no TLS handshake is performed here. The connection is
// driven by feeding protected datagrams into receive_packet() and pulling
// protected datagrams out of send_stream()/take_ack()/retransmit(). Includes
// RFC 9002 RTT estimation, PTO, congestion control (NewReno by default, RFC 9438
// CUBIC with TCP-friendly window estimation, or BBR with bottleneck bandwidth
// and RTT estimation plus token-bucket pacing) and packet/time threshold
// loss detection, plus RFC 9000 PATH_CHALLENGE/RESPONSE path validation,
// NEW_CONNECTION_ID/RETIRE_CONNECTION_ID CID provisioning and variable-length
// short-header DCID receive matching for connection migration.
//
// Flow control (RFC 9000 section 4): send-side data is bounded by the peer's
// MAX_DATA and per-stream MAX_STREAM_DATA (isolated per stream_id, never shared
// across streams) in addition to the congestion window. Data that cannot be
// emitted immediately is queued per stream (no cross-stream head-of-line
// blocking) and flushed by retransmit(now_ms). Receive-side window credit is
// replenished only as
// the application consumes bytes via read_stream() (half-window threshold), so
// unread buffered bytes never inflate the advertised window. MAX_DATA and
// MAX_STREAM_DATA control packets are tracked for PTO retransmission until
// acknowledged, and DATA_BLOCKED / STREAM_DATA_BLOCKED trigger fresh credit.
//
// RFC 9000 section 8.1.2 / 17.2.5 Retry and section 6 / 17.2.1 Version
// Negotiation packets are exposed as wire codecs here (including the RFC 9001
// section 5.8 Retry Integrity Tag); the handshake driver in `quic_tls.hpp`
// emits and validates them.
//
// 1-RTT CRYPTO frames (RFC 9001 section 4.1.1 / 4.6) are supported for
// post-handshake TLS messages such as NewSessionTicket via send_crypto() and
// take_crypto(). 0-RTT packets themselves are emitted/decrypted by
// `quic_tls.hpp`; callers seed the shared packet number space and early
// stream offsets into `QuicConnection` with note_early_packet_number(),
// seed_stream_tx_offset() and seed_stream_rx().
//
// Explicit Congestion Notification (RFC 9000 section 13.4 / RFC 9002 section
// 7.4): with `QuicConnectionOptions::ecn_enabled`, outgoing packets are marked
// ECT(0) (`outgoing_ecn_codepoint()`), incoming packet ECN codepoints are
// counted per `receive_packet()` and reported in ACK_ECN frames. ECN counts in
// ACK_ECN are validated (RFC 9000 section 13.4.2.1) and an ECN-CE increase
// triggers a once-per-RTT congestion response (RFC 9002 section 7.4.1).
// `quic_split_coalesced_datagram()` / `quic_coalesce_datagrams()` implement
// RFC 9000 section 12.2 packet coalescing helpers; `quic_tls.hpp` uses them
// when `QuicTlsOptions::coalesce_packets` is enabled.
//
// Boundaries: `QuicConnection` itself does not run a TLS 1.3 handshake (use
// `quic_tls.hpp` for TLS 1.3 over QUIC CRYPTO), no BBRv2, no multi-path
// scheduling; stream-count limits (MAX_STREAMS/STREAMS_BLOCKED) and NEW_TOKEN
// address validation tokens are enforced and exchanged on 1-RTT.
// NEW_/RETIRE_CONNECTION_ID frames are tracked for PTO retransmission until
// acknowledged (or, for NEW_CONNECTION_ID, retired by the peer), and pending
// PATH_CHALLENGE frames are re-sent on PTO backoff until PATH_RESPONSE arrives.
// RFC 9000 section 10.3 Stateless Reset: undecryptable short-header packets
// whose trailing 16 bytes match a known peer reset token close the connection;
// stateless_reset_for() builds a reset packet from the local token for a
// triggering short-header packet, and quic_derive_stateless_reset_token()
// derives HMAC-SHA-256 based tokens from a static key and connection ID.
// RFC 9000 section 3.5/19.4/19.5 stream abort: reset_stream() / stop_sending()
// send RESET_STREAM / STOP_SENDING (PTO-retransmitted until acknowledged),
// received RESET_STREAM validates the stream's final size (FINAL_SIZE_ERROR on
// conflict) and is surfaced through read_stream() and stream_reset_received(),
// and receiving STOP_SENDING queues a RESET_STREAM response for the send side.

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
#include "platform/quic_crypto.hpp"

namespace apparch::platform {

// RFC 9000 section 16 variable-length integers (1, 2, 4 or 8 bytes).
foundation::Result<std::string> quic_encode_varint(std::uint64_t value);
foundation::Result<std::pair<std::uint64_t, std::size_t>> quic_decode_varint(
    std::string_view data);

// RFC 9000 section 19 frame types.
enum class QuicFrameType : std::uint64_t {
  kPadding = 0x00,
  kPing = 0x01,
  kAck = 0x02,
  kAckEcn = 0x03,
  kResetStream = 0x04,
  kStopSending = 0x05,
  kCrypto = 0x06,
  kNewToken = 0x07,
  kStream = 0x08,  // 0x08..0x0f with OFF/LEN/FIN bits
  kMaxData = 0x10,
  kMaxStreamData = 0x11,
  kMaxStreams = 0x12,  // 0x12 (bidi) / 0x13 (uni)
  kDataBlocked = 0x14,
  kStreamDataBlocked = 0x15,
  kStreamsBlocked = 0x16,
  kNewConnectionId = 0x18,
  kRetireConnectionId = 0x19,
  kPathChallenge = 0x1A,
  kPathResponse = 0x1B,
  kConnectionClose = 0x1C,  // 0x1c (transport) / 0x1d (application)
  kHandshakeDone = 0x1E,
  // RFC 9221 DATAGRAM: 0x30 (with Length), 0x31 (Length omitted).
  kDatagram = 0x30,
  kDatagramNoLength = 0x31,
  // draft-ietf-quic-ack-frequency.
  kAckFrequency = 0xaf,
  // draft-ietf-quic-multipath frames.
  kPathAck = 0x15228c00,
  kPathAckEcn = 0x15228c01,
  kPathAbandon = 0x15228c05,
  kPathStatus = 0x15228c07,
  kMaxPathId = 0x15228c09,
  kPathNewConnectionId = 0x15228c0a,
  kPathRetireConnectionId = 0x15228c0b,
};

constexpr std::uint8_t kQuicStreamBitOff = 0x04;
constexpr std::uint8_t kQuicStreamBitLen = 0x02;
constexpr std::uint8_t kQuicStreamBitFin = 0x01;

struct QuicAckRange {
  std::uint64_t largest = 0;
  std::uint64_t gap = 0;
  std::uint64_t ack_range_length = 0;
};

struct QuicFrame {
  std::uint64_t type = 0;  // full frame type (STREAM includes flag bits)
  std::uint64_t stream_id = 0;
  std::uint64_t offset = 0;
  bool fin = false;
  std::uint64_t largest_ack = 0;
  std::uint64_t ack_delay = 0;
  std::vector<QuicAckRange> ack_ranges;
  // ACK_ECN ECN counts (RFC 9000 section 19.3), cumulative since connection
  // start; used only when `type == kAckEcn`.
  std::uint64_t ecn_ect0 = 0;
  std::uint64_t ecn_ect1 = 0;
  std::uint64_t ecn_ce = 0;
  std::string data;  // STREAM / CRYPTO / CONNECTION_CLOSE reason / NEW_TOKEN
  std::uint64_t value = 0;       // MAX_DATA / MAX_STREAM_DATA / MAX_STREAMS
  std::uint64_t error_code = 0;  // CONNECTION_CLOSE / RESET_STREAM
  std::uint64_t frame_type_violated = 0;
  // NEW_CONNECTION_ID (data = Connection ID) / RETIRE_CONNECTION_ID.
  std::uint64_t sequence_number = 0;
  std::uint64_t retire_prior_to = 0;
  std::string reset_token;  // 16-byte Stateless Reset Token
  // draft-ietf-quic-ack-frequency (0xaf): Sequence Number reuses
  // sequence_number; the remaining fields carry the requested ACK policy.
  std::uint64_t ack_eliciting_threshold = 0;
  std::uint64_t max_ack_delay_us = 0;
  std::uint64_t reordering_threshold = 0;
  // draft-ietf-quic-multipath: Path ID carried by PATH_ACK / PATH_ABANDON /
  // PATH_STATUS / MAX_PATH_ID / PATH_NEW_CONNECTION_ID / PATH_RETIRE_CONNECTION_ID.
  std::uint64_t path_id = 0;
  // PATH_STATUS payload: 0 = available, 1 = backup.
  std::uint64_t path_status = 0;
};

foundation::Result<std::string> quic_encode_frame(const QuicFrame& frame);
foundation::Result<std::vector<QuicFrame>> quic_decode_frames(
    std::string_view payload);

// RFC 9000 section 17 packet header.
enum class QuicLongPacketType : std::uint8_t {
  kInitial = 0,
  kZeroRtt = 1,
  kHandshake = 2,
  kRetry = 3,
};

struct QuicHeader {
  bool long_header = true;
  QuicLongPacketType long_type = QuicLongPacketType::kInitial;
  std::uint32_t version = kQuicVersion1;
  std::string dcid;
  std::string scid;
  std::string token;
  std::uint64_t packet_number = 0;
  bool key_phase = false;  // short-header Key Phase bit (0x04)
};

// Encodes a plaintext header (including the packet number of `pn_length`
// bytes) and returns it together with the packet number offset. For long
// headers, `payload_length` is the plaintext frame payload size (the AEAD tag
// of 16 bytes is added automatically to the Length field).
struct QuicEncodedHeader {
  std::string bytes;
  std::size_t pn_offset = 0;
  std::size_t pn_length = 0;
};
foundation::Result<QuicEncodedHeader> quic_encode_header(
    const QuicHeader& header, std::size_t pn_length,
    std::size_t payload_length = 0U);

// Computes the packet number offset of a protected packet from its cleartext
// prefix (`dcid_length` is required for short-header packets).
foundation::Result<std::size_t> quic_packet_pn_offset(
    std::string_view protected_packet, std::size_t dcid_length);

// RFC 9000 section 12.2: splits a coalesced UDP datagram into individual
// protected QUIC packets. Long-header packets are delimited by their Length
// field; Retry, Version Negotiation and short-header packets must be the last
// packet in the datagram. For a trailing short-header packet `dcid_length` is
// used when non-zero, otherwise its own DCID Length byte is read.
foundation::Result<std::vector<std::string>> quic_split_coalesced_datagram(
    std::string_view datagram, std::size_t dcid_length = 0U);

// RFC 9000 section 12.2: coalesces protected QUIC packets (in increasing
// encryption-level order, sharing the same DCID) into UDP datagrams no larger
// than `max_datagram_size`. Only Initial / 0-RTT / Handshake packets carry a
// Length field and can precede another packet; short-header, Retry and Version
// Negotiation packets always terminate their datagram. Anything that does not
// fit starts a new datagram.
foundation::Result<std::vector<std::string>> quic_coalesce_datagrams(
    const std::vector<std::string>& packets, std::size_t max_datagram_size);

// RFC 9000 section 13.4 ECN codepoints carried in the IP header of a UDP
// datagram.
enum class QuicEcnCodepoint : std::uint8_t {
  kNotEct = 0,
  kEct0 = 1,
  kEct1 = 2,
  kCe = 3,
};

struct QuicDecodedPacket {
  QuicHeader header;
  std::string payload;
  std::uint64_t packet_number = 0;
};
// Encodes `header` and protects `payload` into a single datagram.
foundation::Result<std::string> quic_protect(
    const QuicKeys& keys, const QuicHeader& header, std::size_t pn_length,
    std::string_view payload);
foundation::Result<QuicDecodedPacket> quic_unprotect(
    const QuicKeys& keys, std::string_view protected_packet,
    std::size_t dcid_length, std::uint64_t largest_acknowledged);

// RFC 9001 section 5.8 Retry Integrity Tag (AEAD_AES_128_GCM with the fixed
// Retry key/nonce over the Retry pseudo-packet: 1-byte ODCID length + ODCID +
// Retry packet without the trailing 16-byte tag). Returns the 16-byte tag.
foundation::Result<std::string> quic_retry_integrity_tag(
    std::string_view original_dcid, std::string_view retry_packet_without_tag);
// Recomputes the tag from `original_dcid` and compares it in constant time
// with the trailing 16 bytes of `retry_packet`. Returns false for malformed
// packets.
foundation::Result<bool> quic_verify_retry_integrity_tag(
    std::string_view original_dcid, std::string_view retry_packet);

// RFC 9000 section 17.2.5 Retry packet (long header type 0x03; Retry Token
// with no length prefix; 16-byte Retry Integrity Tag). `quic_encode_retry_packet`
// computes the tag over `original_dcid` and rejects a server SCID equal to
// `original_dcid` (RFC 9000 section 17.2.5.1).
foundation::Result<std::string> quic_encode_retry_packet(
    std::string_view original_dcid, std::string_view dcid,
    std::string_view scid, std::string_view token,
    std::uint32_t version = kQuicVersion1);
struct QuicRetryPacket {
  std::uint32_t version = 0;
  std::string dcid;
  std::string scid;
  std::string token;
  std::string integrity_tag;  // trailing 16 bytes
};
foundation::Result<QuicRetryPacket> quic_decode_retry_packet(
    std::string_view packet);

// RFC 9000 section 17.2.1 Version Negotiation packet (long header with
// Version 0, echoed connection IDs swapped, trailing list of 32-bit supported
// versions). Consumes an entire UDP datagram (no Length or Packet Number).
foundation::Result<std::string> quic_encode_version_negotiation(
    std::string_view dcid, std::string_view scid,
    const std::vector<std::uint32_t>& versions);
struct QuicVersionNegotiationPacket {
  std::string dcid;
  std::string scid;
  std::vector<std::uint32_t> versions;
};
foundation::Result<QuicVersionNegotiationPacket> quic_decode_version_negotiation(
    std::string_view packet);

// RFC 9000 section 8.2.1 / 19.7: opaque address validation token carried in
// Initial packets and NEW_TOKEN frames (8-byte big-endian issuance timestamp +
// 16-byte random nonce + first 16 bytes of HMAC-SHA-256(key, first 24 bytes)).
// Verification uses constant-time comparison and a 10-minute lifetime.
constexpr std::int64_t kQuicAddressTokenLifetimeMs = 600000;
std::string quic_generate_address_token(std::string_view key,
                                        std::int64_t now_ms = -1);
bool quic_verify_address_token(std::string_view key, std::string_view token,
                               std::int64_t now_ms = -1) noexcept;

// RFC 9000 section 10.3 Stateless Reset wire helpers. A Stateless Reset is a
// short-header packet (fixed bit set) of at least 21 bytes whose last 16 bytes
// are a Stateless Reset Token; the preceding bytes are unpredictable.
// `quic_derive_stateless_reset_token()` computes the recommended token as
// HMAC-SHA-256(static_key, connection_id) truncated to 16 bytes.
std::string quic_derive_stateless_reset_token(std::string_view static_key,
                                              std::string_view connection_id);
// `packet_size == 0` emits the minimum 21-byte packet; smaller non-zero sizes
// are rejected.
foundation::Result<std::string> quic_encode_stateless_reset(
    std::string_view reset_token, std::size_t packet_size = 0U);
// True when `packet` has Stateless Reset form and its trailing 16 bytes match
// `reset_token` in constant time.
bool quic_is_stateless_reset(std::string_view packet,
                             std::string_view reset_token) noexcept;

// Congestion controller selection (RFC 9002 NewReno, RFC 9438 CUBIC, BBR or
// BBRv2).
enum class QuicCongestionAlgorithm : std::uint8_t {
  kNewReno = 0,
  kCubic = 1,
  kBbr = 2,
  kBbrV2 = 3,  // loss/ECN-aware BBRv2 (draft-ietf-quic-bbr)
};

// RFC 9002 loss detection and congestion control tunables.
struct QuicCongestionOptions {
  std::uint64_t initial_cwnd_packets = 10U;  // RFC 9002 section 7.2.1
  std::uint64_t max_ack_delay_ms = 25U;      // RFC 9002 section 6.2.2
  std::int64_t clock_granularity_ms = 1U;    // RFC 9002 section 5.3
  std::uint64_t packet_threshold = 3U;       // RFC 9002 section 6.1.1
  QuicCongestionAlgorithm algorithm = QuicCongestionAlgorithm::kNewReno;
  double cubic_beta = 0.7;  // RFC 9438 multiplicative decrease factor
  double bbr_startup_pacing_gain = 2.77;  // BBR Startup / Drain inverse gain
  double bbr_cwnd_gain = 2.0;             // BBR cwnd target = gain * BDP
  std::int64_t bbr_probe_rtt_interval_ms = 10000;  // ProbeRTT period
  // BBRv2 (loss/ECN-aware) tunables.
  double bbr2_loss_threshold = 0.02;       // EWMA loss rate triggering reduction
  double bbr2_ecn_threshold = 0.005;       // EWMA ECN-CE fraction triggering reduction
  double bbr2_beta = 0.7;                  // inflight_hi multiplicative decrease
  double bbr2_inflight_hi_headroom = 0.15; // slack reserved below inflight_hi
};

// Read-only snapshot of RFC 9002 loss-recovery and congestion state.
struct QuicCongestionStats {
  std::int64_t latest_rtt_ms = 0;
  std::int64_t min_rtt_ms = 0;
  std::int64_t smoothed_rtt_ms = 0;
  std::int64_t rttvar_ms = 0;
  std::int64_t pto_ms = 0;
  std::uint64_t cwnd_bytes = 0;
  std::uint64_t bytes_in_flight = 0;
  std::uint64_t congestion_events = 0;
  std::uint64_t packets_lost = 0;
  bool in_slow_start = true;
  bool path_validated = false;
  std::uint64_t cubic_w_max_bytes = 0;  // non-zero after a CUBIC reduction
  // BBR observability (only populated when algorithm == kBbr).
  std::uint64_t bbr_max_bw_bytes_per_sec = 0;      // filtered BtlBw estimate
  std::uint64_t bbr_pacing_rate_bytes_per_sec = 0;  // gain * BtlBw
  std::uint64_t bbr_bdp_bytes = 0;                 // BtlBw * MinRtt
  std::uint8_t bbr_mode = 0;       // 0=Startup, 1=Drain, 2=ProbeBW, 3=ProbeRTT
  std::uint8_t bbr_cycle_phase = 0;  // ProbeBW 8-phase index (0..7)
  // BBRv2 observability (only populated when algorithm == kBbrV2).
  std::uint64_t bbr2_inflight_hi_bytes = 0;     // loss/ECN-bounded inflight cap
  std::uint64_t bbr2_max_inflight_bytes = 0;    // windowed max inflight filter
  double bbr2_loss_rate = 0.0;                  // EWMA loss fraction
  double bbr2_ecn_rate = 0.0;                   // EWMA ECN-CE fraction
  double bbr2_pacing_gain = 0.0;                // current pacing gain
  // Peer-advertised ACK Delay parameters applied to RTT sampling (RFC 9002
  // section 5.3): ack_delay is scaled by 2^peer_ack_delay_exponent and ignored
  // when it exceeds peer_max_ack_delay_ms.
  std::uint8_t peer_ack_delay_exponent = 3U;
  std::uint64_t peer_max_ack_delay_ms = 25U;
};

// draft-ietf-quic-multipath path availability/abandonment state.
enum class QuicPathStatus : std::uint8_t {
  kAvailable = 0,  // usable for new transmissions
  kBackup = 1,     // only used when no available path can send
  kAbandoned = 2,  // closed locally or by the peer
};

// Read-only snapshot of one multipath path.
struct QuicPathStats {
  std::uint64_t path_id = 0;
  std::string dcid;
  bool validated = false;
  bool available = true;
  bool abandoned = false;
  std::uint64_t cwnd_bytes = 0;
  std::uint64_t bytes_in_flight = 0;
  std::uint64_t bytes_sent = 0;
  std::uint64_t packets_sent = 0;
  std::uint64_t packets_lost = 0;
  std::uint64_t packets_acked = 0;
  std::uint64_t congestion_events = 0;
  int path_challenge_retries = 0;
};

// Read-only snapshot of RFC 9000 section 13.4 / RFC 9002 section 7.4 ECN state.
struct QuicEcnStats {
  std::uint64_t ect0_received = 0;  // incoming packets marked ECT(0)
  std::uint64_t ect1_received = 0;  // incoming packets marked ECT(1)
  std::uint64_t ce_received = 0;    // incoming packets marked ECN-CE
  std::uint64_t ect0_acked = 0;     // latest ECT(0) count reported by peer
  std::uint64_t ect1_acked = 0;     // latest ECT(1) count reported by peer
  std::uint64_t ce_acked = 0;       // latest ECN-CE count reported by peer
  std::uint64_t ecn_congestion_events = 0;  // once-per-RTT CE responses
  bool ecn_active = false;          // false if disabled or validation failed
};

// Read-only snapshot of the peer's ACK_FREQUENCY request applied to our ACK
// generation (draft-ietf-quic-ack-frequency). Before any frame arrives
// `received` is false and the default RFC 9000 immediate-ACK behaviour holds.
struct QuicAckFrequencyState {
  bool received = false;
  std::uint64_t sequence_number = 0;
  std::uint64_t ack_eliciting_threshold = 0;  // 0 = ACK every ack-eliciting packet
  std::uint64_t max_ack_delay_us = 0;         // 0 = no delay
  std::uint64_t reordering_threshold = 0;
};

// Read-only snapshot of RFC 9000 section 14.3 / RFC 8899 DPLPMTUD state.
struct QuicPmtudStats {
  bool enabled = false;
  bool search_complete = false;
  std::size_t current_max_payload = 0;  // validated send size (bytes)
  std::size_t search_low = 0;           // largest validated probe size
  std::size_t search_high = 0;          // current upper bound
  std::size_t last_probe_size = 0;
  std::uint64_t probes_sent = 0;
  std::uint64_t probes_acked = 0;
  std::uint64_t probes_lost = 0;
};

struct QuicConnectionOptions {
  bool is_server = false;
  // `dcid` is written into outgoing short headers (the peer's SCID).
  // `scid` is our own connection ID; its length is used to locate the packet
  // number in incoming short headers (the peer echoes it as DCID).
  std::string dcid;
  std::string scid;
  QuicKeys read_keys;
  QuicKeys write_keys;
  std::uint64_t peer_max_data = 65535U;
  std::uint64_t peer_max_stream_data = 65535U;
  std::uint64_t max_data = 65535U;
  std::uint64_t max_stream_data = 65535U;
  std::size_t max_packet_payload = 1200U;
  std::int64_t rto_ms = 200;
  std::uint64_t active_connection_id_limit = 2U;  // RFC 9000 section 18.2
  QuicCongestionOptions congestion;
  // Idle timeout in ms on the caller's clock (0 disables; RFC 9000 section 10.1).
  std::int64_t idle_timeout_ms = 0;
  // RFC 9221 max_datagram_frame_size transport parameter. 0 disables DATAGRAM
  // reception; `peer_max_datagram_frame_size` is the peer's advertised limit
  // (0 disables DATAGRAM transmission).
  std::uint64_t max_datagram_frame_size = 0;
  std::uint64_t peer_max_datagram_frame_size = 0;
  // Direction-specific initial stream flow-control limits (RFC 9000 section
  // 18.2). 0 falls back to peer_max_stream_data / max_stream_data respectively.
  // TX limits govern what we may send on a stream:
  //   peer_max_stream_data_bidi_local  -> peer-initiated bidi streams
  //   peer_max_stream_data_bidi_remote -> locally-initiated bidi streams
  //   peer_max_stream_data_uni         -> locally-initiated unidirectional streams
  // RX limits govern what the peer may send on a stream:
  //   max_stream_data_bidi_local       -> locally-initiated bidi streams
  //   max_stream_data_bidi_remote      -> peer-initiated bidi streams
  //   max_stream_data_uni              -> peer-initiated unidirectional streams
  std::uint64_t peer_max_stream_data_bidi_local = 0;
  std::uint64_t peer_max_stream_data_bidi_remote = 0;
  std::uint64_t peer_max_stream_data_uni = 0;
  std::uint64_t max_stream_data_bidi_local = 0;
  std::uint64_t max_stream_data_bidi_remote = 0;
  std::uint64_t max_stream_data_uni = 0;
  // First 1-RTT packet number. 0-RTT and 1-RTT share one packet number space
  // (RFC 9000 section 12.3), so a client that sent N 0-RTT packets starts its
  // 1-RTT QuicConnection at packet number N.
  std::uint64_t initial_packet_number = 0U;
  // RFC 9000 section 13.4: enables ECN reporting (ACK_ECN frames), ECT(0)
  // marking on outgoing packets (see outgoing_ecn_codepoint()) and RFC 9002
  // section 7.4 congestion response to peer-reported ECN-CE counts.
  bool ecn_enabled = false;
  // RFC 9000 section 10.3 Stateless Reset. `stateless_reset_token` is the
  // 16-byte token for our initial SCID (random when empty);
  // `peer_stateless_reset_token` is the peer's token for its initial SCID
  // (from its transport parameters) used to detect a Stateless Reset.
  std::string stateless_reset_token;
  std::string peer_stateless_reset_token;
  // RFC 9000 section 4.6 / 18.2 stream-count flow control (MAX_STREAMS /
  // STREAMS_BLOCKED, RFC 9000 section 19.3/19.6). `peer_max_streams_*` are the
  // peer's advertised limits on locally-initiated streams (updated by received
  // MAX_STREAMS); `max_streams_*` are our own advertised limits enforced on
  // peer-initiated streams. Values are counts of streams per direction.
  std::uint64_t peer_max_streams_bidi = 16U;
  std::uint64_t peer_max_streams_uni = 16U;
  std::uint64_t max_streams_bidi = 16U;
  std::uint64_t max_streams_uni = 16U;
  // RFC 9000 section 18.2 / RFC 9002 section 5.3 ACK Delay parameters.
  // `ack_delay_exponent` is our advertised exponent (0..20);
  // `peer_ack_delay_exponent` / `peer_max_ack_delay_ms` are the peer's
  // advertised values used to scale and validate received ACK Delay fields.
  std::uint8_t ack_delay_exponent = 3U;
  std::uint8_t peer_ack_delay_exponent = 3U;
  std::uint64_t peer_max_ack_delay_ms = 25U;
  // draft-ietf-quic-multipath: enables multiple validated paths on this
  // connection. `initial_max_path_id` is the initial path-ID limit advertised
  // and assumed for the peer (0 = only the primary path 0).
  bool multipath_enabled = false;
  std::uint64_t initial_max_path_id = 0U;
  // RFC 9000 section 14.3 / RFC 8899 DPLPMTUD. When enabled, retransmit()
  // emits PING+PADDING probe packets to binary-search max_packet_payload from
  // its initial value up to pmtud_max_payload (clamped to 65527, and at least
  // 1200). Probe ACKs raise the validated size; probe loss lowers the upper
  // bound. `retransmit()` also ages out an unanswered probe after one PTO.
  bool enable_pmtud = false;
  std::size_t pmtud_max_payload = 1472U;
};

// Read-only snapshot of RFC 9000 section 4 flow-control state.
struct QuicFlowControlStats {
  std::uint64_t bytes_sent = 0;             // unique STREAM payload bytes emitted
  std::uint64_t bytes_received = 0;         // unique STREAM payload bytes received
  std::uint64_t bytes_consumed = 0;         // bytes returned to callers via read_stream()
  std::uint64_t pending_stream_bytes = 0;   // queued STREAM bytes not yet emitted
  std::uint64_t peer_max_data = 0;          // current peer connection-level send limit
  std::uint64_t local_max_data = 0;         // current advertised connection-level RX limit
  std::uint64_t max_data_updates_sent = 0;  // MAX_DATA frames queued (incl. retries excluded)
  std::uint64_t max_stream_data_updates_sent = 0;  // MAX_STREAM_DATA frames queued
  std::uint64_t flow_control_blocked_events = 0;   // times a send was capped by flow control
  std::uint64_t max_streams_updates_sent = 0;      // MAX_STREAMS frames queued
  std::uint64_t streams_blocked_sent = 0;          // STREAMS_BLOCKED frames queued
  std::uint64_t streams_blocked_received = 0;      // STREAMS_BLOCKED frames received
};

struct QuicStreamData {
  std::uint64_t stream_id = 0;
  std::string data;
  bool fin = false;
  // RFC 9000 section 3.5: set when the peer aborted this stream with
  // RESET_STREAM; `data` holds bytes received before the reset.
  bool reset = false;
  std::uint64_t reset_error_code = 0U;
};

// A caller-driven single-encryption-level QUIC connection. One instance
// carries a single set of read/write keys; key updates or handshake levels are
// handled by creating/switching connections at the caller.
class QuicConnection final {
 public:
  QuicConnection();
  ~QuicConnection();

  QuicConnection(const QuicConnection&) = delete;
  QuicConnection& operator=(const QuicConnection&) = delete;
  QuicConnection(QuicConnection&&) noexcept;
  QuicConnection& operator=(QuicConnection&&) noexcept;

  static foundation::Result<QuicConnection> create(
      QuicConnectionOptions options);

  // Sends `data` on `stream_id` as one or more STREAM frames, each wrapped in
  // a protected QUIC packet. Returns the datagrams to write to the UDP socket.
  // Data exceeding the congestion window is deferred and flushed by
  // retransmit(). `now_ms < 0` uses the steady clock.
  foundation::Result<std::vector<std::string>> send_stream(
      std::uint64_t stream_id, std::string_view data, bool fin = false,
      std::int64_t now_ms = -1);

  // draft-ietf-quic-multipath: sends STREAM data on a specific path. The path
  // must exist, be validated and not abandoned; requires
  // QuicConnectionOptions::multipath_enabled. When multipath is enabled the
  // regular send_stream() schedules across available paths automatically.
  foundation::Result<std::vector<std::string>> send_stream_on_path(
      std::uint64_t path_id, std::uint64_t stream_id, std::string_view data,
      bool fin = false, std::int64_t now_ms = -1);

  // Registers path `path_id` (1..peer max path ID) with its Destination
  // Connection ID and emits a PATH_CHALLENGE on it. The path only carries
  // STREAM data after the peer's matching PATH_RESPONSE arrives.
  foundation::Result<std::string> add_path(std::uint64_t path_id,
                                           std::string dcid,
                                           std::int64_t now_ms = -1);
  // Re-emits a PATH_CHALLENGE for an unvalidated path.
  foundation::Result<std::string> validate_path(std::uint64_t path_id,
                                                std::int64_t now_ms = -1);
  // Abandons a path, emits PATH_ABANDON and requeues its unacknowledged
  // STREAM frames for retransmission on the remaining paths.
  foundation::Result<std::string> abandon_path(std::uint64_t path_id,
                                               std::uint64_t error_code,
                                               std::int64_t now_ms = -1);
  // Emits PATH_STATUS to mark a path available or backup.
  foundation::Result<std::string> set_path_status(std::uint64_t path_id,
                                                  QuicPathStatus status,
                                                  std::int64_t now_ms = -1);
  // Raises our advertised MAX_PATH_ID limit (monotonic) and emits the frame.
  foundation::Result<std::string> set_max_path_id(std::uint64_t max_path_id,
                                                  std::int64_t now_ms = -1);
  std::vector<QuicPathStats> path_stats() const noexcept;
  std::size_t active_path_count() const noexcept;

  // Feeds one protected datagram received on `path_id` (0 = primary path).
  // Acknowledges/attributes frames to that path and replies to PATH_CHALLENGE
  // with PATH_RESPONSE on the same path.
  foundation::Result<std::size_t> receive_packet_on_path(
      std::string_view packet, std::uint64_t path_id,
      std::int64_t now_ms = -1,
      QuicEcnCodepoint ecn = QuicEcnCodepoint::kNotEct);

  // Takes a pending control datagram for `path_id` (PATH_RESPONSE, PATH_STATUS,
  // MAX_PATH_ID, ...) or a PATH_ACK acknowledging packets received on it.
  foundation::Result<std::optional<std::string>> take_path_control(
      std::uint64_t path_id, std::int64_t now_ms = -1);
  foundation::Result<std::optional<std::string>> take_path_ack(
      std::uint64_t path_id, std::int64_t now_ms = -1);

  // RFC 9000 section 19.4: aborts sending on `stream_id` with a RESET_STREAM
  // frame (error_code, final_size). `final_size < 0` uses the highest offset
  // already sent on the stream; an explicit final size smaller than bytes
  // already sent is rejected. Queued unsent data is discarded, further
  // send_stream() calls on the stream fail, and the returned protected
  // datagram is retransmitted on PTO until acknowledged.
  foundation::Result<std::vector<std::string>> reset_stream(
      std::uint64_t stream_id, std::uint64_t error_code,
      std::int64_t final_size = -1, std::int64_t now_ms = -1);

  // RFC 9000 section 19.5: asks the peer to stop sending on `stream_id` with
  // STOP_SENDING(error_code). The returned protected datagram is retransmitted
  // on PTO until acknowledged; receiving STOP_SENDING from the peer makes this
  // endpoint queue a RESET_STREAM for its send side (take_control()).
  foundation::Result<std::vector<std::string>> stop_sending(
      std::uint64_t stream_id, std::uint64_t error_code,
      std::int64_t now_ms = -1);

  // RFC 9000 section 3.5/19.4/19.5 stream abort state queries.
  bool stream_reset_sent(std::uint64_t stream_id) const noexcept;
  bool stream_reset_received(std::uint64_t stream_id) const noexcept;
  // Application error code from a received RESET_STREAM (0 when none).
  std::uint64_t stream_reset_error_code(std::uint64_t stream_id) const noexcept;
  bool stop_sending_sent(std::uint64_t stream_id) const noexcept;
  bool stop_sending_received(std::uint64_t stream_id) const noexcept;
  // Application error code from a received STOP_SENDING (0 when none).
  std::uint64_t stop_sending_error_code(std::uint64_t stream_id) const noexcept;
  // Unacknowledged RESET_STREAM / STOP_SENDING frames tracked for PTO.
  std::size_t pending_stream_control_frames() const noexcept;

  // RFC 9000 section 4.6 / 19.6: raises our advertised stream-count limits
  // (monotonic; decrease is rejected) and queues MAX_STREAMS frames for
  // take_control()/PTO retransmission until acknowledged.
  foundation::Result<std::vector<std::string>> increase_max_streams(
      std::uint64_t bidi_limit, std::uint64_t uni_limit,
      std::int64_t now_ms = -1);
  std::uint64_t local_max_streams(bool bidirectional) const noexcept;
  std::uint64_t peer_max_streams(bool bidirectional) const noexcept;

  // RFC 9000 section 19.7 / 8.2.1: NEW_TOKEN address validation token.
  // issue_new_token() emits one protected short-header datagram carrying the
  // opaque token; take_new_tokens() returns tokens received from the peer.
  foundation::Result<std::string> issue_new_token(std::string_view token);
  std::vector<std::string> take_new_tokens();

  // RFC 9000 section 19.20: HANDSHAKE_DONE frame (server-only, 1-RTT only).
  // send_handshake_done() emits one protected short-header datagram carrying
  // the frame and retransmits it on PTO until acknowledged; it is idempotent
  // (returns an empty string once already sent). Receiving HANDSHAKE_DONE on a
  // client sets handshake_done_received(); a server that receives one fails
  // the packet with kInvalidState.
  foundation::Result<std::string> send_handshake_done(
      std::int64_t now_ms = -1);
  bool handshake_done_sent() const noexcept;
  bool handshake_done_received() const noexcept;

  // Feeds one protected datagram, decrypting it and processing its frames.
  // Returns the number of frames processed. Queued STREAM data unblocked by
  // incoming ACK or MAX_DATA frames is flushed by `retransmit(now_ms)` (or by
  // the next `send_stream`). `now_ms < 0` uses the steady clock.
  foundation::Result<std::size_t> receive_packet(
      std::string_view packet, std::int64_t now_ms = -1,
      QuicEcnCodepoint ecn = QuicEcnCodepoint::kNotEct);

  // Returns reassembled bytes for `stream_id` (removing them from the buffer).
  foundation::Result<QuicStreamData> read_stream(std::uint64_t stream_id);

  // Lists stream IDs that currently have unread inbound bytes.
  std::vector<std::uint64_t> inbound_streams() const noexcept;

  // Takes a pending ACK datagram for packets received since the last call.
  // ACK Delay is measured from the arrival of the largest acknowledged packet
  // to `now_ms` and encoded in units of 2^ack_delay_exponent microseconds
  // (RFC 9000 section 19.3); `now_ms < 0` uses the steady clock. Once a peer
  // ACK_FREQUENCY frame has been applied, take_ack() returns nullopt until the
  // requested ack-eliciting threshold, max ACK delay or reordering threshold
  // is met.
  foundation::Result<std::optional<std::string>> take_ack(
      std::int64_t now_ms = -1);

  // draft-ietf-quic-ack-frequency: emits one protected ACK_FREQUENCY frame
  // requesting the peer's ACK policy. Sequence numbers start at 0 and increase
  // monotonically per call; the frame is ack-eliciting and retransmitted on
  // PTO until acknowledged. `max_ack_delay_us` must be below 2^14 ms.
  foundation::Result<std::string> send_ack_frequency(
      std::uint64_t ack_eliciting_threshold, std::uint64_t max_ack_delay_us,
      std::uint64_t reordering_threshold, std::int64_t now_ms = -1);
  // Next ACK_FREQUENCY sequence number this endpoint will use.
  std::uint64_t next_ack_frequency_sequence() const noexcept;
  // Peer request currently governing our ACK generation.
  QuicAckFrequencyState peer_ack_frequency() const noexcept;

  // Takes a pending flow-control / control datagram (MAX_DATA,
  // NEW_CONNECTION_ID, RETIRE_CONNECTION_ID, PATH_RESPONSE, etc.).
  foundation::Result<std::optional<std::string>> take_control(
      std::int64_t now_ms = -1);

  // Retransmits unacknowledged STREAM frames whose PTO has expired at `now_ms`
  // and flushes congestion-window- or pacing-deferred STREAM data.
  foundation::Result<std::vector<std::string>> retransmit(std::int64_t now_ms);

  // RFC 9221: sends an unreliable DATAGRAM frame. Requires both local and peer
  // max_datagram_frame_size to be set, and `data` to fit within both limits and
  // one QUIC packet. DATAGRAM frames are never retransmitted.
  foundation::Result<std::vector<std::string>> send_datagram(
      std::string_view data);
  // Takes received DATAGRAM payloads in arrival order.
  foundation::Result<std::vector<std::string>> take_datagrams();

  // RFC 9001 section 4.1.1 / 4.6: 1-RTT CRYPTO stream used for post-handshake
  // TLS messages (e.g. NewSessionTicket). send_crypto() emits protected packets
  // carrying CRYPTO frames (retransmitted on PTO until acknowledged);
  // take_crypto() returns newly reassembled contiguous peer CRYPTO bytes
  // (empty string when none are ready).
  foundation::Result<std::vector<std::string>> send_crypto(
      std::string_view data, std::int64_t now_ms = -1);
  foundation::Result<std::string> take_crypto();

  // 0-RTT early-data helpers: 0-RTT and 1-RTT share the application data
  // packet number space (RFC 9000 section 12.3), so received 0-RTT packet
  // numbers are recorded for 1-RTT ACK generation. Early stream bytes received
  // in 0-RTT packets are seeded into the stream RX state (flow-control checked)
  // and a client that sent early bytes on a stream seeds its TX offset so
  // subsequent 1-RTT data continues at the right offset.
  void note_early_packet_number(std::uint64_t packet_number,
                                std::int64_t now_ms = -1);
  // 0-RTT and 1-RTT share one ECN count space (RFC 9000 section 13.4.1);
  // adds ECN markings observed on processed 0-RTT packets to the 1-RTT counts.
  void note_early_ecn_counts(std::uint64_t ect0, std::uint64_t ect1,
                             std::uint64_t ce);
  void seed_stream_tx_offset(std::uint64_t stream_id, std::uint64_t offset);
  foundation::Result<void> seed_stream_rx(std::uint64_t stream_id,
                                          std::uint64_t offset,
                                          std::string_view data, bool fin);

  // RFC 9000 section 9: switches the outgoing Destination Connection ID and
  // emits a PATH_CHALLENGE to validate the new path. The peer answers with a
  // PATH_RESPONSE (read via take_control()), which this connection matches to
  // mark the path validated.
  // Short-header DCID length must be 1..20 bytes; receive side matches any
  // issued local CID length using AEAD authentication.
  foundation::Result<std::string> migrate_to(
      std::string new_dcid, std::int64_t now_ms = -1);

  // RFC 9000 section 9 NAT rebinding: signals that packets arrived from a new
  // peer address while the Connection ID stayed the same. Queues a fresh
  // PATH_CHALLENGE to validate the new path (returns its protected datagram,
  // or nullopt if a challenge for another path is already in flight). The
  // caller must not switch the UDP destination address until path_validated()
  // becomes true after the peer's matching PATH_RESPONSE arrives. An in-flight
  // PATH_CHALLENGE is retransmitted on PTO backoff by retransmit() until the
  // matching PATH_RESPONSE is received (RFC 9000 section 9.4).
  foundation::Result<std::optional<std::string>> on_peer_address_change(
      std::int64_t now_ms = -1);
  bool rebinding_detected() const noexcept;
  bool path_validated() const noexcept;
  // Number of PATH_CHALLENGE retransmissions for the current validation.
  int path_challenge_retries() const noexcept;
  // Unacknowledged NEW_/RETIRE_CONNECTION_ID frames tracked for PTO.
  std::size_t pending_cid_frames() const noexcept;

  // RFC 9000 section 10.3 Stateless Reset. receive_packet() detects an
  // undecryptable short-header packet whose trailing 16 bytes match a known
  // peer reset token, silently closes the connection and reports success with
  // 0 frames; stateless_reset_received() then returns true.
  bool stateless_reset_received() const noexcept;
  // 16-byte Stateless Reset token assigned to our initial SCID.
  std::string local_stateless_reset_token() const noexcept;
  // RFC 9000 section 10.3.1: builds a Stateless Reset packet in response to an
  // undecryptable short-header `triggering_packet`. Returns nullopt when the
  // triggering packet is too short (<= 21 bytes) or not short-header form.
  foundation::Result<std::optional<std::string>> stateless_reset_for(
      std::string_view triggering_packet) const;

  // RFC 9000 section 5.1.1: issues a new local connection ID to the peer via
  // NEW_CONNECTION_ID (sequence numbers start at 1; seq 0 is the initial
  // SCID). Returns one protected short-header datagram carrying the frame.
  foundation::Result<std::string> issue_connection_id(
      std::string connection_id, std::string reset_token,
      std::uint64_t retire_prior_to = 0U, std::int64_t now_ms = -1);

  // RFC 9000 section 19.16: retires a peer-issued connection ID, switches the
  // outgoing DCID to another active CID from the peer pool if necessary, and
  // queues RETIRE_CONNECTION_ID for take_control(). Returns the new DCID.
  foundation::Result<std::string> retire_connection_id(
      std::uint64_t sequence_number);

  // Switches outgoing DCID to the next available peer CID and queues
  // RETIRE_CONNECTION_ID for the previously used DCID. Returns the new DCID.
  foundation::Result<std::string> rotate_peer_dcid();

  std::uint64_t current_peer_dcid_sequence() const noexcept;
  // Active peer-issued CIDs available for migration (RFC 9000 section 9.3),
  // ordered by sequence number; retired CIDs are excluded.
  std::vector<std::string> peer_connection_ids() const noexcept;
  // Active locally issued CIDs (seq 0 = initial SCID first), including CIDs
  // the remote peer may use as the Destination Connection ID when migrating.
  std::vector<std::string> issued_connection_ids() const noexcept;

  QuicCongestionStats congestion_stats() const noexcept;
  QuicEcnStats ecn_stats() const noexcept;
  QuicPmtudStats pmtud_stats() const noexcept;
  // ECN codepoint to set in the IP header of outgoing datagrams.
  QuicEcnCodepoint outgoing_ecn_codepoint() const noexcept;
  // False when ECN is disabled or an ACK_ECN validation failure turned it off.
  bool ecn_active() const noexcept;
  // Earliest timestamp (>= effective `now_ms`) at which the BBR pacing token
  // bucket holds credit for one full-sized STREAM packet. Returns `now_ms`
  // when pacing is inactive (NewReno/CUBIC) or credit is already sufficient;
  // cwnd availability additionally depends on ACKs arriving via receive_packet.
  std::int64_t next_pacing_time_ms(std::int64_t now_ms) const noexcept;
  std::string current_dcid() const noexcept;
  std::uint64_t next_packet_number() const noexcept;
  bool closed() const noexcept;
  // Initiates close (RFC 9000 section 10): emits a protected CONNECTION_CLOSE
  // datagram (transport type 0x1C, or application type 0x1D when application_close
  // is true), records close info and marks the connection closed (idempotent).
  foundation::Result<std::vector<std::string>> close(
      std::uint64_t error_code = 0, std::string_view reason = {},
      bool application_close = false);
  bool peer_closed() const noexcept;  // received CONNECTION_CLOSE from peer
  std::uint64_t close_error_code() const noexcept;
  std::string close_reason() const noexcept;
  // True when idle_timeout_ms > 0, connection is open and at least one packet
  // has been sent/received with an explicit now_ms, and now_ms - last_activity
  // >= idle_timeout_ms. `now_ms < 0` uses the steady clock.
  bool idle_timed_out(std::int64_t now_ms) const noexcept;
  std::uint64_t peer_max_data() const noexcept;
  std::uint64_t peer_max_stream_data() const noexcept;
  // Per-stream peer-advertised send limit (initial value for unopened streams).
  std::uint64_t stream_peer_max_data(std::uint64_t stream_id) const noexcept;
  QuicFlowControlStats flow_stats() const noexcept;

  // RFC 9001 section 6 Key Update on 1-RTT packets. Enabled by supplying the
  // current 1-RTT TLS traffic secrets (32 bytes each for SHA-256 cipher suites);
  // subsequent generations derive via HKDF-Expand-Label("quic ku") keeping the
  // header protection key unchanged. Incoming packets whose Key Phase bit has
  // flipped and decrypt with the next-generation read keys automatically advance
  // read keys and update local send keys to the matching phase before ACKs are
  // generated. Consecutive local initiations are gated on receiving an ACK for a
  // packet sent with the current write keys.
  foundation::Result<void> enable_key_updates(std::string current_read_secret,
                                             std::string current_write_secret);
  bool key_updates_enabled() const noexcept;
  bool key_phase() const noexcept;          // current outgoing Key Phase bit
  bool key_update_pending() const noexcept; // awaiting ACK of current-phase packet
  std::uint64_t key_update_count() const noexcept;  // completed KU generations
  // Switches outgoing write keys to the next generation, flips the Key Phase bit
  // and immediately emits a short-header PING packet protected with the new keys
  // so the peer learns the new phase promptly. Retransmissions also use the new
  // write keys with fresh packet numbers.
  foundation::Result<std::vector<std::string>> initiate_key_update(
      std::int64_t now_ms = -1);

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace apparch::platform
