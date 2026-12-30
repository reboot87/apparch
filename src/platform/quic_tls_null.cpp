// Stub QUIC TLS 1.3 session for SChannel and no-TLS builds: TLS 1.3 over QUIC
// CRYPTO requires OpenSSL's TLS state machine, custom extensions and keylog
// callback. Transport parameter wire helpers live in quic_tls_params.cpp and
// work on every backend.

#include "platform/quic_tls.hpp"

namespace apparch::platform {

bool quic_tls_available() noexcept { return false; }

struct QuicTlsSession::Impl {};

QuicTlsSession::QuicTlsSession() = default;
QuicTlsSession::~QuicTlsSession() = default;
QuicTlsSession::QuicTlsSession(QuicTlsSession&&) noexcept = default;
QuicTlsSession& QuicTlsSession::operator=(QuicTlsSession&&) noexcept = default;

foundation::Result<QuicTlsSession> QuicTlsSession::create(
    QuicTlsOptions options) {
  (void)options;
  return foundation::Error(
      foundation::ErrorCode::kNotConfigured,
      "QUIC TLS 1.3 requires the OpenSSL TLS backend");
}

foundation::Result<std::vector<std::string>> QuicTlsSession::start(
    std::int64_t now_ms) {
  (void)now_ms;
  return foundation::Error(foundation::ErrorCode::kNotConfigured,
                           "QUIC TLS 1.3 is not available");
}

foundation::Result<std::vector<std::string>> QuicTlsSession::receive(
    std::string_view datagram, std::int64_t now_ms, QuicEcnCodepoint ecn) {
  (void)datagram;
  (void)now_ms;
  (void)ecn;
  return foundation::Error(foundation::ErrorCode::kNotConfigured,
                           "QUIC TLS 1.3 is not available");
}

foundation::Result<std::vector<std::string>> QuicTlsSession::retransmit(
    std::int64_t now_ms) {
  (void)now_ms;
  return std::vector<std::string>{};
}

foundation::Result<std::vector<std::string>> QuicTlsSession::send_stream(
    std::uint64_t stream_id, std::string_view data, bool fin,
    std::int64_t now_ms) {
  (void)stream_id;
  (void)data;
  (void)fin;
  (void)now_ms;
  return foundation::Error(foundation::ErrorCode::kNotConfigured,
                           "QUIC TLS 1.3 is not available");
}

foundation::Result<QuicStreamData> QuicTlsSession::read_stream(
    std::uint64_t stream_id) {
  (void)stream_id;
  return foundation::Error(foundation::ErrorCode::kNotConfigured,
                           "QUIC TLS 1.3 is not available");
}

std::vector<std::uint64_t> QuicTlsSession::inbound_streams() const noexcept {
  return {};
}

foundation::Result<std::vector<std::string>> QuicTlsSession::reset_stream(
    std::uint64_t stream_id, std::uint64_t error_code,
    std::int64_t final_size, std::int64_t now_ms) {
  (void)stream_id;
  (void)error_code;
  (void)final_size;
  (void)now_ms;
  return foundation::Error(foundation::ErrorCode::kNotConfigured,
                           "QUIC TLS 1.3 is not available");
}

foundation::Result<std::vector<std::string>> QuicTlsSession::stop_sending(
    std::uint64_t stream_id, std::uint64_t error_code,
    std::int64_t now_ms) {
  (void)stream_id;
  (void)error_code;
  (void)now_ms;
  return foundation::Error(foundation::ErrorCode::kNotConfigured,
                           "QUIC TLS 1.3 is not available");
}

bool QuicTlsSession::stream_reset_sent(std::uint64_t stream_id) const noexcept {
  (void)stream_id;
  return false;
}

bool QuicTlsSession::stream_reset_received(
    std::uint64_t stream_id) const noexcept {
  (void)stream_id;
  return false;
}

std::uint64_t QuicTlsSession::stream_reset_error_code(
    std::uint64_t stream_id) const noexcept {
  (void)stream_id;
  return 0U;
}

bool QuicTlsSession::stop_sending_sent(std::uint64_t stream_id) const noexcept {
  (void)stream_id;
  return false;
}

bool QuicTlsSession::stop_sending_received(
    std::uint64_t stream_id) const noexcept {
  (void)stream_id;
  return false;
}

std::uint64_t QuicTlsSession::stop_sending_error_code(
    std::uint64_t stream_id) const noexcept {
  (void)stream_id;
  return 0U;
}

std::size_t QuicTlsSession::pending_stream_control_frames() const noexcept {
  return 0U;
}

foundation::Result<std::vector<std::string>> QuicTlsSession::increase_max_streams(
    std::uint64_t bidi_limit, std::uint64_t uni_limit, std::int64_t now_ms) {
  (void)bidi_limit;
  (void)uni_limit;
  (void)now_ms;
  return foundation::Error(foundation::ErrorCode::kNotConfigured,
                           "QUIC TLS 1.3 is not available");
}

std::vector<std::string> QuicTlsSession::take_new_tokens() { return {}; }

std::string QuicTlsSession::issued_new_token() const noexcept { return {}; }

foundation::Result<std::vector<std::string>> QuicTlsSession::take_aux_datagrams() {
  return std::vector<std::string>{};
}

QuicCongestionStats QuicTlsSession::congestion_stats() const noexcept {
  return QuicCongestionStats{};
}

QuicHandshakeLossStats QuicTlsSession::handshake_loss_stats() const noexcept {
  return QuicHandshakeLossStats{};
}

QuicHandshakeCongestionStats QuicTlsSession::handshake_congestion_stats()
    const noexcept {
  return QuicHandshakeCongestionStats{};
}

QuicAmplificationStats QuicTlsSession::anti_amplification_stats() const noexcept {
  return QuicAmplificationStats{};
}

QuicFlowControlStats QuicTlsSession::flow_stats() const noexcept {
  return QuicFlowControlStats{};
}

std::string QuicTlsSession::current_dcid() const { return {}; }

foundation::Result<std::vector<std::string>> QuicTlsSession::send_datagram(
    std::string_view data) {
  (void)data;
  return foundation::Error(foundation::ErrorCode::kNotConfigured,
                           "QUIC TLS 1.3 is not available");
}

foundation::Result<std::vector<std::string>> QuicTlsSession::take_datagrams() {
  return std::vector<std::string>{};
}

QuicEcnStats QuicTlsSession::ecn_stats() const noexcept { return {}; }

QuicEcnCodepoint QuicTlsSession::outgoing_ecn_codepoint() const noexcept {
  return QuicEcnCodepoint::kNotEct;
}

std::string QuicTlsSession::resumption_session() const { return {}; }

bool QuicTlsSession::session_resumed() const noexcept { return false; }

foundation::Result<std::vector<std::string>> QuicTlsSession::send_early_data(
    std::string_view data, bool fin, std::int64_t now_ms) {
  (void)data;
  (void)fin;
  (void)now_ms;
  return foundation::Error(foundation::ErrorCode::kNotConfigured,
                           "QUIC TLS 1.3 is not available");
}

bool QuicTlsSession::early_data_accepted() const noexcept { return false; }

bool QuicTlsSession::early_data_ready() const noexcept { return false; }

bool QuicTlsSession::coalesce_packets_enabled() const noexcept { return false; }

std::size_t QuicTlsSession::max_datagram_size() const noexcept { return 0U; }

foundation::Result<std::vector<std::string>> QuicTlsSession::send_early_stream(
    std::uint64_t stream_id, std::string_view data, bool fin,
    std::int64_t now_ms) {
  (void)stream_id;
  (void)data;
  (void)fin;
  (void)now_ms;
  return foundation::Error(foundation::ErrorCode::kNotConfigured,
                           "QUIC TLS 1.3 is not available");
}

foundation::Result<std::string> QuicTlsSession::read_early_stream(
    std::uint64_t stream_id) {
  (void)stream_id;
  return foundation::Error(foundation::ErrorCode::kNotConfigured,
                           "QUIC TLS 1.3 is not available");
}

std::vector<std::uint64_t> QuicTlsSession::early_streams() const noexcept {
  return {};
}

foundation::Result<std::vector<std::string>> QuicTlsSession::close(
    std::uint64_t error_code, std::string_view reason, bool application_close) {
  (void)error_code;
  (void)reason;
  (void)application_close;
  return std::vector<std::string>{};
}

bool QuicTlsSession::connected() const noexcept { return false; }

bool QuicTlsSession::handshake_done_sent() const noexcept { return false; }

bool QuicTlsSession::handshake_done_received() const noexcept { return false; }

bool QuicTlsSession::handshake_keys_discarded() const noexcept { return false; }

std::string QuicTlsSession::alpn() const { return {}; }

std::string QuicTlsSession::peer_certificate_sha256_hex() const { return {}; }

std::string QuicTlsSession::peer_public_key_sha256_hex() const { return {}; }

foundation::Result<std::vector<std::string>> QuicTlsSession::initiate_key_update(
    std::int64_t now_ms) {
  (void)now_ms;
  return foundation::Error(foundation::ErrorCode::kNotConfigured,
                           "QUIC TLS 1.3 is not available");
}

bool QuicTlsSession::key_phase() const noexcept { return false; }

bool QuicTlsSession::key_update_pending() const noexcept { return false; }

std::uint64_t QuicTlsSession::key_update_count() const noexcept { return 0U; }

foundation::Result<std::vector<std::string>> QuicTlsSession::migrate_to(
    std::string new_dcid, std::int64_t now_ms) {
  (void)new_dcid;
  (void)now_ms;
  return foundation::Error(foundation::ErrorCode::kNotConfigured,
                           "QUIC TLS 1.3 is not available");
}

foundation::Result<std::optional<std::string>>
QuicTlsSession::on_peer_address_change(std::int64_t now_ms) {
  (void)now_ms;
  return foundation::Error(foundation::ErrorCode::kNotConfigured,
                           "QUIC TLS 1.3 is not available");
}

bool QuicTlsSession::rebinding_detected() const noexcept { return false; }

bool QuicTlsSession::path_validated() const noexcept { return false; }

int QuicTlsSession::path_challenge_retries() const noexcept { return 0; }

std::size_t QuicTlsSession::pending_cid_frames() const noexcept { return 0U; }

bool QuicTlsSession::stateless_reset_received() const noexcept { return false; }

std::string QuicTlsSession::local_stateless_reset_token() const { return {}; }

foundation::Result<std::optional<std::string>>
QuicTlsSession::stateless_reset_for(std::string_view triggering_packet) const {
  (void)triggering_packet;
  return foundation::Error(foundation::ErrorCode::kNotConfigured,
                           "QUIC TLS 1.3 is not available");
}

foundation::Result<std::vector<std::string>> QuicTlsSession::issue_connection_id(
    std::string connection_id, std::string reset_token,
    std::uint64_t retire_prior_to, std::int64_t now_ms) {
  (void)connection_id;
  (void)reset_token;
  (void)retire_prior_to;
  (void)now_ms;
  return foundation::Error(foundation::ErrorCode::kNotConfigured,
                           "QUIC TLS 1.3 is not available");
}

foundation::Result<std::vector<std::string>> QuicTlsSession::retire_connection_id(
    std::uint64_t sequence_number) {
  (void)sequence_number;
  return foundation::Error(foundation::ErrorCode::kNotConfigured,
                           "QUIC TLS 1.3 is not available");
}

foundation::Result<std::vector<std::string>> QuicTlsSession::rotate_peer_dcid() {
  return foundation::Error(foundation::ErrorCode::kNotConfigured,
                           "QUIC TLS 1.3 is not available");
}

std::uint64_t QuicTlsSession::current_peer_dcid_sequence() const noexcept {
  return 0U;
}

std::vector<std::string> QuicTlsSession::peer_connection_ids() const noexcept {
  return {};
}

std::vector<std::string> QuicTlsSession::local_connection_ids() const noexcept {
  return {};
}

const QuicTransportParameters& QuicTlsSession::local_transport_parameters()
    const noexcept {
  static const QuicTransportParameters kDefault;
  return kDefault;
}

std::optional<QuicTransportParameters> QuicTlsSession::peer_transport_parameters()
    const {
  return std::nullopt;
}

std::string QuicTlsSession::initial_dcid() const { return {}; }

std::string QuicTlsSession::local_scid() const { return {}; }

std::string QuicTlsSession::peer_scid() const { return {}; }

bool QuicTlsSession::closed() const noexcept { return true; }

bool QuicTlsSession::peer_closed() const noexcept { return false; }

bool QuicTlsSession::retry_used() const noexcept { return false; }

std::string QuicTlsSession::last_error() const { return {}; }

bool QuicTlsSession::handshake_timed_out(std::int64_t now_ms) const noexcept {
  (void)now_ms;
  return false;
}

}  // namespace apparch::platform
