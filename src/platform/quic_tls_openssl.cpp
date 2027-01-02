// OpenSSL TLS 1.3 handshake adapter for QUIC v1 (RFC 9001 section 4 / 5 / 7).
//
// OpenSSL's stream TLS 1.3 state machine runs over an in-memory custom BIO.
// Outgoing TLS records written by OpenSSL (BIO bwrite) are converted back into
// raw handshake message bytes for QUIC CRYPTO frames at the Initial (plaintext
// ClientHello/ServerHello) or Handshake (AEAD-decrypted inner 0x16 records)
// encryption levels. Incoming contiguous CRYPTO stream bytes per level are
// wrapped back into TLS records (plaintext 0x16 for Initial, AEAD-encrypted
// 0x17 with inner 0x16 using the peer's handshake secret for Handshake) and fed
// to OpenSSL's BIO read callback. Traffic secrets arrive via OpenSSL's public
// SSL_CTX_set_keylog_callback and are expanded into QUIC "quic key"/"quic iv"/
// "quic hp" keys (RFC 9001 section 5.1). QUIC transport parameters ride in
// custom TLS extension 57 (0x0039) via SSL_CTX_add_custom_ext. Application
// streams after the handshake are delegated to an internal QuicConnection
// keyed with the 1-RTT traffic secrets.

#include "platform/quic_tls.hpp"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#endif

#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/hmac.h>
#include <openssl/params.h>
#include <openssl/opensslv.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/tls1.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <deque>
#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "foundation/text/checksum.hpp"
#include "platform/detail/tls_openssl_revocation.hpp"
#include "platform/detail/tls_policy.hpp"

namespace apparch::platform {

namespace {

using foundation::Error;
using foundation::ErrorCode;
using foundation::Result;

constexpr std::uint64_t kQuicTpExtensionType = 57U;  // 0x0039 RFC 9000
constexpr std::size_t kMaxCryptoStreamBytes = 16U * 1024U * 1024U;
constexpr std::size_t kTlsMaxPlaintextRecord = 16384U;

Error invalid_error(const char* text) {
  return Error(ErrorCode::kInvalidArgument, std::string("QUIC TLS: ") + text);
}

Error format_error(const char* text) {
  return Error(ErrorCode::kFormat, std::string("QUIC TLS: ") + text);
}

Error tls_error(const std::string& detail) {
  return Error(ErrorCode::kExternal, "QUIC TLS handshake failed: " + detail);
}

std::string ssl_error_text() {
  std::string out;
  for (int i = 0; i < 8; ++i) {
    const unsigned long code = ERR_get_error();
    if (code == 0U) break;
    char buffer[256] = {};
    ERR_error_string_n(code, buffer, sizeof(buffer));
    if (!out.empty()) out += "; ";
    out += buffer;
  }
  return out.empty() ? std::string("OpenSSL error (no error code)") : out;
}

std::int64_t steady_now_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

int ex_data_index() {
  static const int index =
      SSL_get_ex_new_index(0L, nullptr, nullptr, nullptr, nullptr);
  return index;
}

int hex_digit(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

bool decode_hex(std::string_view hex_text, std::string* out) {
  if (hex_text.empty() || hex_text.size() % 2U != 0U) return false;
  out->clear();
  out->reserve(hex_text.size() / 2U);
  for (std::size_t i = 0; i < hex_text.size(); i += 2U) {
    const int hi = hex_digit(hex_text[i]);
    const int lo = hex_digit(hex_text[i + 1U]);
    if (hi < 0 || lo < 0) return false;
    out->push_back(static_cast<char>((hi << 4) | lo));
  }
  return true;
}

std::string random_cid(std::size_t size) {
  std::string out(size, '\0');
  if (RAND_bytes(reinterpret_cast<unsigned char*>(&out[0]),
                 static_cast<int>(size)) != 1) {
    // Fallback deterministic-ish entropy is not expected on OpenSSL; callers
    // may always supply an explicit SCID/DCID.
    for (std::size_t i = 0; i < size; ++i) {
      out[i] = static_cast<char>((steady_now_ms() >> (i * 7U)) & 0xFF);
    }
  }
  return out;
}

bool valid_cid_length(std::string_view cid, bool allow_empty) {
  if (cid.empty()) return allow_empty;
  return cid.size() <= 20U;
}

bool valid_alpn_list(const std::vector<std::string>& list) {
  for (const std::string& item : list) {
    if (item.empty() || item.size() > 255U) return false;
  }
  return true;
}

std::string encode_alpn_wire(const std::vector<std::string>& protocols) {
  std::string wire;
  for (const std::string& id : protocols) {
    wire.push_back(static_cast<char>(id.size()));
    wire.append(id);
  }
  return wire;
}

Result<QuicKeys> derive_quic_keys(std::string_view traffic_secret) {
  QuicKeys keys;
  auto key = quic_hkdf_expand_label(traffic_secret, "quic key", {}, 16U);
  auto iv = quic_hkdf_expand_label(traffic_secret, "quic iv", {}, 12U);
  auto hp = quic_hkdf_expand_label(traffic_secret, "quic hp", {}, 16U);
  if (!key.ok()) return key.error();
  if (!iv.ok()) return iv.error();
  if (!hp.ok()) return hp.error();
  keys.key = std::move(key).take();
  keys.iv = std::move(iv).take();
  keys.hp = std::move(hp).take();
  return keys;
}

Result<std::string> derive_tls_record_material(std::string_view secret,
                                               std::size_t length) {
  return quic_hkdf_expand_label(secret, length == 16U ? "key" : "iv", {}, length);
}

std::string make_tls_record_nonce(const std::string& iv, std::uint64_t seq) {
  std::string nonce = iv;
  for (int i = 0; i < 8; ++i) {
    const auto shift = static_cast<unsigned>((7 - i) * 8);
    nonce[static_cast<std::size_t>(4 + i)] ^= static_cast<char>(
        (seq >> shift) & 0xFFU);
  }
  return nonce;
}

// Extracts the first PSK identity from a TLS 1.3 ClientHello handshake message
// (used on the server to check the 0-RTT replay cache before OpenSSL accepts
// early data).
bool parse_client_hello_psk_identity(std::string_view msg,
                                     std::string* identity) {
  if (msg.size() < 4U || static_cast<unsigned char>(msg[0]) != 0x01U) {
    return false;
  }
  const std::size_t body_len =
      (static_cast<std::size_t>(static_cast<unsigned char>(msg[1])) << 16) |
      (static_cast<std::size_t>(static_cast<unsigned char>(msg[2])) << 8) |
      static_cast<std::size_t>(static_cast<unsigned char>(msg[3]));
  if (msg.size() < 4U + body_len) return false;
  const std::string_view b = msg.substr(4U, body_len);
  std::size_t pos = 2U + 32U;  // legacy_version + random
  if (b.size() < pos + 1U) return false;
  const std::size_t sid_len = static_cast<unsigned char>(b[pos++]);
  if (b.size() < pos + sid_len + 2U) return false;
  pos += sid_len;
  const std::size_t cs_len =
      (static_cast<std::size_t>(static_cast<unsigned char>(b[pos])) << 8) |
      static_cast<std::size_t>(static_cast<unsigned char>(b[pos + 1U]));
  pos += 2U;
  if (b.size() < pos + cs_len + 1U) return false;
  pos += cs_len;
  const std::size_t cm_len = static_cast<unsigned char>(b[pos++]);
  if (b.size() < pos + cm_len + 2U) return false;
  pos += cm_len;
  const std::size_t ext_total =
      (static_cast<std::size_t>(static_cast<unsigned char>(b[pos])) << 8) |
      static_cast<std::size_t>(static_cast<unsigned char>(b[pos + 1U]));
  pos += 2U;
  if (b.size() < pos + ext_total) return false;
  const std::size_t ext_end = pos + ext_total;
  while (pos + 4U <= ext_end) {
    const std::size_t type =
        (static_cast<std::size_t>(static_cast<unsigned char>(b[pos])) << 8) |
        static_cast<std::size_t>(static_cast<unsigned char>(b[pos + 1U]));
    const std::size_t len =
        (static_cast<std::size_t>(static_cast<unsigned char>(b[pos + 2U])) << 8) |
        static_cast<std::size_t>(static_cast<unsigned char>(b[pos + 3U]));
    pos += 4U;
    if (pos + len > ext_end) return false;
    if (type == 41U) {  // pre_shared_key
      if (len < 2U) return false;
      const std::size_t ids_len =
          (static_cast<std::size_t>(static_cast<unsigned char>(b[pos])) << 8) |
          static_cast<std::size_t>(static_cast<unsigned char>(b[pos + 1U]));
      std::size_t p = pos + 2U;
      if (ids_len < 2U || p + ids_len > pos + len) return false;
      const std::size_t id_len =
          (static_cast<std::size_t>(static_cast<unsigned char>(b[p])) << 8) |
          static_cast<std::size_t>(static_cast<unsigned char>(b[p + 1U]));
      p += 2U;
      if (id_len == 0U || p + id_len > pos + len) return false;
      identity->assign(b.substr(p, id_len));
      return true;
    }
    pos += len;
  }
  return false;
}

bool ack_covers_pn(const QuicFrame& frame, std::uint64_t pn) {
  for (const QuicAckRange& r : frame.ack_ranges) {
    const std::uint64_t hi = r.largest;
    const std::uint64_t lo = r.ack_range_length <= hi ? hi - r.ack_range_length
                                                     : 0U;
    if (pn >= lo && pn <= hi) return true;
  }
  return frame.ack_ranges.empty() && pn == frame.largest_ack;
}

// Builds descending ACK ranges from a sorted ascending set of received PNs.
std::vector<QuicAckRange> build_ack_ranges(
    const std::set<std::uint64_t>& received, std::uint64_t* largest_out) {
  std::vector<QuicAckRange> ranges;
  if (received.empty()) return ranges;
  std::vector<std::pair<std::uint64_t, std::uint64_t>> intervals;  // [lo, hi]
  for (const std::uint64_t pn : received) {
    if (!intervals.empty() && pn == intervals.back().second + 1U) {
      intervals.back().second = pn;
    } else {
      intervals.emplace_back(pn, pn);
    }
  }
  for (auto it = intervals.rbegin(); it != intervals.rend(); ++it) {
    QuicAckRange r;
    r.largest = it->second;
    r.ack_range_length = it->second - it->first;
    ranges.push_back(r);
  }
  for (std::size_t i = 1U; i < ranges.size(); ++i) {
    const std::uint64_t prev_lo = ranges[i - 1U].largest -
                                  ranges[i - 1U].ack_range_length;
    const std::uint64_t cur_hi = ranges[i].largest;
    ranges[i].gap = prev_lo > cur_hi ? prev_lo - cur_hi - 2U : 0U;
  }
  if (largest_out != nullptr) *largest_out = ranges.front().largest;
  return ranges;
}

struct QuicTlsEngine {
  struct SentCrypto {
    std::uint64_t pn = 0U;
    std::uint64_t offset = 0U;
    std::string data;
    std::int64_t last_sent_ms = 0;
    int retries = 0;
  };

  struct EcnCounts {
    std::uint64_t ect0 = 0U;
    std::uint64_t ect1 = 0U;
    std::uint64_t ce = 0U;
  };

  struct LevelState {
    QuicKeys read_keys;
    QuicKeys write_keys;
    std::uint64_t next_pn = 0U;
    std::set<std::uint64_t> received_pns;
    std::uint64_t largest_rx_pn = 0U;
    bool has_rx_pn = false;
    std::map<std::uint64_t, char> crypto_rx;
    std::uint64_t crypto_rx_cursor = 0U;
    std::string crypto_tx;
    std::uint64_t crypto_tx_offset = 0U;
    std::vector<SentCrypto> unacked;
    EcnCounts ecn;  // RFC 9000 section 13.4.1 counts for this packet space
    // Receive time of the largest ACK-eliciting packet in `received_pns`, used
    // to encode ACK Delay (RFC 9000 section 19.3) and for time-threshold loss.
    std::uint64_t ack_largest_pn = 0U;
    std::int64_t ack_largest_rx_ms = 0;
    bool has_ack_largest = false;
    // RFC 9002 section 5.2/5.3/6.2: per-space RTT, loss detection and PTO.
    std::int64_t latest_rtt_ms = 0;
    std::int64_t smoothed_rtt_ms = 0;
    std::int64_t rttvar_ms = 0;
    std::int64_t min_rtt_ms = 0;
    bool has_rtt = false;
    int pto_count = 0;
    std::int64_t pto_deadline_ms = 0;
    bool has_pto_deadline = false;
    std::int64_t last_ack_eliciting_sent_ms = 0;
    // RFC 9002 section 6.2.2: PTO starts on the first ack-eliciting send of a
    // flight and restarts on a new ACK; intervening sends must not postpone it.
    bool pto_timer_armed = false;
    std::int64_t pto_armed_ms = 0;
    bool has_sent_ack_eliciting = false;
    std::uint64_t largest_sent_pn = 0U;
    bool has_sent_pn = false;
    std::map<std::uint64_t, std::int64_t> sent_times;
    std::map<std::uint64_t, std::uint64_t> sent_sizes;
    std::vector<SentCrypto> lost;
    std::uint64_t loss_packets = 0U;
    std::uint64_t pto_probes = 0U;
    // RFC 9002 section 7: independent congestion window and pacing per packet
    // number space (Initial / Handshake).
    std::uint64_t cwnd_bytes = 0U;
    std::uint64_t bytes_in_flight = 0U;
    bool in_recovery = false;
    std::int64_t recovery_end_ms = 0;
    std::int64_t pacing_tokens = 0;
    std::int64_t last_pacing_ms = 0;
    bool has_pacing_clock = false;
    std::uint64_t congestion_events = 0U;
    std::uint64_t cwnd_limited_packets = 0U;
    std::uint64_t pacing_limited_packets = 0U;
  };

  QuicTlsOptions options;
  EcnCounts early_ecn;  // shared 0-RTT / 1-RTT ECN counts before 1-RTT exists
  std::string initial_dcid;   // DCID used to derive Initial keys (changes after Retry)
  std::string original_dcid;  // ODCID: first client Initial DCID (Retry tag/TP)
  std::string local_scid;
  std::string peer_scid;
  std::string local_reset_token;  // 16-byte Stateless Reset token for our SCID
  std::string retry_scid;     // server Retry SCID / client's expected retry_source_connection_id
  std::string retry_token;    // address validation token (server issued / client echoed)
  std::string address_token_key;  // server HMAC secret for NEW_TOKEN / Initial tokens
  std::string issued_new_token;   // server token emitted via NEW_TOKEN
  std::vector<std::string> received_new_tokens;
  bool retry_used = false;    // Retry exchanged on this session
  // RFC 9000 section 8.1: server anti-amplification accounting until the
  // client's address is validated by a token or a Handshake/1-RTT packet.
  std::uint64_t unvalidated_rx_bytes = 0U;
  std::uint64_t unvalidated_tx_bytes = 0U;
  std::uint64_t amplification_limited_packets = 0U;
  bool client_address_validated = false;
  bool server_packet_seen = false;  // client processed a server Initial/Handshake
  bool handshake_confirmed = false;    // server: client ACKed a Handshake packet
  bool handshake_done_sent = false;    // server: HANDSHAKE_DONE emitted
  bool handshake_keys_discarded = false;  // client: dropped Handshake keys

  SSL_CTX* ctx = nullptr;
  SSL* ssl = nullptr;
  BIO* bio = nullptr;
  std::string ocsp_staple_der;  // server-side staple; outlives ctx/ssl

  LevelState levels[2];  // 0 = Initial, 1 = Handshake

  // TLS record bridge state.
  std::string in_bio;
  std::string record_buf;
  std::string tls_w_key, tls_w_iv;  // our handshake traffic key (for bwrite decrypt)
  std::string tls_r_key, tls_r_iv;  // peer handshake traffic key (for bread encrypt)
  std::uint64_t tls_w_seq = 0U;
  std::uint64_t tls_r_seq = 0U;

  std::string my_tp_buffer;
  QuicTransportParameters local_tp;
  std::optional<QuicTransportParameters> peer_tp;
  std::string tp_error;

  std::string one_rtt_read_secret, one_rtt_write_secret;
  // TLS 1.3 application (1-RTT) record protection for post-handshake messages
  // carried in 1-RTT CRYPTO frames (NewSessionTicket).
  std::string app_w_key, app_w_iv, app_r_key, app_r_iv;
  std::uint64_t app_w_seq = 0U;
  std::uint64_t app_r_seq = 0U;
  std::string crypto1_tx;
  std::string resumption_session;  // DER-encoded SSL_SESSION from NST
  int tickets_sent = 0;
  // 0-RTT early data state.
  std::string early_w_secret;       // client CLIENT_EARLY_TRAFFIC_SECRET
  QuicKeys early_write_keys;        // client QUIC 0-RTT packet keys
  std::string tls_early_w_key, tls_early_w_iv;
  std::uint64_t tls_early_w_seq = 0U;
  QuicKeys early_read_keys;         // server QUIC 0-RTT packet keys
  std::string tls_early_r_key, tls_early_r_iv;
  std::uint64_t tls_early_r_seq = 0U;
  bool early_data_offered = false;  // client wrote 0-RTT data
  bool early_data_ok = false;       // server accepted 0-RTT for this handshake
  bool early_dummy_fed = false;     // server fed minimal TLS early record
  std::string early_plain_written;  // client: TLS early record plaintext
  std::string early_stream_tx_data; // client: accumulated early stream 0 bytes
  bool early_stream_tx_fin = false;
  std::uint64_t early_stream_tx_offset = 0U;
  std::uint64_t early_next_pn = 0U;
  std::vector<std::uint64_t> early_pns_received;  // server received 0-RTT PNs
  std::vector<std::string> pending_zero_rtt;      // buffered raw 0-RTT packets
  struct EarlyStreamRx {
    std::map<std::uint64_t, char> bytes;
    bool fin = false;
  };
  std::map<std::uint64_t, EarlyStreamRx> early_stream_rx;  // server stream bytes
  std::map<std::uint64_t, std::uint64_t> early_fed_offset;  // server fed to TLS
  std::map<std::uint64_t, std::uint64_t> early_rx_cursor;   // server app RX
  std::map<std::uint64_t, std::uint64_t> early_stream_tx_offsets;  // client
  std::uint64_t largest_early_pn = 0U;
  bool early_phase_done = false;   // server finished SSL_read_early_data
  bool early_end_synthesized = false;
  bool ch_checked = false;         // server parsed ClientHello PSK identity
  std::string ch_bytes;
  std::uint64_t ch_next_offset = 0U;
  bool early_applied = false;      // 0-RTT state applied to one_rtt
  std::string last_error;
  bool key_derive_failed = false;
  bool failed = false;
  bool connected_flag = false;
  bool closed_flag = false;
  bool peer_closed_flag = false;
  bool stateless_reset_received_flag = false;
  bool started = false;
  std::int64_t start_ms = 0;

  std::unique_ptr<QuicConnection> one_rtt;
  std::deque<std::string> early_one_rtt;
  // Datagrams generated during setup_one_rtt_if_ready() (e.g. proactive
  // NEW_CONNECTION_ID frames), drained by finish_datagrams().
  std::vector<std::string> pending_local_packets;

  ~QuicTlsEngine() {
    if (ssl != nullptr) SSL_free(ssl);  // also frees bio via SSL_set_bio
    if (ctx != nullptr) SSL_CTX_free(ctx);
  }

  std::int64_t effective_now(std::int64_t now_ms) const {
    return now_ms < 0 ? steady_now_ms() : now_ms;
  }

  void fail(std::string message) {
    if (!failed) {
      failed = true;
      last_error = std::move(message);
    }
  }

  // ---- Custom OpenSSL BIO ----

  static int bio_write_cb(BIO* bio, const char* data, int len) {
    auto* eng = static_cast<QuicTlsEngine*>(BIO_get_data(bio));
    if (eng == nullptr || len <= 0) return -1;
    BIO_clear_retry_flags(bio);
    if (!eng->handle_ssl_write(data, static_cast<std::size_t>(len))) {
      return -1;
    }
    return len;
  }

  static int bio_read_cb(BIO* bio, char* out, int len) {
    auto* eng = static_cast<QuicTlsEngine*>(BIO_get_data(bio));
    if (eng == nullptr || out == nullptr || len <= 0) return -1;
    if (eng->in_bio.empty()) {
      BIO_set_retry_read(bio);
      return -1;
    }
    BIO_clear_retry_flags(bio);
    const std::size_t n = std::min(eng->in_bio.size(), static_cast<std::size_t>(len));
    std::memcpy(out, eng->in_bio.data(), n);
    eng->in_bio.erase(0U, n);
    return static_cast<int>(n);
  }

  static long bio_ctrl_cb(BIO*, int command, long, void*) {
    return command == BIO_CTRL_FLUSH ? 1L : 0L;
  }

  static BIO_METHOD* bio_method() {
    static std::unique_ptr<BIO_METHOD, void (*)(BIO_METHOD*)> method(
        []() -> BIO_METHOD* {
          BIO_METHOD* m = BIO_meth_new(BIO_TYPE_SOURCE_SINK, "apparch-quic-tls");
          if (m == nullptr) return nullptr;
          BIO_meth_set_write(m, bio_write_cb);
          BIO_meth_set_read(m, bio_read_cb);
          BIO_meth_set_ctrl(m, bio_ctrl_cb);
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
          BIO_meth_set_write_ex(
              m, [](BIO* b, const char* in, std::size_t inlen,
                    std::size_t* written) -> int {
                const int r = bio_write_cb(b, in, static_cast<int>(inlen));
                if (r > 0 && written != nullptr) *written = static_cast<std::size_t>(r);
                return r >= 0 ? 1 : 0;
              });
          BIO_meth_set_read_ex(
              m, [](BIO* b, char* out, std::size_t outlen,
                    std::size_t* readbytes) -> int {
                const int r = bio_read_cb(b, out, static_cast<int>(outlen));
                if (r > 0 && readbytes != nullptr) *readbytes = static_cast<std::size_t>(r);
                return r > 0 ? 1 : 0;
              });
#endif
          return m;
        }(),
        &BIO_meth_free);
    return method.get();
  }

  // ---- Custom TLS extension 57 (QUIC transport parameters) ----

  static int ext_add_cb(SSL*, unsigned int, unsigned int, const unsigned char** out,
                        std::size_t* outlen, X509*, std::size_t, int*, void* arg) {
    auto* eng = static_cast<QuicTlsEngine*>(arg);
    if (eng == nullptr) return 0;
    QuicTransportParameters params = eng->options.transport_parameters;
    params.initial_source_connection_id = eng->local_scid;
    if (eng->options.is_server) {
      params.original_destination_connection_id = eng->original_dcid;
      if (eng->retry_used) {
        params.retry_source_connection_id = eng->retry_scid;
      }
    }
    auto encoded = quic_encode_transport_parameters(params);
    if (!encoded.ok()) {
      eng->tp_error = encoded.error().message;
      return 0;
    }
    eng->local_tp = params;
    eng->my_tp_buffer = std::move(encoded).take();
    *out = reinterpret_cast<const unsigned char*>(eng->my_tp_buffer.data());
    *outlen = eng->my_tp_buffer.size();
    return 1;
  }

  static void ext_free_cb(SSL*, unsigned int, unsigned int, const unsigned char*,
                          void*) {}

  static int ext_parse_cb(SSL*, unsigned int, unsigned int context,
                          const unsigned char* in, std::size_t inlen, X509*,
                          std::size_t, int* al, void* arg) {
    auto* eng = static_cast<QuicTlsEngine*>(arg);
    if (eng == nullptr) return 0;
    if ((eng->options.is_server && (context & SSL_EXT_CLIENT_HELLO) == 0U) ||
        (!eng->options.is_server &&
         (context & SSL_EXT_TLS1_3_ENCRYPTED_EXTENSIONS) == 0U)) {
      eng->tp_error = "QUIC transport parameters received in wrong TLS context";
      if (al != nullptr) *al = 50;  // decode_error
      return 0;
    }
    auto parsed = quic_decode_transport_parameters(std::string_view(
        reinterpret_cast<const char*>(in), inlen));
    if (!parsed.ok()) {
      eng->tp_error = parsed.error().message;
      if (al != nullptr) *al = 50;
      return 0;
    }
    QuicTransportParameters tp = std::move(parsed).take();
    if (eng->options.is_server && tp.stateless_reset_token.has_value()) {
      // RFC 9000 section 18.2: only servers may send 0x02.
      eng->tp_error =
          "stateless_reset_token transport parameter is server-only";
      if (al != nullptr) *al = 47;  // illegal_parameter
      return 0;
    }
    if (!tp.initial_source_connection_id.has_value() ||
        (eng->peer_scid.empty() ||
         *tp.initial_source_connection_id != eng->peer_scid)) {
      eng->tp_error =
          "initial_source_connection_id does not match peer Source Connection ID";
      if (al != nullptr) *al = 47;  // illegal_parameter
      return 0;
    }
    if (!eng->options.is_server) {
      if (!tp.original_destination_connection_id.has_value() ||
          *tp.original_destination_connection_id != eng->original_dcid) {
        eng->tp_error =
            "original_destination_connection_id does not match Initial DCID";
        if (al != nullptr) *al = 47;
        return 0;
      }
      if (eng->retry_used) {
        if (!tp.retry_source_connection_id.has_value() ||
            *tp.retry_source_connection_id != eng->retry_scid) {
          eng->tp_error = "retry_source_connection_id does not match Retry SCID";
          if (al != nullptr) *al = 47;
          return 0;
        }
      } else if (tp.retry_source_connection_id.has_value() &&
                 !tp.retry_source_connection_id->empty()) {
        eng->tp_error = "unexpected retry_source_connection_id (no Retry)";
        if (al != nullptr) *al = 47;
        return 0;
      }
    }
    eng->peer_tp = std::move(tp);
    return 1;
  }

  static void keylog_cb(const SSL* ssl, const char* line) {
    auto* eng = static_cast<QuicTlsEngine*>(SSL_get_ex_data(ssl, ex_data_index()));
    if (eng == nullptr || line == nullptr) return;
    const std::string_view text(line);
    const std::size_t sp1 = text.find(' ');
    const std::size_t sp2 = text.rfind(' ');
    if (sp1 == std::string_view::npos || sp2 <= sp1) return;
    const std::string_view label = text.substr(0U, sp1);
    std::string secret;
    if (!decode_hex(text.substr(sp2 + 1U), &secret) || secret.size() != 32U) {
      return;
    }
    auto store_quic_and_record = [&](const std::string& sec, bool is_write) {
      auto qkeys = derive_quic_keys(sec);
      auto rkey = derive_tls_record_material(sec, 16U);
      auto riv = derive_tls_record_material(sec, 12U);
      if (!qkeys.ok() || !rkey.ok() || !riv.ok()) {
        eng->key_derive_failed = true;
        return;
      }
      if (is_write) {
        eng->levels[1].write_keys = std::move(qkeys).take();
        eng->tls_w_key = std::move(rkey).take();
        eng->tls_w_iv = std::move(riv).take();
        eng->tls_w_seq = 0U;
      } else {
        eng->levels[1].read_keys = std::move(qkeys).take();
        eng->tls_r_key = std::move(rkey).take();
        eng->tls_r_iv = std::move(riv).take();
        eng->tls_r_seq = 0U;
      }
    };

    const bool hs_write_label =
        label == (eng->options.is_server ? "SERVER_HANDSHAKE_TRAFFIC_SECRET"
                                         : "CLIENT_HANDSHAKE_TRAFFIC_SECRET");
    const bool hs_read_label =
        label == (eng->options.is_server ? "CLIENT_HANDSHAKE_TRAFFIC_SECRET"
                                         : "SERVER_HANDSHAKE_TRAFFIC_SECRET");
    const bool rtt_write_label =
        label == (eng->options.is_server ? "SERVER_TRAFFIC_SECRET_0"
                                         : "CLIENT_TRAFFIC_SECRET_0");
    const bool rtt_read_label =
        label == (eng->options.is_server ? "CLIENT_TRAFFIC_SECRET_0"
                                         : "SERVER_TRAFFIC_SECRET_0");
    const bool early_label = label == "CLIENT_EARLY_TRAFFIC_SECRET";
    if (hs_write_label) {
      store_quic_and_record(secret, true);
    } else if (hs_read_label) {
      store_quic_and_record(secret, false);
    } else if (rtt_write_label) {
      eng->one_rtt_write_secret = secret;
      auto k = derive_tls_record_material(secret, 16U);
      auto iv = derive_tls_record_material(secret, 12U);
      if (!k.ok() || !iv.ok()) {
        eng->key_derive_failed = true;
        return;
      }
      eng->app_w_key = std::move(k).take();
      eng->app_w_iv = std::move(iv).take();
      eng->app_w_seq = 0U;
    } else if (rtt_read_label) {
      eng->one_rtt_read_secret = secret;
      auto k = derive_tls_record_material(secret, 16U);
      auto iv = derive_tls_record_material(secret, 12U);
      if (!k.ok() || !iv.ok()) {
        eng->key_derive_failed = true;
        return;
      }
      eng->app_r_key = std::move(k).take();
      eng->app_r_iv = std::move(iv).take();
      eng->app_r_seq = 0U;
    } else if (early_label) {
      auto qkeys = derive_quic_keys(secret);
      auto rkey = derive_tls_record_material(secret, 16U);
      auto riv = derive_tls_record_material(secret, 12U);
      if (!qkeys.ok() || !rkey.ok() || !riv.ok()) {
        eng->key_derive_failed = true;
        return;
      }
      if (!eng->options.is_server) {
        eng->early_write_keys = std::move(qkeys).take();
        eng->tls_early_w_key = std::move(rkey).take();
        eng->tls_early_w_iv = std::move(riv).take();
        eng->tls_early_w_seq = 0U;
        eng->early_w_secret = secret;
      } else {
        eng->early_read_keys = std::move(qkeys).take();
        eng->tls_early_r_key = std::move(rkey).take();
        eng->tls_early_r_iv = std::move(riv).take();
        eng->tls_early_r_seq = 0U;
      }
    }
  }

  // Session ticket key callback using the shared 48-byte ticket key
  // (name[16] || hmac_key[16] || aes_key[16]) so tickets issued by one server
  // session can be resumed by another (RFC 5077 / RFC 8446).
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
  static int ticket_key_cb(SSL* ssl, unsigned char key_name[16],
                           unsigned char iv[EVP_MAX_IV_LENGTH],
                           EVP_CIPHER_CTX* ctx, EVP_MAC_CTX* hctx, int enc) {
    auto* eng =
        static_cast<QuicTlsEngine*>(SSL_get_ex_data(ssl, ex_data_index()));
    if (eng == nullptr || eng->options.session_ticket_key.size() != 48U) {
      return 0;
    }
    const std::string& k = eng->options.session_ticket_key;
    const auto* aes_key =
        reinterpret_cast<const unsigned char*>(k.data() + 32U);
    char* hmac_key = const_cast<char*>(k.data() + 16U);
    OSSL_PARAM params[3];
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_MAC_PARAM_KEY, hmac_key,
                                                  16U);
    params[1] = OSSL_PARAM_construct_utf8_string(
        OSSL_MAC_PARAM_DIGEST, const_cast<char*>("SHA256"), 0);
    params[2] = OSSL_PARAM_construct_end();
    if (enc == 1) {
      if (RAND_bytes(iv, 16) <= 0) return -1;
      std::memcpy(key_name, k.data(), 16U);
      if (EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), nullptr, aes_key, iv) !=
          1) {
        return -1;
      }
      if (EVP_MAC_CTX_set_params(hctx, params) != 1) return -1;
      return 1;
    }
    if (std::memcmp(key_name, k.data(), 16U) != 0) return 0;
    if (EVP_DecryptInit_ex(ctx, EVP_aes_128_cbc(), nullptr, aes_key, iv) !=
        1) {
      return -1;
    }
    if (EVP_MAC_CTX_set_params(hctx, params) != 1) return -1;
    return 1;
  }
#else
  static int ticket_key_cb(SSL* ssl, unsigned char key_name[16],
                           unsigned char iv[EVP_MAX_IV_LENGTH],
                           EVP_CIPHER_CTX* ctx, HMAC_CTX* hctx, int enc) {
    auto* eng =
        static_cast<QuicTlsEngine*>(SSL_get_ex_data(ssl, ex_data_index()));
    if (eng == nullptr || eng->options.session_ticket_key.size() != 48U) {
      return 0;
    }
    const std::string& k = eng->options.session_ticket_key;
    const auto* aes_key =
        reinterpret_cast<const unsigned char*>(k.data() + 32U);
    const auto* hmac_key =
        reinterpret_cast<const unsigned char*>(k.data() + 16U);
    if (enc == 1) {
      if (RAND_bytes(iv, 16) <= 0) return -1;
      std::memcpy(key_name, k.data(), 16U);
      if (EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), nullptr, aes_key, iv) !=
          1) {
        return -1;
      }
      if (HMAC_Init_ex(hctx, hmac_key, 16, EVP_sha256(), nullptr) != 1) {
        return -1;
      }
      return 1;
    }
    if (std::memcmp(key_name, k.data(), 16U) != 0) return 0;
    if (EVP_DecryptInit_ex(ctx, EVP_aes_128_cbc(), nullptr, aes_key, iv) !=
        1) {
      return -1;
    }
    if (HMAC_Init_ex(hctx, hmac_key, 16, EVP_sha256(), nullptr) != 1) {
      return -1;
    }
    return 1;
  }
#endif

  // Captures the client-side SSL_SESSION from a NewSessionTicket (RFC 8446
  // section 4.6.1) as DER bytes for resumption on a later connection.
  static int new_session_cb(SSL* ssl, SSL_SESSION* session) {
    auto* eng = static_cast<QuicTlsEngine*>(SSL_get_ex_data(ssl, ex_data_index()));
    if (eng != nullptr && !eng->options.is_server && session != nullptr) {
      unsigned char* der = nullptr;
      const int len = i2d_SSL_SESSION(session, &der);
      if (len > 0 && der != nullptr) {
        eng->resumption_session.assign(
            reinterpret_cast<const char*>(der), static_cast<std::size_t>(len));
      }
      if (der != nullptr) OPENSSL_free(der);
    }
    if (session != nullptr) SSL_SESSION_free(session);
    return 1;  // ownership taken
  }

  // ---- TLS record <-> QUIC CRYPTO bridge ----

  bool handle_ssl_write(const char* data, std::size_t len) {
    record_buf.append(data, len);
    std::size_t pos = 0U;
    while (record_buf.size() - pos >= 5U) {
      const auto* p = reinterpret_cast<const unsigned char*>(record_buf.data() + pos);
      const std::size_t rlen = (static_cast<std::size_t>(p[3]) << 8U) | p[4];
      if (record_buf.size() - pos < 5U + rlen) break;
      const std::string hdr = record_buf.substr(pos, 5U);
      const std::string body = record_buf.substr(pos + 5U, rlen);
      pos += 5U + rlen;
      const unsigned char type = p[0];
      if (type == 0x14U) {
        // RFC 8446 section 5 dummy ChangeCipherSpec is never sent as QUIC CRYPTO.
        continue;
      }
      if (type == 0x16U) {
        levels[0].crypto_tx.append(body);
      } else if (type == 0x17U) {
        // OpenSSL switches from handshake to application (1-RTT) keys after
        // Finished, and to early-data keys when writing 0-RTT records; try
        // each generation in order (AEAD authentication rejects wrong keys).
        std::string plain;
        int key_kind = -1;  // 0 = handshake, 1 = application, 2 = early data
        auto try_decrypt = [&](const std::string& key, const std::string& iv,
                               std::uint64_t seq, int kind) -> bool {
          if (key.size() != 16U || iv.size() != 12U) return false;
          auto dec = quic_aes128_gcm_decrypt(
              key, make_tls_record_nonce(iv, seq), hdr, body);
          if (!dec.ok()) return false;
          plain = std::move(dec).take();
          key_kind = kind;
          return true;
        };
        if (try_decrypt(tls_w_key, tls_w_iv, tls_w_seq, 0)) {
          ++tls_w_seq;
        } else if (try_decrypt(app_w_key, app_w_iv, app_w_seq, 1)) {
          ++app_w_seq;
        } else if (try_decrypt(tls_early_w_key, tls_early_w_iv, tls_early_w_seq,
                               2)) {
          ++tls_early_w_seq;
        } else {
          fail("failed to decrypt own TLS record");
          return false;
        }
        while (!plain.empty() && plain.back() == '\0') plain.pop_back();
        if (plain.empty()) {
          fail("empty TLS record inner content");
          return false;
        }
        const auto inner_type = static_cast<unsigned char>(plain.back());
        plain.pop_back();
        if (inner_type == 0x16U) {
          if (key_kind == 1) {
            crypto1_tx.append(plain);  // post-handshake (NewSessionTicket)
          } else if (key_kind == 2) {
            // RFC 9001 section 4.6.3: EndOfEarlyData is not used in QUIC; the
            // server synthesizes it locally for its TLS state machine.
          } else {
            levels[1].crypto_tx.append(plain);
          }
        } else if (inner_type == 0x17U) {
          if (key_kind == 2) {
            early_plain_written.append(plain);
          }
        } else if (inner_type == 0x15U) {
          fail("OpenSSL emitted a TLS alert during QUIC handshake");
          return false;
        }
      }
    }
    if (pos > 0U) record_buf.erase(0U, pos);
    return true;
  }

  void flush_crypto_to_tls() {
    // Level 0 (Initial): plaintext handshake messages wrapped in 0x16 records.
    {
      std::string chunk;
      while (levels[0].crypto_rx.count(levels[0].crypto_rx_cursor) != 0U) {
        chunk.push_back(levels[0].crypto_rx[levels[0].crypto_rx_cursor]);
        levels[0].crypto_rx.erase(levels[0].crypto_rx_cursor);
        ++levels[0].crypto_rx_cursor;
      }
      std::size_t off = 0U;
      while (off < chunk.size()) {
        const std::size_t n = std::min(chunk.size() - off, kTlsMaxPlaintextRecord);
        const std::string_view piece(chunk.data() + off, n);
        const auto len16 = static_cast<std::uint16_t>(n);
        std::string hdr = {char(0x16), char(0x03), char(0x03),
                           static_cast<char>(len16 >> 8U),
                           static_cast<char>(len16 & 0xFFU)};
        in_bio.append(hdr);
        in_bio.append(piece);
        off += n;
      }
    }
    // Level 1 (Handshake): wrap into 0x17 encrypted records using peer's
    // handshake secret (our read secret) so OpenSSL can decrypt them.
    if (!tls_r_key.empty()) {
      std::string chunk;
      while (levels[1].crypto_rx.count(levels[1].crypto_rx_cursor) != 0U) {
        chunk.push_back(levels[1].crypto_rx[levels[1].crypto_rx_cursor]);
        levels[1].crypto_rx.erase(levels[1].crypto_rx_cursor);
        ++levels[1].crypto_rx_cursor;
      }
      std::size_t off = 0U;
      while (off < chunk.size()) {
        const std::size_t n = std::min(chunk.size() - off, kTlsMaxPlaintextRecord);
        std::string pt = chunk.substr(off, n);
        pt.push_back(char(0x16));  // inner content type: handshake
        const auto ct_len = static_cast<std::uint16_t>(pt.size() + kQuicAeadTagSize);
        std::string hdr = {char(0x17), char(0x03), char(0x03),
                           static_cast<char>(ct_len >> 8U),
                           static_cast<char>(ct_len & 0xFFU)};
        auto ct = quic_aes128_gcm_encrypt(tls_r_key,
                                          make_tls_record_nonce(tls_r_iv, tls_r_seq),
                                          hdr, pt);
        ++tls_r_seq;
        if (!ct.ok()) {
          fail("failed to synthesize inbound TLS record");
          return;
        }
        in_bio.append(hdr);
        in_bio.append(ct.value());
        off += n;
      }
    }
  }

  // ---- TLS context and SSL setup ----

  static int verify_allow_all_cb(int, X509_STORE_CTX*) { return 1; }

  bool load_cert_and_key() {
    const TlsOptions& t = options.tls;
    bool have_cert = false;
    if (!t.cert_file.empty()) {
      if (SSL_CTX_use_certificate_chain_file(ctx, t.cert_file.c_str()) != 1) {
        last_error = "failed to load certificate file: " + ssl_error_text();
        return false;
      }
      have_cert = true;
    } else if (!t.certificate_pem.empty()) {
      BIO* pem = BIO_new_mem_buf(t.certificate_pem.data(),
                                 static_cast<int>(t.certificate_pem.size()));
      if (pem == nullptr) return false;
      X509* cert = PEM_read_bio_X509(pem, nullptr, nullptr, nullptr);
      if (cert == nullptr || SSL_CTX_use_certificate(ctx, cert) != 1) {
        if (cert != nullptr) X509_free(cert);
        BIO_free(pem);
        last_error = "failed to load PEM certificate: " + ssl_error_text();
        return false;
      }
      X509_free(cert);
      // Additional PEM blocks (if any) become the extra chain.
      for (;;) {
        X509* extra = PEM_read_bio_X509(pem, nullptr, nullptr, nullptr);
        if (extra == nullptr) break;
        if (SSL_CTX_add_extra_chain_cert(ctx, extra) != 1) {
          X509_free(extra);
          BIO_free(pem);
          return false;
        }
      }
      ERR_clear_error();
      BIO_free(pem);
      have_cert = true;
    }

    bool have_key = false;
    if (!t.key_file.empty()) {
      if (SSL_CTX_use_PrivateKey_file(ctx, t.key_file.c_str(), SSL_FILETYPE_PEM) != 1) {
        last_error = "failed to load key file: " + ssl_error_text();
        return false;
      }
      have_key = true;
    } else if (!t.private_key_pem.empty()) {
      BIO* kb = BIO_new_mem_buf(t.private_key_pem.data(),
                                static_cast<int>(t.private_key_pem.size()));
      EVP_PKEY* key = kb != nullptr ? PEM_read_bio_PrivateKey(kb, nullptr, nullptr, nullptr) : nullptr;
      if (kb != nullptr) BIO_free(kb);
      if (key == nullptr || SSL_CTX_use_PrivateKey(ctx, key) != 1) {
        if (key != nullptr) EVP_PKEY_free(key);
        last_error = "failed to load private key: " + ssl_error_text();
        return false;
      }
      EVP_PKEY_free(key);
      have_key = true;
    }

    if (options.is_server && (!have_cert || !have_key)) {
      last_error = "server QUIC TLS requires a certificate and private key";
      return false;
    }
    if ((have_cert || have_key) && (!have_cert || !have_key ||
                                    SSL_CTX_check_private_key(ctx) != 1)) {
      last_error = "certificate/private key mismatch";
      return false;
    }
    return true;
  }

  bool load_trust() {
    const TlsOptions& t = options.tls;
    if (!t.ca_file.empty() &&
        SSL_CTX_load_verify_locations(ctx, t.ca_file.c_str(), nullptr) != 1) {
      last_error = "failed to load CA file: " + ssl_error_text();
      return false;
    }
    if (!t.ca_certificate_pem.empty()) {
      BIO* pem = BIO_new_mem_buf(t.ca_certificate_pem.data(),
                                 static_cast<int>(t.ca_certificate_pem.size()));
      if (pem == nullptr) return false;
      bool added = false;
      for (;;) {
        X509* cert = PEM_read_bio_X509(pem, nullptr, nullptr, nullptr);
        if (cert == nullptr) break;
        const bool ok = X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx), cert) == 1 ||
                        ERR_GET_REASON(ERR_peek_last_error()) ==
                            X509_R_CERT_ALREADY_IN_HASH_TABLE;
        ERR_clear_error();
        X509_free(cert);
        if (!ok) {
          BIO_free(pem);
          last_error = "failed to add CA PEM certificate";
          return false;
        }
        added = true;
      }
      ERR_clear_error();
      BIO_free(pem);
      if (!added) {
        last_error = "no valid certificate found in ca_certificate_pem";
        return false;
      }
    }
    if (t.verify_peer && t.ca_file.empty() && t.ca_certificate_pem.empty() &&
        SSL_CTX_set_default_verify_paths(ctx) != 1) {
      last_error = "failed to load default trust store";
      return false;
    }
    return true;
  }

  Result<void> setup_ssl() {
    const TlsOptions& t = options.tls;
    if (!valid_alpn_list(t.alpn_protocols)) {
      return invalid_error("alpn_protocols entries must be 1..255 bytes");
    }
    if (!valid_cid_length(local_scid, false) ||
        !valid_cid_length(options.dcid, true)) {
      return invalid_error("connection IDs must be at most 20 bytes");
    }
    if (options.max_packet_payload < 128U || options.initial_pto_ms <= 0) {
      return invalid_error("max_packet_payload must be >= 128 and PTO > 0");
    }
    if (t.revocation_policy == TlsRevocationPolicy::kRequired &&
        !t.verify_peer) {
      return invalid_error("revocation checking requires verify_peer");
    }
    if (t.revocation_policy != TlsRevocationPolicy::kOff && options.is_server &&
        !t.request_client_cert) {
      return invalid_error("server revocation policy requires mTLS");
    }

    if (options.tls.alpn_protocols.empty()) {
      options.tls.alpn_protocols = {"h3"};
    }

    ctx = SSL_CTX_new(options.is_server ? TLS_server_method() : TLS_client_method());
    if (ctx == nullptr) return tls_error("SSL_CTX_new failed: " + ssl_error_text());
    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
    if (SSL_CTX_set_ciphersuites(ctx, "TLS_AES_128_GCM_SHA256") != 1) {
      return tls_error("failed to set TLS 1.3 cipher suites");
    }
    // Tickets are issued explicitly after the handshake as 1-RTT CRYPTO frames
    // so the application record keys are active when OpenSSL writes them.
    SSL_CTX_set_num_tickets(ctx, 0);
    SSL_CTX_set_keylog_callback(ctx, keylog_cb);
    SSL_CTX_sess_set_new_cb(ctx, new_session_cb);
    if (options.is_server) {
      if (!options.session_ticket_key.empty()) {
        if (options.session_ticket_key.size() != 48U) {
          return invalid_error("session_ticket_key must be 48 bytes");
        }
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
        if (SSL_CTX_set_tlsext_ticket_key_evp_cb(ctx, ticket_key_cb) != 1) {
          return tls_error("failed to set session ticket key callback");
        }
#else
        if (SSL_CTX_set_tlsext_ticket_key_cb(ctx, ticket_key_cb) != 1) {
          return tls_error("failed to set session ticket key callback");
        }
#endif
      }
      if (options.max_early_data > 0U) {
        if (SSL_CTX_set_max_early_data(ctx, options.max_early_data) != 1) {
          return tls_error("failed to set max early data");
        }
        // Anti-replay is enforced by QuicEarlyDataReplayCache across server
        // sessions sharing the ticket key; OpenSSL's internal anti-replay
        // would make tickets single-use stateful (like SSL_OP_NO_TICKET).
        SSL_CTX_set_options(ctx, SSL_OP_NO_ANTI_REPLAY);
      }
    } else {
      // Clients allow early data up to the limit advertised by the ticket.
      SSL_CTX_set_max_early_data(ctx, 0xffffffffU);
      // Client session cache mode is required for new_session_cb to receive
      // the SSL_SESSION from post-handshake NewSessionTicket messages.
      SSL_CTX_set_session_cache_mode(
          ctx, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL_STORE);
    }

    // QUIC transport parameters (extension 57) are exchanged in every
    // handshake, including PSK resumption (RFC 9000 section 7.4), so the
    // extension must not be ignored on resumption.
    unsigned int ext_flags = SSL_EXT_CLIENT_HELLO |
                             SSL_EXT_TLS1_3_ENCRYPTED_EXTENSIONS;
    if (SSL_CTX_add_custom_ext(ctx, static_cast<unsigned int>(kQuicTpExtensionType),
                               ext_flags, ext_add_cb, ext_free_cb, this,
                               ext_parse_cb, this) != 1) {
      return tls_error("SSL_CTX_add_custom_ext(57) failed: " + ssl_error_text());
    }

    if (!load_cert_and_key()) return invalid_error(last_error.c_str());
    if (!load_trust()) return invalid_error(last_error.c_str());

    if (!options.is_server) {
      SSL_CTX_set_verify(ctx, t.verify_peer ? SSL_VERIFY_PEER : SSL_VERIFY_NONE, nullptr);
      if (!options.tls.alpn_protocols.empty()) {
        const std::string wire = encode_alpn_wire(options.tls.alpn_protocols);
        if (SSL_CTX_set_alpn_protos(ctx, reinterpret_cast<const unsigned char*>(wire.data()),
                                   static_cast<unsigned int>(wire.size())) != 0) {
          return invalid_error("client ALPN setup failed");
        }
      }
    } else {
      if (t.request_client_cert) {
        SSL_CTX_set_verify(ctx,
                           t.verify_peer
                               ? (SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT)
                               : SSL_VERIFY_PEER,
                           t.verify_peer ? nullptr : verify_allow_all_cb);
      } else {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);
      }
      SSL_CTX_set_alpn_select_cb(
          ctx,
          [](SSL*, const unsigned char** out, unsigned char* outlen,
             const unsigned char* in, unsigned int inlen, void* arg) -> int {
            const auto* protos = static_cast<const std::vector<std::string>*>(arg);
            if (protos == nullptr) return SSL_TLSEXT_ERR_ALERT_FATAL;
            for (const std::string& pref : *protos) {
              std::size_t pos = 0U;
              while (pos < inlen) {
                const std::size_t plen = in[pos++];
                if (plen > inlen - pos) break;
                if (plen == pref.size() &&
                    std::memcmp(in + pos, pref.data(), pref.size()) == 0) {
                  *out = in + pos;
                  *outlen = static_cast<unsigned char>(plen);
                  return SSL_TLSEXT_ERR_OK;
                }
                pos += plen;
              }
            }
            return SSL_TLSEXT_ERR_ALERT_FATAL;  // RFC 9001 no_application_protocol
          },
          const_cast<std::vector<std::string>*>(&options.tls.alpn_protocols));
    }

    ssl = SSL_new(ctx);
    if (ssl == nullptr) return tls_error("SSL_new failed");
    SSL_set_ex_data(ssl, ex_data_index(), this);
    std::string revocation_error;
    if (!detail::apply_revocation_policy(ctx, ssl,
                                         &options.tls.revocation_policy, t,
                                         !options.is_server,
                                         revocation_error)) {
      return invalid_error(revocation_error.c_str());
    }
    if (options.is_server &&
        (!t.ocsp_staple_der.empty() || !t.ocsp_staple_file.empty())) {
      std::string staple_error;
      if (!detail::load_ocsp_staple(t, ocsp_staple_der, staple_error) ||
          !detail::apply_server_ocsp_staple(ctx, &ocsp_staple_der,
                                             staple_error)) {
        return invalid_error(staple_error.c_str());
      }
    }
    if (options.is_server && options.max_early_data > 0U) {
      // SSL_new does not inherit the context max_early_data into the SSL
      // object; without this the issued ticket advertises 0 early data bytes.
      if (SSL_set_max_early_data(ssl, options.max_early_data) != 1) {
        return tls_error("failed to set SSL max early data");
      }
    }
    SSL_set_mode(ssl, SSL_MODE_AUTO_RETRY);

    BIO_METHOD* method = bio_method();
    if (method == nullptr) return tls_error("BIO_meth_new failed");
    bio = BIO_new(method);
    if (bio == nullptr) return tls_error("BIO_new failed");
    BIO_set_data(bio, this);
    BIO_set_init(bio, 1);
    SSL_set_bio(ssl, bio, bio);  // ssl owns bio

    if (!options.is_server && !options.resumption_session.empty()) {
      const auto* p = reinterpret_cast<const unsigned char*>(
          options.resumption_session.data());
      SSL_SESSION* sess = d2i_SSL_SESSION(
          nullptr, &p, static_cast<long>(options.resumption_session.size()));
      if (sess == nullptr) {
        return invalid_error("resumption_session is not a valid SSL_SESSION");
      }
      const int set_ok = SSL_set_session(ssl, sess);
      SSL_SESSION_free(sess);
      if (set_ok != 1) return tls_error("SSL_set_session failed");
    }

    if (!options.is_server && !options.tls.server_name.empty()) {
      const std::string name = options.tls.server_name;
      if (t.verify_peer &&
          X509_VERIFY_PARAM_set1_host(SSL_get0_param(ssl), name.c_str(), 0) != 1) {
        return tls_error("failed to set SNI hostname verification");
      }
      if (SSL_set_tlsext_host_name(ssl, name.c_str()) != 1) {
        return tls_error("failed to set SNI");
      }
    }

    if (!options.is_server) {
      if (!valid_cid_length(options.dcid, true)) return invalid_error("bad dcid");
      initial_dcid = options.dcid.empty() ? random_cid(8U) : options.dcid;
      original_dcid = initial_dcid;
      auto init_keys = quic_initial_keys(initial_dcid, kQuicVersion1);
      if (!init_keys.ok()) return init_keys.error();
      levels[0].write_keys = init_keys.value().client;
      levels[0].read_keys = init_keys.value().server;
    }
    return {};
  }

  void adopt_initial_dcid_for_server(const std::string& dcid) {
    if (original_dcid.empty()) original_dcid = dcid;
    if (initial_dcid == dcid && levels[0].read_keys.key.size() == 16U) return;
    initial_dcid = dcid;
    auto init_keys = quic_initial_keys(initial_dcid, kQuicVersion1);
    if (init_keys.ok()) {
      levels[0].write_keys = init_keys.value().server;
      levels[0].read_keys = init_keys.value().client;
    }
  }

  std::string current_long_dcid() const {
    if (!peer_scid.empty()) return peer_scid;
    return initial_dcid;  // server uses peer_scid before fallback; client initial
  }

  // ---- Packet emission (Initial and Handshake levels) ----

  Result<std::string> protect_level_packet(std::size_t level_idx,
                                           const std::string& frames_plain,
                                           std::uint64_t pn) const {
    const auto& ls = levels[level_idx];
    QuicHeader header;
    header.long_header = true;
    header.long_type = level_idx == 0U ? QuicLongPacketType::kInitial
                                      : QuicLongPacketType::kHandshake;
    header.version = kQuicVersion1;
    header.dcid = level_idx == 0U && options.is_server && peer_scid.empty()
                      ? initial_dcid
                      : current_long_dcid();
    header.scid = local_scid;
    header.packet_number = pn;
    header.token = (level_idx == 0U && !options.is_server) ? retry_token
                                                            : std::string();

    const std::size_t pn_len = quic_packet_number_length(pn, 0U);
    std::string payload = frames_plain;
    if (pn_len + payload.size() < 32U) {
      payload.append(32U - pn_len - payload.size(), '\0');
    }
    if (level_idx == 0U) {
      auto enc = quic_encode_header(header, pn_len, payload.size());
      if (!enc.ok()) return enc.error();
      const std::size_t projected = enc.value().bytes.size() + payload.size() + kQuicAeadTagSize;
      // RFC 9001 section 8.1: client Initial UDP datagrams carry at least 1200B.
      // Padding server Initial packets to >= 1200B is equally valid on loopback
      // and keeps header Length varint width unchanged (1200 fits in 2-byte varint).
      if (projected < 1200U) {
        payload.append(1200U - projected, '\0');
      }
    }
    return quic_protect(ls.write_keys, header, pn_len, payload);
  }

  // RFC 9000 section 12.2 send-side coalescing of datagrams emitted in one
  // API call. Long-header packets with a Length field share a UDP datagram
  // when they fit and carry the same DCID; short-header/Retry/VN packets
  // always terminate a datagram.
  Result<std::vector<std::string>> finish_datagrams(
      std::vector<std::string> in) {
    if (!pending_local_packets.empty()) {
      in.insert(in.begin(), pending_local_packets.begin(),
                pending_local_packets.end());
      pending_local_packets.clear();
    }
    std::vector<std::string> out;
    if (!options.coalesce_packets || in.empty()) {
      out = std::move(in);
    } else {
      const std::size_t limit = options.max_datagram_size != 0U
                                    ? options.max_datagram_size
                                    : 4U * options.max_packet_payload;
      auto merged = quic_coalesce_datagrams(in, limit);
      if (!merged.ok()) return merged.error();
      out = std::move(merged).take();
    }
    // RFC 9000 section 8.1: before validating the client address, a server
    // MUST NOT send more than three times the bytes received from that address.
    // Drop whole datagrams that would exceed the remaining budget.
    if (options.is_server && options.enforce_anti_amplification &&
        !client_address_validated) {
      const std::uint64_t allowed = 3ULL * unvalidated_rx_bytes;
      std::uint64_t budget =
          allowed > unvalidated_tx_bytes ? allowed - unvalidated_tx_bytes : 0U;
      std::size_t keep = 0U;
      for (; keep < out.size(); ++keep) {
        if (out[keep].size() > budget) {
          ++amplification_limited_packets;
          break;
        }
        budget -= out[keep].size();
        unvalidated_tx_bytes += out[keep].size();
      }
      // Packets discarded by the anti-amplification limit never reached the
      // wire; release their handshake congestion accounting.
      std::uint64_t dropped = 0U;
      for (std::size_t i = keep; i < out.size(); ++i) dropped += out[i].size();
      if (dropped > 0U) refund_handshake_bytes(dropped);
      out.resize(keep);
    }
    return out;
  }

  // ---- RFC 9002 per-space RTT, loss detection and PTO ----

  std::uint64_t handshake_mss() const {
    // RFC 9002 section 7.1 bases the initial window on the maximum datagram
    // size (1200 bytes minimum), independent of the injectable frame payload
    // budget used to force multi-packet flights in tests.
    return static_cast<std::uint64_t>(
        std::max<std::size_t>(1200U, options.max_packet_payload));
  }
  std::uint64_t handshake_initial_cwnd() const { return 10U * handshake_mss(); }
  std::uint64_t handshake_min_cwnd() const { return 2U * handshake_mss(); }
  std::uint64_t handshake_max_cwnd() const { return 64U * handshake_mss(); }

  void ensure_handshake_cc(LevelState& ls, std::int64_t now_ms) {
    if (ls.cwnd_bytes == 0U) ls.cwnd_bytes = handshake_initial_cwnd();
    if (!ls.has_pacing_clock) {
      ls.pacing_tokens = static_cast<std::int64_t>(ls.cwnd_bytes);
      ls.last_pacing_ms = now_ms;
      ls.has_pacing_clock = true;
    }
  }

  std::uint64_t handshake_pacing_rate(const LevelState& ls) const {
    // RFC 9002 section 7.4: before an RTT sample is available, pace using a
    // conservative initial RTT (33 ms) rather than the full PTO backoff.
    const std::int64_t interval =
        ls.has_rtt ? std::max<std::int64_t>(1, ls.smoothed_rtt_ms)
                   : std::min<std::int64_t>(
                         std::max<std::int64_t>(1, options.initial_pto_ms), 33);
    const std::uint64_t cwnd =
        ls.cwnd_bytes != 0U ? ls.cwnd_bytes : handshake_initial_cwnd();
    return static_cast<std::uint64_t>(
        (static_cast<unsigned long long>(cwnd) * 1000ULL) /
        static_cast<unsigned long long>(interval));
  }

  void refill_handshake_pacing(LevelState& ls, std::int64_t now_ms) {
    if (!options.enable_handshake_congestion_control ||
        !options.enable_handshake_pacing) {
      return;
    }
    ensure_handshake_cc(ls, now_ms);
    const std::int64_t elapsed =
        std::max<std::int64_t>(0, now_ms - ls.last_pacing_ms);
    ls.last_pacing_ms = now_ms;
    const std::uint64_t rate = handshake_pacing_rate(ls);
    const std::uint64_t added = static_cast<std::uint64_t>(
        (static_cast<unsigned long long>(rate) *
         static_cast<unsigned long long>(elapsed)) / 1000ULL);
    ls.pacing_tokens = std::min<std::int64_t>(
        static_cast<std::int64_t>(ls.cwnd_bytes),
        ls.pacing_tokens + static_cast<std::int64_t>(added));
  }

  bool allow_handshake_send(LevelState& ls, std::size_t packet_bytes,
                            std::int64_t now_ms, bool pto_probe, bool paced) {
    if (!options.enable_handshake_congestion_control) return true;
    ensure_handshake_cc(ls, now_ms);
    // RFC 9002 section 6.2.4: PTO probes are exempt from congestion control
    // and pacing, but still count toward bytes_in_flight via record_sent().
    if (pto_probe) return true;
    const std::uint64_t inflight = ls.bytes_in_flight;
    const std::uint64_t available =
        ls.cwnd_bytes > inflight ? ls.cwnd_bytes - inflight : 0U;
    if (packet_bytes > available) {
      ++ls.cwnd_limited_packets;
      return false;
    }
    if (paced && options.enable_handshake_pacing) {
      refill_handshake_pacing(ls, now_ms);
      const std::int64_t tokens = std::max<std::int64_t>(0, ls.pacing_tokens);
      if (packet_bytes > static_cast<std::size_t>(tokens)) {
        ++ls.pacing_limited_packets;
        return false;
      }
      ls.pacing_tokens -= static_cast<std::int64_t>(packet_bytes);
    }
    return true;
  }

  std::uint64_t release_handshake_bytes(LevelState& ls, std::uint64_t pn) {
    auto it = ls.sent_sizes.find(pn);
    if (it == ls.sent_sizes.end()) return 0U;
    const std::uint64_t released = it->second;
    ls.bytes_in_flight =
        ls.bytes_in_flight > released ? ls.bytes_in_flight - released : 0U;
    ls.sent_sizes.erase(it);
    return released;
  }

  // RFC 9002 section 7.3.2 / 7.4.2: at most one window reduction per RTT.
  void on_handshake_congestion_event(LevelState& ls, std::int64_t now_ms) {
    if (!options.enable_handshake_congestion_control) return;
    ensure_handshake_cc(ls, now_ms);
    const std::int64_t rtt =
        ls.has_rtt ? std::max<std::int64_t>(1, ls.smoothed_rtt_ms)
                   : std::max<std::int64_t>(1, options.initial_pto_ms);
    if (ls.in_recovery && now_ms < ls.recovery_end_ms) return;
    ls.cwnd_bytes =
        std::max<std::uint64_t>(ls.cwnd_bytes / 2U, handshake_min_cwnd());
    ++ls.congestion_events;
    ls.in_recovery = true;
    ls.recovery_end_ms = now_ms + rtt;
  }

  // Releases accounting for packets dropped by the server's anti-amplification
  // limit before they ever reached the wire.
  void refund_handshake_bytes(std::uint64_t dropped) {
    if (!options.enable_handshake_congestion_control) return;
    for (int lvl = 1; lvl >= 0 && dropped > 0U; --lvl) {
      auto& ls = levels[static_cast<std::size_t>(lvl)];
      if (ls.cwnd_bytes == 0U) continue;
      std::uint64_t remaining = dropped;
      while (remaining > 0U && !ls.sent_sizes.empty()) {
        auto it = std::prev(ls.sent_sizes.end());
        const std::uint64_t sz = it->second;
        ls.sent_sizes.erase(it);
        const std::uint64_t refund = std::min(remaining, sz);
        ls.bytes_in_flight =
            ls.bytes_in_flight > refund ? ls.bytes_in_flight - refund : 0U;
        remaining -= refund;
      }
      dropped = remaining;
    }
  }

  void record_sent(LevelState& ls, std::uint64_t pn, std::int64_t now_ms,
                   std::size_t packet_bytes = 0U) {
    ls.sent_times[pn] = now_ms;
    if (ls.sent_times.size() > 512U) ls.sent_times.erase(ls.sent_times.begin());
    if (packet_bytes > 0U) {
      ls.sent_sizes[pn] = static_cast<std::uint64_t>(packet_bytes);
      if (ls.sent_sizes.size() > 1024U) {
        ls.sent_sizes.erase(ls.sent_sizes.begin());
      }
      if (options.enable_handshake_congestion_control) {
        ensure_handshake_cc(ls, now_ms);
        ls.bytes_in_flight += static_cast<std::uint64_t>(packet_bytes);
      }
    }
    if (!ls.has_sent_pn || pn > ls.largest_sent_pn) {
      ls.largest_sent_pn = pn;
      ls.has_sent_pn = true;
    }
    ls.last_ack_eliciting_sent_ms = now_ms;
    if (!ls.pto_timer_armed) {
      ls.pto_timer_armed = true;
      ls.pto_armed_ms = now_ms;
    }
    ls.has_sent_ack_eliciting = true;
  }

  // RFC 9002 section 5.3: Initial/Handshake RTT samples never subtract ACK
  // Delay (max_ack_delay only applies to the Application Data space).
  void update_rtt_sample(LevelState& ls, std::int64_t latest_rtt) {
    latest_rtt = std::max<std::int64_t>(0, latest_rtt);
    ls.latest_rtt_ms = latest_rtt;
    if (!ls.has_rtt) {
      ls.smoothed_rtt_ms = latest_rtt;
      ls.rttvar_ms = latest_rtt / 2;
      ls.min_rtt_ms = latest_rtt;
      ls.has_rtt = true;
      return;
    }
    ls.rttvar_ms =
        (3 * ls.rttvar_ms +
         std::llabs(ls.smoothed_rtt_ms - latest_rtt)) / 4;
    ls.smoothed_rtt_ms = (7 * ls.smoothed_rtt_ms + latest_rtt) / 8;
    ls.min_rtt_ms = std::min(ls.min_rtt_ms, latest_rtt);
  }

  // RFC 9002 section 6.2.1: base PTO = smoothed_rtt + max(4*rttvar,
  // kGranularity) + max_ack_delay; max_ack_delay is 0 before 1-RTT.
  std::int64_t base_pto_ms(const LevelState& ls) const {
    if (!ls.has_rtt) return std::max<std::int64_t>(1, options.initial_pto_ms);
    return std::max<std::int64_t>(
        1, ls.smoothed_rtt_ms + std::max<std::int64_t>(4 * ls.rttvar_ms, 1));
  }

  // RFC 9002 section 5.2: loss_delay = kTimeThreshold * max(latest_rtt,
  // smoothed_rtt), kTimeThreshold = 9/8, floored by kGranularity (1 ms).
  // Before the first RTT sample, use the configured initial PTO as a bound.
  std::int64_t loss_delay_ms(const LevelState& ls) const {
    if (!ls.has_rtt) return std::max<std::int64_t>(1, options.initial_pto_ms);
    const std::int64_t rtt =
        std::max(ls.latest_rtt_ms, ls.smoothed_rtt_ms);
    return std::max<std::int64_t>(1, (9 * rtt + 7) / 8);
  }

  void detect_time_loss(LevelState& ls, std::int64_t now_ms) {
    if (!ls.has_sent_pn || !ls.has_rtt || ls.unacked.empty()) return;
    const std::int64_t delay = loss_delay_ms(ls);
    std::vector<SentCrypto> kept;
    kept.reserve(ls.unacked.size());
    bool lost_any = false;
    for (auto& s : ls.unacked) {
      if (s.pn < ls.largest_sent_pn &&
          now_ms - s.last_sent_ms >= delay) {
        release_handshake_bytes(ls, s.pn);
        ls.lost.push_back(std::move(s));
        ++ls.loss_packets;
        lost_any = true;
      } else {
        kept.push_back(std::move(s));
      }
    }
    ls.unacked = std::move(kept);
    if (lost_any) on_handshake_congestion_event(ls, now_ms);
  }

  Result<void> flush_lost_crypto(std::size_t level_idx,
                                 std::vector<std::string>* out,
                                 std::int64_t now_ms) {
    auto& ls = levels[level_idx];
    if (ls.write_keys.key.size() != 16U || ls.lost.empty()) return {};
    std::size_t flushed = 0U;
    for (; flushed < ls.lost.size() && flushed < 16U; ++flushed) {
      SentCrypto& s = ls.lost[flushed];
      QuicFrame cf;
      cf.type = static_cast<std::uint64_t>(QuicFrameType::kCrypto);
      cf.offset = s.offset;
      cf.data = s.data;
      auto encoded = quic_encode_frame(cf);
      if (!encoded.ok()) return encoded.error();
      const std::uint64_t pn = ls.next_pn;
      auto pkt = protect_level_packet(level_idx, encoded.value(), pn);
      if (!pkt.ok()) return pkt.error();
      // Loss retransmissions respect cwnd (but are not pacing-limited); PTO
      // probes bypass both.
      if (!allow_handshake_send(ls, pkt.value().size(), now_ms, false, false)) {
        break;
      }
      ++ls.next_pn;
      record_sent(ls, pn, now_ms, pkt.value().size());
      s.pn = pn;
      s.last_sent_ms = now_ms;
      ++s.retries;
      ls.unacked.push_back(std::move(s));
      out->push_back(std::move(pkt).take());
    }
    if (flushed > 0U) {
      ls.lost.erase(ls.lost.begin(), ls.lost.begin() + static_cast<std::ptrdiff_t>(flushed));
    }
    return {};
  }

  // RFC 9002 section 6.2: when the PTO timer expires with ack-eliciting
  // packets in flight, send up to two probe packets (oldest CRYPTO chunks,
  // padded with PING) and double the backoff.
  Result<void> fire_pto_probe(std::size_t level_idx,
                              std::vector<std::string>* out,
                              std::int64_t now_ms) {
    auto& ls = levels[level_idx];
    // Lost CRYPTO deferred by cwnd is still ack-eliciting data that needs
    // transmission; PTO probes are exempt from cwnd (RFC 9002 section 6.2.4).
    if (ls.write_keys.key.size() != 16U || !ls.has_sent_ack_eliciting ||
        (ls.unacked.empty() && ls.lost.empty())) {
      return {};
    }
    const std::int64_t backoff =
        base_pto_ms(ls) * (1LL << std::min<int>(std::max(ls.pto_count, 0), 10));
    if (ls.has_pto_deadline) {
      // RFC 9002 section 6.2.2: once a PTO fires, subsequent probes follow
      // the exponential backoff deadline independent of intervening loss
      // retransmissions (until an ACK resets the timer).
      if (now_ms < ls.pto_deadline_ms) return {};
    } else {
      const std::int64_t armed_ms =
          ls.pto_timer_armed ? ls.pto_armed_ms : ls.last_ack_eliciting_sent_ms;
      if (now_ms - armed_ms < backoff) return {};
    }
    struct ProbeTarget {
      SentCrypto* rec = nullptr;
      bool from_lost = false;
      std::size_t index = 0U;
    };
    std::vector<ProbeTarget> oldest;
    oldest.reserve(ls.unacked.size() + ls.lost.size());
    for (std::size_t i = 0U; i < ls.unacked.size(); ++i) {
      oldest.push_back(ProbeTarget{&ls.unacked[i], false, i});
    }
    for (std::size_t i = 0U; i < ls.lost.size(); ++i) {
      oldest.push_back(ProbeTarget{&ls.lost[i], true, i});
    }
    std::sort(oldest.begin(), oldest.end(),
              [](const ProbeTarget& a, const ProbeTarget& b) {
                return a.rec->offset < b.rec->offset;
              });
    std::set<std::size_t> consumed_lost;
    for (std::size_t i = 0U; i < 2U; ++i) {
      std::string frames;
      const ProbeTarget target =
          i < oldest.size() ? oldest[i] : ProbeTarget{};
      if (target.rec != nullptr) {
        QuicFrame cf;
        cf.type = static_cast<std::uint64_t>(QuicFrameType::kCrypto);
        cf.offset = target.rec->offset;
        cf.data = target.rec->data;
        auto encoded = quic_encode_frame(cf);
        if (!encoded.ok()) return encoded.error();
        frames = std::move(encoded.value());
      } else {
        QuicFrame ping;
        ping.type = static_cast<std::uint64_t>(QuicFrameType::kPing);
        auto encoded = quic_encode_frame(ping);
        if (!encoded.ok()) return encoded.error();
        frames = std::move(encoded.value());
      }
      const std::uint64_t pn = ls.next_pn;
      auto pkt = protect_level_packet(level_idx, frames, pn);
      if (!pkt.ok()) return pkt.error();
      // RFC 9002 section 6.2.4: PTO probes ignore cwnd and pacing. PING-only
      // probes carry no CRYPTO frame and are never ACK-tracked, so they do not
      // occupy bytes_in_flight.
      allow_handshake_send(ls, pkt.value().size(), now_ms, true, false);
      ++ls.next_pn;
      record_sent(ls, pn, now_ms,
                  target.rec != nullptr ? pkt.value().size() : 0U);
      if (target.rec != nullptr) {
        target.rec->pn = pn;
        target.rec->last_sent_ms = now_ms;
        ++target.rec->retries;
        if (target.from_lost) consumed_lost.insert(target.index);
      }
      out->push_back(std::move(pkt).take());
    }
    // Move lost CRYPTO sent as PTO probes back to unacked so ordinary loss
    // retransmission does not emit duplicates.
    if (!consumed_lost.empty()) {
      std::vector<SentCrypto> remaining;
      remaining.reserve(ls.lost.size());
      for (std::size_t i = 0U; i < ls.lost.size(); ++i) {
        if (consumed_lost.count(i) != 0U) {
          ls.unacked.push_back(std::move(ls.lost[i]));
        } else {
          remaining.push_back(std::move(ls.lost[i]));
        }
      }
      ls.lost = std::move(remaining);
    }
    ++ls.pto_count;
    ++ls.pto_probes;
    const std::int64_t next_backoff =
        base_pto_ms(ls) * (1LL << std::min<int>(std::max(ls.pto_count, 0), 10));
    ls.pto_deadline_ms = now_ms + next_backoff;
    ls.has_pto_deadline = true;
    return {};
  }

  void discard_handshake_space() {
    auto& ls = levels[1];
    ls.read_keys = QuicKeys{};
    ls.write_keys = QuicKeys{};
    ls.crypto_rx.clear();
    ls.crypto_rx_cursor = 0U;
    ls.crypto_tx.clear();
    ls.crypto_tx_offset = 0U;
    ls.received_pns.clear();
    ls.unacked.clear();
    ls.lost.clear();
    ls.sent_times.clear();
    ls.sent_sizes.clear();
    ls.bytes_in_flight = 0U;
    ls.in_recovery = false;
    ls.recovery_end_ms = 0;
    ls.has_pacing_clock = false;
    ls.pacing_tokens = 0;
    ls.has_ack_largest = false;
    ls.has_sent_pn = false;
    ls.has_sent_ack_eliciting = false;
    ls.has_pto_deadline = false;
    ls.pto_count = 0;
    ls.pto_timer_armed = false;
    ls.pto_armed_ms = 0;
    // RTT/min_rtt/loss/PTO counters are deliberately retained for diagnostics.
  }

  Result<void> emit_level(std::size_t level_idx, std::vector<std::string>* out,
                          std::int64_t now_ms) {
    auto& ls = levels[level_idx];
    if (ls.write_keys.key.size() != 16U) return {};
    if (ls.crypto_tx.empty() && ls.received_pns.empty()) return {};

    const std::size_t budget = options.max_packet_payload;
    while (!ls.crypto_tx.empty() || !ls.received_pns.empty()) {
      std::string frames_plain;
      if (!ls.received_pns.empty()) {
        QuicFrame ack;
        ack.type = options.ecn_enabled
                       ? static_cast<std::uint64_t>(QuicFrameType::kAckEcn)
                       : static_cast<std::uint64_t>(QuicFrameType::kAck);
        // RFC 9000 section 19.3: ACK Delay from the largest acknowledged
        // packet's arrival to this ACK, in 2^ack_delay_exponent us units.
        std::uint64_t delay_ms = 0U;
        if (ls.has_ack_largest) {
          const std::int64_t diff =
              std::max<std::int64_t>(0, now_ms - ls.ack_largest_rx_ms);
          delay_ms = static_cast<std::uint64_t>(
              std::min<std::int64_t>(diff, std::int64_t{1} << 40));
        }
        const unsigned shift = static_cast<unsigned>(
            std::min<std::uint64_t>(local_tp.ack_delay_exponent, 20U));
        ack.ack_delay = (delay_ms * 1000ULL) >> shift;
        ack.ack_ranges = build_ack_ranges(ls.received_pns, &ack.largest_ack);
        if (ack.type == static_cast<std::uint64_t>(QuicFrameType::kAckEcn)) {
          ack.ecn_ect0 = ls.ecn.ect0;
          ack.ecn_ect1 = ls.ecn.ect1;
          ack.ecn_ce = ls.ecn.ce;
        }
        auto encoded = quic_encode_frame(ack);
        if (!encoded.ok()) return encoded.error();
        frames_plain.append(encoded.value());
      }
      const std::size_t ack_frame_bytes = frames_plain.size();

      std::vector<std::pair<std::uint64_t, std::string>> chunks;
      std::size_t consumed = 0U;
      while (consumed < ls.crypto_tx.size()) {
        const std::size_t remain = ls.crypto_tx.size() - consumed;
        if (frames_plain.size() + 24U >= budget) break;
        const std::size_t chunk_n =
            std::min(remain, budget - frames_plain.size() - 24U);
        QuicFrame cf;
        cf.type = static_cast<std::uint64_t>(QuicFrameType::kCrypto);
        cf.offset = ls.crypto_tx_offset + consumed;
        cf.data = ls.crypto_tx.substr(consumed, chunk_n);
        auto encoded = quic_encode_frame(cf);
        if (!encoded.ok()) return encoded.error();
        if (!chunks.empty() &&
            frames_plain.size() + encoded.value().size() > budget) {
          break;
        }
        frames_plain.append(encoded.value());
        chunks.emplace_back(cf.offset, cf.data);
        consumed += chunk_n;
      }
      if (frames_plain.empty()) {
        return format_error("CRYPTO frame exceeds packet payload budget");
      }
      const bool has_crypto = !chunks.empty();
      const std::uint64_t pn = ls.next_pn;
      auto pkt = protect_level_packet(level_idx, frames_plain, pn);
      if (!pkt.ok()) return pkt.error();
      if (has_crypto &&
          !allow_handshake_send(ls, pkt.value().size(), now_ms, false, true)) {
        // Pure ACKs must never wait for congestion window or pacing credit.
        if (ack_frame_bytes > 0U) {
          auto ack_pkt = protect_level_packet(
              level_idx, frames_plain.substr(0U, ack_frame_bytes), pn);
          if (!ack_pkt.ok()) return ack_pkt.error();
          ++ls.next_pn;
          out->push_back(std::move(ack_pkt).take());
        }
        break;
      }
      ++ls.next_pn;
      record_sent(ls, pn, now_ms, has_crypto ? pkt.value().size() : 0U);
      ls.received_pns.clear();
      ls.has_ack_largest = false;
      ls.crypto_tx.erase(0U, consumed);
      ls.crypto_tx_offset += consumed;
      for (auto& c : chunks) {
        SentCrypto rec;
        rec.pn = pn;
        rec.offset = c.first;
        rec.data = std::move(c.second);
        rec.last_sent_ms = now_ms;
        ls.unacked.push_back(std::move(rec));
      }
      out->push_back(std::move(pkt).take());
    }
    return {};
  }

  void drain_one_rtt_aux(std::vector<std::string>* out,
                         std::int64_t now_ms = -1) {
    if (!one_rtt) return;
    auto a = one_rtt->take_ack(now_ms);
    if (a.ok() && a.value().has_value()) out->push_back(std::move(*a.value()));
    // Drain multiple control packets if >max_packet_payload frames queued.
    for (int i = 0; i < 8; ++i) {
      auto c = one_rtt->take_control();
      if (c.ok() && c.value().has_value()) {
        out->push_back(std::move(*c.value()));
      } else {
        break;
      }
    }
  }

  // ---- Post-handshake TLS (1-RTT CRYPTO: NewSessionTicket) ----

  void maybe_issue_session_ticket() {
    if (!options.is_server || !connected_flag || ssl == nullptr || failed) {
      return;
    }
    if (options.session_tickets <= 0 || tickets_sent >= options.session_tickets) {
      return;
    }
    if (options.max_early_data > 0U) {
      // A rejected 0-RTT attempt lowered the per-SSL limit; newly issued
      // tickets are fresh identities and carry the configured early-data limit.
      SSL_set_max_early_data(ssl, options.max_early_data);
    }
    if (SSL_new_session_ticket(ssl) == 1) {
      ++tickets_sent;
      // OpenSSL queues the NewSessionTicket; driving the state machine flushes
      // it into the BIO as a 1-RTT application-key record.
      SSL_do_handshake(ssl);
    }
  }

  Result<void> flush_crypto1(std::vector<std::string>* out) {
    if (crypto1_tx.empty() || !one_rtt) return {};
    auto emitted = one_rtt->send_crypto(crypto1_tx);
    if (!emitted.ok()) return emitted.error();
    crypto1_tx.clear();
    for (auto& pkt : emitted.value()) out->push_back(std::move(pkt));
    return {};
  }

  // Wraps reassembled 1-RTT CRYPTO bytes into a TLS 1.3 record encrypted with
  // the peer's application write key and drives OpenSSL to process the
  // post-handshake message (e.g. NewSessionTicket).
  Result<void> pump_post_handshake(std::int64_t now_ms) {
    (void)now_ms;
    if (!connected_flag || failed || !one_rtt) return {};
    auto crypto = one_rtt->take_crypto();
    if (!crypto.ok()) return crypto.error();
    if (crypto.value().empty()) return {};
    if (app_r_key.size() != 16U || app_r_iv.size() != 12U) {
      return format_error("1-RTT CRYPTO received before application read keys");
    }
    std::string pt = crypto.value();
    pt.push_back(static_cast<char>(0x16U));  // inner content type: handshake
    const auto ct_len =
        static_cast<std::uint16_t>(pt.size() + kQuicAeadTagSize);
    std::string hdr = {static_cast<char>(0x17U), static_cast<char>(0x03U),
                       static_cast<char>(0x03U),
                       static_cast<char>(ct_len >> 8U),
                       static_cast<char>(ct_len & 0xFFU)};
    auto ct = quic_aes128_gcm_encrypt(
        app_r_key, make_tls_record_nonce(app_r_iv, app_r_seq), hdr, pt);
    if (!ct.ok()) return ct.error();
    ++app_r_seq;
    in_bio.append(hdr);
    in_bio.append(ct.value());
    for (int iter = 0; iter < 8; ++iter) {
      unsigned char buf[256];
      const int r = SSL_read(ssl, buf, static_cast<int>(sizeof(buf)));
      if (r > 0) continue;  // TLS-level application data is unused in QUIC
      const int err = SSL_get_error(ssl, r);
      if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE ||
          err == SSL_ERROR_ZERO_RETURN) {
        break;
      }
      fail("post-handshake TLS processing failed: " + ssl_error_text());
      return tls_error(last_error);
    }
    return {};
  }

  // ---- TLS state machine ----

  Result<void> verify_peer_pins() {
    const auto& cert_pins = options.tls.pinned_certificate_sha256;
    const auto& spki_pins = options.tls.pinned_public_key_sha256;
    if (cert_pins.empty() && spki_pins.empty()) return {};
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    X509* cert = SSL_get1_peer_certificate(ssl);
#else
    X509* cert = SSL_get_peer_certificate(ssl);
#endif
    if (cert == nullptr) {
      fail("certificate/public-key pinning configured but peer sent no certificate");
      return Error(ErrorCode::kExternal, last_error);
    }
    auto fail_pin = [&](const char* msg) {
      std::string text = msg;
      text += ": ";
      text += last_error.empty() ? "pin digest mismatch" : last_error;
      last_error = text;
      failed = true;
      return Result<void>(Error(ErrorCode::kExternal, text));
    };
    if (!cert_pins.empty()) {
      unsigned char* der = nullptr;
      const int size = i2d_X509(cert, &der);
      if (size <= 0 || der == nullptr) {
        if (der != nullptr) OPENSSL_free(der);
        X509_free(cert);
        return fail_pin("failed to encode peer certificate for pinning");
      }
      const std::string hex = foundation::sha256_hex(std::string_view(
          reinterpret_cast<const char*>(der), static_cast<std::size_t>(size)));
      OPENSSL_free(der);
      if (!detail::pin_matches(hex, cert_pins)) {
        X509_free(cert);
        return fail_pin("peer certificate SHA-256 pin mismatch");
      }
    }
    if (!spki_pins.empty()) {
      EVP_PKEY* pkey = X509_get_pubkey(cert);
      unsigned char* der = nullptr;
      const int size = pkey != nullptr ? i2d_PUBKEY(pkey, &der) : -1;
      if (pkey != nullptr) EVP_PKEY_free(pkey);
      if (size <= 0 || der == nullptr) {
        if (der != nullptr) OPENSSL_free(der);
        X509_free(cert);
        return fail_pin("failed to encode peer public key for pinning");
      }
      const std::string hex = foundation::sha256_hex(std::string_view(
          reinterpret_cast<const char*>(der), static_cast<std::size_t>(size)));
      OPENSSL_free(der);
      if (!detail::pin_matches(hex, spki_pins)) {
        X509_free(cert);
        return fail_pin("peer public key (SPKI) SHA-256 pin mismatch");
      }
    }
    X509_free(cert);
    return {};
  }

  Result<void> drive_tls(std::int64_t now_ms) {
    if (failed) return tls_error(last_error);
    if (options.handshake_timeout_ms > 0 && !connected_flag &&
        now_ms - start_ms > options.handshake_timeout_ms) {
      last_error = "QUIC TLS handshake timed out";
      failed = true;
      return Error(ErrorCode::kIo, last_error);
    }
    if (connected_flag) return {};

    for (int iter = 0; iter < 32; ++iter) {
      maybe_check_client_hello();
      flush_crypto_to_tls();
      if (key_derive_failed) {
        fail("failed to derive QUIC keys from TLS traffic secret");
        return tls_error(last_error);
      }
      if (options.is_server && options.max_early_data > 0U && !early_phase_done) {
        // RFC 9001 section 4.6: drive the server through SSL_read_early_data so
        // OpenSSL accepts 0-RTT and emits the early_data extension in EE.
        for (int k = 0; k < 16; ++k) {
          unsigned char ebuf[4096];
          std::size_t readbytes = 0U;
          const int er =
              SSL_read_early_data(ssl, ebuf, sizeof(ebuf), &readbytes);
          if (er == SSL_READ_EARLY_DATA_SUCCESS) continue;
          if (er == SSL_READ_EARLY_DATA_FINISH) {
            early_phase_done = true;
            break;
          }
          const int err = SSL_get_error(ssl, er);
          if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
            return {};  // waiting for early data / handshake input
          }
          fail("early data handshake failed: " + ssl_error_text());
          return tls_error(last_error);
        }
        if (!early_phase_done) return {};
      }
      const int r = options.is_server ? SSL_accept(ssl) : SSL_connect(ssl);
      if (r == 1) {
        if (peer_tp == std::nullopt) {
          fail("peer did not send QUIC transport parameters");
          return tls_error(last_error);
        }
        const unsigned char* alpn_data = nullptr;
        unsigned int alpn_len = 0U;
        SSL_get0_alpn_selected(ssl, &alpn_data, &alpn_len);
        if (!options.tls.alpn_protocols.empty() && alpn_len == 0U) {
          fail("ALPN protocol was not negotiated (required for QUIC)");
          return tls_error(last_error);
        }
        auto pins = verify_peer_pins();
        if (!pins.ok()) return pins.error();
        connected_flag = true;
        return {};
      }
      const int reason = SSL_get_error(ssl, r);
      if (key_derive_failed) {
        fail("failed to derive QUIC keys from TLS traffic secret");
        return tls_error(last_error);
      }
      if (reason == SSL_ERROR_WANT_READ || reason == SSL_ERROR_WANT_WRITE) {
        return {};  // progress paused until more CRYPTO bytes arrive
      }
      std::string detail = !tp_error.empty() ? tp_error : ssl_error_text();
      if (!last_error.empty() &&
          (detail == "OpenSSL error (no error code)" || tp_error.empty())) {
        if (!last_error.empty() && last_error != detail) detail = last_error;
      }
      fail(detail);
      return tls_error(detail);
    }
    return {};
  }

  Result<void> setup_one_rtt_if_ready(std::int64_t now_ms = -1) {
    if (one_rtt || peer_tp == std::nullopt || peer_scid.empty()) return {};
    if (one_rtt_read_secret.empty() || one_rtt_write_secret.empty()) return {};
    auto rkeys = derive_quic_keys(one_rtt_read_secret);
    auto wkeys = derive_quic_keys(one_rtt_write_secret);
    if (!rkeys.ok() || !wkeys.ok()) {
      return tls_error("failed to derive 1-RTT QUIC keys");
    }

    QuicConnectionOptions qo;
    qo.is_server = options.is_server;
    qo.dcid = peer_scid;
    qo.scid = local_scid;
    qo.read_keys = std::move(rkeys).take();
    qo.write_keys = std::move(wkeys).take();
    qo.peer_max_data = peer_tp->initial_max_data;
    qo.peer_max_stream_data = peer_tp->initial_max_stream_data_bidi_remote;
    qo.max_data = options.transport_parameters.initial_max_data;
    qo.max_stream_data = options.transport_parameters.initial_max_stream_data_bidi_remote;
    qo.peer_max_stream_data_bidi_local =
        peer_tp->initial_max_stream_data_bidi_local;
    qo.peer_max_stream_data_bidi_remote =
        peer_tp->initial_max_stream_data_bidi_remote;
    qo.peer_max_stream_data_uni = peer_tp->initial_max_stream_data_uni;
    qo.max_stream_data_bidi_local =
        options.transport_parameters.initial_max_stream_data_bidi_local;
    qo.max_stream_data_bidi_remote =
        options.transport_parameters.initial_max_stream_data_bidi_remote;
    qo.max_stream_data_uni =
        options.transport_parameters.initial_max_stream_data_uni;
    qo.peer_max_streams_bidi = peer_tp->initial_max_streams_bidi;
    qo.peer_max_streams_uni = peer_tp->initial_max_streams_uni;
    qo.max_streams_bidi = local_tp.initial_max_streams_bidi;
    qo.max_streams_uni = local_tp.initial_max_streams_uni;
    qo.max_packet_payload = options.max_packet_payload;
    qo.max_datagram_frame_size = options.transport_parameters.max_datagram_frame_size;
    qo.peer_max_datagram_frame_size = peer_tp->max_datagram_frame_size;
    qo.active_connection_id_limit =
        std::max<std::uint64_t>(2U, peer_tp->active_connection_id_limit);
    qo.ack_delay_exponent = static_cast<std::uint8_t>(
        std::min<std::uint64_t>(local_tp.ack_delay_exponent, 20U));
    qo.peer_ack_delay_exponent = static_cast<std::uint8_t>(
        std::min<std::uint64_t>(peer_tp->ack_delay_exponent, 20U));
    qo.peer_max_ack_delay_ms =
        std::min<std::uint64_t>(peer_tp->max_ack_delay_ms, 16383U);
    // 0-RTT and 1-RTT share one packet number space (RFC 9000 section 12.3).
    qo.initial_packet_number = options.is_server ? 0U : early_next_pn;
    qo.ecn_enabled = options.ecn_enabled;
    qo.stateless_reset_token = local_reset_token;
    qo.peer_stateless_reset_token =
        peer_tp->stateless_reset_token.value_or(std::string{});
    auto conn = QuicConnection::create(std::move(qo));
    if (conn.ok() && options.ecn_enabled) {
      conn.value().note_early_ecn_counts(early_ecn.ect0, early_ecn.ect1,
                                         early_ecn.ce);
      early_ecn = EcnCounts{};
    }
    if (!conn.ok()) return conn.error();
    one_rtt = std::make_unique<QuicConnection>(std::move(conn).take());
    auto ku = one_rtt->enable_key_updates(one_rtt_read_secret, one_rtt_write_secret);
    if (!ku.ok()) return ku.error();
    for (const std::string& early : early_one_rtt) {
      auto rec = one_rtt->receive_packet(early);
      if (!rec.ok()) return rec.error();
    }
    early_one_rtt.clear();
    // RFC 9000 section 5.1.1 / 9.3: give the peer spare local connection IDs
    // so it can initiate an active migration to a fresh DCID. Respect both the
    // peer's advertised active_connection_id_limit and our own so the peer's
    // NEW_CONNECTION_ID validation never rejects the frames.
    if (options.is_server && options.proactive_connection_ids) {
      const std::uint64_t cid_limit = std::min<std::uint64_t>(
          std::max<std::uint64_t>(2U, peer_tp->active_connection_id_limit),
          std::max<std::uint64_t>(2U, local_tp.active_connection_id_limit));
      const std::size_t spare =
          std::min<std::size_t>(2U, static_cast<std::size_t>(cid_limit - 1U));
      for (std::size_t i = 0U; i < spare; ++i) {
        auto issued = one_rtt->issue_connection_id(
            random_cid(local_scid.size()), random_cid(16U));
        if (issued.ok()) {
          pending_local_packets.push_back(std::move(issued).take());
        }
      }
    }
    // RFC 9000 section 19.7: server issues one address validation token that
    // the client can reuse in Initial packets of later connections.
    if (options.is_server && options.issue_new_token && issued_new_token.empty()) {
      issued_new_token = quic_generate_address_token(
          address_token_key, effective_now(now_ms));
      auto token_pkt = one_rtt->issue_new_token(issued_new_token);
      if (token_pkt.ok()) {
        pending_local_packets.push_back(std::move(token_pkt).take());
      }
    }
    return {};
  }

  // ---- Frame handling ----

  Result<void> handle_handshake_frame(const QuicFrame& frame,
                                      std::size_t level_idx,
                                      std::int64_t now_ms) {
    if (frame.type == static_cast<std::uint64_t>(QuicFrameType::kPadding) ||
        frame.type == static_cast<std::uint64_t>(QuicFrameType::kPing)) {
      return {};
    }
    if (frame.type == static_cast<std::uint64_t>(QuicFrameType::kAck) ||
        frame.type == static_cast<std::uint64_t>(QuicFrameType::kAckEcn)) {
      auto& ls = levels[level_idx];
      if (frame.largest_ack >= ls.next_pn) {
        return format_error("ACK largest_ack exceeds sent packet number");
      }
      // RFC 9002 section 5.3: take an RTT sample when the largest acknowledged
      // packet was newly acknowledged. ACK Delay is excluded outside 1-RTT.
      bool sampled_largest = false;
      for (const auto& s : ls.unacked) {
        if (s.pn == frame.largest_ack) {
          update_rtt_sample(ls, now_ms - s.last_sent_ms);
          sampled_largest = true;
          break;
        }
      }
      const std::int64_t delay = loss_delay_ms(ls);
      // Approximate the time the peer received the largest acknowledged packet
      // as ACK arrival minus the fresh one-way-ish RTT sample of that packet.
      const std::int64_t largest_acked_peer_rx =
          now_ms - ls.latest_rtt_ms;
      std::vector<SentCrypto> kept;
      kept.reserve(ls.unacked.size());
      bool newly_acked = false;
      bool lost_any = false;
      std::uint64_t acked_bytes = 0U;
      for (auto& s : ls.unacked) {
        if (ack_covers_pn(frame, s.pn)) {
          newly_acked = true;
          acked_bytes += release_handshake_bytes(ls, s.pn);
          continue;
        }
        // RFC 9002 section 5.2: packet threshold (3) and time threshold
        // (9/8 * max(latest, smoothed)), only for packets with lower packet
        // numbers sent before the largest acknowledged packet was received.
        const bool packet_loss = frame.largest_ack >= s.pn + 3U;
        const bool time_loss =
            sampled_largest && s.pn < frame.largest_ack &&
            s.last_sent_ms + delay <= largest_acked_peer_rx;
        if (packet_loss || time_loss) {
          release_handshake_bytes(ls, s.pn);
          ls.lost.push_back(std::move(s));
          ++ls.loss_packets;
          lost_any = true;
        } else {
          kept.push_back(std::move(s));
        }
      }
      ls.unacked = std::move(kept);
      const bool ecn_ce =
          frame.type == static_cast<std::uint64_t>(QuicFrameType::kAckEcn) &&
          frame.ecn_ce > 0U;
      if (lost_any || ecn_ce) on_handshake_congestion_event(ls, now_ms);
      if (newly_acked) {
        if (!ls.in_recovery || now_ms >= ls.recovery_end_ms) {
          ls.in_recovery = false;
          if (options.enable_handshake_congestion_control) {
            ensure_handshake_cc(ls, now_ms);
            ls.cwnd_bytes = std::min(ls.cwnd_bytes + acked_bytes,
                                     handshake_max_cwnd());
          }
        }
        ls.pto_count = 0;
        ls.has_pto_deadline = false;
        ls.pto_timer_armed = false;
        ls.pto_armed_ms = 0;
      }
      return {};
    }
    if (frame.type == static_cast<std::uint64_t>(QuicFrameType::kCrypto)) {
      auto& ls = levels[level_idx];
      if (frame.offset > kMaxCryptoStreamBytes ||
          frame.data.size() > kMaxCryptoStreamBytes - frame.offset) {
        return format_error("CRYPTO stream offset exceeds limit");
      }
      for (std::size_t i = 0; i < frame.data.size(); ++i) {
        const std::uint64_t pos = frame.offset + i;
        if (pos < ls.crypto_rx_cursor) continue;
        ls.crypto_rx.emplace(pos, frame.data[i]);
      }
      return {};
    }
    if (frame.type == static_cast<std::uint64_t>(QuicFrameType::kConnectionClose) ||
        frame.type == static_cast<std::uint64_t>(QuicFrameType::kConnectionClose) + 1U) {
      peer_closed_flag = true;
      closed_flag = true;
      return {};
    }
    return format_error("frame type not permitted in Initial/Handshake packets");
  }

  struct Envelope {
    bool long_header = false;
    QuicLongPacketType long_type = QuicLongPacketType::kInitial;
    std::string dcid;
    std::string scid;
    std::string token;  // Initial only
    std::size_t pn_offset = 0U;
    std::size_t packet_end = 0U;
  };

  Result<Envelope> parse_envelope(std::string_view datagram, std::size_t pos) const {
    Envelope e;
    const std::size_t remain = datagram.size() - pos;
    if (remain < 1U) return format_error("empty packet");
    const auto first = static_cast<unsigned char>(datagram[pos]);
    if (first == 0x80U) return format_error("reserved version header");
    if ((first & 0x80U) == 0U) {
      e.long_header = false;
      e.pn_offset = pos + 1U + local_scid.size();
      e.packet_end = datagram.size();
      if (remain < 2U || e.pn_offset > datagram.size()) {
        return format_error("short header too short");
      }
      return e;
    }
    if ((first & 0x40U) == 0U) return format_error("fixed bit not set");
    if (remain < 7U) return format_error("long header too short");
    const std::size_t dcid_len = static_cast<unsigned char>(datagram[pos + 5U]);
    if (dcid_len > 20U || remain < 7U + dcid_len + 1U) {
      return format_error("invalid long header DCID");
    }
    e.long_header = true;
    e.long_type = static_cast<QuicLongPacketType>((first >> 4U) & 0x03U);
    std::size_t p = pos + 6U;
    e.dcid.assign(datagram.substr(p, dcid_len));
    p += dcid_len;
    const std::size_t scid_len = static_cast<unsigned char>(datagram[p++]);
    if (scid_len > 20U || p + scid_len > datagram.size()) {
      return format_error("invalid long header SCID");
    }
    e.scid.assign(datagram.substr(p, scid_len));
    p += scid_len;
    const auto lt = static_cast<std::uint8_t>(e.long_type);
    if (lt == static_cast<std::uint8_t>(QuicLongPacketType::kInitial)) {
      auto token_len = quic_decode_varint(datagram.substr(p));
      if (!token_len.ok()) return format_error("invalid Initial token length");
      p += token_len.value().second;
      if (token_len.value().first > datagram.size() - p) {
        return format_error("Initial token exceeds packet");
      }
      e.token.assign(datagram.substr(
          p, static_cast<std::size_t>(token_len.value().first)));
      p += static_cast<std::size_t>(token_len.value().first);
    }
    auto length = quic_decode_varint(datagram.substr(p));
    if (!length.ok()) return format_error("invalid long header Length");
    p += length.value().second;
    e.pn_offset = p;
    if (length.value().first > datagram.size() - p) {
      return format_error("QUIC packet Length exceeds datagram");
    }
    e.packet_end = p + static_cast<std::size_t>(length.value().first);
    return e;
  }

  Result<void> process_long_packet(const Envelope& env, std::string_view packet_bytes,
                                   std::int64_t now_ms) {
    (void)now_ms;
    if (env.long_type == QuicLongPacketType::kZeroRtt) {
      return format_error("0-RTT packets are not supported");
    }
    if (env.long_type == QuicLongPacketType::kRetry) {
      return format_error("Retry packets are only processed by clients");
    }
    if (env.dcid.size() > 20U || env.scid.empty()) {
      return format_error("invalid connection IDs in long header");
    }
    if (peer_scid.empty()) {
      peer_scid = env.scid;
    } else if (peer_scid != env.scid) {
      return format_error("peer SCID changed mid-handshake");
    }
    if (options.is_server && levels[0].read_keys.key.size() != 16U) {
      adopt_initial_dcid_for_server(env.dcid);
    }

    const std::size_t level_idx = env.long_type == QuicLongPacketType::kInitial ? 0U : 1U;
    auto& ls = levels[level_idx];
    if (ls.read_keys.key.size() != 16U) {
      // Handshake keys not installed yet; caller may deliver after Initial.
      return format_error("Handshake packet arrived before Handshake keys");
    }
    const std::uint64_t largest = ls.has_rx_pn ? ls.largest_rx_pn : 0U;
    auto decoded = quic_unprotect(ls.read_keys, packet_bytes, local_scid.size(), largest);
    if (!decoded.ok()) return decoded.error();
    // RFC 9000 section 8.1: an authenticated Handshake packet proves the
    // client received our Initial, so its address is considered validated.
    if (options.is_server && env.long_type == QuicLongPacketType::kHandshake) {
      client_address_validated = true;
    }
    const std::uint64_t pn = decoded.value().packet_number;
    if (!ls.has_rx_pn || pn > ls.largest_rx_pn) {
      ls.largest_rx_pn = pn;
      ls.has_rx_pn = true;
    }
    auto frames = quic_decode_frames(decoded.value().payload);
    if (!frames.ok()) return frames.error();
    bool ack_eliciting = false;
    for (const QuicFrame& f : frames.value()) {
      const std::uint64_t kAck = static_cast<std::uint64_t>(QuicFrameType::kAck);
      const std::uint64_t kAckEcn = static_cast<std::uint64_t>(QuicFrameType::kAckEcn);
      const std::uint64_t kPad = static_cast<std::uint64_t>(QuicFrameType::kPadding);
      const std::uint64_t kClose = static_cast<std::uint64_t>(QuicFrameType::kConnectionClose);
      if (f.type != kAck && f.type != kAckEcn && f.type != kPad &&
          f.type != kClose && f.type != kClose + 1U) {
        ack_eliciting = true;
      }
      auto r = handle_handshake_frame(f, level_idx, now_ms);
      if (!r.ok()) return r.error();
    }
    if (ack_eliciting) {
      const bool inserted = ls.received_pns.insert(pn).second;
      if (inserted && (!ls.has_ack_largest || pn > ls.ack_largest_pn)) {
        ls.ack_largest_pn = pn;
        ls.ack_largest_rx_ms = now_ms;
        ls.has_ack_largest = true;
      }
      if (ls.received_pns.size() > 2048U) ls.received_pns.erase(ls.received_pns.begin());
    }
    if (!options.is_server) server_packet_seen = true;
    return {};
  }

  // Pending undecryptable Handshake packets buffered until Handshake keys exist.
  std::vector<std::pair<Envelope, std::string>> pending_handshake_packets;

  Result<void> drain_pending_handshake(std::int64_t now_ms) {
    if (levels[1].read_keys.key.size() != 16U) return {};
    for (auto& item : pending_handshake_packets) {
      auto r = process_long_packet(item.first, item.second, now_ms);
      if (!r.ok()) return r.error();
    }
    pending_handshake_packets.clear();
    return {};
  }

  // ---- Retry (RFC 9000 section 8.1.2 / 17.2.5) ----

  // Server: answer an Initial that has no address validation token with a
  // Retry packet and remember the ODCID/token/Retry SCID for the follow-up
  // Initial. Initial keys are dropped so the next Initial adopts keys derived
  // from the Retry SCID (RFC 9001 section 5.2).
  Result<void> send_retry_for_initial(const Envelope& env,
                                      std::vector<std::string>* out) {
    if (env.scid.empty()) {
      return format_error("client Initial missing Source Connection ID");
    }
    original_dcid = env.dcid;
    retry_used = true;
    peer_scid = env.scid;
    retry_scid = random_cid(8U);
    for (int i = 0; i < 4 && retry_scid == original_dcid; ++i) {
      retry_scid = random_cid(8U);
    }
    if (retry_scid == original_dcid) {
      retry_scid[0] = static_cast<char>(retry_scid[0] ^ 0x01);
    }
    retry_token = random_cid(16U);
    local_scid = retry_scid;
    local_tp.initial_source_connection_id = retry_scid;
    local_tp.original_destination_connection_id = original_dcid;
    local_tp.retry_source_connection_id = retry_scid;
    initial_dcid.clear();
    levels[0] = LevelState{};
    auto pkt = quic_encode_retry_packet(original_dcid, peer_scid, retry_scid,
                                        retry_token);
    if (!pkt.ok()) return pkt.error();
    out->push_back(std::move(pkt).take());
    return {};
  }

  // Server: an Initial carrying an invalid token cannot trigger another Retry
  // (RFC 9000 section 8.1.2); close with INVALID_TOKEN (0x0B).
  Result<void> emit_initial_invalid_token_close(const Envelope& env,
                                                std::vector<std::string>* out) {
    if (levels[0].write_keys.key.size() != 16U) {
      adopt_initial_dcid_for_server(env.dcid);
    }
    QuicFrame cf;
    cf.type = static_cast<std::uint64_t>(QuicFrameType::kConnectionClose);
    cf.error_code = 0x0BU;  // INVALID_TOKEN (RFC 9000 section 20.1)
    cf.data = "invalid address validation token";
    auto encoded = quic_encode_frame(cf);
    if (!encoded.ok()) return encoded.error();
    const std::uint64_t pn = levels[0].next_pn++;
    auto pkt = protect_level_packet(0U, encoded.value(), pn);
    if (!pkt.ok()) return pkt.error();
    out->push_back(std::move(pkt).take());
    closed_flag = true;
    failed = true;
    last_error =
        "QUIC TLS: invalid address validation token (INVALID_TOKEN)";
    return {};
  }

  // Client: validate and apply a Retry packet. Returns true when accepted (new
  // Initial carrying the token emitted into `out`), false when discarded per
  // RFC 9000 section 17.2.5.2 / RFC 9001 section 5.8.
  Result<bool> handle_client_retry(const QuicRetryPacket& retry,
                                   std::string_view raw_packet,
                                   std::int64_t now_ms,
                                   std::vector<std::string>* out) {
    if (options.is_server) return false;
    if (retry_used || server_packet_seen) return false;
    if (retry.token.empty()) return false;
    if (retry.dcid != local_scid) return false;
    if (retry.scid.size() > 20U || retry.scid == original_dcid) return false;
    auto tag_ok = quic_verify_retry_integrity_tag(original_dcid, raw_packet);
    if (!tag_ok.ok()) return tag_ok.error();
    if (!tag_ok.value()) return false;

    retry_used = true;
    retry_scid = retry.scid;
    retry_token = retry.token;
    peer_scid = retry.scid;
    // RFC 9001 section 5.2: after Retry, Initial packet protection keys are
    // derived from the Retry SCID (the new Destination Connection ID).
    initial_dcid = retry.scid;
    auto keys = quic_initial_keys(initial_dcid, kQuicVersion1);
    if (!keys.ok()) return keys.error();
    levels[0].write_keys = keys.value().client;
    levels[0].read_keys = keys.value().server;
    // Re-queue the ClientHello CRYPTO bytes for retransmission with the token
    // while keeping the packet number space running (RFC 9000 section 17.2.5.3).
    std::string restored;
    std::uint64_t first_offset = levels[0].crypto_tx_offset;
    if (!levels[0].unacked.empty()) {
      std::sort(levels[0].unacked.begin(), levels[0].unacked.end(),
                [](const SentCrypto& a, const SentCrypto& b) {
                  return a.offset < b.offset;
                });
      first_offset = levels[0].unacked.front().offset;
      for (const SentCrypto& s : levels[0].unacked) restored.append(s.data);
    }
    restored.append(levels[0].crypto_tx);
    levels[0].crypto_tx = std::move(restored);
    levels[0].crypto_tx_offset = first_offset;
    levels[0].unacked.clear();
    // Previously sent Initial packets are discarded on Retry: release their
    // congestion accounting and grant a full initial pacing credit so the
    // token-bearing ClientHello can be emitted immediately.
    levels[0].sent_sizes.clear();
    levels[0].bytes_in_flight = 0U;
    levels[0].in_recovery = false;
    levels[0].recovery_end_ms = 0;
    levels[0].has_pacing_clock = false;
    levels[0].pacing_tokens = 0;
    levels[0].pto_timer_armed = false;
    levels[0].pto_armed_ms = 0;
    levels[0].has_pto_deadline = false;
    levels[0].pto_count = 0;
    levels[0].received_pns.clear();
    levels[0].largest_rx_pn = 0U;
    levels[0].has_rx_pn = false;
    levels[0].has_ack_largest = false;
    auto emitted = emit_level(0U, out, now_ms);
    if (!emitted.ok()) return emitted.error();
    return true;
  }

  // ---- 0-RTT early data (RFC 9001 section 4.6 / 5.6) ----

  // Server: collect the ClientHello handshake message and check the 0-RTT
  // replay cache before OpenSSL processes it (SSL_set_max_early_data controls
  // whether early data is accepted).
  void maybe_check_client_hello() {
    if (!options.is_server || ch_checked) return;
    while (levels[0].crypto_rx.count(ch_next_offset) != 0U) {
      ch_bytes.push_back(levels[0].crypto_rx[ch_next_offset]);
      ++ch_next_offset;
    }
    if (ch_bytes.size() < 4U) return;
    if (static_cast<unsigned char>(ch_bytes[0]) != 0x01U) {
      ch_checked = true;
      return;
    }
    const std::size_t msg_len =
        (static_cast<std::size_t>(static_cast<unsigned char>(ch_bytes[1])) << 16) |
        (static_cast<std::size_t>(static_cast<unsigned char>(ch_bytes[2])) << 8) |
        static_cast<std::size_t>(static_cast<unsigned char>(ch_bytes[3]));
    if (ch_bytes.size() < 4U + msg_len) return;
    ch_bytes.resize(4U + msg_len);
    ch_checked = true;
    std::string psk_id;
    const bool has_psk = parse_client_hello_psk_identity(ch_bytes, &psk_id);
    if (options.max_early_data > 0U && has_psk) {
      const bool accept = options.early_data_replay_cache != nullptr &&
                          !options.early_data_replay_cache->check_and_record(
                              psk_id);
      early_data_ok = accept;
      if (ssl != nullptr) {
        SSL_set_max_early_data(ssl, accept ? options.max_early_data : 0U);
      }
    } else {
      early_data_ok = false;
    }
  }

  // Client: emits 0-RTT STREAM packets on `stream_id` starting at `offset`.
  Result<std::vector<std::string>> emit_early_stream_packets(
      std::uint64_t stream_id, std::uint64_t offset, std::string_view data,
      bool fin) {
    if (early_write_keys.key.size() != 16U || early_write_keys.iv.size() != 12U ||
        early_write_keys.hp.size() != 16U) {
      return Error(ErrorCode::kInvalidState,
                   "QUIC TLS: 0-RTT write keys are not available");
    }
    std::vector<std::string> out;
    const std::size_t budget = options.max_packet_payload > 96U
                                   ? options.max_packet_payload - 96U
                                   : 1U;
    std::size_t consumed = 0U;
    bool first = true;
    while (consumed < data.size() || (first && fin)) {
      first = false;
      const std::size_t chunk = std::min(data.size() - consumed, budget);
      QuicFrame frame;
      frame.type = static_cast<std::uint64_t>(QuicFrameType::kStream) |
                   kQuicStreamBitOff | kQuicStreamBitLen;
      frame.stream_id = stream_id;
      frame.offset = offset + static_cast<std::uint64_t>(consumed);
      frame.data.assign(data.substr(consumed, chunk));
      const bool last = consumed + chunk >= data.size();
      if (fin && last) {
        frame.type |= kQuicStreamBitFin;
        frame.fin = true;
      }
      auto encoded = quic_encode_frame(frame);
      if (!encoded.ok()) return encoded.error();
      std::string payload = std::move(encoded.value());
      QuicHeader header;
      header.long_header = true;
      header.long_type = QuicLongPacketType::kZeroRtt;
      header.version = kQuicVersion1;
      header.dcid = initial_dcid;
      header.scid = local_scid;
      header.packet_number = early_next_pn;
      const std::size_t pn_len = quic_packet_number_length(early_next_pn, 0U);
      if (pn_len + payload.size() < 4U) {
        payload.append(4U - pn_len - payload.size(), '\0');
      }
      auto pkt = quic_protect(early_write_keys, header, pn_len, payload);
      if (!pkt.ok()) return pkt.error();
      out.push_back(std::move(pkt).take());
      ++early_next_pn;
      consumed += chunk;
      if (data.empty()) break;
    }
    return out;
  }

  // Client: writes `data` through OpenSSL's TLS 1.3 early-data record layer
  // (captured as plaintext by handle_ssl_write) and wraps the bytes into
  // 0-RTT STREAM packets on stream 0.
  Result<std::vector<std::string>> emit_zero_rtt_stream(std::string_view data,
                                                        bool fin) {
    auto out = emit_early_stream_packets(0U, early_stream_tx_offset, data, fin);
    if (!out.ok()) return out.error();
    early_stream_tx_offset += data.size();
    early_stream_tx_data.append(data);
    if (fin) early_stream_tx_fin = true;
    early_stream_tx_offsets[0U] = early_stream_tx_offset;
    early_data_offered = true;
    return out;
  }

  // Client: 0-RTT application stream (e.g. HTTP/3 control/QPACK/request
  // streams) independent of the TLS early-data record channel on stream 0.
  Result<std::vector<std::string>> emit_early_app_stream(std::uint64_t stream_id,
                                                         std::string_view data,
                                                         bool fin) {
    const std::uint64_t offset = early_stream_tx_offsets[stream_id];
    auto out = emit_early_stream_packets(stream_id, offset, data, fin);
    if (!out.ok()) return out.error();
    early_stream_tx_offsets[stream_id] = offset + data.size();
    early_data_offered = true;
    return out;
  }

  // Server: takes contiguous early bytes on `stream_id` starting at its read
  // cursor. TLS-mode stream 0 shares the `early_fed_offset` cursor used when
  // feeding early bytes into OpenSSL.
  Result<std::string> take_early_stream(std::uint64_t stream_id) {
    auto it = early_stream_rx.find(stream_id);
    if (it == early_stream_rx.end()) {
      return Error(ErrorCode::kNotFound, "QUIC TLS: no early stream");
    }
    auto& rx = it->second;
    const std::uint64_t start = (!options.early_stream_transport && stream_id == 0U)
                                    ? early_fed_offset[0U]
                                    : early_rx_cursor[stream_id];
    std::string out;
    while (rx.bytes.count(start + out.size()) != 0U) {
      out.push_back(rx.bytes[start + static_cast<std::uint64_t>(out.size())]);
    }
    for (std::size_t i = 0U; i < out.size(); ++i) {
      rx.bytes.erase(start + static_cast<std::uint64_t>(i));
    }
    if (!options.early_stream_transport && stream_id == 0U) {
      early_fed_offset[0U] = start + out.size();
    } else {
      early_rx_cursor[stream_id] = start + out.size();
      if (rx.fin && rx.bytes.empty()) early_stream_rx.erase(it);
    }
    return out;
  }

  std::vector<std::uint64_t> early_stream_ids() const {
    std::vector<std::uint64_t> out;
    for (const auto& entry : early_stream_rx) {
      const std::uint64_t start =
          (!options.early_stream_transport && entry.first == 0U)
              ? (early_fed_offset.count(0U) != 0U ? early_fed_offset.at(0U) : 0U)
              : (early_rx_cursor.count(entry.first) != 0U
                     ? early_rx_cursor.at(entry.first)
                     : 0U);
      if (entry.second.bytes.count(start) != 0U ||
          (entry.second.fin && entry.second.bytes.empty())) {
        out.push_back(entry.first);
      }
    }
    return out;
  }

  // Server: appends one TLS 1.3 early-data record (encrypted with the client
  // early traffic key) into in_bio for OpenSSL's SSL_read_early_data().
  Result<void> feed_tls_early_record(std::string_view plain) {
    if (tls_early_r_key.size() != 16U || tls_early_r_iv.size() != 12U) {
      return {};
    }
    std::string pt(plain);
    pt.push_back(static_cast<char>(0x17U));  // inner type: application data
    const auto ct_len =
        static_cast<std::uint16_t>(pt.size() + kQuicAeadTagSize);
    std::string hdr = {static_cast<char>(0x17U), static_cast<char>(0x03U),
                       static_cast<char>(0x03U),
                       static_cast<char>(ct_len >> 8U),
                       static_cast<char>(ct_len & 0xFFU)};
    auto ct = quic_aes128_gcm_encrypt(
        tls_early_r_key,
        make_tls_record_nonce(tls_early_r_iv, tls_early_r_seq), hdr, pt);
    if (!ct.ok()) {
      key_derive_failed = true;
      return ct.error();
    }
    ++tls_early_r_seq;
    in_bio.append(hdr);
    in_bio.append(ct.value());
    return {};
  }

  // Server: wraps contiguous early-data bytes from stream 0 into TLS early
  // data records (encrypted with the client early traffic key) so OpenSSL's
  // SSL_read_early_data() can consume them. In early_stream_transport mode,
  // stream 0 belongs to the application so only one minimal TLS early record
  // is synthesized to advance OpenSSL's early-data phase.
  void feed_early_data_to_tls() {
    if (!early_data_ok || tls_early_r_key.size() != 16U ||
        tls_early_r_iv.size() != 12U) {
      return;
    }
    if (options.early_stream_transport) {
      if (!early_dummy_fed) {
        early_dummy_fed = true;
        (void)feed_tls_early_record(std::string_view("\0", 1U));
      }
      return;
    }
    auto it = early_stream_rx.find(0U);
    if (it == early_stream_rx.end()) return;
    std::string chunk;
    std::uint64_t& fed = early_fed_offset[0U];
    while (it->second.bytes.count(fed) != 0U) {
      chunk.push_back(it->second.bytes[fed]);
      ++fed;
    }
    std::size_t off = 0U;
    while (off < chunk.size()) {
      const std::size_t n =
          std::min(chunk.size() - off, kTlsMaxPlaintextRecord);
      (void)feed_tls_early_record(chunk.substr(off, n));
      off += n;
    }
  }

  // Server: OpenSSL's TLS state machine expects an EndOfEarlyData message
  // (encrypted with the early traffic key) before it finishes the early-data
  // phase and derives the client handshake read key. QUIC does not carry
  // EndOfEarlyData (RFC 9001 section 4.6.3), so synthesize the 4-byte message
  // once the client's Handshake packet arrives.
  void synthesize_end_of_early_data() {
    if (tls_early_r_key.size() != 16U || tls_early_r_iv.size() != 12U) return;
    std::string pt;
    pt.push_back(static_cast<char>(0x05U));  // EndOfEarlyData
    pt.push_back(static_cast<char>(0x00U));
    pt.push_back(static_cast<char>(0x00U));
    pt.push_back(static_cast<char>(0x00U));
    pt.push_back(static_cast<char>(0x16U));  // inner type: handshake
    const auto ct_len =
        static_cast<std::uint16_t>(pt.size() + kQuicAeadTagSize);
    std::string hdr = {static_cast<char>(0x17U), static_cast<char>(0x03U),
                       static_cast<char>(0x03U),
                       static_cast<char>(ct_len >> 8U),
                       static_cast<char>(ct_len & 0xFFU)};
    auto ct = quic_aes128_gcm_encrypt(
        tls_early_r_key,
        make_tls_record_nonce(tls_early_r_iv, tls_early_r_seq), hdr, pt);
    if (!ct.ok()) {
      key_derive_failed = true;
      return;
    }
    ++tls_early_r_seq;
    in_bio.append(hdr);
    in_bio.append(ct.value());
    early_end_synthesized = true;
  }

  // Server: decrypts buffered 0-RTT packets, collects STREAM data and feeds
  // early data records to OpenSSL. 0-RTT packet numbers are remembered for
  // 1-RTT ACK generation (shared packet number space).
  Result<void> process_zero_rtt_packets(std::int64_t now_ms) {
    (void)now_ms;
    if (pending_zero_rtt.empty()) return {};
    if (!options.is_server) {
      pending_zero_rtt.clear();
      return {};
    }
    if (early_read_keys.key.size() != 16U || early_read_keys.iv.size() != 12U ||
        early_read_keys.hp.size() != 16U) {
      if (connected_flag || pending_zero_rtt.size() > 64U) {
        pending_zero_rtt.clear();
      }
      return {};
    }
    for (const std::string& raw : pending_zero_rtt) {
      auto env_r = parse_envelope(raw, 0U);
      if (!env_r.ok()) continue;
      if (env_r.value().long_type != QuicLongPacketType::kZeroRtt) continue;
      auto decoded = quic_unprotect(early_read_keys, raw, local_scid.size(),
                                    largest_early_pn);
      if (!decoded.ok()) continue;
      const std::uint64_t pn = decoded.value().packet_number;
      if (pn > largest_early_pn) largest_early_pn = pn;
      early_pns_received.push_back(pn);
      auto frames = quic_decode_frames(decoded.value().payload);
      if (!frames.ok()) continue;
      for (const QuicFrame& f : frames.value()) {
        if ((f.type & ~0x07ULL) ==
            static_cast<std::uint64_t>(QuicFrameType::kStream)) {
          if (f.data.size() > 0U && f.offset > (1ULL << 62)) continue;
          auto& rx = early_stream_rx[f.stream_id];
          for (std::size_t i = 0U; i < f.data.size(); ++i) {
            rx.bytes.emplace(f.offset + static_cast<std::uint64_t>(i), f.data[i]);
          }
          if (f.fin) rx.fin = true;
        } else if (f.type ==
                       static_cast<std::uint64_t>(QuicFrameType::kConnectionClose) ||
                   f.type ==
                       static_cast<std::uint64_t>(QuicFrameType::kConnectionClose) +
                           1U) {
          peer_closed_flag = true;
          closed_flag = true;
        }
      }
    }
    pending_zero_rtt.clear();
    feed_early_data_to_tls();
    return {};
  }

  // Applies 0-RTT state once the internal 1-RTT QuicConnection exists: seeds
  // received early stream bytes (server), continues TX offsets (client) or
  // retransmits rejected early data as 1-RTT STREAM data (client).
  Result<void> apply_early_data_state(std::vector<std::string>* out,
                                      std::int64_t now_ms) {
    if (!one_rtt || early_applied) return {};
    early_applied = true;
    if (options.is_server) {
      for (const std::uint64_t pn : early_pns_received) {
        one_rtt->note_early_packet_number(pn, now_ms);
      }
      if (SSL_get_early_data_status(ssl) == SSL_EARLY_DATA_ACCEPTED) {
        for (const auto& entry : early_stream_rx) {
          const std::uint64_t sid = entry.first;
          const auto& bytes = entry.second.bytes;
          std::uint64_t offset = 0U;
          while (bytes.count(offset) != 0U) {
            std::string run;
            while (bytes.count(offset + run.size()) != 0U) {
              run.push_back(bytes.at(offset + run.size()));
            }
            if (run.empty()) break;
            auto seeded = one_rtt->seed_stream_rx(sid, offset, run, false);
            if (!seeded.ok()) return seeded.error();
            offset += run.size();
          }
          if (entry.second.fin) {
            auto seeded = one_rtt->seed_stream_rx(sid, offset, {}, true);
            if (!seeded.ok()) return seeded.error();
          }
        }
      }
      return {};
    }
    const int status = SSL_get_early_data_status(ssl);
    if (status == SSL_EARLY_DATA_ACCEPTED) {
      for (const auto& entry : early_stream_tx_offsets) {
        one_rtt->seed_stream_tx_offset(entry.first, entry.second);
      }
    } else if (status == SSL_EARLY_DATA_REJECTED && early_data_offered) {
      if (!early_stream_tx_data.empty() || early_stream_tx_fin) {
        auto sent = one_rtt->send_stream(0U, early_stream_tx_data,
                                         early_stream_tx_fin, now_ms);
        if (!sent.ok()) return sent.error();
        for (auto& pkt : sent.value()) out->push_back(std::move(pkt));
      }
      // Application 0-RTT streams (`send_early_stream`) are retried by the
      // application layer (e.g. Http3TlsClient resets its HTTP/3 state and
      // resends control/QPACK/request streams in 1-RTT, RFC 9001 section
      // 4.6.2); TLS only seeds accepted stream offsets above.
    }
    return {};
  }

  Result<std::vector<std::string>> receive_impl(std::string_view datagram,
                                                std::int64_t now_arg,
                                                QuicEcnCodepoint ecn) {
    const std::int64_t now_ms = effective_now(now_arg);
    if (closed_flag || failed) {
      return Error(ErrorCode::kInvalidState, "QUIC TLS session is closed or failed");
    }
    std::vector<std::string> out;
    if (options.is_server && options.enforce_anti_amplification &&
        !client_address_validated) {
      unvalidated_rx_bytes += datagram.size();
    }
    std::size_t pos = 0U;
    while (pos < datagram.size()) {
      const std::size_t remain = datagram.size() - pos;
      const auto first = static_cast<unsigned char>(datagram[pos]);
      if ((first & 0x80U) != 0U && remain >= 5U) {
        const std::uint32_t version =
            (static_cast<std::uint32_t>(
                 static_cast<unsigned char>(datagram[pos + 1U])) << 24) |
            (static_cast<std::uint32_t>(
                 static_cast<unsigned char>(datagram[pos + 2U])) << 16) |
            (static_cast<std::uint32_t>(
                 static_cast<unsigned char>(datagram[pos + 3U])) << 8) |
            static_cast<std::uint32_t>(
                static_cast<unsigned char>(datagram[pos + 4U]));
        if (version == 0U) {
          // RFC 9000 section 6 / 17.2.1 Version Negotiation (consumes the
          // datagram). Servers must never answer a VN packet with another VN.
          if (options.is_server) break;
          auto vn = quic_decode_version_negotiation(datagram.substr(pos));
          if (!vn.ok()) return vn.error();
          bool discard = retry_used || server_packet_seen ||
                         vn.value().dcid != local_scid ||
                         vn.value().scid != original_dcid;
          for (const std::uint32_t offered : vn.value().versions) {
            if (offered == kQuicVersion1) discard = true;
          }
          if (discard) break;
          failed = true;
          last_error =
              "QUIC TLS: server does not support QUIC version 1 (Version "
              "Negotiation)";
          return Error(ErrorCode::kUnsupported, last_error);
        }
        if (version != kQuicVersion1) {
          // Unsupported version: a server answers a sufficiently large
          // datagram (>= 1200 bytes) with one Version Negotiation packet
          // echoing the client's CIDs swapped; clients discard it.
          if (options.is_server && remain >= 1200U) {
            std::size_t p = pos + 5U;
            bool parsed = false;
            std::string dcid;
            std::string scid;
            if (p < datagram.size()) {
              const std::size_t dcid_len =
                  static_cast<unsigned char>(datagram[p++]);
              if (dcid_len <= 20U &&
                  datagram.size() - p >= dcid_len + 1U) {
                dcid.assign(datagram.substr(p, dcid_len));
                p += dcid_len;
                const std::size_t scid_len =
                    static_cast<unsigned char>(datagram[p++]);
                if (scid_len <= 20U &&
                    datagram.size() - p >= scid_len) {
                  scid.assign(datagram.substr(p, scid_len));
                  parsed = true;
                }
              }
            }
            if (parsed) {
              auto vn = quic_encode_version_negotiation(
                  scid, dcid, {kQuicVersion1});
              if (!vn.ok()) return vn.error();
              out.push_back(std::move(vn).take());
            }
          }
          break;
        }
      }
      // RFC 9000 section 17.2.5 Retry packet: unprotected, no Length or Packet
      // Number, so it consumes the whole datagram and is decoded separately.
      if ((first & 0x80U) != 0U &&
          ((first >> 4U) & 0x03U) ==
              static_cast<std::uint8_t>(QuicLongPacketType::kRetry)) {
        auto retry = quic_decode_retry_packet(datagram.substr(pos));
        if (!retry.ok()) return retry.error();
        if (retry.value().version == kQuicVersion1) {
          auto accepted = handle_client_retry(
              retry.value(), datagram.substr(pos), now_ms, &out);
          if (!accepted.ok()) return accepted.error();
        }
        break;
      }
      auto env_r = parse_envelope(datagram, pos);
      if (!env_r.ok()) return env_r.error();
      Envelope env = std::move(env_r).take();
      // RFC 9000 section 13.4.1: coalesced packets share the IP header, so each
      // processed QUIC packet increments the ECN counter of its own space once.
      if (options.ecn_enabled && ecn != QuicEcnCodepoint::kNotEct) {
        EcnCounts* target = nullptr;
        if (env.long_type == QuicLongPacketType::kZeroRtt) {
          target = &early_ecn;
        } else {
          target = &levels[env.long_type == QuicLongPacketType::kHandshake
                               ? 1U
                               : 0U].ecn;
        }
        if (ecn == QuicEcnCodepoint::kEct0) ++target->ect0;
        else if (ecn == QuicEcnCodepoint::kEct1) ++target->ect1;
        else if (ecn == QuicEcnCodepoint::kCe) ++target->ce;
      }
      if (!env.long_header) {
        const std::string short_bytes = std::string(datagram.substr(pos));
        if (one_rtt) {
          auto r = one_rtt->receive_packet(short_bytes, now_arg, ecn);
          if (!r.ok()) return r.error();
          if (!options.is_server && !handshake_keys_discarded &&
              one_rtt->handshake_done_received()) {
            // RFC 9001 section 4.1.1: a client discards Handshake keys and
            // stops retransmitting Handshake packets on HANDSHAKE_DONE.
            discard_handshake_space();
            pending_handshake_packets.clear();
            handshake_keys_discarded = true;
          }
          if (one_rtt->stateless_reset_received()) {
            // RFC 9000 section 10.3.2: stop sending and discard the session.
            stateless_reset_received_flag = true;
            peer_closed_flag = true;
            closed_flag = true;
            return std::vector<std::string>{};
          }
        } else {
          if (peer_tp.has_value() &&
              peer_tp->stateless_reset_token.has_value() &&
              quic_is_stateless_reset(
                  short_bytes, *peer_tp->stateless_reset_token)) {
            stateless_reset_received_flag = true;
            peer_closed_flag = true;
            closed_flag = true;
            return std::vector<std::string>{};
          }
          if (early_one_rtt.size() < 64U) early_one_rtt.push_back(short_bytes);
        }
        pos = datagram.size();
        break;
      }
      const std::size_t pkt_size = env.packet_end - pos;
      if (pkt_size < 32U) return format_error("protected packet too short");
      const std::string slice = std::string(datagram.substr(pos, pkt_size));
      pos = env.packet_end;

      if (env.long_type == QuicLongPacketType::kInitial) {
        if (options.is_server) {
          if (original_dcid.empty()) original_dcid = env.dcid;
          if (options.require_address_validation) {
            if (env.token.empty()) {
              if (!retry_used) {
                auto r = send_retry_for_initial(env, &out);
                if (!r.ok()) return r.error();
              } else {
                // Retransmitted pre-Retry Initial: repeat the same Retry
                // (RFC 9000 section 17.2.5.1 allows multiple Retry packets).
                auto pkt = quic_encode_retry_packet(original_dcid, peer_scid,
                                                    retry_scid, retry_token);
                if (!pkt.ok()) return pkt.error();
                out.push_back(std::move(pkt).take());
              }
              break;
            }
            // A non-empty token is either the Retry token from this handshake
            // or a NEW_TOKEN address validation token signed by our key.
            // RFC 9000 section 8.1.2 forbids another Retry, so anything else
            // closes with INVALID_TOKEN.
            const bool valid_retry =
                retry_used &&
                foundation::constant_time_equal(env.token, retry_token);
            const bool valid_new_token = quic_verify_address_token(
                address_token_key, env.token, effective_now(now_ms));
            if (!valid_retry && !valid_new_token) {
              auto r = emit_initial_invalid_token_close(env, &out);
              if (!r.ok()) return r.error();
              return out;
            }
            // RFC 9000 section 8.1.2/8.1.3: a valid Retry or NEW_TOKEN token
            // validates the client address and lifts the 3x send limit.
            client_address_validated = true;
          }
          if (levels[0].read_keys.key.size() != 16U) {
            adopt_initial_dcid_for_server(env.dcid);
          }
        }
        if (!peer_scid.empty() && peer_scid != env.scid) {
          return format_error("peer SCID changed mid-handshake");
        }
        if (peer_scid.empty()) peer_scid = env.scid;
      }
      if (env.long_type == QuicLongPacketType::kZeroRtt) {
        if (options.is_server && pending_zero_rtt.size() < 64U) {
          pending_zero_rtt.push_back(slice);
        }
        continue;
      }
      if (env.long_type == QuicLongPacketType::kHandshake &&
          levels[1].read_keys.key.size() != 16U) {
        if (options.is_server && options.max_early_data > 0U &&
            !early_phase_done && !early_end_synthesized) {
          synthesize_end_of_early_data();
        }
        if (!handshake_keys_discarded && pending_handshake_packets.size() < 64U) {
          pending_handshake_packets.emplace_back(env, slice);
        }
        continue;
      }
      auto r = process_long_packet(env, slice, now_ms);
      if (!r.ok()) return r.error();
    }

    auto drive = drive_tls(now_ms);
    if (!drive.ok()) return drive.error();
    auto zr = process_zero_rtt_packets(now_ms);
    if (!zr.ok()) return zr.error();
    auto drive2 = drive_tls(now_ms);
    if (!drive2.ok()) return drive2.error();
    auto pd = drain_pending_handshake(now_ms);
    if (!pd.ok()) return pd.error();
    auto d1 = drive_tls(now_ms);
    if (!d1.ok()) return d1.error();

    for (std::size_t lvl = 0U; lvl < 2U; ++lvl) {
      if (lvl == 1U && handshake_keys_discarded) continue;
      refill_handshake_pacing(levels[lvl], now_ms);
      detect_time_loss(levels[lvl], now_ms);
      auto fl = flush_lost_crypto(lvl, &out, now_ms);
      if (!fl.ok()) return fl.error();
    }
    // RFC 9001 section 4.1.1: server handshake is confirmed once all its
    // Handshake CRYPTO has been acknowledged (including any lost flight).
    if (options.is_server && !handshake_confirmed &&
        levels[1].crypto_tx.empty() && levels[1].unacked.empty() &&
        levels[1].lost.empty() && levels[1].has_sent_pn) {
      handshake_confirmed = true;
    }

    auto e0 = emit_level(0U, &out, now_ms);
    if (!e0.ok()) return e0.error();
    auto e1 = emit_level(1U, &out, now_ms);
    if (!e1.ok()) return e1.error();

    auto so = setup_one_rtt_if_ready(effective_now(now_arg));
    if (!so.ok()) return so.error();
    if (one_rtt) {
      // RFC 9000 section 19.20: once the handshake is confirmed the server
      // emits HANDSHAKE_DONE on 1-RTT (retransmitted on PTO until ACKed).
      if (options.is_server && handshake_confirmed && !handshake_done_sent) {
        auto hd = one_rtt->send_handshake_done(effective_now(now_arg));
        if (!hd.ok()) return hd.error();
        if (!hd.value().empty()) out.push_back(std::move(hd).take());
        handshake_done_sent = true;
      }
      // 0-RTT state: seed early stream bytes / continue TX offsets or
      // retransmit rejected early data as 1-RTT STREAM data.
      auto ea = apply_early_data_state(&out, effective_now(now_arg));
      if (!ea.ok()) return ea.error();
      // 1-RTT CRYPTO: issue the server's NewSessionTicket(s) and flush any
      // post-handshake TLS handshake bytes as CRYPTO frames.
      maybe_issue_session_ticket();
      auto fc = flush_crypto1(&out);
      if (!fc.ok()) return fc.error();
      // Flush STREAM data unblocked by incoming ACKs or MAX_DATA/MAX_STREAM_DATA
      // immediately in the receive() return value (never via a hidden buffer).
      auto rr = one_rtt->retransmit(effective_now(now_arg));
      if (!rr.ok()) return rr.error();
      for (auto& pkt : rr.value()) out.push_back(std::move(pkt));
    }
    auto ph = pump_post_handshake(now_ms);
    if (!ph.ok()) return ph.error();
    auto fc2 = flush_crypto1(&out);
    if (!fc2.ok()) return fc2.error();
    drain_one_rtt_aux(&out, now_ms);
    if (one_rtt && options.ecn_enabled &&
        (early_ecn.ect0 != 0U || early_ecn.ect1 != 0U || early_ecn.ce != 0U)) {
      one_rtt->note_early_ecn_counts(early_ecn.ect0, early_ecn.ect1,
                                     early_ecn.ce);
      early_ecn = EcnCounts{};
    }
    return finish_datagrams(std::move(out));
  }

  Result<std::vector<std::string>> retransmit_impl(std::int64_t now_arg) {
    if (closed_flag || failed) {
      return Error(ErrorCode::kInvalidState, "QUIC TLS session is closed or failed");
    }
    const std::int64_t now_ms = effective_now(now_arg);
    std::vector<std::string> out;
    for (std::size_t lvl = 0U; lvl < 2U; ++lvl) {
      if (lvl == 1U && handshake_keys_discarded) continue;
      auto& ls = levels[lvl];
      if (ls.write_keys.key.size() != 16U) continue;
      refill_handshake_pacing(ls, now_ms);
      detect_time_loss(ls, now_ms);
      auto loss = flush_lost_crypto(lvl, &out, now_ms);
      if (!loss.ok()) return loss.error();
      // Advance CRYPTO deferred by cwnd/pacing on the previous drive.
      auto deferred = emit_level(lvl, &out, now_ms);
      if (!deferred.ok()) return deferred.error();
      auto pto = fire_pto_probe(lvl, &out, now_ms);
      if (!pto.ok()) return pto.error();
    }
    if (one_rtt) {
      auto r = one_rtt->retransmit(now_ms);
      if (r.ok()) {
        for (auto& p : r.value()) out.push_back(std::move(p));
      }
    }
    auto ph = pump_post_handshake(now_ms);
    if (!ph.ok()) return ph.error();
    auto fc = flush_crypto1(&out);
    if (!fc.ok()) return fc.error();
    drain_one_rtt_aux(&out, now_ms);
    return finish_datagrams(std::move(out));
  }
};

}  // namespace

bool quic_tls_available() noexcept { return true; }

struct QuicTlsSession::Impl {
  QuicTlsEngine engine;
};

QuicTlsSession::QuicTlsSession() = default;
QuicTlsSession::~QuicTlsSession() = default;
QuicTlsSession::QuicTlsSession(QuicTlsSession&&) noexcept = default;
QuicTlsSession& QuicTlsSession::operator=(QuicTlsSession&&) noexcept = default;

foundation::Result<QuicTlsSession> QuicTlsSession::create(QuicTlsOptions options) {
  if (options.tls.alpn_protocols.empty()) {
    options.tls.alpn_protocols = {"h3"};
  }
  if (options.scid.size() > 20U) {
    return invalid_error("scid must be at most 20 bytes");
  }
  if (!detail::valid_pins(options.tls.pinned_certificate_sha256) ||
      !detail::valid_pins(options.tls.pinned_public_key_sha256)) {
    return invalid_error("TLS pins must be 32-byte SHA-256 hex strings");
  }
  auto session = QuicTlsSession();
  session.impl_ = std::make_unique<Impl>();
  auto& eng = session.impl_->engine;
  eng.options = std::move(options);
  if (eng.options.scid.empty()) eng.options.scid = random_cid(8U);
  eng.local_scid = eng.options.scid;
  if (!eng.options.stateless_reset_token.empty() &&
      eng.options.stateless_reset_token.size() != 16U) {
    return invalid_error("stateless_reset_token must be 16 bytes");
  }
  if (!eng.options.stateless_reset_token.empty()) {
    eng.local_reset_token = eng.options.stateless_reset_token;
  } else if (!eng.options.stateless_reset_key.empty()) {
    eng.local_reset_token = quic_derive_stateless_reset_token(
        eng.options.stateless_reset_key, eng.local_scid);
  } else {
    eng.local_reset_token = random_cid(16U);
  }
  if (eng.options.is_server) {
    // RFC 9000 section 18.2: only servers advertise 0x02 for their SCID.
    eng.options.transport_parameters.stateless_reset_token =
        eng.local_reset_token;
    if (eng.options.address_token_key.empty()) {
      eng.address_token_key = random_cid(32U);
    } else {
      eng.address_token_key = eng.options.address_token_key;
    }
  } else {
    eng.options.transport_parameters.stateless_reset_token.reset();
    eng.retry_token = eng.options.initial_token;
  }
  eng.local_tp = eng.options.transport_parameters;
  eng.local_tp.initial_source_connection_id = eng.local_scid;
  auto st = eng.setup_ssl();
  if (!st.ok()) return st.error();
  eng.start_ms = eng.effective_now(-1);
  return session;
}

foundation::Result<std::vector<std::string>> QuicTlsSession::start(
    std::int64_t now_ms) {
  if (!impl_) return invalid_error("session not created");
  auto& eng = impl_->engine;
  if (eng.closed_flag || eng.failed) {
    return Error(ErrorCode::kInvalidState, "QUIC TLS session is closed or failed");
  }
  std::vector<std::string> out;
  const std::int64_t ts = eng.effective_now(now_ms);
  if (eng.started) return out;
  eng.started = true;
  eng.start_ms = ts;
  if (!eng.options.is_server) {
    bool early_started = false;
    if (!eng.options.resumption_session.empty()) {
      // A resumable session may allow 0-RTT: a zero-length early write lets
      // OpenSSL build the ClientHello with the early_data extension while
      // keeping the early-data phase open for send_early_data().
      std::size_t early_written = 0U;
      const int er = SSL_write_early_data(eng.ssl, "", 0, &early_written);
      if (er == 1) {
        early_started = true;
      } else {
        const int err = SSL_get_error(eng.ssl, er);
        if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
          ERR_clear_error();
        }
      }
    }
    if (!early_started) {
      // Trigger ClientHello generation through SSL_connect; in_bio is empty so
      // SSL_connect emits ClientHello and then returns WANT_READ.
      auto r = eng.drive_tls(ts);
      if (!r.ok()) return r.error();
    }
    auto e = eng.emit_level(0U, &out, ts);
    if (!e.ok()) return e.error();
  }
  return eng.finish_datagrams(std::move(out));
}

foundation::Result<std::vector<std::string>> QuicTlsSession::receive(
    std::string_view datagram, std::int64_t now_ms, QuicEcnCodepoint ecn) {
  if (!impl_) return invalid_error("session not created");
  auto& eng = impl_->engine;
  if (!eng.started) {
    auto s = start(now_ms);
    if (!s.ok()) return s.error();
  }
  if (eng.closed_flag || eng.failed) {
    return Error(ErrorCode::kInvalidState, "QUIC TLS session is closed or failed");
  }
  return eng.receive_impl(datagram, now_ms, ecn);
}

foundation::Result<std::vector<std::string>> QuicTlsSession::retransmit(
    std::int64_t now_ms) {
  if (!impl_) return invalid_error("session not created");
  return impl_->engine.retransmit_impl(now_ms);
}

foundation::Result<std::vector<std::string>> QuicTlsSession::send_stream(
    std::uint64_t stream_id, std::string_view data, bool fin,
    std::int64_t now_ms) {
  if (!impl_) return invalid_error("session not created");
  auto& eng = impl_->engine;
  if (!eng.connected_flag) {
    return Error(ErrorCode::kInvalidState, "QUIC TLS handshake is not complete");
  }
  if (!eng.one_rtt) {
    auto r = eng.setup_one_rtt_if_ready();
    if (!r.ok()) return r.error();
    if (!eng.one_rtt) {
      return Error(ErrorCode::kInvalidState, "1-RTT keys or transport parameters not ready");
    }
  }
  auto out = eng.one_rtt->send_stream(stream_id, data, fin, now_ms);
  if (!out.ok()) return out.error();
  auto list = std::move(out).take();
  eng.drain_one_rtt_aux(&list, now_ms);
  return eng.finish_datagrams(std::move(list));
}

foundation::Result<QuicStreamData> QuicTlsSession::read_stream(
    std::uint64_t stream_id) {
  if (!impl_ || !impl_->engine.one_rtt) {
    return foundation::Error(foundation::ErrorCode::kNotFound, "QUIC stream not open");
  }
  return impl_->engine.one_rtt->read_stream(stream_id);
}

std::vector<std::uint64_t> QuicTlsSession::inbound_streams() const noexcept {
  if (!impl_ || !impl_->engine.one_rtt) return {};
  return impl_->engine.one_rtt->inbound_streams();
}

foundation::Result<std::vector<std::string>> QuicTlsSession::reset_stream(
    std::uint64_t stream_id, std::uint64_t error_code,
    std::int64_t final_size, std::int64_t now_ms) {
  if (!impl_) return invalid_error("session not created");
  auto& eng = impl_->engine;
  if (!eng.connected_flag) {
    return Error(ErrorCode::kInvalidState, "QUIC TLS handshake is not complete");
  }
  if (!eng.one_rtt) {
    auto r = eng.setup_one_rtt_if_ready();
    if (!r.ok()) return r.error();
    if (!eng.one_rtt) {
      return Error(ErrorCode::kInvalidState,
                   "1-RTT keys or transport parameters not ready");
    }
  }
  auto out = eng.one_rtt->reset_stream(stream_id, error_code, final_size,
                                       now_ms);
  if (!out.ok()) return out.error();
  auto list = std::move(out).take();
  eng.drain_one_rtt_aux(&list, now_ms);
  return eng.finish_datagrams(std::move(list));
}

foundation::Result<std::vector<std::string>> QuicTlsSession::stop_sending(
    std::uint64_t stream_id, std::uint64_t error_code,
    std::int64_t now_ms) {
  if (!impl_) return invalid_error("session not created");
  auto& eng = impl_->engine;
  if (!eng.connected_flag) {
    return Error(ErrorCode::kInvalidState, "QUIC TLS handshake is not complete");
  }
  if (!eng.one_rtt) {
    auto r = eng.setup_one_rtt_if_ready();
    if (!r.ok()) return r.error();
    if (!eng.one_rtt) {
      return Error(ErrorCode::kInvalidState,
                   "1-RTT keys or transport parameters not ready");
    }
  }
  auto out = eng.one_rtt->stop_sending(stream_id, error_code, now_ms);
  if (!out.ok()) return out.error();
  auto list = std::move(out).take();
  eng.drain_one_rtt_aux(&list, now_ms);
  return eng.finish_datagrams(std::move(list));
}

bool QuicTlsSession::stream_reset_sent(std::uint64_t stream_id) const noexcept {
  return impl_ && impl_->engine.one_rtt &&
         impl_->engine.one_rtt->stream_reset_sent(stream_id);
}

bool QuicTlsSession::stream_reset_received(
    std::uint64_t stream_id) const noexcept {
  return impl_ && impl_->engine.one_rtt &&
         impl_->engine.one_rtt->stream_reset_received(stream_id);
}

std::uint64_t QuicTlsSession::stream_reset_error_code(
    std::uint64_t stream_id) const noexcept {
  return impl_ && impl_->engine.one_rtt
             ? impl_->engine.one_rtt->stream_reset_error_code(stream_id)
             : 0U;
}

bool QuicTlsSession::stop_sending_sent(std::uint64_t stream_id) const noexcept {
  return impl_ && impl_->engine.one_rtt &&
         impl_->engine.one_rtt->stop_sending_sent(stream_id);
}

bool QuicTlsSession::stop_sending_received(
    std::uint64_t stream_id) const noexcept {
  return impl_ && impl_->engine.one_rtt &&
         impl_->engine.one_rtt->stop_sending_received(stream_id);
}

std::uint64_t QuicTlsSession::stop_sending_error_code(
    std::uint64_t stream_id) const noexcept {
  return impl_ && impl_->engine.one_rtt
             ? impl_->engine.one_rtt->stop_sending_error_code(stream_id)
             : 0U;
}

std::size_t QuicTlsSession::pending_stream_control_frames() const noexcept {
  return impl_ && impl_->engine.one_rtt
             ? impl_->engine.one_rtt->pending_stream_control_frames()
             : 0U;
}

foundation::Result<std::vector<std::string>> QuicTlsSession::take_aux_datagrams() {
  if (!impl_) return std::vector<std::string>{};
  std::vector<std::string> out;
  impl_->engine.drain_one_rtt_aux(&out);
  return impl_->engine.finish_datagrams(std::move(out));
}

Result<std::vector<std::string>> QuicTlsSession::increase_max_streams(
    std::uint64_t bidi_limit, std::uint64_t uni_limit, std::int64_t now_ms) {
  if (!impl_) return invalid_error("session not created");
  auto& eng = impl_->engine;
  if (!eng.connected_flag) {
    return Error(ErrorCode::kInvalidState, "QUIC TLS handshake is not complete");
  }
  if (!eng.one_rtt) {
    auto r = eng.setup_one_rtt_if_ready();
    if (!r.ok()) return r.error();
    if (!eng.one_rtt) {
      return Error(ErrorCode::kInvalidState,
                   "1-RTT keys or transport parameters not ready");
    }
  }
  auto out = eng.one_rtt->increase_max_streams(bidi_limit, uni_limit, now_ms);
  if (!out.ok()) return out.error();
  auto list = std::move(out).take();
  eng.drain_one_rtt_aux(&list, now_ms);
  return eng.finish_datagrams(std::move(list));
}

std::vector<std::string> QuicTlsSession::take_new_tokens() {
  if (!impl_) return {};
  auto& eng = impl_->engine;
  std::vector<std::string> out;
  out.swap(eng.received_new_tokens);
  if (eng.one_rtt) {
    auto more = eng.one_rtt->take_new_tokens();
    out.insert(out.end(), more.begin(), more.end());
  }
  return out;
}

std::string QuicTlsSession::issued_new_token() const noexcept {
  return impl_ ? impl_->engine.issued_new_token : std::string{};
}

QuicCongestionStats QuicTlsSession::congestion_stats() const noexcept {
  if (!impl_ || !impl_->engine.one_rtt) return QuicCongestionStats{};
  return impl_->engine.one_rtt->congestion_stats();
}

QuicHandshakeLossStats QuicTlsSession::handshake_loss_stats() const noexcept {
  QuicHandshakeLossStats stats;
  if (!impl_) return stats;
  const auto& init = impl_->engine.levels[0U];
  const auto& hs = impl_->engine.levels[1U];
  stats.initial_smoothed_rtt_ms = init.smoothed_rtt_ms;
  stats.initial_min_rtt_ms = init.min_rtt_ms;
  stats.initial_pto_ms = impl_->engine.base_pto_ms(init);
  stats.initial_pto_count = init.pto_count;
  stats.initial_lost_packets = init.loss_packets;
  stats.initial_pto_probes = init.pto_probes;
  stats.handshake_smoothed_rtt_ms = hs.smoothed_rtt_ms;
  stats.handshake_min_rtt_ms = hs.min_rtt_ms;
  stats.handshake_pto_ms = impl_->engine.base_pto_ms(hs);
  stats.handshake_pto_count = hs.pto_count;
  stats.handshake_lost_packets = hs.loss_packets;
  stats.handshake_pto_probes = hs.pto_probes;
  return stats;
}

QuicHandshakeCongestionStats QuicTlsSession::handshake_congestion_stats()
    const noexcept {
  QuicHandshakeCongestionStats stats;
  if (!impl_) return stats;
  const auto& eng = impl_->engine;
  const auto& init = eng.levels[0U];
  const auto& hs = eng.levels[1U];
  stats.initial_cwnd_bytes =
      init.cwnd_bytes != 0U ? init.cwnd_bytes : eng.handshake_initial_cwnd();
  stats.initial_bytes_in_flight = init.bytes_in_flight;
  stats.initial_pacing_rate_bytes_per_sec = eng.handshake_pacing_rate(init);
  stats.initial_congestion_events = init.congestion_events;
  stats.initial_cwnd_limited_packets = init.cwnd_limited_packets;
  stats.initial_pacing_limited_packets = init.pacing_limited_packets;
  stats.initial_in_recovery = init.in_recovery;
  stats.handshake_cwnd_bytes =
      hs.cwnd_bytes != 0U ? hs.cwnd_bytes : eng.handshake_initial_cwnd();
  stats.handshake_bytes_in_flight = hs.bytes_in_flight;
  stats.handshake_pacing_rate_bytes_per_sec = eng.handshake_pacing_rate(hs);
  stats.handshake_congestion_events = hs.congestion_events;
  stats.handshake_cwnd_limited_packets = hs.cwnd_limited_packets;
  stats.handshake_pacing_limited_packets = hs.pacing_limited_packets;
  stats.handshake_in_recovery = hs.in_recovery;
  return stats;
}

QuicAmplificationStats QuicTlsSession::anti_amplification_stats() const noexcept {
  QuicAmplificationStats stats;
  if (!impl_) return stats;
  const auto& eng = impl_->engine;
  stats.received_bytes = eng.unvalidated_rx_bytes;
  stats.sent_bytes = eng.unvalidated_tx_bytes;
  stats.limit_bytes = 3ULL * eng.unvalidated_rx_bytes;
  stats.limited_packets = eng.amplification_limited_packets;
  stats.address_validated = eng.client_address_validated;
  return stats;
}

QuicFlowControlStats QuicTlsSession::flow_stats() const noexcept {
  if (!impl_ || !impl_->engine.one_rtt) return QuicFlowControlStats{};
  return impl_->engine.one_rtt->flow_stats();
}

QuicEcnStats QuicTlsSession::ecn_stats() const noexcept {
  QuicEcnStats stats;
  if (!impl_) return stats;
  auto& eng = impl_->engine;
  for (const auto& ls : eng.levels) {
    stats.ect0_received += ls.ecn.ect0;
    stats.ect1_received += ls.ecn.ect1;
    stats.ce_received += ls.ecn.ce;
  }
  stats.ect0_received += eng.early_ecn.ect0;
  stats.ect1_received += eng.early_ecn.ect1;
  stats.ce_received += eng.early_ecn.ce;
  if (eng.one_rtt) {
    auto s = eng.one_rtt->ecn_stats();
    stats.ect0_received += s.ect0_received;
    stats.ect1_received += s.ect1_received;
    stats.ce_received += s.ce_received;
    stats.ect0_acked = s.ect0_acked;
    stats.ect1_acked = s.ect1_acked;
    stats.ce_acked = s.ce_acked;
    stats.ecn_congestion_events = s.ecn_congestion_events;
    stats.ecn_active = s.ecn_active;
  } else {
    stats.ecn_active = eng.options.ecn_enabled;
  }
  return stats;
}

QuicEcnCodepoint QuicTlsSession::outgoing_ecn_codepoint() const noexcept {
  if (!impl_ || !impl_->engine.options.ecn_enabled) {
    return QuicEcnCodepoint::kNotEct;
  }
  if (impl_->engine.one_rtt) {
    return impl_->engine.one_rtt->outgoing_ecn_codepoint();
  }
  return QuicEcnCodepoint::kEct0;
}

bool QuicTlsSession::coalesce_packets_enabled() const noexcept {
  return impl_ && impl_->engine.options.coalesce_packets;
}

std::size_t QuicTlsSession::max_datagram_size() const noexcept {
  if (!impl_) return 0U;
  const auto& o = impl_->engine.options;
  return o.max_datagram_size != 0U ? o.max_datagram_size
                                   : 4U * o.max_packet_payload;
}

foundation::Result<std::vector<std::string>> QuicTlsSession::initiate_key_update(
    std::int64_t now_ms) {
  if (!impl_) return invalid_error("session not created");
  auto& eng = impl_->engine;
  if (!eng.connected_flag) {
    return Error(ErrorCode::kInvalidState, "QUIC TLS handshake is not complete");
  }
  if (eng.closed_flag || eng.failed) {
    return Error(ErrorCode::kInvalidState, "QUIC TLS session is closed or failed");
  }
  if (!eng.one_rtt) {
    auto r = eng.setup_one_rtt_if_ready();
    if (!r.ok()) return r.error();
    if (!eng.one_rtt) {
      return Error(ErrorCode::kInvalidState, "1-RTT keys are not ready");
    }
  }
  auto out = eng.one_rtt->initiate_key_update(now_ms);
  if (!out.ok()) return out.error();
  auto list = std::move(out).take();
  eng.drain_one_rtt_aux(&list, now_ms);
  return eng.finish_datagrams(std::move(list));
}

bool QuicTlsSession::key_phase() const noexcept {
  return impl_ && impl_->engine.one_rtt && impl_->engine.one_rtt->key_phase();
}

bool QuicTlsSession::key_update_pending() const noexcept {
  return impl_ && impl_->engine.one_rtt &&
         impl_->engine.one_rtt->key_update_pending();
}

std::uint64_t QuicTlsSession::key_update_count() const noexcept {
  return impl_ && impl_->engine.one_rtt
             ? impl_->engine.one_rtt->key_update_count()
             : 0U;
}

foundation::Result<std::vector<std::string>> QuicTlsSession::migrate_to(
    std::string new_dcid, std::int64_t now_ms) {
  if (!impl_) return invalid_error("session not created");
  auto& eng = impl_->engine;
  if (!eng.connected_flag || !eng.one_rtt) {
    return Error(ErrorCode::kInvalidState,
                 "QUIC migration requires an established 1-RTT session");
  }
  auto out = eng.one_rtt->migrate_to(std::move(new_dcid), now_ms);
  if (!out.ok()) return out.error();
  std::vector<std::string> list{std::move(out).take()};
  eng.drain_one_rtt_aux(&list, now_ms);
  return eng.finish_datagrams(std::move(list));
}

foundation::Result<std::optional<std::string>>
QuicTlsSession::on_peer_address_change(std::int64_t now_ms) {
  if (!impl_) return invalid_error("session not created");
  auto& eng = impl_->engine;
  if (!eng.connected_flag || !eng.one_rtt) {
    return Error(ErrorCode::kInvalidState,
                 "QUIC path validation requires an established 1-RTT session");
  }
  return eng.one_rtt->on_peer_address_change(now_ms);
}

bool QuicTlsSession::rebinding_detected() const noexcept {
  return impl_ && impl_->engine.one_rtt &&
         impl_->engine.one_rtt->rebinding_detected();
}

bool QuicTlsSession::path_validated() const noexcept {
  return impl_ && impl_->engine.one_rtt &&
         impl_->engine.one_rtt->path_validated();
}

foundation::Result<std::vector<std::string>> QuicTlsSession::issue_connection_id(
    std::string connection_id, std::string reset_token,
    std::uint64_t retire_prior_to, std::int64_t now_ms) {
  if (!impl_) return invalid_error("session not created");
  auto& eng = impl_->engine;
  if (!eng.connected_flag || !eng.one_rtt) {
    return Error(ErrorCode::kInvalidState,
                 "QUIC NEW_CONNECTION_ID requires an established 1-RTT session");
  }
  auto out = eng.one_rtt->issue_connection_id(
      std::move(connection_id), std::move(reset_token), retire_prior_to, now_ms);
  if (!out.ok()) return out.error();
  std::vector<std::string> list{std::move(out).take()};
  eng.drain_one_rtt_aux(&list, now_ms);
  return eng.finish_datagrams(std::move(list));
}

foundation::Result<std::vector<std::string>> QuicTlsSession::retire_connection_id(
    std::uint64_t sequence_number) {
  if (!impl_) return invalid_error("session not created");
  auto& eng = impl_->engine;
  if (!eng.connected_flag || !eng.one_rtt) {
    return Error(ErrorCode::kInvalidState,
                 "QUIC RETIRE_CONNECTION_ID requires an established 1-RTT session");
  }
  auto out = eng.one_rtt->retire_connection_id(sequence_number);
  if (!out.ok()) return out.error();
  std::vector<std::string> list;
  eng.drain_one_rtt_aux(&list);
  return eng.finish_datagrams(std::move(list));
}

foundation::Result<std::vector<std::string>> QuicTlsSession::rotate_peer_dcid() {
  if (!impl_) return invalid_error("session not created");
  auto& eng = impl_->engine;
  if (!eng.connected_flag || !eng.one_rtt) {
    return Error(ErrorCode::kInvalidState,
                 "QUIC DCID rotation requires an established 1-RTT session");
  }
  auto out = eng.one_rtt->rotate_peer_dcid();
  if (!out.ok()) return out.error();
  std::vector<std::string> list;
  eng.drain_one_rtt_aux(&list);
  return eng.finish_datagrams(std::move(list));
}

int QuicTlsSession::path_challenge_retries() const noexcept {
  return impl_ && impl_->engine.one_rtt
             ? impl_->engine.one_rtt->path_challenge_retries()
             : 0;
}

std::size_t QuicTlsSession::pending_cid_frames() const noexcept {
  return impl_ && impl_->engine.one_rtt
             ? impl_->engine.one_rtt->pending_cid_frames()
             : 0U;
}

bool QuicTlsSession::stateless_reset_received() const noexcept {
  return impl_ && (impl_->engine.stateless_reset_received_flag ||
                   (impl_->engine.one_rtt &&
                    impl_->engine.one_rtt->stateless_reset_received()));
}

std::string QuicTlsSession::local_stateless_reset_token() const {
  return impl_ ? impl_->engine.local_reset_token : std::string{};
}

foundation::Result<std::optional<std::string>>
QuicTlsSession::stateless_reset_for(std::string_view triggering_packet) const {
  if (!impl_) return invalid_error("session not created");
  const auto& eng = impl_->engine;
  if (eng.one_rtt) return eng.one_rtt->stateless_reset_for(triggering_packet);
  if (triggering_packet.size() < 22U) return std::optional<std::string>{};
  const auto first = static_cast<unsigned char>(triggering_packet[0]);
  if ((first & 0xC0U) != 0x40U) return std::optional<std::string>{};
  if (eng.local_reset_token.size() != 16U) {
    return std::optional<std::string>{};
  }
  auto pkt = quic_encode_stateless_reset(eng.local_reset_token,
                                         triggering_packet.size() - 1U);
  if (!pkt.ok()) return pkt.error();
  return std::optional<std::string>(std::move(pkt).take());
}

std::uint64_t QuicTlsSession::current_peer_dcid_sequence() const noexcept {
  return impl_ && impl_->engine.one_rtt
             ? impl_->engine.one_rtt->current_peer_dcid_sequence()
             : 0U;
}

std::vector<std::string> QuicTlsSession::peer_connection_ids() const noexcept {
  return impl_ && impl_->engine.one_rtt
             ? impl_->engine.one_rtt->peer_connection_ids()
             : std::vector<std::string>{};
}

std::vector<std::string> QuicTlsSession::local_connection_ids() const noexcept {
  return impl_ && impl_->engine.one_rtt
             ? impl_->engine.one_rtt->issued_connection_ids()
             : std::vector<std::string>{};
}

foundation::Result<std::vector<std::string>> QuicTlsSession::send_datagram(
    std::string_view data) {
  if (!impl_ || !impl_->engine.one_rtt) {
    return Error(ErrorCode::kInvalidState, "1-RTT DATAGRAM requires established keys");
  }
  auto& eng = impl_->engine;
  auto out = eng.one_rtt->send_datagram(data);
  if (!out.ok()) return out.error();
  auto list = std::move(out).take();
  eng.drain_one_rtt_aux(&list);
  return eng.finish_datagrams(std::move(list));
}

foundation::Result<std::vector<std::string>> QuicTlsSession::take_datagrams() {
  if (!impl_ || !impl_->engine.one_rtt) return std::vector<std::string>{};
  return impl_->engine.one_rtt->take_datagrams();
}

std::string QuicTlsSession::resumption_session() const {
  if (!impl_) return {};
  return impl_->engine.resumption_session;
}

bool QuicTlsSession::session_resumed() const noexcept {
  return impl_ && impl_->engine.ssl != nullptr &&
         impl_->engine.connected_flag &&
         SSL_session_reused(impl_->engine.ssl) != 0;
}

foundation::Result<std::vector<std::string>> QuicTlsSession::send_early_data(
    std::string_view data, bool fin, std::int64_t now_ms) {
  if (!impl_) return invalid_error("session not created");
  auto& eng = impl_->engine;
  if (eng.options.is_server) {
    return Error(ErrorCode::kInvalidState,
                 "QUIC TLS: 0-RTT early data is client-only");
  }
  if (!eng.started) {
    return Error(ErrorCode::kInvalidState,
                 "QUIC TLS: call start() before send_early_data()");
  }
  if (eng.connected_flag || eng.closed_flag || eng.failed) {
    return Error(ErrorCode::kInvalidState,
                 "QUIC TLS: handshake already complete or closed");
  }
  if (eng.options.resumption_session.empty()) {
    return Error(ErrorCode::kInvalidState,
                 "QUIC TLS: 0-RTT early data requires resumption_session");
  }
  if (data.empty() && !fin) return std::vector<std::string>{};
  std::size_t total_written = 0U;
  for (int iter = 0; iter < 8 && total_written < data.size(); ++iter) {
    std::size_t written = 0U;
    const int r = SSL_write_early_data(
        eng.ssl, data.data() + total_written, data.size() - total_written,
        &written);
    if (r == 1) {
      total_written += written;
      continue;
    }
    const int err = SSL_get_error(eng.ssl, r);
    if (err == SSL_ERROR_WANT_WRITE || err == SSL_ERROR_WANT_READ) continue;
    eng.fail("SSL_write_early_data failed: " + ssl_error_text());
    return tls_error(eng.last_error);
  }
  if (total_written < data.size()) {
    return Error(ErrorCode::kInvalidState,
                 "QUIC TLS: early data was not written by TLS");
  }
  // handle_ssl_write decrypted the early-data TLS record(s) into
  // early_plain_written; those bytes are carried as 0-RTT STREAM frames.
  std::string plain = std::move(eng.early_plain_written);
  eng.early_plain_written.clear();
  if (plain.empty() && !data.empty()) plain.assign(data);
  auto out = eng.emit_zero_rtt_stream(plain, fin);
  if (!out.ok()) return out.error();
  (void)now_ms;
  return eng.finish_datagrams(std::move(out).take());
}

bool QuicTlsSession::early_data_accepted() const noexcept {
  return impl_ && impl_->engine.ssl != nullptr &&
         impl_->engine.connected_flag &&
         SSL_get_early_data_status(impl_->engine.ssl) ==
             SSL_EARLY_DATA_ACCEPTED;
}

bool QuicTlsSession::early_data_ready() const noexcept {
  return impl_ && !impl_->engine.options.is_server &&
         !impl_->engine.options.resumption_session.empty() &&
         !impl_->engine.connected_flag && !impl_->engine.closed_flag &&
         !impl_->engine.failed;
}

foundation::Result<std::vector<std::string>> QuicTlsSession::send_early_stream(
    std::uint64_t stream_id, std::string_view data, bool fin,
    std::int64_t now_ms) {
  (void)now_ms;
  if (!impl_) return invalid_error("session not created");
  auto& eng = impl_->engine;
  if (eng.options.is_server) {
    return Error(ErrorCode::kInvalidState,
                 "QUIC TLS: 0-RTT early streams are client-only");
  }
  if (!eng.started) {
    return Error(ErrorCode::kInvalidState,
                 "QUIC TLS: call start() before send_early_stream()");
  }
  if (eng.connected_flag || eng.closed_flag || eng.failed) {
    return Error(ErrorCode::kInvalidState,
                 "QUIC TLS: handshake already complete or closed");
  }
  if (eng.options.resumption_session.empty()) {
    return Error(ErrorCode::kInvalidState,
                 "QUIC TLS: 0-RTT early streams require resumption_session");
  }
  if (data.empty() && !fin) return std::vector<std::string>{};
  auto out = eng.emit_early_app_stream(stream_id, data, fin);
  if (!out.ok()) return out.error();
  return eng.finish_datagrams(std::move(out).take());
}

foundation::Result<std::string> QuicTlsSession::read_early_stream(
    std::uint64_t stream_id) {
  if (!impl_) return invalid_error("session not created");
  return impl_->engine.take_early_stream(stream_id);
}

std::vector<std::uint64_t> QuicTlsSession::early_streams() const noexcept {
  return impl_ ? impl_->engine.early_stream_ids()
               : std::vector<std::uint64_t>{};
}

foundation::Result<std::vector<std::string>> QuicTlsSession::close(
    std::uint64_t error_code, std::string_view reason, bool application_close) {
  if (!impl_) return std::vector<std::string>{};
  auto& eng = impl_->engine;
  if (eng.closed_flag) return std::vector<std::string>{};
  eng.closed_flag = true;
  if (eng.one_rtt) {
    return eng.one_rtt->close(error_code, reason, application_close);
  }
  std::vector<std::string> out;
  for (std::size_t lvl = 0U; lvl < 2U; ++lvl) {
    auto& ls = eng.levels[lvl];
    if (ls.write_keys.key.size() != 16U) continue;
    QuicFrame cf;
    cf.type = static_cast<std::uint64_t>(QuicFrameType::kConnectionClose);
    cf.error_code = error_code;
    cf.data.assign(reason);
    auto encoded = quic_encode_frame(cf);
    if (!encoded.ok()) continue;
    const std::uint64_t pn = ls.next_pn++;
    auto pkt = eng.protect_level_packet(lvl, encoded.value(), pn);
    if (pkt.ok()) out.push_back(std::move(pkt).take());
  }
  return eng.finish_datagrams(std::move(out));
}

bool QuicTlsSession::connected() const noexcept {
  return impl_ != nullptr && impl_->engine.connected_flag;
}

bool QuicTlsSession::handshake_done_sent() const noexcept {
  return impl_ != nullptr && impl_->engine.handshake_done_sent;
}

bool QuicTlsSession::handshake_done_received() const noexcept {
  return impl_ != nullptr && impl_->engine.one_rtt != nullptr &&
         impl_->engine.one_rtt->handshake_done_received();
}

bool QuicTlsSession::handshake_keys_discarded() const noexcept {
  return impl_ != nullptr && impl_->engine.handshake_keys_discarded;
}

std::string QuicTlsSession::alpn() const {
  if (!impl_ || impl_->engine.ssl == nullptr || !impl_->engine.connected_flag) {
    return {};
  }
  const unsigned char* data = nullptr;
  unsigned int len = 0U;
  SSL_get0_alpn_selected(impl_->engine.ssl, &data, &len);
  if (data == nullptr || len == 0U) return {};
  return std::string(reinterpret_cast<const char*>(data), len);
}

std::string QuicTlsSession::peer_certificate_sha256_hex() const {
  if (!impl_ || impl_->engine.ssl == nullptr || !impl_->engine.connected_flag) {
    return {};
  }
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
  X509* cert = SSL_get1_peer_certificate(impl_->engine.ssl);
#else
  X509* cert = SSL_get_peer_certificate(impl_->engine.ssl);
#endif
  if (cert == nullptr) return {};
  unsigned char* der = nullptr;
  const int size = i2d_X509(cert, &der);
  X509_free(cert);
  if (size <= 0 || der == nullptr) {
    if (der != nullptr) OPENSSL_free(der);
    return {};
  }
  const std::string hex = foundation::sha256_hex(std::string_view(
      reinterpret_cast<const char*>(der), static_cast<std::size_t>(size)));
  OPENSSL_free(der);
  return hex;
}

std::string QuicTlsSession::peer_public_key_sha256_hex() const {
  if (!impl_ || impl_->engine.ssl == nullptr || !impl_->engine.connected_flag) {
    return {};
  }
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
  X509* cert = SSL_get1_peer_certificate(impl_->engine.ssl);
#else
  X509* cert = SSL_get_peer_certificate(impl_->engine.ssl);
#endif
  if (cert == nullptr) return {};
  EVP_PKEY* pkey = X509_get_pubkey(cert);
  X509_free(cert);
  if (pkey == nullptr) return {};
  unsigned char* der = nullptr;
  const int size = i2d_PUBKEY(pkey, &der);
  EVP_PKEY_free(pkey);
  if (size <= 0 || der == nullptr) {
    if (der != nullptr) OPENSSL_free(der);
    return {};
  }
  const std::string hex = foundation::sha256_hex(std::string_view(
      reinterpret_cast<const char*>(der), static_cast<std::size_t>(size)));
  OPENSSL_free(der);
  return hex;
}

const QuicTransportParameters& QuicTlsSession::local_transport_parameters()
    const noexcept {
  static const QuicTransportParameters kDefault;
  return impl_ != nullptr ? impl_->engine.local_tp : kDefault;
}

std::optional<QuicTransportParameters> QuicTlsSession::peer_transport_parameters()
    const {
  if (!impl_) return std::nullopt;
  return impl_->engine.peer_tp;
}

std::string QuicTlsSession::initial_dcid() const {
  if (!impl_) return {};
  return impl_->engine.original_dcid;
}

std::string QuicTlsSession::local_scid() const {
  if (!impl_) return {};
  return impl_->engine.local_scid;
}

std::string QuicTlsSession::current_dcid() const {
  if (!impl_) return {};
  if (impl_->engine.one_rtt) return impl_->engine.one_rtt->current_dcid();
  return impl_->engine.peer_scid.empty() ? impl_->engine.original_dcid
                                         : impl_->engine.peer_scid;
}

std::string QuicTlsSession::peer_scid() const {
  if (!impl_) return {};
  return impl_->engine.peer_scid;
}

bool QuicTlsSession::closed() const noexcept {
  if (!impl_) return true;
  return impl_->engine.closed_flag ||
         (impl_->engine.one_rtt && impl_->engine.one_rtt->closed());
}

bool QuicTlsSession::peer_closed() const noexcept {
  if (!impl_) return false;
  return impl_->engine.peer_closed_flag ||
         (impl_->engine.one_rtt && impl_->engine.one_rtt->peer_closed());
}

bool QuicTlsSession::retry_used() const noexcept {
  return impl_ != nullptr && impl_->engine.retry_used;
}

std::string QuicTlsSession::last_error() const {
  if (!impl_) return "session not created";
  return impl_->engine.last_error;
}

bool QuicTlsSession::handshake_timed_out(std::int64_t now_ms) const noexcept {
  if (!impl_ || impl_->engine.connected_flag) return false;
  const auto& eng = impl_->engine;
  const std::int64_t ts = now_ms < 0 ? steady_now_ms() : now_ms;
  return eng.options.handshake_timeout_ms > 0 &&
         ts - eng.start_ms > eng.options.handshake_timeout_ms;
}

}  // namespace apparch::platform
