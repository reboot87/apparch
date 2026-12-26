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
#include <openssl/evp.h>
#include <openssl/err.h>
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
  };

  QuicTlsOptions options;
  std::string initial_dcid;   // DCID used to derive Initial keys (changes after Retry)
  std::string original_dcid;  // ODCID: first client Initial DCID (Retry tag/TP)
  std::string local_scid;
  std::string peer_scid;
  std::string retry_scid;     // server Retry SCID / client's expected retry_source_connection_id
  std::string retry_token;    // address validation token (server issued / client echoed)
  bool retry_used = false;    // Retry exchanged on this session
  bool server_packet_seen = false;  // client processed a server Initial/Handshake

  SSL_CTX* ctx = nullptr;
  SSL* ssl = nullptr;
  BIO* bio = nullptr;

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
  std::string last_error;
  bool key_derive_failed = false;
  bool failed = false;
  bool connected_flag = false;
  bool closed_flag = false;
  bool peer_closed_flag = false;
  bool started = false;
  std::int64_t start_ms = 0;

  std::unique_ptr<QuicConnection> one_rtt;
  std::deque<std::string> early_one_rtt;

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
    if (hs_write_label) {
      store_quic_and_record(secret, true);
    } else if (hs_read_label) {
      store_quic_and_record(secret, false);
    } else if (rtt_write_label) {
      eng->one_rtt_write_secret = secret;
    } else if (rtt_read_label) {
      eng->one_rtt_read_secret = secret;
    }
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
        if (tls_w_key.empty()) {
          fail("encrypted handshake record before write secret");
          return false;
        }
        auto dec = quic_aes128_gcm_decrypt(tls_w_key,
                                           make_tls_record_nonce(tls_w_iv, tls_w_seq),
                                           hdr, body);
        ++tls_w_seq;
        if (!dec.ok()) {
          fail("failed to decrypt own TLS record: " + dec.error().message);
          return false;
        }
        std::string plain = std::move(dec).take();
        while (!plain.empty() && plain.back() == '\0') plain.pop_back();
        if (plain.empty()) {
          fail("empty TLS record inner content");
          return false;
        }
        const auto inner_type = static_cast<unsigned char>(plain.back());
        plain.pop_back();
        if (inner_type == 0x16U) {
          levels[1].crypto_tx.append(plain);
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
    SSL_CTX_set_num_tickets(ctx, 0);  // no post-handshake NewSessionTicket CRYPTO
    SSL_CTX_set_keylog_callback(ctx, keylog_cb);

    unsigned int ext_flags = SSL_EXT_CLIENT_HELLO |
                             SSL_EXT_TLS1_3_ENCRYPTED_EXTENSIONS |
                             SSL_EXT_IGNORE_ON_RESUMPTION;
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
    SSL_set_mode(ssl, SSL_MODE_AUTO_RETRY);

    BIO_METHOD* method = bio_method();
    if (method == nullptr) return tls_error("BIO_meth_new failed");
    bio = BIO_new(method);
    if (bio == nullptr) return tls_error("BIO_new failed");
    BIO_set_data(bio, this);
    BIO_set_init(bio, 1);
    SSL_set_bio(ssl, bio, bio);  // ssl owns bio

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
        ack.type = static_cast<std::uint64_t>(QuicFrameType::kAck);
        ack.ack_delay = 0U;
        ack.ack_ranges = build_ack_ranges(ls.received_pns, &ack.largest_ack);
        auto encoded = quic_encode_frame(ack);
        if (!encoded.ok()) return encoded.error();
        frames_plain.append(encoded.value());
      }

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
      ls.received_pns.clear();
      ls.crypto_tx.erase(0U, consumed);
      ls.crypto_tx_offset += consumed;

      const std::uint64_t pn = ls.next_pn++;
      auto pkt = protect_level_packet(level_idx, frames_plain, pn);
      if (!pkt.ok()) return pkt.error();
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

  void drain_one_rtt_aux(std::vector<std::string>* out) {
    if (!one_rtt) return;
    auto a = one_rtt->take_ack();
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
      flush_crypto_to_tls();
      if (key_derive_failed) {
        fail("failed to derive QUIC keys from TLS traffic secret");
        return tls_error(last_error);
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

  Result<void> setup_one_rtt_if_ready() {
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
    qo.max_packet_payload = options.max_packet_payload;
    qo.max_datagram_frame_size = options.transport_parameters.max_datagram_frame_size;
    qo.peer_max_datagram_frame_size = peer_tp->max_datagram_frame_size;
    qo.active_connection_id_limit =
        std::max<std::uint64_t>(2U, peer_tp->active_connection_id_limit);
    auto conn = QuicConnection::create(std::move(qo));
    if (!conn.ok()) return conn.error();
    one_rtt = std::make_unique<QuicConnection>(std::move(conn).take());
    auto ku = one_rtt->enable_key_updates(one_rtt_read_secret, one_rtt_write_secret);
    if (!ku.ok()) return ku.error();
    for (const std::string& early : early_one_rtt) {
      auto rec = one_rtt->receive_packet(early);
      if (!rec.ok()) return rec.error();
    }
    early_one_rtt.clear();
    return {};
  }

  // ---- Frame handling ----

  Result<void> handle_handshake_frame(const QuicFrame& frame, std::size_t level_idx) {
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
      std::vector<SentCrypto> kept;
      kept.reserve(ls.unacked.size());
      for (auto& s : ls.unacked) {
        if (!ack_covers_pn(frame, s.pn)) kept.push_back(std::move(s));
      }
      ls.unacked = std::move(kept);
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
      auto r = handle_handshake_frame(f, level_idx);
      if (!r.ok()) return r.error();
    }
    if (ack_eliciting) {
      ls.received_pns.insert(pn);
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
    levels[0].received_pns.clear();
    levels[0].largest_rx_pn = 0U;
    levels[0].has_rx_pn = false;
    auto emitted = emit_level(0U, out, now_ms);
    if (!emitted.ok()) return emitted.error();
    return true;
  }

  Result<std::vector<std::string>> receive_impl(std::string_view datagram,
                                                std::int64_t now_arg) {
    const std::int64_t now_ms = effective_now(now_arg);
    if (closed_flag || failed) {
      return Error(ErrorCode::kInvalidState, "QUIC TLS session is closed or failed");
    }
    std::vector<std::string> out;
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
      if (!env.long_header) {
        const std::string short_bytes = std::string(datagram.substr(pos));
        if (one_rtt) {
          auto r = one_rtt->receive_packet(short_bytes, now_arg);
          if (!r.ok()) return r.error();
        } else {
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
            // A non-empty token that was not issued by this server cannot be
            // validated; RFC 9000 section 8.1.2 forbids another Retry, so
            // close with INVALID_TOKEN.
            if (!retry_used ||
                !foundation::constant_time_equal(env.token, retry_token)) {
              auto r = emit_initial_invalid_token_close(env, &out);
              if (!r.ok()) return r.error();
              return out;
            }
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
      if (env.long_type == QuicLongPacketType::kHandshake &&
          levels[1].read_keys.key.size() != 16U) {
        if (pending_handshake_packets.size() < 64U) {
          pending_handshake_packets.emplace_back(env, slice);
        }
        continue;
      }
      auto r = process_long_packet(env, slice, now_ms);
      if (!r.ok()) return r.error();
    }

    auto drive = drive_tls(now_ms);
    if (!drive.ok()) return drive.error();
    auto pd = drain_pending_handshake(now_ms);
    if (!pd.ok()) return pd.error();
    auto d1 = drive_tls(now_ms);
    if (!d1.ok()) return d1.error();

    auto e0 = emit_level(0U, &out, now_ms);
    if (!e0.ok()) return e0.error();
    auto e1 = emit_level(1U, &out, now_ms);
    if (!e1.ok()) return e1.error();

    auto so = setup_one_rtt_if_ready();
    if (!so.ok()) return so.error();
    if (one_rtt) {
      // Flush STREAM data unblocked by incoming ACKs or MAX_DATA/MAX_STREAM_DATA
      // immediately in the receive() return value (never via a hidden buffer).
      auto rr = one_rtt->retransmit(effective_now(now_arg));
      if (!rr.ok()) return rr.error();
      for (auto& pkt : rr.value()) out.push_back(std::move(pkt));
    }
    drain_one_rtt_aux(&out);
    return out;
  }

  Result<std::vector<std::string>> retransmit_impl(std::int64_t now_arg) {
    if (closed_flag || failed) {
      return Error(ErrorCode::kInvalidState, "QUIC TLS session is closed or failed");
    }
    const std::int64_t now_ms = effective_now(now_arg);
    std::vector<std::string> out;
    for (std::size_t lvl = 0U; lvl < 2U; ++lvl) {
      auto& ls = levels[lvl];
      if (ls.write_keys.key.size() != 16U) continue;
      std::size_t sent_count = 0U;
      for (SentCrypto& s : ls.unacked) {
        const auto shift = static_cast<unsigned>(std::min(s.retries, 4));
        const std::int64_t backoff = options.initial_pto_ms * (1LL << shift);
        if (now_ms - s.last_sent_ms < backoff) continue;
        QuicFrame cf;
        cf.type = static_cast<std::uint64_t>(QuicFrameType::kCrypto);
        cf.offset = s.offset;
        cf.data = s.data;
        auto encoded = quic_encode_frame(cf);
        if (!encoded.ok()) return encoded.error();
        const std::uint64_t pn = ls.next_pn++;
        auto pkt = protect_level_packet(lvl, encoded.value(), pn);
        if (!pkt.ok()) return pkt.error();
        s.pn = pn;
        s.last_sent_ms = now_ms;
        ++s.retries;
        out.push_back(std::move(pkt).take());
        if (++sent_count >= 16U) break;  // bound retransmission burst per call
      }
    }
    if (one_rtt) {
      auto r = one_rtt->retransmit(now_ms);
      if (r.ok()) {
        for (auto& p : r.value()) out.push_back(std::move(p));
      }
    }
    drain_one_rtt_aux(&out);
    return out;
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
    // Trigger ClientHello generation through SSL_connect; in_bio is empty so
    // SSL_connect emits ClientHello and then returns WANT_READ.
    auto r = eng.drive_tls(ts);
    if (!r.ok()) return r.error();
    auto e = eng.emit_level(0U, &out, ts);
    if (!e.ok()) return e.error();
  }
  return out;
}

foundation::Result<std::vector<std::string>> QuicTlsSession::receive(
    std::string_view datagram, std::int64_t now_ms) {
  if (!impl_) return invalid_error("session not created");
  auto& eng = impl_->engine;
  if (!eng.started) {
    auto s = start(now_ms);
    if (!s.ok()) return s.error();
  }
  if (eng.closed_flag || eng.failed) {
    return Error(ErrorCode::kInvalidState, "QUIC TLS session is closed or failed");
  }
  return eng.receive_impl(datagram, now_ms);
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
  eng.drain_one_rtt_aux(&list);
  return list;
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

foundation::Result<std::vector<std::string>> QuicTlsSession::take_aux_datagrams() {
  if (!impl_) return std::vector<std::string>{};
  std::vector<std::string> out;
  impl_->engine.drain_one_rtt_aux(&out);
  return out;
}

QuicCongestionStats QuicTlsSession::congestion_stats() const noexcept {
  if (!impl_ || !impl_->engine.one_rtt) return QuicCongestionStats{};
  return impl_->engine.one_rtt->congestion_stats();
}

QuicFlowControlStats QuicTlsSession::flow_stats() const noexcept {
  if (!impl_ || !impl_->engine.one_rtt) return QuicFlowControlStats{};
  return impl_->engine.one_rtt->flow_stats();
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
  eng.drain_one_rtt_aux(&list);
  return list;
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
  return list;
}

foundation::Result<std::vector<std::string>> QuicTlsSession::take_datagrams() {
  if (!impl_ || !impl_->engine.one_rtt) return std::vector<std::string>{};
  return impl_->engine.one_rtt->take_datagrams();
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
  return out;
}

bool QuicTlsSession::connected() const noexcept {
  return impl_ != nullptr && impl_->engine.connected_flag;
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
