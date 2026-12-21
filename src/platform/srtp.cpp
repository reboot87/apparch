#include "platform/srtp.hpp"

#include <algorithm>
#include <cstring>
#include <memory>
#include <utility>

#include "foundation/text/aes.hpp"
#include "foundation/text/checksum.hpp"

namespace apparch::platform {

namespace {

using foundation::Aes128;
using foundation::Aes128Block;
using foundation::Aes128Key;
using foundation::Error;
using foundation::ErrorCode;
using foundation::Result;

constexpr std::size_t kRtpFixedHeader = 12U;
constexpr std::size_t kRtcpCommonHeader = 4U;
constexpr std::size_t kSessionKeyBytes = 16U;
constexpr std::size_t kSessionSaltBytes = 14U;
constexpr std::size_t kSessionAuthBytes = 20U;
constexpr std::size_t kReplayWindow = 64U;

Error invalid(const char* function, std::string_view text) {
  return Error(ErrorCode::kInvalidArgument,
               std::string(function) + ": " + std::string(text));
}

Error malformed(const char* function, std::string_view text) {
  return Error(ErrorCode::kFormat,
               std::string(function) + ": " + std::string(text));
}

std::uint16_t read_u16(const std::uint8_t* data) {
  return static_cast<std::uint16_t>(
      (static_cast<std::uint16_t>(data[0]) << 8U) | data[1]);
}

std::uint32_t read_u32(const std::uint8_t* data) {
  return (static_cast<std::uint32_t>(data[0]) << 24U) |
         (static_cast<std::uint32_t>(data[1]) << 16U) |
         (static_cast<std::uint32_t>(data[2]) << 8U) | data[3];
}

void write_be32(std::string* out, std::uint32_t value) {
  out->push_back(static_cast<char>((value >> 24U) & 0xFFU));
  out->push_back(static_cast<char>((value >> 16U) & 0xFFU));
  out->push_back(static_cast<char>((value >> 8U) & 0xFFU));
  out->push_back(static_cast<char>(value & 0xFFU));
}

// RFC 3711 section 4.3.1 + 4.3.3: PRF_n(k_master, x) is AES-CM with IV =
// x*2^16, keystream truncated to n bits. `x` is key_id XOR master_salt,
// right-aligned (key_id = label || r, r = index DIV kdr; kdr=0 so r=0).
// With kdr=0 the derivation happens once: the 7-byte key_id right-aligns in
// the 14-byte salt, so the label XORs salt[7] and r (six zero bytes) covers
// salt[8..13]. RFC 3711 B.3 confirms: salt 0EC675AD498AFEEBB6960B3AABE6 with
// label 0x02 gives x = ...FEE9... (byte 7: EB ^ 02 = E9).
//
// Derive an n-byte session value by concatenating successive AES-CM blocks
// from the base input block (incrementing only the low 16 bits, per x*2^16).
template <std::size_t N>
std::array<std::uint8_t, N> derive_value(
    const Aes128& master,
    const std::array<std::uint8_t, kSrtpMasterSaltBytes>& salt,
    std::uint8_t label) {
  std::array<std::uint8_t, 16> x{};
  for (std::size_t index = 0U; index < 14U; ++index) x[index] = salt[index];
  x[7] = static_cast<std::uint8_t>(x[7] ^ label);
  std::array<std::uint8_t, N> out{};
  std::size_t produced = 0U;
  std::uint16_t counter_low = 0U;
  while (produced < N) {
    Aes128Block input{};
    for (std::size_t index = 0U; index < 14U; ++index) input[index] = x[index];
    input[14] = static_cast<std::uint8_t>(counter_low >> 8U);
    input[15] = static_cast<std::uint8_t>(counter_low & 0xFFU);
    const Aes128Block block = master.encrypt(input);
    const std::size_t chunk = std::min<std::size_t>(16U, N - produced);
    std::memcpy(out.data() + produced, block.data(), chunk);
    produced += chunk;
    ++counter_low;
  }
  return out;
}

// SRTP IV = (k_s * 2^16) XOR (SSRC * 2^64) XOR (i * 2^16), 128-bit big-endian.
Aes128Block srtp_iv(const std::array<std::uint8_t, kSessionSaltBytes>& salt,
                    std::uint32_t ssrc, std::uint64_t index) {
  Aes128Block iv{};
  for (std::size_t byte = 0U; byte < 14U; ++byte) iv[byte] = salt[byte];
  // SSRC occupies bytes 4..7 (SSRC * 2^64).
  for (std::size_t byte = 0U; byte < 4U; ++byte) {
    iv[4U + byte] ^= static_cast<std::uint8_t>(ssrc >> (24U - byte * 8U));
  }
  // index (48-bit) * 2^16 occupies bytes 0..5 (i << 16).
  for (std::size_t byte = 0U; byte < 6U; ++byte) {
    iv[byte] ^= static_cast<std::uint8_t>(index >> (40U - byte * 8U));
  }
  return iv;
}

// Returns the RTP header length (fixed + CSRC + extension) or 0 if malformed.
std::size_t rtp_header_length(std::string_view packet) {
  if (packet.size() < kRtpFixedHeader) return 0U;
  const auto* data = reinterpret_cast<const std::uint8_t*>(packet.data());
  const std::size_t csrc = (data[0] & 0x0FU) * 4U;
  std::size_t length = kRtpFixedHeader + csrc;
  if ((data[0] & 0x10U) != 0U) {
    if (length + 4U > packet.size()) return 0U;
    const std::size_t words = read_u16(data + length + 2U);
    length += 4U + words * 4U;
  }
  if (length > packet.size()) return 0U;
  return length;
}

// RFC 3711 Appendix A rollover estimation. `s_l` is the last known extended
// sequence. Returns the estimated 48-bit packet index for `seq`.
std::uint64_t estimate_index(std::uint16_t seq, std::uint32_t roc,
                             std::uint32_t s_l) {
  std::uint32_t v = roc;
  if (s_l < 32768U) {
    if (static_cast<std::int32_t>(seq) - static_cast<std::int32_t>(s_l) >
        32768) {
      v = (roc - 1U) % 0x100000000ULL;
    }
  } else {
    if (static_cast<std::int32_t>(s_l) - 32768 >
        static_cast<std::int32_t>(seq)) {
      v = (roc + 1U) % 0x100000000ULL;
    }
  }
  return static_cast<std::uint64_t>(seq) +
         static_cast<std::uint64_t>(v) * 65536ULL;
}

// 64-packet sliding replay bitmap keyed by packet index. Bit j represents
// index (highest_ - j), so bit 0 is always the newest accepted packet.
class ReplayWindow {
 public:
  bool check_and_set(std::uint64_t index) {
    if (index > highest_) {
      const std::uint64_t shift = index - highest_;
      bitmap_ = shift >= kReplayWindow ? 1ULL : ((bitmap_ << shift) | 1ULL);
      highest_ = index;
      return true;
    }
    const std::uint64_t age = highest_ - index;
    if (age >= kReplayWindow) return false;  // too old
    const std::uint64_t bit = 1ULL << age;
    if ((bitmap_ & bit) != 0U) return false;  // replay
    bitmap_ |= bit;
    return true;
  }

 private:
  std::uint64_t bitmap_ = 0U;
  std::uint64_t highest_ = 0U;
};

}  // namespace

foundation::Result<SrtpKeys> srtp_keys_from_exporter(std::string_view material,
                                                     bool client) {
  // RFC 5764: client_key(16) || server_key(16) || client_salt(14) ||
  // server_salt(14) = 60 bytes for AES-128-CM + HMAC-SHA1.
  if (material.size() < 60U) {
    return invalid(__func__, "DTLS-SRTP exporter material is shorter than 60 bytes");
  }
  SrtpKeys keys;
  const std::size_t key_offset = client ? 0U : 16U;
  const std::size_t salt_offset = client ? 32U : 46U;
  std::memcpy(keys.master_key.data(), material.data() + key_offset, 16U);
  std::memcpy(keys.master_salt.data(), material.data() + salt_offset, 14U);
  return keys;
}

struct SrtpContext::Impl {
  explicit Impl(const SrtpKeys& keys) {
    const Aes128Key key = keys.master_key;
    Aes128 master(key);
    session.rtp_cipher =
        derive_value<kSessionKeyBytes>(master, keys.master_salt, 0x00U);
    session.rtp_auth =
        derive_value<kSessionAuthBytes>(master, keys.master_salt, 0x01U);
    session.rtp_salt =
        derive_value<kSessionSaltBytes>(master, keys.master_salt, 0x02U);
    session.rtcp_cipher =
        derive_value<kSessionKeyBytes>(master, keys.master_salt, 0x03U);
    session.rtcp_auth =
        derive_value<kSessionAuthBytes>(master, keys.master_salt, 0x04U);
    session.rtcp_salt =
        derive_value<kSessionSaltBytes>(master, keys.master_salt, 0x05U);
  }

  SessionKeys session;
  Aes128 rtp_cipher{session.rtp_cipher};
  Aes128 rtcp_cipher{session.rtcp_cipher};

  // RTP send state.
  std::uint32_t send_roc = 0U;
  std::uint16_t send_seq = 0U;
  bool have_send_seq = false;

  // RTP receive state.
  std::uint32_t recv_roc = 0U;
  std::uint32_t recv_s_l = 0U;
  bool have_recv_seq = false;
  ReplayWindow rtp_replay;

  // SRTCP state (send index and receive replay).
  std::uint32_t send_rtcp_index = 0U;
  ReplayWindow rtcp_replay;
};

SrtpContext::SrtpContext(const SrtpKeys& keys)
    : impl_(std::make_unique<Impl>(keys)) {}
SrtpContext::~SrtpContext() = default;
SrtpContext::SrtpContext(SrtpContext&&) noexcept = default;
SrtpContext& SrtpContext::operator=(SrtpContext&&) noexcept = default;

const SrtpContext::SessionKeys& SrtpContext::session_keys() const noexcept {
  return impl_->session;
}

Result<std::string> SrtpContext::protect_rtp(std::string_view rtp) {
  const std::size_t header = rtp_header_length(rtp);
  if (header == 0U) return malformed(__func__, "malformed RTP header");
  if (rtp.size() <= header) return invalid(__func__, "RTP payload is empty");
  if (rtp.size() - header > 0xFFFFU) {
    return invalid(__func__, "RTP payload is too large for SRTP");
  }
  const auto* data = reinterpret_cast<const std::uint8_t*>(rtp.data());
  const std::uint16_t seq = read_u16(data + 2U);
  const std::uint32_t ssrc = read_u32(data + 8U);

  if (!impl_->have_send_seq) {
    impl_->have_send_seq = true;
    impl_->send_seq = seq;
  } else if (seq < impl_->send_seq &&
             static_cast<std::uint16_t>(impl_->send_seq - seq) > 0x8000U) {
    ++impl_->send_roc;
  }
  impl_->send_seq = seq;
  const std::uint64_t index =
      static_cast<std::uint64_t>(seq) +
      static_cast<std::uint64_t>(impl_->send_roc) * 65536ULL;

  std::string out(rtp);
  char* payload = out.data() + header;
  const std::size_t payload_bytes = out.size() - header;
  Aes128Block iv = srtp_iv(impl_->session.rtp_salt, ssrc, index);
  foundation::aes128_ctr_apply(impl_->rtp_cipher, &iv, payload, payload_bytes);

  // Authenticated portion = header + encrypted payload, then ROC (network order).
  std::string auth = out;
  write_be32(&auth, impl_->send_roc);
  const foundation::Sha1Digest tag = foundation::hmac_sha1(
      std::string_view(reinterpret_cast<const char*>(impl_->session.rtp_auth.data()),
                       impl_->session.rtp_auth.size()),
      auth);
  out.append(reinterpret_cast<const char*>(tag.bytes.data()), kSrtpAuthTagBytes);
  return out;
}

Result<std::string> SrtpContext::unprotect_rtp(std::string_view srtp,
                                                std::uint32_t roc_hint) {
  if (srtp.size() < kRtpFixedHeader + kSrtpAuthTagBytes) {
    return malformed(__func__, "SRTP packet is too short");
  }
  const std::size_t header = rtp_header_length(srtp);
  if (header == 0U || srtp.size() <= header + kSrtpAuthTagBytes) {
    return malformed(__func__, "malformed SRTP packet");
  }
  const std::uint32_t srtp_bytes =
      static_cast<std::uint32_t>(srtp.size()) - kSrtpAuthTagBytes;
  const std::string_view auth_portion = srtp.substr(0U, srtp_bytes);
  const std::string_view provided_tag =
      srtp.substr(srtp_bytes, kSrtpAuthTagBytes);

  const auto* data = reinterpret_cast<const std::uint8_t*>(srtp.data());
  const std::uint16_t seq = read_u16(data + 2U);
  const std::uint32_t ssrc = read_u32(data + 8U);

  if (!impl_->have_recv_seq) {
    impl_->have_recv_seq = true;
    impl_->recv_roc = roc_hint;
    impl_->recv_s_l = seq;
  }
  const std::uint64_t index =
      estimate_index(seq, impl_->recv_roc, impl_->recv_s_l);
  const std::uint32_t roc =
      static_cast<std::uint32_t>(index >> 16U);

  std::string auth(auth_portion);
  write_be32(&auth, roc);
  const foundation::Sha1Digest tag = foundation::hmac_sha1(
      std::string_view(reinterpret_cast<const char*>(impl_->session.rtp_auth.data()),
                       impl_->session.rtp_auth.size()),
      auth);
  if (!foundation::constant_time_equal(
          std::string_view(reinterpret_cast<const char*>(tag.bytes.data()),
                           kSrtpAuthTagBytes),
          provided_tag)) {
    return malformed(__func__, "SRTP authentication failure");
  }
  if (!impl_->rtp_replay.check_and_set(index)) {
    return malformed(__func__, "SRTP replay detected");
  }
  // Update ROC/estimate after a successfully authenticated packet.
  impl_->recv_roc = roc;
  if (index > impl_->recv_s_l) impl_->recv_s_l = seq;

  std::string out(auth_portion);
  char* payload = out.data() + header;
  const std::size_t payload_bytes = out.size() - header;
  Aes128Block iv = srtp_iv(impl_->session.rtp_salt, ssrc, index);
  foundation::aes128_ctr_apply(impl_->rtp_cipher, &iv, payload, payload_bytes);
  return out;
}

Result<std::string> SrtpContext::protect_rtcp(std::string_view rtcp) {
  if (rtcp.size() < kRtcpCommonHeader + 4U) {
    return malformed(__func__, "RTCP packet is too short");
  }
  const auto* data = reinterpret_cast<const std::uint8_t*>(rtcp.data());
  const std::uint32_t ssrc = read_u32(data + 4U);  // first packet's SSRC at octet 8? no: octet 4..7 for first RR/SR
  std::string out(rtcp);
  // Encrypted portion is from octet 8 (ninth octet) to the end.
  if (out.size() > 8U) {
    char* payload = out.data() + 8U;
    const std::size_t payload_bytes = out.size() - 8U;
    Aes128Block iv =
        srtp_iv(impl_->session.rtcp_salt, ssrc, impl_->send_rtcp_index);
    foundation::aes128_ctr_apply(impl_->rtcp_cipher, &iv, payload,
                                 payload_bytes);
  }
  // Append E-flag (1) + 31-bit index, big-endian.
  write_be32(&out, 0x80000000U | impl_->send_rtcp_index);
  const foundation::Sha1Digest tag = foundation::hmac_sha1(
      std::string_view(reinterpret_cast<const char*>(impl_->session.rtcp_auth.data()),
                       impl_->session.rtcp_auth.size()),
      out);
  out.append(reinterpret_cast<const char*>(tag.bytes.data()), kSrtpAuthTagBytes);
  ++impl_->send_rtcp_index;
  impl_->send_rtcp_index &= 0x7FFFFFFFU;
  return out;
}

Result<std::string> SrtpContext::unprotect_rtcp(std::string_view srtcp) {
  if (srtcp.size() < kRtcpCommonHeader + 4U + kSrtpAuthTagBytes) {
    return malformed(__func__, "SRTCP packet is too short");
  }
  const std::uint32_t auth_bytes = static_cast<std::uint32_t>(srtcp.size()) -
                                   kSrtpAuthTagBytes;
  const std::string_view auth_portion = srtcp.substr(0U, auth_bytes);
  const std::string_view provided_tag =
      srtcp.substr(auth_bytes, kSrtpAuthTagBytes);
  const foundation::Sha1Digest tag = foundation::hmac_sha1(
      std::string_view(reinterpret_cast<const char*>(impl_->session.rtcp_auth.data()),
                       impl_->session.rtcp_auth.size()),
      auth_portion);
  if (!foundation::constant_time_equal(
          std::string_view(reinterpret_cast<const char*>(tag.bytes.data()),
                           kSrtpAuthTagBytes),
          provided_tag)) {
    return malformed(__func__, "SRTCP authentication failure");
  }
  const auto* data = reinterpret_cast<const std::uint8_t*>(auth_portion.data());
  const std::size_t index_offset = auth_portion.size() - 4U;
  const std::uint32_t index_word = read_u32(data + index_offset);
  const bool encrypted = (index_word & 0x80000000U) != 0U;
  const std::uint32_t index = index_word & 0x7FFFFFFFU;
  if (!impl_->rtcp_replay.check_and_set(index)) {
    return malformed(__func__, "SRTCP replay detected");
  }
  std::string out = std::string(auth_portion.substr(0U, index_offset));
  if (encrypted && out.size() > 8U) {
    const std::uint32_t ssrc = read_u32(data + 4U);
    char* payload = out.data() + 8U;
    const std::size_t payload_bytes = out.size() - 8U;
    Aes128Block iv =
        srtp_iv(impl_->session.rtcp_salt, ssrc, index);
    foundation::aes128_ctr_apply(impl_->rtcp_cipher, &iv, payload,
                                 payload_bytes);
  }
  return out;
}

}  // namespace apparch::platform
