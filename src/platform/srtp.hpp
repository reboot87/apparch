#pragma once

// Minimal RFC 3711 SRTP/SRTCP with the default mandatory-to-implement suite:
// AES-128 counter mode encryption and HMAC-SHA1 authentication truncated to
// 80 bits, with AES-CM key derivation. No MKI, no re-keying, no f8, no
// non-default key lengths. The caller supplies master key material (derived
// from a DTLS-SRTP exporter or provisioned out of band) and drives every
// operation synchronously; there are no background threads.
//
// RTP packet index is the implicit 48-bit ROC||SEQ with the RFC 3711
// Appendix A rollover estimator. SRTCP uses the explicit 31-bit index in the
// packet. Replay protection uses a 64-packet sliding bitmap per stream.
//
// Public types are plain C++ with no OpenSSL or third-party types, so this
// header can be included anywhere in the project.

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

#include "foundation/core/result.hpp"

namespace apparch::platform {

constexpr std::size_t kSrtpMasterKeyBytes = 16U;
constexpr std::size_t kSrtpMasterSaltBytes = 14U;
constexpr std::size_t kSrtpAuthTagBytes = 10U;  // 80-bit tag

struct SrtpKeys {
  std::array<std::uint8_t, kSrtpMasterKeyBytes> master_key{};
  std::array<std::uint8_t, kSrtpMasterSaltBytes> master_salt{};
};

// Parses a DTLS-SRTP exporter result (RFC 5764): the first 16 bytes are the
// client key, next 16 the server key, then 14-byte client salt and 14-byte
// server salt (30 bytes total for AES-128-CM + HMAC-SHA1, 60 bytes exported).
// `client` selects which side's key/salt is returned.
foundation::Result<SrtpKeys> srtp_keys_from_exporter(std::string_view material,
                                                     bool client);

// One SRTP cryptographic context. Bound to a single SSRC stream for RTP and
// its associated RTCP; construct one context per direction (a sender protects
// and a receiver unprotects). A context is stateful: it advances ROC and the
// replay window, so protect/unprotect must be called in wire order.
class SrtpContext final {
 public:
  explicit SrtpContext(const SrtpKeys& keys);
  ~SrtpContext();

  SrtpContext(const SrtpContext&) = delete;
  SrtpContext& operator=(const SrtpContext&) = delete;
  SrtpContext(SrtpContext&&) noexcept;
  SrtpContext& operator=(SrtpContext&&) noexcept;

  // Encrypts the RTP payload and appends the 10-byte auth tag. `rtp` is a
  // complete RTP packet (fixed header + optional CSRC/extension + payload),
  // exactly what encode_rtp() emits or decode_rtp() accepts. Returns the
  // SRTP packet ready for the wire.
  foundation::Result<std::string> protect_rtp(std::string_view rtp);

  // Verifies the tag, decrypts the payload, updates ROC/replay state and
  // returns the plain RTP packet. Rejects replays and authentication failures
  // with kFormat. `roc_hint` seeds the initial ROC for the first packet (use
  // 0 for a fresh stream).
  foundation::Result<std::string> unprotect_rtp(std::string_view srtp,
                                                 std::uint32_t roc_hint = 0U);

  // Encrypts an RTCP compound packet from its ninth octet, appends the
  // E-flag+31-bit index (big-endian, E=1) and the 10-byte tag. The 4-byte
  // RTCP common header is left in the clear.
  foundation::Result<std::string> protect_rtcp(std::string_view rtcp);

  // Verifies and decrypts an SRTCP packet. Returns the plain RTCP compound
  // packet with the index/tag fields removed.
  foundation::Result<std::string> unprotect_rtcp(std::string_view srtcp);

  // Derived session keys, exposed for conformance tests against RFC 3711 B.3.
  struct SessionKeys {
    std::array<std::uint8_t, 16> rtp_cipher{};
    std::array<std::uint8_t, 14> rtp_salt{};
    std::array<std::uint8_t, 20> rtp_auth{};
    std::array<std::uint8_t, 16> rtcp_cipher{};
    std::array<std::uint8_t, 14> rtcp_salt{};
    std::array<std::uint8_t, 20> rtcp_auth{};
  };
  const SessionKeys& session_keys() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace apparch::platform
