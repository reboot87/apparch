#pragma once

// Minimal SRTP/SRTCP supporting two suites:
// - kAes128CmSha1_80 (default, RFC 3711): AES-128 counter mode encryption and
//   HMAC-SHA1 truncated to 80 bits, 14-byte master/session salt.
// - kAeadAes128Gcm (RFC 7714): AEAD_AES_128_GCM (profile 0x0007) with 16-byte
//   auth tags and 12-byte master/session salts, still using the AES-CM KDF
//   (zero-padded to the 14-byte PRF salt slot). SRTCP supports E=1 encryption
//   and E=0 authentication-only packets.
// No MKI, no re-keying, no f8. The caller supplies master key material
// (derived from a DTLS-SRTP exporter or provisioned out of band) and drives
// every operation synchronously; there are no background threads.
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
constexpr std::size_t kSrtpAeadMasterSaltBytes = 12U;
constexpr std::size_t kSrtpAuthTagBytes = 10U;  // 80-bit tag
constexpr std::size_t kSrtpAeadTagBytes = 16U;  // GCM tag
constexpr std::uint16_t kSrtpProfileAes128CmSha1_80 = 0x0001U;
constexpr std::uint16_t kSrtpProfileAeadAes128Gcm = 0x0007U;

enum class SrtpSuite { kAes128CmSha1_80, kAeadAes128Gcm };

std::uint16_t srtp_suite_profile_id(SrtpSuite suite) noexcept;
foundation::Result<SrtpSuite> srtp_suite_from_profile_id(std::uint16_t profile_id);
// RFC 5764 / DTLS use_srtp profile name (OpenSSL spelling).
const char* srtp_suite_openssl_name(SrtpSuite suite) noexcept;
std::size_t srtp_suite_master_salt_bytes(SrtpSuite suite) noexcept;
// Exported byte count for a single DTLS-SRTP profile (60 for CM, 56 for GCM).
std::size_t srtp_suite_exporter_bytes(SrtpSuite suite) noexcept;

struct SrtpKeys {
  std::array<std::uint8_t, kSrtpMasterKeyBytes> master_key{};
  // For GCM only the first 12 bytes are meaningful; bytes 12..13 stay zero
  // so the AES-CM KDF treats it as salt12 || 0x0000 (libsrtp-compatible).
  std::array<std::uint8_t, kSrtpMasterSaltBytes> master_salt{};
};

// Parses a DTLS-SRTP exporter result (RFC 5764): client key (16) || server
// key (16) || client salt || server salt, where salt is 14 bytes for
// AES-128-CM (60 bytes exported total) and 12 bytes for AEAD_AES_128_GCM
// (56 bytes total). `client` selects which side's key/salt is returned.
foundation::Result<SrtpKeys> srtp_keys_from_exporter(
    std::string_view material, bool client,
    SrtpSuite suite = SrtpSuite::kAes128CmSha1_80);

// One SRTP cryptographic context. Bound to a single SSRC stream for RTP and
// its associated RTCP; construct one context per direction (a sender protects
// and a receiver unprotects). A context is stateful: it advances ROC and the
// replay window, so protect/unprotect must be called in wire order.
class SrtpContext final {
 public:
  // Derived session keys, exposed for conformance tests against RFC 3711 B.3.
  // For GCM rtp_auth/rtcp_auth are zero and rtp_salt/rtcp_salt use 12 bytes.
  struct SessionKeys {
    std::array<std::uint8_t, 16> rtp_cipher{};
    std::array<std::uint8_t, 14> rtp_salt{};
    std::array<std::uint8_t, 20> rtp_auth{};
    std::array<std::uint8_t, 16> rtcp_cipher{};
    std::array<std::uint8_t, 14> rtcp_salt{};
    std::array<std::uint8_t, 20> rtcp_auth{};
  };

  explicit SrtpContext(const SrtpKeys& keys);
  SrtpContext(const SrtpKeys& keys, SrtpSuite suite);
  ~SrtpContext();

  SrtpContext(const SrtpContext&) = delete;
  SrtpContext& operator=(const SrtpContext&) = delete;
  SrtpContext(SrtpContext&&) noexcept;
  SrtpContext& operator=(SrtpContext&&) noexcept;

  // Builds a context from already-derived session keys (skips the master
  // KDF). For GCM only the first 12 bytes of rtp_salt/rtcp_salt are used and
  // rtp_auth/rtcp_auth are unused; useful for RFC 7714 conformance vectors.
  static SrtpContext from_session_keys(SrtpSuite suite,
                                       const SessionKeys& session);

  SrtpSuite suite() const noexcept;

  // Encrypts the RTP payload and appends the auth tag (10-byte HMAC-SHA1 for
  // AES-CM, 16-byte AEAD tag for GCM). `rtp` is a complete RTP packet (fixed
  // header + optional CSRC/extension + payload), exactly what encode_rtp()
  // emits or decode_rtp() accepts. For GCM an empty payload is allowed.
  foundation::Result<std::string> protect_rtp(std::string_view rtp);

  // Verifies the tag, decrypts the payload, updates ROC/replay state and
  // returns the plain RTP packet. Rejects replays and authentication failures
  // with kFormat. `roc_hint` seeds the initial ROC for the first packet (use
  // 0 for a fresh stream).
  foundation::Result<std::string> unprotect_rtp(std::string_view srtp,
                                                 std::uint32_t roc_hint = 0U);

  // AES-CM: encrypts from octet 9, appends E=1|index then the 10-byte tag.
  // GCM (RFC 7714): encrypts octet 9 onward and emits
  // first_8 || ciphertext || 16-byte tag || ESRTCP word (E=1). When `encrypt`
  // is false (GCM only), emits authentication-only SRTCP (E=0):
  // packet_body || tag || ESRTCP word (E=0).
  foundation::Result<std::string> protect_rtcp(std::string_view rtcp,
                                               bool encrypt = true);

  // Verifies (and decrypts when E=1) an SRTCP packet. Returns the plain RTCP
  // compound packet with the tag and ESRTCP index fields removed.
  foundation::Result<std::string> unprotect_rtcp(std::string_view srtcp);

  const SessionKeys& session_keys() const noexcept;

 private:
  SrtpContext(SrtpSuite suite, const SessionKeys& session);
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace apparch::platform
