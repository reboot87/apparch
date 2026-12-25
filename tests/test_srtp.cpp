// RFC 3711 SRTP/SRTCP conformance and round-trip tests.
#include "support/test_helpers.hpp"

#include <array>
#include <cstdint>
#include <string>

#include "foundation/diagnostics/test.hpp"
#include "foundation/text/aes.hpp"
#include "platform/rtp.hpp"
#include "platform/srtp.hpp"

namespace {

using apparch::foundation::Aes128;
using apparch::foundation::Aes128Block;
using apparch::foundation::Aes128Key;
using apparch::platform::SrtpContext;
using apparch::platform::SrtpKeys;

std::string hex_bytes(const std::uint8_t* bytes, std::size_t count) {
  static const char* digits = "0123456789ABCDEF";
  std::string out;
  out.reserve(count * 2U);
  for (std::size_t index = 0U; index < count; ++index) {
    out.push_back(digits[bytes[index] >> 4U]);
    out.push_back(digits[bytes[index] & 0x0FU]);
  }
  return out;
}

std::string from_hex(const std::string& text) {
  auto nibble = [](char ch) -> std::uint8_t {
    if (ch >= '0' && ch <= '9') return static_cast<std::uint8_t>(ch - '0');
    if (ch >= 'A' && ch <= 'F') return static_cast<std::uint8_t>(ch - 'A' + 10);
    return static_cast<std::uint8_t>(ch - 'a' + 10);
  };
  std::string out;
  for (std::size_t index = 0U; index + 1U < text.size(); index += 2U) {
    out.push_back(static_cast<char>((nibble(text[index]) << 4U) |
                                    nibble(text[index + 1U])));
  }
  return out;
}

SrtpKeys rfc_master_keys() {
  SrtpKeys keys;
  const std::string master_key =
      from_hex("E1F97A0D3E018BE0D64FA32C06DE4139");
  const std::string master_salt = from_hex("0EC675AD498AFEEBB6960B3AABE6");
  for (std::size_t index = 0U; index < keys.master_key.size(); ++index) {
    keys.master_key[index] =
        static_cast<std::uint8_t>(master_key[index]);
  }
  for (std::size_t index = 0U; index < keys.master_salt.size(); ++index) {
    keys.master_salt[index] =
        static_cast<std::uint8_t>(master_salt[index]);
  }
  return keys;
}

apparch::platform::RtpPacket sample_packet(std::uint16_t seq,
                                           std::uint32_t ssrc,
                                           std::string payload) {
  apparch::platform::RtpPacket packet;
  packet.payload_type = 96U;
  packet.marker = (seq % 2U) == 0U;
  packet.sequence = seq;
  packet.timestamp = 90000U + seq * 3000U;
  packet.ssrc = ssrc;
  packet.payload = std::move(payload);
  return packet;
}

}  // namespace

APPARCH_TEST_CASE("AES-128 counter mode matches RFC 3711 B.2 keystream") {
  Aes128Key key;
  const std::string key_bytes = from_hex("2B7E151628AED2A6ABF7158809CF4F3C");
  for (std::size_t index = 0U; index < key.size(); ++index) {
    key[index] = static_cast<std::uint8_t>(key_bytes[index]);
  }
  Aes128 cipher(key);
  Aes128Block counter;
  const std::string iv = from_hex("F0F1F2F3F4F5F6F7F8F9FAFBFCFD0000");
  for (std::size_t index = 0U; index < counter.size(); ++index) {
    counter[index] = static_cast<std::uint8_t>(iv[index]);
  }
  const std::string stream = apparch::foundation::aes128_ctr_keystream(
      cipher, &counter, 48U);
  APPARCH_CHECK_EQ(hex_bytes(reinterpret_cast<const std::uint8_t*>(stream.data()),
                             48U),
                   std::string("E03EAD0935C95E80E166B16DD92B4EB4"
                               "D23513162B02D0F72A43A2FE4A5F97AB"
                               "41E95B3BB0A2E8DD477901E4FCA894C0"));
}

APPARCH_TEST_CASE("SRTP key derivation matches RFC 3711 B.3") {
  SrtpContext context(rfc_master_keys());
  const auto& keys = context.session_keys();
  APPARCH_CHECK_EQ(
      hex_bytes(keys.rtp_cipher.data(), keys.rtp_cipher.size()),
      std::string("C61E7A93744F39EE10734AFE3FF7A087"));
  APPARCH_CHECK_EQ(
      hex_bytes(keys.rtp_salt.data(), keys.rtp_salt.size()),
      std::string("30CBBC08863D8C85D49DB34A9AE1"));
  // RFC B.3 derives a 94-byte auth key; our default suite uses 20 bytes, so
  // compare the first 20 bytes (40 hex characters).
  APPARCH_CHECK_EQ(keys.rtp_auth.size(), std::size_t{20});
  APPARCH_CHECK_EQ(hex_bytes(keys.rtp_auth.data(), keys.rtp_auth.size()),
                   std::string("CEBE321F6FF7716B6FD4AB49AF256A15"
                               "6D38BAA4"));
}

APPARCH_TEST_CASE("SRTP protects and unprotects RTP packets") {
  const SrtpKeys keys = rfc_master_keys();
  SrtpContext sender(keys);
  SrtpContext receiver(keys);
  for (std::uint16_t sequence = 1U; sequence <= 4U; ++sequence) {
    auto wire = apparch::platform::encode_rtp(
        sample_packet(sequence, 0x12345678U, "payload-" + std::to_string(sequence)));
    APPARCH_CHECK(wire.ok());
    if (!wire.ok()) return;
    auto srtp = sender.protect_rtp(wire.value());
    APPARCH_CHECK(srtp.ok());
    if (!srtp.ok()) return;
    APPARCH_CHECK_EQ(srtp.value().size(), wire.value().size() + 10U);
    APPARCH_CHECK(srtp.value() != wire.value());
    auto plain = receiver.unprotect_rtp(srtp.value());
    APPARCH_CHECK(plain.ok());
    if (plain.ok()) APPARCH_CHECK_EQ(plain.value(), wire.value());
  }
}

APPARCH_TEST_CASE("SRTP rejects tampered packets and replays") {
  const SrtpKeys keys = rfc_master_keys();
  SrtpContext sender(keys);
  SrtpContext receiver(keys);
  auto wire = apparch::platform::encode_rtp(sample_packet(10U, 0xABCDU, "secret"));
  APPARCH_CHECK(wire.ok());
  if (!wire.ok()) return;
  auto srtp = sender.protect_rtp(wire.value());
  APPARCH_CHECK(srtp.ok());
  if (!srtp.ok()) return;

  std::string tampered = srtp.value();
  tampered[tampered.size() - 11U] ^= 0x01;  // flip a payload byte, not the tag
  APPARCH_CHECK(!receiver.unprotect_rtp(tampered).ok());

  // The valid packet is accepted once, then rejected as a replay.
  auto first = receiver.unprotect_rtp(srtp.value());
  APPARCH_CHECK(first.ok());
  APPARCH_CHECK(!receiver.unprotect_rtp(srtp.value()).ok());
}

APPARCH_TEST_CASE("SRTP handles sequence-number rollover") {
  const SrtpKeys keys = rfc_master_keys();
  SrtpContext sender(keys);
  SrtpContext receiver(keys);
  const std::uint16_t sequences[] = {0xFFFEU, 0xFFFFU, 0x0000U, 0x0001U};
  for (std::uint16_t sequence : sequences) {
    auto wire = apparch::platform::encode_rtp(
        sample_packet(sequence, 0x42U, "rollover"));
    APPARCH_CHECK(wire.ok());
    if (!wire.ok()) return;
    auto srtp = sender.protect_rtp(wire.value());
    APPARCH_CHECK(srtp.ok());
    if (!srtp.ok()) return;
    auto plain = receiver.unprotect_rtp(srtp.value());
    APPARCH_CHECK(plain.ok());
    if (plain.ok()) APPARCH_CHECK_EQ(plain.value(), wire.value());
  }
}

APPARCH_TEST_CASE("SRTCP protects and unprotects compound packets") {
  const SrtpKeys keys = rfc_master_keys();
  SrtpContext sender(keys);
  SrtpContext receiver(keys);
  apparch::platform::RtcpSenderReport report;
  report.ssrc = 0x12345678U;
  report.ntp_timestamp = 0x123456789ABCDEF0ULL;
  report.rtp_timestamp = 90000U;
  report.packet_count = 10U;
  report.octet_count = 1000U;
  auto wire = apparch::platform::encode_rtcp_sr(report);
  APPARCH_CHECK(wire.ok());
  if (!wire.ok()) return;
  auto srtcp = sender.protect_rtcp(wire.value());
  APPARCH_CHECK(srtcp.ok());
  if (!srtcp.ok()) return;
  auto plain = receiver.unprotect_rtcp(srtcp.value());
  APPARCH_CHECK(plain.ok());
  if (plain.ok()) {
    APPARCH_CHECK_EQ(plain.value(), wire.value());
    auto decoded = apparch::platform::decode_rtcp_sr(plain.value());
    APPARCH_CHECK(decoded.ok());
    if (decoded.ok()) {
      APPARCH_CHECK_EQ(decoded.value().ssrc, std::uint32_t{0x12345678U});
      APPARCH_CHECK_EQ(decoded.value().packet_count, std::uint32_t{10U});
    }
  }
  APPARCH_CHECK(!receiver.unprotect_rtcp(srtcp.value()).ok());
}

APPARCH_TEST_CASE("DTLS-SRTP exporter material splits into client and server keys") {
  std::string material(60U, '\0');
  for (std::size_t index = 0U; index < material.size(); ++index) {
    material[index] = static_cast<char>(index + 1U);
  }
  auto client = apparch::platform::srtp_keys_from_exporter(material, true);
  auto server = apparch::platform::srtp_keys_from_exporter(material, false);
  APPARCH_CHECK(client.ok());
  APPARCH_CHECK(server.ok());
  if (client.ok() && server.ok()) {
    APPARCH_CHECK_EQ(hex_bytes(client.value().master_key.data(), 16U),
                     std::string("0102030405060708090A0B0C0D0E0F10"));
    APPARCH_CHECK_EQ(hex_bytes(server.value().master_key.data(), 16U),
                     std::string("1112131415161718191A1B1C1D1E1F20"));
    APPARCH_CHECK_EQ(hex_bytes(client.value().master_salt.data(), 14U),
                     std::string("2122232425262728292A2B2C2D2E"));
    APPARCH_CHECK_EQ(hex_bytes(server.value().master_salt.data(), 14U),
                     std::string("2F303132333435363738393A3B3C"));
  }
  APPARCH_CHECK(!apparch::platform::srtp_keys_from_exporter(
                     std::string(59U, '\0'), true)
                     .ok());
}

namespace {

using apparch::platform::SrtpSuite;

SrtpContext::SessionKeys rfc7714_session_keys() {
  SrtpContext::SessionKeys session;
  const std::string key = from_hex("000102030405060708090A0B0C0D0E0F");
  const std::string salt = from_hex("517569642070726F2071756F");
  for (std::size_t i = 0U; i < 16U; ++i) {
    session.rtp_cipher[i] = static_cast<std::uint8_t>(key[i]);
    session.rtcp_cipher[i] = static_cast<std::uint8_t>(key[i]);
  }
  for (std::size_t i = 0U; i < 12U; ++i) {
    session.rtp_salt[i] = static_cast<std::uint8_t>(salt[i]);
    session.rtcp_salt[i] = static_cast<std::uint8_t>(salt[i]);
  }
  return session;
}

std::string srtp_to_hex(std::string_view text) {
  return hex_bytes(reinterpret_cast<const std::uint8_t*>(text.data()),
                   text.size());
}

}  // namespace

APPARCH_TEST_CASE("SRTP-GCM KDF and suite metadata match RFC 7714 parameters") {
  APPARCH_CHECK_EQ(apparch::platform::srtp_suite_profile_id(SrtpSuite::kAes128CmSha1_80),
                   static_cast<std::uint16_t>(0x0001U));
  APPARCH_CHECK_EQ(apparch::platform::srtp_suite_profile_id(SrtpSuite::kAeadAes128Gcm),
                   static_cast<std::uint16_t>(0x0007U));
  APPARCH_CHECK_EQ(apparch::platform::srtp_suite_exporter_bytes(SrtpSuite::kAes128CmSha1_80),
                   std::size_t{60});
  APPARCH_CHECK_EQ(apparch::platform::srtp_suite_exporter_bytes(SrtpSuite::kAeadAes128Gcm),
                   std::size_t{56});
  APPARCH_CHECK_EQ(apparch::platform::srtp_suite_master_salt_bytes(SrtpSuite::kAeadAes128Gcm),
                   std::size_t{12});
  auto mapped = apparch::platform::srtp_suite_from_profile_id(0x0007U);
  APPARCH_CHECK(mapped.ok());
  if (mapped.ok()) APPARCH_CHECK(mapped.value() == SrtpSuite::kAeadAes128Gcm);
  APPARCH_CHECK(!apparch::platform::srtp_suite_from_profile_id(0x0002U).ok());
  APPARCH_CHECK(std::string(apparch::platform::srtp_suite_openssl_name(
                    SrtpSuite::kAeadAes128Gcm)) == "SRTP_AEAD_AES_128_GCM");

  // Master key 00..0f with 12-byte master salt "Quid pro quo", zero-extended
  // to the 14-byte PRF salt slot (libsrtp-compatible AES-CM KDF); expected
  // first AES-128-ECB blocks computed with OpenSSL.
  SrtpKeys keys;
  const std::string mk = from_hex("000102030405060708090A0B0C0D0E0F");
  const std::string ms = from_hex("517569642070726F2071756F");
  for (std::size_t i = 0U; i < 16U; ++i) {
    keys.master_key[i] = static_cast<std::uint8_t>(mk[i]);
  }
  for (std::size_t i = 0U; i < 12U; ++i) {
    keys.master_salt[i] = static_cast<std::uint8_t>(ms[i]);
  }
  SrtpContext context(keys, SrtpSuite::kAeadAes128Gcm);
  APPARCH_CHECK(context.suite() == SrtpSuite::kAeadAes128Gcm);
  const auto& session = context.session_keys();
  APPARCH_CHECK_EQ(srtp_to_hex(std::string_view(
                       reinterpret_cast<const char*>(session.rtp_cipher.data()), 16U)),
                   std::string("B1BB5EE1803C7CB022C25343FEB23261"));
  APPARCH_CHECK_EQ(srtp_to_hex(std::string_view(
                       reinterpret_cast<const char*>(session.rtp_salt.data()), 12U)),
                   std::string("52FA33DCDDD7C677E513CE75"));
  APPARCH_CHECK_EQ(srtp_to_hex(std::string_view(
                       reinterpret_cast<const char*>(session.rtcp_cipher.data()), 16U)),
                   std::string("02657506D1E93C6639357FB793C2B082"));
  APPARCH_CHECK_EQ(srtp_to_hex(std::string_view(
                       reinterpret_cast<const char*>(session.rtcp_salt.data()), 12U)),
                   std::string("6F09033E2235E99CC6537C7A"));
  APPARCH_CHECK_EQ(hex_bytes(session.rtp_auth.data(), session.rtp_auth.size()),
                   std::string(40U, '0'));

  // GCM DTLS-SRTP exporter layout: 16+16+12+12 = 56 bytes.
  std::string material(56U, '\0');
  for (std::size_t i = 0U; i < material.size(); ++i) {
    material[i] = static_cast<char>(i + 1U);
  }
  auto client = apparch::platform::srtp_keys_from_exporter(
      material, true, SrtpSuite::kAeadAes128Gcm);
  auto server = apparch::platform::srtp_keys_from_exporter(
      material, false, SrtpSuite::kAeadAes128Gcm);
  APPARCH_CHECK(client.ok());
  APPARCH_CHECK(server.ok());
  if (client.ok() && server.ok()) {
    APPARCH_CHECK_EQ(hex_bytes(client.value().master_key.data(), 16U),
                     std::string("0102030405060708090A0B0C0D0E0F10"));
    APPARCH_CHECK_EQ(hex_bytes(server.value().master_key.data(), 16U),
                     std::string("1112131415161718191A1B1C1D1E1F20"));
    APPARCH_CHECK_EQ(hex_bytes(client.value().master_salt.data(), 14U),
                     std::string("2122232425262728292A2B2C0000"));
    APPARCH_CHECK_EQ(hex_bytes(server.value().master_salt.data(), 14U),
                     std::string("2D2E2F3031323334353637380000"));
  }
  APPARCH_CHECK(!apparch::platform::srtp_keys_from_exporter(
                     std::string(55U, '\0'), true, SrtpSuite::kAeadAes128Gcm)
                     .ok());
}

APPARCH_TEST_CASE("SRTP-GCM matches RFC 7714 section 16 SRTP vector") {
  SrtpContext sender =
      SrtpContext::from_session_keys(SrtpSuite::kAeadAes128Gcm, rfc7714_session_keys());
  SrtpContext receiver =
      SrtpContext::from_session_keys(SrtpSuite::kAeadAes128Gcm, rfc7714_session_keys());
  const std::string rtp = from_hex(
      "8040F17B8041F8D35501A0B2"
      "47616C6C696120657374206F6D6E6973"
      "2064697669736120696E207061727465"
      "732074726573");
  const std::string expected_srtp = from_hex(
      "8040F17B8041F8D35501A0B2"
      "F24DE3A3FB34DE6CACBA861C9D7E4BCA"
      "BE633BD50D294E6F42A5F47A51C7D19B"
      "36DE3ADF8833"
      "899D7F27BEB16A9152CF765EE4390CCE");
  auto srtp = sender.protect_rtp(rtp);
  APPARCH_CHECK(srtp.ok());
  if (!srtp.ok()) return;
  APPARCH_CHECK_EQ(srtp.value(), expected_srtp);

  // Tampering must fail without poisoning the replay window.
  std::string tampered = srtp.value();
  tampered[20] ^= 0x01;
  APPARCH_CHECK(!receiver.unprotect_rtp(tampered).ok());
  auto plain = receiver.unprotect_rtp(srtp.value());
  APPARCH_CHECK(plain.ok());
  if (plain.ok()) APPARCH_CHECK_EQ(plain.value(), rtp);
  APPARCH_CHECK(!receiver.unprotect_rtp(srtp.value()).ok());  // replay

  // Empty payload is permitted by RFC 7714 (16-byte tag only).
  const std::string header_only = from_hex("804000018041F8D35501A0B2");
  auto enc_empty = sender.protect_rtp(header_only);
  APPARCH_CHECK(enc_empty.ok());
  if (enc_empty.ok()) {
    APPARCH_CHECK_EQ(enc_empty.value().size(), header_only.size() + 16U);
    auto dec_empty = receiver.unprotect_rtp(enc_empty.value());
    APPARCH_CHECK(dec_empty.ok());
    if (dec_empty.ok()) APPARCH_CHECK_EQ(dec_empty.value(), header_only);
  }
}

APPARCH_TEST_CASE("SRTCP-GCM matches RFC 7714 section 17 E=1 and E=0 vectors") {
  const std::string rtcp = from_hex(
      "81C8000D4D617273"
      "4E5450314E545032525450200000042A"
      "0000E9304C756E61DEADBEEFDEADBEEF"
      "DEADBEEFDEADBEEFDEADBEEF");
  const std::string expected_encrypted = from_hex(
      "81C8000D4D617273"
      "63E94885DCDAB67CA727D7662F6B7E99"
      "7FF5C0F76C06F32DC676A5F1730D6FDA"
      "4CE09B4686303DED0BB9275B"
      "C84AA45896CF4D2FC5ABF87245D9EADE"
      "800005D4");
  const std::string expected_auth_only = from_hex(
      srtp_to_hex(rtcp) +
      "841DD9683DD78EC92AE58790125F62B3"
      "000005D4");

  SrtpContext enc_sender =
      SrtpContext::from_session_keys(SrtpSuite::kAeadAes128Gcm, rfc7714_session_keys());
  SrtpContext auth_sender =
      SrtpContext::from_session_keys(SrtpSuite::kAeadAes128Gcm, rfc7714_session_keys());
  SrtpContext receiver =
      SrtpContext::from_session_keys(SrtpSuite::kAeadAes128Gcm, rfc7714_session_keys());

  // Advance the 31-bit SRTCP index to the vector's 0x5D4.
  for (std::uint32_t i = 0U; i < 0x5D4U; ++i) {
    APPARCH_CHECK(enc_sender.protect_rtcp(rtcp).ok());
    APPARCH_CHECK(auth_sender.protect_rtcp(rtcp).ok());
  }
  auto enc = enc_sender.protect_rtcp(rtcp);
  APPARCH_CHECK(enc.ok());
  if (!enc.ok()) return;
  APPARCH_CHECK_EQ(enc.value(), expected_encrypted);

  auto dec = receiver.unprotect_rtcp(enc.value());
  APPARCH_CHECK(dec.ok());
  if (dec.ok()) APPARCH_CHECK_EQ(dec.value(), rtcp);
  APPARCH_CHECK(!receiver.unprotect_rtcp(enc.value()).ok());  // replay

  auto auth_only = auth_sender.protect_rtcp(rtcp, false);
  APPARCH_CHECK(auth_only.ok());
  if (!auth_only.ok()) return;
  APPARCH_CHECK_EQ(auth_only.value(), expected_auth_only);
  // Fresh receiver: the E=1 packet above already used SRTCP index 0x5D4, and
  // a receiver rejects a second packet with an already-seen index as a replay.
  SrtpContext auth_receiver =
      SrtpContext::from_session_keys(SrtpSuite::kAeadAes128Gcm, rfc7714_session_keys());
  std::string tampered_auth = auth_only.value();
  tampered_auth[10] ^= 0x02;  // auth-only body is AAD; flipping a bit fails tag check
  APPARCH_CHECK(!auth_receiver.unprotect_rtcp(tampered_auth).ok());
  auto dec_auth = auth_receiver.unprotect_rtcp(auth_only.value());
  APPARCH_CHECK(dec_auth.ok());
  if (dec_auth.ok()) APPARCH_CHECK_EQ(dec_auth.value(), rtcp);
  APPARCH_CHECK(!auth_receiver.unprotect_rtcp(auth_only.value()).ok());

  // AES-CM suite does not accept E=0 auth-only requests.
  SrtpContext cm_sender(rfc_master_keys());
  APPARCH_CHECK(!cm_sender.protect_rtcp(rtcp, false).ok());
}

APPARCH_TEST_CASE("SRTP-GCM rejects cross-suite packets and handles rollover") {
  const SrtpKeys keys = rfc_master_keys();
  SrtpContext cm_sender(keys);
  SrtpContext gcm_sender(keys, SrtpSuite::kAeadAes128Gcm);
  SrtpContext gcm_receiver(keys, SrtpSuite::kAeadAes128Gcm);
  SrtpContext cm_receiver(keys);

  const std::uint16_t sequences[] = {0xFFFEU, 0xFFFFU, 0x0000U, 0x0001U};
  for (std::uint16_t sequence : sequences) {
    auto wire = apparch::platform::encode_rtp(
        sample_packet(sequence, 0x42U, "gcm-rollover"));
    APPARCH_CHECK(wire.ok());
    if (!wire.ok()) return;
    auto srtp = gcm_sender.protect_rtp(wire.value());
    APPARCH_CHECK(srtp.ok());
    if (!srtp.ok()) return;
    APPARCH_CHECK_EQ(srtp.value().size(), wire.value().size() + 16U);
    auto plain = gcm_receiver.unprotect_rtp(srtp.value());
    APPARCH_CHECK(plain.ok());
    if (plain.ok()) APPARCH_CHECK_EQ(plain.value(), wire.value());
  }

  auto cm_wire = apparch::platform::encode_rtp(sample_packet(5U, 0x99U, "cm"));
  auto gcm_wire = apparch::platform::encode_rtp(sample_packet(6U, 0x99U, "gcm"));
  APPARCH_CHECK(cm_wire.ok() && gcm_wire.ok());
  if (!cm_wire.ok() || !gcm_wire.ok()) return;
  auto cm_protected = cm_sender.protect_rtp(cm_wire.value());
  auto gcm_protected = gcm_sender.protect_rtp(gcm_wire.value());
  APPARCH_CHECK(cm_protected.ok() && gcm_protected.ok());
  if (!cm_protected.ok() || !gcm_protected.ok()) return;
  APPARCH_CHECK(!cm_receiver.unprotect_rtp(gcm_protected.value()).ok());
  APPARCH_CHECK(!gcm_receiver.unprotect_rtp(cm_protected.value()).ok());
}

APPARCH_TEST_CASE("SRTP protects RTP headers with CSRC and extensions") {
  const SrtpKeys keys = rfc_master_keys();
  apparch::platform::RtpPacket packet;
  packet.payload_type = 96U;
  packet.sequence = 300U;
  packet.timestamp = 123456U;
  packet.ssrc = 0x5555AAAAU;
  packet.csrcs = {0x1111U, 0x2222U};
  packet.has_extension = true;
  packet.extension_profile = 0xBEDEU;
  packet.extension = std::string("ext-data", 8U);
  packet.payload = "body-over-ext";
  auto wire = apparch::platform::encode_rtp(packet);
  APPARCH_CHECK(wire.ok());
  if (!wire.ok()) return;

  for (SrtpSuite suite : {SrtpSuite::kAes128CmSha1_80, SrtpSuite::kAeadAes128Gcm}) {
    SrtpContext sender(keys, suite);
    SrtpContext receiver(keys, suite);
    auto srtp = sender.protect_rtp(wire.value());
    APPARCH_CHECK(srtp.ok());
    if (!srtp.ok()) continue;
    // Encrypted portion must differ, header (including CSRC/ext) unchanged (CM leaves header clear).
    APPARCH_CHECK(srtp.value().substr(0U, 12U + 8U + 12U) == wire.value().substr(0U, 32U));
    auto plain = receiver.unprotect_rtp(srtp.value());
    APPARCH_CHECK(plain.ok());
    if (plain.ok()) APPARCH_CHECK_EQ(plain.value(), wire.value());
  }
}
