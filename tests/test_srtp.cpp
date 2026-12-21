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
