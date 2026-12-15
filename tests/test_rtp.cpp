// RFC 3550 RTP/RTCP codecs and sequence reordering.
#include "support/test_helpers.hpp"

#include <cstdint>
#include <string>

#include "foundation/diagnostics/test.hpp"
#include "platform/rtp.hpp"

namespace {

using apparch::platform::RtpPacket;
using apparch::platform::RtpReorder;

void put_u16(std::string* out, std::uint16_t value) {
  out->push_back(static_cast<char>(value >> 8U));
  out->push_back(static_cast<char>(value & 0xFFU));
}

void put_u32(std::string* out, std::uint32_t value) {
  out->push_back(static_cast<char>((value >> 24U) & 0xFFU));
  out->push_back(static_cast<char>((value >> 16U) & 0xFFU));
  out->push_back(static_cast<char>((value >> 8U) & 0xFFU));
  out->push_back(static_cast<char>(value & 0xFFU));
}

}  // namespace

APPARCH_TEST_CASE("RTP packets round-trip the fixed header and payload") {
  RtpPacket packet;
  packet.payload_type = 96U;
  packet.marker = true;
  packet.sequence = 0x1234U;
  packet.timestamp = 0xDEADBEEFU;
  packet.ssrc = 0x00C0FFEEU;
  packet.payload = std::string("a\0b\xFF", 4U);

  auto encoded = apparch::platform::encode_rtp(packet);
  APPARCH_CHECK(encoded.ok());
  if (!encoded.ok()) return;
  APPARCH_CHECK_EQ(encoded.value().size(), std::size_t{16});
  APPARCH_CHECK_EQ(static_cast<unsigned char>(encoded.value()[0]), 0x80U);
  APPARCH_CHECK_EQ(static_cast<unsigned char>(encoded.value()[1]), 0xE0U);

  auto decoded = apparch::platform::decode_rtp(encoded.value());
  APPARCH_CHECK(decoded.ok());
  if (decoded.ok()) {
    APPARCH_CHECK_EQ(decoded.value().payload_type, std::uint8_t{96});
    APPARCH_CHECK(decoded.value().marker);
    APPARCH_CHECK_EQ(decoded.value().sequence, std::uint16_t{0x1234});
    APPARCH_CHECK_EQ(decoded.value().timestamp, std::uint32_t{0xDEADBEEFU});
    APPARCH_CHECK_EQ(decoded.value().ssrc, std::uint32_t{0x00C0FFEEU});
    APPARCH_CHECK_EQ(decoded.value().payload, packet.payload);
  }

  std::string damaged = encoded.value();
  damaged[0] = 0x40;  // version 1
  APPARCH_CHECK(!apparch::platform::decode_rtp(damaged).ok());
  APPARCH_CHECK(!apparch::platform::decode_rtp(std::string(11, '\0')).ok());
}

APPARCH_TEST_CASE("RTP decoder accepts extensions and padding") {
  std::string wire;
  wire.push_back(static_cast<char>(0xB0U));  // padding + extension, no CSRC
  wire.push_back(static_cast<char>(96U));
  put_u16(&wire, 7U);
  put_u32(&wire, 90000U);
  put_u32(&wire, 42U);
  put_u16(&wire, 0xBEDEU);  // extension id
  put_u16(&wire, 1U);       // one 32-bit word
  put_u32(&wire, 0x01020304U);
  wire += "abc";
  wire.push_back(static_cast<char>(1));  // one padding byte

  auto decoded = apparch::platform::decode_rtp(wire);
  APPARCH_CHECK(decoded.ok());
  if (decoded.ok()) {
    APPARCH_CHECK_EQ(decoded.value().payload, std::string("abc"));
    APPARCH_CHECK_EQ(decoded.value().sequence, std::uint16_t{7});
  }
}

APPARCH_TEST_CASE("RTCP sender and receiver reports round-trip") {
  apparch::platform::RtcpSenderReport sr;
  sr.ssrc = 0x11223344U;
  sr.ntp_timestamp = 0x0000000100000002ULL;
  sr.rtp_timestamp = 90000U;
  sr.packet_count = 12U;
  sr.octet_count = 3456U;
  auto sr_wire = apparch::platform::encode_rtcp_sr(sr);
  APPARCH_CHECK(sr_wire.ok());
  if (sr_wire.ok()) {
    auto decoded = apparch::platform::decode_rtcp_sr(sr_wire.value());
    APPARCH_CHECK(decoded.ok());
    if (decoded.ok()) {
      APPARCH_CHECK_EQ(decoded.value().ssrc, sr.ssrc);
      APPARCH_CHECK_EQ(decoded.value().ntp_timestamp, sr.ntp_timestamp);
      APPARCH_CHECK_EQ(decoded.value().rtp_timestamp, sr.rtp_timestamp);
      APPARCH_CHECK_EQ(decoded.value().packet_count, sr.packet_count);
      APPARCH_CHECK_EQ(decoded.value().octet_count, sr.octet_count);
    }
  }

  apparch::platform::RtcpReceiverReport rr;
  rr.sender_ssrc = 0xAABBCCDDU;
  rr.source_ssrc = 0x11223344U;
  rr.fraction_lost = 32U;
  rr.cumulative_lost = -5;
  rr.extended_highest_sequence = 0x1000AU;
  rr.interarrival_jitter = 123U;
  rr.last_sr_timestamp = 0x00ABCDEFU;
  rr.delay_since_last_sr = 6553U;
  auto rr_wire = apparch::platform::encode_rtcp_rr(rr);
  APPARCH_CHECK(rr_wire.ok());
  if (rr_wire.ok()) {
    auto decoded = apparch::platform::decode_rtcp_rr(rr_wire.value());
    APPARCH_CHECK(decoded.ok());
    if (decoded.ok()) {
      APPARCH_CHECK_EQ(decoded.value().sender_ssrc, rr.sender_ssrc);
      APPARCH_CHECK_EQ(decoded.value().source_ssrc, rr.source_ssrc);
      APPARCH_CHECK_EQ(decoded.value().fraction_lost, rr.fraction_lost);
      APPARCH_CHECK_EQ(decoded.value().cumulative_lost, rr.cumulative_lost);
      APPARCH_CHECK_EQ(decoded.value().extended_highest_sequence,
                       rr.extended_highest_sequence);
      APPARCH_CHECK_EQ(decoded.value().interarrival_jitter,
                       rr.interarrival_jitter);
      APPARCH_CHECK_EQ(decoded.value().last_sr_timestamp,
                       rr.last_sr_timestamp);
      APPARCH_CHECK_EQ(decoded.value().delay_since_last_sr,
                       rr.delay_since_last_sr);
    }
  }
}

APPARCH_TEST_CASE("NTP timestamps convert between Unix milliseconds and RTCP") {
  const std::int64_t unix_ms = 1700000000123LL;
  const std::uint64_t ntp =
      apparch::platform::ntp_from_unix_ms(unix_ms);
  const std::int64_t back = apparch::platform::unix_ms_from_ntp(ntp);
  APPARCH_CHECK(back >= unix_ms - 1 && back <= unix_ms + 1);
}

APPARCH_TEST_CASE("RTP reorder handles duplicates, late packets and wrap") {
  RtpReorder reorder(8U);
  auto push = [&reorder](std::uint16_t sequence, std::string payload) {
    RtpPacket packet;
    packet.sequence = sequence;
    packet.payload = std::move(payload);
    return reorder.push(packet);
  };

  APPARCH_CHECK(push(0xFFFEU, "one").value());
  APPARCH_CHECK(!push(0U, "three").value());          // future, queued
  APPARCH_CHECK(!push(0U, "duplicate").value());      // already queued
  APPARCH_CHECK(push(0xFFFFU, "two").value());        // drains both
  APPARCH_CHECK(!push(0xFFFDU, "late").value());

  RtpPacket packet;
  APPARCH_CHECK(reorder.next(&packet));
  APPARCH_CHECK_EQ(packet.payload, std::string("one"));
  APPARCH_CHECK(reorder.next(&packet));
  APPARCH_CHECK_EQ(packet.payload, std::string("two"));
  APPARCH_CHECK(reorder.next(&packet));
  APPARCH_CHECK_EQ(packet.payload, std::string("three"));
  APPARCH_CHECK(!reorder.next(&packet));
  APPARCH_CHECK_EQ(reorder.dropped_duplicate(), std::uint64_t{1});
  APPARCH_CHECK_EQ(reorder.dropped_late(), std::uint64_t{1});
  APPARCH_CHECK_EQ(reorder.pending_count(), std::size_t{0});
}
