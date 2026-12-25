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

APPARCH_TEST_CASE("RTP encodes and preserves CSRC, extension and padding") {
  using apparch::platform::decode_rtp;
  using apparch::platform::encode_rtp;

  RtpPacket packet;
  packet.payload_type = 111U;
  packet.marker = true;
  packet.sequence = 42U;
  packet.timestamp = 90000U;
  packet.ssrc = 0xA1B2C3D4U;
  packet.csrcs = {0x01020304U, 0xAABBCCDDU, 0x11223344U};
  packet.has_extension = true;
  packet.extension_profile = 0xBEDEU;
  packet.extension = std::string("abcdefghij", 10U);  // 10 -> padded to 12
  packet.payload = "media-payload";
  packet.padding_bytes = 5U;

  auto wire = encode_rtp(packet);
  APPARCH_CHECK(wire.ok());
  if (!wire.ok()) return;
  const auto* raw = reinterpret_cast<const unsigned char*>(wire.value().data());
  APPARCH_CHECK_EQ(raw[0] & 0x0FU, static_cast<unsigned char>(3U));   // CC=3
  APPARCH_CHECK_EQ(raw[0] & 0x10U, static_cast<unsigned char>(0x10U));  // X=1
  APPARCH_CHECK_EQ(raw[0] & 0x20U, static_cast<unsigned char>(0x20U));  // P=1

  auto decoded = decode_rtp(wire.value());
  APPARCH_CHECK(decoded.ok());
  if (!decoded.ok()) return;
  APPARCH_CHECK_EQ(decoded.value().csrcs, packet.csrcs);
  APPARCH_CHECK(decoded.value().has_extension);
  APPARCH_CHECK_EQ(decoded.value().extension_profile, std::uint16_t{0xBEDE});
  APPARCH_CHECK_EQ(decoded.value().extension.size(), std::size_t{12});
  APPARCH_CHECK_EQ(decoded.value().extension.substr(0U, 10U), packet.extension);
  APPARCH_CHECK_EQ(decoded.value().extension[11], '\0');
  APPARCH_CHECK_EQ(decoded.value().payload, packet.payload);
  APPARCH_CHECK_EQ(decoded.value().padding_bytes, std::size_t{5});

  RtpPacket aligned = packet;
  aligned.extension = std::string("12345678", 8U);
  aligned.padding_bytes = 0U;
  auto rewire = encode_rtp(aligned);
  auto redecode = decode_rtp(rewire.value());
  APPARCH_CHECK(rewire.ok() && redecode.ok());
  if (rewire.ok() && redecode.ok()) APPARCH_CHECK(redecode.value() == aligned);

  RtpPacket too_many_csrc = aligned;
  too_many_csrc.csrcs.assign(16U, 1U);
  APPARCH_CHECK(!encode_rtp(too_many_csrc).ok());
  RtpPacket bad_pad = aligned;
  bad_pad.padding_bytes = 256U;
  APPARCH_CHECK(!encode_rtp(bad_pad).ok());

  // Corrupt padding length byte (last octet) -> rejected.
  std::string corrupt_pad = wire.value();
  corrupt_pad[corrupt_pad.size() - 1U] = '\0';
  APPARCH_CHECK(!decode_rtp(corrupt_pad).ok());
}

APPARCH_TEST_CASE("RTCP compound packets round-trip SR/RR/SDES/BYE and feedback") {
  using apparch::platform::RtcpPacket;
  using namespace apparch::platform;

  RtcpPacket sr;
  sr.packet_type = kRtcpTypeSr;
  sr.ssrc = 0x11111111U;
  sr.ntp_timestamp = 0x0102030405060708ULL;
  sr.rtp_timestamp = 90000U;
  sr.packet_count = 10U;
  sr.octet_count = 12345U;
  RtcpReportBlock b1;
  b1.ssrc = 0x22222222U;
  b1.fraction_lost = 10U;
  b1.cumulative_lost = -5;
  b1.extended_highest_sequence = 1000U;
  b1.interarrival_jitter = 23U;
  b1.last_sr_timestamp = 0xABCDEF01U;
  b1.delay_since_last_sr = 0x00010000U;
  RtcpReportBlock b2 = b1;
  b2.ssrc = 0x33333333U;
  b2.cumulative_lost = 7;
  sr.report_blocks = {b1, b2};

  RtcpPacket rr;
  rr.packet_type = kRtcpTypeRr;
  rr.ssrc = 0x44444444U;
  rr.report_blocks = {b1};

  RtcpPacket sdes;
  sdes.packet_type = kRtcpTypeSdes;
  sdes.sdes_chunks = {
      RtcpSdesChunk{0x11111111U, {{kRtcpSdesCname, "alice@example.com"}}},
      RtcpSdesChunk{0x44444444U, {{kRtcpSdesCname, "bob"},
                                   {2U, "Bob Smith"}}}};

  RtcpPacket bye;
  bye.packet_type = kRtcpTypeBye;
  bye.bye_sources = {0x11111111U, 0x44444444U};
  bye.bye_reason = "shutdown";

  RtcpPacket nack;
  nack.packet_type = kRtcpTypeRtpfb;
  nack.subtype_or_fmt = 1U;
  nack.ssrc = 0x44444444U;
  nack.media_ssrc = 0x11111111U;
  nack.fci = std::string("\x00\x10\x00\x01", 4U);

  RtcpPacket pli;
  pli.packet_type = kRtcpTypePsfb;
  pli.subtype_or_fmt = 1U;
  pli.ssrc = 0x44444444U;
  pli.media_ssrc = 0x11111111U;

  RtcpPacket fir;
  fir.packet_type = kRtcpTypePsfb;
  fir.subtype_or_fmt = 4U;
  fir.ssrc = 0x44444444U;
  fir.media_ssrc = 0x11111111U;
  fir.fci = std::string(8U, '\x07');

  RtcpPacket app;
  app.packet_type = kRtcpTypeApp;
  app.subtype_or_fmt = 3U;
  app.raw_body = std::string("APP-DATA", 8U);

  const std::vector<RtcpPacket> expected = {sr, rr, sdes, bye, nack, pli, fir, app};
  auto compound = encode_rtcp_compound(expected);
  APPARCH_CHECK(compound.ok());
  if (!compound.ok()) return;
  APPARCH_CHECK_EQ(compound.value().size() % 4U, std::size_t{0});

  auto decoded = decode_rtcp_compound(compound.value());
  APPARCH_CHECK(decoded.ok());
  if (!decoded.ok()) return;
  APPARCH_CHECK_EQ(decoded.value().size(), expected.size());
  for (std::size_t i = 0U; i < expected.size() && i < decoded.value().size(); ++i) {
    APPARCH_CHECK(decoded.value()[i] == expected[i]);
  }

  // Single-packet compatibility with legacy helpers.
  auto legacy_sr = encode_rtcp_sr(RtcpSenderReport{1U, 2U, 3U, 4U, 5U});
  APPARCH_CHECK(legacy_sr.ok());
  if (legacy_sr.ok()) {
    auto one = decode_rtcp_compound(legacy_sr.value());
    APPARCH_CHECK(one.ok());
    if (one.ok()) {
      APPARCH_CHECK_EQ(one.value().size(), std::size_t{1});
      APPARCH_CHECK_EQ(one.value()[0].ssrc, std::uint32_t{1});
      APPARCH_CHECK_EQ(one.value()[0].packet_count, std::uint32_t{4});
    }
  }

  // Malformed inputs are rejected.
  APPARCH_CHECK(!decode_rtcp_compound("").ok());
  APPARCH_CHECK(!decode_rtcp_compound(compound.value() + "ab").ok());
  APPARCH_CHECK(!decode_rtcp_compound(compound.value().substr(0U, compound.value().size() - 2U)).ok());
  std::string bad_version = legacy_sr.value();
  bad_version[0] = static_cast<char>(0x40U);
  APPARCH_CHECK(!decode_rtcp_compound(bad_version).ok());

  // SR whose header report count does not match the wire length.
  RtcpPacket sr_one = sr;
  sr_one.report_blocks = {b1};
  auto sr_wire = encode_rtcp_packet(sr_one);
  APPARCH_CHECK(sr_wire.ok());
  if (sr_wire.ok()) {
    std::string bad_rc = sr_wire.value();
    bad_rc[0] = static_cast<char>(0x80U | 2U);  // claim 2 blocks, carry 1
    APPARCH_CHECK(!decode_rtcp_compound(bad_rc).ok());
  }

  // SDES without an END terminator / with item length overrun.
  RtcpPacket sdes_one;
  sdes_one.packet_type = kRtcpTypeSdes;
  sdes_one.sdes_chunks = {RtcpSdesChunk{0x55U, {{1U, "abc"}}}};
  auto sdes_wire = encode_rtcp_packet(sdes_one);
  APPARCH_CHECK(sdes_wire.ok());
  if (sdes_wire.ok()) {
    std::string corrupt = sdes_wire.value();
    // Item starts at byte 8 (header 4 + SSRC 4): type=1, len=3 at byte 9.
    corrupt[9] = static_cast<char>(250U);  // item length far beyond packet
    APPARCH_CHECK(!decode_rtcp_compound(corrupt).ok());
    // Build an SDES subpacket with no zero END octet (forged header).
    std::string no_end;
    no_end.push_back(static_cast<char>(0x81U));
    no_end.push_back(static_cast<char>(202U));
    no_end.push_back('\0');
    no_end.push_back(static_cast<char>(2U));  // length = 2 words (12 bytes total)
    put_u32(&no_end, 0x55U);
    no_end.push_back(static_cast<char>(1U));
    no_end.push_back(static_cast<char>(2U));
    no_end.push_back('x');
    no_end.push_back('y');  // 4(SSRC)+4(item)=8 body bytes, total 12 bytes, no END octet
    APPARCH_CHECK(!decode_rtcp_compound(no_end).ok());
  }

  // Encoder validation.
  RtcpPacket bad_item;
  bad_item.packet_type = kRtcpTypeSdes;
  bad_item.sdes_chunks = {RtcpSdesChunk{1U, {{0U, "x"}}}};  // type 0 is END
  APPARCH_CHECK(!encode_rtcp_packet(bad_item).ok());
  RtcpPacket empty_sdes;
  empty_sdes.packet_type = kRtcpTypeSdes;
  APPARCH_CHECK(!encode_rtcp_packet(empty_sdes).ok());
  RtcpPacket unaligned_raw;
  unaligned_raw.packet_type = kRtcpTypeApp;
  unaligned_raw.raw_body = "abc";
  APPARCH_CHECK(!encode_rtcp_packet(unaligned_raw).ok());
  APPARCH_CHECK(!encode_rtcp_compound({}).ok());

  // Padding flag on a non-final subpacket is rejected.
  if (legacy_sr.ok()) {
    std::string two = legacy_sr.value() + legacy_sr.value();
    two[0] = static_cast<char>(0xA0U);  // P=1 on first subpacket
    APPARCH_CHECK(!decode_rtcp_compound(two).ok());
  }
}
