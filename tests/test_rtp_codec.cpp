// RTP payload formats (Opus, H.264), RFC 8285 extensions and RTCP feedback FCI.
#include "support/test_helpers.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "foundation/diagnostics/test.hpp"
#include "platform/rtp.hpp"
#include "platform/rtp_codec.hpp"
#include "platform/webrtc.hpp"

namespace {

using apparch::platform::H264AccessUnit;
using apparch::platform::H264Depacketizer;
using apparch::platform::RtpExtensionItem;
using apparch::platform::RtpPacket;
using apparch::platform::RtcpFirEntry;
using apparch::platform::RtcpNackPair;

}  // namespace

APPARCH_TEST_CASE("RFC 8285 one-byte and two-byte extensions round-trip") {
  using namespace apparch::platform;

  RtpPacket packet;
  packet.sequence = 42U;
  packet.payload = "hello";
  std::vector<RtpExtensionItem> one_byte = {
      {1U, "0"}, {3U, std::string("\x01\x02\x03", 3U)}, {5U, ""}};
  auto written = rtp_write_extensions(packet, one_byte);
  APPARCH_CHECK(written.ok());
  if (!written.ok()) return;
  APPARCH_CHECK_EQ(packet.extension_profile, kRtpOneByteExtensionProfile);
  auto wire = encode_rtp(packet);
  APPARCH_CHECK(wire.ok());
  if (!wire.ok()) return;
  auto decoded = decode_rtp(wire.value());
  APPARCH_CHECK(decoded.ok());
  if (!decoded.ok()) return;
  APPARCH_CHECK_EQ(decoded.value().extension.size(),
                   (packet.extension.size() + 3U) & ~std::size_t{3U});
  APPARCH_CHECK(decoded.value().extension.compare(
                    0U, packet.extension.size(), packet.extension) == 0);
  auto parsed = rtp_parse_extensions(decoded.value());
  APPARCH_CHECK(parsed.ok());
  if (parsed.ok()) {
    APPARCH_CHECK(parsed.value() == one_byte);
  }
  auto mid = rtp_mid_extension(decoded.value(), 1U);
  APPARCH_CHECK(mid.ok() && mid.value().has_value() && *mid.value() == "0");

  // Two-byte profile is chosen automatically for id > 14 or value > 15.
  std::string long_value(20U, 'x');
  std::vector<RtpExtensionItem> two_byte = {
      {1U, "0"}, {18U, long_value}, {255U, "abc"}};
  packet.extension_profile = kRtpTwoByteExtensionProfile;
  written = rtp_write_extensions(packet, two_byte);
  APPARCH_CHECK(written.ok());
  if (!written.ok()) return;
  APPARCH_CHECK_EQ(packet.extension_profile, kRtpTwoByteExtensionProfile);
  wire = encode_rtp(packet);
  APPARCH_CHECK(wire.ok());
  if (!wire.ok()) return;
  decoded = decode_rtp(wire.value());
  APPARCH_CHECK(decoded.ok());
  if (!decoded.ok()) return;
  parsed = rtp_parse_extensions(decoded.value());
  APPARCH_CHECK(parsed.ok());
  if (parsed.ok()) {
    APPARCH_CHECK(parsed.value() == two_byte);
  }
  // MID helper only handles one-byte extensions.
  auto no_mid = rtp_mid_extension(decoded.value(), 1U);
  APPARCH_CHECK(no_mid.ok() && !no_mid.value().has_value());

  // Clearing extensions removes the X bit entirely.
  written = rtp_write_extensions(packet, {});
  APPARCH_CHECK(written.ok());
  wire = encode_rtp(packet);
  APPARCH_CHECK(wire.ok());
  if (wire.ok()) {
    APPARCH_CHECK_EQ(static_cast<unsigned char>(wire.value()[0]), 0x80U);
  }

  // Malformed / invalid extension inputs.
  RtpPacket bad;
  bad.extension_profile = kRtpOneByteExtensionProfile;
  bad.extension = std::string("\x21", 1U);  // id=2 len=1 but no value byte
  APPARCH_CHECK(!rtp_parse_extensions(bad).ok());
  bad.extension = std::string("\x21" "A" "\xF0", 3U);
  bad.extension.push_back('\x01');  // non-zero padding after id=15
  APPARCH_CHECK(!rtp_parse_extensions(bad).ok());
  bad.extension_profile = kRtpTwoByteExtensionProfile;
  bad.extension = std::string("\x00\x01", 2U);  // reserved id 0
  APPARCH_CHECK(!rtp_parse_extensions(bad).ok());
  bad.extension = std::string("\x01\x05" "A", 3U);  // length overrun
  APPARCH_CHECK(!rtp_parse_extensions(bad).ok());
  bad.extension_profile = 0x1234U;
  bad.extension = std::string("\x01", 1U);
  APPARCH_CHECK(!rtp_parse_extensions(bad).ok());

  APPARCH_CHECK(!rtp_write_extensions(packet, {{0U, "x"}}).ok());
  APPARCH_CHECK(!rtp_write_extensions(packet, {{1U, "a"}, {1U, "b"}}).ok());
  APPARCH_CHECK(!rtp_write_extensions(packet, {{1U, std::string(256U, 'z')}}).ok());
  packet.extension_profile = 0x1234U;
  APPARCH_CHECK(!rtp_write_extensions(packet, {{1U, "a"}}).ok());
}

APPARCH_TEST_CASE("Opus RTP payload packs and parses all RFC 7587 codes") {
  using namespace apparch::platform;
  APPARCH_CHECK_EQ(opus_frame_duration_x2_ms(9U), std::uint32_t{40});   // SILK WB 20ms
  APPARCH_CHECK_EQ(opus_frame_duration_x2_ms(26U), std::uint32_t{20});  // CELT WB 5ms
  APPARCH_CHECK_EQ(opus_frame_duration_x2_ms(32U), std::uint32_t{0});

  // code 0: single frame.
  auto packed = opus_rtp_pack({"ABC"}, 16U, true);
  APPARCH_CHECK(packed.ok());
  if (!packed.ok()) return;
  APPARCH_CHECK_EQ(static_cast<unsigned char>(packed.value()[0]), 0x84U);
  auto unpacked = opus_rtp_unpack(packed.value());
  APPARCH_CHECK(unpacked.ok());
  if (unpacked.ok()) {
    APPARCH_CHECK_EQ(unpacked.value().config, std::uint8_t{16});
    APPARCH_CHECK(unpacked.value().stereo);
    APPARCH_CHECK_EQ(unpacked.value().code, std::uint8_t{0});
    APPARCH_CHECK_EQ(unpacked.value().duration_x2_ms, std::uint32_t{20});
    APPARCH_CHECK_EQ(unpacked.value().frames.size(), std::size_t{1});
    APPARCH_CHECK_EQ(unpacked.value().frames[0], std::string("ABC"));
  }

  // code 1: two equal-length frames.
  packed = opus_rtp_pack({"AB", "CD"}, 10U, false);
  APPARCH_CHECK(packed.ok());
  if (!packed.ok()) return;
  APPARCH_CHECK_EQ(static_cast<unsigned char>(packed.value()[0]), 0x51U);
  unpacked = opus_rtp_unpack(packed.value());
  APPARCH_CHECK(unpacked.ok());
  if (unpacked.ok()) {
    APPARCH_CHECK_EQ(unpacked.value().code, std::uint8_t{1});
    APPARCH_CHECK_EQ(unpacked.value().frames.size(), std::size_t{2});
    APPARCH_CHECK_EQ(unpacked.value().frames[1], std::string("CD"));
    APPARCH_CHECK_EQ(unpacked.value().duration_x2_ms, std::uint32_t{160});
  }

  // code 2: two unequal frames where the first length fits in one byte.
  packed = opus_rtp_pack({"AB", "CDEFG"}, 20U, false);
  APPARCH_CHECK(packed.ok());
  if (!packed.ok()) return;
  APPARCH_CHECK_EQ(static_cast<unsigned char>(packed.value()[0]), 0xA2U);
  unpacked = opus_rtp_unpack(packed.value());
  APPARCH_CHECK(unpacked.ok());
  if (unpacked.ok()) {
    APPARCH_CHECK_EQ(unpacked.value().code, std::uint8_t{2});
    APPARCH_CHECK_EQ(unpacked.value().frames[0], std::string("AB"));
    APPARCH_CHECK_EQ(unpacked.value().frames[1], std::string("CDEFG"));
    APPARCH_CHECK_EQ(unpacked.value().duration_x2_ms, std::uint32_t{10});
  }

  // code 3: many equal-length frames.
  packed = opus_rtp_pack({"A", "B", "C"}, 4U, false);
  APPARCH_CHECK(packed.ok());
  if (!packed.ok()) return;
  APPARCH_CHECK_EQ(static_cast<unsigned char>(packed.value()[0]), 0x23U);
  unpacked = opus_rtp_unpack(packed.value());
  APPARCH_CHECK(unpacked.ok());
  if (unpacked.ok()) {
    APPARCH_CHECK_EQ(unpacked.value().code, std::uint8_t{3});
    APPARCH_CHECK_EQ(unpacked.value().frames.size(), std::size_t{3});
    APPARCH_CHECK_EQ(unpacked.value().duration_x2_ms, std::uint32_t{60});
  }

  // code 3: many unequal frames.
  packed = opus_rtp_pack({"A", "BB", "C", "DDDD"}, 24U, false);
  APPARCH_CHECK(packed.ok());
  if (!packed.ok()) return;
  APPARCH_CHECK_EQ(static_cast<unsigned char>(packed.value()[0]), 0xC3U);
  unpacked = opus_rtp_unpack(packed.value());
  APPARCH_CHECK(unpacked.ok());
  if (unpacked.ok()) {
    APPARCH_CHECK_EQ(unpacked.value().code, std::uint8_t{3});
    APPARCH_CHECK_EQ(unpacked.value().frames.size(), std::size_t{4});
    APPARCH_CHECK_EQ(unpacked.value().frames[3], std::string("DDDD"));
    APPARCH_CHECK_EQ(unpacked.value().duration_x2_ms, std::uint32_t{20});
  }

  // Validation / malformed payloads.
  APPARCH_CHECK(!opus_rtp_pack({}, 0U, false).ok());
  APPARCH_CHECK(!opus_rtp_pack({""}, 0U, false).ok());
  APPARCH_CHECK(!opus_rtp_pack({"A"}, 32U, false).ok());
  std::vector<std::string> too_many(49U, "A");
  APPARCH_CHECK(!opus_rtp_pack(too_many, 0U, false).ok());
  APPARCH_CHECK(!opus_rtp_unpack("").ok());
  APPARCH_CHECK(!opus_rtp_unpack(std::string("\x07" "A", 2U)).ok());  // count > 48
  APPARCH_CHECK(!opus_rtp_unpack(std::string("\xFE" "A", 2U)).ok());  // truncated code 2
  APPARCH_CHECK(!opus_rtp_unpack(std::string("\x01" "A", 2U)).ok());  // code 1 needs even body
  APPARCH_CHECK(!opus_rtp_unpack(std::string("\x02" "\x05" "AB", 4U)).ok());  // len overrun
  APPARCH_CHECK(!opus_rtp_unpack(std::string("\x03" "\x00" "A", 3U)).ok());   // count < 2
  APPARCH_CHECK(!opus_rtp_unpack(std::string("\x07\x03\x01" "AB", 5U)).ok());  // bad lengths
}

APPARCH_TEST_CASE("H.264 STAP-A and FU-A packetize and reassemble access units") {
  using namespace apparch::platform;
  const std::string sps = std::string("\x67\x42\x00\x1E", 4U);
  const std::string pps = std::string("\x68\xCE\x38\x80", 4U);
  const std::string idr = std::string("\x65\x88\x84\x21\x4A\x0F\xE1\x00", 8U) +
                          std::string(30U, '\x5A');
  std::vector<std::string> nals = {sps, pps, idr};

  auto payloads = h264_packetize_frame(nals, 16U);
  APPARCH_CHECK(payloads.ok());
  if (!payloads.ok()) return;
  APPARCH_CHECK(payloads.value().size() >= 4U);
  APPARCH_CHECK_EQ(static_cast<unsigned char>(payloads.value()[0][0]),
                   static_cast<unsigned char>(kH264NalTypeStapA));
  for (const std::string& payload : payloads.value()) {
    APPARCH_CHECK(payload.size() <= 16U);
  }

  H264Depacketizer depacketizer;
  std::vector<H264AccessUnit> units;
  for (std::size_t i = 0U; i < payloads.value().size(); ++i) {
    RtpPacket packet;
    packet.sequence = static_cast<std::uint16_t>(100U + i);
    packet.timestamp = 90000U;
    packet.payload = payloads.value()[i];
    packet.marker = (i + 1U == payloads.value().size());
    auto unit = depacketizer.push(packet);
    APPARCH_CHECK(unit.ok());
    if (unit.ok() && unit.value().has_value()) {
      units.push_back(std::move(unit.value().value()));
    }
  }
  APPARCH_CHECK_EQ(units.size(), std::size_t{1});
  if (units.size() == 1U) {
    APPARCH_CHECK_EQ(units[0].timestamp, std::uint32_t{90000});
    APPARCH_CHECK(units[0].nals == nals);
  }
  APPARCH_CHECK_EQ(depacketizer.dropped_incomplete(), std::uint64_t{0});
  APPARCH_CHECK_EQ(depacketizer.dropped_malformed(), std::uint64_t{0});

  // Single small NAL is emitted without a STAP-A wrapper.
  auto single = h264_packetize_frame({sps}, 64U);
  APPARCH_CHECK(single.ok());
  if (single.ok()) {
    APPARCH_CHECK_EQ(single.value().size(), std::size_t{1});
    APPARCH_CHECK(single.value()[0] == sps);
  }

  // FU-A sequence wrap-around (0xFFFF -> 0x0000).
  auto fu = h264_packetize_frame({idr}, 10U);
  APPARCH_CHECK(fu.ok());
  if (fu.ok()) {
    H264Depacketizer wrap_dep;
    std::optional<H264AccessUnit> completed;
    for (std::size_t i = 0U; i < fu.value().size(); ++i) {
      RtpPacket packet;
      packet.sequence = static_cast<std::uint16_t>(0xFFFFU + i);
      packet.timestamp = 1234U;
      packet.marker = (i + 1U == fu.value().size());
      packet.payload = fu.value()[i];
      auto unit = wrap_dep.push(packet);
      APPARCH_CHECK(unit.ok());
      if (unit.ok() && unit.value().has_value()) completed = std::move(unit.value());
    }
    APPARCH_CHECK(completed.has_value());
    if (completed.has_value()) {
      APPARCH_CHECK_EQ(completed->nals.size(), std::size_t{1});
      APPARCH_CHECK(completed->nals[0] == idr);
    }
  }

  // Orphaned / out-of-order FU-A fragments are dropped, not treated as errors.
  H264Depacketizer drop_dep;
  RtpPacket orphan;
  orphan.sequence = 10U;
  orphan.payload = std::string("\x7C\x45" "AB", 4U);  // FU-A middle fragment
  auto dropped = drop_dep.push(orphan);
  APPARCH_CHECK(dropped.ok() && !dropped.value().has_value());
  APPARCH_CHECK_EQ(drop_dep.dropped_malformed(), std::uint64_t{1});

  RtpPacket start;
  start.sequence = 20U;
  start.timestamp = 500U;
  start.payload = std::string("\x7C\x85" "AB", 4U);
  APPARCH_CHECK(drop_dep.push(start).ok());
  RtpPacket wrong_seq;
  wrong_seq.sequence = 25U;
  wrong_seq.timestamp = 500U;
  wrong_seq.payload = std::string("\x7C\x45" "CD", 4U);
  auto broken = drop_dep.push(wrong_seq);
  APPARCH_CHECK(broken.ok() && !broken.value().has_value());
  APPARCH_CHECK_EQ(drop_dep.dropped_incomplete(), std::uint64_t{1});

  // Malformed inputs.
  APPARCH_CHECK(!h264_packetize_frame({}, 64U).ok());
  APPARCH_CHECK(!h264_packetize_frame({sps}, 2U).ok());
  APPARCH_CHECK(!h264_packetize_frame({std::string("\xE5\x01", 2U)}, 64U).ok());
  RtpPacket invalid;
  APPARCH_CHECK(!drop_dep.push(invalid).ok());  // empty payload
  invalid.payload = std::string("\x80\x01", 2U);  // forbidden_zero_bit set
  APPARCH_CHECK(!drop_dep.push(invalid).ok());
  invalid.payload = std::string("\x7D\x85" "AB", 4U);  // FU-B
  APPARCH_CHECK(!drop_dep.push(invalid).ok());
  invalid.payload = std::string("\x7C\xC5" "AB", 4U);  // start and end both set
  APPARCH_CHECK(!drop_dep.push(invalid).ok());
  invalid.payload = std::string("\x78\x00", 2U);  // STAP-A truncated length
  APPARCH_CHECK(!drop_dep.push(invalid).ok());
  invalid.payload = std::string("\x78\x00\x01", 3U);  // STAP-A length overrun
  APPARCH_CHECK(!drop_dep.push(invalid).ok());
  invalid.payload = std::string("\x78\x00\x00", 3U);  // STAP-A zero length
  APPARCH_CHECK(!drop_dep.push(invalid).ok());
}

APPARCH_TEST_CASE("RTCP NACK and FIR FCI encode and decode sequences") {
  using namespace apparch::platform;
  auto fci = rtcp_build_nack_fci({10U, 11U, 12U, 15U, 27U, 11U});
  APPARCH_CHECK(fci.ok());
  if (!fci.ok()) return;
  APPARCH_CHECK_EQ(fci.value().size(), std::size_t{8});
  auto pairs = rtcp_parse_nack_fci(fci.value());
  APPARCH_CHECK(pairs.ok());
  if (pairs.ok()) {
    APPARCH_CHECK_EQ(pairs.value().size(), std::size_t{2});
    APPARCH_CHECK(pairs.value()[0] == (RtcpNackPair{10U, 0x0013U}));
    APPARCH_CHECK(pairs.value()[1] == (RtcpNackPair{27U, 0x0000U}));
    std::vector<std::uint16_t> seqs;
    for (const RtcpNackPair& pair : pairs.value()) {
      for (std::uint16_t seq : rtcp_nack_pair_sequences(pair)) {
        seqs.push_back(seq);
      }
    }
    APPARCH_CHECK((seqs == std::vector<std::uint16_t>{10U, 11U, 12U, 15U, 27U}));
  }
  auto wrapped = rtcp_build_nack_fci({0xFFFEU, 0xFFFFU, 0U, 1U});
  APPARCH_CHECK(wrapped.ok());
  if (wrapped.ok()) {
    auto w_pairs = rtcp_parse_nack_fci(wrapped.value());
    APPARCH_CHECK(w_pairs.ok());
    if (w_pairs.ok() && w_pairs.value().size() == 1U) {
      APPARCH_CHECK_EQ(w_pairs.value()[0].pid, std::uint16_t{0xFFFEU});
      APPARCH_CHECK_EQ(w_pairs.value()[0].blp, std::uint16_t{0x0007U});
      auto seqs = rtcp_nack_pair_sequences(w_pairs.value()[0]);
      APPARCH_CHECK((seqs == std::vector<std::uint16_t>{
                                0xFFFEU, 0xFFFFU, 0U, 1U}));
    }
  }
  APPARCH_CHECK(!rtcp_build_nack_fci({}).ok());
  APPARCH_CHECK(!rtcp_parse_nack_fci("abc").ok());

  auto fir = rtcp_build_fir_fci({{0x11223344U, 7U}, {0x55667788U, 9U}});
  APPARCH_CHECK(fir.ok());
  if (fir.ok()) {
    APPARCH_CHECK_EQ(fir.value().size(), std::size_t{16});
    auto entries = rtcp_parse_fir_fci(fir.value());
    APPARCH_CHECK(entries.ok());
    if (entries.ok()) {
      APPARCH_CHECK((entries.value() ==
                     std::vector<RtcpFirEntry>{{0x11223344U, 7U},
                                               {0x55667788U, 9U}}));
    }
  }
  APPARCH_CHECK(!rtcp_build_fir_fci({}).ok());
  APPARCH_CHECK(!rtcp_parse_fir_fci("").ok());
  APPARCH_CHECK(!rtcp_parse_fir_fci(std::string(12U, '\0')).ok());

  // FCI integrates with generic RTCP packet codec.
  RtcpPacket nack;
  nack.packet_type = kRtcpTypeRtpfb;
  nack.subtype_or_fmt = kRtcpFmtNack;
  nack.ssrc = 0xAAAA0001U;
  nack.media_ssrc = 0xBBBB0002U;
  nack.fci = std::string("\x00\x0A\x00\x03", 4U);
  auto wire = encode_rtcp_packet(nack);
  APPARCH_CHECK(wire.ok());
  if (wire.ok()) {
    auto decoded = decode_rtcp_compound(wire.value());
    APPARCH_CHECK(decoded.ok());
    if (decoded.ok() && decoded.value().size() == 1U) {
      APPARCH_CHECK(decoded.value()[0] == nack);
    }
  }
}
