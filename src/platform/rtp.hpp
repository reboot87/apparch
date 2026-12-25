#pragma once

// Minimal RFC 3550 RTP/RTCP building blocks. The codecs only handle the fixed
// RTP header (plus optional padding/extension on decode) and the two base RTCP
// report blocks. There is no codec negotiation, jitter adaptation, NAT
// traversal, encryption or authentication here: use DTLS/TURN below this layer
// and secure payloads when peers are untrusted.

#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <string>
#include <string_view>
#include <vector>

#include "foundation/core/result.hpp"

namespace apparch::platform {

struct RtpPacket {
  std::uint8_t payload_type = 96U;
  bool marker = false;
  std::uint16_t sequence = 0U;
  std::uint32_t timestamp = 0U;
  std::uint32_t ssrc = 0U;
  std::string payload;
  // Optional header fields (all zero/empty keeps the 12-byte fixed header).
  std::vector<std::uint32_t> csrcs;       // at most 15 entries (CC field)
  bool has_extension = false;              // explicit X bit
  std::uint16_t extension_profile = 0U;    // written when has_extension
  std::string extension;                   // extension body; zero-padded to a 4-byte multiple on encode
  std::size_t padding_bytes = 0U;          // 0 = none, 1..255 RTP padding octets appended

  bool operator==(const RtpPacket& other) const noexcept {
    return payload_type == other.payload_type && marker == other.marker &&
           sequence == other.sequence && timestamp == other.timestamp &&
           ssrc == other.ssrc && payload == other.payload &&
           csrcs == other.csrcs && has_extension == other.has_extension &&
           extension_profile == other.extension_profile &&
           extension == other.extension &&
           padding_bytes == other.padding_bytes;
  }
};

constexpr std::size_t kRtpFixedHeaderBytes = 12U;
constexpr std::size_t kRtpRecommendedPayloadBytes = 1200U;

// Big-endian wire format. encode_rtp() emits CSRC, header extension (X bit +
// profile/length + body zero-padded to whole 32-bit words) and padding (P bit
// + pad count in the final octet) when requested; decode_rtp() retains them
// and strips only the trailing RTP padding from payload.
foundation::Result<std::string> encode_rtp(const RtpPacket& packet);
foundation::Result<RtpPacket> decode_rtp(std::string_view datagram);

// RTCP Sender Report (SR, packet type 200) and Receiver Report (RR, 201).
struct RtcpSenderReport {
  std::uint32_t ssrc = 0U;
  std::uint64_t ntp_timestamp = 0U;  // 32.32 fixed point, seconds since 1900
  std::uint32_t rtp_timestamp = 0U;
  std::uint32_t packet_count = 0U;
  std::uint32_t octet_count = 0U;
};

struct RtcpReceiverReport {
  std::uint32_t sender_ssrc = 0U;  // SSRC of the sender of this RR
  std::uint32_t source_ssrc = 0U;  // SSRC being reported
  std::uint8_t fraction_lost = 0U;
  std::int32_t cumulative_lost = 0;
  std::uint32_t extended_highest_sequence = 0U;
  std::uint32_t interarrival_jitter = 0U;
  std::uint32_t last_sr_timestamp = 0U;
  std::uint32_t delay_since_last_sr = 0U;
};

foundation::Result<std::string> encode_rtcp_sr(const RtcpSenderReport& report);
foundation::Result<RtcpSenderReport> decode_rtcp_sr(std::string_view datagram);
foundation::Result<std::string> encode_rtcp_rr(const RtcpReceiverReport& report);
foundation::Result<RtcpReceiverReport> decode_rtcp_rr(
    std::string_view datagram);

// Generic typed RTCP packets and compound packets (RFC 3550 §6, RFC 4585).
constexpr std::uint8_t kRtcpTypeSr = 200U;
constexpr std::uint8_t kRtcpTypeRr = 201U;
constexpr std::uint8_t kRtcpTypeSdes = 202U;
constexpr std::uint8_t kRtcpTypeBye = 203U;
constexpr std::uint8_t kRtcpTypeApp = 204U;
constexpr std::uint8_t kRtcpTypeRtpfb = 205U;
constexpr std::uint8_t kRtcpTypePsfb = 206U;

constexpr std::uint8_t kRtcpSdesEnd = 0U;
constexpr std::uint8_t kRtcpSdesCname = 1U;

struct RtcpReportBlock {
  std::uint32_t ssrc = 0U;  // source SSRC being reported on
  std::uint8_t fraction_lost = 0U;
  std::int32_t cumulative_lost = 0;
  std::uint32_t extended_highest_sequence = 0U;
  std::uint32_t interarrival_jitter = 0U;
  std::uint32_t last_sr_timestamp = 0U;
  std::uint32_t delay_since_last_sr = 0U;

  bool operator==(const RtcpReportBlock& o) const noexcept {
    return ssrc == o.ssrc && fraction_lost == o.fraction_lost &&
           cumulative_lost == o.cumulative_lost &&
           extended_highest_sequence == o.extended_highest_sequence &&
           interarrival_jitter == o.interarrival_jitter &&
           last_sr_timestamp == o.last_sr_timestamp &&
           delay_since_last_sr == o.delay_since_last_sr;
  }
};

struct RtcpSdesItem {
  std::uint8_t type = kRtcpSdesCname;  // 1..255 (0 is the END terminator)
  std::string value;                   // 0..255 octets

  bool operator==(const RtcpSdesItem& o) const noexcept {
    return type == o.type && value == o.value;
  }
};

struct RtcpSdesChunk {
  std::uint32_t ssrc = 0U;
  std::vector<RtcpSdesItem> items;

  bool operator==(const RtcpSdesChunk& o) const noexcept {
    return ssrc == o.ssrc && items == o.items;
  }
};

// One RTCP subpacket; which fields are used depends on packet_type:
// - kRtcpTypeSr (200): ssrc, ntp_timestamp, rtp_timestamp, packet_count,
//   octet_count, report_blocks (0..31).
// - kRtcpTypeRr (201): ssrc, report_blocks (0..31).
// - kRtcpTypeSdes (202): sdes_chunks (1..31 chunks; item types 1..255).
// - kRtcpTypeBye (203): bye_sources (1..31), optional bye_reason (<=255).
// - kRtcpTypeRtpfb (205) / kRtcpTypePsfb (206): subtype_or_fmt (0..31),
//   ssrc (sender), media_ssrc (target), fci (zero-padded to 4-byte multiple).
// - other types (e.g. APP 204): subtype_or_fmt (0..31) and raw_body (must be
//   a multiple of 4 bytes; preserved verbatim on decode).
struct RtcpPacket {
  std::uint8_t packet_type = kRtcpTypeSr;
  std::uint8_t subtype_or_fmt = 0U;
  std::uint32_t ssrc = 0U;
  std::uint64_t ntp_timestamp = 0U;
  std::uint32_t rtp_timestamp = 0U;
  std::uint32_t packet_count = 0U;
  std::uint32_t octet_count = 0U;
  std::vector<RtcpReportBlock> report_blocks;
  std::vector<RtcpSdesChunk> sdes_chunks;
  std::vector<std::uint32_t> bye_sources;
  std::string bye_reason;
  std::uint32_t media_ssrc = 0U;
  std::string fci;
  std::string raw_body;

  bool operator==(const RtcpPacket& o) const noexcept {
    return packet_type == o.packet_type &&
           subtype_or_fmt == o.subtype_or_fmt && ssrc == o.ssrc &&
           ntp_timestamp == o.ntp_timestamp &&
           rtp_timestamp == o.rtp_timestamp &&
           packet_count == o.packet_count && octet_count == o.octet_count &&
           report_blocks == o.report_blocks && sdes_chunks == o.sdes_chunks &&
           bye_sources == o.bye_sources && bye_reason == o.bye_reason &&
           media_ssrc == o.media_ssrc && fci == o.fci &&
           raw_body == o.raw_body;
  }
};

foundation::Result<std::string> encode_rtcp_packet(const RtcpPacket& packet);
// Encodes a non-empty list of RTCP subpackets concatenated into one datagram.
foundation::Result<std::string> encode_rtcp_compound(
    const std::vector<RtcpPacket>& packets);
// Splits and validates every RTCP subpacket in a datagram. Rejects bad
// versions, non-aligned/overrunning length fields, trailing partial packets,
// misplaced padding and malformed SDES chunks.
foundation::Result<std::vector<RtcpPacket>> decode_rtcp_compound(
    std::string_view datagram);

// Converts Unix milliseconds to/from the NTP 32.32 format used by RTCP.
std::uint64_t ntp_from_unix_ms(std::int64_t unix_ms) noexcept;
std::int64_t unix_ms_from_ntp(std::uint64_t ntp) noexcept;

// Bounded sequence reordering with RFC 3550 wrap-around handling. Duplicates
// and late packets are counted; corrupt input never reaches next().
class RtpReorder final {
 public:
  explicit RtpReorder(std::size_t max_pending = 64U);

  foundation::Result<bool> push(const RtpPacket& packet);
  bool next(RtpPacket* packet);

  std::size_t pending_count() const noexcept;
  std::size_t ready_count() const noexcept;
  std::uint64_t dropped_duplicate() const noexcept;
  std::uint64_t dropped_late() const noexcept;
  std::uint64_t dropped_overflow() const noexcept;

 private:
  std::map<std::uint16_t, RtpPacket> pending_;
  std::deque<RtpPacket> ready_;
  std::uint16_t next_sequence_ = 0U;
  bool have_sequence_ = false;
  std::size_t max_pending_ = 64U;
  std::uint64_t dropped_duplicate_ = 0U;
  std::uint64_t dropped_late_ = 0U;
  std::uint64_t dropped_overflow_ = 0U;
};

}  // namespace apparch::platform
