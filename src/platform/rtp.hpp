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

#include "foundation/core/result.hpp"

namespace apparch::platform {

struct RtpPacket {
  std::uint8_t payload_type = 96U;
  bool marker = false;
  std::uint16_t sequence = 0U;
  std::uint32_t timestamp = 0U;
  std::uint32_t ssrc = 0U;
  std::string payload;
};

constexpr std::size_t kRtpFixedHeaderBytes = 12U;
constexpr std::size_t kRtpRecommendedPayloadBytes = 1200U;

// Big-endian wire format. encode_rtp() writes only the fixed header with no
// CSRC list, extension or padding; decode_rtp() accepts all four so packets
// from ordinary RTP stacks can still be read.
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
