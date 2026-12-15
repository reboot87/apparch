#include "platform/rtp.hpp"

#include <algorithm>
#include <cstring>
#include <limits>

namespace apparch::platform {

namespace {

using foundation::Error;
using foundation::ErrorCode;
using foundation::Result;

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

std::uint64_t read_u64(const std::uint8_t* data) {
  return (static_cast<std::uint64_t>(read_u32(data)) << 32U) |
         read_u32(data + 4U);
}

void append_u16(std::string* out, std::uint16_t value) {
  out->push_back(static_cast<char>(value >> 8U));
  out->push_back(static_cast<char>(value & 0xFFU));
}

void append_u32(std::string* out, std::uint32_t value) {
  out->push_back(static_cast<char>((value >> 24U) & 0xFFU));
  out->push_back(static_cast<char>((value >> 16U) & 0xFFU));
  out->push_back(static_cast<char>((value >> 8U) & 0xFFU));
  out->push_back(static_cast<char>(value & 0xFFU));
}

void append_u64(std::string* out, std::uint64_t value) {
  append_u32(out, static_cast<std::uint32_t>(value >> 32U));
  append_u32(out, static_cast<std::uint32_t>(value & 0xFFFFFFFFULL));
}

std::int32_t sign_extend_24(std::uint32_t value) {
  const std::uint32_t masked = value & 0x00FFFFFFU;
  return (masked & 0x00800000U) != 0U
             ? static_cast<std::int32_t>(masked | 0xFF000000U)
             : static_cast<std::int32_t>(masked);
}

std::uint32_t encode_loss_count(std::int32_t count) {
  return static_cast<std::uint32_t>(count) & 0x00FFFFFFU;
}

}  // namespace

Result<std::string> encode_rtp(const RtpPacket& packet) {
  if (packet.payload_type > 0x7FU) {
    return invalid(__func__, "RTP payload type must fit in 7 bits");
  }
  if (packet.payload.size() > std::numeric_limits<std::uint16_t>::max()) {
    return invalid(__func__, "RTP payload is too large");
  }
  std::string out;
  out.reserve(kRtpFixedHeaderBytes + packet.payload.size());
  out.push_back(static_cast<char>(0x80U));  // version 2, no padding/extension
  out.push_back(static_cast<char>(
      (packet.marker ? 0x80U : 0U) | packet.payload_type));
  append_u16(&out, packet.sequence);
  append_u32(&out, packet.timestamp);
  append_u32(&out, packet.ssrc);
  out.append(packet.payload);
  return out;
}

Result<RtpPacket> decode_rtp(std::string_view datagram) {
  if (datagram.size() < kRtpFixedHeaderBytes) {
    return malformed(__func__, "RTP packet is shorter than the fixed header");
  }
  const auto* data =
      reinterpret_cast<const std::uint8_t*>(datagram.data());
  const std::uint8_t first = data[0];
  if ((first >> 6U) != 2U) {
    return malformed(__func__, "unsupported RTP version");
  }
  const bool padding = (first & 0x20U) != 0U;
  const bool extension = (first & 0x10U) != 0U;
  const std::size_t csrc_count = first & 0x0FU;

  std::size_t header_bytes = kRtpFixedHeaderBytes + csrc_count * 4U;
  if (header_bytes > datagram.size()) {
    return malformed(__func__, "truncated RTP CSRC list");
  }
  if (extension) {
    if (header_bytes + 4U > datagram.size()) {
      return malformed(__func__, "truncated RTP extension header");
    }
    const std::size_t words = read_u16(data + header_bytes + 2U);
    header_bytes += 4U + words * 4U;
    if (header_bytes > datagram.size()) {
      return malformed(__func__, "truncated RTP extension");
    }
  }
  std::size_t payload_bytes = datagram.size() - header_bytes;
  if (padding) {
    if (payload_bytes == 0U) {
      return malformed(__func__, "RTP padding without payload");
    }
    const std::size_t pad = data[datagram.size() - 1U];
    if (pad == 0U || pad > payload_bytes) {
      return malformed(__func__, "invalid RTP padding length");
    }
    payload_bytes -= pad;
  }

  RtpPacket packet;
  packet.payload_type = data[1] & 0x7FU;
  packet.marker = (data[1] & 0x80U) != 0U;
  packet.sequence = read_u16(data + 2U);
  packet.timestamp = read_u32(data + 4U);
  packet.ssrc = read_u32(data + 8U);
  packet.payload.assign(datagram.data() + header_bytes, payload_bytes);
  return packet;
}

Result<std::string> encode_rtcp_sr(const RtcpSenderReport& report) {
  std::string out;
  out.reserve(28U);
  out.push_back(static_cast<char>(0x80U));
  out.push_back(static_cast<char>(200U));
  append_u16(&out, 6U);
  append_u32(&out, report.ssrc);
  append_u64(&out, report.ntp_timestamp);
  append_u32(&out, report.rtp_timestamp);
  append_u32(&out, report.packet_count);
  append_u32(&out, report.octet_count);
  return out;
}

Result<RtcpSenderReport> decode_rtcp_sr(std::string_view datagram) {
  if (datagram.size() < 28U) {
    return malformed(__func__, "RTCP SR is too short");
  }
  const auto* data =
      reinterpret_cast<const std::uint8_t*>(datagram.data());
  if ((data[0] >> 6U) != 2U || data[1] != 200U) {
    return malformed(__func__, "not an RTCP sender report");
  }
  RtcpSenderReport report;
  report.ssrc = read_u32(data + 4U);
  report.ntp_timestamp = read_u64(data + 8U);
  report.rtp_timestamp = read_u32(data + 16U);
  report.packet_count = read_u32(data + 20U);
  report.octet_count = read_u32(data + 24U);
  return report;
}

Result<std::string> encode_rtcp_rr(const RtcpReceiverReport& report) {
  std::string out;
  out.reserve(32U);
  out.push_back(static_cast<char>(0x81U));
  out.push_back(static_cast<char>(201U));
  append_u16(&out, 7U);
  append_u32(&out, report.sender_ssrc);
  append_u32(&out, report.source_ssrc);
  out.push_back(static_cast<char>(report.fraction_lost));
  const std::uint32_t lost = encode_loss_count(report.cumulative_lost);
  out.push_back(static_cast<char>((lost >> 16U) & 0xFFU));
  out.push_back(static_cast<char>((lost >> 8U) & 0xFFU));
  out.push_back(static_cast<char>(lost & 0xFFU));
  append_u32(&out, report.extended_highest_sequence);
  append_u32(&out, report.interarrival_jitter);
  append_u32(&out, report.last_sr_timestamp);
  append_u32(&out, report.delay_since_last_sr);
  return out;
}

Result<RtcpReceiverReport> decode_rtcp_rr(std::string_view datagram) {
  if (datagram.size() < 32U) {
    return malformed(__func__, "RTCP RR is too short");
  }
  const auto* data =
      reinterpret_cast<const std::uint8_t*>(datagram.data());
  if ((data[0] >> 6U) != 2U || data[1] != 201U) {
    return malformed(__func__, "not an RTCP receiver report");
  }
  RtcpReceiverReport report;
  report.sender_ssrc = read_u32(data + 4U);
  report.source_ssrc = read_u32(data + 8U);
  report.fraction_lost = data[12];
  report.cumulative_lost = sign_extend_24(
      (static_cast<std::uint32_t>(data[13]) << 16U) |
      (static_cast<std::uint32_t>(data[14]) << 8U) | data[15]);
  report.extended_highest_sequence = read_u32(data + 16U);
  report.interarrival_jitter = read_u32(data + 20U);
  report.last_sr_timestamp = read_u32(data + 24U);
  report.delay_since_last_sr = read_u32(data + 28U);
  return report;
}

std::uint64_t ntp_from_unix_ms(std::int64_t unix_ms) noexcept {
  constexpr std::uint64_t kUnixToNtpSeconds = 2208988800ULL;
  const std::uint64_t seconds =
      static_cast<std::uint64_t>(unix_ms / 1000) + kUnixToNtpSeconds;
  const std::uint64_t fraction =
      static_cast<std::uint64_t>(((unix_ms % 1000) * (1ULL << 32U)) / 1000);
  return (seconds << 32U) | fraction;
}

std::int64_t unix_ms_from_ntp(std::uint64_t ntp) noexcept {
  constexpr std::uint64_t kUnixToNtpSeconds = 2208988800ULL;
  const std::uint64_t seconds = ntp >> 32U;
  const std::uint64_t fraction = ntp & 0xFFFFFFFFULL;
  const std::int64_t seconds_since_unix =
      static_cast<std::int64_t>(seconds - kUnixToNtpSeconds);
  return seconds_since_unix * 1000 +
         static_cast<std::int64_t>((fraction * 1000U) >> 32U);
}

RtpReorder::RtpReorder(std::size_t max_pending)
    : max_pending_(std::max<std::size_t>(1U, max_pending)) {}

Result<bool> RtpReorder::push(const RtpPacket& packet) {
  if (!have_sequence_) {
    next_sequence_ = packet.sequence;
    have_sequence_ = true;
  } else {
    std::int32_t delta = static_cast<std::int32_t>(
        static_cast<std::uint16_t>(packet.sequence - next_sequence_));
    if (delta > 0x7FFF) delta -= 0x10000;
    if (delta < 0) {
      ++dropped_late_;
      return false;
    }
    if (pending_.find(packet.sequence) != pending_.end()) {
      ++dropped_duplicate_;
      return false;
    }
    if (pending_.size() >= max_pending_) {
      ++dropped_overflow_;
      return false;
    }
  }
  pending_.emplace(packet.sequence, packet);

  bool emitted = false;
  for (;;) {
    const auto found = pending_.find(next_sequence_);
    if (found == pending_.end()) break;
    ready_.push_back(found->second);
    pending_.erase(found);
    next_sequence_ = static_cast<std::uint16_t>(next_sequence_ + 1U);
    emitted = true;
  }
  return emitted;
}

bool RtpReorder::next(RtpPacket* packet) {
  if (ready_.empty() || packet == nullptr) return false;
  *packet = std::move(ready_.front());
  ready_.pop_front();
  return true;
}

std::size_t RtpReorder::pending_count() const noexcept {
  return pending_.size();
}

std::size_t RtpReorder::ready_count() const noexcept {
  return ready_.size();
}

std::uint64_t RtpReorder::dropped_duplicate() const noexcept {
  return dropped_duplicate_;
}

std::uint64_t RtpReorder::dropped_late() const noexcept {
  return dropped_late_;
}

std::uint64_t RtpReorder::dropped_overflow() const noexcept {
  return dropped_overflow_;
}

}  // namespace apparch::platform
