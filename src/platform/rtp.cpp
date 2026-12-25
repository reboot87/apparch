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
  if (packet.csrcs.size() > 15U) {
    return invalid(__func__, "RTP CSRC count exceeds 15");
  }
  if (packet.padding_bytes > 255U) {
    return invalid(__func__, "RTP padding must be 0..255 bytes");
  }
  if (packet.payload.size() > std::numeric_limits<std::uint16_t>::max()) {
    return invalid(__func__, "RTP payload is too large");
  }
  const std::size_t ext_padded =
      (packet.extension.size() + 3U) & ~std::size_t{3U};
  const std::size_t ext_words = ext_padded / 4U;
  if (ext_words > 0xFFFFU) {
    return invalid(__func__, "RTP extension is too large");
  }
  const bool has_extension = packet.has_extension || !packet.extension.empty() ||
                             packet.extension_profile != 0U;

  std::uint8_t first = static_cast<std::uint8_t>(
      0x80U | static_cast<std::uint8_t>(packet.csrcs.size()));
  if (packet.padding_bytes > 0U) first |= 0x20U;
  if (has_extension) first |= 0x10U;

  std::string out;
  out.reserve(kRtpFixedHeaderBytes + packet.csrcs.size() * 4U +
              (has_extension ? 4U + ext_padded : 0U) + packet.payload.size() +
              packet.padding_bytes);
  out.push_back(static_cast<char>(first));
  out.push_back(static_cast<char>(
      (packet.marker ? 0x80U : 0U) | packet.payload_type));
  append_u16(&out, packet.sequence);
  append_u32(&out, packet.timestamp);
  append_u32(&out, packet.ssrc);
  for (std::uint32_t csrc : packet.csrcs) append_u32(&out, csrc);
  if (has_extension) {
    append_u16(&out, packet.extension_profile);
    append_u16(&out, static_cast<std::uint16_t>(ext_words));
    out.append(packet.extension);
    for (std::size_t i = packet.extension.size(); i < ext_padded; ++i) {
      out.push_back('\0');
    }
  }
  out.append(packet.payload);
  if (packet.padding_bytes > 0U) {
    for (std::size_t i = 0U; i + 1U < packet.padding_bytes; ++i) {
      out.push_back('\0');
    }
    out.push_back(static_cast<char>(packet.padding_bytes));
  }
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
  std::uint16_t extension_profile = 0U;
  std::string extension_bytes;
  if (extension) {
    if (header_bytes + 4U > datagram.size()) {
      return malformed(__func__, "truncated RTP extension header");
    }
    extension_profile = read_u16(data + header_bytes);
    const std::size_t words = read_u16(data + header_bytes + 2U);
    const std::size_t ext_begin = header_bytes + 4U;
    header_bytes = ext_begin + words * 4U;
    if (header_bytes > datagram.size()) {
      return malformed(__func__, "truncated RTP extension");
    }
    extension_bytes.assign(datagram.data() + ext_begin, words * 4U);
  }
  std::size_t payload_bytes = datagram.size() - header_bytes;
  std::size_t pad_bytes = 0U;
  if (padding) {
    if (payload_bytes == 0U) {
      return malformed(__func__, "RTP padding without payload");
    }
    const std::size_t pad = data[datagram.size() - 1U];
    if (pad == 0U || pad > payload_bytes) {
      return malformed(__func__, "invalid RTP padding length");
    }
    payload_bytes -= pad;
    pad_bytes = pad;
  }

  RtpPacket packet;
  packet.payload_type = data[1] & 0x7FU;
  packet.marker = (data[1] & 0x80U) != 0U;
  packet.sequence = read_u16(data + 2U);
  packet.timestamp = read_u32(data + 4U);
  packet.ssrc = read_u32(data + 8U);
  packet.csrcs.reserve(csrc_count);
  for (std::size_t i = 0U; i < csrc_count; ++i) {
    packet.csrcs.push_back(read_u32(data + kRtpFixedHeaderBytes + i * 4U));
  }
  packet.has_extension = extension;
  packet.extension_profile = extension_profile;
  packet.extension = std::move(extension_bytes);
  packet.padding_bytes = pad_bytes;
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

namespace {

void append_report_block(std::string* out, const RtcpReportBlock& block) {
  append_u32(out, block.ssrc);
  out->push_back(static_cast<char>(block.fraction_lost));
  const std::uint32_t lost = encode_loss_count(block.cumulative_lost);
  out->push_back(static_cast<char>((lost >> 16U) & 0xFFU));
  out->push_back(static_cast<char>((lost >> 8U) & 0xFFU));
  out->push_back(static_cast<char>(lost & 0xFFU));
  append_u32(out, block.extended_highest_sequence);
  append_u32(out, block.interarrival_jitter);
  append_u32(out, block.last_sr_timestamp);
  append_u32(out, block.delay_since_last_sr);
}

RtcpReportBlock read_report_block(const std::uint8_t* data) {
  RtcpReportBlock block;
  block.ssrc = read_u32(data);
  block.fraction_lost = data[4];
  block.cumulative_lost = sign_extend_24(
      (static_cast<std::uint32_t>(data[5]) << 16U) |
      (static_cast<std::uint32_t>(data[6]) << 8U) | data[7]);
  block.extended_highest_sequence = read_u32(data + 8U);
  block.interarrival_jitter = read_u32(data + 12U);
  block.last_sr_timestamp = read_u32(data + 16U);
  block.delay_since_last_sr = read_u32(data + 20U);
  return block;
}

}  // namespace

Result<std::string> encode_rtcp_packet(const RtcpPacket& packet) {
  std::string body;
  std::uint8_t first = static_cast<std::uint8_t>(
      0x80U | (packet.subtype_or_fmt & 0x1FU));
  switch (packet.packet_type) {
    case kRtcpTypeSr:
    case kRtcpTypeRr: {
      if (packet.report_blocks.size() > 31U) {
        return invalid(__func__, "RTCP report block count exceeds 31");
      }
      first = static_cast<std::uint8_t>(0x80U | packet.report_blocks.size());
      append_u32(&body, packet.ssrc);
      if (packet.packet_type == kRtcpTypeSr) {
        append_u64(&body, packet.ntp_timestamp);
        append_u32(&body, packet.rtp_timestamp);
        append_u32(&body, packet.packet_count);
        append_u32(&body, packet.octet_count);
      }
      for (const RtcpReportBlock& block : packet.report_blocks) {
        append_report_block(&body, block);
      }
      break;
    }
    case kRtcpTypeSdes: {
      if (packet.sdes_chunks.empty() || packet.sdes_chunks.size() > 31U) {
        return invalid(__func__, "SDES chunk count must be 1..31");
      }
      first = static_cast<std::uint8_t>(0x80U | packet.sdes_chunks.size());
      for (const RtcpSdesChunk& chunk : packet.sdes_chunks) {
        const std::size_t chunk_start = body.size();
        append_u32(&body, chunk.ssrc);
        for (const RtcpSdesItem& item : chunk.items) {
          if (item.type == kRtcpSdesEnd || item.value.size() > 255U) {
            return invalid(__func__, "invalid SDES item type or length");
          }
          body.push_back(static_cast<char>(item.type));
          body.push_back(static_cast<char>(item.value.size()));
          body.append(item.value);
        }
        body.push_back('\0');  // END item
        const std::size_t used = body.size() - chunk_start;
        const std::size_t pad = (4U - (used % 4U)) % 4U;
        for (std::size_t i = 0U; i < pad; ++i) body.push_back('\0');
      }
      break;
    }
    case kRtcpTypeBye: {
      if (packet.bye_sources.empty() || packet.bye_sources.size() > 31U) {
        return invalid(__func__, "BYE source count must be 1..31");
      }
      if (packet.bye_reason.size() > 255U) {
        return invalid(__func__, "BYE reason exceeds 255 bytes");
      }
      first = static_cast<std::uint8_t>(0x80U | packet.bye_sources.size());
      for (std::uint32_t ssrc : packet.bye_sources) append_u32(&body, ssrc);
      if (!packet.bye_reason.empty()) {
        body.push_back(static_cast<char>(packet.bye_reason.size()));
        body.append(packet.bye_reason);
        while ((body.size() % 4U) != 0U) body.push_back('\0');
      }
      break;
    }
    case kRtcpTypeRtpfb:
    case kRtcpTypePsfb: {
      if (packet.subtype_or_fmt > 31U) {
        return invalid(__func__, "feedback fmt must fit in 5 bits");
      }
      append_u32(&body, packet.ssrc);
      append_u32(&body, packet.media_ssrc);
      body.append(packet.fci);
      while ((body.size() % 4U) != 0U) body.push_back('\0');
      break;
    }
    default: {
      if (packet.subtype_or_fmt > 31U || (packet.raw_body.size() % 4U) != 0U) {
        return invalid(__func__, "raw RTCP body must be 32-bit aligned");
      }
      body = packet.raw_body;
      break;
    }
  }

  const std::size_t total = body.size() + 4U;
  const std::size_t words = total / 4U;
  if ((body.size() % 4U) != 0U || words - 1U > 0xFFFFU) {
    return invalid(__func__, "RTCP packet is too large");
  }
  std::string out;
  out.reserve(total);
  out.push_back(static_cast<char>(first));
  out.push_back(static_cast<char>(packet.packet_type));
  append_u16(&out, static_cast<std::uint16_t>(words - 1U));
  out.append(body);
  return out;
}

Result<std::string> encode_rtcp_compound(
    const std::vector<RtcpPacket>& packets) {
  if (packets.empty()) {
    return invalid(__func__, "RTCP compound packet must not be empty");
  }
  std::string out;
  for (const RtcpPacket& packet : packets) {
    auto encoded = encode_rtcp_packet(packet);
    if (!encoded) return encoded.error();
    out.append(encoded.value());
  }
  return out;
}

Result<std::vector<RtcpPacket>> decode_rtcp_compound(std::string_view datagram) {
  if (datagram.size() < 4U) {
    return malformed(__func__, "RTCP datagram is too short");
  }
  const auto* data = reinterpret_cast<const std::uint8_t*>(datagram.data());
  std::vector<RtcpPacket> result;
  std::size_t offset = 0U;
  while (offset < datagram.size()) {
    const std::size_t remaining = datagram.size() - offset;
    if (remaining < 4U) {
      return malformed(__func__, "trailing partial RTCP header");
    }
    const std::uint8_t first = data[offset];
    if ((first >> 6U) != 2U) {
      return malformed(__func__, "unsupported RTCP version");
    }
    const bool padding = (first & 0x20U) != 0U;
    const std::uint8_t count_or_fmt = first & 0x1FU;
    const std::uint8_t type = data[offset + 1U];
    const std::size_t words = static_cast<std::size_t>(read_u16(data + offset + 2U)) + 1U;
    const std::size_t pkt_bytes = words * 4U;
    if (pkt_bytes > remaining) {
      return malformed(__func__, "RTCP length exceeds datagram");
    }
    if (padding && offset + pkt_bytes != datagram.size()) {
      return malformed(__func__, "RTCP padding only allowed on last subpacket");
    }
    std::size_t body_end = offset + pkt_bytes;
    if (padding) {
      const std::size_t pad = data[body_end - 1U];
      if (pad == 0U || pad > body_end - (offset + 4U)) {
        return malformed(__func__, "invalid RTCP padding length");
      }
      body_end -= pad;
    }
    if (((body_end - offset) % 4U) != 0U || body_end < offset + 4U) {
      return malformed(__func__, "RTCP body is not 32-bit aligned");
    }
    const std::size_t body_len = body_end - (offset + 4U);
    const std::uint8_t* body = data + offset + 4U;

    RtcpPacket packet;
    packet.packet_type = type;

    switch (type) {
      case kRtcpTypeSr: {
        if (body_len < 24U || ((body_len - 24U) % 24U) != 0U ||
            ((body_len - 24U) / 24U) != count_or_fmt) {
          return malformed(__func__, "malformed SR length or report count");
        }
        packet.ssrc = read_u32(body);
        packet.ntp_timestamp = read_u64(body + 4U);
        packet.rtp_timestamp = read_u32(body + 12U);
        packet.packet_count = read_u32(body + 16U);
        packet.octet_count = read_u32(body + 20U);
        for (std::size_t i = 0U; i < count_or_fmt; ++i) {
          packet.report_blocks.push_back(
              read_report_block(body + 24U + i * 24U));
        }
        break;
      }
      case kRtcpTypeRr: {
        if (body_len < 4U || ((body_len - 4U) % 24U) != 0U ||
            ((body_len - 4U) / 24U) != count_or_fmt) {
          return malformed(__func__, "malformed RR length or report count");
        }
        packet.ssrc = read_u32(body);
        for (std::size_t i = 0U; i < count_or_fmt; ++i) {
          packet.report_blocks.push_back(
              read_report_block(body + 4U + i * 24U));
        }
        break;
      }
      case kRtcpTypeSdes: {
        if (count_or_fmt == 0U) {
          return malformed(__func__, "SDES without chunks");
        }
        std::size_t pos = offset + 4U;
        for (std::size_t c = 0U; c < count_or_fmt; ++c) {
          if (pos + 4U > body_end) {
            return malformed(__func__, "truncated SDES chunk SSRC");
          }
          RtcpSdesChunk chunk;
          chunk.ssrc = read_u32(data + pos);
          pos += 4U;
          bool terminated = false;
          while (pos < body_end) {
            const std::uint8_t item_type = data[pos];
            if (item_type == kRtcpSdesEnd) {
              ++pos;
              terminated = true;
              break;
            }
            if (pos + 2U > body_end) {
              return malformed(__func__, "truncated SDES item header");
            }
            const std::size_t item_len = data[pos + 1U];
            pos += 2U;
            if (item_len > body_end - pos) {
              return malformed(__func__, "SDES item length overruns chunk");
            }
            chunk.items.push_back(RtcpSdesItem{
                item_type, std::string(datagram.data() + pos, item_len)});
            pos += item_len;
          }
          if (!terminated) {
            return malformed(__func__, "SDES chunk missing END item");
          }
          const std::size_t aligned = (pos - offset + 3U) & ~std::size_t{3U};
          if (offset + aligned > body_end) {
            return malformed(__func__, "SDES padding overruns subpacket");
          }
          pos = offset + aligned;
          packet.sdes_chunks.push_back(std::move(chunk));
        }
        if (pos != body_end) {
          return malformed(__func__, "trailing bytes after SDES chunks");
        }
        break;
      }
      case kRtcpTypeBye: {
        if (count_or_fmt == 0U || body_len < 4U * count_or_fmt) {
          return malformed(__func__, "malformed BYE source list");
        }
        for (std::size_t i = 0U; i < count_or_fmt; ++i) {
          packet.bye_sources.push_back(read_u32(body + i * 4U));
        }
        std::size_t pos = offset + 4U + 4U * count_or_fmt;
        if (pos < body_end) {
          const std::size_t reason_len = data[pos++];
          if (reason_len > body_end - pos) {
            return malformed(__func__, "BYE reason overruns subpacket");
          }
          packet.bye_reason.assign(datagram.data() + pos, reason_len);
          pos += reason_len;
          const std::size_t aligned = (pos - offset + 3U) & ~std::size_t{3U};
          if (offset + aligned != body_end) {
            return malformed(__func__, "malformed BYE reason padding");
          }
        }
        break;
      }
      case kRtcpTypeRtpfb:
      case kRtcpTypePsfb: {
        if (body_len < 8U) {
          return malformed(__func__, "feedback packet is too short");
        }
        packet.subtype_or_fmt = count_or_fmt;
        packet.ssrc = read_u32(body);
        packet.media_ssrc = read_u32(body + 4U);
        packet.fci.assign(datagram.data() + offset + 12U, body_len - 8U);
        break;
      }
      default:
        packet.subtype_or_fmt = count_or_fmt;
        packet.raw_body.assign(datagram.data() + offset + 4U, body_len);
        break;
    }
    result.push_back(std::move(packet));
    offset += pkt_bytes;
  }
  return result;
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
