#include "platform/rtp_codec.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace apparch::platform {

namespace {

using foundation::Error;
using foundation::ErrorCode;
using foundation::Result;

Error invalid_error(const char* function, std::string_view text) {
  return Error(ErrorCode::kInvalidArgument,
               std::string(function) + ": " + std::string(text));
}

Error malformed_error(const char* function, std::string_view text) {
  return Error(ErrorCode::kFormat,
               std::string(function) + ": " + std::string(text));
}

std::uint16_t read_u16(const char* data) {
  const auto* u = reinterpret_cast<const std::uint8_t*>(data);
  return static_cast<std::uint16_t>(
      (static_cast<std::uint16_t>(u[0]) << 8U) | u[1]);
}

std::uint32_t read_u32(const char* data) {
  const auto* u = reinterpret_cast<const std::uint8_t*>(data);
  return (static_cast<std::uint32_t>(u[0]) << 24U) |
         (static_cast<std::uint32_t>(u[1]) << 16U) |
         (static_cast<std::uint32_t>(u[2]) << 8U) | u[3];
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

bool valid_single_nal(std::string_view nal) {
  if (nal.empty()) return false;
  const auto header = static_cast<std::uint8_t>(nal[0]);
  if ((header & 0x80U) != 0U) return false;
  const std::uint8_t type = header & 0x1FU;
  return type >= 1U && type <= kH264NalTypeSingleMax;
}

bool is_two_byte_profile(std::uint16_t profile) {
  return (profile & 0xFFF0U) == kRtpTwoByteExtensionProfile;
}

}  // namespace

Result<std::vector<RtpExtensionItem>> rtp_parse_extensions(
    const RtpPacket& packet) {
  std::vector<RtpExtensionItem> items;
  if (packet.extension.empty()) return items;
  const std::string& body = packet.extension;
  const std::uint16_t profile = packet.extension_profile;

  if (profile == kRtpOneByteExtensionProfile) {
    std::size_t pos = 0U;
    while (pos < body.size()) {
      const auto byte = static_cast<std::uint8_t>(body[pos]);
      if (byte == 0U) {
        ++pos;  // padding octet
        continue;
      }
      const std::uint8_t id = static_cast<std::uint8_t>(byte >> 4U);
      const std::size_t len = static_cast<std::size_t>(byte & 0x0FU);
      if (id == 15U) {
        // Reserved id terminates the extension block; trailing bytes are pad.
        for (std::size_t i = pos + 1U; i < body.size(); ++i) {
          if (body[i] != '\0') {
            return malformed_error(__func__,
                                   "non-zero padding after one-byte extension");
          }
        }
        return items;
      }
      if (pos + 1U + len > body.size()) {
        return malformed_error(__func__,
                               "one-byte extension item exceeds block");
      }
      items.push_back(
          RtpExtensionItem{id, body.substr(pos + 1U, len)});
      pos += 1U + len;
    }
    return items;
  }

  if (is_two_byte_profile(profile)) {
    std::size_t pos = 0U;
    while (pos < body.size()) {
      if (body.size() - pos == 1U) {
        if (body[pos] != '\0') {
          return malformed_error(__func__, "truncated two-byte extension item");
        }
        break;
      }
      const auto id = static_cast<std::uint8_t>(body[pos]);
      const auto len = static_cast<std::size_t>(
          static_cast<std::uint8_t>(body[pos + 1U]));
      if (id == 0U && len == 0U) {
        for (std::size_t i = pos + 2U; i < body.size(); ++i) {
          if (body[i] != '\0') {
            return malformed_error(__func__,
                                   "non-zero padding after two-byte extension");
          }
        }
        break;
      }
      if (id == 0U) {
        return malformed_error(__func__, "two-byte extension id 0 is reserved");
      }
      pos += 2U;
      if (len > body.size() - pos) {
        return malformed_error(__func__,
                               "two-byte extension item exceeds block");
      }
      items.push_back(RtpExtensionItem{id, body.substr(pos, len)});
      pos += len;
    }
    return items;
  }

  return malformed_error(__func__, "unsupported RTP extension profile");
}

Result<void> rtp_write_extensions(
    RtpPacket& packet, const std::vector<RtpExtensionItem>& items) {
  const std::uint16_t old_profile = packet.extension_profile;
  if (old_profile != 0U && old_profile != kRtpOneByteExtensionProfile &&
      !is_two_byte_profile(old_profile)) {
    return invalid_error(__func__, "unsupported RTP extension profile");
  }

  bool can_one_byte = old_profile == 0U ||
                      old_profile == kRtpOneByteExtensionProfile;
  std::vector<bool> seen(256U, false);
  for (const RtpExtensionItem& item : items) {
    if (item.id == 0U || item.id > kRtpExtensionIdTwoByteMax) {
      return invalid_error(__func__, "extension id must be in 1..255");
    }
    if (seen[item.id]) {
      return invalid_error(__func__, "duplicate extension id");
    }
    seen[item.id] = true;
    if (item.id > kRtpExtensionIdOneByteMax || item.value.size() > 15U) {
      can_one_byte = false;
    }
    if (item.value.size() > 255U) {
      return invalid_error(__func__, "extension value exceeds 255 bytes");
    }
  }

  if (items.empty()) {
    packet.has_extension = false;
    packet.extension_profile = 0U;
    packet.extension.clear();
    return {};
  }

  std::string body;
  const std::uint16_t profile = can_one_byte
                                    ? kRtpOneByteExtensionProfile
                                    : kRtpTwoByteExtensionProfile;
  for (const RtpExtensionItem& item : items) {
    if (can_one_byte) {
      body.push_back(static_cast<char>(
          (static_cast<std::uint8_t>(item.id) << 4U) | item.value.size()));
    } else {
      body.push_back(static_cast<char>(item.id));
      body.push_back(static_cast<char>(item.value.size()));
    }
    body.append(item.value);
  }
  packet.extension = std::move(body);
  packet.extension_profile = profile;
  packet.has_extension = true;
  return {};
}

std::uint32_t opus_frame_duration_x2_ms(std::uint8_t config) noexcept {
  if (config >= 32U) return 0U;
  static constexpr std::uint32_t kSilkOrHybrid[4] = {20U, 40U, 80U, 120U};
  static constexpr std::uint32_t kCelt[4] = {5U, 10U, 20U, 40U};
  return config < 20U ? kSilkOrHybrid[config % 4U] : kCelt[config % 4U];
}

Result<std::string> opus_rtp_pack(
    const std::vector<std::string>& frames, std::uint8_t config, bool stereo) {
  if (config >= 32U) {
    return invalid_error(__func__, "Opus TOC config must be in 0..31");
  }
  if (frames.empty() || frames.size() > kOpusMaxFramesPerPacket) {
    return invalid_error(__func__, "Opus frame count must be 1..48");
  }
  for (const std::string& frame : frames) {
    if (frame.empty()) {
      return invalid_error(__func__, "Opus frames must not be empty");
    }
  }

  const std::uint8_t toc_base = static_cast<std::uint8_t>(
      (config << 3U) | (stereo ? 0x04U : 0U));
  const std::size_t count = frames.size();
  std::string best;
  auto consider = [&](std::uint8_t code, const std::string& tail) {
    std::string candidate;
    candidate.reserve(1U + tail.size());
    candidate.push_back(static_cast<char>(toc_base | code));
    candidate.append(tail);
    if (best.empty() || candidate.size() < best.size()) {
      best = std::move(candidate);
    }
  };

  if (count == 1U) {
    consider(0U, frames[0]);
    return best;
  }
  bool all_equal = true;
  for (std::size_t i = 1U; i < count; ++i) {
    if (frames[i].size() != frames[0].size()) {
      all_equal = false;
      break;
    }
  }
  if (count == 2U) {
    if (all_equal) {
      consider(1U, frames[0] + frames[1]);
    }
    if (frames[0].size() <= 255U) {
      std::string tail;
      tail.push_back(static_cast<char>(frames[0].size()));
      tail.append(frames[0]);
      tail.append(frames[1]);
      consider(2U, tail);
    }
  } else {
    bool lengths_fit = true;
    for (std::size_t i = 0U; i + 1U < count; ++i) {
      if (frames[i].size() > 255U) {
        lengths_fit = false;
        break;
      }
    }
    if (lengths_fit) {
      std::string tail;
      tail.push_back(static_cast<char>(count));
      for (std::size_t i = 0U; i + 1U < count; ++i) {
        tail.push_back(static_cast<char>(frames[i].size()));
      }
      for (const std::string& frame : frames) tail.append(frame);
      consider(3U, tail);
    }
  }
  return best;
}

Result<OpusRtpPayload> opus_rtp_unpack(std::string_view payload) {
  if (payload.empty()) {
    return malformed_error(__func__, "empty Opus RTP payload");
  }
  const auto toc = static_cast<std::uint8_t>(payload[0]);
  const std::uint8_t config = static_cast<std::uint8_t>(toc >> 3U);
  const std::uint8_t code = static_cast<std::uint8_t>(toc & 0x03U);
  if (opus_frame_duration_x2_ms(config) == 0U) {
    return malformed_error(__func__, "invalid Opus TOC config");
  }
  if (code > 3U) {
    return malformed_error(__func__, "invalid Opus TOC code");
  }

  OpusRtpPayload result;
  result.config = config;
  result.stereo = (toc & 0x04U) != 0U;
  result.code = code;
  std::string_view body = payload.substr(1U);

  auto take_frame = [&](std::size_t length) -> Result<std::string> {
    if (length == 0U || length > body.size()) {
      return malformed_error(__func__, "Opus frame length overruns payload");
    }
    std::string frame(body.data(), length);
    body.remove_prefix(length);
    return frame;
  };

  switch (code) {
    case 0U: {
      auto frame = take_frame(body.size());
      if (!frame) return frame.error();
      result.frames.push_back(std::move(frame).take());
      break;
    }
    case 1U: {
      if ((body.size() % 2U) != 0U) {
        return malformed_error(__func__, "Opus code 1 requires equal frames");
      }
      auto first = take_frame(body.size() / 2U);
      if (!first) return first.error();
      auto second = take_frame(body.size());
      if (!second) return second.error();
      result.frames.push_back(std::move(first).take());
      result.frames.push_back(std::move(second).take());
      break;
    }
    case 2U: {
      if (body.size() < 2U) {
        return malformed_error(__func__, "truncated Opus code 2 header");
      }
      const std::size_t first_len = static_cast<std::uint8_t>(body[0]);
      body.remove_prefix(1U);
      auto first = take_frame(first_len);
      if (!first) return first.error();
      auto second = take_frame(body.size());
      if (!second) return second.error();
      result.frames.push_back(std::move(first).take());
      result.frames.push_back(std::move(second).take());
      break;
    }
    case 3U: {
      const std::size_t count = static_cast<std::uint8_t>(body[0]);
      if (count < 2U || count > kOpusMaxFramesPerPacket ||
          body.size() <= count) {
        return malformed_error(__func__, "invalid Opus code 3 frame count");
      }
      body.remove_prefix(1U);
      std::vector<std::size_t> lengths;
      lengths.reserve(count);
      std::size_t known = 0U;
      for (std::size_t i = 0U; i + 1U < count; ++i) {
        lengths.push_back(static_cast<std::uint8_t>(body[i]));
        known += static_cast<std::uint8_t>(body[i]);
      }
      body.remove_prefix(count - 1U);
      if (known >= body.size()) {
        return malformed_error(__func__, "Opus code 3 frame lengths overrun");
      }
      lengths.push_back(body.size() - known);
      for (std::size_t length : lengths) {
        auto frame = take_frame(length);
        if (!frame) return frame.error();
        result.frames.push_back(std::move(frame).take());
      }
      break;
    }
    default:
      break;
  }
  if (!body.empty()) {
    return malformed_error(__func__, "trailing bytes after Opus frames");
  }
  result.duration_x2_ms = static_cast<std::uint32_t>(result.frames.size()) *
                          opus_frame_duration_x2_ms(config);
  return result;
}

Result<std::vector<std::string>> h264_packetize_frame(
    const std::vector<std::string>& nals, std::size_t max_payload_bytes) {
  if (nals.empty()) {
    return invalid_error(__func__, "empty H.264 access unit");
  }
  if (max_payload_bytes < 3U) {
    return invalid_error(__func__, "max_payload_bytes must be at least 3");
  }
  for (const std::string& nal : nals) {
    if (!valid_single_nal(nal)) {
      return invalid_error(__func__, "invalid H.264 NAL unit");
    }
  }

  std::vector<std::string> out;
  std::vector<std::string> agg_nals;
  std::size_t agg_bytes = 1U;  // STAP-A header octet
  auto can_add = [&](const std::string& nal) {
    return agg_bytes + 2U + nal.size() <= max_payload_bytes;
  };
  auto flush = [&]() {
    if (agg_nals.empty()) return;
    if (agg_nals.size() == 1U) {
      out.push_back(agg_nals.front());
    } else {
      std::string stap;
      stap.reserve(agg_bytes);
      stap.push_back(static_cast<char>(kH264NalTypeStapA));
      for (const std::string& nal : agg_nals) {
        append_u16(&stap, static_cast<std::uint16_t>(nal.size()));
        stap.append(nal);
      }
      out.push_back(std::move(stap));
    }
    agg_nals.clear();
    agg_bytes = 1U;
  };

  for (const std::string& nal : nals) {
    if (nal.size() <= max_payload_bytes) {
      if (!can_add(nal)) flush();
      if (can_add(nal)) {
        agg_nals.push_back(nal);
        agg_bytes += 2U + nal.size();
      } else {
        out.push_back(nal);
      }
      continue;
    }
    flush();
    const auto nal_header = static_cast<std::uint8_t>(nal[0]);
    const auto indicator = static_cast<std::uint8_t>(
        (nal_header & 0xE0U) | kH264NalTypeFuA);
    const std::uint8_t type = static_cast<std::uint8_t>(nal_header & 0x1FU);
    const std::size_t data_size = nal.size() - 1U;
    const std::size_t chunk_max = max_payload_bytes - 2U;
    for (std::size_t offset = 0U; offset < data_size; offset += chunk_max) {
      const std::size_t chunk = std::min(chunk_max, data_size - offset);
      const bool start = offset == 0U;
      const bool end = offset + chunk == data_size;
      std::string fragment;
      fragment.reserve(2U + chunk);
      const auto fu_header = static_cast<std::uint8_t>(
          (start ? 0x80U : 0U) | (end ? 0x40U : 0U) | type);
      fragment.push_back(static_cast<char>(indicator));
      fragment.push_back(static_cast<char>(fu_header));
      fragment.append(nal.data() + 1U + offset, chunk);
      out.push_back(std::move(fragment));
    }
  }
  flush();
  return out;
}

H264Depacketizer::H264Depacketizer(std::size_t max_nals_per_frame)
    : max_nals_per_frame_(std::max<std::size_t>(1U, max_nals_per_frame)) {}

Result<std::optional<H264AccessUnit>> H264Depacketizer::push(
    const RtpPacket& packet) {
  const std::string& payload = packet.payload;
  if (payload.empty()) {
    return malformed_error(__func__, "empty H.264 RTP payload");
  }
  const auto header = static_cast<std::uint8_t>(payload[0]);
  if ((header & 0x80U) != 0U) {
    return malformed_error(__func__, "H.264 forbidden_zero_bit is set");
  }
  const std::uint8_t type = static_cast<std::uint8_t>(header & 0x1FU);

  auto drop_fragment = [&]() {
    if (fragment_.active) {
      fragment_ = FragmentState{};
      ++dropped_incomplete_;
    }
  };
  auto flush_unit = [&]() -> std::optional<H264AccessUnit> {
    if (!unit_.active) return std::nullopt;
    std::optional<H264AccessUnit> out(
        H264AccessUnit{unit_.timestamp, std::move(unit_.nals)});
    unit_ = AccessUnitState{};
    return out;
  };
  auto begin_unit = [&](std::uint32_t timestamp) {
    if (!unit_.active || unit_.timestamp != timestamp) {
      drop_fragment();
      (void)flush_unit();
      unit_.active = true;
      unit_.timestamp = timestamp;
    }
  };
  auto add_nal = [&](std::string nal) -> Result<void> {
    if (unit_.nals.size() >= max_nals_per_frame_) {
      return malformed_error(__func__, "too many NALs in one access unit");
    }
    unit_.nals.push_back(std::move(nal));
    return {};
  };

  if (type >= 1U && type <= kH264NalTypeSingleMax) {
    begin_unit(packet.timestamp);
    auto added = add_nal(payload);
    if (!added) return added.error();
    return packet.marker ? flush_unit()
                         : std::optional<H264AccessUnit>(std::nullopt);
  }

  if (type == kH264NalTypeStapA) {
    std::vector<std::string> nals;
    std::size_t pos = 1U;
    while (pos < payload.size()) {
      if (pos + 2U > payload.size()) {
        return malformed_error(__func__, "truncated STAP-A NAL length");
      }
      const std::size_t length = read_u16(payload.data() + pos);
      pos += 2U;
      if (length == 0U || length > payload.size() - pos) {
        return malformed_error(__func__, "STAP-A NAL length overruns payload");
      }
      if (!valid_single_nal(std::string_view(payload.data() + pos, length))) {
        return malformed_error(__func__, "invalid NAL inside STAP-A");
      }
      nals.emplace_back(payload.data() + pos, length);
      pos += length;
    }
    if (nals.empty()) {
      return malformed_error(__func__, "STAP-A without NAL units");
    }
    begin_unit(packet.timestamp);
    for (std::string& nal : nals) {
      auto added = add_nal(std::move(nal));
      if (!added) return added.error();
    }
    return packet.marker ? flush_unit()
                         : std::optional<H264AccessUnit>(std::nullopt);
  }

  if (type == kH264NalTypeFuA) {
    if (payload.size() < 3U) {
      return malformed_error(__func__, "truncated FU-A payload");
    }
    const auto fu_header = static_cast<std::uint8_t>(payload[1]);
    const bool start = (fu_header & 0x80U) != 0U;
    const bool end = (fu_header & 0x40U) != 0U;
    const std::uint8_t fu_type = static_cast<std::uint8_t>(fu_header & 0x1FU);
    const std::uint8_t nri = static_cast<std::uint8_t>(header & 0x60U);
    if (fu_type < 1U || fu_type > kH264NalTypeSingleMax) {
      return malformed_error(__func__, "invalid FU-A NAL type");
    }
    if (start && end) {
      drop_fragment();
      ++dropped_malformed_;
      return malformed_error(__func__, "FU-A with both start and end bits set");
    }
    if (start) {
      begin_unit(packet.timestamp);
      drop_fragment();
      fragment_.active = true;
      fragment_.timestamp = packet.timestamp;
      fragment_.last_sequence = packet.sequence;
      fragment_.type = fu_type;
      fragment_.nri = nri;
      fragment_.nal.clear();
      fragment_.nal.push_back(static_cast<char>((header & 0xE0U) | fu_type));
      fragment_.nal.append(payload.data() + 2U, payload.size() - 2U);
      return std::optional<H264AccessUnit>(std::nullopt);
    }
    if (!fragment_.active ||
        fragment_.timestamp != packet.timestamp ||
        static_cast<std::uint16_t>(fragment_.last_sequence + 1U) !=
            packet.sequence ||
        fragment_.type != fu_type || fragment_.nri != nri) {
      drop_fragment();
      ++dropped_malformed_;
      return std::optional<H264AccessUnit>(std::nullopt);
    }
    fragment_.last_sequence = packet.sequence;
    fragment_.nal.append(payload.data() + 2U, payload.size() - 2U);
    if (end) {
      std::string nal = std::move(fragment_.nal);
      fragment_ = FragmentState{};
      auto added = add_nal(std::move(nal));
      if (!added) return added.error();
      return packet.marker ? flush_unit()
                           : std::optional<H264AccessUnit>(std::nullopt);
    }
    return std::optional<H264AccessUnit>(std::nullopt);
  }

  if (type == kH264NalTypeFuB) {
    return malformed_error(__func__, "interleaved FU-B is not supported");
  }
  return malformed_error(__func__, "unsupported H.264 RTP payload type");
}

std::uint64_t H264Depacketizer::dropped_incomplete() const noexcept {
  return dropped_incomplete_;
}

std::uint64_t H264Depacketizer::dropped_malformed() const noexcept {
  return dropped_malformed_;
}

Result<std::string> rtcp_build_nack_fci(
    const std::vector<std::uint16_t>& sequence_numbers) {
  if (sequence_numbers.empty()) {
    return invalid_error(__func__, "NACK requires at least one sequence number");
  }
  const std::uint16_t ref = sequence_numbers.front();
  std::vector<std::uint32_t> ordered;
  ordered.reserve(sequence_numbers.size());
  for (std::uint16_t seq : sequence_numbers) {
    ordered.push_back(static_cast<std::uint16_t>(seq - ref));
  }
  std::sort(ordered.begin(), ordered.end());
  ordered.erase(std::unique(ordered.begin(), ordered.end()), ordered.end());

  std::vector<RtcpNackPair> pairs;
  for (std::uint32_t delta : ordered) {
    bool merged = false;
    if (!pairs.empty()) {
      const std::uint32_t pid_delta =
          static_cast<std::uint16_t>(pairs.back().pid - ref);
      const std::uint32_t offset = delta - pid_delta;
      if (offset >= 1U && offset <= 16U &&
          (pairs.back().blp & static_cast<std::uint16_t>(1U << (offset - 1U))) ==
              0U) {
        pairs.back().blp = static_cast<std::uint16_t>(
            pairs.back().blp | (1U << (offset - 1U)));
        merged = true;
      }
    }
    if (!merged) {
      pairs.push_back(RtcpNackPair{
          static_cast<std::uint16_t>(ref + delta), 0U});
    }
  }

  std::string fci;
  fci.reserve(pairs.size() * 4U);
  for (const RtcpNackPair& pair : pairs) {
    append_u16(&fci, pair.pid);
    append_u16(&fci, pair.blp);
  }
  return fci;
}

Result<std::vector<RtcpNackPair>> rtcp_parse_nack_fci(std::string_view fci) {
  if ((fci.size() % 4U) != 0U) {
    return malformed_error(__func__, "NACK FCI is not 32-bit aligned");
  }
  std::vector<RtcpNackPair> pairs;
  pairs.reserve(fci.size() / 4U);
  for (std::size_t offset = 0U; offset < fci.size(); offset += 4U) {
    pairs.push_back(RtcpNackPair{read_u16(fci.data() + offset),
                                 read_u16(fci.data() + offset + 2U)});
  }
  return pairs;
}

std::vector<std::uint16_t> rtcp_nack_pair_sequences(const RtcpNackPair& pair) {
  std::vector<std::uint16_t> sequences;
  sequences.push_back(pair.pid);
  for (std::uint16_t bit = 0U; bit < 16U; ++bit) {
    if ((pair.blp & static_cast<std::uint16_t>(1U << bit)) != 0U) {
      sequences.push_back(static_cast<std::uint16_t>(pair.pid + 1U + bit));
    }
  }
  return sequences;
}

Result<std::string> rtcp_build_fir_fci(
    const std::vector<RtcpFirEntry>& entries) {
  if (entries.empty()) {
    return invalid_error(__func__, "FIR requires at least one entry");
  }
  std::string fci;
  fci.reserve(entries.size() * 8U);
  for (const RtcpFirEntry& entry : entries) {
    append_u32(&fci, entry.ssrc);
    fci.push_back(static_cast<char>(entry.sequence_number));
    fci.push_back('\0');
    fci.push_back('\0');
    fci.push_back('\0');
  }
  return fci;
}

Result<std::vector<RtcpFirEntry>> rtcp_parse_fir_fci(std::string_view fci) {
  if (fci.empty() || (fci.size() % 8U) != 0U) {
    return malformed_error(__func__, "malformed FIR FCI length");
  }
  std::vector<RtcpFirEntry> entries;
  entries.reserve(fci.size() / 8U);
  for (std::size_t offset = 0U; offset < fci.size(); offset += 8U) {
    entries.push_back(RtcpFirEntry{
        read_u32(fci.data() + offset),
        static_cast<std::uint8_t>(fci[offset + 4U])});
  }
  return entries;
}

}  // namespace apparch::platform
