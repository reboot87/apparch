#include "platform/quic.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstring>
#include <deque>
#include <limits>
#include <random>
#include <utility>

#include "foundation/text/checksum.hpp"

namespace apparch::platform {

using foundation::Error;
using foundation::ErrorCode;
using foundation::Result;

namespace {

// RFC 9438 section 4: CUBIC scaling constant C.
constexpr double kCubicC = 0.4;

std::string random_cid_bytes(std::size_t count) {
  std::random_device rd;
  std::mt19937 gen(rd());
  std::uniform_int_distribution<int> dist(0, 255);
  std::string out;
  out.reserve(count);
  for (std::size_t i = 0; i < count; ++i) {
    out.push_back(static_cast<char>(dist(gen)));
  }
  return out;
}

std::int64_t steady_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

void append_varint(std::string& out, std::uint64_t value) {
  std::size_t length = 1U;
  if (value >= (1ULL << 62)) {
    // Caller validates via quic_encode_varint; emit a capped value here.
    value = (1ULL << 62) - 1U;
    length = 8U;
  } else if (value >= (1ULL << 30)) {
    length = 8U;
  } else if (value >= (1ULL << 14)) {
    length = 4U;
  } else if (value >= (1ULL << 6)) {
    length = 2U;
  }
  const std::uint64_t prefix = static_cast<std::uint64_t>(length == 1U ? 0U
                               : length == 2U ? 1U
                               : length == 4U ? 2U
                                              : 3U)
                               << (8U * length - 2U);
  const std::uint64_t encoded = prefix | value;
  for (std::size_t i = 0U; i < length; ++i) {
    const int shift = static_cast<int>((length - 1U - i) * 8U);
    out.push_back(static_cast<char>((encoded >> shift) & 0xFFU));
  }
}

std::uint64_t read_be(std::string_view data, std::size_t length) {
  std::uint64_t value = 0U;
  for (std::size_t i = 0U; i < length; ++i) {
    value = (value << 8) |
            static_cast<unsigned char>(data[i]);
  }
  return value;
}

void append_be(std::string& out, std::uint64_t value, std::size_t length) {
  for (std::size_t i = 0U; i < length; ++i) {
    const int shift = static_cast<int>((length - 1U - i) * 8U);
    out.push_back(static_cast<char>((value >> shift) & 0xFFU));
  }
}

Result<std::pair<std::uint64_t, std::size_t>> read_varint(
    std::string_view data, std::size_t offset) {
  if (offset >= data.size()) {
    return Error(ErrorCode::kFormat, "QUIC: truncated varint");
  }
  const auto first = static_cast<unsigned char>(data[offset]);
  const std::size_t length = std::size_t{1} << (first >> 6);
  if (length > data.size() - offset) {
    return Error(ErrorCode::kFormat, "QUIC: varint exceeds buffer");
  }
  const std::uint64_t value =
      read_be(data.substr(offset, length), length) & ((1ULL << (8U * length - 2U)) - 1U);
  return std::make_pair(value, length);
}

std::vector<QuicAckRange> single_ack_range(std::uint64_t largest,
                                           std::uint64_t smallest) {
  std::vector<QuicAckRange> ranges;
  if (largest >= smallest) {
    ranges.push_back({largest, 0U, largest - smallest});
  }
  return ranges;
}

}  // namespace

Result<std::string> quic_encode_varint(std::uint64_t value) {
  if (value >= (1ULL << 62)) {
    return Error(ErrorCode::kInvalidArgument, "QUIC: varint out of range");
  }
  std::string out;
  append_varint(out, value);
  return out;
}

Result<std::pair<std::uint64_t, std::size_t>> quic_decode_varint(
    std::string_view data) {
  return read_varint(data, 0U);
}

Result<std::string> quic_encode_frame(const QuicFrame& frame) {
  std::string out;
  const auto type = frame.type;
  if (type == static_cast<std::uint64_t>(QuicFrameType::kPadding)) {
    out.push_back('\0');
    return out;
  }
  if (type == static_cast<std::uint64_t>(QuicFrameType::kPing) ||
      type == static_cast<std::uint64_t>(QuicFrameType::kHandshakeDone)) {
    append_varint(out, type);
    return out;
  }
  if ((type & ~0x07ULL) == static_cast<std::uint64_t>(QuicFrameType::kStream)) {
    append_varint(out, type);
    append_varint(out, frame.stream_id);
    if ((type & kQuicStreamBitOff) != 0U) append_varint(out, frame.offset);
    if ((type & kQuicStreamBitLen) != 0U) {
      append_varint(out, static_cast<std::uint64_t>(frame.data.size()));
    }
    out.append(frame.data);
    return out;
  }
  if (type == static_cast<std::uint64_t>(QuicFrameType::kAck) ||
      type == static_cast<std::uint64_t>(QuicFrameType::kAckEcn) ||
      type == static_cast<std::uint64_t>(QuicFrameType::kPathAck) ||
      type == static_cast<std::uint64_t>(QuicFrameType::kPathAckEcn)) {
    const bool path_ack =
        type == static_cast<std::uint64_t>(QuicFrameType::kPathAck) ||
        type == static_cast<std::uint64_t>(QuicFrameType::kPathAckEcn);
    const bool ecn = type == static_cast<std::uint64_t>(QuicFrameType::kAckEcn) ||
                     type == static_cast<std::uint64_t>(QuicFrameType::kPathAckEcn);
    append_varint(out, type);
    if (path_ack) append_varint(out, frame.path_id);
    append_varint(out, frame.largest_ack);
    append_varint(out, frame.ack_delay);
    const auto& ranges = frame.ack_ranges.empty()
                             ? single_ack_range(frame.largest_ack,
                                                frame.largest_ack)
                             : frame.ack_ranges;
    append_varint(out, static_cast<std::uint64_t>(ranges.size()));
    if (!ranges.empty()) {
      append_varint(out, ranges.front().ack_range_length);
      for (std::size_t i = 1U; i < ranges.size(); ++i) {
        append_varint(out, ranges[i].gap);
        append_varint(out, ranges[i].ack_range_length);
      }
    }
    if (ecn) {
      append_varint(out, frame.ecn_ect0);
      append_varint(out, frame.ecn_ect1);
      append_varint(out, frame.ecn_ce);
    }
    return out;
  }
  if (type == static_cast<std::uint64_t>(QuicFrameType::kPathAbandon)) {
    append_varint(out, type);
    append_varint(out, frame.path_id);
    append_varint(out, frame.error_code);
    return out;
  }
  if (type == static_cast<std::uint64_t>(QuicFrameType::kPathStatus)) {
    if (frame.path_status > 1U) {
      return Error(ErrorCode::kInvalidArgument,
                   "QUIC: PATH_STATUS status must be 0 or 1");
    }
    append_varint(out, type);
    append_varint(out, frame.path_id);
    append_varint(out, frame.path_status);
    return out;
  }
  if (type == static_cast<std::uint64_t>(QuicFrameType::kMaxPathId)) {
    append_varint(out, type);
    append_varint(out, frame.value);
    return out;
  }
  if (type == static_cast<std::uint64_t>(QuicFrameType::kPathNewConnectionId)) {
    if (frame.data.empty() || frame.data.size() > 20U ||
        frame.reset_token.size() != 16U ||
        frame.retire_prior_to > frame.sequence_number) {
      return Error(ErrorCode::kInvalidArgument,
                   "QUIC: invalid PATH_NEW_CONNECTION_ID fields");
    }
    append_varint(out, type);
    append_varint(out, frame.path_id);
    append_varint(out, frame.sequence_number);
    append_varint(out, frame.retire_prior_to);
    out.push_back(static_cast<char>(frame.data.size()));
    out.append(frame.data);
    out.append(frame.reset_token);
    return out;
  }
  if (type == static_cast<std::uint64_t>(QuicFrameType::kPathRetireConnectionId)) {
    append_varint(out, type);
    append_varint(out, frame.path_id);
    append_varint(out, frame.sequence_number);
    return out;
  }
  if (type == static_cast<std::uint64_t>(QuicFrameType::kCrypto)) {
    append_varint(out, type);
    append_varint(out, frame.offset);
    append_varint(out, static_cast<std::uint64_t>(frame.data.size()));
    out.append(frame.data);
    return out;
  }
  if (type == static_cast<std::uint64_t>(QuicFrameType::kMaxData) ||
      type == static_cast<std::uint64_t>(QuicFrameType::kDataBlocked)) {
    append_varint(out, type);
    append_varint(out, frame.value);
    return out;
  }
  if (type == static_cast<std::uint64_t>(QuicFrameType::kMaxStreamData) ||
      type == static_cast<std::uint64_t>(QuicFrameType::kStreamDataBlocked) ||
      type == static_cast<std::uint64_t>(QuicFrameType::kStopSending) ||
      type == static_cast<std::uint64_t>(QuicFrameType::kResetStream)) {
    append_varint(out, type);
    append_varint(out, frame.stream_id);
    append_varint(out, frame.value);
    if (type == static_cast<std::uint64_t>(QuicFrameType::kResetStream)) {
      append_varint(out, frame.offset);  // final size
    }
    return out;
  }
  if (type == static_cast<std::uint64_t>(QuicFrameType::kMaxStreams) ||
      type == static_cast<std::uint64_t>(QuicFrameType::kMaxStreams) + 1U ||
      type == static_cast<std::uint64_t>(QuicFrameType::kStreamsBlocked) ||
      type == static_cast<std::uint64_t>(QuicFrameType::kStreamsBlocked) + 1U) {
    append_varint(out, type);
    append_varint(out, frame.value);
    return out;
  }
  if (type == static_cast<std::uint64_t>(QuicFrameType::kConnectionClose) ||
      type == static_cast<std::uint64_t>(QuicFrameType::kConnectionClose) + 1U) {
    append_varint(out, type);
    append_varint(out, frame.error_code);
    append_varint(out, frame.frame_type_violated);
    append_varint(out, static_cast<std::uint64_t>(frame.data.size()));
    out.append(frame.data);
    return out;
  }
  if (type == static_cast<std::uint64_t>(QuicFrameType::kNewToken)) {
    append_varint(out, type);
    append_varint(out, static_cast<std::uint64_t>(frame.data.size()));
    out.append(frame.data);
    return out;
  }
  if (type == static_cast<std::uint64_t>(QuicFrameType::kPathChallenge) ||
      type == static_cast<std::uint64_t>(QuicFrameType::kPathResponse)) {
    if (frame.data.size() != 8U) {
      return Error(ErrorCode::kInvalidArgument,
                   "QUIC: PATH_CHALLENGE/RESPONSE requires 8 bytes");
    }
    append_varint(out, type);
    out.append(frame.data);
    return out;
  }
  if (type == static_cast<std::uint64_t>(QuicFrameType::kNewConnectionId)) {
    if (frame.data.empty() || frame.data.size() > 20U ||
        frame.reset_token.size() != 16U ||
        frame.retire_prior_to > frame.sequence_number) {
      return Error(ErrorCode::kInvalidArgument,
                   "QUIC: invalid NEW_CONNECTION_ID fields");
    }
    append_varint(out, type);
    append_varint(out, frame.sequence_number);
    append_varint(out, frame.retire_prior_to);
    out.push_back(static_cast<char>(frame.data.size()));
    out.append(frame.data);
    out.append(frame.reset_token);
    return out;
  }
  if (type == static_cast<std::uint64_t>(QuicFrameType::kRetireConnectionId)) {
    append_varint(out, type);
    append_varint(out, frame.sequence_number);
    return out;
  }
  if (type == static_cast<std::uint64_t>(QuicFrameType::kAckFrequency)) {
    constexpr std::uint64_t kMaxVarint = (1ULL << 62) - 1U;
    if (frame.sequence_number > kMaxVarint ||
        frame.ack_eliciting_threshold > kMaxVarint ||
        frame.max_ack_delay_us > kMaxVarint ||
        frame.reordering_threshold > kMaxVarint) {
      return Error(ErrorCode::kInvalidArgument,
                   "QUIC: ACK_FREQUENCY fields exceed varint range");
    }
    append_varint(out, type);
    append_varint(out, frame.sequence_number);
    append_varint(out, frame.ack_eliciting_threshold);
    append_varint(out, frame.max_ack_delay_us);
    append_varint(out, frame.reordering_threshold);
    return out;
  }
  if (type == static_cast<std::uint64_t>(QuicFrameType::kDatagram) ||
      type == static_cast<std::uint64_t>(QuicFrameType::kDatagramNoLength)) {
    append_varint(out, type);
    if (type == static_cast<std::uint64_t>(QuicFrameType::kDatagram)) {
      append_varint(out, static_cast<std::uint64_t>(frame.data.size()));
    }
    out.append(frame.data);
    return out;
  }
  return Error(ErrorCode::kUnsupported, "QUIC: unsupported frame type");
}

Result<std::vector<QuicFrame>> quic_decode_frames(std::string_view payload) {
  std::vector<QuicFrame> frames;
  std::size_t pos = 0U;
  while (pos < payload.size()) {
    if (static_cast<unsigned char>(payload[pos]) == 0U) {
      QuicFrame padding;
      padding.type = static_cast<std::uint64_t>(QuicFrameType::kPadding);
      frames.push_back(std::move(padding));
      ++pos;
      continue;
    }
    auto type = read_varint(payload, pos);
    if (!type) return type.error();
    pos += type.value().second;
    QuicFrame frame;
    frame.type = type.value().first;
    const auto kPing = static_cast<std::uint64_t>(QuicFrameType::kPing);
    const auto kAck = static_cast<std::uint64_t>(QuicFrameType::kAck);
    const auto kAckEcn = static_cast<std::uint64_t>(QuicFrameType::kAckEcn);
    const auto kCrypto = static_cast<std::uint64_t>(QuicFrameType::kCrypto);
    const auto kStream = static_cast<std::uint64_t>(QuicFrameType::kStream);
    const auto kMaxData = static_cast<std::uint64_t>(QuicFrameType::kMaxData);
    const auto kMaxStreamData =
        static_cast<std::uint64_t>(QuicFrameType::kMaxStreamData);
    const auto kResetStream =
        static_cast<std::uint64_t>(QuicFrameType::kResetStream);
    const auto kStopSending =
        static_cast<std::uint64_t>(QuicFrameType::kStopSending);
    const auto kNewToken = static_cast<std::uint64_t>(QuicFrameType::kNewToken);
    const auto kClose =
        static_cast<std::uint64_t>(QuicFrameType::kConnectionClose);
    const auto kPathChallenge =
        static_cast<std::uint64_t>(QuicFrameType::kPathChallenge);

    if (frame.type == kPing ||
        frame.type == static_cast<std::uint64_t>(QuicFrameType::kHandshakeDone)) {
      // no fields
    } else if ((frame.type & ~0x07ULL) == kStream) {
      auto id = read_varint(payload, pos);
      if (!id) return id.error();
      frame.stream_id = id.value().first;
      pos += id.value().second;
      if ((frame.type & kQuicStreamBitOff) != 0U) {
        auto off = read_varint(payload, pos);
        if (!off) return off.error();
        frame.offset = off.value().first;
        pos += off.value().second;
      }
      std::size_t len = payload.size() - pos;
      if ((frame.type & kQuicStreamBitLen) != 0U) {
        auto decoded_len = read_varint(payload, pos);
        if (!decoded_len) return decoded_len.error();
        len = static_cast<std::size_t>(decoded_len.value().first);
        pos += decoded_len.value().second;
      }
      if (len > payload.size() - pos) {
        return Error(ErrorCode::kFormat, "QUIC: STREAM frame truncated");
      }
      frame.fin = (frame.type & kQuicStreamBitFin) != 0U;
      frame.data.assign(payload.substr(pos, len));
      pos += len;
    } else if (frame.type == kAck || frame.type == kAckEcn ||
               frame.type == static_cast<std::uint64_t>(QuicFrameType::kPathAck) ||
               frame.type == static_cast<std::uint64_t>(QuicFrameType::kPathAckEcn)) {
      const bool path_ack =
          frame.type == static_cast<std::uint64_t>(QuicFrameType::kPathAck) ||
          frame.type == static_cast<std::uint64_t>(QuicFrameType::kPathAckEcn);
      const bool ecn = frame.type == kAckEcn ||
                       frame.type == static_cast<std::uint64_t>(QuicFrameType::kPathAckEcn);
      if (path_ack) {
        auto pid = read_varint(payload, pos);
        if (!pid) return pid.error();
        frame.path_id = pid.value().first;
        pos += pid.value().second;
      }
      auto largest = read_varint(payload, pos);
      if (!largest) return largest.error();
      frame.largest_ack = largest.value().first;
      pos += largest.value().second;
      auto delay = read_varint(payload, pos);
      if (!delay) return delay.error();
      frame.ack_delay = delay.value().first;
      pos += delay.value().second;
      auto count = read_varint(payload, pos);
      if (!count) return count.error();
      pos += count.value().second;
      if (count.value().first > 1024U) {
        return Error(ErrorCode::kFormat, "QUIC: too many ACK ranges");
      }
      QuicAckRange range;
      auto first_range = read_varint(payload, pos);
      if (!first_range) return first_range.error();
      if (first_range.value().first > frame.largest_ack) {
        return Error(ErrorCode::kFormat, "QUIC: invalid first ACK range");
      }
      range.largest = frame.largest_ack;
      range.ack_range_length = first_range.value().first;
      pos += first_range.value().second;
      frame.ack_ranges.push_back(range);
      std::uint64_t smallest = frame.largest_ack - range.ack_range_length;
      for (std::uint64_t i = 1U; i < count.value().first; ++i) {
        auto gap = read_varint(payload, pos);
        if (!gap) return gap.error();
        pos += gap.value().second;
        auto length = read_varint(payload, pos);
        if (!length) return length.error();
        pos += length.value().second;
        if (smallest < gap.value().first + 2U ||
            length.value().first > smallest - gap.value().first - 2U) {
          return Error(ErrorCode::kFormat, "QUIC: invalid ACK range");
        }
        const std::uint64_t next_largest =
            smallest - gap.value().first - 2U;
        range = {next_largest, gap.value().first, length.value().first};
        frame.ack_ranges.push_back(range);
        smallest = next_largest - length.value().first;
      }
      if (ecn) {
        auto ect0 = read_varint(payload, pos);
        if (!ect0) return ect0.error();
        frame.ecn_ect0 = ect0.value().first;
        pos += ect0.value().second;
        auto ect1 = read_varint(payload, pos);
        if (!ect1) return ect1.error();
        frame.ecn_ect1 = ect1.value().first;
        pos += ect1.value().second;
        auto ce = read_varint(payload, pos);
        if (!ce) return ce.error();
        frame.ecn_ce = ce.value().first;
        pos += ce.value().second;
      }
    } else if (frame.type == kCrypto || frame.type == kNewToken) {
      if (frame.type == kCrypto) {
        auto off = read_varint(payload, pos);
        if (!off) return off.error();
        frame.offset = off.value().first;
        pos += off.value().second;
      }
      auto len = read_varint(payload, pos);
      if (!len) return len.error();
      pos += len.value().second;
      if (len.value().first > payload.size() - pos) {
        return Error(ErrorCode::kFormat, "QUIC: frame data truncated");
      }
      frame.data.assign(payload.substr(pos, static_cast<std::size_t>(len.value().first)));
      pos += static_cast<std::size_t>(len.value().first);
    } else if (frame.type == kMaxData ||
               frame.type == static_cast<std::uint64_t>(QuicFrameType::kDataBlocked) ||
               frame.type == static_cast<std::uint64_t>(QuicFrameType::kMaxStreams) ||
               frame.type == static_cast<std::uint64_t>(QuicFrameType::kMaxStreams) + 1U ||
               frame.type == static_cast<std::uint64_t>(QuicFrameType::kStreamsBlocked) ||
               frame.type == static_cast<std::uint64_t>(QuicFrameType::kStreamsBlocked) + 1U) {
      auto value = read_varint(payload, pos);
      if (!value) return value.error();
      frame.value = value.value().first;
      pos += value.value().second;
    } else if (frame.type == kMaxStreamData ||
               frame.type == kStopSending || frame.type == kResetStream ||
               frame.type == static_cast<std::uint64_t>(QuicFrameType::kStreamDataBlocked)) {
      auto id = read_varint(payload, pos);
      if (!id) return id.error();
      frame.stream_id = id.value().first;
      pos += id.value().second;
      auto value = read_varint(payload, pos);
      if (!value) return value.error();
      frame.value = value.value().first;
      pos += value.value().second;
      if (frame.type == kResetStream) {
        auto final_size = read_varint(payload, pos);
        if (!final_size) return final_size.error();
        frame.offset = final_size.value().first;
        pos += final_size.value().second;
      }
    } else if (frame.type == kClose || frame.type == kClose + 1U) {
      auto code = read_varint(payload, pos);
      if (!code) return code.error();
      frame.error_code = code.value().first;
      pos += code.value().second;
      auto violated = read_varint(payload, pos);
      if (!violated) return violated.error();
      frame.frame_type_violated = violated.value().first;
      pos += violated.value().second;
      auto len = read_varint(payload, pos);
      if (!len) return len.error();
      pos += len.value().second;
      if (len.value().first > payload.size() - pos) {
        return Error(ErrorCode::kFormat, "QUIC: CONNECTION_CLOSE truncated");
      }
      frame.data.assign(payload.substr(pos, static_cast<std::size_t>(len.value().first)));
      pos += static_cast<std::size_t>(len.value().first);
    } else if (frame.type == kPathChallenge ||
               frame.type == static_cast<std::uint64_t>(QuicFrameType::kPathResponse)) {
      if (payload.size() - pos < 8U) {
        return Error(ErrorCode::kFormat, "QUIC: PATH frame truncated");
      }
      frame.data.assign(payload.substr(pos, 8U));
      pos += 8U;
    } else if (frame.type ==
               static_cast<std::uint64_t>(QuicFrameType::kNewConnectionId)) {
      auto seq = read_varint(payload, pos);
      if (!seq) return seq.error();
      frame.sequence_number = seq.value().first;
      pos += seq.value().second;
      auto rpt = read_varint(payload, pos);
      if (!rpt) return rpt.error();
      frame.retire_prior_to = rpt.value().first;
      pos += rpt.value().second;
      if (pos >= payload.size()) {
        return Error(ErrorCode::kFormat, "QUIC: NEW_CONNECTION_ID truncated");
      }
      const std::size_t len =
          static_cast<unsigned char>(payload[pos++]);
      // RFC 9000 19.15: Length 1..20 and 16-byte token required (FRAME_ENCODING_ERROR).
      if (len < 1U || len > 20U || payload.size() - pos < len + 16U ||
          frame.retire_prior_to > frame.sequence_number) {
        return Error(ErrorCode::kFormat,
                     "QUIC: invalid NEW_CONNECTION_ID encoding");
      }
      frame.data.assign(payload.substr(pos, len));
      pos += len;
      frame.reset_token.assign(payload.substr(pos, 16U));
      pos += 16U;
    } else if (frame.type ==
               static_cast<std::uint64_t>(QuicFrameType::kRetireConnectionId)) {
      auto seq = read_varint(payload, pos);
      if (!seq) return seq.error();
      frame.sequence_number = seq.value().first;
      pos += seq.value().second;
    } else if (frame.type ==
               static_cast<std::uint64_t>(QuicFrameType::kPathAbandon)) {
      auto pid = read_varint(payload, pos);
      if (!pid) return pid.error();
      frame.path_id = pid.value().first;
      pos += pid.value().second;
      auto code = read_varint(payload, pos);
      if (!code) return code.error();
      frame.error_code = code.value().first;
      pos += code.value().second;
    } else if (frame.type ==
               static_cast<std::uint64_t>(QuicFrameType::kPathStatus)) {
      auto pid = read_varint(payload, pos);
      if (!pid) return pid.error();
      frame.path_id = pid.value().first;
      pos += pid.value().second;
      auto status = read_varint(payload, pos);
      if (!status) return status.error();
      if (status.value().first > 1U) {
        return Error(ErrorCode::kFormat, "QUIC: invalid PATH_STATUS value");
      }
      frame.path_status = status.value().first;
      pos += status.value().second;
    } else if (frame.type ==
               static_cast<std::uint64_t>(QuicFrameType::kMaxPathId)) {
      auto value = read_varint(payload, pos);
      if (!value) return value.error();
      frame.value = value.value().first;
      pos += value.value().second;
    } else if (frame.type ==
               static_cast<std::uint64_t>(QuicFrameType::kPathNewConnectionId)) {
      auto pid = read_varint(payload, pos);
      if (!pid) return pid.error();
      frame.path_id = pid.value().first;
      pos += pid.value().second;
      auto seq = read_varint(payload, pos);
      if (!seq) return seq.error();
      frame.sequence_number = seq.value().first;
      pos += seq.value().second;
      auto rpt = read_varint(payload, pos);
      if (!rpt) return rpt.error();
      frame.retire_prior_to = rpt.value().first;
      pos += rpt.value().second;
      if (pos >= payload.size()) {
        return Error(ErrorCode::kFormat,
                     "QUIC: PATH_NEW_CONNECTION_ID truncated");
      }
      const std::size_t len = static_cast<unsigned char>(payload[pos++]);
      if (len < 1U || len > 20U || payload.size() - pos < len + 16U ||
          frame.retire_prior_to > frame.sequence_number) {
        return Error(ErrorCode::kFormat,
                     "QUIC: invalid PATH_NEW_CONNECTION_ID encoding");
      }
      frame.data.assign(payload.substr(pos, len));
      pos += len;
      frame.reset_token.assign(payload.substr(pos, 16U));
      pos += 16U;
    } else if (frame.type ==
               static_cast<std::uint64_t>(QuicFrameType::kPathRetireConnectionId)) {
      auto pid = read_varint(payload, pos);
      if (!pid) return pid.error();
      frame.path_id = pid.value().first;
      pos += pid.value().second;
      auto seq = read_varint(payload, pos);
      if (!seq) return seq.error();
      frame.sequence_number = seq.value().first;
      pos += seq.value().second;
    } else if (frame.type ==
               static_cast<std::uint64_t>(QuicFrameType::kAckFrequency)) {
      auto seq = read_varint(payload, pos);
      if (!seq) return seq.error();
      frame.sequence_number = seq.value().first;
      pos += seq.value().second;
      auto threshold = read_varint(payload, pos);
      if (!threshold) return threshold.error();
      frame.ack_eliciting_threshold = threshold.value().first;
      pos += threshold.value().second;
      auto delay = read_varint(payload, pos);
      if (!delay) return delay.error();
      frame.max_ack_delay_us = delay.value().first;
      pos += delay.value().second;
      auto reorder = read_varint(payload, pos);
      if (!reorder) return reorder.error();
      frame.reordering_threshold = reorder.value().first;
      pos += reorder.value().second;
    } else if (frame.type ==
                   static_cast<std::uint64_t>(QuicFrameType::kDatagram) ||
               frame.type ==
                   static_cast<std::uint64_t>(QuicFrameType::kDatagramNoLength)) {
      std::size_t len = payload.size() - pos;
      if (frame.type == static_cast<std::uint64_t>(QuicFrameType::kDatagram)) {
        auto decoded_len = read_varint(payload, pos);
        if (!decoded_len) return decoded_len.error();
        len = static_cast<std::size_t>(decoded_len.value().first);
        pos += decoded_len.value().second;
        if (len > payload.size() - pos) {
          return Error(ErrorCode::kFormat, "QUIC: DATAGRAM frame truncated");
        }
      }
      frame.data.assign(payload.substr(pos, len));
      pos += len;
    } else {
      return Error(ErrorCode::kFormat, "QUIC: unknown frame type");
    }
    frames.push_back(std::move(frame));
  }
  return frames;
}

Result<QuicEncodedHeader> quic_encode_header(const QuicHeader& header,
                                             std::size_t pn_length,
                                             std::size_t payload_length) {
  if (pn_length < 1U || pn_length > 4U ||
      header.dcid.size() > 20U || header.scid.size() > 20U) {
    return Error(ErrorCode::kInvalidArgument, "QUIC: invalid header fields");
  }
  QuicEncodedHeader out;
  out.pn_length = pn_length;
  if (header.long_header) {
    const auto long_type =
        static_cast<std::uint8_t>(header.long_type) & 0x03U;
    if (long_type == static_cast<std::uint8_t>(QuicLongPacketType::kRetry)) {
      // RFC 9000 section 17.2.5: Retry has no Length or Packet Number field
      // and the Retry Token has no length prefix; the 16-byte Retry Integrity
      // Tag is appended by quic_encode_retry_packet().
      out.bytes.push_back(static_cast<char>(0xF0U));
      append_be(out.bytes, header.version, 4U);
      out.bytes.push_back(static_cast<char>(header.dcid.size()));
      out.bytes.append(header.dcid);
      out.bytes.push_back(static_cast<char>(header.scid.size()));
      out.bytes.append(header.scid);
      out.bytes.append(header.token);
      out.pn_offset = out.bytes.size();
      out.pn_length = 0U;
      return out;
    }
    out.bytes.push_back(static_cast<char>(
        0xC0U | (long_type << 4) | static_cast<std::uint8_t>(pn_length - 1U)));
    append_be(out.bytes, header.version, 4U);
    out.bytes.push_back(static_cast<char>(header.dcid.size()));
    out.bytes.append(header.dcid);
    out.bytes.push_back(static_cast<char>(header.scid.size()));
    out.bytes.append(header.scid);
    if (long_type == static_cast<std::uint8_t>(QuicLongPacketType::kInitial)) {
      append_varint(out.bytes, static_cast<std::uint64_t>(header.token.size()));
      out.bytes.append(header.token);
    }
    append_varint(
        out.bytes,
        static_cast<std::uint64_t>(pn_length + payload_length + kQuicAeadTagSize));
  } else {
    out.bytes.push_back(static_cast<char>(
        0x40U | (header.key_phase ? 0x04U : 0U) |
        static_cast<std::uint8_t>(pn_length - 1U)));
    out.bytes.append(header.dcid);
  }
  out.pn_offset = out.bytes.size();
  out.bytes.append(quic_encode_packet_number(header.packet_number, pn_length));
  return out;
}

Result<std::size_t> quic_packet_pn_offset(std::string_view protected_packet,
                                          std::size_t dcid_length) {
  if (protected_packet.empty()) {
    return Error(ErrorCode::kFormat, "QUIC: empty packet");
  }
  const auto first = static_cast<unsigned char>(protected_packet[0]);
  if ((first & 0x40U) == 0U) {
    return Error(ErrorCode::kFormat, "QUIC: fixed bit not set");
  }
  if ((first & 0x80U) == 0U) {
    // Short header: DCID is carried in the packet (our own SCID).
    if (dcid_length > 20U || protected_packet.size() < 1U + dcid_length) {
      return Error(ErrorCode::kFormat, "QUIC: invalid short header");
    }
    return 1U + dcid_length;
  }
  std::size_t pos = 5U;  // first byte + version
  if (protected_packet.size() < pos + 2U) {
    return Error(ErrorCode::kFormat, "QUIC: truncated long header");
  }
  const std::size_t dcid_len = static_cast<unsigned char>(protected_packet[pos++]);
  if (dcid_len > 20U || protected_packet.size() < pos + dcid_len + 1U) {
    return Error(ErrorCode::kFormat, "QUIC: invalid long header DCID");
  }
  pos += dcid_len;
  const std::size_t scid_len = static_cast<unsigned char>(protected_packet[pos++]);
  if (scid_len > 20U || protected_packet.size() < pos + scid_len) {
    return Error(ErrorCode::kFormat, "QUIC: invalid long header SCID");
  }
  pos += scid_len;
  const auto long_type = (first >> 4) & 0x03U;
  if (long_type == static_cast<std::uint8_t>(QuicLongPacketType::kRetry)) {
    return Error(ErrorCode::kFormat, "QUIC: Retry packet has no packet number");
  }
  if (long_type == static_cast<std::uint8_t>(QuicLongPacketType::kInitial)) {
    auto token_len = read_varint(protected_packet, pos);
    if (!token_len) return token_len.error();
    pos += token_len.value().second;
    if (token_len.value().first > protected_packet.size() - pos) {
      return Error(ErrorCode::kFormat, "QUIC: token exceeds packet");
    }
    pos += static_cast<std::size_t>(token_len.value().first);
  }
  auto length = read_varint(protected_packet, pos);
  if (!length) return length.error();
  return pos + length.value().second;
}

Result<std::vector<std::string>> quic_split_coalesced_datagram(
    std::string_view datagram, std::size_t dcid_length) {
  if (datagram.empty()) {
    return Error(ErrorCode::kFormat, "QUIC: empty datagram");
  }
  std::vector<std::string> out;
  std::size_t pos = 0U;
  while (pos < datagram.size()) {
    const auto first = static_cast<unsigned char>(datagram[pos]);
    if ((first & 0x40U) == 0U) {
      return Error(ErrorCode::kFormat, "QUIC: fixed bit not set");
    }
    if ((first & 0x80U) == 0U) {
      // Short header packets have no Length field and must be last. Their DCID
      // length is known only to the receiver, so consume the rest of the
      // datagram (and check the minimum size when dcid_length is supplied).
      if (datagram.size() - pos < 2U + kQuicAeadTagSize ||
          dcid_length > 20U ||
          (dcid_length != 0U &&
           datagram.size() - pos <
               1U + dcid_length + 1U + kQuicAeadTagSize)) {
        return Error(ErrorCode::kFormat, "QUIC: truncated short header packet");
      }
      out.emplace_back(datagram.substr(pos));
      break;
    }
    const auto long_type = (first >> 4U) & 0x03U;
    if (datagram.size() - pos >= 5U &&
        read_be(datagram.substr(pos + 1U, 4U), 4U) == 0U) {
      // Version Negotiation consumes the entire datagram.
      out.emplace_back(datagram.substr(pos));
      break;
    }
    if (long_type == static_cast<std::uint8_t>(QuicLongPacketType::kRetry)) {
      // Retry has no Length field and consumes the entire datagram.
      out.emplace_back(datagram.substr(pos));
      break;
    }
    auto pn_offset = quic_packet_pn_offset(datagram.substr(pos), 0U);
    if (!pn_offset) return pn_offset.error();
    // Locate the Length varint immediately preceding the packet number.
    std::size_t length_start = 0U;
    bool located = false;
    for (std::size_t back = 1U;
         back <= 8U && back <= pn_offset.value(); ++back) {
      const std::size_t candidate = pn_offset.value() - back;
      auto len = read_varint(datagram, pos + candidate);
      if (len && candidate + len.value().second == pn_offset.value()) {
        length_start = candidate;
        located = true;
        break;
      }
    }
    if (!located) {
      return Error(ErrorCode::kFormat, "QUIC: cannot locate Length field");
    }
    auto length = read_varint(datagram, pos + length_start);
    if (!length) return length.error();
    const std::size_t pkt_size = pn_offset.value() +
                                 static_cast<std::size_t>(length.value().first);
    if (pkt_size < pn_offset.value() + kQuicAeadTagSize ||
        pkt_size > datagram.size() - pos) {
      return Error(ErrorCode::kFormat, "QUIC: packet Length exceeds datagram");
    }
    out.emplace_back(datagram.substr(pos, pkt_size));
    pos += pkt_size;
  }
  return out;
}

Result<std::vector<std::string>> quic_coalesce_datagrams(
    const std::vector<std::string>& packets, std::size_t max_datagram_size) {
  if (max_datagram_size == 0U) {
    return Error(ErrorCode::kInvalidArgument,
                 "QUIC: max_datagram_size must be non-zero");
  }
  std::vector<std::string> out;
  std::string current;
  std::string current_dcid;
  auto flush = [&]() {
    if (!current.empty()) {
      out.push_back(std::move(current));
      current.clear();
      current_dcid.clear();
    }
  };
  for (const auto& pkt : packets) {
    if (pkt.empty()) continue;
    // A single QUIC packet larger than the coalescing budget cannot be split;
    // emit it as its own datagram rather than failing the whole batch.
    if (pkt.size() > max_datagram_size) {
      flush();
      out.push_back(pkt);
      continue;
    }
    const auto first = static_cast<unsigned char>(pkt[0]);
    const bool short_header = (first & 0x80U) == 0U;
    const bool vn =
        !short_header && pkt.size() >= 5U &&
        read_be(pkt.substr(1U, 4U), 4U) == 0U;
    const bool retry =
        !short_header &&
        ((first >> 4U) & 0x03U) ==
            static_cast<std::uint8_t>(QuicLongPacketType::kRetry);
    // RFC 9000 section 12.2: short-header, Retry and VN packets have no Length
    // field and cannot be followed by another QUIC packet.
    if (short_header || vn || retry) {
      flush();
      out.push_back(pkt);
      continue;
    }
    std::string dcid;
    if (pkt.size() >= 7U) {
      const std::size_t dcid_len = static_cast<unsigned char>(pkt[5U]);
      if (dcid_len <= 20U && pkt.size() >= 6U + dcid_len + 1U) {
        dcid = pkt.substr(6U, dcid_len);
      }
    }
    // RFC 9000 section 12.2: senders MUST NOT coalesce packets with different
    // connection IDs into one UDP datagram.
    if (!current.empty() &&
        (current.size() + pkt.size() > max_datagram_size ||
         dcid != current_dcid)) {
      flush();
    }
    if (current.empty()) current_dcid = dcid;
    current.append(pkt);
  }
  flush();
  return out;
}

Result<std::string> quic_protect(const QuicKeys& keys,
                                 const QuicHeader& header,
                                 std::size_t pn_length,
                                 std::string_view payload) {
  auto encoded = quic_encode_header(header, pn_length, payload.size());
  if (!encoded) return encoded.error();
  return quic_protect_packet(
      keys, header.long_header, encoded.value().bytes,
      encoded.value().pn_offset, encoded.value().pn_length,
      header.packet_number, payload);
}

Result<QuicDecodedPacket> quic_unprotect(
    const QuicKeys& keys, std::string_view protected_packet,
    std::size_t dcid_length, std::uint64_t largest_acknowledged) {
  auto pn_offset = quic_packet_pn_offset(protected_packet, dcid_length);
  if (!pn_offset) return pn_offset.error();
  const bool long_header = (static_cast<unsigned char>(protected_packet[0]) & 0x80U) != 0U;
  auto unprotected = quic_unprotect_packet(
      keys, long_header, protected_packet, pn_offset.value(),
      largest_acknowledged);
  if (!unprotected) return unprotected.error();
  QuicDecodedPacket result;
  result.packet_number = unprotected.value().packet_number;
  result.payload = std::move(unprotected.value().payload);
  const std::string& h = unprotected.value().header;
  const auto first = static_cast<unsigned char>(h[0]);
  result.header.long_header = long_header;
  std::size_t pos = 1U;
  if (long_header) {
    if (h.size() < 6U) return Error(ErrorCode::kFormat, "QUIC: short plaintext header");
    result.header.version = static_cast<std::uint32_t>(read_be(h.substr(1U, 4U), 4U));
    result.header.long_type =
        static_cast<QuicLongPacketType>((first >> 4) & 0x03U);
    pos = 5U;
    const std::size_t dcid_len = static_cast<unsigned char>(h[pos++]);
    if (dcid_len > h.size() - pos) return Error(ErrorCode::kFormat, "QUIC: bad DCID");
    result.header.dcid.assign(h.substr(pos, dcid_len));
    pos += dcid_len;
    const std::size_t scid_len = static_cast<unsigned char>(h[pos++]);
    if (scid_len > h.size() - pos) return Error(ErrorCode::kFormat, "QUIC: bad SCID");
    result.header.scid.assign(h.substr(pos, scid_len));
    pos += scid_len;
    const auto long_type = static_cast<std::uint8_t>(result.header.long_type);
    if (long_type == static_cast<std::uint8_t>(QuicLongPacketType::kInitial)) {
      auto token_len = read_varint(h, pos);
      if (!token_len) return token_len.error();
      pos += token_len.value().second;
      result.header.token.assign(
          h.substr(pos, static_cast<std::size_t>(token_len.value().first)));
      pos += static_cast<std::size_t>(token_len.value().first);
    }
    auto length = read_varint(h, pos);
    if (!length) return length.error();
    pos += length.value().second;
  } else {
    result.header.dcid = h.substr(1U, pn_offset.value() - 1U);
    result.header.key_phase = (first & 0x04U) != 0U;
  }
  result.header.packet_number = result.packet_number;
  (void)pos;
  return result;
}

// --------------------------- Connection ----------------------------------

struct QuicConnection::Impl {
  struct SentFrame {
    std::uint64_t packet_number = 0;
    std::uint64_t stream_id = 0;
    std::uint64_t offset = 0;
    std::string data;
    bool fin = false;
    std::int64_t sent_at_ms = 0;
    int retries = 0;
    std::size_t packet_size = 0;
    bool is_retransmission = false;
    // draft-ietf-quic-multipath path this packet was sent on.
    std::uint64_t path_id = 0U;
    // BBR delivery-rate sampling snapshots at send time.
    std::uint64_t delivered_at_send = 0;
    std::int64_t delivered_time_at_send_ms = 0;
    std::int64_t first_sent_at_send_ms = 0;
    QuicEcnCodepoint ecn_sent = QuicEcnCodepoint::kNotEct;
  };
  struct StreamTx {
    std::uint64_t offset = 0;
  };
  struct StreamRx {
    std::map<std::uint64_t, char> bytes;
    std::uint64_t read_cursor = 0;
    std::uint64_t received = 0;
    std::uint64_t consumed = 0;
    std::uint64_t rx_limit = 0;
    bool rx_limit_set = false;
    bool fin = false;
    std::uint64_t max_offset = 0;  // highest STREAM end offset seen
  };
  struct PendingStream {
    std::uint64_t stream_id = 0;
    std::string data;
    bool fin = false;
  };
  struct SentControl {
    std::uint64_t packet_number = 0;
    std::vector<QuicFrame> frames;
    std::int64_t sent_at_ms = 0;
    int retries = 0;
  };
  // RFC 9000 section 14.3 / RFC 8899 DPLPMTUD probe state.
  struct PmtudProbe {
    std::uint64_t packet_number = 0;
    std::size_t probe_size = 0;
    std::int64_t sent_at_ms = 0;
  };
  struct PmtudState {
    bool active = false;
    bool complete = false;
    std::size_t low = 0;
    std::size_t high = 0;
    std::size_t last_probe_size = 0;
    std::uint64_t probes_sent = 0;
    std::uint64_t probes_acked = 0;
    std::uint64_t probes_lost = 0;
    std::optional<PmtudProbe> in_flight;
  };
  // RFC 9000 section 5.1: NEW_/RETIRE_CONNECTION_ID frames are ack-eliciting
  // and must be retransmitted after a PTO if their packet is lost.
  struct PendingCidFrame {
    std::uint64_t packet_number = 0;
    QuicFrame frame;
    std::int64_t sent_at_ms = 0;
    int retries = 0;
  };

  QuicConnectionOptions options;
  bool is_closed = false;
  std::uint64_t next_pn = 0U;
  std::uint64_t largest_sent_pn = 0U;
  std::uint64_t largest_received_pn = 0U;
  std::uint64_t bytes_sent = 0U;
  std::uint64_t bytes_received = 0U;
  std::uint64_t bytes_consumed = 0U;
  std::uint64_t rx_max_data = 0U;
  std::uint64_t max_data_updates_sent = 0U;
  std::uint64_t max_stream_data_updates_sent = 0U;
  std::uint64_t max_streams_updates_sent = 0U;
  std::uint64_t streams_blocked_sent = 0U;
  std::uint64_t streams_blocked_received = 0U;
  std::uint64_t highest_local_bidi_streams = 0U;
  std::uint64_t highest_local_uni_streams = 0U;
  std::uint64_t flow_control_blocked_events = 0U;
  std::map<std::uint64_t, StreamTx> tx;
  std::map<std::uint64_t, std::uint64_t> tx_stream_limits;
  std::map<std::uint64_t, StreamRx> rx;
  std::vector<SentFrame> unacked;
  std::vector<SentFrame> pending_loss_retransmit;
  std::vector<SentControl> unacked_control;
  std::map<std::uint64_t, std::int64_t> pending_ack_pns;
  std::vector<QuicFrame> pending_control;
  // 1-RTT CRYPTO stream (post-handshake TLS messages such as NewSessionTicket).
  std::map<std::uint64_t, char> rx_crypto;
  std::uint64_t rx_crypto_cursor = 0U;
  std::string rx_crypto_ready;
  std::uint64_t tx_crypto_offset = 0U;
  std::map<std::uint64_t, std::deque<PendingStream>> pending_stream;
  std::map<std::uint64_t, std::uint64_t> last_stream_blocked_sent;
  std::map<std::uint64_t, std::uint64_t> last_streams_blocked_sent;  // 0=bidi, 1=uni
  std::optional<std::uint64_t> last_data_blocked_sent;
  std::vector<std::string> received_new_tokens;
  // RFC 9000 section 19.20 HANDSHAKE_DONE state.
  bool handshake_done_sent = false;
  bool handshake_done_received = false;
  // RFC 9000 section 14.3 / RFC 8899 DPLPMTUD state.
  PmtudState pmtud;
  // draft-ietf-quic-ack-frequency state: peer request applied to our ACK
  // generation plus our own monotonically increasing send sequence number.
  struct AckFrequencyState {
    bool received = false;
    std::uint64_t sequence_number = 0;
    std::uint64_t ack_eliciting_threshold = 0;
    std::uint64_t max_ack_delay_us = 0;
    std::uint64_t reordering_threshold = 0;
  };
  AckFrequencyState peer_ack_frequency;
  std::uint64_t next_ack_frequency_seq = 0U;
  std::uint64_t ack_eliciting_since_ack = 0U;
  std::int64_t first_ack_eliciting_rx_ms = 0;
  bool ack_eliciting_rx_since_ack = false;
  bool ack_reorder_immediate = false;

  // RFC 9001 section 6 key update state.
  bool ku_enabled = false;
  std::string ku_read_secret;
  std::string ku_write_secret;
  std::string ku_next_read_secret;
  QuicKeys next_read_keys;
  QuicKeys prev_read_keys;
  bool has_prev_read_keys = false;
  bool read_phase = false;
  bool write_phase = false;
  bool ku_awaiting_confirm = false;
  std::uint64_t ku_lowest_write_pn = 0U;
  std::uint64_t ku_read_gen = 0U;
  std::uint64_t ku_write_gen = 0U;

  static Result<std::string> derive_ku_secret(std::string_view secret) {
    return quic_hkdf_expand_label(secret, "quic ku", std::string_view{}, 32U);
  }

  static Result<QuicKeys> derive_ku_keys(std::string_view secret,
                                         const std::string& hp_key) {
    auto key = quic_hkdf_expand_label(secret, "quic key", std::string_view{}, 16U);
    auto iv = quic_hkdf_expand_label(secret, "quic iv", std::string_view{}, 12U);
    if (!key) return key.error();
    if (!iv) return iv.error();
    QuicKeys out;
    out.key = std::move(key).take();
    out.iv = std::move(iv).take();
    out.hp = hp_key;  // RFC 9001 section 6.1: HP key is NOT updated.
    return out;
  }

  Result<void> arm_next_read_keys() {
    auto next_sec = derive_ku_secret(ku_read_secret);
    if (!next_sec) return next_sec.error();
    auto nk = derive_ku_keys(next_sec.value(), options.read_keys.hp);
    if (!nk) return nk.error();
    ku_next_read_secret = std::move(next_sec).take();
    next_read_keys = std::move(nk).take();
    return {};
  }

  // Peer flipped its Key Phase and we decrypted with next-generation read keys:
  // advance read keys, and update send keys to the matching phase as well
  // (RFC 9001 sections 6 and 6.2) so subsequent packets and ACKs use it.
  Result<void> promote_peer_key_phase(bool new_phase) {
    prev_read_keys = options.read_keys;
    has_prev_read_keys = true;
    options.read_keys = next_read_keys;
    ku_read_secret = std::move(ku_next_read_secret);
    ++ku_read_gen;
    read_phase = new_phase;
    auto armed = arm_next_read_keys();
    if (!armed) return armed.error();
    if (ku_write_gen < ku_read_gen || write_phase != new_phase) {
      while (ku_write_gen < ku_read_gen) {
        auto next_wsec = derive_ku_secret(ku_write_secret);
        if (!next_wsec) return next_wsec.error();
        auto wk = derive_ku_keys(next_wsec.value(), options.write_keys.hp);
        if (!wk) return wk.error();
        ku_write_secret = std::move(next_wsec).take();
        options.write_keys = std::move(wk).take();
        ++ku_write_gen;
      }
      write_phase = new_phase;
      ku_lowest_write_pn = next_pn;
      ku_awaiting_confirm = false;
    }
    return {};
  }

  // RFC 9002 loss recovery and congestion control.
  std::int64_t latest_rtt_ms = 0;
  std::int64_t min_rtt_ms = 0;
  double smoothed_rtt_ms = 0.0;
  double rttvar_ms = 0.0;
  std::int64_t pto_ms = 0;
  std::uint64_t cwnd_bytes = 0;
  std::uint64_t bytes_in_flight = 0;
  std::uint64_t congestion_events = 0;
  std::uint64_t packets_lost = 0;
  bool has_rtt_sample = false;
  bool in_slow_start = true;
  bool in_recovery = false;
  std::int64_t recovery_start_ms = 0;
  std::uint64_t largest_sent_before_loss = 0;

  // RFC 9438 CUBIC state (active when options.congestion.algorithm == kCubic).
  double cubic_cwnd_mss = 0.0;       // precise congestion window in MSS units
  double cubic_w_max_mss = 0.0;      // window prior to the last reduction (MSS)
  double cubic_k = 0.0;              // K parameter in seconds
  bool cubic_epoch_active = false;   // epoch starts on the first CA ACK
  std::int64_t cubic_epoch_start_ms = 0;

  // BBR state and token-bucket pacing (active when algorithm == kBbr).
  enum class BbrState : std::uint8_t { kStartup = 0, kDrain = 1, kProbeBw = 2, kProbeRtt = 3 };
  BbrState bbr_state = BbrState::kStartup;
  std::uint8_t bbr_cycle_index = 0U;
  std::deque<double> bbr_bw_window;  // last 10 delivery-rate samples (bytes/s)
  double bbr_max_bw_bps = 0.0;       // windowed max filter (BtlBw)
  std::int64_t bbr_min_rtt_ms = 0;
  std::int64_t bbr_min_rtt_stamp_ms = 0;
  std::int64_t bbr_mode_entered_ms = 0;
  std::uint64_t bbr_cycle_end_pn = 0;  // round boundary for ProbeBW phase steps
  std::uint64_t bbr_startup_round_end_pn = 0;
  double bbr_startup_base_bw = 0.0;
  std::uint32_t bbr_rounds_no_growth = 0U;
  // BBRv2 loss/ECN-aware state (active when algorithm == kBbrV2).
  std::uint64_t bbr2_inflight_hi_bytes = 0U;
  std::uint64_t bbr2_max_inflight_bytes = 0U;
  std::deque<std::uint64_t> bbr2_inflight_window;
  std::uint64_t bbr2_delivered_packets = 0U;
  std::uint64_t bbr2_loss_packets = 0U;
  std::uint64_t bbr2_ce_packets = 0U;
  std::uint64_t bbr2_marked_packets = 0U;
  double bbr2_loss_rate = 0.0;
  double bbr2_ecn_rate = 0.0;
  std::int64_t bbr2_last_reduce_ms = -1000000;
  std::uint64_t delivered_bytes = 0;
  std::int64_t delivered_time_ms = 0;
  std::int64_t first_sent_time_ms = 0;
  double pacing_credit_bytes = 0.0;
  std::int64_t pacing_last_ms = 0;
  bool pacing_initialized = false;

  // RFC 9000 path validation / NAT rebinding.
  std::string path_challenge;
  bool path_validated = false;
  bool rebinding_detected_flag = false;
  std::int64_t path_challenge_sent_at_ms = 0;
  int path_challenge_retries = 0;

  // draft-ietf-quic-multipath path table. Path 0 is the primary path and is
  // always present; additional paths are validated with PATH_CHALLENGE and
  // carry STREAM data through the per-path scheduler.
  struct PathState {
    std::uint64_t path_id = 0U;
    std::string dcid;
    bool validated = false;
    bool available = true;
    bool abandoned = false;
    std::uint64_t cwnd_bytes = 0U;
    std::uint64_t bytes_in_flight = 0U;
    bool in_slow_start = true;
    std::uint64_t bytes_sent = 0U;
    std::uint64_t packets_sent = 0U;
    std::uint64_t packets_lost = 0U;
    std::uint64_t packets_acked = 0U;
    std::uint64_t congestion_events = 0U;
    std::string challenge;
    std::int64_t challenge_sent_at_ms = 0;
    int challenge_retries = 0;
    std::map<std::uint64_t, std::int64_t> pending_ack_pns;
    std::vector<QuicFrame> pending_control;
  };
  std::map<std::uint64_t, PathState> paths;
  std::uint64_t local_max_path_id = 0U;
  std::uint64_t peer_max_path_id = 0U;
  bool multipath_enabled = false;
  std::uint64_t send_path_id = 0U;  // path context for emit_frame/record_sent
  std::uint64_t last_emit_path_id = 0U;  // path used by the latest emit_frame
  std::uint64_t rx_path_id = 0U;    // path context for receive_packet_on_path
  std::uint64_t path_new_cid_received = 0U;
  std::uint64_t path_retire_cid_received = 0U;

  // RFC 9221 unreliable DATAGRAM payloads received in arrival order.
  std::deque<std::string> received_datagrams;

  // RFC 9000 section 5.1 connection ID pool state.
  struct PeerCid {
    std::uint64_t sequence_number = 0U;
    std::string cid;
    std::string reset_token;
  };
  struct IssuedCid {
    std::string cid;
    bool retired = false;
    std::string reset_token;
  };
  std::vector<PeerCid> peer_cids;                  // active, sorted by seq
  std::map<std::uint64_t, IssuedCid> issued_cids;  // our CIDs; seq 0 = SCID
  std::uint64_t next_issue_seq = 1U;
  std::uint64_t peer_dcid_seq = 0U;  // sequence of current outgoing DCID
  std::uint64_t retire_prior_to_received = 0U;
  std::uint64_t retire_prior_to_sent = 0U;
  std::vector<std::uint64_t> queued_retire_seqs;
  std::vector<PendingCidFrame> unacked_cid_frames;
  // RFC 9000 section 3.5 / 19.4 / 19.5 stream abort state.
  struct StreamAbort {
    bool active = false;
    std::uint64_t error_code = 0U;
    std::uint64_t final_size = 0U;
  };
  struct PendingStreamControl {
    std::uint64_t packet_number = 0;
    QuicFrame frame;
    std::int64_t sent_at_ms = 0;
    int retries = 0;
  };
  std::map<std::uint64_t, StreamAbort> tx_reset;         // we sent RESET_STREAM
  std::map<std::uint64_t, StreamAbort> rx_reset;         // peer sent RESET_STREAM
  std::map<std::uint64_t, std::uint64_t> tx_stop_sending;  // we sent STOP_SENDING
  std::map<std::uint64_t, std::uint64_t> rx_stop_sending;  // peer sent STOP_SENDING
  std::map<std::uint64_t, std::uint64_t> rx_final_size;    // FIN or RESET final size
  std::vector<PendingStreamControl> unacked_stream_frames;
  std::size_t last_rx_dcid_len = 0U;
  std::string last_rx_dcid;

  // RFC 9000 section 13.4 / RFC 9002 section 7.4 ECN state.
  bool ecn_active = false;
  std::uint64_t ecn_ect0_received = 0U;
  std::uint64_t ecn_ect1_received = 0U;
  std::uint64_t ecn_ce_received = 0U;
  std::uint64_t ecn_ect0_acked = 0U;
  std::uint64_t ecn_ect1_acked = 0U;
  std::uint64_t ecn_ce_acked = 0U;
  std::uint64_t ecn_congestion_events = 0U;
  std::uint64_t last_acked_pn_for_ecn = 0U;
  bool has_acked_pn_for_ecn = false;
  std::int64_t ecn_last_event_ms = 0;
  std::int64_t ecn_loss_suppress_until_ms = 0;
  bool has_ecn_event = false;
  std::map<std::uint64_t, QuicEcnCodepoint> sent_pn_ecn;

  // RFC 9000 section 10 close / idle-timeout state.
  std::int64_t last_activity_ms = 0;
  bool activity_seen = false;
  bool peer_closed_flag = false;
  bool stateless_reset_received_flag = false;
  std::uint64_t close_error_code_val = 0U;
  std::string close_reason_val;

  void note_activity(std::int64_t explicit_now_ms) {
    if (explicit_now_ms < 0) return;
    last_activity_ms = explicit_now_ms;
    activity_seen = true;
  }

  static std::string make_path_challenge() {
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<int> dist(0, 255);
    std::string challenge;
    challenge.reserve(8U);
    for (int i = 0; i < 8; ++i) {
      challenge.push_back(static_cast<char>(dist(gen)));
    }
    return challenge;
  }

  // ---------------- draft-ietf-quic-multipath helpers ----------------
  std::uint64_t initial_path_cwnd() const noexcept {
    const std::uint64_t mss =
        std::max<std::uint64_t>(1U, options.max_packet_payload);
    return std::max<std::uint64_t>(
        2U * mss,
        options.congestion.initial_cwnd_packets * mss);
  }

  PathState& ensure_path(std::uint64_t path_id) {
    auto it = paths.find(path_id);
    if (it != paths.end()) return it->second;
    PathState path;
    path.path_id = path_id;
    path.dcid = path_id == 0U ? options.dcid : std::string();
    path.validated = path_id == 0U;
    path.available = true;
    path.cwnd_bytes = initial_path_cwnd();
    auto inserted = paths.emplace(path_id, std::move(path));
    return inserted.first->second;
  }

  PathState* find_path(std::uint64_t path_id) {
    auto it = paths.find(path_id);
    return it == paths.end() ? nullptr : &it->second;
  }

  const PathState* find_path(std::uint64_t path_id) const {
    auto it = paths.find(path_id);
    return it == paths.end() ? nullptr : &it->second;
  }

  static bool path_can_send(const PathState& p, bool allow_backup) {
    return p.validated && !p.abandoned && (allow_backup || p.available);
  }

  // Deterministic scheduler: among sendable paths with cwnd headroom pick the
  // smallest bytes_in_flight / cwnd ratio (ties break on lower path id).
  // Falls back to backup paths only when no available path can send.
  std::uint64_t choose_path_for_send() const {
    if (!multipath_enabled || paths.empty()) return 0U;
    for (int pass = 0; pass < 2; ++pass) {
      const bool allow_backup = pass == 1;
      const PathState* best = nullptr;
      for (const auto& entry : paths) {
        const PathState& p = entry.second;
        if (!path_can_send(p, allow_backup)) continue;
        if (p.bytes_in_flight >= p.cwnd_bytes) continue;
        if (best == nullptr ||
            static_cast<unsigned long long>(p.bytes_in_flight) *
                    static_cast<unsigned long long>(best->cwnd_bytes) <
                static_cast<unsigned long long>(best->bytes_in_flight) *
                    static_cast<unsigned long long>(p.cwnd_bytes)) {
          best = &p;
        }
      }
      if (best != nullptr) return best->path_id;
    }
    return 0U;
  }

  void path_on_send(std::uint64_t path_id, std::size_t packet_bytes,
                    std::size_t payload_bytes) {
    PathState* p = find_path(path_id);
    if (p == nullptr) return;
    p->bytes_in_flight += packet_bytes;
    p->bytes_sent += payload_bytes;
    ++p->packets_sent;
  }

  void path_on_ack(std::uint64_t path_id, std::size_t packet_bytes) {
    PathState* p = find_path(path_id);
    if (p == nullptr) return;
    p->bytes_in_flight =
        p->bytes_in_flight > packet_bytes ? p->bytes_in_flight - packet_bytes : 0U;
    ++p->packets_acked;
    if (p->in_slow_start) {
      const std::uint64_t max_cwnd =
          64U * std::max<std::uint64_t>(1U, options.max_packet_payload);
      p->cwnd_bytes = std::min(p->cwnd_bytes + packet_bytes, max_cwnd);
    }
  }

  void path_on_loss(std::uint64_t path_id, std::size_t packet_bytes) {
    PathState* p = find_path(path_id);
    if (p == nullptr) return;
    p->bytes_in_flight =
        p->bytes_in_flight > packet_bytes ? p->bytes_in_flight - packet_bytes : 0U;
    ++p->packets_lost;
    ++p->congestion_events;
    p->in_slow_start = false;
    const std::uint64_t min_cwnd =
        2U * std::max<std::uint64_t>(1U, options.max_packet_payload);
    p->cwnd_bytes = std::max(min_cwnd, p->cwnd_bytes / 2U);
  }

  bool path_cwnd_allows(std::size_t est_bytes) const {
    if (!multipath_enabled) return true;
    const PathState* p = find_path(send_path_id);
    if (p == nullptr) return true;
    return p->bytes_in_flight + est_bytes <= p->cwnd_bytes;
  }

  // Emits a single control frame on `path_id` (temporarily switching the
  // send context so the short header uses that path's DCID).
  Result<std::string> emit_on_path(std::uint64_t path_id,
                                   const QuicFrame& frame, std::int64_t ts,
                                   bool track = true) {
    const std::uint64_t previous = send_path_id;
    send_path_id = path_id;
    auto emitted = emit_frame(frame, track, ts);
    send_path_id = previous;
    if (!emitted) return emitted.error();
    return std::move(emitted.value().front());
  }

  bool is_bidi_local_initiated(std::uint64_t sid) const {
    return (sid % 4U) == (options.is_server ? 1U : 0U);
  }
  bool is_uni_local_initiated(std::uint64_t sid) const {
    return (sid % 4U) == (options.is_server ? 3U : 2U);
  }
  // Bidirectional streams have both directions; unidirectional streams only
  // have a direction at their initiator (RFC 9000 section 2.1).
  bool has_send_direction(std::uint64_t sid) const {
    return (sid & 0x02U) == 0U || is_uni_local_initiated(sid);
  }
  bool has_recv_direction(std::uint64_t sid) const {
    return (sid & 0x02U) == 0U || !is_uni_local_initiated(sid);
  }
  // RFC 9000 section 2.1: client-initiated stream IDs have bit 0 clear,
  // server-initiated stream IDs have it set (both bidi and uni).
  bool is_local_initiated(std::uint64_t sid) const {
    return (sid & 0x01U) == (options.is_server ? 1U : 0U);
  }
  bool is_bidirectional(std::uint64_t sid) const {
    return (sid & 0x02U) == 0U;
  }
  // RFC 9000 section 4.6: peer-initiated stream IDs must be below
  // 4 * our advertised stream-count limit for that type.
  Result<void> check_peer_initiated_stream_limit(std::uint64_t sid) const {
    if (is_local_initiated(sid)) return {};
    const std::uint64_t limit = is_bidirectional(sid)
                                    ? options.max_streams_bidi
                                    : options.max_streams_uni;
    if (sid / 4U >= limit) {
      return Error(ErrorCode::kInvalidState,
                   "QUIC: STREAM_STATE_ERROR on stream limit");
    }
    return {};
  }
  void queue_streams_blocked(bool bidi) {
    const std::uint64_t limit = bidi ? options.peer_max_streams_bidi
                                     : options.peer_max_streams_uni;
    const std::uint64_t key = bidi ? 0U : 1U;
    auto it = last_streams_blocked_sent.find(key);
    if (it != last_streams_blocked_sent.end() && it->second == limit) return;
    last_streams_blocked_sent[key] = limit;
    QuicFrame frame;
    frame.type =
        static_cast<std::uint64_t>(QuicFrameType::kStreamsBlocked) +
        (bidi ? 0U : 1U);
    frame.value = limit;
    queue_control_frame(std::move(frame));
    ++streams_blocked_sent;
  }
  Result<void> check_local_initiated_stream_limit(std::uint64_t sid) {
    if (!is_local_initiated(sid)) return {};
    const bool bidi = is_bidirectional(sid);
    const std::uint64_t limit =
        bidi ? options.peer_max_streams_bidi : options.peer_max_streams_uni;
    if (sid / 4U < limit) {
      const std::uint64_t count = sid / 4U + 1U;
      std::uint64_t& highest = bidi ? highest_local_bidi_streams
                                    : highest_local_uni_streams;
      highest = std::max(highest, count);
      return {};
    }
    queue_streams_blocked(bidi);
    ++flow_control_blocked_events;
    return Error(ErrorCode::kInvalidState,
                 "QUIC: STREAMS_BLOCKED on local stream limit");
  }
  std::uint64_t tx_initial_stream_limit(std::uint64_t sid) const {
    if ((sid & 0x02U) != 0U) {
      return options.peer_max_stream_data_uni != 0U
                 ? options.peer_max_stream_data_uni
                 : options.peer_max_stream_data;
    }
    if (is_bidi_local_initiated(sid)) {
      return options.peer_max_stream_data_bidi_remote != 0U
                 ? options.peer_max_stream_data_bidi_remote
                 : options.peer_max_stream_data;
    }
    return options.peer_max_stream_data_bidi_local != 0U
               ? options.peer_max_stream_data_bidi_local
               : options.peer_max_stream_data;
  }
  std::uint64_t rx_initial_stream_limit(std::uint64_t sid) const {
    if ((sid & 0x02U) != 0U) {
      return options.max_stream_data_uni != 0U ? options.max_stream_data_uni
                                               : options.max_stream_data;
    }
    if (is_bidi_local_initiated(sid)) {
      return options.max_stream_data_bidi_local != 0U
                 ? options.max_stream_data_bidi_local
                 : options.max_stream_data;
    }
    return options.max_stream_data_bidi_remote != 0U
               ? options.max_stream_data_bidi_remote
               : options.max_stream_data;
  }
  std::uint64_t tx_stream_limit(std::uint64_t sid) {
    auto it = tx_stream_limits.find(sid);
    if (it == tx_stream_limits.end()) {
      const std::uint64_t lim = tx_initial_stream_limit(sid);
      it = tx_stream_limits.emplace(sid, lim).first;
    }
    return it->second;
  }
  std::uint64_t tx_stream_limit_existing(std::uint64_t sid) const {
    auto it = tx_stream_limits.find(sid);
    return it != tx_stream_limits.end() ? it->second
                                        : tx_initial_stream_limit(sid);
  }
  StreamRx& get_rx(std::uint64_t sid) {
    auto& s = rx[sid];
    if (!s.rx_limit_set) {
      s.rx_limit = rx_initial_stream_limit(sid);
      s.rx_limit_set = true;
    }
    return s;
  }

  explicit Impl(QuicConnectionOptions o)
      : options(std::move(o)), rx_max_data(options.max_data) {
    init_congestion();
    multipath_enabled = options.multipath_enabled;
    local_max_path_id = options.initial_max_path_id;
    peer_max_path_id = options.initial_max_path_id;
    ensure_path(0U).dcid = options.dcid;
    if (options.stateless_reset_token.empty()) {
      options.stateless_reset_token = random_cid_bytes(16U);
    }
    issued_cids.emplace(0U, IssuedCid{options.scid, false,
                                       options.stateless_reset_token});
    peer_cids.push_back(
        PeerCid{0U, options.dcid, options.peer_stateless_reset_token});
    last_rx_dcid_len = options.scid.size();
    next_pn = options.initial_packet_number;
    ecn_active = options.ecn_enabled;
    if (options.enable_pmtud) {
      pmtud.active = true;
      pmtud.low = std::max<std::size_t>(options.max_packet_payload, 1200U);
      const std::size_t configured =
          options.pmtud_max_payload > 0U ? options.pmtud_max_payload : 1472U;
      const std::size_t upper = std::min<std::size_t>(configured, 65527U);
      pmtud.high = std::max(pmtud.low, upper);
      pmtud.complete = pmtud.low >= pmtud.high;
    }
  }

  std::int64_t effective_now(std::int64_t now_ms) const {
    return now_ms < 0 ? steady_ms() : now_ms;
  }

  bool ack_due(std::int64_t ts) const {
    if (!peer_ack_frequency.received) return true;
    if (!ack_eliciting_rx_since_ack) return true;
    const auto& freq = peer_ack_frequency;
    if (ack_reorder_immediate && freq.reordering_threshold > 0U) return true;
    if (ack_eliciting_since_ack > freq.ack_eliciting_threshold) return true;
    const std::int64_t elapsed_us =
        std::max<std::int64_t>(0, ts - first_ack_eliciting_rx_ms) * 1000;
    return elapsed_us >= static_cast<std::int64_t>(freq.max_ack_delay_us);
  }

  std::int64_t compute_pto_ms() const {
    const double granularity =
        static_cast<double>(options.congestion.clock_granularity_ms);
    const double rttvar_term = std::max(4.0 * rttvar_ms, granularity);
    const double pto = smoothed_rtt_ms + rttvar_term +
                       static_cast<double>(options.congestion.max_ack_delay_ms);
    return pto > 0.0 ? static_cast<std::int64_t>(std::llround(pto)) : 1;
  }

  void init_congestion() {
    const double initial_rtt =
        static_cast<double>(std::max(options.rto_ms, std::int64_t{1}));
    latest_rtt_ms = options.rto_ms;
    min_rtt_ms = options.rto_ms;
    smoothed_rtt_ms = initial_rtt;
    rttvar_ms = initial_rtt / 2.0;
    pto_ms = compute_pto_ms();
    cwnd_bytes = std::max<std::uint64_t>(
        2U * options.max_packet_payload,
        options.congestion.initial_cwnd_packets * options.max_packet_payload);
    cubic_cwnd_mss =
        static_cast<double>(cwnd_bytes) /
        static_cast<double>(std::max<std::uint64_t>(
            1U, options.max_packet_payload));
    cubic_w_max_mss = 0.0;
    cubic_k = 0.0;
    cubic_epoch_active = false;

    bbr_state = BbrState::kStartup;
    bbr_cycle_index = 0U;
    bbr_bw_window.clear();
    bbr_max_bw_bps = 0.0;
    bbr_min_rtt_ms = 0;
    bbr_min_rtt_stamp_ms = 0;
    bbr_mode_entered_ms = 0;
    bbr_cycle_end_pn = 0U;
    bbr_startup_round_end_pn = 0U;
    bbr_startup_base_bw = 0.0;
    bbr_rounds_no_growth = 0U;
    bbr2_inflight_hi_bytes = 0U;
    bbr2_max_inflight_bytes = 0U;
    bbr2_inflight_window.clear();
    bbr2_delivered_packets = 0U;
    bbr2_loss_packets = 0U;
    bbr2_ce_packets = 0U;
    bbr2_marked_packets = 0U;
    bbr2_loss_rate = 0.0;
    bbr2_ecn_rate = 0.0;
    bbr2_last_reduce_ms = -1000000;
    delivered_bytes = 0U;
    delivered_time_ms = 0;
    first_sent_time_ms = 0;
    pacing_credit_bytes = 0.0;
    pacing_last_ms = 0;
    pacing_initialized = false;
  }

  // ---------------- BBR and token-bucket pacing helpers ----------------
  bool is_bbr() const noexcept {
    return options.congestion.algorithm == QuicCongestionAlgorithm::kBbr;
  }
  bool is_bbr2() const noexcept {
    return options.congestion.algorithm == QuicCongestionAlgorithm::kBbrV2;
  }
  bool is_bbr_family() const noexcept { return is_bbr() || is_bbr2(); }

  double bbr2_loss_threshold() const noexcept {
    return std::min(0.5, std::max(0.001, options.congestion.bbr2_loss_threshold));
  }
  double bbr2_ecn_threshold() const noexcept {
    return std::min(0.5, std::max(0.0001, options.congestion.bbr2_ecn_threshold));
  }
  double bbr2_beta() const noexcept {
    return std::min(0.95, std::max(0.1, options.congestion.bbr2_beta));
  }
  double bbr2_headroom() const noexcept {
    return std::min(0.5, std::max(0.0, options.congestion.bbr2_inflight_hi_headroom));
  }
  double bbr2_inflight_target_bytes() const {
    const double bdp = bbr_bdp_bytes_value();
    double target = bbr_cwnd_gain_factor() * bdp;
    if (bbr2_inflight_hi_bytes > 0U) {
      target = std::min(
          target,
          static_cast<double>(bbr2_inflight_hi_bytes) * (1.0 - bbr2_headroom()));
    }
    return std::max<double>(target, 4.0 * static_cast<double>(mss_bytes()));
  }
  void bbr2_update_inflight_filter() {
    bbr2_inflight_window.push_back(bytes_in_flight);
    if (bbr2_inflight_window.size() > 10U) bbr2_inflight_window.pop_front();
    bbr2_max_inflight_bytes = *std::max_element(bbr2_inflight_window.begin(),
                                                bbr2_inflight_window.end());
  }
  // BBRv2 inflight_hi reduction on sustained loss or ECN-CE (once per RTT).
  void bbr2_reduce_inflight(std::int64_t now_ms, bool from_ecn) {
    if (!is_bbr2()) return;
    if (from_ecn ? bbr2_ecn_rate < bbr2_ecn_threshold()
                 : bbr2_loss_rate < bbr2_loss_threshold()) {
      return;
    }
    const std::uint64_t floor = 4U * mss_bytes();
    if (now_ms - bbr2_last_reduce_ms < std::max<std::int64_t>(1, pto_ms)) return;
    bbr2_last_reduce_ms = now_ms;
    std::uint64_t hi = bbr2_inflight_hi_bytes;
    const std::uint64_t observed =
        bbr2_max_inflight_bytes > 0U ? bbr2_max_inflight_bytes : bytes_in_flight;
    if (hi == 0U || (observed > 0U && hi > observed)) hi = observed;
    if (hi == 0U) hi = cwnd_bytes;
    hi = std::max<std::uint64_t>(
        floor,
        static_cast<std::uint64_t>(
            std::llround(bbr2_beta() * static_cast<double>(hi))));
    bbr2_inflight_hi_bytes = hi;
    if (from_ecn && bbr_max_bw_bps > 0.0) {
      bbr_max_bw_bps *=
          (1.0 - bbr2_beta() * std::min(0.2, bbr2_ecn_rate));
      // Drop stale samples so the attenuated BtlBw is not immediately undone
      // by the next windowed-max recomputation.
      bbr_bw_window.clear();
    }
    const std::uint64_t target = std::max<std::uint64_t>(
        floor, static_cast<std::uint64_t>(std::llround(
                   static_cast<double>(hi) * (1.0 - bbr2_headroom()))));
    cwnd_bytes = std::min(cwnd_bytes, target);
    if (bbr_state == BbrState::kStartup) {
      bbr_enter_mode(BbrState::kDrain, now_ms);
    }
  }
  // Keep loss/ECN rate estimates scoped to recent packets (~32-64) instead of
  // diluting a congested round with the entire connection history (BBRv2 uses
  // a per-round loss/ECN rate).
  void bbr2_decay_samples() {
    const std::uint64_t total =
        bbr2_delivered_packets + bbr2_loss_packets + bbr2_marked_packets;
    if (total > 64U) {
      bbr2_delivered_packets /= 2U;
      bbr2_loss_packets /= 2U;
      bbr2_ce_packets /= 2U;
      bbr2_marked_packets /= 2U;
    }
  }

  void bbr2_on_loss_sample(std::uint64_t lost_packets, std::int64_t now_ms) {
    if (!is_bbr2() || lost_packets == 0U) return;
    bbr2_decay_samples();
    bbr2_loss_packets += lost_packets;
    // Loss fraction over the recent packet window (BBRv2 tracks loss rate per
    // round rather than over the whole connection history).
    const double total = std::max<double>(
        1.0, static_cast<double>(bbr2_delivered_packets + bbr2_loss_packets));
    bbr2_loss_rate = std::min(
        1.0, static_cast<double>(bbr2_loss_packets) / total);
    if (bbr2_loss_rate >= bbr2_loss_threshold()) {
      bbr2_reduce_inflight(now_ms, false);
    }
  }
  void bbr2_on_ecn_sample(std::uint64_t ce_packets, std::uint64_t marked_packets,
                          std::int64_t now_ms) {
    if (!is_bbr2() || marked_packets == 0U || ce_packets == 0U) return;
    bbr2_decay_samples();
    bbr2_ce_packets += ce_packets;
    bbr2_marked_packets += marked_packets;
    bbr2_ecn_rate = std::min(
        1.0, static_cast<double>(bbr2_ce_packets) /
                 static_cast<double>(std::max<std::uint64_t>(
                     1U, bbr2_marked_packets)));
    if (bbr2_ecn_rate >= bbr2_ecn_threshold()) {
      bbr2_reduce_inflight(now_ms, true);
    }
  }
  void bbr2_on_ack(std::uint64_t acked_total_bytes) {
    if (!is_bbr2()) return;
    bbr2_decay_samples();
    bbr2_update_inflight_filter();
    bbr2_delivered_packets +=
        acked_total_bytes / std::max<std::uint64_t>(1U, mss_bytes());
    if (bbr_state == BbrState::kProbeBw && bbr_cycle_index == 0U &&
        bbr2_loss_rate <= bbr2_loss_threshold() &&
        bbr2_ecn_rate <= bbr2_ecn_threshold()) {
      // Up-probe: grow inflight_hi while the path shows no loss or ECN-CE,
      // bounded by a 2 * cwnd_gain * BDP ceiling.
      const std::uint64_t growth = std::max<std::uint64_t>(
          mss_bytes(), acked_total_bytes / 2U);
      const std::uint64_t max_hi = std::max<std::uint64_t>(
          bbr2_max_inflight_bytes,
          static_cast<std::uint64_t>(std::llround(
              2.0 * bbr_cwnd_gain_factor() * bbr_bdp_bytes_value())));
      const std::uint64_t candidate = std::max<std::uint64_t>(
          bbr2_max_inflight_bytes, cwnd_bytes) + growth;
      bbr2_inflight_hi_bytes = std::max<std::uint64_t>(
          bbr2_inflight_hi_bytes, std::min(max_hi, candidate));
    }
    const std::uint64_t cap = static_cast<std::uint64_t>(
        std::llround(bbr2_inflight_target_bytes()));
    cwnd_bytes = std::min(cwnd_bytes, std::max(4U * mss_bytes(), cap));
  }

  std::uint64_t mss_bytes() const noexcept {
    return std::max<std::uint64_t>(1U, options.max_packet_payload);
  }

  double bbr_startup_gain() const noexcept {
    return std::min(10.0, std::max(1.0, options.congestion.bbr_startup_pacing_gain));
  }

  double bbr_cwnd_gain_factor() const noexcept {
    return std::max(1.0, options.congestion.bbr_cwnd_gain);
  }

  double bbr_bw_bps() const noexcept {
    if (bbr_max_bw_bps > 0.0) return bbr_max_bw_bps;
    // Before the first delivery sample, seed BtlBw with initial cwnd / initial RTT.
    const double rtt_s =
        static_cast<double>(std::max(options.rto_ms, std::int64_t{1})) / 1000.0;
    return static_cast<double>(options.congestion.initial_cwnd_packets *
                               options.max_packet_payload) /
           rtt_s;
  }

  std::int64_t bbr_effective_min_rtt_ms() const noexcept {
    if (bbr_min_rtt_ms > 0) return bbr_min_rtt_ms;
    return std::max<std::int64_t>(1, min_rtt_ms);
  }

  double bbr_bdp_bytes_value() const {
    return bbr_bw_bps() * static_cast<double>(bbr_effective_min_rtt_ms()) / 1000.0;
  }

  double bbr_pacing_gain() const noexcept {
    static constexpr double kProbeBwGains[8] = {1.25, 0.75, 1.0, 1.0,
                                                1.0,  1.0,  1.0, 1.0};
    switch (bbr_state) {
      case BbrState::kStartup:
        return bbr_startup_gain();
      case BbrState::kDrain:
        return 1.0 / bbr_startup_gain();
      case BbrState::kProbeBw:
        return kProbeBwGains[bbr_cycle_index % 8U];
      case BbrState::kProbeRtt:
        return 1.0;
    }
    return 1.0;
  }

  double bbr_pacing_rate_bps() const {
    return bbr_pacing_gain() * bbr_bw_bps();
  }

  double pacing_bucket_capacity() const noexcept {
    return std::max<double>(static_cast<double>(cwnd_bytes),
                            10.0 * static_cast<double>(mss_bytes()));
  }

  void update_pacing(std::int64_t now_ms) {
    if (!pacing_initialized) {
      pacing_initialized = true;
      pacing_last_ms = now_ms;
      pacing_credit_bytes = pacing_bucket_capacity();
      return;
    }
    if (now_ms <= pacing_last_ms) {
      if (now_ms < pacing_last_ms) pacing_last_ms = now_ms;
      return;
    }
    const double dt_ms = static_cast<double>(now_ms - pacing_last_ms);
    pacing_credit_bytes =
        std::min(pacing_bucket_capacity(),
                 pacing_credit_bytes + (bbr_pacing_rate_bps() / 1000.0) * dt_ms);
    pacing_last_ms = now_ms;
  }

  bool pacing_allows(std::size_t est_packet_bytes, std::int64_t now_ms) {
    if (!is_bbr_family()) return true;
    update_pacing(now_ms);
    return pacing_credit_bytes + 1e-6 >= static_cast<double>(est_packet_bytes);
  }

  void charge_pacing(std::size_t packet_bytes) {
    if (!is_bbr_family()) return;
    pacing_credit_bytes =
        std::max(0.0, pacing_credit_bytes - static_cast<double>(packet_bytes));
  }

  void bbr_enter_mode(BbrState mode, std::int64_t now_ms) {
    bbr_state = mode;
    bbr_mode_entered_ms = now_ms;
    bbr_cycle_end_pn = largest_sent_pn;
    bbr_startup_round_end_pn = largest_sent_pn;
    if (mode == BbrState::kProbeBw) bbr_cycle_index = 0U;
    if (mode == BbrState::kProbeRtt) {
      cwnd_bytes = 4U * mss_bytes();
    }
    in_slow_start = (mode == BbrState::kStartup);
  }

  void on_bbr_rtt_sample(std::int64_t rtt_ms, std::int64_t now_ms) {
    if (rtt_ms <= 0) rtt_ms = 1;
    // Only strict improvements refresh the stamp; periodic ProbeRTT handles
    // refreshing MinRtt once the window ages out (avoids starving ProbeRTT).
    if (bbr_min_rtt_ms == 0 || rtt_ms < bbr_min_rtt_ms) {
      bbr_min_rtt_ms = rtt_ms;
      bbr_min_rtt_stamp_ms = now_ms;
    }
  }

  void on_bbr_ack(const SentFrame* sample_frame,
                  std::uint64_t acked_total_bytes, std::int64_t now_ms,
                  bool rtt_sampled, std::uint64_t largest_acked_pn) {
    delivered_bytes += acked_total_bytes;
    if (acked_total_bytes > 0U) delivered_time_ms = now_ms;
    if (rtt_sampled) on_bbr_rtt_sample(latest_rtt_ms, now_ms);

    if (sample_frame != nullptr) {
      const double send_elapsed_ms =
          std::max(0.0, static_cast<double>(sample_frame->sent_at_ms -
                                            sample_frame->first_sent_at_send_ms));
      const double ack_elapsed_ms = std::max(
          0.0, static_cast<double>(now_ms - sample_frame->delivered_time_at_send_ms));
      const double interval_ms = std::max(send_elapsed_ms, ack_elapsed_ms);
      const double delta_bytes = static_cast<double>(
          delivered_bytes >= sample_frame->delivered_at_send
              ? delivered_bytes - sample_frame->delivered_at_send
              : 0U);
      if (interval_ms >= 1.0 && delta_bytes > 0.0) {
        const double sample_bw = delta_bytes * 1000.0 / interval_ms;
        bbr_bw_window.push_back(sample_bw);
        if (bbr_bw_window.size() > 10U) bbr_bw_window.pop_front();
        bbr_max_bw_bps =
            *std::max_element(bbr_bw_window.begin(), bbr_bw_window.end());
      }
    }

    const std::uint64_t min_cwnd = 4U * mss_bytes();
    // Periodic RTprop re-probe from Drain or ProbeBW once MinRtt ages out.
    const std::int64_t probe_rtt_interval = std::max<std::int64_t>(
        50, options.congestion.bbr_probe_rtt_interval_ms);
    if ((bbr_state == BbrState::kProbeBw || bbr_state == BbrState::kDrain) &&
        bbr_min_rtt_stamp_ms > 0 &&
        now_ms - bbr_min_rtt_stamp_ms >= probe_rtt_interval) {
      bbr_enter_mode(BbrState::kProbeRtt, now_ms);
      return;
    }
    // Snapshot the state on entry so a freshly entered mode is never skipped
    // within the same ACK; transitions are observable on subsequent ACKs.
    switch (bbr_state) {
      case BbrState::kStartup: {
        if (bbr_startup_base_bw <= 0.0) {
          bbr_startup_base_bw = bbr_max_bw_bps;
          bbr_startup_round_end_pn = largest_sent_pn;
        }
        // A round completes only after new packets were sent past the prior
        // round boundary and the ACK reaches that boundary (deduplicates
        // duplicate ACKs of the same round).
        if (largest_acked_pn >= bbr_startup_round_end_pn &&
            largest_sent_pn > bbr_startup_round_end_pn) {
          if (bbr_max_bw_bps >= bbr_startup_base_bw * 1.25) {
            bbr_startup_base_bw = bbr_max_bw_bps;
            bbr_rounds_no_growth = 0U;
          } else {
            ++bbr_rounds_no_growth;
          }
          bbr_startup_round_end_pn = largest_sent_pn;
        }
        const std::uint64_t target = std::max<std::uint64_t>(
            min_cwnd,
            static_cast<std::uint64_t>(
                std::llround(bbr_cwnd_gain_factor() * bbr_bdp_bytes_value())));
        cwnd_bytes = std::max(cwnd_bytes, target);
        if (bbr_rounds_no_growth >= 3U) {
          bbr_enter_mode(BbrState::kDrain, now_ms);
        }
        break;
      }
      case BbrState::kDrain: {
        if (bytes_in_flight <= static_cast<std::uint64_t>(
                                   std::llround(bbr_bdp_bytes_value()))) {
          bbr_enter_mode(BbrState::kProbeBw, now_ms);
          cwnd_bytes = std::max(
              cwnd_bytes,
              static_cast<std::uint64_t>(
                  std::llround(bbr_cwnd_gain_factor() * bbr_bdp_bytes_value())));
        }
        break;
      }
      case BbrState::kProbeBw: {
        if (largest_acked_pn >= bbr_cycle_end_pn &&
            largest_sent_pn > bbr_cycle_end_pn) {
          bbr_cycle_index = static_cast<std::uint8_t>((bbr_cycle_index + 1U) % 8U);
          bbr_cycle_end_pn = largest_sent_pn;
        }
        const std::uint64_t target = std::max<std::uint64_t>(
            min_cwnd,
            static_cast<std::uint64_t>(
                std::llround(bbr_cwnd_gain_factor() * bbr_bdp_bytes_value())));
        cwnd_bytes = std::max(cwnd_bytes, target);
        break;
      }
      case BbrState::kProbeRtt: {
        cwnd_bytes = min_cwnd;
        const std::int64_t hold_ms =
            std::max<std::int64_t>(50, bbr_effective_min_rtt_ms());
        if (now_ms - bbr_mode_entered_ms >= hold_ms &&
            bytes_in_flight <= min_cwnd) {
          bbr_min_rtt_ms = std::max<std::int64_t>(1, latest_rtt_ms);
          bbr_min_rtt_stamp_ms = now_ms;
          bbr_enter_mode(BbrState::kProbeBw, now_ms);
          cwnd_bytes = std::max(
              cwnd_bytes,
              static_cast<std::uint64_t>(
                  std::llround(bbr_cwnd_gain_factor() * bbr_bdp_bytes_value())));
        }
        break;
      }
    }
    in_slow_start = (bbr_state == BbrState::kStartup);
  }

  // RFC 9002 section 5.3 RTT estimation. `ack_delay_raw` is scaled by
  // 2^peer_ack_delay_exponent microseconds (RFC 9000 section 18.2) and ignored
  // when the decoded delay exceeds the peer's advertised max_ack_delay.
  void on_rtt_sample(std::int64_t latest_rtt, std::uint64_t ack_delay_raw) {
    const unsigned shift =
        std::min<unsigned>(options.peer_ack_delay_exponent, 20U);
    const std::uint64_t max_raw = std::uint64_t{1} << (50U - shift);
    const std::uint64_t capped = std::min(ack_delay_raw, max_raw);
    std::int64_t ack_delay_ms =
        static_cast<std::int64_t>((capped << shift) / 1000ULL);
    if (ack_delay_ms > static_cast<std::int64_t>(
                           std::min<std::uint64_t>(
                               options.peer_max_ack_delay_ms, 16383U))) {
      ack_delay_ms = 0;
    }
    latest_rtt_ms = latest_rtt;
    min_rtt_ms = std::min(min_rtt_ms, latest_rtt);
    std::int64_t adjusted_rtt = latest_rtt;
    if (min_rtt_ms + ack_delay_ms <= latest_rtt) {
      adjusted_rtt = latest_rtt - ack_delay_ms;
    }
    const double adjusted = static_cast<double>(adjusted_rtt);
    if (!has_rtt_sample) {
      smoothed_rtt_ms = adjusted;
      rttvar_ms = adjusted / 2.0;
      has_rtt_sample = true;
    } else {
      rttvar_ms =
          0.75 * rttvar_ms + 0.25 * std::fabs(smoothed_rtt_ms - adjusted);
      smoothed_rtt_ms = 0.875 * smoothed_rtt_ms + 0.125 * adjusted;
    }
    pto_ms = compute_pto_ms();
  }

  // Congestion event: RFC 9002 section 7.3.3 (NewReno) or RFC 9438 section 4.7
  // (CUBIC multiplicative decrease by beta and epoch reset).
  double cubic_beta_factor() const noexcept {
    return std::min(0.95, std::max(0.1, options.congestion.cubic_beta));
  }

  void on_congestion_event(std::int64_t now_ms, bool from_loss = true) {
    // RFC 9002 section 7.4.2: a loss detected in the same round trip as an
    // ECN-CE increase does not cause an additional congestion event.
    if (from_loss && ecn_loss_suppress_until_ms > now_ms) return;
    if (in_recovery) return;
    const std::uint64_t mss =
        std::max<std::uint64_t>(1U, options.max_packet_payload);
    if (options.congestion.algorithm == QuicCongestionAlgorithm::kCubic) {
      const double beta = cubic_beta_factor();
      cubic_w_max_mss =
          static_cast<double>(cwnd_bytes) / static_cast<double>(mss);
      cubic_cwnd_mss =
          std::max(2.0, cubic_w_max_mss * beta);
      cwnd_bytes = static_cast<std::uint64_t>(
          std::llround(cubic_cwnd_mss * static_cast<double>(mss)));
      cubic_k = std::cbrt(cubic_w_max_mss * (1.0 - beta) / kCubicC);
      cubic_epoch_active = false;
    } else if (is_bbr_family()) {
      // BBR models bottleneck bandwidth rather than halving on loss; loss in
      // Startup signals a full pipe and exits Startup into Drain. BBRv2 also
      // bounds inflight_hi when loss/ECN exceeds its threshold.
      bbr2_reduce_inflight(now_ms, !from_loss);
      if (bbr_state == BbrState::kStartup) {
        bbr_enter_mode(BbrState::kDrain, now_ms);
      }
      in_recovery = true;
      recovery_start_ms = now_ms;
      largest_sent_before_loss = largest_sent_pn;
      ++congestion_events;
      return;
    } else {
      cwnd_bytes = std::max<std::uint64_t>(2U * options.max_packet_payload,
                                           cwnd_bytes / 2U);
    }
    in_slow_start = false;
    in_recovery = true;
    recovery_start_ms = now_ms;
    largest_sent_before_loss = largest_sent_pn;
    ++congestion_events;
    if (!from_loss) {
      // Suppress loss-driven congestion events for one RTT (RFC 9002 7.4.2).
      ecn_loss_suppress_until_ms =
          now_ms + std::max<std::int64_t>(1, pto_ms);
    }
  }

  // RFC 9438 congestion avoidance ACK processing. The window approaches the
  // target W(t) = max(W_cubic(t), W_est(t)) with gain proportional to the share
  // of window acknowledged, so that one RTT of acknowledgements moves cwnd
  // towards W(t) by roughly (W(t) - cwnd). Window stays constant in recovery.
  void on_cubic_ack(std::uint64_t acked_bytes, std::int64_t now_ms) {
    const double mss = static_cast<double>(
        std::max<std::uint64_t>(1U, options.max_packet_payload));
    if (in_slow_start) {
      cwnd_bytes += acked_bytes;
      cubic_cwnd_mss = static_cast<double>(cwnd_bytes) / mss;
      cubic_epoch_active = false;
      return;
    }
    if (in_recovery || acked_bytes == 0U) return;
    if (!cubic_epoch_active) {
      cubic_epoch_active = true;
      cubic_epoch_start_ms = now_ms;
      if (cubic_w_max_mss <= 0.0) cubic_w_max_mss = cubic_cwnd_mss;
      cubic_k = std::cbrt(cubic_w_max_mss * (1.0 - cubic_beta_factor()) /
                          kCubicC);
    }
    const double beta = cubic_beta_factor();
    const double t =
        std::max(0.0, static_cast<double>(now_ms - cubic_epoch_start_ms) / 1000.0);
    const double dt = t - cubic_k;
    const double w_cubic = kCubicC * dt * dt * dt + cubic_w_max_mss;
    // W_est(t) = W_max*beta + [3*(1-beta)/(1+beta)] * t / RTT (RFC 9438 4.3).
    const double rtt_s = std::max(1.0, smoothed_rtt_ms) / 1000.0;
    const double w_est = cubic_w_max_mss * beta +
                         (3.0 * (1.0 - beta) / (1.0 + beta)) * (t / rtt_s);
    const double target = std::max(w_cubic, w_est);
    if (target <= cubic_cwnd_mss) return;
    const double share = static_cast<double>(acked_bytes) /
                         static_cast<double>(std::max<std::uint64_t>(1U,
                                                                    cwnd_bytes));
    cubic_cwnd_mss += (target - cubic_cwnd_mss) * share;
    if (cubic_cwnd_mss > target) cubic_cwnd_mss = target;
    cwnd_bytes = static_cast<std::uint64_t>(
        std::llround(cubic_cwnd_mss * static_cast<double>(mss)));
  }

  std::size_t estimate_packet_size(std::size_t frame_bytes) const {
    const std::size_t pn_len = quic_packet_number_length(next_pn, 0U);
    return 1U + options.dcid.size() + pn_len + frame_bytes + kQuicAeadTagSize;
  }

  std::int64_t send_timestamp(std::int64_t now_ms) const {
    return effective_now(now_ms < 0 ? (activity_seen ? last_activity_ms : -1)
                                    : now_ms);
  }

  void record_cid_frame(const QuicFrame& frame, std::uint64_t pn,
                        std::int64_t now_ms) {
    const auto kNew =
        static_cast<std::uint64_t>(QuicFrameType::kNewConnectionId);
    const auto kRetire =
        static_cast<std::uint64_t>(QuicFrameType::kRetireConnectionId);
    if (frame.type != kNew && frame.type != kRetire) return;
    PendingCidFrame entry;
    entry.packet_number = pn;
    entry.frame = frame;
    entry.sent_at_ms = now_ms;
    unacked_cid_frames.push_back(std::move(entry));
  }

  void record_stream_control_frame(const QuicFrame& frame, std::uint64_t pn,
                                   std::int64_t now_ms) {
    const auto kReset =
        static_cast<std::uint64_t>(QuicFrameType::kResetStream);
    const auto kStop =
        static_cast<std::uint64_t>(QuicFrameType::kStopSending);
    if (frame.type != kReset && frame.type != kStop) return;
    PendingStreamControl entry;
    entry.packet_number = pn;
    entry.frame = frame;
    entry.sent_at_ms = now_ms;
    unacked_stream_frames.push_back(std::move(entry));
  }

  Result<std::vector<std::string>> emit_frame(const QuicFrame& frame,
                                              bool track_cid = true,
                                              std::int64_t now_ms = -1) {
    auto encoded = quic_encode_frame(frame);
    if (!encoded) return encoded.error();
    std::string payload = std::move(encoded.value());
    QuicHeader header;
    header.long_header = false;
    const PathState* send_path = find_path(send_path_id);
    last_emit_path_id = send_path_id;
    header.dcid = (send_path != nullptr && send_path_id != 0U &&
                   !send_path->dcid.empty())
                      ? send_path->dcid
                      : options.dcid;
    header.key_phase = write_phase;
    const std::uint64_t pn = next_pn++;
    header.packet_number = pn;
    if (track_cid) {
      const std::int64_t ts = send_timestamp(now_ms);
      record_cid_frame(frame, pn, ts);
      record_stream_control_frame(frame, pn, ts);
    }
    if (ecn_active) sent_pn_ecn[pn] = QuicEcnCodepoint::kEct0;
    if (sent_pn_ecn.size() > 4096U) {
      const std::uint64_t cutoff = pn > 4096U ? pn - 4096U : 0U;
      for (auto it = sent_pn_ecn.begin();
           it != sent_pn_ecn.end() && it->first < cutoff;) {
        it = sent_pn_ecn.erase(it);
      }
    }
    const std::size_t pn_len = quic_packet_number_length(pn, 0U);
    // RFC 9001 section 5.4: header protection samples 16 bytes starting at
    // pn_offset + 4, so pn_len + payload must be at least 4 bytes (PADDING).
    if (pn_len + payload.size() < 4U) {
      payload.append(4U - pn_len - payload.size(), '\0');
    }
    auto encoded_header =
        quic_encode_header(header, pn_len, payload.size());
    if (!encoded_header) return encoded_header.error();
    auto packet = quic_protect_packet(
        options.write_keys, false, encoded_header.value().bytes,
        encoded_header.value().pn_offset, pn_len, pn, payload);
    if (!packet) return packet.error();
    std::vector<std::string> out;
    out.push_back(std::move(packet.value()));
    return out;
  }

  void record_sent(const std::string& packet, const QuicFrame& frame,
                   std::int64_t now_ms, bool is_retransmission) {
    SentFrame record;
    record.packet_number = next_pn - 1U;
    record.stream_id = frame.stream_id;
    record.offset = frame.offset;
    record.data = frame.data;
    record.fin = frame.fin;
    record.sent_at_ms = now_ms;
    record.packet_size = packet.size();
    record.is_retransmission = is_retransmission;
    record.path_id = send_path_id;
    if (is_bbr_family()) {
      if (unacked.empty()) {
        first_sent_time_ms = now_ms;
        delivered_time_ms = now_ms;
      }
      record.delivered_at_send = delivered_bytes;
      record.delivered_time_at_send_ms = delivered_time_ms;
    record.first_sent_at_send_ms = first_sent_time_ms;
  }
  record.ecn_sent = ecn_active ? QuicEcnCodepoint::kEct0
                               : QuicEcnCodepoint::kNotEct;
  largest_sent_pn = std::max(largest_sent_pn, record.packet_number);
    unacked.push_back(std::move(record));
    bytes_in_flight += packet.size();
    if (is_bbr2()) bbr2_update_inflight_filter();
    if (multipath_enabled) {
      path_on_send(send_path_id, packet.size(), frame.data.size());
    }
    tx[frame.stream_id].offset += static_cast<std::uint64_t>(frame.data.size());
    bytes_sent += static_cast<std::uint64_t>(frame.data.size());
  }

  // Emits STREAM frames up to the congestion window and peer flow-control
  // credit. Returns bytes consumed from `data`; when `data` is empty and `fin`
  // is true it emits an empty FIN (if credit/cwnd allow).
  Result<std::size_t> emit_stream_data(std::uint64_t stream_id,
                                       std::string_view data, bool fin,
                                       std::int64_t now_ms,
                                       std::vector<std::string>& out) {
    const std::size_t max_chunk = options.max_packet_payload - 64U;
    const std::uint64_t stream_lim = tx_stream_limit(stream_id);
    std::size_t pos = 0U;
    if (data.empty()) {
      if (!fin) return 0U;
      // A 0-byte FIN at offset <= limit is legal (final size does not exceed it).
      if (tx[stream_id].offset > stream_lim) {
        ++flow_control_blocked_events;
        return 0U;
      }
      QuicFrame frame;
      frame.type = static_cast<std::uint64_t>(QuicFrameType::kStream) |
                   kQuicStreamBitOff | kQuicStreamBitLen | kQuicStreamBitFin;
      frame.stream_id = stream_id;
      frame.offset = tx[stream_id].offset;
      frame.fin = true;
      auto encoded = quic_encode_frame(frame);
      if (!encoded) return encoded.error();
      const std::size_t est =
          estimate_packet_size(encoded.value().size());
      if (multipath_enabled && !path_cwnd_allows(est)) {
        const std::uint64_t next = choose_path_for_send();
        const PathState* next_path = find_path(next);
        if (next != send_path_id && next_path != nullptr &&
            next_path->bytes_in_flight + est <= next_path->cwnd_bytes) {
          send_path_id = next;
        }
      }
      if (bytes_in_flight + est > cwnd_bytes ||
          !path_cwnd_allows(est) || !pacing_allows(est, now_ms)) {
        return 0U;
      }
      auto emitted = emit_frame(frame);
      if (!emitted) return emitted.error();
      charge_pacing(emitted.value().front().size());
      record_sent(emitted.value().front(), frame, now_ms, false);
      out.insert(out.end(), emitted.value().begin(), emitted.value().end());
      return 0U;
    }
    while (pos < data.size()) {
      const std::uint64_t stream_rem =
          stream_lim > tx[stream_id].offset
              ? stream_lim - tx[stream_id].offset
              : 0U;
      const std::uint64_t conn_rem =
          options.peer_max_data > bytes_sent
              ? options.peer_max_data - bytes_sent
              : 0U;
      const std::uint64_t flow_rem = std::min(stream_rem, conn_rem);
      if (flow_rem == 0U) {
        // Signal blockage once per limit value so peers that lost a credit
        // frame can re-advertise MAX_DATA / MAX_STREAM_DATA (RFC 9000 4.6).
        if (stream_rem <= conn_rem) {
          auto it = last_stream_blocked_sent.find(stream_id);
          if (it == last_stream_blocked_sent.end() || it->second != stream_lim) {
            last_stream_blocked_sent[stream_id] = stream_lim;
            QuicFrame blocked;
            blocked.type =
                static_cast<std::uint64_t>(QuicFrameType::kStreamDataBlocked);
            blocked.stream_id = stream_id;
            blocked.value = stream_lim;
            queue_control_frame(std::move(blocked));
          }
        } else if (!last_data_blocked_sent.has_value() ||
                   last_data_blocked_sent.value() != options.peer_max_data) {
          last_data_blocked_sent = options.peer_max_data;
          QuicFrame blocked;
          blocked.type = static_cast<std::uint64_t>(QuicFrameType::kDataBlocked);
          blocked.value = options.peer_max_data;
          queue_control_frame(std::move(blocked));
        }
        ++flow_control_blocked_events;
        break;
      }
      const std::size_t flow_chunk =
          flow_rem < static_cast<std::uint64_t>(max_chunk)
              ? static_cast<std::size_t>(flow_rem)
              : max_chunk;
      const std::size_t chunk =
          std::min(flow_chunk, data.size() - pos);
      const bool last = pos + chunk == data.size();
      QuicFrame frame;
      frame.type = static_cast<std::uint64_t>(QuicFrameType::kStream) |
                   kQuicStreamBitOff | kQuicStreamBitLen |
                   (fin && last ? kQuicStreamBitFin : 0U);
      frame.stream_id = stream_id;
      frame.offset = tx[stream_id].offset;
      frame.fin = fin && last;
      frame.data.assign(data.substr(pos, chunk));
      auto encoded = quic_encode_frame(frame);
      if (!encoded) return encoded.error();
      const std::size_t est =
          estimate_packet_size(encoded.value().size());
      if (multipath_enabled && !path_cwnd_allows(est)) {
        const std::uint64_t next = choose_path_for_send();
        const PathState* next_path = find_path(next);
        if (next != send_path_id && next_path != nullptr &&
            next_path->bytes_in_flight + est <= next_path->cwnd_bytes) {
          send_path_id = next;
        }
      }
      if (bytes_in_flight + est > cwnd_bytes ||
          !path_cwnd_allows(est) || !pacing_allows(est, now_ms)) {
        break;
      }
      auto emitted = emit_frame(frame);
      if (!emitted) return emitted.error();
      charge_pacing(emitted.value().front().size());
      record_sent(emitted.value().front(), frame, now_ms, false);
      out.insert(out.end(), emitted.value().begin(), emitted.value().end());
      pos += chunk;
    }
    return pos;
  }

  // Queues a control frame, coalescing superseded flow-control window updates
  // so stale smaller limits never overwrite fresher ones on the wire.
  void queue_control_frame(QuicFrame frame) {
    const auto kMaxData = static_cast<std::uint64_t>(QuicFrameType::kMaxData);
    const auto kMaxStreamData =
        static_cast<std::uint64_t>(QuicFrameType::kMaxStreamData);
    const auto kMaxStreams =
        static_cast<std::uint64_t>(QuicFrameType::kMaxStreams);
    const bool is_max_streams =
        frame.type == kMaxStreams || frame.type == kMaxStreams + 1U;
    if (frame.type == kMaxData || frame.type == kMaxStreamData ||
        is_max_streams) {
      std::vector<QuicFrame> kept;
      kept.reserve(pending_control.size());
      for (auto& existing : pending_control) {
        const bool same_target =
            frame.type == kMaxData ||
            (frame.type == kMaxStreamData &&
             existing.stream_id == frame.stream_id) ||
            (is_max_streams && existing.type == frame.type);
        const bool superseded =
            same_target && existing.type == frame.type &&
            existing.value <= frame.value;
        if (!superseded) kept.push_back(std::move(existing));
      }
      pending_control = std::move(kept);
      if (frame.type == kMaxData) {
        ++max_data_updates_sent;
      } else if (is_max_streams) {
        ++max_streams_updates_sent;
      } else {
        ++max_stream_data_updates_sent;
      }
    }
    pending_control.push_back(std::move(frame));
  }

  // Advertises new RX window limits based on bytes consumed by the application
  // (read_stream), never on unread buffered bytes. Keeps at least half of the
  // initial window available before granting credit.
  void update_flow_credit(std::uint64_t stream_id, StreamRx* state) {
    const std::uint64_t stream_window = rx_initial_stream_limit(stream_id);
    if (state != nullptr && stream_window > 0U) {
      if (state->rx_limit - std::min(state->rx_limit, state->consumed) <
          stream_window / 2U) {
        const std::uint64_t new_limit = state->consumed + stream_window;
        if (new_limit > state->rx_limit) {
          state->rx_limit = new_limit;
          QuicFrame credit;
          credit.type =
              static_cast<std::uint64_t>(QuicFrameType::kMaxStreamData);
          credit.stream_id = stream_id;
          credit.value = new_limit;
          queue_control_frame(std::move(credit));
        }
      }
    }
    if (options.max_data > 0U &&
        (rx_max_data > bytes_consumed
             ? rx_max_data - bytes_consumed
             : 0U) < options.max_data / 2U) {
      const std::uint64_t new_limit = bytes_consumed + options.max_data;
      if (new_limit > rx_max_data) {
        rx_max_data = new_limit;
        QuicFrame credit;
        credit.type = static_cast<std::uint64_t>(QuicFrameType::kMaxData);
        credit.value = new_limit;
        queue_control_frame(std::move(credit));
      }
    }
  }

  // Flushes queued STREAM data per stream, skipping streams that are blocked
  // on their own flow-control credit or cwnd so they never stall other streams.
  Result<void> flush_pending_streams(std::int64_t now_ms,
                                     std::vector<std::string>& out) {
    for (auto it = pending_stream.begin(); it != pending_stream.end();) {
      auto& q = it->second;
      while (!q.empty()) {
        PendingStream& pending = q.front();
        const bool was_empty_fin = pending.data.empty() && pending.fin;
        const std::size_t before = out.size();
        auto consumed =
            emit_stream_data(it->first, pending.data, pending.fin, now_ms, out);
        if (!consumed) return consumed.error();
        if (was_empty_fin) {
          if (out.size() > before) {
            q.pop_front();
            continue;
          }
          break;
        }
        if (consumed.value() >= pending.data.size()) {
          q.pop_front();
          continue;
        }
        pending.data.erase(0U, consumed.value());
        break;
      }
      if (q.empty()) {
        it = pending_stream.erase(it);
      } else {
        ++it;
      }
    }
    return {};
  }

  // RFC 9002 sections 5.3, 6.1 and 7.3.2: ACK processing, RTT sampling,
  // packet/time threshold loss detection and congestion window growth.
  void on_ack_received(const QuicFrame& frame, std::int64_t now_ms) {
    const bool path_ack =
        frame.type == static_cast<std::uint64_t>(QuicFrameType::kPathAck) ||
        frame.type == static_cast<std::uint64_t>(QuicFrameType::kPathAckEcn);
    // RFC 9000 section 13.4.2.1: validate ECN counts for newly acknowledged
    // packets and react to an ECN-CE increase (RFC 9002 section 7.4.1).
    if (!has_acked_pn_for_ecn || frame.largest_ack > last_acked_pn_for_ecn) {
      const bool first_ack = !has_acked_pn_for_ecn;
      has_acked_pn_for_ecn = true;
      std::uint64_t newly_acked_ect0 = 0U;
      std::uint64_t newly_acked_ect1 = 0U;
      std::vector<std::uint64_t> acked_pns;
      for (const auto& entry : sent_pn_ecn) {
        if (!first_ack && entry.first <= last_acked_pn_for_ecn) {
          continue;
        }
        for (const auto& range : frame.ack_ranges) {
          const std::uint64_t low =
              range.largest >= range.ack_range_length
                  ? range.largest - range.ack_range_length
                  : 0U;
          if (entry.first >= low && entry.first <= range.largest) {
            if (entry.second == QuicEcnCodepoint::kEct0) ++newly_acked_ect0;
            else if (entry.second == QuicEcnCodepoint::kEct1) {
              ++newly_acked_ect1;
            }
            acked_pns.push_back(entry.first);
            break;
          }
        }
      }
      if (frame.type == static_cast<std::uint64_t>(QuicFrameType::kAckEcn) ||
          frame.type == static_cast<std::uint64_t>(QuicFrameType::kPathAckEcn)) {
        const bool valid_no_regress =
            frame.ecn_ect0 >= ecn_ect0_acked &&
            frame.ecn_ect1 >= ecn_ect1_acked &&
            frame.ecn_ce >= ecn_ce_acked;
        const std::uint64_t ect0_delta =
            valid_no_regress ? frame.ecn_ect0 - ecn_ect0_acked : 0U;
        const std::uint64_t ect1_delta =
            valid_no_regress ? frame.ecn_ect1 - ecn_ect1_acked : 0U;
        const std::uint64_t ce_delta =
            valid_no_regress ? frame.ecn_ce - ecn_ce_acked : 0U;
        const bool valid_ect0 = newly_acked_ect0 == 0U ||
                                ect0_delta + ce_delta >= newly_acked_ect0;
        const bool valid_ect1 = newly_acked_ect1 == 0U ||
                                ect1_delta + ce_delta >= newly_acked_ect1;
        if (ecn_active && valid_no_regress && valid_ect0 && valid_ect1) {
          ecn_ect0_acked = frame.ecn_ect0;
          ecn_ect1_acked = frame.ecn_ect1;
          ecn_ce_acked = frame.ecn_ce;
          if (ce_delta > 0U) {
            bbr2_on_ecn_sample(ce_delta, ect0_delta + ect1_delta + ce_delta,
                               now_ms);
          }
          if (ce_delta > 0U &&
              (!has_ecn_event ||
               now_ms - ecn_last_event_ms >=
                   std::max<std::int64_t>(1, pto_ms))) {
            on_congestion_event(now_ms, false);
            ecn_last_event_ms = now_ms;
            has_ecn_event = true;
            ++ecn_congestion_events;
          }
        } else {
          ecn_active = false;
        }
      } else if (ecn_active &&
                 (newly_acked_ect0 > 0U || newly_acked_ect1 > 0U)) {
        // Peer acknowledged ECT-marked packets without reporting ECN counts.
        ecn_active = false;
      }
      for (std::uint64_t pn : acked_pns) sent_pn_ecn.erase(pn);
      last_acked_pn_for_ecn = frame.largest_ack;
    }
    // RFC 9000 section 14.3 / RFC 8899: confirm or fail the in-flight DPLPMTUD
    // probe before the regular loss loop (probes are tracked separately from
    // stream frames so they never advance stream offsets or cwnd accounting).
    if (pmtud.in_flight.has_value() && (!path_ack || frame.path_id == 0U)) {
      const PmtudProbe probe = *pmtud.in_flight;
      bool probe_acked = false;
      for (const auto& range : frame.ack_ranges) {
        const std::uint64_t low =
            range.largest >= range.ack_range_length
                ? range.largest - range.ack_range_length
                : 0U;
        if (probe.packet_number >= low &&
            probe.packet_number <= range.largest) {
          probe_acked = true;
          break;
        }
      }
      if (probe_acked) {
        pmtud_on_acked();
      } else if (frame.largest_ack >=
                 probe.packet_number + options.congestion.packet_threshold) {
        pmtud_on_lost();
      }
    }
    std::vector<SentFrame> remaining;
    std::vector<SentFrame> lost;
    bool rtt_sampled = false;
    const bool bbr_active = is_bbr_family();
    std::uint64_t bbr_acked_total = 0U;
    const SentFrame* bbr_sample_frame = nullptr;
    const std::int64_t loss_time = static_cast<std::int64_t>(
        (9.0 / 8.0) *
        std::max(static_cast<double>(latest_rtt_ms), smoothed_rtt_ms));
    for (const auto& sent : unacked) {
      if (path_ack && sent.path_id != frame.path_id) {
        remaining.push_back(sent);
        continue;
      }
      bool acked = false;
      for (const auto& range : frame.ack_ranges) {
        const std::uint64_t low =
            range.largest >= range.ack_range_length
                ? range.largest - range.ack_range_length
                : 0U;
        if (sent.packet_number >= low &&
            sent.packet_number <= range.largest) {
          acked = true;
          break;
        }
      }
      if (acked) {
        if (multipath_enabled) path_on_ack(sent.path_id, sent.packet_size);
        bytes_in_flight = bytes_in_flight >= sent.packet_size
                              ? bytes_in_flight - sent.packet_size
                              : 0U;
        if (bbr_active) {
          bbr_acked_total += sent.packet_size;
          if (!sent.is_retransmission && bbr_sample_frame == nullptr) {
            bbr_sample_frame = &sent;
          }
        } else if (options.congestion.algorithm ==
                   QuicCongestionAlgorithm::kCubic) {
          on_cubic_ack(sent.packet_size, now_ms);
        } else if (in_slow_start) {
          cwnd_bytes += sent.packet_size;
        } else {
          const std::uint64_t mss = options.max_packet_payload;
          cwnd_bytes += std::max<std::uint64_t>(
              1U, (mss * mss) / std::max<std::uint64_t>(1U, cwnd_bytes));
        }
        if (!rtt_sampled && !sent.is_retransmission &&
            sent.packet_number == frame.largest_ack) {
          on_rtt_sample(std::max<std::int64_t>(0, now_ms - sent.sent_at_ms),
                        frame.ack_delay);
          rtt_sampled = true;
        }
        continue;
      }
      const bool packet_loss =
          sent.packet_number + options.congestion.packet_threshold <=
          frame.largest_ack;
      const bool time_loss = sent.packet_number < frame.largest_ack &&
                             now_ms - sent.sent_at_ms >= loss_time;
      if (packet_loss || time_loss) {
        if (multipath_enabled) path_on_loss(sent.path_id, sent.packet_size);
        bytes_in_flight = bytes_in_flight >= sent.packet_size
                              ? bytes_in_flight - sent.packet_size
                              : 0U;
        ++packets_lost;
        lost.push_back(sent);
        continue;
      }
      remaining.push_back(sent);
    }
    if (bbr_active) {
      on_bbr_ack(bbr_sample_frame, bbr_acked_total, now_ms, rtt_sampled,
                 frame.largest_ack);
      if (is_bbr2()) {
        bbr2_on_ack(bbr_acked_total);
        if (!lost.empty()) {
          bbr2_on_loss_sample(static_cast<std::uint64_t>(lost.size()), now_ms);
        }
      }
    }
    unacked = std::move(remaining);
    if (!unacked_control.empty()) {
      std::vector<SentControl> kept_ctrl;
      kept_ctrl.reserve(unacked_control.size());
      for (const auto& ctrl : unacked_control) {
        bool acked = false;
        for (const auto& range : frame.ack_ranges) {
          const std::uint64_t low =
              range.largest >= range.ack_range_length
                  ? range.largest - range.ack_range_length
                  : 0U;
          if (ctrl.packet_number >= low &&
              ctrl.packet_number <= range.largest) {
            acked = true;
            break;
          }
        }
        if (!acked) kept_ctrl.push_back(ctrl);
      }
      unacked_control = std::move(kept_ctrl);
    }
    if (!unacked_cid_frames.empty()) {
      std::vector<PendingCidFrame> kept_cid;
      kept_cid.reserve(unacked_cid_frames.size());
      for (const auto& cid : unacked_cid_frames) {
        bool acked = false;
        for (const auto& range : frame.ack_ranges) {
          const std::uint64_t low =
              range.largest >= range.ack_range_length
                  ? range.largest - range.ack_range_length
                  : 0U;
          if (cid.packet_number >= low && cid.packet_number <= range.largest) {
            acked = true;
            break;
          }
        }
        if (!acked) kept_cid.push_back(cid);
      }
      unacked_cid_frames = std::move(kept_cid);
    }
    if (!unacked_stream_frames.empty()) {
      std::vector<PendingStreamControl> kept_stream;
      kept_stream.reserve(unacked_stream_frames.size());
      for (const auto& entry : unacked_stream_frames) {
        bool acked = false;
        for (const auto& range : frame.ack_ranges) {
          const std::uint64_t low =
              range.largest >= range.ack_range_length
                  ? range.largest - range.ack_range_length
                  : 0U;
          if (entry.packet_number >= low &&
              entry.packet_number <= range.largest) {
            acked = true;
            break;
          }
        }
        if (!acked) kept_stream.push_back(entry);
      }
      unacked_stream_frames = std::move(kept_stream);
    }
    if (ku_awaiting_confirm && next_pn > ku_lowest_write_pn) {
      for (const auto& range : frame.ack_ranges) {
        const std::uint64_t low =
            range.largest >= range.ack_range_length
                ? range.largest - range.ack_range_length
                : 0U;
        if (ku_lowest_write_pn >= low && ku_lowest_write_pn <= range.largest) {
          ku_awaiting_confirm = false;
          break;
        }
      }
    }
    if (!lost.empty()) {
      bbr2_on_loss_sample(static_cast<std::uint64_t>(lost.size()), now_ms);
      const bool new_loss = std::any_of(
          lost.begin(), lost.end(), [&](const SentFrame& f) {
            return f.packet_number > largest_sent_before_loss;
          });
      if (new_loss) on_congestion_event(now_ms);
      pending_loss_retransmit.insert(pending_loss_retransmit.end(),
                                     lost.begin(), lost.end());
    }
    if (in_recovery && now_ms - recovery_start_ms >= pto_ms) {
      in_recovery = false;
    }
  }

  // Re-emits a STREAM frame recorded in `record`. When `reenqueue` is true
  // (fast retransmit on loss detection) the new packet is tracked in `unacked`
  // and charged against `bytes_in_flight` again.
  Result<void> retransmit_record(const SentFrame& record, std::int64_t now_ms,
                                 std::vector<std::string>& out,
                                 bool reenqueue) {
    QuicFrame frame;
    frame.type = static_cast<std::uint64_t>(QuicFrameType::kStream) |
                 kQuicStreamBitOff | kQuicStreamBitLen |
                 (record.fin ? kQuicStreamBitFin : 0U);
    frame.stream_id = record.stream_id;
    frame.offset = record.offset;
    frame.fin = record.fin;
    frame.data = record.data;
    std::uint64_t chosen_path = record.path_id;
    if (multipath_enabled) {
      const PathState* original = find_path(record.path_id);
      if (original == nullptr || !path_can_send(*original, false) ||
          original->bytes_in_flight >= original->cwnd_bytes) {
        chosen_path = choose_path_for_send();
      }
    }
    PathContext ctx(this, chosen_path);
    auto emitted = emit_frame(frame);
    if (!emitted) return emitted.error();
    const std::string& packet = emitted.value().front();
    if (reenqueue) {
      SentFrame updated = record;
      updated.path_id = chosen_path;
      updated.packet_number = next_pn - 1U;
      updated.sent_at_ms = now_ms;
      updated.packet_size = packet.size();
      updated.is_retransmission = true;
      ++updated.retries;
      largest_sent_pn = std::max(largest_sent_pn, updated.packet_number);
      unacked.push_back(std::move(updated));
      bytes_in_flight += packet.size();
      if (multipath_enabled) {
        path_on_send(chosen_path, packet.size(), record.data.size());
      }
    }
    out.insert(out.end(), emitted.value().begin(), emitted.value().end());
    return {};
  }

  // RFC 9000 section 9.4: re-sends the active PATH_CHALLENGE on the current
  // path (using the current outgoing DCID) and resets the PTO timer.
  Result<std::string> emit_path_challenge(std::int64_t ts) {
    QuicFrame frame;
    frame.type = static_cast<std::uint64_t>(QuicFrameType::kPathChallenge);
    frame.data = path_challenge;
    auto emitted = emit_frame(frame, true, ts);
    if (!emitted) return emitted.error();
    path_challenge_sent_at_ms = ts;
    largest_sent_pn = std::max(largest_sent_pn, next_pn - 1U);
    return std::move(emitted.value().front());
  }

  Result<void> handle_frame(const QuicFrame& frame, std::int64_t now_ms) {
    const auto kPadding = static_cast<std::uint64_t>(QuicFrameType::kPadding);
    const auto kPing = static_cast<std::uint64_t>(QuicFrameType::kPing);
    const auto kAck = static_cast<std::uint64_t>(QuicFrameType::kAck);
    const auto kAckEcn = static_cast<std::uint64_t>(QuicFrameType::kAckEcn);
    const auto kStream = static_cast<std::uint64_t>(QuicFrameType::kStream);
    const auto kMaxData = static_cast<std::uint64_t>(QuicFrameType::kMaxData);
    const auto kMaxStreamData =
        static_cast<std::uint64_t>(QuicFrameType::kMaxStreamData);
    const auto kClose =
        static_cast<std::uint64_t>(QuicFrameType::kConnectionClose);
    const auto kPathChallenge =
        static_cast<std::uint64_t>(QuicFrameType::kPathChallenge);
    const auto kPathResponse =
        static_cast<std::uint64_t>(QuicFrameType::kPathResponse);
    const auto kNewToken =
        static_cast<std::uint64_t>(QuicFrameType::kNewToken);
    const auto kMaxStreams =
        static_cast<std::uint64_t>(QuicFrameType::kMaxStreams);
    const auto kStreamsBlocked =
        static_cast<std::uint64_t>(QuicFrameType::kStreamsBlocked);
    if (frame.type == kPadding || frame.type == kPing) {
      return {};
    }
    if (frame.type == static_cast<std::uint64_t>(QuicFrameType::kHandshakeDone)) {
      // RFC 9000 section 19.20: HANDSHAKE_DONE is server-to-client only.
      if (options.is_server) {
        return Error(ErrorCode::kInvalidState,
                     "QUIC: server received HANDSHAKE_DONE");
      }
      handshake_done_received = true;
      return {};
    }
    if (frame.type ==
        static_cast<std::uint64_t>(QuicFrameType::kAckFrequency)) {
      // draft-ietf-quic-ack-frequency: ignore obsolete/duplicate sequence
      // numbers; values >= 2^14 ms are invalid (PROTOCOL_VIOLATION).
      if (!peer_ack_frequency.received ||
          frame.sequence_number > peer_ack_frequency.sequence_number) {
        if (frame.max_ack_delay_us >= (1ULL << 14) * 1000ULL) {
          return Error(
              ErrorCode::kFormat,
              "QUIC: PROTOCOL_VIOLATION (ACK_FREQUENCY max_ack_delay)");
        }
        peer_ack_frequency.received = true;
        peer_ack_frequency.sequence_number = frame.sequence_number;
        peer_ack_frequency.ack_eliciting_threshold =
            frame.ack_eliciting_threshold;
        peer_ack_frequency.max_ack_delay_us = frame.max_ack_delay_us;
        peer_ack_frequency.reordering_threshold =
            frame.reordering_threshold;
      }
      return {};
    }
    if (frame.type == kNewToken) {
      if (frame.data.size() > 2048U) {
        return Error(ErrorCode::kFormat, "QUIC: NEW_TOKEN frame too large");
      }
      received_new_tokens.push_back(frame.data);
      return {};
    }
    if (frame.type == kMaxStreams || frame.type == kMaxStreams + 1U) {
      const bool bidi = frame.type == kMaxStreams;
      std::uint64_t& limit = bidi ? options.peer_max_streams_bidi
                                  : options.peer_max_streams_uni;
      const std::uint64_t opened = bidi ? highest_local_bidi_streams
                                        : highest_local_uni_streams;
      // RFC 9000 section 19.6: a limit below the count of streams already
      // opened by the sender is a FRAME_ENCODING_ERROR.
      if (frame.value < opened) {
        return Error(ErrorCode::kInvalidState,
                     "QUIC: FRAME_ENCODING_ERROR on MAX_STREAMS");
      }
      if (frame.value > limit) {
        limit = frame.value;
        last_streams_blocked_sent.erase(bidi ? 0U : 1U);
      }
      return {};
    }
    if (frame.type == kStreamsBlocked || frame.type == kStreamsBlocked + 1U) {
      ++streams_blocked_received;
      return {};
    }
    if (frame.type == kAck || frame.type == kAckEcn ||
        frame.type == static_cast<std::uint64_t>(QuicFrameType::kPathAck) ||
        frame.type == static_cast<std::uint64_t>(QuicFrameType::kPathAckEcn)) {
      const bool path_ack =
          frame.type == static_cast<std::uint64_t>(QuicFrameType::kPathAck) ||
          frame.type == static_cast<std::uint64_t>(QuicFrameType::kPathAckEcn);
      if (path_ack) {
        const PathState* p = find_path(frame.path_id);
        if (p == nullptr) {
          return Error(ErrorCode::kInvalidState,
                       "QUIC: PATH_ACK for unknown path");
        }
        if (p->abandoned) return {};
      }
      on_ack_received(frame, now_ms);
      return {};
    }
    if (frame.type == kPathChallenge) {
      if (frame.data.size() == 8U) {
        QuicFrame response;
        response.type = kPathResponse;
        response.data = frame.data;
        if (multipath_enabled) {
          PathState* p = find_path(rx_path_id);
          if (p != nullptr && !p->abandoned) {
            p->pending_control.push_back(std::move(response));
          } else {
            pending_control.push_back(std::move(response));
          }
        } else {
          pending_control.push_back(std::move(response));
        }
      }
      return {};
    }
    if (frame.type == kPathResponse) {
      if (multipath_enabled) {
        PathState* p = find_path(rx_path_id);
        if (p != nullptr && !p->challenge.empty() &&
            frame.data == p->challenge) {
          p->validated = true;
          p->challenge.clear();
          p->challenge_sent_at_ms = 0;
          p->challenge_retries = 0;
          if (p->path_id == 0U) path_validated = true;
        }
        // Also accept a response matching path 0's challenge on any path.
        if (!path_challenge.empty() && frame.data == path_challenge) {
          path_validated = true;
          path_challenge.clear();
          path_challenge_sent_at_ms = 0;
          path_challenge_retries = 0;
          PathState* primary = find_path(0U);
          if (primary != nullptr) {
            primary->validated = true;
            primary->challenge.clear();
            primary->challenge_retries = 0;
          }
        }
        return {};
      }
      if (!path_challenge.empty() && frame.data == path_challenge) {
        path_validated = true;
        path_challenge.clear();
        path_challenge_sent_at_ms = 0;
        path_challenge_retries = 0;
      }
      return {};
    }
    if (frame.type ==
        static_cast<std::uint64_t>(QuicFrameType::kPathAbandon)) {
      if (!multipath_enabled) {
        return Error(ErrorCode::kInvalidState,
                     "QUIC: PATH_ABANDON without multipath");
      }
      PathState* p = find_path(frame.path_id);
      if (p == nullptr) {
        return Error(ErrorCode::kInvalidState,
                     "QUIC: PATH_ABANDON for unknown path");
      }
      p->abandoned = true;
      p->available = false;
      // Peer will not receive anything sent on the abandoned path: requeue
      // unacknowledged STREAM frames for retransmission on remaining paths.
      std::vector<SentFrame> kept;
      kept.reserve(unacked.size());
      for (auto& sent : unacked) {
        if (sent.path_id == frame.path_id) {
          if (multipath_enabled) {
            path_on_loss(sent.path_id, sent.packet_size);
          }
          pending_loss_retransmit.push_back(sent);
        } else {
          kept.push_back(std::move(sent));
        }
      }
      unacked = std::move(kept);
      return {};
    }
    if (frame.type == static_cast<std::uint64_t>(QuicFrameType::kPathStatus)) {
      if (!multipath_enabled) {
        return Error(ErrorCode::kInvalidState,
                     "QUIC: PATH_STATUS without multipath");
      }
      PathState* p = find_path(frame.path_id);
      if (p == nullptr) {
        return Error(ErrorCode::kInvalidState,
                     "QUIC: PATH_STATUS for unknown path");
      }
      p->available = frame.path_status == 0U;
      return {};
    }
    if (frame.type == static_cast<std::uint64_t>(QuicFrameType::kMaxPathId)) {
      if (!multipath_enabled) {
        return Error(ErrorCode::kInvalidState,
                     "QUIC: MAX_PATH_ID without multipath");
      }
      peer_max_path_id = std::max(peer_max_path_id, frame.value);
      return {};
    }
    if (frame.type ==
        static_cast<std::uint64_t>(QuicFrameType::kPathNewConnectionId)) {
      if (!multipath_enabled) {
        return Error(ErrorCode::kInvalidState,
                     "QUIC: PATH_NEW_CONNECTION_ID without multipath");
      }
      if (frame.path_id > local_max_path_id) {
        return Error(ErrorCode::kInvalidState,
                     "QUIC: PATH_NEW_CONNECTION_ID exceeds max path id");
      }
      ++path_new_cid_received;
      return {};
    }
    if (frame.type ==
        static_cast<std::uint64_t>(QuicFrameType::kPathRetireConnectionId)) {
      if (!multipath_enabled) {
        return Error(ErrorCode::kInvalidState,
                     "QUIC: PATH_RETIRE_CONNECTION_ID without multipath");
      }
      if (frame.path_id > local_max_path_id) {
        return Error(ErrorCode::kInvalidState,
                     "QUIC: PATH_RETIRE_CONNECTION_ID exceeds max path id");
      }
      ++path_retire_cid_received;
      return {};
    }
    if (frame.type ==
        static_cast<std::uint64_t>(QuicFrameType::kNewConnectionId)) {
      return handle_new_connection_id(frame);
    }
    if (frame.type ==
        static_cast<std::uint64_t>(QuicFrameType::kRetireConnectionId)) {
      return handle_retire_connection_id(frame);
    }
    if (frame.type == static_cast<std::uint64_t>(QuicFrameType::kCrypto)) {
      // RFC 9001 section 4.1.1: 1-RTT CRYPTO stream (e.g. NewSessionTicket).
      constexpr std::uint64_t kMaxCryptoBytes = 1ULL << 20;
      if (frame.offset > kMaxCryptoBytes ||
          frame.data.size() > kMaxCryptoBytes - frame.offset) {
        return Error(ErrorCode::kFormat, "QUIC: CRYPTO offset out of range");
      }
      for (std::size_t i = 0U; i < frame.data.size(); ++i) {
        const std::uint64_t pos = frame.offset + static_cast<std::uint64_t>(i);
        if (pos < rx_crypto_cursor) continue;
        rx_crypto.emplace(pos, frame.data[i]);
      }
      while (rx_crypto.count(rx_crypto_cursor) != 0U) {
        rx_crypto_ready.push_back(rx_crypto[rx_crypto_cursor]);
        rx_crypto.erase(rx_crypto_cursor);
        ++rx_crypto_cursor;
      }
      return {};
    }
    if (frame.type == static_cast<std::uint64_t>(QuicFrameType::kDatagram) ||
        frame.type ==
            static_cast<std::uint64_t>(QuicFrameType::kDatagramNoLength)) {
      // RFC 9221 section 4: receiving DATAGRAM without advertising
      // max_datagram_frame_size is FRAME_UNEXPECTED; exceeding the advertised
      // limit is FRAME_ENCODING_ERROR.
      if (options.max_datagram_frame_size == 0U ||
          frame.data.size() > options.max_datagram_frame_size) {
        return Error(ErrorCode::kFormat, "QUIC: unexpected DATAGRAM frame");
      }
      received_datagrams.push_back(frame.data);
      return {};
    }
    if (frame.type == static_cast<std::uint64_t>(QuicFrameType::kResetStream)) {
      return handle_reset_stream(frame);
    }
    if (frame.type == static_cast<std::uint64_t>(QuicFrameType::kStopSending)) {
      return handle_stop_sending(frame);
    }
    if ((frame.type & ~0x07ULL) == kStream) {
      auto lim = check_peer_initiated_stream_limit(frame.stream_id);
      if (!lim) return lim.error();
      if (frame.data.size() > 0U && frame.offset > (1ULL << 62)) {
        return Error(ErrorCode::kFormat, "QUIC: STREAM offset out of range");
      }
      StreamRx& state = get_rx(frame.stream_id);
      const std::uint64_t end_offset =
          frame.offset + static_cast<std::uint64_t>(frame.data.size());
      // RFC 9000 section 4.5: data on a stream with a known final size (FIN or
      // RESET_STREAM) must not exceed it, and a FIN must match it.
      auto reset_it = rx_reset.find(frame.stream_id);
      auto final_it = rx_final_size.find(frame.stream_id);
      if (reset_it != rx_reset.end() || final_it != rx_final_size.end()) {
        const std::uint64_t known_final =
            reset_it != rx_reset.end() ? reset_it->second.final_size
                                       : final_it->second;
        if (end_offset > known_final ||
            (frame.fin && end_offset != known_final)) {
          return Error(ErrorCode::kInvalidState,
                       "QUIC: FINAL_SIZE_ERROR on STREAM");
        }
      }
      if (frame.fin) {
        if (final_it != rx_final_size.end() &&
            final_it->second != end_offset) {
          return Error(ErrorCode::kInvalidState,
                       "QUIC: FINAL_SIZE_ERROR on STREAM");
        }
        rx_final_size[frame.stream_id] = end_offset;
      }
      if (end_offset > state.max_offset) state.max_offset = end_offset;
      // RFC 9000 section 4.5: stream data beyond MAX_STREAM_DATA or connection
      // MAX_DATA is a FLOW_CONTROL_ERROR.
      if (end_offset > state.rx_limit) {
        return Error(ErrorCode::kInvalidState,
                     "QUIC: FLOW_CONTROL_ERROR on stream");
      }
      std::uint64_t new_unique = 0U;
      for (std::size_t i = 0U; i < frame.data.size(); ++i) {
        const std::uint64_t offset = frame.offset + static_cast<std::uint64_t>(i);
        if (state.bytes.count(offset) == 0U) ++new_unique;
      }
      if (new_unique > rx_max_data ||
          bytes_received > rx_max_data - new_unique) {
        return Error(ErrorCode::kInvalidState,
                     "QUIC: FLOW_CONTROL_ERROR on connection");
      }
      for (std::size_t i = 0U; i < frame.data.size(); ++i) {
        const std::uint64_t offset = frame.offset + static_cast<std::uint64_t>(i);
        if (state.bytes.count(offset) == 0U) {
          state.bytes[offset] = frame.data[i];
          ++state.received;
          ++bytes_received;
        }
      }
      if (frame.fin) state.fin = true;
      return {};
    }
    if (frame.type == kMaxData) {
      if (frame.value > options.peer_max_data) {
        options.peer_max_data = frame.value;
        last_data_blocked_sent.reset();
      }
      return {};
    }
    if (frame.type == kMaxStreamData) {
      auto lim = check_peer_initiated_stream_limit(frame.stream_id);
      if (!lim) return lim.error();
      if (frame.value > tx_stream_limit(frame.stream_id)) {
        tx_stream_limits[frame.stream_id] = frame.value;
        last_stream_blocked_sent.erase(frame.stream_id);
      }
      return {};
    }
    if (frame.type == static_cast<std::uint64_t>(QuicFrameType::kDataBlocked)) {
      // Peer reports hitting our MAX_DATA: re-advertise current credit (and
      // grant any consumption-based credit already earned).
      update_flow_credit(frame.stream_id, nullptr);
      QuicFrame credit;
      credit.type = kMaxData;
      credit.value = rx_max_data;
      queue_control_frame(std::move(credit));
      return {};
    }
    if (frame.type ==
        static_cast<std::uint64_t>(QuicFrameType::kStreamDataBlocked)) {
      auto lim = check_peer_initiated_stream_limit(frame.stream_id);
      if (!lim) return lim.error();
      auto it = rx.find(frame.stream_id);
      if (it != rx.end()) {
        StreamRx& state = get_rx(frame.stream_id);
        update_flow_credit(frame.stream_id, &state);
        QuicFrame credit;
        credit.type = kMaxStreamData;
        credit.stream_id = frame.stream_id;
        credit.value = state.rx_limit;
        queue_control_frame(std::move(credit));
      }
      return {};
    }
    if (frame.type == kClose || frame.type == kClose + 1U) {
      peer_closed_flag = true;
      close_error_code_val = frame.error_code;
      close_reason_val = frame.data;
      is_closed = true;
      return {};
    }
    return {};
  }

  // Builds and protects one short-header control packet from `frames`.
  Result<std::pair<std::string, std::uint64_t>> emit_control_packet(
      const std::vector<QuicFrame>& frames, std::int64_t now_ms = -1) {
    std::string payload;
    std::vector<const QuicFrame*> included;
    for (const auto& frame : frames) {
      auto encoded = quic_encode_frame(frame);
      if (!encoded) return encoded.error();
      if (payload.size() + encoded.value().size() >
          options.max_packet_payload - 64U) {
        break;
      }
      payload.append(encoded.value());
      included.push_back(&frame);
    }
    QuicHeader header;
    header.long_header = false;
    const PathState* send_path = find_path(send_path_id);
    header.dcid = (send_path != nullptr && send_path_id != 0U &&
                   !send_path->dcid.empty())
                      ? send_path->dcid
                      : options.dcid;
    header.key_phase = write_phase;
    const std::uint64_t pn = next_pn++;
    header.packet_number = pn;
    const std::int64_t ts = send_timestamp(now_ms);
    for (const QuicFrame* frame : included) {
      record_cid_frame(*frame, pn, ts);
      record_stream_control_frame(*frame, pn, ts);
    }
    if (ecn_active) sent_pn_ecn[pn] = QuicEcnCodepoint::kEct0;
    if (sent_pn_ecn.size() > 4096U) {
      const std::uint64_t cutoff = pn > 4096U ? pn - 4096U : 0U;
      for (auto it = sent_pn_ecn.begin();
           it != sent_pn_ecn.end() && it->first < cutoff;) {
        it = sent_pn_ecn.erase(it);
      }
    }
    const std::size_t pn_len = quic_packet_number_length(pn, 0U);
    if (pn_len + payload.size() < 4U) {
      payload.append(4U - pn_len - payload.size(), '\0');
    }
    auto encoded_header =
        quic_encode_header(header, pn_len, payload.size());
    if (!encoded_header) return encoded_header.error();
    auto packet = quic_protect_packet(
        options.write_keys, false, encoded_header.value().bytes,
        encoded_header.value().pn_offset, pn_len, pn, payload);
    if (!packet) return packet.error();
    return std::make_pair(std::move(packet.value()), pn);
  }

  std::size_t next_pmtud_probe_size() const {
    if (!pmtud.active || pmtud.complete || pmtud.low >= pmtud.high) return 0U;
    return pmtud.low + (pmtud.high - pmtud.low + 1U) / 2U;
  }

  Result<std::pair<std::string, std::uint64_t>> emit_pmtud_probe_packet(
      std::size_t target_size) {
    QuicHeader header;
    header.long_header = false;
    const PathState* send_path = find_path(send_path_id);
    header.dcid = (send_path != nullptr && send_path_id != 0U &&
                   !send_path->dcid.empty())
                      ? send_path->dcid
                      : options.dcid;
    header.key_phase = write_phase;
    const std::uint64_t pn = next_pn++;
    header.packet_number = pn;
    const std::size_t pn_len = quic_packet_number_length(pn, 0U);
    const std::size_t header_len = 1U + header.dcid.size() + pn_len;
    const std::size_t min_payload = pn_len < 4U ? 4U - pn_len : 0U;
    const std::size_t min_payload_required = std::max<std::size_t>(1U, min_payload);
    if (target_size <
        header_len + kQuicAeadTagSize + min_payload_required) {
      return Error(ErrorCode::kInvalidArgument,
                   "QUIC: PMTUD probe size is too small");
    }
    const std::size_t payload_len = target_size - header_len - kQuicAeadTagSize;
    std::string payload(payload_len, '\0');
    payload[0] = 0x01;  // PING (ack-eliciting); remaining bytes are PADDING.
    auto encoded_header = quic_encode_header(header, pn_len, payload.size());
    if (!encoded_header) return encoded_header.error();
    auto packet = quic_protect_packet(
        options.write_keys, false, encoded_header.value().bytes,
        encoded_header.value().pn_offset, pn_len, pn, payload);
    if (!packet) return packet.error();
    return std::make_pair(std::move(packet.value()), pn);
  }

  void pmtud_on_acked() {
    if (!pmtud.in_flight.has_value()) return;
    const std::size_t size = pmtud.in_flight->probe_size;
    pmtud.in_flight.reset();
    ++pmtud.probes_acked;
    if (size > pmtud.low) pmtud.low = size;
    if (pmtud.low > options.max_packet_payload) {
      options.max_packet_payload = pmtud.low;
    }
    if (pmtud.low >= pmtud.high) pmtud.complete = true;
  }

  void pmtud_on_lost() {
    if (!pmtud.in_flight.has_value()) return;
    const std::size_t size = pmtud.in_flight->probe_size;
    pmtud.in_flight.reset();
    ++pmtud.probes_lost;
    if (size > 0U) {
      const std::size_t upper = size - 1U;
      if (upper < pmtud.high) pmtud.high = upper;
    }
    if (pmtud.low >= pmtud.high) pmtud.complete = true;
  }

  Result<void> maybe_emit_pmtud_probe(std::int64_t ts,
                                      std::vector<std::string>& out) {
    if (!pmtud.active || is_closed) return {};
    if (pmtud.in_flight.has_value()) {
      const std::int64_t timeout = std::max<std::int64_t>(pto_ms, 1);
      if (ts - pmtud.in_flight->sent_at_ms < timeout) return {};
      pmtud_on_lost();
    }
    if (pmtud.complete) return {};
    const std::size_t target = next_pmtud_probe_size();
    if (target == 0U) {
      pmtud.complete = true;
      return {};
    }
    auto emitted = emit_pmtud_probe_packet(target);
    if (!emitted) return emitted.error();
    pmtud.in_flight =
        PmtudProbe{emitted.value().second, target, ts};
    pmtud.last_probe_size = target;
    ++pmtud.probes_sent;
    largest_sent_pn = std::max(largest_sent_pn, emitted.value().second);
    out.push_back(std::move(emitted.value().first));
    return {};
  }

  void queue_retire_frame(std::uint64_t seq) {
    if (std::find(queued_retire_seqs.begin(), queued_retire_seqs.end(), seq) !=
        queued_retire_seqs.end()) {
      return;
    }
    queued_retire_seqs.push_back(seq);
    QuicFrame frame;
    frame.type = static_cast<std::uint64_t>(QuicFrameType::kRetireConnectionId);
    frame.sequence_number = seq;
    pending_control.push_back(std::move(frame));
  }

  void queue_issue_new_cid(std::size_t length) {
    if (length == 0U || length > 20U) return;
    const std::uint64_t seq = next_issue_seq++;
    IssuedCid issued{random_cid_bytes(length), false, random_cid_bytes(16U)};
    const std::string cid = issued.cid;
    const std::string token = issued.reset_token;
    issued_cids.emplace(seq, std::move(issued));
    QuicFrame frame;
    frame.type = static_cast<std::uint64_t>(QuicFrameType::kNewConnectionId);
    frame.sequence_number = seq;
    frame.retire_prior_to = retire_prior_to_sent;
    frame.data = cid;
    frame.reset_token = token;
    pending_control.push_back(std::move(frame));
  }

  void use_peer_cid_entry(const PeerCid& entry) {
    options.dcid = entry.cid;
    peer_dcid_seq = entry.sequence_number;
  }

  Result<void> handle_new_connection_id(const QuicFrame& frame) {
    if (options.dcid.empty()) {
      return Error(ErrorCode::kFormat,
                   "QUIC: NEW_CONNECTION_ID with zero-length DCID");
    }
    bool duplicate_known = false;
    for (const auto& existing : peer_cids) {
      if (existing.sequence_number == frame.sequence_number) {
        if (existing.cid != frame.data ||
            existing.reset_token != frame.reset_token) {
          return Error(ErrorCode::kFormat,
                       "QUIC: conflicting NEW_CONNECTION_ID sequence");
        }
        duplicate_known = true;  // idempotent retransmission
        break;
      }
      if (existing.cid == frame.data ||
          existing.reset_token == frame.reset_token) {
        return Error(ErrorCode::kFormat,
                     "QUIC: duplicate CID/reset token in NEW_CONNECTION_ID");
      }
    }
    if (duplicate_known && frame.retire_prior_to <= retire_prior_to_received) {
      return {};
    }
    if (frame.retire_prior_to > retire_prior_to_received) {
      retire_prior_to_received = frame.retire_prior_to;
    }
    const std::uint64_t rpt = retire_prior_to_received;
    // RFC 9000 section 5.1.2: retire seq < Retire Prior To BEFORE adding the
    // newly provided connection ID.
    std::vector<PeerCid> kept;
    kept.reserve(peer_cids.size());
    bool current_removed = false;
    for (const auto& entry : peer_cids) {
      if (entry.sequence_number < rpt) {
        queue_retire_frame(entry.sequence_number);
        if (entry.sequence_number == peer_dcid_seq) current_removed = true;
      } else {
        kept.push_back(entry);
      }
    }
    peer_cids = std::move(kept);
    if (current_removed && !peer_cids.empty()) {
      use_peer_cid_entry(peer_cids.front());
      current_removed = false;
    }
    if (frame.sequence_number < rpt) {
      // New CID itself precedes Retire Prior To: retire it without using it.
      queue_retire_frame(frame.sequence_number);
      return {};
    }
    if (duplicate_known) return {};
    if (peer_cids.size() + 1U > options.active_connection_id_limit) {
      return Error(ErrorCode::kInvalidState,
                   "QUIC: active_connection_id_limit exceeded");
    }
    peer_cids.push_back(
        PeerCid{frame.sequence_number, frame.data, frame.reset_token});
    std::sort(peer_cids.begin(), peer_cids.end(),
              [](const PeerCid& a, const PeerCid& b) {
                return a.sequence_number < b.sequence_number;
              });
    if (current_removed) {
      use_peer_cid_entry(peer_cids.back());
    }
    return {};
  }

  Result<void> handle_retire_connection_id(const QuicFrame& frame) {
    auto it = issued_cids.find(frame.sequence_number);
    if (it == issued_cids.end()) {
      return Error(ErrorCode::kFormat,
                   "QUIC: RETIRE_CONNECTION_ID for unknown sequence");
    }
    if (it->second.retired) return {};  // duplicate retire: idempotent
    if (it->second.cid == last_rx_dcid) {
      return Error(ErrorCode::kFormat,
                   "QUIC: RETIRE_CONNECTION_ID refers to packet DCID");
    }
    it->second.retired = true;
    // The peer can only retire this CID after receiving our NEW_CONNECTION_ID
    // for that sequence; stop retransmitting it (RFC 9000 section 5.1.2).
    const auto kNew =
        static_cast<std::uint64_t>(QuicFrameType::kNewConnectionId);
    unacked_cid_frames.erase(
        std::remove_if(unacked_cid_frames.begin(), unacked_cid_frames.end(),
                       [&](const PendingCidFrame& entry) {
                         return entry.frame.type == kNew &&
                                entry.frame.sequence_number ==
                                    frame.sequence_number;
                       }),
        unacked_cid_frames.end());
    // RFC 9000 section 5.1.1 SHOULD: supply a fresh replacement CID. Use the
    // initial SCID length so receive-side CID-length matching stays bounded.
    queue_issue_new_cid(options.scid.size());
    return {};
  }

  // RFC 9000 section 3.5 / 19.4: peer aborted its send side of `sid`.
  Result<void> handle_reset_stream(const QuicFrame& frame) {
    const std::uint64_t sid = frame.stream_id;
    auto lim = check_peer_initiated_stream_limit(sid);
    if (!lim) return lim.error();
    if (!has_recv_direction(sid)) {
      return Error(ErrorCode::kInvalidState,
                   "QUIC: STREAM_STATE_ERROR on RESET_STREAM");
    }
    const std::uint64_t error_code = frame.value;
    const std::uint64_t final_size = frame.offset;
    auto existing = rx_reset.find(sid);
    if (existing != rx_reset.end()) {
      if (existing->second.final_size != final_size) {
        return Error(ErrorCode::kInvalidState,
                     "QUIC: FINAL_SIZE_ERROR on RESET_STREAM");
      }
      return {};  // idempotent retransmission
    }
    auto fin_it = rx_final_size.find(sid);
    if (fin_it != rx_final_size.end() && fin_it->second != final_size) {
      return Error(ErrorCode::kInvalidState,
                   "QUIC: FINAL_SIZE_ERROR on RESET_STREAM");
    }
    StreamRx& state = get_rx(sid);
    if (state.max_offset > final_size) {
      return Error(ErrorCode::kInvalidState,
                   "QUIC: FINAL_SIZE_ERROR on RESET_STREAM");
    }
    rx_final_size[sid] = final_size;
    rx_reset[sid] = StreamAbort{true, error_code, final_size};
    // Bytes received before the reset stay available through read_stream().
    return {};
  }

  // RFC 9000 section 3.5 / 19.5: peer asked us to stop sending on `sid`.
  Result<void> handle_stop_sending(const QuicFrame& frame) {
    const std::uint64_t sid = frame.stream_id;
    auto lim = check_peer_initiated_stream_limit(sid);
    if (!lim) return lim.error();
    if (!has_send_direction(sid)) {
      return Error(ErrorCode::kInvalidState,
                   "QUIC: STREAM_STATE_ERROR on STOP_SENDING");
    }
    const std::uint64_t error_code = frame.value;
    if (rx_stop_sending.find(sid) != rx_stop_sending.end()) {
      return {};  // idempotent retransmission
    }
    rx_stop_sending[sid] = error_code;
    pending_stream.erase(sid);
    // RFC 9000 section 3.5: reply with RESET_STREAM for our send side unless
    // it was already reset. The queued frame is emitted by take_control().
    if (tx_reset.count(sid) == 0U) {
      const std::uint64_t final_size =
          tx.count(sid) != 0U ? tx[sid].offset : 0U;
      tx_reset[sid] = StreamAbort{true, error_code, final_size};
      QuicFrame reset;
      reset.type = static_cast<std::uint64_t>(QuicFrameType::kResetStream);
      reset.stream_id = sid;
      reset.value = error_code;
      reset.offset = final_size;
      pending_control.push_back(std::move(reset));
    }
    return {};
  }

  // Scoped multipath send context (restores the previous path on exit).
  struct PathContext {
    Impl* impl = nullptr;
    std::uint64_t previous = 0U;
    PathContext(Impl* owner, std::uint64_t path_id)
        : impl(owner), previous(owner->send_path_id) {
      impl->send_path_id = path_id;
    }
    ~PathContext() { impl->send_path_id = previous; }
    PathContext(const PathContext&) = delete;
    PathContext& operator=(const PathContext&) = delete;
  };

  Result<std::vector<std::string>> send_stream_impl(std::uint64_t stream_id,
                                                    std::string_view data,
                                                    bool fin,
                                                    std::int64_t now_ms) {
    auto lim = check_local_initiated_stream_limit(stream_id);
    if (!lim) {
      note_activity(now_ms);
      return lim.error();
    }
    if (tx_reset.count(stream_id) != 0U ||
        rx_stop_sending.count(stream_id) != 0U) {
      return Error(ErrorCode::kInvalidState,
                   "QUIC: stream send side is reset");
    }
    const std::int64_t ts = effective_now(now_ms);
    note_activity(now_ms);
    std::vector<std::string> out;
    auto& queue = pending_stream[stream_id];
    if (queue.empty()) {
      auto consumed = emit_stream_data(stream_id, data, fin, ts, out);
      if (!consumed) return consumed.error();
      if (consumed.value() < data.size() ||
          (data.empty() && fin && out.empty())) {
        PendingStream pending;
        pending.stream_id = stream_id;
        pending.data.assign(data.substr(consumed.value()));
        pending.fin = fin;
        queue.push_back(std::move(pending));
      }
      if (queue.empty()) pending_stream.erase(stream_id);
    } else {
      PendingStream pending;
      pending.stream_id = stream_id;
      pending.data.assign(data);
      pending.fin = fin;
      queue.push_back(std::move(pending));
      auto flushed = flush_pending_streams(ts, out);
      if (!flushed) return flushed.error();
    }
    return out;
  }
};

QuicConnection::QuicConnection() = default;
QuicConnection::~QuicConnection() = default;
QuicConnection::QuicConnection(QuicConnection&&) noexcept = default;
QuicConnection& QuicConnection::operator=(QuicConnection&&) noexcept = default;

Result<QuicConnection> QuicConnection::create(QuicConnectionOptions options) {
  if (options.dcid.empty() || options.scid.empty() ||
      options.read_keys.key.size() != 16U ||
      options.write_keys.key.size() != 16U ||
      options.read_keys.iv.size() != 12U ||
      options.write_keys.iv.size() != 12U ||
      options.read_keys.hp.size() != 16U ||
      options.write_keys.hp.size() != 16U ||
      (!options.stateless_reset_token.empty() &&
       options.stateless_reset_token.size() != 16U) ||
      (!options.peer_stateless_reset_token.empty() &&
       options.peer_stateless_reset_token.size() != 16U) ||
      options.max_packet_payload < 64U) {
    return Error(ErrorCode::kInvalidArgument, "QUIC: invalid connection options");
  }
  QuicConnection conn;
  conn.impl_ = std::make_unique<Impl>(std::move(options));
  return conn;
}

Result<std::vector<std::string>> QuicConnection::send_stream(
    std::uint64_t stream_id, std::string_view data, bool fin,
    std::int64_t now_ms) {
  if (!impl_ || impl_->is_closed) {
    return Error(ErrorCode::kInvalidState, "QUIC: connection is closed");
  }
  auto& s = *impl_;
  const std::uint64_t chosen =
      s.multipath_enabled ? s.choose_path_for_send() : 0U;
  Impl::PathContext ctx(&s, chosen);
  return s.send_stream_impl(stream_id, data, fin, now_ms);
}

Result<std::vector<std::string>> QuicConnection::send_stream_on_path(
    std::uint64_t path_id, std::uint64_t stream_id, std::string_view data,
    bool fin, std::int64_t now_ms) {
  if (!impl_ || impl_->is_closed) {
    return Error(ErrorCode::kInvalidState, "QUIC: connection is closed");
  }
  auto& s = *impl_;
  if (!s.multipath_enabled) {
    return Error(ErrorCode::kInvalidState,
                 "QUIC: multipath is not enabled");
  }
  auto* path = s.find_path(path_id);
  if (path == nullptr || path->abandoned) {
    return Error(ErrorCode::kInvalidState,
                 "QUIC: unknown or abandoned path");
  }
  if (!path->validated) {
    return Error(ErrorCode::kInvalidState, "QUIC: path is not validated");
  }
  Impl::PathContext ctx(&s, path_id);
  return s.send_stream_impl(stream_id, data, fin, now_ms);
}

Result<std::string> QuicConnection::add_path(std::uint64_t path_id,
                                             std::string dcid,
                                             std::int64_t now_ms) {
  if (!impl_ || impl_->is_closed) {
    return Error(ErrorCode::kInvalidState, "QUIC: connection is closed");
  }
  auto& s = *impl_;
  if (!s.multipath_enabled) {
    return Error(ErrorCode::kInvalidState,
                 "QUIC: multipath is not enabled");
  }
  if (path_id == 0U) {
    return Error(ErrorCode::kInvalidArgument, "QUIC: path 0 already exists");
  }
  if (path_id > s.peer_max_path_id) {
    return Error(ErrorCode::kInvalidArgument,
                 "QUIC: path id exceeds peer MAX_PATH_ID");
  }
  if (dcid.empty() || dcid.size() > 20U) {
    return Error(ErrorCode::kInvalidArgument, "QUIC: invalid path DCID");
  }
  if (s.find_path(path_id) != nullptr) {
    return Error(ErrorCode::kInvalidState, "QUIC: path already exists");
  }
  s.note_activity(now_ms);
  const std::int64_t ts = s.send_timestamp(now_ms);
  Impl::PathState path;
  path.path_id = path_id;
  path.dcid = std::move(dcid);
  path.validated = false;
  path.available = true;
  path.abandoned = false;
  path.cwnd_bytes = s.initial_path_cwnd();
  path.challenge = Impl::make_path_challenge();
  path.challenge_sent_at_ms = ts;
  auto inserted = s.paths.emplace(path_id, std::move(path));
  QuicFrame frame;
  frame.type = static_cast<std::uint64_t>(QuicFrameType::kPathChallenge);
  frame.data = inserted.first->second.challenge;
  auto emitted = s.emit_on_path(path_id, frame, ts);
  if (!emitted) {
    s.paths.erase(inserted.first);
    return emitted.error();
  }
  s.largest_sent_pn = std::max(s.largest_sent_pn, s.next_pn - 1U);
  return emitted;
}

Result<std::string> QuicConnection::validate_path(std::uint64_t path_id,
                                                  std::int64_t now_ms) {
  if (!impl_ || impl_->is_closed) {
    return Error(ErrorCode::kInvalidState, "QUIC: connection is closed");
  }
  auto& s = *impl_;
  if (!s.multipath_enabled) {
    return Error(ErrorCode::kInvalidState,
                 "QUIC: multipath is not enabled");
  }
  auto* path = s.find_path(path_id);
  if (path == nullptr || path->abandoned) {
    return Error(ErrorCode::kInvalidState,
                 "QUIC: unknown or abandoned path");
  }
  if (path->validated) {
    return Error(ErrorCode::kInvalidState, "QUIC: path already validated");
  }
  s.note_activity(now_ms);
  const std::int64_t ts = s.send_timestamp(now_ms);
  if (path->challenge.empty()) {
    path->challenge = Impl::make_path_challenge();
  }
  QuicFrame frame;
  frame.type = static_cast<std::uint64_t>(QuicFrameType::kPathChallenge);
  frame.data = path->challenge;
  auto emitted = s.emit_on_path(path_id, frame, ts);
  if (!emitted) return emitted.error();
  path->challenge_sent_at_ms = ts;
  path->challenge_retries = 0;
  s.largest_sent_pn = std::max(s.largest_sent_pn, s.next_pn - 1U);
  return emitted;
}

Result<std::string> QuicConnection::abandon_path(std::uint64_t path_id,
                                                 std::uint64_t error_code,
                                                 std::int64_t now_ms) {
  if (!impl_ || impl_->is_closed) {
    return Error(ErrorCode::kInvalidState, "QUIC: connection is closed");
  }
  auto& s = *impl_;
  if (!s.multipath_enabled) {
    return Error(ErrorCode::kInvalidState,
                 "QUIC: multipath is not enabled");
  }
  if (path_id == 0U) {
    return Error(ErrorCode::kInvalidState,
                 "QUIC: cannot abandon primary path 0");
  }
  auto* path = s.find_path(path_id);
  if (path == nullptr || path->abandoned) {
    return Error(ErrorCode::kInvalidState,
                 "QUIC: unknown or already abandoned path");
  }
  s.note_activity(now_ms);
  const std::int64_t ts = s.send_timestamp(now_ms);
  path->abandoned = true;
  path->available = false;
  // Requeue STREAM frames sent on the abandoned path for other paths.
  std::vector<Impl::SentFrame> kept;
  kept.reserve(s.unacked.size());
  for (auto& sent : s.unacked) {
    if (sent.path_id == path_id) {
      s.path_on_loss(path_id, sent.packet_size);
      s.pending_loss_retransmit.push_back(sent);
    } else {
      kept.push_back(std::move(sent));
    }
  }
  s.unacked = std::move(kept);
  QuicFrame frame;
  frame.type = static_cast<std::uint64_t>(QuicFrameType::kPathAbandon);
  frame.path_id = path_id;
  frame.error_code = error_code;
  const std::uint64_t target =
      s.choose_path_for_send() == path_id ? 0U : s.choose_path_for_send();
  auto emitted = s.emit_on_path(target, frame, ts);
  if (!emitted) return emitted.error();
  s.largest_sent_pn = std::max(s.largest_sent_pn, s.next_pn - 1U);
  return emitted;
}

Result<std::string> QuicConnection::set_path_status(std::uint64_t path_id,
                                                    QuicPathStatus status,
                                                    std::int64_t now_ms) {
  if (!impl_ || impl_->is_closed) {
    return Error(ErrorCode::kInvalidState, "QUIC: connection is closed");
  }
  auto& s = *impl_;
  if (!s.multipath_enabled) {
    return Error(ErrorCode::kInvalidState,
                 "QUIC: multipath is not enabled");
  }
  if (status == QuicPathStatus::kAbandoned) {
    return Error(ErrorCode::kInvalidArgument,
                 "QUIC: use abandon_path() for kAbandoned");
  }
  auto* path = s.find_path(path_id);
  if (path == nullptr || path->abandoned) {
    return Error(ErrorCode::kInvalidState,
                 "QUIC: unknown or abandoned path");
  }
  s.note_activity(now_ms);
  const std::int64_t ts = s.send_timestamp(now_ms);
  path->available = status == QuicPathStatus::kAvailable;
  QuicFrame frame;
  frame.type = static_cast<std::uint64_t>(QuicFrameType::kPathStatus);
  frame.path_id = path_id;
  frame.path_status = status == QuicPathStatus::kAvailable ? 0U : 1U;
  const std::uint64_t target = path->validated ? path_id : 0U;
  auto emitted = s.emit_on_path(target, frame, ts);
  if (!emitted) return emitted.error();
  s.largest_sent_pn = std::max(s.largest_sent_pn, s.next_pn - 1U);
  return emitted;
}

Result<std::string> QuicConnection::set_max_path_id(std::uint64_t max_path_id,
                                                    std::int64_t now_ms) {
  if (!impl_ || impl_->is_closed) {
    return Error(ErrorCode::kInvalidState, "QUIC: connection is closed");
  }
  auto& s = *impl_;
  if (!s.multipath_enabled) {
    return Error(ErrorCode::kInvalidState,
                 "QUIC: multipath is not enabled");
  }
  if (max_path_id < s.local_max_path_id) {
    return Error(ErrorCode::kInvalidArgument,
                 "QUIC: MAX_PATH_ID must not decrease");
  }
  s.note_activity(now_ms);
  const std::int64_t ts = s.send_timestamp(now_ms);
  s.local_max_path_id = max_path_id;
  QuicFrame frame;
  frame.type = static_cast<std::uint64_t>(QuicFrameType::kMaxPathId);
  frame.value = max_path_id;
  auto emitted = s.emit_on_path(0U, frame, ts);
  if (!emitted) return emitted.error();
  s.largest_sent_pn = std::max(s.largest_sent_pn, s.next_pn - 1U);
  return emitted;
}

std::vector<QuicPathStats> QuicConnection::path_stats() const noexcept {
  std::vector<QuicPathStats> out;
  if (!impl_) return out;
  const auto& s = *impl_;
  out.reserve(s.paths.size());
  for (const auto& entry : s.paths) {
    const auto& p = entry.second;
    QuicPathStats stats;
    stats.path_id = p.path_id;
    stats.dcid = p.path_id == 0U ? s.options.dcid : p.dcid;
    stats.validated = p.validated;
    stats.available = p.available;
    stats.abandoned = p.abandoned;
    stats.cwnd_bytes = p.cwnd_bytes;
    stats.bytes_in_flight = p.bytes_in_flight;
    stats.bytes_sent = p.bytes_sent;
    stats.packets_sent = p.packets_sent;
    stats.packets_lost = p.packets_lost;
    stats.packets_acked = p.packets_acked;
    stats.congestion_events = p.congestion_events;
    stats.path_challenge_retries = p.challenge_retries;
    out.push_back(std::move(stats));
  }
  return out;
}

std::size_t QuicConnection::active_path_count() const noexcept {
  if (!impl_) return 0U;
  std::size_t count = 0U;
  for (const auto& entry : impl_->paths) {
    const auto& p = entry.second;
    if (p.validated && !p.abandoned && p.available) ++count;
  }
  return count;
}

Result<std::vector<std::string>> QuicConnection::reset_stream(
    std::uint64_t stream_id, std::uint64_t error_code,
    std::int64_t final_size, std::int64_t now_ms) {
  if (!impl_ || impl_->is_closed) {
    return Error(ErrorCode::kInvalidState, "QUIC: connection is closed");
  }
  auto& s = *impl_;
  if (!s.has_send_direction(stream_id)) {
    return Error(ErrorCode::kInvalidState,
                 "QUIC: STREAM_STATE_ERROR on RESET_STREAM");
  }
  auto lim = s.check_local_initiated_stream_limit(stream_id);
  if (!lim) {
    s.note_activity(now_ms);
    return lim.error();
  }
  const std::uint64_t sent_offset =
      s.tx.count(stream_id) != 0U ? s.tx[stream_id].offset : 0U;
  std::uint64_t resolved_final = sent_offset;
  if (final_size >= 0) {
    resolved_final = static_cast<std::uint64_t>(final_size);
    if (resolved_final < sent_offset) {
      return Error(ErrorCode::kInvalidArgument,
                   "QUIC: RESET_STREAM final size below sent offset");
    }
  }
  auto existing = s.tx_reset.find(stream_id);
  if (existing != s.tx_reset.end()) {
    if (existing->second.error_code == error_code &&
        existing->second.final_size == resolved_final) {
      return std::vector<std::string>{};  // idempotent
    }
    return Error(ErrorCode::kInvalidArgument,
                 "QUIC: conflicting RESET_STREAM for stream");
  }
  s.note_activity(now_ms);
  const std::int64_t ts = s.send_timestamp(now_ms);
  s.tx_reset[stream_id] = Impl::StreamAbort{true, error_code, resolved_final};
  s.pending_stream.erase(stream_id);
  QuicFrame frame;
  frame.type = static_cast<std::uint64_t>(QuicFrameType::kResetStream);
  frame.stream_id = stream_id;
  frame.value = error_code;
  frame.offset = resolved_final;
  auto emitted = s.emit_frame(frame, true, ts);
  if (!emitted) return emitted.error();
  return emitted.value();
}

Result<std::vector<std::string>> QuicConnection::stop_sending(
    std::uint64_t stream_id, std::uint64_t error_code,
    std::int64_t now_ms) {
  if (!impl_ || impl_->is_closed) {
    return Error(ErrorCode::kInvalidState, "QUIC: connection is closed");
  }
  auto& s = *impl_;
  if (!s.has_recv_direction(stream_id)) {
    return Error(ErrorCode::kInvalidState,
                 "QUIC: STREAM_STATE_ERROR on STOP_SENDING");
  }
  auto existing = s.tx_stop_sending.find(stream_id);
  if (existing != s.tx_stop_sending.end()) {
    if (existing->second == error_code) return std::vector<std::string>{};
    return Error(ErrorCode::kInvalidArgument,
                 "QUIC: conflicting STOP_SENDING for stream");
  }
  s.note_activity(now_ms);
  const std::int64_t ts = s.send_timestamp(now_ms);
  s.tx_stop_sending[stream_id] = error_code;
  QuicFrame frame;
  frame.type = static_cast<std::uint64_t>(QuicFrameType::kStopSending);
  frame.stream_id = stream_id;
  frame.value = error_code;
  auto emitted = s.emit_frame(frame, true, ts);
  if (!emitted) return emitted.error();
  return emitted.value();
}

Result<std::size_t> QuicConnection::receive_packet(
    std::string_view packet, std::int64_t now_ms, QuicEcnCodepoint ecn) {
  return receive_packet_on_path(packet, 0U, now_ms, ecn);
}

Result<std::size_t> QuicConnection::receive_packet_on_path(
    std::string_view packet, std::uint64_t path_id, std::int64_t now_ms,
    QuicEcnCodepoint ecn) {
  if (!impl_ || impl_->is_closed) {
    return Error(ErrorCode::kInvalidState, "QUIC: connection is closed");
  }
  auto& s = *impl_;
  if (s.multipath_enabled) {
    auto* path = s.find_path(path_id);
    if (path == nullptr) {
      if (path_id > s.local_max_path_id) {
        return Error(ErrorCode::kInvalidState,
                     "QUIC: receive on unknown path");
      }
      // Peer-initiated path: create state on first packet (PATH_CHALLENGE).
      auto& created = s.ensure_path(path_id);
      if (created.dcid.empty()) created.dcid = s.options.dcid;
    } else if (path->abandoned) {
      return Error(ErrorCode::kInvalidState,
                   "QUIC: receive on abandoned path");
    }
  } else if (path_id != 0U) {
    return Error(ErrorCode::kInvalidState,
                 "QUIC: multipath is not enabled");
  }
  s.rx_path_id = path_id;
  struct RxPathGuard {
    Impl* impl;
    ~RxPathGuard() { impl->rx_path_id = 0U; }
  } rx_guard{&s};
  const bool short_header =
      !packet.empty() &&
      (static_cast<unsigned char>(packet[0]) & 0x80U) == 0U;
  std::vector<std::size_t> dcid_candidates{s.options.scid.size()};
  if (short_header) {
    dcid_candidates.push_back(s.last_rx_dcid_len);
    for (const auto& entry : s.issued_cids) {
      if (!entry.second.retired) dcid_candidates.push_back(entry.second.cid.size());
    }
  }
  auto try_keys = [&](const QuicKeys& keys)
      -> std::pair<foundation::Result<QuicDecodedPacket>, std::size_t> {
    foundation::Result<QuicDecodedPacket> first_err = Error(
        ErrorCode::kIo, "QUIC: packet decryption failed");
    for (const std::size_t len : dcid_candidates) {
      if (len > 20U || (short_header && packet.size() <= 1U + len)) continue;
      auto attempt =
          quic_unprotect(keys, packet, len, s.largest_received_pn);
      if (attempt) return {std::move(attempt), len};
      if (len == s.options.scid.size()) first_err = attempt.error();
      else if (!short_header) first_err = attempt.error();
    }
    return {std::move(first_err), s.options.scid.size()};
  };

  auto trial = try_keys(s.options.read_keys);
  foundation::Result<QuicDecodedPacket> decoded = std::move(trial.first);
  std::size_t matched_dcid_len = trial.second;
  if (short_header && !decoded && s.ku_enabled) {
    auto next_trial = try_keys(s.next_read_keys);
    if (next_trial.first.ok() &&
        next_trial.first.value().header.key_phase != s.read_phase) {
      const bool new_phase = next_trial.first.value().header.key_phase;
      auto promoted = s.promote_peer_key_phase(new_phase);
      if (!promoted) return promoted.error();
      decoded = std::move(next_trial.first);
      matched_dcid_len = next_trial.second;
    }
  }
  if (short_header && !decoded && s.ku_enabled && s.has_prev_read_keys) {
    // In-flight packets protected with the previous generation may still
    // arrive after the phase flip; accept them without rolling keys back.
    auto prev_trial = try_keys(s.prev_read_keys);
    if (prev_trial.first.ok() &&
        prev_trial.first.value().header.key_phase != s.read_phase) {
      decoded = std::move(prev_trial.first);
      matched_dcid_len = prev_trial.second;
    }
  }
  if (!decoded) {
    // RFC 9000 section 10.3.2: an undecryptable short-header packet whose
    // trailing 16 bytes match a peer-issued Stateless Reset Token terminates
    // the connection silently (no further packets are sent).
    if (short_header) {
      for (const auto& entry : s.peer_cids) {
        if (quic_is_stateless_reset(packet, entry.reset_token)) {
          s.stateless_reset_received_flag = true;
          s.is_closed = true;
          s.note_activity(now_ms);
          return std::size_t(0);
        }
      }
    }
    return decoded.error();
  }
  // RFC 9000 section 13.4.1: count ECN markings once per processed QUIC
  // packet so peer ACK_ECN frames can report them.
  if (s.options.ecn_enabled) {
    if (ecn == QuicEcnCodepoint::kEct0) ++s.ecn_ect0_received;
    else if (ecn == QuicEcnCodepoint::kEct1) ++s.ecn_ect1_received;
    else if (ecn == QuicEcnCodepoint::kCe) ++s.ecn_ce_received;
  }
  if (short_header && packet.size() >= 1U + matched_dcid_len) {
    s.last_rx_dcid_len = matched_dcid_len;
    s.last_rx_dcid.assign(packet.substr(1U, matched_dcid_len));
  } else {
    s.last_rx_dcid.clear();
  }
  if (decoded.value().packet_number > s.largest_received_pn) {
    s.largest_received_pn = decoded.value().packet_number;
  }
  auto frames = quic_decode_frames(decoded.value().payload);
  if (!frames) return frames.error();
  // RFC 9000 section 13.2.1: only ack-eliciting packets trigger an ACK;
  // pure ACK / PADDING / CONNECTION_CLOSE packets must not be acknowledged
  // (otherwise two endpoints ACK each other's ACKs forever).
  const std::int64_t ts = s.effective_now(now_ms);
  {
    const auto kPadding = static_cast<std::uint64_t>(QuicFrameType::kPadding);
    const auto kAck = static_cast<std::uint64_t>(QuicFrameType::kAck);
    const auto kAckEcn = static_cast<std::uint64_t>(QuicFrameType::kAckEcn);
    const auto kPathAck =
        static_cast<std::uint64_t>(QuicFrameType::kPathAck);
    const auto kPathAckEcn =
        static_cast<std::uint64_t>(QuicFrameType::kPathAckEcn);
    const auto kClose =
        static_cast<std::uint64_t>(QuicFrameType::kConnectionClose);
    bool ack_eliciting = false;
    for (const auto& frame : frames.value()) {
      if (frame.type != kPadding && frame.type != kAck &&
          frame.type != kAckEcn && frame.type != kPathAck &&
          frame.type != kPathAckEcn && frame.type != kClose &&
          frame.type != kClose + 1U) {
        ack_eliciting = true;
        break;
      }
    }
    if (ack_eliciting) {
      if (path_id == 0U) {
        const std::uint64_t pn = decoded.value().packet_number;
        s.pending_ack_pns[pn] = ts;
        ++s.ack_eliciting_since_ack;
        if (!s.ack_eliciting_rx_since_ack) {
          s.first_ack_eliciting_rx_ms = ts;
        }
        s.ack_eliciting_rx_since_ack = true;
        if (pn < s.largest_received_pn) {
          const bool immediate =
              !s.peer_ack_frequency.received ||
              (s.peer_ack_frequency.reordering_threshold > 0U &&
               s.largest_received_pn - pn >=
                   s.peer_ack_frequency.reordering_threshold);
          if (immediate) s.ack_reorder_immediate = true;
        }
      }
      if (s.multipath_enabled) {
        auto* p = s.find_path(path_id);
        if (p != nullptr) {
          p->pending_ack_pns[decoded.value().packet_number] = ts;
        }
      }
    }
  }
  s.note_activity(now_ms);
  for (const auto& frame : frames.value()) {
    auto handled = s.handle_frame(frame, ts);
    if (!handled) return handled.error();
  }
  return frames.value().size();
}

Result<QuicStreamData> QuicConnection::read_stream(std::uint64_t stream_id) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "QUIC: no connection");
  auto it = impl_->rx.find(stream_id);
  if (it == impl_->rx.end()) {
    return Error(ErrorCode::kNotFound, "QUIC: unknown stream");
  }
  auto& state = it->second;
  QuicStreamData result;
  result.stream_id = stream_id;
  result.fin = state.fin;
  auto reset_it = impl_->rx_reset.find(stream_id);
  if (reset_it != impl_->rx_reset.end()) {
    result.reset = true;
    result.reset_error_code = reset_it->second.error_code;
    result.fin = true;
  }
  while (state.bytes.count(state.read_cursor) != 0U) {
    result.data.push_back(state.bytes[state.read_cursor]);
    state.bytes.erase(state.read_cursor);
    ++state.read_cursor;
  }
  if (result.reset) {
    // Bytes beyond a gap can never arrive after RESET_STREAM; drop them so
    // the receive side completes once all contiguous bytes are consumed.
    state.bytes.clear();
  }
  const std::size_t n = result.data.size();
  state.consumed += n;
  impl_->bytes_consumed += n;
  const bool stream_complete = result.fin && state.bytes.empty();
  impl_->update_flow_credit(stream_id, stream_complete ? nullptr : &state);
  if (stream_complete) impl_->rx.erase(it);
  return result;
}

std::vector<std::uint64_t> QuicConnection::inbound_streams() const noexcept {
  std::vector<std::uint64_t> ids;
  if (impl_) {
    ids.reserve(impl_->rx.size());
    for (const auto& entry : impl_->rx) ids.push_back(entry.first);
  }
  return ids;
}

Result<std::optional<std::string>> QuicConnection::take_ack(
    std::int64_t now_ms) {
  if (!impl_ || impl_->is_closed || impl_->pending_ack_pns.empty()) {
    return std::optional<std::string>{};
  }
  auto& s = *impl_;
  const std::int64_t send_ts = s.effective_now(now_ms);
  if (!s.ack_due(send_ts)) {
    return std::optional<std::string>{};
  }
  std::uint64_t largest = 0U;
  std::uint64_t smallest = std::numeric_limits<std::uint64_t>::max();
  std::int64_t largest_rx_ms = 0;
  bool have_largest = false;
  for (const auto& entry : s.pending_ack_pns) {
    if (!have_largest || entry.first > largest) {
      largest = entry.first;
      largest_rx_ms = entry.second;
      have_largest = true;
    }
    smallest = std::min(smallest, entry.first);
  }
  s.pending_ack_pns.clear();
  s.ack_eliciting_since_ack = 0U;
  s.ack_eliciting_rx_since_ack = false;
  s.ack_reorder_immediate = false;
  // RFC 9000 section 19.3: ACK Delay is the time between receiving the
  // largest acknowledged packet and sending the ACK, in units of
  // 2^ack_delay_exponent microseconds.
  const std::uint64_t delay_ms = static_cast<std::uint64_t>(
      std::min<std::int64_t>(std::max<std::int64_t>(0, send_ts - largest_rx_ms),
                             std::int64_t{1} << 40));
  const unsigned shift =
      std::min<unsigned>(s.options.ack_delay_exponent, 20U);
  QuicFrame ack;
  ack.type = s.options.ecn_enabled
                 ? static_cast<std::uint64_t>(QuicFrameType::kAckEcn)
                 : static_cast<std::uint64_t>(QuicFrameType::kAck);
  ack.largest_ack = largest;
  ack.ack_delay = (delay_ms * 1000ULL) >> shift;
  ack.ack_ranges = single_ack_range(largest, smallest);
  if (ack.type == static_cast<std::uint64_t>(QuicFrameType::kAckEcn)) {
    ack.ecn_ect0 = s.ecn_ect0_received;
    ack.ecn_ect1 = s.ecn_ect1_received;
    ack.ecn_ce = s.ecn_ce_received;
  }
  auto emitted = s.emit_frame(ack);
  if (!emitted) return emitted.error();
  return std::optional<std::string>(std::move(emitted.value().front()));
}

Result<std::optional<std::string>> QuicConnection::take_path_ack(
    std::uint64_t path_id, std::int64_t now_ms) {
  if (!impl_ || impl_->is_closed) {
    return std::optional<std::string>{};
  }
  auto& s = *impl_;
  if (!s.multipath_enabled) {
    return Error(ErrorCode::kInvalidState,
                 "QUIC: multipath is not enabled");
  }
  auto* path = s.find_path(path_id);
  if (path == nullptr || path->abandoned) {
    return Error(ErrorCode::kInvalidState,
                 "QUIC: unknown or abandoned path");
  }
  if (path->pending_ack_pns.empty()) {
    return std::optional<std::string>{};
  }
  std::uint64_t largest = 0U;
  std::uint64_t smallest = std::numeric_limits<std::uint64_t>::max();
  std::int64_t largest_rx_ms = 0;
  bool have_largest = false;
  for (const auto& entry : path->pending_ack_pns) {
    if (!have_largest || entry.first > largest) {
      largest = entry.first;
      largest_rx_ms = entry.second;
      have_largest = true;
    }
    smallest = std::min(smallest, entry.first);
  }
  path->pending_ack_pns.clear();
  const std::int64_t send_ts = s.effective_now(now_ms);
  const std::uint64_t delay_ms = static_cast<std::uint64_t>(
      std::min<std::int64_t>(std::max<std::int64_t>(0, send_ts - largest_rx_ms),
                             std::int64_t{1} << 40));
  const unsigned shift = static_cast<unsigned>(
      std::min<std::uint64_t>(s.options.ack_delay_exponent, 20U));
  QuicFrame ack;
  ack.type = s.options.ecn_enabled
                 ? static_cast<std::uint64_t>(QuicFrameType::kPathAckEcn)
                 : static_cast<std::uint64_t>(QuicFrameType::kPathAck);
  ack.path_id = path_id;
  ack.largest_ack = largest;
  ack.ack_delay = (delay_ms * 1000ULL) >> shift;
  ack.ack_ranges = single_ack_range(largest, smallest);
  if (ack.type == static_cast<std::uint64_t>(QuicFrameType::kPathAckEcn)) {
    ack.ecn_ect0 = s.ecn_ect0_received;
    ack.ecn_ect1 = s.ecn_ect1_received;
    ack.ecn_ce = s.ecn_ce_received;
  }
  const std::int64_t ts = s.send_timestamp(now_ms);
  auto emitted = s.emit_on_path(path_id, ack, ts);
  if (!emitted) return emitted.error();
  return std::optional<std::string>(std::move(emitted.value()));
}

Result<std::optional<std::string>> QuicConnection::take_control(
    std::int64_t now_ms) {
  if (!impl_ || impl_->is_closed || impl_->pending_control.empty()) {
    return std::optional<std::string>{};
  }
  auto& s = *impl_;
  s.note_activity(now_ms);
  const std::int64_t ts = s.send_timestamp(now_ms);
  std::vector<QuicFrame> batch;
  std::vector<QuicFrame> credit_frames;
  const auto kMaxData = static_cast<std::uint64_t>(QuicFrameType::kMaxData);
  const auto kMaxStreamData =
      static_cast<std::uint64_t>(QuicFrameType::kMaxStreamData);
  std::string encoded_so_far;
  for (const auto& frame : s.pending_control) {
    auto encoded = quic_encode_frame(frame);
    if (!encoded) return encoded.error();
    if (!batch.empty() &&
        encoded_so_far.size() + encoded.value().size() >
            s.options.max_packet_payload - 64U) {
      break;
    }
    encoded_so_far.append(encoded.value());
    batch.push_back(frame);
    if (frame.type == kMaxData || frame.type == kMaxStreamData) {
      credit_frames.push_back(frame);
    }
  }
  s.pending_control.erase(
      s.pending_control.begin(),
      s.pending_control.begin() + static_cast<std::ptrdiff_t>(batch.size()));
  auto emitted = s.emit_control_packet(batch, ts);
  if (!emitted) return emitted.error();
  if (!credit_frames.empty()) {
    Impl::SentControl sent;
    sent.packet_number = emitted.value().second;
    sent.frames = std::move(credit_frames);
    sent.sent_at_ms = ts;
    s.unacked_control.push_back(std::move(sent));
  }
  return std::optional<std::string>(std::move(emitted.value().first));
}

Result<std::optional<std::string>> QuicConnection::take_path_control(
    std::uint64_t path_id, std::int64_t now_ms) {
  if (!impl_ || impl_->is_closed) {
    return std::optional<std::string>{};
  }
  auto& s = *impl_;
  if (!s.multipath_enabled) {
    return Error(ErrorCode::kInvalidState,
                 "QUIC: multipath is not enabled");
  }
  auto* path = s.find_path(path_id);
  if (path == nullptr || path->abandoned || path->pending_control.empty()) {
    return std::optional<std::string>{};
  }
  s.note_activity(now_ms);
  const std::int64_t ts = s.send_timestamp(now_ms);
  std::vector<QuicFrame> batch;
  std::string encoded_so_far;
  for (const auto& frame : path->pending_control) {
    auto encoded = quic_encode_frame(frame);
    if (!encoded) return encoded.error();
    if (!batch.empty() &&
        encoded_so_far.size() + encoded.value().size() >
            s.options.max_packet_payload - 64U) {
      break;
    }
    encoded_so_far.append(encoded.value());
    batch.push_back(frame);
  }
  path->pending_control.erase(
      path->pending_control.begin(),
      path->pending_control.begin() + static_cast<std::ptrdiff_t>(batch.size()));
  Impl::PathContext ctx(&s, path_id);
  auto emitted = s.emit_control_packet(batch, ts);
  if (!emitted) return emitted.error();
  s.largest_sent_pn = std::max(s.largest_sent_pn, s.next_pn - 1U);
  return std::optional<std::string>(std::move(emitted.value().first));
}

Result<std::vector<std::string>> QuicConnection::retransmit(
    std::int64_t now_ms) {
  if (!impl_ || impl_->is_closed) return std::vector<std::string>{};
  auto& s = *impl_;
  const std::int64_t ts = s.effective_now(now_ms);
  std::vector<std::string> out;
  std::vector<Impl::SentFrame> fast_retransmit;
  fast_retransmit.swap(s.pending_loss_retransmit);
  for (const auto& lost : fast_retransmit) {
    auto emitted = s.retransmit_record(lost, ts, out, true);
    if (!emitted) return emitted.error();
  }
  for (auto& sent : s.unacked) {
    const std::int64_t backoff =
        s.pto_ms * (1LL << std::min(sent.retries, 4));
    if (ts - sent.sent_at_ms < backoff) continue;
    const std::uint64_t old_path = sent.path_id;
    const std::size_t old_size = sent.packet_size;
    auto emitted = s.retransmit_record(sent, ts, out, false);
    if (!emitted) return emitted.error();
    sent.packet_number = s.next_pn - 1U;
    sent.sent_at_ms = ts;
    sent.packet_size = out.back().size();
    sent.is_retransmission = true;
    ++sent.retries;
    s.largest_sent_pn = std::max(s.largest_sent_pn, sent.packet_number);
    if (s.multipath_enabled) {
      const std::uint64_t new_path = s.last_emit_path_id;
      if (new_path != old_path) {
        if (auto* old_p = s.find_path(old_path); old_p != nullptr) {
          old_p->bytes_in_flight =
              old_p->bytes_in_flight > old_size
                  ? old_p->bytes_in_flight - old_size
                  : 0U;
        }
        s.path_on_send(new_path, sent.packet_size, sent.data.size());
      } else if (auto* p = s.find_path(old_path); p != nullptr) {
        p->bytes_in_flight =
            p->bytes_in_flight > old_size
                ? p->bytes_in_flight - old_size + sent.packet_size
                : sent.packet_size;
      }
      sent.path_id = new_path;
    }
  }
  // Retransmit unacknowledged flow-control credit packets until ACKed; receiver
  // applies MAX_DATA / MAX_STREAM_DATA monotonically so duplicates are harmless.
  std::size_t ctrl_retransmitted = 0U;
  for (auto& ctrl : s.unacked_control) {
    if (ctrl_retransmitted >= 8U) break;
    const std::int64_t backoff =
        s.pto_ms * (1LL << std::min(ctrl.retries, 4));
    if (ts - ctrl.sent_at_ms < backoff) continue;
    auto emitted = s.emit_control_packet(ctrl.frames);
    if (!emitted) return emitted.error();
    ctrl.packet_number = emitted.value().second;
    ctrl.sent_at_ms = ts;
    ++ctrl.retries;
    out.push_back(std::move(emitted.value().first));
    ++ctrl_retransmitted;
  }
  // RFC 9000 section 5.1: retransmit unacknowledged NEW_/RETIRE_CONNECTION_ID
  // frames after PTO backoff. NEW_CONNECTION_ID carries the current
  // retire_prior_to so retransmissions never regress peer CID retirement.
  std::size_t cid_retransmitted = 0U;
  for (auto& entry : s.unacked_cid_frames) {
    if (cid_retransmitted >= 8U) break;
    const std::int64_t backoff =
        s.pto_ms * (1LL << std::min(entry.retries, 4));
    if (ts - entry.sent_at_ms < backoff) continue;
    QuicFrame frame = entry.frame;
    if (frame.type ==
        static_cast<std::uint64_t>(QuicFrameType::kNewConnectionId)) {
      frame.retire_prior_to =
          std::max(frame.retire_prior_to, s.retire_prior_to_sent);
    }
    auto emitted = s.emit_frame(frame, false, ts);
    if (!emitted) return emitted.error();
    entry.frame = std::move(frame);
    entry.packet_number = s.next_pn - 1U;
    entry.sent_at_ms = ts;
    ++entry.retries;
    s.largest_sent_pn = std::max(s.largest_sent_pn, entry.packet_number);
    out.insert(out.end(), emitted.value().begin(), emitted.value().end());
    ++cid_retransmitted;
  }
  // RFC 9000 section 3.5 / 19.4 / 19.5: retransmit unacknowledged
  // RESET_STREAM / STOP_SENDING frames on PTO backoff; duplicates are
  // idempotent at the receiver.
  std::size_t stream_ctrl_retransmitted = 0U;
  for (auto& entry : s.unacked_stream_frames) {
    if (stream_ctrl_retransmitted >= 8U) break;
    const std::int64_t backoff =
        s.pto_ms * (1LL << std::min(entry.retries, 4));
    if (ts - entry.sent_at_ms < backoff) continue;
    auto emitted = s.emit_frame(entry.frame, false, ts);
    if (!emitted) return emitted.error();
    entry.packet_number = s.next_pn - 1U;
    entry.sent_at_ms = ts;
    ++entry.retries;
    s.largest_sent_pn = std::max(s.largest_sent_pn, entry.packet_number);
    out.insert(out.end(), emitted.value().begin(), emitted.value().end());
    ++stream_ctrl_retransmitted;
  }
  // RFC 9000 section 9.4: retransmit the active PATH_CHALLENGE on PTO backoff
  // until the peer's matching PATH_RESPONSE validates the path.
  if (!s.path_challenge.empty() && s.path_challenge_retries < 8) {
    const std::int64_t backoff =
        s.pto_ms * (1LL << std::min(s.path_challenge_retries, 4));
    if (ts - s.path_challenge_sent_at_ms >= backoff) {
      auto challenge = s.emit_path_challenge(ts);
      if (!challenge) return challenge.error();
      ++s.path_challenge_retries;
      out.push_back(std::move(challenge).take());
    }
  }
  // draft-ietf-quic-multipath: retransmit per-path PATH_CHALLENGE frames.
  if (s.multipath_enabled) {
    for (auto& entry : s.paths) {
      auto& p = entry.second;
      if (p.path_id == 0U || p.validated || p.abandoned ||
          p.challenge.empty() || p.challenge_retries >= 8) {
        continue;
      }
      const std::int64_t backoff =
          s.pto_ms * (1LL << std::min(p.challenge_retries, 4));
      if (ts - p.challenge_sent_at_ms < backoff) continue;
      QuicFrame frame;
      frame.type = static_cast<std::uint64_t>(QuicFrameType::kPathChallenge);
      frame.data = p.challenge;
      auto emitted = s.emit_on_path(p.path_id, frame, ts);
      if (!emitted) return emitted.error();
      p.challenge_sent_at_ms = ts;
      ++p.challenge_retries;
      s.largest_sent_pn = std::max(s.largest_sent_pn, s.next_pn - 1U);
      out.push_back(std::move(emitted).take());
    }
  }
  const std::uint64_t flush_path =
      s.multipath_enabled ? s.choose_path_for_send() : 0U;
  Impl::PathContext flush_ctx(&s, flush_path);
  auto flushed = s.flush_pending_streams(ts, out);
  if (!flushed) return flushed.error();
  auto probe = s.maybe_emit_pmtud_probe(ts, out);
  if (!probe) return probe.error();
  return out;
}

Result<std::vector<std::string>> QuicConnection::send_datagram(
    std::string_view data) {
  if (!impl_ || impl_->is_closed) {
    return Error(ErrorCode::kInvalidState, "QUIC: connection is closed");
  }
  auto& s = *impl_;
  if (s.options.max_datagram_frame_size == 0U ||
      s.options.peer_max_datagram_frame_size == 0U) {
    return Error(ErrorCode::kInvalidState,
                 "QUIC: DATAGRAM not negotiated (max_datagram_frame_size)");
  }
  if (data.size() > s.options.max_datagram_frame_size ||
      data.size() > s.options.peer_max_datagram_frame_size) {
    return Error(ErrorCode::kInvalidArgument,
                 "QUIC: DATAGRAM exceeds max_datagram_frame_size");
  }
  // One DATAGRAM frame must fit in a single packet (no fragmentation).
  const std::size_t pn_len = quic_packet_number_length(s.next_pn, 0U);
  const std::size_t overhead =
      1U + s.options.dcid.size() + pn_len + 1U + 2U + kQuicAeadTagSize;
  if (data.size() + overhead > s.options.max_packet_payload) {
    return Error(ErrorCode::kInvalidArgument,
                 "QUIC: DATAGRAM exceeds packet payload");
  }
  QuicFrame frame;
  frame.type = static_cast<std::uint64_t>(QuicFrameType::kDatagram);
  frame.data.assign(data);
  return s.emit_frame(frame);
}

Result<std::vector<std::string>> QuicConnection::take_datagrams() {
  if (!impl_) {
    return Error(ErrorCode::kInvalidState, "QUIC: no connection");
  }
  std::vector<std::string> out;
  while (!impl_->received_datagrams.empty()) {
    out.push_back(std::move(impl_->received_datagrams.front()));
    impl_->received_datagrams.pop_front();
  }
  return out;
}

Result<std::vector<std::string>> QuicConnection::send_crypto(
    std::string_view data, std::int64_t now_ms) {
  if (!impl_ || impl_->is_closed) {
    return Error(ErrorCode::kInvalidState, "QUIC: connection is closed");
  }
  auto& s = *impl_;
  s.note_activity(now_ms);
  const std::int64_t ts = s.effective_now(now_ms);
  std::vector<std::string> out;
  const std::size_t budget =
      s.options.max_packet_payload > 96U ? s.options.max_packet_payload - 96U
                                         : 1U;
  std::size_t consumed = 0U;
  while (consumed < data.size()) {
    const std::size_t chunk = std::min(data.size() - consumed, budget);
    QuicFrame frame;
    frame.type = static_cast<std::uint64_t>(QuicFrameType::kCrypto);
    frame.offset = s.tx_crypto_offset + static_cast<std::uint64_t>(consumed);
    frame.data.assign(data.substr(consumed, chunk));
    auto emitted = s.emit_control_packet({frame});
    if (!emitted) return emitted.error();
    Impl::SentControl sent;
    sent.packet_number = emitted.value().second;
    sent.frames.push_back(frame);
    sent.sent_at_ms = ts;
    s.unacked_control.push_back(std::move(sent));
    out.push_back(std::move(emitted.value().first));
    consumed += chunk;
  }
  s.tx_crypto_offset += static_cast<std::uint64_t>(data.size());
  return out;
}

Result<std::string> QuicConnection::take_crypto() {
  if (!impl_) {
    return Error(ErrorCode::kInvalidState, "QUIC: no connection");
  }
  std::string out;
  out.swap(impl_->rx_crypto_ready);
  return out;
}

void QuicConnection::note_early_packet_number(std::uint64_t packet_number,
                                              std::int64_t now_ms) {
  if (!impl_) return;
  auto& s = *impl_;
  if (packet_number > s.largest_received_pn) {
    s.largest_received_pn = packet_number;
  }
  s.pending_ack_pns[packet_number] = s.effective_now(now_ms);
}

void QuicConnection::note_early_ecn_counts(std::uint64_t ect0,
                                           std::uint64_t ect1,
                                           std::uint64_t ce) {
  if (!impl_) return;
  auto& s = *impl_;
  s.ecn_ect0_received += ect0;
  s.ecn_ect1_received += ect1;
  s.ecn_ce_received += ce;
}

void QuicConnection::seed_stream_tx_offset(std::uint64_t stream_id,
                                           std::uint64_t offset) {
  if (!impl_) return;
  impl_->tx[stream_id].offset = offset;
}

Result<void> QuicConnection::seed_stream_rx(std::uint64_t stream_id,
                                            std::uint64_t offset,
                                            std::string_view data, bool fin) {
  if (!impl_ || impl_->is_closed) {
    return Error(ErrorCode::kInvalidState, "QUIC: connection is closed");
  }
  auto& s = *impl_;
  if (data.size() > 0U && offset > (1ULL << 62)) {
    return Error(ErrorCode::kFormat, "QUIC: STREAM offset out of range");
  }
  Impl::StreamRx& state = s.get_rx(stream_id);
  const std::uint64_t end_offset =
      offset + static_cast<std::uint64_t>(data.size());
  if (end_offset > state.rx_limit) {
    return Error(ErrorCode::kInvalidState,
                 "QUIC: FLOW_CONTROL_ERROR on early stream data");
  }
  std::uint64_t new_unique = 0U;
  for (std::size_t i = 0U; i < data.size(); ++i) {
    const std::uint64_t pos = offset + static_cast<std::uint64_t>(i);
    if (state.bytes.count(pos) == 0U) ++new_unique;
  }
  if (new_unique > s.rx_max_data || s.bytes_received > s.rx_max_data - new_unique) {
    return Error(ErrorCode::kInvalidState,
                 "QUIC: FLOW_CONTROL_ERROR on early connection data");
  }
  for (std::size_t i = 0U; i < data.size(); ++i) {
    const std::uint64_t pos = offset + static_cast<std::uint64_t>(i);
    if (state.bytes.count(pos) == 0U) {
      state.bytes[pos] = data[i];
      ++state.received;
      ++s.bytes_received;
    }
  }
  if (fin) state.fin = true;
  return {};
}

Result<std::optional<std::string>> QuicConnection::on_peer_address_change(
    std::int64_t now_ms) {
  if (!impl_ || impl_->is_closed) {
    return Error(ErrorCode::kInvalidState, "QUIC: connection is closed");
  }
  auto& s = *impl_;
  s.note_activity(now_ms);
  s.rebinding_detected_flag = true;
  if (!s.path_challenge.empty()) {
    return std::optional<std::string>{};
  }
  s.path_challenge = Impl::make_path_challenge();
  s.path_validated = false;
  s.path_challenge_retries = 0;
  auto emitted = s.emit_path_challenge(s.send_timestamp(now_ms));
  if (!emitted) return emitted.error();
  return std::optional<std::string>(std::move(emitted).take());
}

bool QuicConnection::rebinding_detected() const noexcept {
  return impl_ && impl_->rebinding_detected_flag;
}

bool QuicConnection::path_validated() const noexcept {
  return impl_ && impl_->path_validated;
}

int QuicConnection::path_challenge_retries() const noexcept {
  return impl_ ? impl_->path_challenge_retries : 0;
}

std::size_t QuicConnection::pending_cid_frames() const noexcept {
  return impl_ ? impl_->unacked_cid_frames.size() : 0U;
}

Result<std::string> QuicConnection::migrate_to(std::string new_dcid,
                                               std::int64_t now_ms) {
  if (!impl_ || impl_->is_closed) {
    return Error(ErrorCode::kInvalidState, "QUIC: connection is closed");
  }
  // Short-header DCID length is not carried on the wire, but the receiver
  // locates the packet number using the length of the local CID it issued;
  // variable-length DCIDs (1..20 bytes) are supported via candidate matching.
  auto& s = *impl_;
  if (new_dcid.empty() || new_dcid.size() > 20U) {
    return Error(ErrorCode::kInvalidArgument,
                 "QUIC: migrated DCID length must be 1..20 bytes");
  }
  s.note_activity(now_ms);
  const std::string challenge = Impl::make_path_challenge();
  s.options.dcid = std::move(new_dcid);
  for (const auto& entry : s.peer_cids) {
    if (entry.cid == s.options.dcid) {
      s.peer_dcid_seq = entry.sequence_number;
      break;
    }
  }
  s.path_challenge = challenge;
  s.path_validated = false;
  s.path_challenge_retries = 0;
  auto emitted = s.emit_path_challenge(s.send_timestamp(now_ms));
  if (!emitted) return emitted.error();
  return std::move(emitted).take();
}

Result<std::string> QuicConnection::issue_connection_id(
    std::string connection_id, std::string reset_token,
    std::uint64_t retire_prior_to, std::int64_t now_ms) {
  if (!impl_ || impl_->is_closed) {
    return Error(ErrorCode::kInvalidState, "QUIC: connection is closed");
  }
  auto& s = *impl_;
  if (now_ms >= 0) s.note_activity(now_ms);
  if (connection_id.empty() || connection_id.size() > 20U ||
      reset_token.size() != 16U || retire_prior_to > s.next_issue_seq) {
    return Error(ErrorCode::kInvalidArgument,
                 "QUIC: invalid NEW_CONNECTION_ID parameters");
  }
  for (const auto& entry : s.issued_cids) {
    if (entry.second.cid == connection_id) {
      return Error(ErrorCode::kInvalidArgument, "QUIC: duplicate issued CID");
    }
  }
  const std::uint64_t seq = s.next_issue_seq++;
  if (retire_prior_to > seq) {
    return Error(ErrorCode::kInvalidArgument,
                 "QUIC: retire_prior_to exceeds sequence number");
  }
  s.issued_cids[seq] = Impl::IssuedCid{connection_id, false, reset_token};
  if (retire_prior_to > s.retire_prior_to_sent) {
    s.retire_prior_to_sent = retire_prior_to;
  }
  for (auto& entry : s.issued_cids) {
    if (entry.first < s.retire_prior_to_sent) entry.second.retired = true;
  }
  QuicFrame frame;
  frame.type = static_cast<std::uint64_t>(QuicFrameType::kNewConnectionId);
  frame.sequence_number = seq;
  frame.retire_prior_to = s.retire_prior_to_sent;
  frame.data = std::move(connection_id);
  frame.reset_token = std::move(reset_token);
  auto emitted = s.emit_frame(frame, true, s.send_timestamp(now_ms));
  if (!emitted) return emitted.error();
  return std::move(emitted.value().front());
}

Result<std::string> QuicConnection::retire_connection_id(
    std::uint64_t sequence_number) {
  if (!impl_ || impl_->is_closed) {
    return Error(ErrorCode::kInvalidState, "QUIC: connection is closed");
  }
  auto& s = *impl_;
  auto it = std::find_if(
      s.peer_cids.begin(), s.peer_cids.end(),
      [&](const Impl::PeerCid& c) { return c.sequence_number == sequence_number; });
  if (it == s.peer_cids.end()) {
    return Error(ErrorCode::kInvalidArgument,
                 "QUIC: unknown or already retired peer CID");
  }
  std::string new_dcid = s.options.dcid;
  std::uint64_t new_seq = s.peer_dcid_seq;
  if (it->cid == s.options.dcid) {
    auto alt = std::find_if(
        s.peer_cids.begin(), s.peer_cids.end(),
        [&](const Impl::PeerCid& c) { return c.sequence_number != sequence_number; });
    if (alt == s.peer_cids.end()) {
      return Error(ErrorCode::kInvalidState,
                   "QUIC: no alternative peer CID available");
    }
    new_dcid = alt->cid;
    new_seq = alt->sequence_number;
  }
  s.peer_cids.erase(it);
  s.options.dcid = std::move(new_dcid);
  s.peer_dcid_seq = new_seq;
  s.queue_retire_frame(sequence_number);
  return s.options.dcid;
}

Result<std::string> QuicConnection::rotate_peer_dcid() {
  if (!impl_ || impl_->is_closed) {
    return Error(ErrorCode::kInvalidState, "QUIC: connection is closed");
  }
  auto& s = *impl_;
  auto alt = std::find_if(s.peer_cids.begin(), s.peer_cids.end(),
                          [&](const Impl::PeerCid& c) {
                            return c.cid != s.options.dcid;
                          });
  if (alt == s.peer_cids.end()) {
    return Error(ErrorCode::kInvalidState,
                 "QUIC: no alternative peer CID available");
  }
  const std::uint64_t old_seq = s.peer_dcid_seq;
  const std::string new_dcid = alt->cid;
  const std::uint64_t new_seq = alt->sequence_number;
  s.peer_cids.erase(std::remove_if(s.peer_cids.begin(), s.peer_cids.end(),
                                   [&](const Impl::PeerCid& c) {
                                     return c.sequence_number == old_seq;
                                   }),
                    s.peer_cids.end());
  s.options.dcid = new_dcid;
  s.peer_dcid_seq = new_seq;
  s.queue_retire_frame(old_seq);
  return s.options.dcid;
}

std::uint64_t QuicConnection::current_peer_dcid_sequence() const noexcept {
  return impl_ ? impl_->peer_dcid_seq : 0U;
}

std::vector<std::string> QuicConnection::peer_connection_ids() const noexcept {
  std::vector<std::string> ids;
  if (!impl_) return ids;
  ids.reserve(impl_->peer_cids.size());
  for (const auto& entry : impl_->peer_cids) ids.push_back(entry.cid);
  return ids;
}

std::vector<std::string> QuicConnection::issued_connection_ids() const noexcept {
  std::vector<std::string> ids;
  if (!impl_) return ids;
  for (const auto& entry : impl_->issued_cids) {
    if (!entry.second.retired) ids.push_back(entry.second.cid);
  }
  return ids;
}

QuicCongestionStats QuicConnection::congestion_stats() const noexcept {
  QuicCongestionStats stats;
  if (!impl_) return stats;
  const auto& s = *impl_;
  stats.latest_rtt_ms = s.latest_rtt_ms;
  stats.min_rtt_ms = s.min_rtt_ms;
  stats.smoothed_rtt_ms =
      static_cast<std::int64_t>(std::llround(s.smoothed_rtt_ms));
  stats.rttvar_ms = static_cast<std::int64_t>(std::llround(s.rttvar_ms));
  stats.pto_ms = s.pto_ms;
  stats.cwnd_bytes = s.cwnd_bytes;
  stats.bytes_in_flight = s.bytes_in_flight;
  stats.congestion_events = s.congestion_events;
  stats.packets_lost = s.packets_lost;
  stats.in_slow_start = s.in_slow_start;
  stats.path_validated = s.path_validated;
  stats.peer_ack_delay_exponent = s.options.peer_ack_delay_exponent;
  stats.peer_max_ack_delay_ms = s.options.peer_max_ack_delay_ms;
  if (s.options.congestion.algorithm == QuicCongestionAlgorithm::kCubic &&
      s.cubic_w_max_mss > 0.0) {
    stats.cubic_w_max_bytes = static_cast<std::uint64_t>(std::llround(
        s.cubic_w_max_mss *
        static_cast<double>(std::max<std::uint64_t>(
            1U, s.options.max_packet_payload))));
  }
  if (s.is_bbr_family()) {
    stats.bbr_max_bw_bytes_per_sec =
        static_cast<std::uint64_t>(std::llround(s.bbr_max_bw_bps));
    stats.bbr_pacing_rate_bytes_per_sec =
        static_cast<std::uint64_t>(std::llround(s.bbr_pacing_rate_bps()));
    stats.bbr_bdp_bytes =
        static_cast<std::uint64_t>(std::llround(s.bbr_bdp_bytes_value()));
    stats.bbr_mode = static_cast<std::uint8_t>(s.bbr_state);
    stats.bbr_cycle_phase = s.bbr_cycle_index;
  }
  if (s.is_bbr2()) {
    stats.bbr2_inflight_hi_bytes = s.bbr2_inflight_hi_bytes;
    stats.bbr2_max_inflight_bytes = s.bbr2_max_inflight_bytes;
    stats.bbr2_loss_rate = s.bbr2_loss_rate;
    stats.bbr2_ecn_rate = s.bbr2_ecn_rate;
    stats.bbr2_pacing_gain = s.bbr_pacing_gain();
  }
  return stats;
}

QuicEcnStats QuicConnection::ecn_stats() const noexcept {
  QuicEcnStats stats;
  if (!impl_) return stats;
  const auto& s = *impl_;
  stats.ect0_received = s.ecn_ect0_received;
  stats.ect1_received = s.ecn_ect1_received;
  stats.ce_received = s.ecn_ce_received;
  stats.ect0_acked = s.ecn_ect0_acked;
  stats.ect1_acked = s.ecn_ect1_acked;
  stats.ce_acked = s.ecn_ce_acked;
  stats.ecn_congestion_events = s.ecn_congestion_events;
  stats.ecn_active = s.ecn_active;
  return stats;
}

QuicPmtudStats QuicConnection::pmtud_stats() const noexcept {
  QuicPmtudStats stats;
  if (!impl_) return stats;
  const auto& s = *impl_;
  stats.enabled = s.pmtud.active;
  stats.search_complete = s.pmtud.complete;
  stats.current_max_payload = s.options.max_packet_payload;
  stats.search_low = s.pmtud.low;
  stats.search_high = s.pmtud.high;
  stats.last_probe_size = s.pmtud.last_probe_size;
  stats.probes_sent = s.pmtud.probes_sent;
  stats.probes_acked = s.pmtud.probes_acked;
  stats.probes_lost = s.pmtud.probes_lost;
  return stats;
}

Result<std::string> QuicConnection::send_ack_frequency(
    std::uint64_t ack_eliciting_threshold, std::uint64_t max_ack_delay_us,
    std::uint64_t reordering_threshold, std::int64_t now_ms) {
  if (!impl_ || impl_->is_closed) {
    return Error(ErrorCode::kInvalidState, "QUIC: connection is closed");
  }
  auto& s = *impl_;
  constexpr std::uint64_t kMaxVarint = (1ULL << 62) - 1U;
  if (max_ack_delay_us >= (1ULL << 14) * 1000ULL) {
    return Error(ErrorCode::kInvalidArgument,
                 "QUIC: ACK_FREQUENCY max_ack_delay_us must be < 2^14 ms");
  }
  if (ack_eliciting_threshold > kMaxVarint ||
      reordering_threshold > kMaxVarint) {
    return Error(ErrorCode::kInvalidArgument,
                 "QUIC: ACK_FREQUENCY field exceeds varint range");
  }
  s.note_activity(now_ms);
  const std::int64_t ts = s.send_timestamp(now_ms);
  QuicFrame frame;
  frame.type = static_cast<std::uint64_t>(QuicFrameType::kAckFrequency);
  frame.sequence_number = s.next_ack_frequency_seq++;
  frame.ack_eliciting_threshold = ack_eliciting_threshold;
  frame.max_ack_delay_us = max_ack_delay_us;
  frame.reordering_threshold = reordering_threshold;
  auto emitted = s.emit_control_packet({frame}, ts);
  if (!emitted) return emitted.error();
  Impl::SentControl sent;
  sent.packet_number = emitted.value().second;
  sent.frames.push_back(frame);
  sent.sent_at_ms = ts;
  s.unacked_control.push_back(std::move(sent));
  s.largest_sent_pn = std::max(s.largest_sent_pn, emitted.value().second);
  return std::move(emitted.value().first);
}

std::uint64_t QuicConnection::next_ack_frequency_sequence() const noexcept {
  return impl_ ? impl_->next_ack_frequency_seq : 0U;
}

QuicAckFrequencyState QuicConnection::peer_ack_frequency() const noexcept {
  QuicAckFrequencyState state;
  if (!impl_) return state;
  const auto& peer = impl_->peer_ack_frequency;
  state.received = peer.received;
  state.sequence_number = peer.sequence_number;
  state.ack_eliciting_threshold = peer.ack_eliciting_threshold;
  state.max_ack_delay_us = peer.max_ack_delay_us;
  state.reordering_threshold = peer.reordering_threshold;
  return state;
}

QuicEcnCodepoint QuicConnection::outgoing_ecn_codepoint() const noexcept {
  return impl_ && impl_->ecn_active ? QuicEcnCodepoint::kEct0
                                    : QuicEcnCodepoint::kNotEct;
}

bool QuicConnection::ecn_active() const noexcept {
  return impl_ && impl_->ecn_active;
}

std::int64_t QuicConnection::next_pacing_time_ms(std::int64_t now_ms) const noexcept {
  if (!impl_) return now_ms < 0 ? 0 : now_ms;
  const auto& s = *impl_;
  const std::int64_t ts = s.effective_now(now_ms);
  if (!s.is_bbr_family() || !s.pacing_initialized) return ts;
  const double cap = s.pacing_bucket_capacity();
  double credit = s.pacing_credit_bytes;
  if (ts > s.pacing_last_ms) {
    credit = std::min(
        cap, credit + (s.bbr_pacing_rate_bps() / 1000.0) *
                          static_cast<double>(ts - s.pacing_last_ms));
  }
  const double need = static_cast<double>(
      s.estimate_packet_size(s.options.max_packet_payload - 64U));
  if (credit + 1e-6 >= need) return ts;
  const double rate_per_ms = s.bbr_pacing_rate_bps() / 1000.0;
  if (rate_per_ms <= 0.0) return ts;
  const auto wait_ms = static_cast<std::int64_t>(
      std::ceil((need - credit) / rate_per_ms));
  return ts + std::max<std::int64_t>(1, wait_ms);
}

std::string QuicConnection::current_dcid() const noexcept {
  return impl_ ? impl_->options.dcid : std::string{};
}

std::uint64_t QuicConnection::next_packet_number() const noexcept {
  return impl_ ? impl_->next_pn : 0U;
}
bool QuicConnection::closed() const noexcept {
  return !impl_ || impl_->is_closed;
}

Result<std::vector<std::string>> QuicConnection::close(
    std::uint64_t error_code, std::string_view reason, bool application_close) {
  if (!impl_) {
    return Error(ErrorCode::kInvalidState, "QUIC: no connection");
  }
  auto& s = *impl_;
  if (s.is_closed) return std::vector<std::string>{};
  QuicFrame frame;
  frame.type = static_cast<std::uint64_t>(QuicFrameType::kConnectionClose) +
               (application_close ? 1U : 0U);
  frame.error_code = error_code;
  frame.data.assign(reason);
  auto emitted = s.emit_frame(frame);
  if (!emitted) return emitted.error();
  s.is_closed = true;
  s.close_error_code_val = error_code;
  s.close_reason_val.assign(reason);
  return emitted.value();
}

bool QuicConnection::peer_closed() const noexcept {
  return impl_ && impl_->peer_closed_flag;
}

bool QuicConnection::stateless_reset_received() const noexcept {
  return impl_ && impl_->stateless_reset_received_flag;
}

std::string QuicConnection::local_stateless_reset_token() const noexcept {
  return impl_ ? impl_->options.stateless_reset_token : std::string{};
}

Result<std::optional<std::string>> QuicConnection::stateless_reset_for(
    std::string_view triggering_packet) const {
  if (!impl_) return Error(ErrorCode::kInvalidState, "QUIC: no connection");
  const auto& s = *impl_;
  // RFC 9000 section 10.3.1: only answer a short-header packet long enough to
  // produce a strictly smaller Stateless Reset packet (at least 21 bytes).
  if (triggering_packet.size() < 22U) return std::optional<std::string>{};
  const auto first = static_cast<unsigned char>(triggering_packet[0]);
  if ((first & 0xC0U) != 0x40U) return std::optional<std::string>{};
  if (s.options.stateless_reset_token.size() != 16U) {
    return std::optional<std::string>{};
  }
  auto pkt = quic_encode_stateless_reset(s.options.stateless_reset_token,
                                         triggering_packet.size() - 1U);
  if (!pkt) return pkt.error();
  return std::optional<std::string>(std::move(pkt).take());
}

bool QuicConnection::stream_reset_sent(std::uint64_t stream_id) const noexcept {
  return impl_ && impl_->tx_reset.count(stream_id) != 0U;
}

bool QuicConnection::stream_reset_received(
    std::uint64_t stream_id) const noexcept {
  return impl_ && impl_->rx_reset.count(stream_id) != 0U;
}

std::uint64_t QuicConnection::stream_reset_error_code(
    std::uint64_t stream_id) const noexcept {
  if (!impl_) return 0U;
  auto it = impl_->rx_reset.find(stream_id);
  return it != impl_->rx_reset.end() ? it->second.error_code : 0U;
}

bool QuicConnection::stop_sending_sent(std::uint64_t stream_id) const noexcept {
  return impl_ && impl_->tx_stop_sending.count(stream_id) != 0U;
}

bool QuicConnection::stop_sending_received(
    std::uint64_t stream_id) const noexcept {
  return impl_ && impl_->rx_stop_sending.count(stream_id) != 0U;
}

std::uint64_t QuicConnection::stop_sending_error_code(
    std::uint64_t stream_id) const noexcept {
  if (!impl_) return 0U;
  auto it = impl_->rx_stop_sending.find(stream_id);
  return it != impl_->rx_stop_sending.end() ? it->second : 0U;
}

std::size_t QuicConnection::pending_stream_control_frames() const noexcept {
  return impl_ ? impl_->unacked_stream_frames.size() : 0U;
}

Result<std::vector<std::string>> QuicConnection::increase_max_streams(
    std::uint64_t bidi_limit, std::uint64_t uni_limit, std::int64_t now_ms) {
  if (!impl_ || impl_->is_closed) {
    return Error(ErrorCode::kInvalidState, "QUIC: connection is closed");
  }
  auto& s = *impl_;
  if (bidi_limit < s.options.max_streams_bidi ||
      uni_limit < s.options.max_streams_uni) {
    return Error(ErrorCode::kInvalidArgument,
                 "QUIC: MAX_STREAMS cannot decrease local stream limits");
  }
  s.note_activity(now_ms);
  if (bidi_limit > s.options.max_streams_bidi) {
    s.options.max_streams_bidi = bidi_limit;
    QuicFrame frame;
    frame.type = static_cast<std::uint64_t>(QuicFrameType::kMaxStreams);
    frame.value = bidi_limit;
    s.queue_control_frame(std::move(frame));
  }
  if (uni_limit > s.options.max_streams_uni) {
    s.options.max_streams_uni = uni_limit;
    QuicFrame frame;
    frame.type = static_cast<std::uint64_t>(QuicFrameType::kMaxStreams) + 1U;
    frame.value = uni_limit;
    s.queue_control_frame(std::move(frame));
  }
  std::vector<std::string> out;
  for (int i = 0; i < 2; ++i) {
    auto ctrl = take_control(now_ms);
    if (!ctrl) return ctrl.error();
    if (!ctrl.value().has_value()) break;
    out.push_back(std::move(ctrl.value().value()));
  }
  return out;
}

std::uint64_t QuicConnection::local_max_streams(bool bidirectional) const
    noexcept {
  if (!impl_) return 0U;
  return bidirectional ? impl_->options.max_streams_bidi
                       : impl_->options.max_streams_uni;
}

std::uint64_t QuicConnection::peer_max_streams(bool bidirectional) const
    noexcept {
  if (!impl_) return 0U;
  return bidirectional ? impl_->options.peer_max_streams_bidi
                       : impl_->options.peer_max_streams_uni;
}

Result<std::string> QuicConnection::issue_new_token(std::string_view token) {
  if (!impl_ || impl_->is_closed) {
    return Error(ErrorCode::kInvalidState, "QUIC: connection is closed");
  }
  if (token.empty() || token.size() > 2048U) {
    return Error(ErrorCode::kInvalidArgument, "QUIC: invalid NEW_TOKEN length");
  }
  QuicFrame frame;
  frame.type = static_cast<std::uint64_t>(QuicFrameType::kNewToken);
  frame.data.assign(token);
  auto emitted = impl_->emit_frame(frame);
  if (!emitted) return emitted.error();
  impl_->largest_sent_pn =
      std::max(impl_->largest_sent_pn, impl_->next_pn - 1U);
  return std::move(emitted.value().front());
}

std::vector<std::string> QuicConnection::take_new_tokens() {
  if (!impl_) return {};
  std::vector<std::string> out;
  out.swap(impl_->received_new_tokens);
  return out;
}

Result<std::string> QuicConnection::send_handshake_done(std::int64_t now_ms) {
  if (!impl_ || impl_->is_closed) {
    return Error(ErrorCode::kInvalidState, "QUIC: connection is closed");
  }
  auto& s = *impl_;
  if (!s.options.is_server) {
    return Error(ErrorCode::kInvalidState,
                 "QUIC: HANDSHAKE_DONE can only be sent by a server");
  }
  if (s.handshake_done_sent) return std::string{};
  s.note_activity(now_ms);
  const std::int64_t ts = s.send_timestamp(now_ms);
  QuicFrame frame;
  frame.type = static_cast<std::uint64_t>(QuicFrameType::kHandshakeDone);
  auto emitted = s.emit_control_packet({frame}, ts);
  if (!emitted) return emitted.error();
  Impl::SentControl sent;
  sent.packet_number = emitted.value().second;
  sent.frames.push_back(std::move(frame));
  sent.sent_at_ms = ts;
  s.unacked_control.push_back(std::move(sent));
  s.handshake_done_sent = true;
  s.largest_sent_pn = std::max(s.largest_sent_pn, emitted.value().second);
  return std::move(emitted.value().first);
}

bool QuicConnection::handshake_done_sent() const noexcept {
  return impl_ && impl_->handshake_done_sent;
}

bool QuicConnection::handshake_done_received() const noexcept {
  return impl_ && impl_->handshake_done_received;
}

std::uint64_t QuicConnection::close_error_code() const noexcept {
  return impl_ ? impl_->close_error_code_val : 0U;
}

std::string QuicConnection::close_reason() const noexcept {
  return impl_ ? impl_->close_reason_val : std::string{};
}

bool QuicConnection::idle_timed_out(std::int64_t now_ms) const noexcept {
  if (!impl_ || impl_->is_closed || impl_->options.idle_timeout_ms <= 0 ||
      !impl_->activity_seen) {
    return false;
  }
  const std::int64_t ts = impl_->effective_now(now_ms);
  return ts - impl_->last_activity_ms >= impl_->options.idle_timeout_ms;
}
std::uint64_t QuicConnection::peer_max_data() const noexcept {
  return impl_ ? impl_->options.peer_max_data : 0U;
}
std::uint64_t QuicConnection::peer_max_stream_data() const noexcept {
  return impl_ ? impl_->options.peer_max_stream_data : 0U;
}
std::uint64_t QuicConnection::stream_peer_max_data(
    std::uint64_t stream_id) const noexcept {
  return impl_ ? impl_->tx_stream_limit_existing(stream_id) : 0U;
}
QuicFlowControlStats QuicConnection::flow_stats() const noexcept {
  QuicFlowControlStats stats;
  if (!impl_) return stats;
  const auto& s = *impl_;
  stats.bytes_sent = s.bytes_sent;
  stats.bytes_received = s.bytes_received;
  stats.bytes_consumed = s.bytes_consumed;
  for (const auto& entry : s.pending_stream) {
    for (const auto& pending : entry.second) {
      stats.pending_stream_bytes += pending.data.size();
    }
  }
  stats.peer_max_data = s.options.peer_max_data;
  stats.local_max_data = s.rx_max_data;
  stats.max_data_updates_sent = s.max_data_updates_sent;
  stats.max_stream_data_updates_sent = s.max_stream_data_updates_sent;
  stats.max_streams_updates_sent = s.max_streams_updates_sent;
  stats.streams_blocked_sent = s.streams_blocked_sent;
  stats.streams_blocked_received = s.streams_blocked_received;
  stats.flow_control_blocked_events = s.flow_control_blocked_events;
  return stats;
}

Result<void> QuicConnection::enable_key_updates(
    std::string current_read_secret, std::string current_write_secret) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "QUIC: no connection");
  auto& s = *impl_;
  if (s.is_closed) {
    return Error(ErrorCode::kInvalidState, "QUIC: connection is closed");
  }
  if (current_read_secret.size() != 32U || current_write_secret.size() != 32U ||
      s.options.read_keys.hp.size() != 16U ||
      s.options.write_keys.hp.size() != 16U) {
    return Error(ErrorCode::kInvalidArgument,
                 "QUIC key update: require 32-byte SHA-256 traffic secrets and "
                 "16-byte header protection keys");
  }
  s.ku_read_secret = std::move(current_read_secret);
  s.ku_write_secret = std::move(current_write_secret);
  s.read_phase = false;
  s.write_phase = false;
  s.ku_awaiting_confirm = false;
  s.ku_lowest_write_pn = 0U;
  s.ku_read_gen = 0U;
  s.ku_write_gen = 0U;
  s.has_prev_read_keys = false;
  auto armed = s.arm_next_read_keys();
  if (!armed) return armed.error();
  s.ku_enabled = true;
  return {};
}

bool QuicConnection::key_updates_enabled() const noexcept {
  return impl_ && impl_->ku_enabled;
}

bool QuicConnection::key_phase() const noexcept {
  return impl_ && impl_->write_phase;
}

bool QuicConnection::key_update_pending() const noexcept {
  return impl_ && impl_->ku_awaiting_confirm;
}

std::uint64_t QuicConnection::key_update_count() const noexcept {
  return impl_ ? std::max(impl_->ku_read_gen, impl_->ku_write_gen) : 0U;
}

Result<std::vector<std::string>> QuicConnection::initiate_key_update(
    std::int64_t now_ms) {
  if (!impl_ || impl_->is_closed) {
    return Error(ErrorCode::kInvalidState, "QUIC: connection is closed");
  }
  auto& s = *impl_;
  if (!s.ku_enabled) {
    return Error(ErrorCode::kNotConfigured,
                 "QUIC: key updates not enabled (enable_key_updates first)");
  }
  if (s.ku_awaiting_confirm) {
    return Error(ErrorCode::kInvalidState,
                 "QUIC: previous key update is not acknowledged yet");
  }
  // Before the first update, keys used for handshake-protected traffic are
  // phase 0; subsequent updates require an ACK of the current write phase.
  auto next_wsec = Impl::derive_ku_secret(s.ku_write_secret);
  if (!next_wsec) return next_wsec.error();
  auto wk = Impl::derive_ku_keys(next_wsec.value(), s.options.write_keys.hp);
  if (!wk) return wk.error();
  s.ku_write_secret = std::move(next_wsec).take();
  s.options.write_keys = std::move(wk).take();
  ++s.ku_write_gen;
  s.write_phase = (s.ku_write_gen % 2U) != 0U;
  s.note_activity(now_ms);

  // Emit a PING immediately protected with the new keys and new phase bit so
  // the peer observes the flip without waiting for application stream data.
  QuicFrame ping;
  ping.type = static_cast<std::uint64_t>(QuicFrameType::kPing);
  const std::uint64_t first_new_pn = s.next_pn;
  auto out = s.emit_frame(ping);
  if (!out) return out.error();
  s.ku_lowest_write_pn = first_new_pn;
  s.ku_awaiting_confirm = true;
  return out.value();
}

namespace {

// RFC 9001 section 5.8: fixed Retry key/nonce derived from
// 0xd9c9943e6101fd200021506bcc02814c73030f25c79d71ce876eca876e6fca8e with
// HKDF-Expand-Label labels "quic key" (16 bytes) and "quic iv" (12 bytes).
constexpr unsigned char kRetryIntegrityKey[16] = {
    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a,
    0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e};
constexpr unsigned char kRetryIntegrityNonce[12] = {
    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2,
    0x23, 0x98, 0x25, 0xbb};

}  // namespace

Result<std::string> quic_retry_integrity_tag(
    std::string_view original_dcid, std::string_view retry_packet_without_tag) {
  if (original_dcid.size() > 255U) {
    return Error(ErrorCode::kInvalidArgument,
                 "QUIC: ODCID too long for Retry pseudo-packet");
  }
  if (retry_packet_without_tag.size() < 7U) {
    return Error(ErrorCode::kFormat, "QUIC: Retry packet too short");
  }
  const std::string key(reinterpret_cast<const char*>(kRetryIntegrityKey),
                        sizeof(kRetryIntegrityKey));
  const std::string nonce(reinterpret_cast<const char*>(kRetryIntegrityNonce),
                          sizeof(kRetryIntegrityNonce));
  std::string aad;
  aad.reserve(1U + original_dcid.size() + retry_packet_without_tag.size());
  aad.push_back(static_cast<char>(original_dcid.size()));
  aad.append(original_dcid);
  aad.append(retry_packet_without_tag);
  return quic_aes128_gcm_encrypt(key, nonce, aad, std::string_view{});
}

Result<bool> quic_verify_retry_integrity_tag(
    std::string_view original_dcid, std::string_view retry_packet) {
  if (retry_packet.size() < 16U + 7U) return false;
  const std::string_view without_tag =
      retry_packet.substr(0U, retry_packet.size() - 16U);
  const std::string_view tag = retry_packet.substr(retry_packet.size() - 16U);
  auto expected = quic_retry_integrity_tag(original_dcid, without_tag);
  if (!expected) return expected.error();
  return foundation::constant_time_equal(tag, expected.value());
}

Result<std::string> quic_encode_retry_packet(
    std::string_view original_dcid, std::string_view dcid,
    std::string_view scid, std::string_view token, std::uint32_t version) {
  if (original_dcid.size() > 20U || dcid.size() > 20U || scid.size() > 20U) {
    return Error(ErrorCode::kInvalidArgument,
                 "QUIC: connection IDs must be at most 20 bytes");
  }
  if (scid == original_dcid) {
    return Error(
        ErrorCode::kInvalidArgument,
        "QUIC: Retry SCID must differ from the original destination connection ID");
  }
  QuicHeader header;
  header.long_header = true;
  header.long_type = QuicLongPacketType::kRetry;
  header.version = version;
  header.dcid.assign(dcid);
  header.scid.assign(scid);
  header.token.assign(token);
  auto encoded = quic_encode_header(header, 1U, 0U);
  if (!encoded) return encoded.error();
  auto tag = quic_retry_integrity_tag(original_dcid, encoded.value().bytes);
  if (!tag) return tag.error();
  std::string packet = std::move(encoded.value().bytes);
  packet.append(tag.value());
  return packet;
}

Result<QuicRetryPacket> quic_decode_retry_packet(std::string_view packet) {
  if (packet.size() < 1U + 4U + 1U + 1U + 16U) {
    return Error(ErrorCode::kFormat, "QUIC: Retry packet too short");
  }
  const auto first = static_cast<unsigned char>(packet[0]);
  if ((first & 0x80U) == 0U || (first & 0x40U) == 0U ||
      ((first >> 4U) & 0x03U) !=
          static_cast<std::uint8_t>(QuicLongPacketType::kRetry)) {
    return Error(ErrorCode::kFormat, "QUIC: not a Retry packet");
  }
  QuicRetryPacket out;
  out.version = static_cast<std::uint32_t>(read_be(packet.substr(1U, 4U), 4U));
  std::size_t pos = 5U;
  const std::size_t dcid_len = static_cast<unsigned char>(packet[pos++]);
  if (dcid_len > 20U || packet.size() < pos + dcid_len + 1U + 16U) {
    return Error(ErrorCode::kFormat, "QUIC: invalid Retry DCID");
  }
  out.dcid.assign(packet.substr(pos, dcid_len));
  pos += dcid_len;
  const std::size_t scid_len = static_cast<unsigned char>(packet[pos++]);
  if (scid_len > 20U || packet.size() < pos + scid_len + 16U) {
    return Error(ErrorCode::kFormat, "QUIC: invalid Retry SCID");
  }
  out.scid.assign(packet.substr(pos, scid_len));
  pos += scid_len;
  out.token.assign(packet.substr(pos, packet.size() - 16U - pos));
  out.integrity_tag.assign(packet.substr(packet.size() - 16U));
  return out;
}

Result<std::string> quic_encode_version_negotiation(
    std::string_view dcid, std::string_view scid,
    const std::vector<std::uint32_t>& versions) {
  if (dcid.size() > 20U || scid.size() > 20U) {
    return Error(ErrorCode::kInvalidArgument,
                 "QUIC: connection IDs must be at most 20 bytes");
  }
  std::string out;
  out.push_back(static_cast<char>(0xC0U));  // long form + fixed bit set
  append_be(out, 0U, 4U);  // Version 0 identifies Version Negotiation
  out.push_back(static_cast<char>(dcid.size()));
  out.append(dcid);
  out.push_back(static_cast<char>(scid.size()));
  out.append(scid);
  for (const std::uint32_t version : versions) {
    append_be(out, version, 4U);
  }
  return out;
}

Result<QuicVersionNegotiationPacket> quic_decode_version_negotiation(
    std::string_view packet) {
  if (packet.size() < 1U + 4U + 1U + 1U) {
    return Error(ErrorCode::kFormat,
                 "QUIC: Version Negotiation packet too short");
  }
  const auto first = static_cast<unsigned char>(packet[0]);
  if ((first & 0x80U) == 0U) {
    return Error(ErrorCode::kFormat, "QUIC: not a long header packet");
  }
  if (read_be(packet.substr(1U, 4U), 4U) != 0U) {
    return Error(ErrorCode::kFormat, "QUIC: not a Version Negotiation packet");
  }
  QuicVersionNegotiationPacket out;
  std::size_t pos = 5U;
  const std::size_t dcid_len = static_cast<unsigned char>(packet[pos++]);
  if (packet.size() < pos + dcid_len + 1U) {
    return Error(ErrorCode::kFormat, "QUIC: invalid Version Negotiation DCID");
  }
  out.dcid.assign(packet.substr(pos, dcid_len));
  pos += dcid_len;
  const std::size_t scid_len = static_cast<unsigned char>(packet[pos++]);
  if (packet.size() < pos + scid_len) {
    return Error(ErrorCode::kFormat, "QUIC: invalid Version Negotiation SCID");
  }
  out.scid.assign(packet.substr(pos, scid_len));
  pos += scid_len;
  if ((packet.size() - pos) % 4U != 0U) {
    return Error(ErrorCode::kFormat, "QUIC: truncated supported version list");
  }
  while (pos < packet.size()) {
    out.versions.push_back(
        static_cast<std::uint32_t>(read_be(packet.substr(pos, 4U), 4U)));
    pos += 4U;
  }
  return out;
}

std::string quic_derive_stateless_reset_token(std::string_view static_key,
                                              std::string_view connection_id) {
  const auto digest = foundation::hmac_sha256(static_key, connection_id);
  return std::string(reinterpret_cast<const char*>(digest.bytes.data()), 16U);
}

Result<std::string> quic_encode_stateless_reset(std::string_view reset_token,
                                                std::size_t packet_size) {
  if (reset_token.size() != 16U) {
    return Error(ErrorCode::kInvalidArgument,
                 "QUIC: Stateless Reset token must be 16 bytes");
  }
  const std::size_t size = packet_size == 0U ? 21U : packet_size;
  if (size < 21U) {
    return Error(ErrorCode::kInvalidArgument,
                 "QUIC: Stateless Reset packet must be at least 21 bytes");
  }
  std::random_device rd;
  std::mt19937 gen(rd());
  std::uniform_int_distribution<int> dist(0, 255);
  std::string packet(size, '\0');
  // Short-header form (bit 7 clear), fixed bit set (0x40), remaining bits and
  // prefix bytes unpredictable (RFC 9000 section 10.3).
  packet[0] =
      static_cast<char>(0x40U | (static_cast<unsigned>(dist(gen)) & 0x3FU));
  for (std::size_t i = 1U; i + 16U < size; ++i) {
    packet[i] = static_cast<char>(dist(gen));
  }
  packet.replace(size - 16U, 16U, reset_token);
  return packet;
}

bool quic_is_stateless_reset(std::string_view packet,
                             std::string_view reset_token) noexcept {
  if (reset_token.size() != 16U || packet.size() < 21U) return false;
  const auto first = static_cast<unsigned char>(packet[0]);
  if ((first & 0xC0U) != 0x40U) return false;
  return foundation::constant_time_equal(
      packet.substr(packet.size() - 16U), reset_token);
}

std::string quic_generate_address_token(std::string_view key,
                                        std::int64_t now_ms) {
  const std::int64_t ts = now_ms < 0 ? steady_ms() : now_ms;
  const std::uint64_t issued = static_cast<std::uint64_t>(ts);
  std::string token(40U, '\0');
  for (std::size_t i = 0U; i < 8U; ++i) {
    token[i] = static_cast<char>((issued >> (56U - 8U * i)) & 0xFFU);
  }
  const std::string nonce = random_cid_bytes(16U);
  token.replace(8U, 16U, nonce);
  const auto digest = foundation::hmac_sha256(key, std::string_view(token).substr(0U, 24U));
  for (std::size_t i = 0U; i < 16U; ++i) {
    token[24U + i] = static_cast<char>(digest.bytes[i]);
  }
  return token;
}

bool quic_verify_address_token(std::string_view key, std::string_view token,
                               std::int64_t now_ms) noexcept {
  if (token.size() != 40U) return false;
  const auto digest = foundation::hmac_sha256(key, token.substr(0U, 24U));
  std::string expected(16U, '\0');
  for (std::size_t i = 0U; i < 16U; ++i) {
    expected[i] = static_cast<char>(digest.bytes[i]);
  }
  if (!foundation::constant_time_equal(token.substr(24U, 16U), expected)) {
    return false;
  }
  const std::int64_t ts = now_ms < 0 ? steady_ms() : now_ms;
  std::uint64_t issued = 0U;
  for (std::size_t i = 0U; i < 8U; ++i) {
    issued = (issued << 8U) |
             static_cast<std::uint64_t>(
                 static_cast<unsigned char>(token[i]));
  }
  // Allow small clock skew and reject expired tokens (RFC 9000 section 8.2.1).
  return issued <= static_cast<std::uint64_t>(ts) + 60000U &&
         static_cast<std::uint64_t>(ts) - issued <=
             static_cast<std::uint64_t>(kQuicAddressTokenLifetimeMs);
}

}  // namespace apparch::platform
