#include "platform/quic.hpp"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <limits>
#include <utility>

namespace apparch::platform {

using foundation::Error;
using foundation::ErrorCode;
using foundation::Result;

namespace {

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
      type == static_cast<std::uint64_t>(QuicFrameType::kAckEcn)) {
    append_varint(out, type);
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
    } else if (frame.type == kAck || frame.type == kAckEcn) {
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
      if (frame.type == kAckEcn) {
        for (int i = 0; i < 3; ++i) {
          auto ecn = read_varint(payload, pos);
          if (!ecn) return ecn.error();
          pos += ecn.value().second;
        }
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
               (frame.type >= static_cast<std::uint64_t>(QuicFrameType::kMaxStreams) &&
                frame.type <= static_cast<std::uint64_t>(QuicFrameType::kStreamsBlocked) + 1U)) {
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
    out.bytes.push_back(static_cast<char>(
        0xC0U | (long_type << 4) | static_cast<std::uint8_t>(pn_length - 1U)));
    append_be(out.bytes, header.version, 4U);
    out.bytes.push_back(static_cast<char>(header.dcid.size()));
    out.bytes.append(header.dcid);
    out.bytes.push_back(static_cast<char>(header.scid.size()));
    out.bytes.append(header.scid);
    if (long_type == static_cast<std::uint8_t>(QuicLongPacketType::kInitial) ||
        long_type == static_cast<std::uint8_t>(QuicLongPacketType::kRetry)) {
      append_varint(out.bytes, static_cast<std::uint64_t>(header.token.size()));
      out.bytes.append(header.token);
    }
    if (long_type != static_cast<std::uint8_t>(QuicLongPacketType::kRetry)) {
      append_varint(
          out.bytes,
          static_cast<std::uint64_t>(pn_length + payload_length + kQuicAeadTagSize));
    }
  } else {
    out.bytes.push_back(static_cast<char>(
        0x40U | static_cast<std::uint8_t>(pn_length - 1U)));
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
  if (long_type == static_cast<std::uint8_t>(QuicLongPacketType::kInitial) ||
      long_type == static_cast<std::uint8_t>(QuicLongPacketType::kRetry)) {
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
    if (long_type == static_cast<std::uint8_t>(QuicLongPacketType::kInitial) ||
        long_type == static_cast<std::uint8_t>(QuicLongPacketType::kRetry)) {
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
  };
  struct StreamTx {
    std::uint64_t offset = 0;
  };
  struct StreamRx {
    std::map<std::uint64_t, char> bytes;
    std::uint64_t read_cursor = 0;
    std::uint64_t received = 0;
    bool fin = false;
  };

  QuicConnectionOptions options;
  bool is_closed = false;
  std::uint64_t next_pn = 0U;
  std::uint64_t largest_received_pn = 0U;
  std::uint64_t bytes_sent = 0U;
  std::uint64_t bytes_received = 0U;
  std::uint64_t ack_credit_sent = 0U;
  std::map<std::uint64_t, StreamTx> tx;
  std::map<std::uint64_t, StreamRx> rx;
  std::vector<SentFrame> unacked;
  std::map<std::uint64_t, std::uint64_t> pending_ack_pns;
  std::vector<QuicFrame> pending_control;

  explicit Impl(QuicConnectionOptions o) : options(std::move(o)) {}

  Result<std::vector<std::string>> emit_frame(const QuicFrame& frame) {
    auto encoded = quic_encode_frame(frame);
    if (!encoded) return encoded.error();
    QuicHeader header;
    header.long_header = false;
    header.dcid = options.dcid;
    const std::uint64_t pn = next_pn++;
    header.packet_number = pn;
    const std::size_t pn_len = quic_packet_number_length(pn, 0U);
    auto encoded_header =
        quic_encode_header(header, pn_len, encoded.value().size());
    if (!encoded_header) return encoded_header.error();
    auto packet = quic_protect_packet(
        options.write_keys, false, encoded_header.value().bytes,
        encoded_header.value().pn_offset, pn_len, pn, encoded.value());
    if (!packet) return packet.error();
    std::vector<std::string> out;
    out.push_back(std::move(packet.value()));
    return out;
  }

  Result<void> handle_frame(const QuicFrame& frame) {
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
    if (frame.type == kPadding || frame.type == kPing ||
        frame.type == static_cast<std::uint64_t>(QuicFrameType::kHandshakeDone)) {
      return {};
    }
    if (frame.type == kAck || frame.type == kAckEcn) {
      std::vector<SentFrame> remaining;
      for (const auto& sent : unacked) {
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
        if (!acked) remaining.push_back(sent);
      }
      unacked = std::move(remaining);
      return {};
    }
    if ((frame.type & ~0x07ULL) == kStream) {
      StreamRx& state = rx[frame.stream_id];
      for (std::size_t i = 0U; i < frame.data.size(); ++i) {
        const std::uint64_t offset = frame.offset + static_cast<std::uint64_t>(i);
        if (state.bytes.count(offset) == 0U) {
          state.bytes[offset] = frame.data[i];
          ++state.received;
          ++bytes_received;
        }
      }
      if (frame.fin) state.fin = true;
      // Advertise fresh flow-control credit when half the window is consumed.
      if (max_data_credit() >= options.max_data / 2U) {
        QuicFrame credit;
        credit.type = kMaxData;
        credit.value = options.max_data + bytes_received;
        pending_control.push_back(std::move(credit));
        ack_credit_sent = bytes_received;
      }
      if (state.received >= options.max_stream_data / 2U) {
        QuicFrame credit;
        credit.type = kMaxStreamData;
        credit.stream_id = frame.stream_id;
        credit.value = options.max_stream_data + state.received;
        pending_control.push_back(std::move(credit));
      }
      return {};
    }
    if (frame.type == kMaxData) {
      options.peer_max_data = std::max(options.peer_max_data, frame.value);
      return {};
    }
    if (frame.type == kMaxStreamData) {
      options.peer_max_stream_data =
          std::max(options.peer_max_stream_data, frame.value);
      return {};
    }
    if (frame.type == kClose || frame.type == kClose + 1U) {
      is_closed = true;
      return {};
    }
    return {};
  }

  std::uint64_t max_data_credit() const {
    return bytes_received >= ack_credit_sent ? bytes_received - ack_credit_sent
                                             : 0U;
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
      options.max_packet_payload < 64U) {
    return Error(ErrorCode::kInvalidArgument, "QUIC: invalid connection options");
  }
  QuicConnection conn;
  conn.impl_ = std::make_unique<Impl>(std::move(options));
  return conn;
}

Result<std::vector<std::string>> QuicConnection::send_stream(
    std::uint64_t stream_id, std::string_view data, bool fin) {
  if (!impl_ || impl_->is_closed) {
    return Error(ErrorCode::kInvalidState, "QUIC: connection is closed");
  }
  auto& s = *impl_;
  if (s.bytes_sent + data.size() > s.options.peer_max_data ||
      s.tx[stream_id].offset + data.size() >
          s.options.peer_max_stream_data) {
    return Error(ErrorCode::kInvalidState, "QUIC: flow control blocked");
  }
  const std::size_t max_chunk = s.options.max_packet_payload - 64U;
  std::vector<std::string> out;
  std::size_t pos = 0U;
  do {
    const std::size_t chunk = std::min(max_chunk, data.size() - pos);
    const bool last = pos + chunk == data.size();
    QuicFrame frame;
    frame.type = static_cast<std::uint64_t>(QuicFrameType::kStream) |
                 kQuicStreamBitOff | kQuicStreamBitLen |
                 (fin && last ? kQuicStreamBitFin : 0U);
    frame.stream_id = stream_id;
    frame.offset = s.tx[stream_id].offset;
    frame.fin = fin && last;
    frame.data.assign(data.substr(pos, chunk));
    auto emitted = s.emit_frame(frame);
    if (!emitted) return emitted.error();
    const std::uint64_t pn = s.next_pn - 1U;
    Impl::SentFrame record;
    record.packet_number = pn;
    record.stream_id = stream_id;
    record.offset = frame.offset;
    record.data = frame.data;
    record.fin = frame.fin;
    record.sent_at_ms = steady_ms();
    s.unacked.push_back(std::move(record));
    s.tx[stream_id].offset += static_cast<std::uint64_t>(chunk);
    s.bytes_sent += static_cast<std::uint64_t>(chunk);
    out.insert(out.end(), emitted.value().begin(), emitted.value().end());
    pos += chunk;
  } while (pos < data.size());
  if (data.empty() && fin) {
    QuicFrame frame;
    frame.type = static_cast<std::uint64_t>(QuicFrameType::kStream) |
                 kQuicStreamBitOff | kQuicStreamBitLen | kQuicStreamBitFin;
    frame.stream_id = stream_id;
    frame.offset = s.tx[stream_id].offset;
    frame.fin = true;
    auto emitted = s.emit_frame(frame);
    if (!emitted) return emitted.error();
    out.insert(out.end(), emitted.value().begin(), emitted.value().end());
  }
  return out;
}

Result<std::size_t> QuicConnection::receive_packet(std::string_view packet) {
  if (!impl_ || impl_->is_closed) {
    return Error(ErrorCode::kInvalidState, "QUIC: connection is closed");
  }
  auto& s = *impl_;
  auto decoded = quic_unprotect(s.options.read_keys, packet,
                                s.options.scid.size(), s.largest_received_pn);
  if (!decoded) return decoded.error();
  if (decoded.value().packet_number > s.largest_received_pn) {
    s.largest_received_pn = decoded.value().packet_number;
  }
  s.pending_ack_pns[decoded.value().packet_number] = 1U;
  auto frames = quic_decode_frames(decoded.value().payload);
  if (!frames) return frames.error();
  for (const auto& frame : frames.value()) {
    auto handled = s.handle_frame(frame);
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
  while (state.bytes.count(state.read_cursor) != 0U) {
    result.data.push_back(state.bytes[state.read_cursor]);
    state.bytes.erase(state.read_cursor);
    ++state.read_cursor;
  }
  if (state.fin && state.bytes.empty()) impl_->rx.erase(it);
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

Result<std::optional<std::string>> QuicConnection::take_ack() {
  if (!impl_ || impl_->pending_ack_pns.empty()) return std::optional<std::string>{};
  auto& s = *impl_;
  std::uint64_t largest = 0U;
  std::uint64_t smallest = std::numeric_limits<std::uint64_t>::max();
  for (const auto& entry : s.pending_ack_pns) {
    largest = std::max(largest, entry.first);
    smallest = std::min(smallest, entry.first);
  }
  s.pending_ack_pns.clear();
  QuicFrame ack;
  ack.type = static_cast<std::uint64_t>(QuicFrameType::kAck);
  ack.largest_ack = largest;
  ack.ack_delay = 0U;
  ack.ack_ranges = single_ack_range(largest, smallest);
  auto emitted = s.emit_frame(ack);
  if (!emitted) return emitted.error();
  return std::optional<std::string>(std::move(emitted.value().front()));
}

Result<std::optional<std::string>> QuicConnection::take_control() {
  if (!impl_ || impl_->pending_control.empty()) {
    return std::optional<std::string>{};
  }
  auto& s = *impl_;
  std::string payload;
  std::size_t consumed = 0U;
  for (const auto& frame : s.pending_control) {
    auto encoded = quic_encode_frame(frame);
    if (!encoded) return encoded.error();
    if (payload.size() + encoded.value().size() > s.options.max_packet_payload - 64U) {
      break;
    }
    payload.append(encoded.value());
    ++consumed;
  }
  s.pending_control.erase(s.pending_control.begin(),
                          s.pending_control.begin() +
                              static_cast<std::ptrdiff_t>(consumed));
  QuicHeader header;
  header.long_header = false;
  header.dcid = s.options.dcid;
  const std::uint64_t pn = s.next_pn++;
  header.packet_number = pn;
  const std::size_t pn_len = quic_packet_number_length(pn, 0U);
  auto encoded_header = quic_encode_header(header, pn_len, payload.size());
  if (!encoded_header) return encoded_header.error();
  auto packet = quic_protect_packet(
      s.options.write_keys, false, encoded_header.value().bytes,
      encoded_header.value().pn_offset, pn_len, pn, payload);
  if (!packet) return packet.error();
  return std::optional<std::string>(std::move(packet.value()));
}

Result<std::vector<std::string>> QuicConnection::retransmit(
    std::int64_t now_ms) {
  if (!impl_ || impl_->is_closed) return std::vector<std::string>{};
  auto& s = *impl_;
  std::vector<std::string> out;
  for (auto& sent : s.unacked) {
    const std::int64_t backoff =
        s.options.rto_ms * (1LL << std::min(sent.retries, 4));
    if (now_ms - sent.sent_at_ms < backoff) continue;
    QuicFrame frame;
    frame.type = static_cast<std::uint64_t>(QuicFrameType::kStream) |
                 kQuicStreamBitOff | kQuicStreamBitLen |
                 (sent.fin ? kQuicStreamBitFin : 0U);
    frame.stream_id = sent.stream_id;
    frame.offset = sent.offset;
    frame.fin = sent.fin;
    frame.data = sent.data;
    auto emitted = s.emit_frame(frame);
    if (!emitted) return emitted.error();
    sent.packet_number = s.next_pn - 1U;
    sent.sent_at_ms = now_ms;
    ++sent.retries;
    out.insert(out.end(), emitted.value().begin(), emitted.value().end());
  }
  return out;
}

std::uint64_t QuicConnection::next_packet_number() const noexcept {
  return impl_ ? impl_->next_pn : 0U;
}
bool QuicConnection::closed() const noexcept {
  return !impl_ || impl_->is_closed;
}
std::uint64_t QuicConnection::peer_max_data() const noexcept {
  return impl_ ? impl_->options.peer_max_data : 0U;
}
std::uint64_t QuicConnection::peer_max_stream_data() const noexcept {
  return impl_ ? impl_->options.peer_max_stream_data : 0U;
}

}  // namespace apparch::platform
