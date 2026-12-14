#include "platform/net_media.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <string_view>
#include <utility>

#include "foundation/text/checksum.hpp"

namespace apparch::platform {

using foundation::Error;
using foundation::ErrorCode;
using foundation::Result;

namespace {

constexpr std::array<char, 4> kMagic{'A', 'M', 'E', 'D'};
constexpr std::uint8_t kVersion = 1U;
constexpr std::size_t kCrcOffset = 22U;
constexpr std::size_t kPayloadOffset = kMediaPacketHeaderBytes;

Error invalid_error(const char* function, std::string text) {
  return Error(ErrorCode::kInvalidArgument,
               std::string(function) + ": " + std::move(text));
}

Error format_error(const char* function, std::string text) {
  return Error(ErrorCode::kFormat,
               std::string(function) + ": " + std::move(text));
}

void write_u32(char* data, std::uint32_t value) {
  for (std::size_t i = 0; i < 4U; ++i) {
    data[i] = static_cast<char>((value >> (24U - i * 8U)) & 0xFFU);
  }
}

std::uint32_t read_u32(const char* data) {
  std::uint32_t value = 0;
  for (std::size_t i = 0; i < 4U; ++i) {
    value = (value << 8U) |
            static_cast<std::uint32_t>(static_cast<unsigned char>(data[i]));
  }
  return value;
}

void write_u64(char* data, std::uint64_t value) {
  for (std::size_t i = 0; i < 8U; ++i) {
    data[i] = static_cast<char>((value >> (56U - i * 8U)) & 0xFFU);
  }
}

std::uint64_t read_u64(const char* data) {
  std::uint64_t value = 0;
  for (std::size_t i = 0; i < 8U; ++i) {
    value = (value << 8U) |
            static_cast<std::uint64_t>(static_cast<unsigned char>(data[i]));
  }
  return value;
}

std::int32_t sequence_distance(std::uint32_t from, std::uint32_t to) {
  std::int64_t difference = static_cast<std::int64_t>(from) -
                            static_cast<std::int64_t>(to);
  constexpr std::int64_t kRange = std::int64_t{1} << 32;
  if (difference > std::numeric_limits<std::int32_t>::max()) {
    difference -= kRange;
  } else if (difference < std::numeric_limits<std::int32_t>::min()) {
    difference += kRange;
  }
  return static_cast<std::int32_t>(difference);
}

}  // namespace

Result<std::string> encode_media_packet(const MediaPacket& packet) {
  if (packet.payload.size() > kMediaMaxPayloadBytes) {
    return invalid_error(__func__, "payload exceeds the 16-bit length field");
  }
  std::string datagram(kMediaPacketHeaderBytes + packet.payload.size(), '\0');
  char* data = datagram.data();
  std::memcpy(data, kMagic.data(), kMagic.size());
  data[4] = static_cast<char>(kVersion);
  data[5] = static_cast<char>(packet.flags & 0xFFU);
  write_u32(data + 6U, packet.sequence);
  write_u64(data + 10U, packet.timestamp_us);
  write_u32(data + 18U, static_cast<std::uint32_t>(packet.payload.size()));
  if (!packet.payload.empty()) {
    std::memcpy(data + kPayloadOffset, packet.payload.data(),
                packet.payload.size());
  }
  const std::uint32_t crc = foundation::crc32(
      std::string_view(data, kCrcOffset),
      foundation::crc32(std::string_view(data + kPayloadOffset,
                                         packet.payload.size())));
  write_u32(data + kCrcOffset, crc);
  return datagram;
}

Result<MediaPacket> decode_media_packet(std::string_view datagram) {
  if (datagram.size() < kMediaPacketHeaderBytes) {
    return format_error(__func__, "media datagram is shorter than its header");
  }
  const char* data = datagram.data();
  if (std::memcmp(data, kMagic.data(), kMagic.size()) != 0) {
    return format_error(__func__, "media datagram has an invalid magic");
  }
  if (static_cast<unsigned char>(data[4]) != kVersion) {
    return format_error(__func__, "unsupported media packet version");
  }
  const std::uint32_t payload_size = read_u32(data + 18U);
  if (payload_size > kMediaMaxPayloadBytes ||
      static_cast<std::size_t>(payload_size) !=
          datagram.size() - kMediaPacketHeaderBytes) {
    return format_error(__func__, "media payload size does not match datagram");
  }
  const std::uint32_t expected_crc = read_u32(data + kCrcOffset);
  const std::uint32_t actual_crc = foundation::crc32(
      std::string_view(data, kCrcOffset),
      foundation::crc32(std::string_view(data + kPayloadOffset,
                                         payload_size)));
  if (expected_crc != actual_crc) {
    return format_error(__func__, "media datagram CRC mismatch");
  }
  MediaPacket packet;
  packet.sequence = read_u32(data + 6U);
  packet.timestamp_us = read_u64(data + 10U);
  packet.flags = static_cast<std::uint16_t>(
      static_cast<unsigned char>(data[5]));
  packet.payload.assign(data + kPayloadOffset, payload_size);
  return packet;
}

MediaStreamSender::MediaStreamSender(UdpSocket& socket, Endpoint target,
                                     std::uint32_t first_sequence)
    : socket_(&socket),
      target_(std::move(target)),
      next_sequence_(first_sequence) {}

Result<void> MediaStreamSender::send(std::string_view payload,
                                     std::uint64_t timestamp_us,
                                     std::uint16_t flags) {
  MediaPacket packet;
  packet.sequence = next_sequence_;
  packet.timestamp_us = timestamp_us;
  packet.flags = flags;
  packet.payload.assign(payload.begin(), payload.end());
  auto result = send(packet);
  if (!result) return result.error();
  return {};
}

Result<void> MediaStreamSender::send(const MediaPacket& packet) {
  if (socket_ == nullptr) return invalid_error(__func__, "socket is null");
  auto encoded = encode_media_packet(packet);
  if (!encoded) return encoded.error();
  auto sent = socket_->send_to(target_, encoded.value().data(),
                               encoded.value().size());
  if (!sent) return sent.error();
  next_sequence_ = packet.sequence + 1U;
  return {};
}

std::uint32_t MediaStreamSender::next_sequence() const noexcept {
  return next_sequence_;
}

MediaStreamReceiver::MediaStreamReceiver(std::size_t max_pending)
    : max_pending_(std::max<std::size_t>(1U, max_pending)) {}

Result<bool> MediaStreamReceiver::push(std::string_view datagram) {
  auto decoded = decode_media_packet(datagram);
  if (!decoded) {
    ++dropped_corrupt_;
    return false;
  }
  MediaPacket packet = std::move(decoded).take();
  if (!have_sequence_) {
    next_sequence_ = packet.sequence;
    have_sequence_ = true;
  }
  const std::int32_t distance =
      sequence_distance(packet.sequence, next_sequence_);
  if (distance < 0) {
    ++dropped_late_;
    return false;
  }
  if (pending_.find(packet.sequence) != pending_.end()) {
    ++dropped_duplicate_;
    return false;
  }
  if (pending_.size() >= max_pending_) {
    auto victim = pending_.begin();
    for (auto it = pending_.begin(); it != pending_.end(); ++it) {
      if (sequence_distance(it->first, next_sequence_) >
          sequence_distance(victim->first, next_sequence_)) {
        victim = it;
      }
    }
    pending_.erase(victim);
    ++dropped_overflow_;
  }
  pending_.emplace(packet.sequence, std::move(packet));
  bool emitted = false;
  for (;;) {
    auto found = pending_.find(next_sequence_);
    if (found == pending_.end()) break;
    ready_.push_back(std::move(found->second));
    pending_.erase(found);
    ++next_sequence_;
    emitted = true;
  }
  return emitted;
}

Result<std::size_t> MediaStreamReceiver::poll(UdpSocket& socket,
                                              int timeout_ms) {
  std::size_t emitted = 0;
  const std::int64_t deadline =
      std::chrono::steady_clock::now().time_since_epoch() /
          std::chrono::milliseconds(1) +
      std::max(1, timeout_ms);
  std::array<char, 2048> buffer{};
  for (;;) {
    const std::int64_t now =
        std::chrono::steady_clock::now().time_since_epoch() /
        std::chrono::milliseconds(1);
    if (now >= deadline) break;
    Endpoint from;
    const IoResult result = socket.receive_from(
        buffer.data(), buffer.size(),
        static_cast<int>(std::min<std::int64_t>(deadline - now, 60000)), &from);
    if (result.status == IoStatus::kTimeout || result.bytes == 0U) break;
    auto ready = push(std::string_view(buffer.data(), result.bytes));
    if (!ready) return ready.error();
    if (ready.value()) ++emitted;
  }
  return emitted;
}

bool MediaStreamReceiver::next(MediaPacket* packet) {
  if (packet == nullptr || ready_.empty()) return false;
  *packet = std::move(ready_.front());
  ready_.pop_front();
  return true;
}

std::size_t MediaStreamReceiver::pending_count() const noexcept {
  return pending_.size();
}

std::size_t MediaStreamReceiver::ready_count() const noexcept {
  return ready_.size();
}

std::uint64_t MediaStreamReceiver::dropped_duplicate() const noexcept {
  return dropped_duplicate_;
}

std::uint64_t MediaStreamReceiver::dropped_late() const noexcept {
  return dropped_late_;
}

std::uint64_t MediaStreamReceiver::dropped_corrupt() const noexcept {
  return dropped_corrupt_;
}

std::uint64_t MediaStreamReceiver::dropped_overflow() const noexcept {
  return dropped_overflow_;
}

}  // namespace apparch::platform
