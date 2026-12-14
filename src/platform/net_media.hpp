#pragma once

// Transport-agnostic network media stream framing. Payloads are opaque bytes:
// this layer does not implement a codec, demuxer or rendering. It provides the
// pieces media applications need on top of UDP: a compact checksummed packet,
// sequence numbers, timestamps and a bounded reorder buffer.

#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <string>
#include <string_view>

#include "foundation/core/result.hpp"
#include "platform/socket.hpp"

namespace apparch::platform {

struct MediaPacket {
  std::uint32_t sequence = 0;
  std::uint64_t timestamp_us = 0;
  std::uint16_t flags = 0;
  std::string payload;
};

// 26-byte header: "AMED", version, flags, sequence, timestamp, payload size,
// CRC-32 over header and payload. CRC-32 is corruption detection, not
// authentication; use TLS/DTLS at a lower layer when peers are untrusted.
constexpr std::size_t kMediaPacketHeaderBytes = 26U;
constexpr std::size_t kMediaMaxPayloadBytes = 65535U;
// Default safe UDP payload after IPv4/IPv6 + UDP headers.
constexpr std::size_t kMediaRecommendedPayloadBytes = 1200U;

foundation::Result<std::string> encode_media_packet(const MediaPacket& packet);
foundation::Result<MediaPacket> decode_media_packet(std::string_view datagram);

// Sends packets on an existing UDP socket. The caller keeps `socket` alive for
// the sender's lifetime. `send()` assigns increasing sequence numbers unless a
// complete MediaPacket is supplied explicitly.
class MediaStreamSender final {
 public:
  MediaStreamSender(UdpSocket& socket, Endpoint target,
                    std::uint32_t first_sequence = 0U);

  foundation::Result<void> send(std::string_view payload,
                                std::uint64_t timestamp_us,
                                std::uint16_t flags = 0U);
  foundation::Result<void> send(const MediaPacket& packet);
  std::uint32_t next_sequence() const noexcept;

 private:
  UdpSocket* socket_;
  Endpoint target_;
  std::uint32_t next_sequence_;
};

// Bounded reorder buffer. Packets are emitted strictly by sequence number;
// duplicates, late arrivals and corrupt datagrams are counted and dropped.
// Sequence wrap-around uses signed 32-bit distance, as in RTP.
class MediaStreamReceiver final {
 public:
  explicit MediaStreamReceiver(std::size_t max_pending = 64U);

  // Feeds one datagram. Returns true when this packet was ready to emit;
  // additional packets may have become ready and can be drained with next().
  foundation::Result<bool> push(std::string_view datagram);

  // Reads until the timeout, feeding every datagram into push(). Returns the
  // number of packets that became ready during the call.
  foundation::Result<std::size_t> poll(UdpSocket& socket, int timeout_ms);

  bool next(MediaPacket* packet);
  std::size_t pending_count() const noexcept;
  std::size_t ready_count() const noexcept;
  std::uint64_t dropped_duplicate() const noexcept;
  std::uint64_t dropped_late() const noexcept;
  std::uint64_t dropped_corrupt() const noexcept;
  std::uint64_t dropped_overflow() const noexcept;

 private:
  std::map<std::uint32_t, MediaPacket> pending_;
  std::deque<MediaPacket> ready_;
  std::uint32_t next_sequence_ = 0U;
  bool have_sequence_ = false;
  std::size_t max_pending_ = 64U;
  std::uint64_t dropped_duplicate_ = 0U;
  std::uint64_t dropped_late_ = 0U;
  std::uint64_t dropped_corrupt_ = 0U;
  std::uint64_t dropped_overflow_ = 0U;
};

}  // namespace apparch::platform
