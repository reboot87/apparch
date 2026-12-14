// Network media framing and UDP reordering tests. Separate TU to keep large
// socket suites compilable on memory-constrained agents.
#include "support/test_helpers.hpp"

#include <cstdint>
#include <string>
#include <utility>

#include "foundation/diagnostics/test.hpp"
#include "platform/net_media.hpp"
#include "platform/socket.hpp"

namespace {

using apparch::platform::MediaPacket;
using apparch::platform::MediaStreamReceiver;
using apparch::platform::MediaStreamSender;
using apparch::platform::UdpSocket;

bool push_packet(MediaStreamReceiver& receiver, std::uint32_t sequence,
                 std::string_view payload,
                 std::uint64_t timestamp_us = 0U) {
  MediaPacket packet;
  packet.sequence = sequence;
  packet.timestamp_us = timestamp_us;
  packet.payload.assign(payload.begin(), payload.end());
  auto encoded = apparch::platform::encode_media_packet(packet);
  if (!encoded) return false;
  auto pushed = receiver.push(encoded.value());
  return pushed.ok() && pushed.value();
}

}  // namespace

APPARCH_TEST_CASE("media packets round-trip binary payloads and reject corruption") {
  MediaPacket packet;
  packet.sequence = 42U;
  packet.timestamp_us = 123456789U;
  packet.flags = 0x00A0U;
  packet.payload = std::string("a\0b\xFF", 4U);
  auto encoded = apparch::platform::encode_media_packet(packet);
  APPARCH_CHECK(encoded.ok());
  if (!encoded.ok()) return;

  auto decoded = apparch::platform::decode_media_packet(encoded.value());
  APPARCH_CHECK(decoded.ok());
  if (decoded.ok()) {
    APPARCH_CHECK_EQ(decoded.value().sequence, std::uint32_t{42});
    APPARCH_CHECK_EQ(decoded.value().timestamp_us, std::uint64_t{123456789U});
    APPARCH_CHECK_EQ(decoded.value().flags, std::uint16_t{0x00A0U});
    APPARCH_CHECK_EQ(decoded.value().payload, packet.payload);
  }

  std::string damaged = encoded.value();
  damaged[damaged.size() - 1U] =
      static_cast<char>(damaged[damaged.size() - 1U] ^ 0x01U);
  auto rejected = apparch::platform::decode_media_packet(damaged);
  APPARCH_CHECK(!rejected.ok());
  auto truncated = apparch::platform::decode_media_packet(std::string_view(
      encoded.value().data(), apparch::platform::kMediaPacketHeaderBytes - 1U));
  APPARCH_CHECK(!truncated.ok());
}

APPARCH_TEST_CASE("media receiver reorders packets and drops duplicates") {
  MediaStreamReceiver receiver;
  APPARCH_CHECK(push_packet(receiver, 5U, "five", 100U));
  APPARCH_CHECK(!push_packet(receiver, 7U, "seven", 300U));
  APPARCH_CHECK(!push_packet(receiver, 7U, "seven-again", 300U));
  APPARCH_CHECK(push_packet(receiver, 6U, "six", 200U));
  APPARCH_CHECK(!push_packet(receiver, 4U, "late", 50U));

  MediaPacket packet;
  APPARCH_CHECK(receiver.next(&packet));
  APPARCH_CHECK_EQ(packet.payload, std::string("five"));
  APPARCH_CHECK(receiver.next(&packet));
  APPARCH_CHECK_EQ(packet.payload, std::string("six"));
  APPARCH_CHECK(receiver.next(&packet));
  APPARCH_CHECK_EQ(packet.payload, std::string("seven"));
  APPARCH_CHECK(!receiver.next(&packet));
  APPARCH_CHECK_EQ(receiver.ready_count(), std::size_t{0});
  APPARCH_CHECK_EQ(receiver.dropped_duplicate(), std::uint64_t{1});
  APPARCH_CHECK_EQ(receiver.dropped_late(), std::uint64_t{1});
}

APPARCH_TEST_CASE("media receiver handles sequence wrap-around") {
  MediaStreamReceiver receiver;
  APPARCH_CHECK(push_packet(receiver, 0xFFFFFFFEU, "one"));
  APPARCH_CHECK(push_packet(receiver, 0xFFFFFFFFU, "two"));
  APPARCH_CHECK(push_packet(receiver, 0U, "three"));
  MediaPacket packet;
  APPARCH_CHECK(receiver.next(&packet));
  APPARCH_CHECK_EQ(packet.payload, std::string("one"));
  APPARCH_CHECK(receiver.next(&packet));
  APPARCH_CHECK_EQ(packet.payload, std::string("two"));
  APPARCH_CHECK(receiver.next(&packet));
  APPARCH_CHECK_EQ(packet.payload, std::string("three"));
}

APPARCH_TEST_CASE("media sender and receiver work over UDP") {
  auto sender_socket = UdpSocket::bind({"127.0.0.1", 0U});
  auto receiver_socket = UdpSocket::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(sender_socket.ok());
  APPARCH_CHECK(receiver_socket.ok());
  if (!sender_socket.ok() || !receiver_socket.ok()) return;
  auto sender_io = std::move(sender_socket).take();
  auto receiver_io = std::move(receiver_socket).take();

  apparch::platform::Endpoint target;
  target.host = "127.0.0.1";
  target.port = receiver_io->port();
  MediaStreamSender sender(*sender_io, target);
  auto first = sender.send("first", 100U);
  auto second = sender.send("second", 200U);
  APPARCH_CHECK(first.ok());
  APPARCH_CHECK(second.ok());
  APPARCH_CHECK_EQ(sender.next_sequence(), std::uint32_t{2});

  MediaStreamReceiver receiver;
  auto emitted = receiver.poll(*receiver_io, 500);
  APPARCH_CHECK(emitted.ok());
  if (emitted.ok()) APPARCH_CHECK_EQ(emitted.value(), std::size_t{2});
  MediaPacket packet;
  APPARCH_CHECK(receiver.next(&packet));
  APPARCH_CHECK_EQ(packet.payload, std::string("first"));
  APPARCH_CHECK(receiver.next(&packet));
  APPARCH_CHECK_EQ(packet.payload, std::string("second"));
}
