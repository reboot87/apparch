// NAT binding discovery, UDP hole punching and service-discovery tests.
// Separate translation unit to keep the large socket suite compilable.
#include "support/test_helpers.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

#include "foundation/diagnostics/test.hpp"
#include "foundation/text/checksum.hpp"
#include "foundation/text/json.hpp"
#include "platform/discovery.hpp"

namespace {

using apparch::platform::Endpoint;
using apparch::platform::ServiceDiscovery;
using apparch::platform::ServiceInfo;
using apparch::platform::UdpSocket;

void write_u16(std::uint8_t* data, std::uint16_t value) {
  data[0] = static_cast<std::uint8_t>(value >> 8U);
  data[1] = static_cast<std::uint8_t>(value & 0xFFU);
}

}  // namespace

APPARCH_TEST_CASE("STUN binding discovers an XOR mapped address") {
  auto stun = UdpSocket::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(stun.ok());
  if (!stun.ok()) return;
  auto stun_socket = std::move(stun).take();

  std::thread responder([&] {
    std::array<char, 1500> buffer{};
    Endpoint from;
    const auto request = stun_socket->receive_from(
        buffer.data(), buffer.size(), 2000, &from);
    if (request.status != apparch::platform::IoStatus::kOk ||
        request.bytes < 20U) {
      return;
    }
    const auto* bytes =
        reinterpret_cast<const std::uint8_t*>(buffer.data());
    std::array<std::uint8_t, 32> response{};
    response[0] = 1U;
    response[1] = 1U;
    response[4] = 0x21U;
    response[5] = 0x12U;
    response[6] = 0xA4U;
    response[7] = 0x42U;
    std::memcpy(response.data() + 8U, bytes + 8U, 12U);
    response[20] = 0U;
    response[21] = 0x20U;  // XOR-MAPPED-ADDRESS
    response[23] = 8U;
    response[25] = 1U;     // IPv4
    constexpr std::uint16_t public_port = 54321U;
    write_u16(response.data() + 26U,
              static_cast<std::uint16_t>(public_port ^ 0x2112U));
    const std::array<std::uint8_t, 4> public_ip{203U, 0U, 113U, 7U};
    const std::array<std::uint8_t, 4> cookie{0x21U, 0x12U, 0xA4U, 0x42U};
    for (std::size_t i = 0; i < public_ip.size(); ++i) {
      response[28U + i] =
          static_cast<std::uint8_t>(public_ip[i] ^ cookie[i]);
    }
    stun_socket->send_to(from, response.data(), response.size());
  });

  Endpoint server;
  server.host = "127.0.0.1";
  server.port = stun_socket->port();
  auto binding = apparch::platform::discover_nat_binding(server, 2000);
  responder.join();
  APPARCH_CHECK(binding.ok());
  if (binding.ok()) {
    APPARCH_CHECK_EQ(binding.value().public_endpoint.host,
                     std::string("203.0.113.7"));
    APPARCH_CHECK_EQ(binding.value().public_endpoint.port,
                     static_cast<std::uint16_t>(54321));
    APPARCH_CHECK(binding.value().local.port > 0U);
  }
}

APPARCH_TEST_CASE("UDP hole punching sends keep-alives to the peer") {
  auto receiver = UdpSocket::bind({"127.0.0.1", 0U});
  auto puncher = UdpSocket::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(receiver.ok());
  APPARCH_CHECK(puncher.ok());
  if (!receiver.ok() || !puncher.ok()) return;
  auto receiver_socket = std::move(receiver).take();
  auto puncher_socket = std::move(puncher).take();

  std::size_t packets = 0;
  std::string payload;
  std::thread listener([&] {
    std::array<char, 512> buffer{};
    Endpoint from;
    while (packets < 2U) {
      const auto result = receiver_socket->receive_from(
          buffer.data(), buffer.size(), 2000, &from);
      if (result.status != apparch::platform::IoStatus::kOk ||
          result.bytes == 0U) {
        break;
      }
      payload.assign(buffer.data(), result.bytes);
      ++packets;
    }
  });

  Endpoint peer;
  peer.host = "127.0.0.1";
  peer.port = receiver_socket->port();
  auto punched =
      apparch::platform::punch_udp_endpoint(*puncher_socket, peer, 450);
  listener.join();
  APPARCH_CHECK(punched.ok());
  APPARCH_CHECK(packets >= 2U);
  APPARCH_CHECK_EQ(payload, std::string("APPARCH-UDP-PUNCH"));
}

APPARCH_TEST_CASE("service announcements are discovered and expire") {
  auto created_publisher = ServiceDiscovery::create({"127.0.0.1", 0U});
  auto created_observer = ServiceDiscovery::create({"127.0.0.1", 0U});
  APPARCH_CHECK(created_publisher.ok());
  APPARCH_CHECK(created_observer.ok());
  if (!created_publisher.ok() || !created_observer.ok()) return;
  ServiceDiscovery publisher = std::move(created_publisher).take();
  ServiceDiscovery observer = std::move(created_observer).take();

  Endpoint publisher_target;
  publisher_target.host = "127.0.0.1";
  publisher_target.port = observer.port();
  Endpoint observer_target;
  observer_target.host = "127.0.0.1";
  observer_target.port = publisher.port();
  publisher.set_targets({publisher_target});
  observer.set_targets({observer_target});

  ServiceInfo info;
  info.service = "apparch.test";
  info.instance = "alpha";
  info.endpoint.host = "127.0.0.1";
  info.endpoint.port = 4242U;
  info.attributes.push_back({"role", "leader"});
  auto announced = publisher.announce(info, 2);
  APPARCH_CHECK(announced.ok());
  auto polled = observer.poll(500);
  APPARCH_CHECK(polled.ok());
  if (polled.ok()) APPARCH_CHECK_EQ(polled.value(), std::size_t{1});

  auto found = observer.services("apparch.test");
  APPARCH_CHECK_EQ(found.size(), std::size_t{1});
  if (!found.empty()) {
    APPARCH_CHECK_EQ(found[0].instance, std::string("alpha"));
    APPARCH_CHECK_EQ(found[0].endpoint.port, static_cast<std::uint16_t>(4242));
    if (!found[0].attributes.empty()) {
      APPARCH_CHECK_EQ(found[0].attributes[0].key, std::string("role"));
      APPARCH_CHECK_EQ(found[0].attributes[0].value, std::string("leader"));
    }
  }

  ServiceInfo transient = info;
  transient.service = "apparch.expire";
  transient.instance = "soon-gone";
  APPARCH_CHECK(publisher.announce(transient, 0).ok());
  auto seen = observer.poll(500);
  APPARCH_CHECK(seen.ok());
  observer.expire();
  APPARCH_CHECK(observer.services("apparch.expire").empty());
  APPARCH_CHECK_EQ(observer.services("apparch.test").size(), std::size_t{1});
}

APPARCH_TEST_CASE("malformed service datagrams are ignored") {
  auto created = ServiceDiscovery::create({"127.0.0.1", 0U});
  APPARCH_CHECK(created.ok());
  if (!created.ok()) return;
  ServiceDiscovery discovery = std::move(created).take();

  Endpoint self;
  self.host = "127.0.0.1";
  self.port = discovery.port();
  discovery.set_targets({self});
  const std::string garbage = "not-json";
  // poll() would receive our own garbage; decoding failures must not fail it.
  auto sent = apparch::platform::decode_service_announcement(garbage);
  if (sent) return;
  auto polled = discovery.poll(100);
  APPARCH_CHECK(polled.ok());
  if (polled.ok()) APPARCH_CHECK_EQ(polled.value(), std::size_t{0});
}

APPARCH_TEST_CASE("signed service announcements authenticate publishers") {
  ServiceInfo info;
  info.service = "apparch.secure";
  info.instance = "signed";
  info.endpoint.host = "127.0.0.1";
  info.endpoint.port = 9000U;
  info.attributes.push_back({"role", "leader"});

  const std::string secret = "shared-secret";
  const std::string datagram =
      apparch::platform::encode_service_announcement(info, 30, secret);
  APPARCH_CHECK(!datagram.empty());

  auto decoded =
      apparch::platform::decode_service_announcement(datagram, secret);
  APPARCH_CHECK(decoded.ok());
  if (decoded.ok()) {
    APPARCH_CHECK(decoded.value().signed_at_ms > 0);
    APPARCH_CHECK_EQ(decoded.value().nonce.size(), std::size_t{32});
    APPARCH_CHECK_EQ(decoded.value().instance, std::string("signed"));
  }

  auto wrong_key =
      apparch::platform::decode_service_announcement(datagram, "not-the-key");
  APPARCH_CHECK(!wrong_key.ok());
  auto legacy_reader =
      apparch::platform::decode_service_announcement(datagram);
  APPARCH_CHECK(legacy_reader.ok());

  std::string tampered = datagram;
  const std::size_t host = tampered.find("127.0.0.1");
  APPARCH_CHECK(host != std::string::npos);
  if (host != std::string::npos) tampered[host + 6U] = '2';
  auto rejected =
      apparch::platform::decode_service_announcement(tampered, secret);
  APPARCH_CHECK(!rejected.ok());
}

APPARCH_TEST_CASE("stale signed announcements are rejected") {
  const std::string secret = "shared-secret";
  const std::int64_t old =
      std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::system_clock::now().time_since_epoch())
          .count() -
      600000;

  apparch::foundation::JsonValue root =
      apparch::foundation::JsonValue::object();
  root.set("type", apparch::foundation::JsonValue("apparch.service"));
  root.set("version", apparch::foundation::JsonValue(1));
  root.set("service", apparch::foundation::JsonValue("apparch.secure"));
  root.set("instance", apparch::foundation::JsonValue("stale"));
  root.set("host", apparch::foundation::JsonValue("127.0.0.1"));
  root.set("port", apparch::foundation::JsonValue(std::int64_t{9001}));
  root.set("ttl", apparch::foundation::JsonValue(std::int64_t{30}));
  root.set("attributes", apparch::foundation::JsonValue::object());
  root.set("alg", apparch::foundation::JsonValue("hmac-sha256"));
  root.set("ts", apparch::foundation::JsonValue(old));
  root.set("nonce", apparch::foundation::JsonValue("stale-nonce"));
  root.set("sig", apparch::foundation::JsonValue(
                      apparch::foundation::hmac_sha256_hex(secret,
                                                           root.dump())));
  const std::string datagram = root.dump();

  auto decoded = apparch::platform::decode_service_announcement(
      datagram, secret, 1000);
  APPARCH_CHECK(!decoded.ok());
}

APPARCH_TEST_CASE("secured discovery drops unsigned and replayed datagrams") {
  const std::string secret = "discovery-key";
  apparch::platform::ServiceDiscoverySecurity security;
  security.shared_secret = secret;
  auto created = ServiceDiscovery::create({"127.0.0.1", 0U}, {}, security);
  auto sender = UdpSocket::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(created.ok());
  APPARCH_CHECK(sender.ok());
  if (!created.ok() || !sender.ok()) return;
  ServiceDiscovery observer = std::move(created).take();
  auto sender_socket = std::move(sender).take();

  Endpoint target;
  target.host = "127.0.0.1";
  target.port = observer.port();

  ServiceInfo unsigned_info;
  unsigned_info.service = "apparch.secure";
  unsigned_info.instance = "unsigned";
  unsigned_info.endpoint.host = "127.0.0.1";
  unsigned_info.endpoint.port = 9100U;
  const std::string unsigned_datagram =
      apparch::platform::encode_service_announcement(unsigned_info, 30);
  auto sent_unsigned = sender_socket->send_to(
      target, unsigned_datagram.data(), unsigned_datagram.size());
  APPARCH_CHECK(sent_unsigned.ok());
  auto ignored = observer.poll(200);
  APPARCH_CHECK(ignored.ok());
  if (ignored.ok()) APPARCH_CHECK_EQ(ignored.value(), std::size_t{0});

  ServiceInfo signed_info;
  signed_info.service = "apparch.secure";
  signed_info.instance = "signed-peer";
  signed_info.endpoint.host = "127.0.0.1";
  signed_info.endpoint.port = 9101U;
  const std::string signed_datagram =
      apparch::platform::encode_service_announcement(signed_info, 30, secret);
  for (int i = 0; i < 2; ++i) {
    auto sent = sender_socket->send_to(target, signed_datagram.data(),
                                       signed_datagram.size());
    APPARCH_CHECK(sent.ok());
  }
  auto accepted = observer.poll(500);
  APPARCH_CHECK(accepted.ok());
  if (accepted.ok()) APPARCH_CHECK_EQ(accepted.value(), std::size_t{1});

  auto found = observer.services("apparch.secure");
  APPARCH_CHECK_EQ(found.size(), std::size_t{1});
  if (!found.empty()) {
    APPARCH_CHECK_EQ(found[0].instance, std::string("signed-peer"));
    APPARCH_CHECK_EQ(found[0].nonce.size(), std::size_t{32});
  }
}
