// Deterministic fuzz smoke tests and long-lived connection stress tests.
// These stay deterministic so failures are reproducible in CI.
#include "support/test_helpers.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "domain/net/protocol.hpp"
#include "foundation/diagnostics/test.hpp"
#include "platform/discovery.hpp"
#include "platform/http.hpp"
#include "platform/net_media.hpp"
#include "platform/proxy.hpp"
#include "platform/socket.hpp"

namespace {

using apparch::platform::ByteChannel;
using apparch::platform::HttpRequest;
using apparch::platform::HttpSession;
using apparch::platform::MediaPacket;
using apparch::platform::MediaStreamReceiver;
using apparch::platform::TcpListener;

struct Rng {
  std::uint64_t state;

  std::uint64_t next() {
    state ^= state << 13U;
    state ^= state >> 7U;
    state ^= state << 17U;
    return state;
  }

  std::size_t below(std::size_t limit) {
    return limit == 0U ? 0U : static_cast<std::size_t>(next() % limit);
  }
};

std::string random_bytes(Rng& rng, std::size_t length) {
  std::string out(length, '\0');
  for (std::size_t i = 0; i < length; ++i) {
    out[i] = static_cast<char>(rng.next() & 0xFFU);
  }
  return out;
}

std::string mutate(std::string input, Rng& rng) {
  if (input.empty()) return random_bytes(rng, 1U + rng.below(64U));
  const std::size_t operations = 1U + rng.below(4U);
  for (std::size_t i = 0; i < operations; ++i) {
    const std::size_t choice = rng.below(4U);
    if (choice == 0U && !input.empty()) {
      input[rng.below(input.size())] =
          static_cast<char>(rng.next() & 0xFFU);
    } else if (choice == 1U) {
      input.push_back(static_cast<char>(rng.next() & 0xFFU));
    } else if (choice == 2U && !input.empty()) {
      input.erase(rng.below(input.size()), 1U);
    } else if (!input.empty()) {
      input.resize(rng.below(input.size()));
    }
  }
  return input;
}

bool read_exact(ByteChannel& channel, void* data, std::size_t size,
                int timeout_ms) {
  auto* bytes = static_cast<unsigned char*>(data);
  std::size_t done = 0U;
  while (done < size) {
    const auto result = channel.receive(
        bytes + done, size - done, timeout_ms);
    if (result.status != apparch::platform::IoStatus::kOk ||
        result.bytes == 0U) {
      return false;
    }
    done += result.bytes;
  }
  return true;
}

}  // namespace

APPARCH_TEST_CASE("fuzz decoders reject arbitrary input without crashing") {
  Rng rng{0x9E3779B97F4A7C15ULL};
  for (int iteration = 0; iteration < 1200; ++iteration) {
    const std::string input = random_bytes(rng, rng.below(256U));
    (void)apparch::domain::decode_message(input);
    (void)apparch::platform::decode_media_packet(input);
    (void)apparch::platform::decode_service_announcement(input);
    (void)apparch::platform::parse_http_url(input);
    (void)apparch::platform::parse_http_cookie(input, "example.test");
    (void)apparch::platform::parse_proxy_endpoint(input);
    (void)apparch::platform::parse_proxy_return(input);
    (void)apparch::platform::multipart_boundary(input);
    (void)apparch::platform::decode_multipart_form(
        "multipart/form-data; boundary=x", input);
    if ((iteration % 10) == 0) {
      (void)apparch::platform::resolve_pac(
          input, "http://example.test/", "example.test");
    }
  }
  APPARCH_CHECK(apparch::platform::decode_media_packet("").ok() == false);
  APPARCH_CHECK(apparch::platform::parse_http_url("").ok() == false);
}

APPARCH_TEST_CASE("fuzz mutated valid packets never crash parsers") {
  MediaPacket packet;
  packet.sequence = 7U;
  packet.timestamp_us = 123456U;
  packet.payload = "payload";
  auto encoded_media = apparch::platform::encode_media_packet(packet);
  APPARCH_CHECK(encoded_media.ok());
  apparch::platform::ServiceInfo service;
  service.service = "apparch.test";
  service.instance = "one";
  service.endpoint = {"127.0.0.1", 8080U};
  service.attributes.push_back({"role", "leader"});
  const std::string encoded_service =
      apparch::platform::encode_service_announcement(service, 5);
  apparch::domain::Message message;
  message.kind = apparch::domain::MessageKind::kChat;
  message.name = "alice";
  message.channel = "lobby";
  message.text = "hello";
  const std::string encoded_message = apparch::domain::encode_message(message);
  const std::string multipart_body =
      "--x\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nvalue\r\n"
      "--x--\r\n";
  const std::vector<std::string> seeds{
      encoded_media.ok() ? encoded_media.value() : std::string(),
      encoded_service,
      encoded_message,
      multipart_body,
      "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
      "a=1; Path=/; HttpOnly",
      "function FindProxyForURL(url, host) { if (dnsDomainIs(host, "
      "\".example.test\")) return \"DIRECT\"; return \"PROXY p:1\"; }",
  };
  Rng rng{0xD1B54A32D192ED03ULL};
  for (const std::string& seed : seeds) {
    for (int iteration = 0; iteration < 250; ++iteration) {
      const std::string input = mutate(seed, rng);
      (void)apparch::domain::decode_message(input);
      (void)apparch::platform::decode_media_packet(input);
      (void)apparch::platform::decode_service_announcement(input);
      (void)apparch::platform::parse_http_url(input);
      (void)apparch::platform::parse_http_cookie(input, "example.test");
      (void)apparch::platform::parse_proxy_endpoint(input);
      (void)apparch::platform::parse_proxy_return(input);
      (void)apparch::platform::decode_multipart_form(
          "multipart/form-data; boundary=x", input);
      (void)apparch::platform::resolve_pac(
          input, "http://example.test/", "example.test");
    }
  }
}

APPARCH_TEST_CASE("media receiver survives lossy randomized ordering") {
  Rng rng{0xA0761D6478BD642FULL};
  MediaStreamReceiver receiver(128U);
  std::uint32_t expected = 0U;
  for (std::uint32_t base = 0U; base < 4096U; base += 64U) {
    MediaPacket first;
    first.sequence = base;
    first.timestamp_us = base;
    first.payload = "p" + std::to_string(base);
    auto encoded_first = apparch::platform::encode_media_packet(first);
    APPARCH_CHECK(encoded_first.ok());
    if (!encoded_first.ok()) return;
    auto pushed = receiver.push(encoded_first.value());
    APPARCH_CHECK(pushed.ok());

    std::vector<std::uint32_t> rest;
    for (std::uint32_t i = 1U; i < 64U; ++i) rest.push_back(base + i);
    for (std::size_t i = rest.size(); i > 1U; --i) {
      std::swap(rest[i - 1U], rest[rng.below(i)]);
    }
    for (const std::uint32_t sequence : rest) {
      MediaPacket item;
      item.sequence = sequence;
      item.timestamp_us = sequence;
      item.payload = "p" + std::to_string(sequence);
      auto encoded = apparch::platform::encode_media_packet(item);
      APPARCH_CHECK(encoded.ok());
      if (!encoded.ok()) return;
      auto result = receiver.push(encoded.value());
      APPARCH_CHECK(result.ok());
      if (sequence == rest.front()) {
        // Feed a duplicate while it may still be pending.
        auto duplicate = receiver.push(encoded.value());
        APPARCH_CHECK(duplicate.ok());
      }
    }
    MediaPacket out;
    while (receiver.next(&out)) {
      APPARCH_CHECK_EQ(out.sequence, expected);
      APPARCH_CHECK_EQ(out.payload,
                       std::string("p") + std::to_string(expected));
      ++expected;
    }
  }
  APPARCH_CHECK_EQ(expected, std::uint32_t{4096});
  APPARCH_CHECK_EQ(receiver.pending_count(), std::size_t{0});
  APPARCH_CHECK_EQ(receiver.ready_count(), std::size_t{0});
}

APPARCH_TEST_CASE("HTTP keep-alive session handles many sequential requests") {
  constexpr int kRequests = 250;
  std::vector<std::string> responses;
  responses.reserve(kRequests);
  for (int i = 0; i < kRequests; ++i) {
    responses.push_back(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
        "Connection: keep-alive\r\n\r\nok");
  }
  apparch::test_support::ScriptedHttpServer server;
  APPARCH_CHECK(server.start(std::move(responses), true));
  if (!server.port()) return;
  HttpRequest request;
  request.url = "http://127.0.0.1:" + std::to_string(server.port()) + "/ping";
  HttpSession session;
  for (int i = 0; i < kRequests; ++i) {
    auto response = session.request(request);
    APPARCH_CHECK(response.ok());
    if (!response.ok()) break;
    APPARCH_CHECK_EQ(response.value().status, 200);
    APPARCH_CHECK_EQ(response.value().body, std::string("ok"));
  }
  APPARCH_CHECK_EQ(server.requests().size(),
                   static_cast<std::size_t>(kRequests));
  server.stop();
}

APPARCH_TEST_CASE("long-lived TCP connection carries many messages") {
  constexpr int kMessages = 1000;
  const std::string payload(64U, 'x');
  auto listener_result = TcpListener::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(listener_result.ok());
  if (!listener_result.ok()) return;
  auto listener = std::move(listener_result).take();
  std::atomic<bool> server_ok{false};
  std::thread server([&] {
    auto accepted = listener->accept(3000);
    if (accepted.status != apparch::platform::AcceptStatus::kAccepted ||
        !accepted.connection) {
      return;
    }
    ByteChannel& channel = *accepted.connection;
    std::array<char, 64> buffer{};
    bool ok = true;
    for (int i = 0; i < kMessages; ++i) {
      if (!read_exact(channel, buffer.data(), buffer.size(), 3000)) {
        ok = false;
        break;
      }
      auto sent = channel.send(buffer.data(), buffer.size());
      if (!sent.ok()) {
        ok = false;
        break;
      }
    }
    server_ok = ok;
    channel.close();
  });

  apparch::platform::Endpoint endpoint;
  endpoint.host = "127.0.0.1";
  endpoint.port = listener->port();
  auto connected = apparch::platform::tcp_connect(endpoint, 3000);
  APPARCH_CHECK(connected.ok());
  if (connected.ok()) {
    auto channel = std::move(connected).take();
    std::array<char, 64> buffer{};
    bool client_ok = true;
    for (int i = 0; i < kMessages; ++i) {
      const auto sent = channel->send(payload.data(), payload.size());
      if (!sent.ok()) {
        client_ok = false;
        break;
      }
      if (!read_exact(*channel, buffer.data(), buffer.size(), 3000)) {
        client_ok = false;
        break;
      }
      if (std::string(buffer.data(), buffer.size()) != payload) {
        client_ok = false;
        break;
      }
    }
    APPARCH_CHECK(client_ok);
    channel->close();
  }
  listener->close();
  server.join();
  APPARCH_CHECK(server_ok.load());
}
