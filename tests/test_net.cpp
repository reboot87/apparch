// Communication stack tests. The policy half lives in domain/ and is pure;
// the transport half exercises the real platform sockets on loopback so a
// regression in framing, timeouts or Winsock initialisation is caught here
// rather than by clicking buttons in the GUI.
#include "domain/net/backoff.hpp"
#include "domain/net/frame.hpp"
#include "domain/net/heartbeat.hpp"
#include "domain/net/protocol.hpp"
#include "foundation/diagnostics/test.hpp"
#include "platform/socket.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <string>
#include <thread>
#include <vector>

using namespace apparch;
using namespace std::chrono_literals;

namespace {

std::string as_text(const std::vector<std::uint8_t>& bytes) {
  return std::string(bytes.begin(), bytes.end());
}

}  // namespace

// --- domain/net/frame.hpp ---------------------------------------------------

APPARCH_TEST_CASE("frame encoding uses big endian length prefix") {
  const std::vector<std::uint8_t> wire = domain::encode_frame("AB");
  APPARCH_CHECK_EQ(wire.size(), std::size_t(6));
  APPARCH_CHECK_EQ(wire[0], std::uint8_t(0));
  APPARCH_CHECK_EQ(wire[1], std::uint8_t(0));
  APPARCH_CHECK_EQ(wire[2], std::uint8_t(0));
  APPARCH_CHECK_EQ(wire[3], std::uint8_t(2));
  APPARCH_CHECK_EQ(as_text(std::vector<std::uint8_t>(wire.begin() + 4,
                                                    wire.end())),
                   std::string("AB"));
}

APPARCH_TEST_CASE("frame decoder handles half packets and sticky packets") {
  domain::FrameDecoder decoder;
  const std::vector<std::uint8_t> first = domain::encode_frame("hello");
  const std::vector<std::uint8_t> second = domain::encode_frame("world");

  std::vector<std::uint8_t> stream = first;
  stream.insert(stream.end(), second.begin(), second.end());

  // Feed one byte at a time: no frame until the last byte of the first header
  // payload arrives.
  for (std::size_t index = 0; index < first.size() - 1; ++index) {
    decoder.feed(&stream[index], 1);
    std::string out;
    APPARCH_CHECK(decoder.next(&out) == domain::DecodeStatus::kNeedMore);
  }
  decoder.feed(&stream[first.size() - 1], 1);
  std::string out;
  APPARCH_CHECK(decoder.next(&out) == domain::DecodeStatus::kFrame);
  APPARCH_CHECK_EQ(out, std::string("hello"));

  // Feed the tail of the sticky packet. The decoder must not have consumed or
  // discarded it while compacting the first frame.
  decoder.feed(&stream[first.size()], second.size());
  out.clear();
  APPARCH_CHECK(decoder.next(&out) == domain::DecodeStatus::kFrame);
  APPARCH_CHECK_EQ(out, std::string("world"));
  out.clear();
  APPARCH_CHECK(decoder.next(&out) == domain::DecodeStatus::kNeedMore);
  APPARCH_CHECK_EQ(decoder.frames_decoded(), std::size_t(2));
}

APPARCH_TEST_CASE("frame decoder rejects oversized and empty frames") {
  domain::FrameDecoder decoder;
  const std::array<std::uint8_t, 4> huge = {0x00, 0x10, 0x00, 0x01};
  decoder.feed(huge.data(), huge.size());
  std::string out;
  APPARCH_CHECK(decoder.next(&out) == domain::DecodeStatus::kError);
  APPARCH_CHECK(decoder.failed());
  APPARCH_CHECK(!decoder.error_text().empty());
  // Latched: feeding a valid frame afterwards cannot resurrect the stream.
  const std::vector<std::uint8_t> valid = domain::encode_frame("ok");
  decoder.feed(valid.data(), valid.size());
  APPARCH_CHECK(decoder.next(&out) == domain::DecodeStatus::kError);
  decoder.reset();
  APPARCH_CHECK(!decoder.failed());

  domain::FrameLimits allow_empty;
  allow_empty.allow_empty = true;
  domain::FrameDecoder empty_decoder(allow_empty);
  const std::vector<std::uint8_t> empty_wire = domain::encode_frame("", allow_empty);
  empty_decoder.feed(empty_wire.data(), empty_wire.size());
  APPARCH_CHECK(empty_decoder.next(&out) == domain::DecodeStatus::kFrame);
  APPARCH_CHECK(out.empty());
}

APPARCH_TEST_CASE("frame encoder refuses payloads above the limit") {
  std::vector<std::uint8_t> out;
  APPARCH_CHECK(domain::append_frame(out, "x"));
  APPARCH_CHECK_EQ(out.size(), std::size_t(5));
  out.clear();
  APPARCH_CHECK(!domain::append_frame(out, ""));
  APPARCH_CHECK(out.empty());
  domain::FrameLimits small;
  small.max_frame_size = 2;
  APPARCH_CHECK(!domain::append_frame(out, "abc", small));
  APPARCH_CHECK(out.empty());
}

// --- domain/net/backoff.hpp ------------------------------------------------

APPARCH_TEST_CASE("backoff grows exponentially and respects the cap") {
  domain::Backoff backoff;
  APPARCH_CHECK_EQ(backoff.base_delay_ms(0), 250);
  APPARCH_CHECK_EQ(backoff.base_delay_ms(1), 500);
  APPARCH_CHECK_EQ(backoff.base_delay_ms(2), 1000);
  APPARCH_CHECK_EQ(backoff.base_delay_ms(10), 30000);
  APPARCH_CHECK_EQ(backoff.base_delay_ms(-3), 250);
}

APPARCH_TEST_CASE("backoff jitter stays inside the configured band") {
  domain::Backoff backoff;
  APPARCH_CHECK_EQ(backoff.delay_ms(0, 0.0), 200);
  APPARCH_CHECK_EQ(backoff.delay_ms(0, 0.5), 250);
  APPARCH_CHECK_EQ(backoff.delay_ms(0, 1.0), 299);
  APPARCH_CHECK_EQ(backoff.delay_ms(0, -1.0), 200);  // clamped, never negative
  APPARCH_CHECK(backoff.delay_ms(20, 1.0) <= 36000);
}

APPARCH_TEST_CASE("backoff counter resets after a successful connection") {
  domain::Backoff backoff;
  APPARCH_CHECK_EQ(backoff.attempts(), 0);
  backoff.record_failure();
  backoff.record_failure();
  APPARCH_CHECK_EQ(backoff.attempts(), 2);
  APPARCH_CHECK_EQ(backoff.next_delay_ms(0.5), 1000);
  backoff.reset();
  APPARCH_CHECK_EQ(backoff.attempts(), 0);
  APPARCH_CHECK_EQ(backoff.next_delay_ms(0.5), 250);

  domain::BackoffPolicy finite;
  finite.max_attempts = 2;
  domain::Backoff limited(finite);
  APPARCH_CHECK(!limited.exhausted());
  limited.record_failure();
  limited.record_failure();
  APPARCH_CHECK(limited.exhausted());
}

// --- domain/net/heartbeat.hpp ----------------------------------------------

APPARCH_TEST_CASE("heartbeat pings a quiet link and records the round trip") {
  domain::HeartbeatMonitor monitor;
  monitor.start(1000);
  APPARCH_CHECK(monitor.started());
  APPARCH_CHECK_EQ(monitor.timeout_ms(), 5000);  // 1000 * missed_limit(5)
  APPARCH_CHECK(monitor.poll(1500) == domain::HeartbeatAction::kNone);
  APPARCH_CHECK(monitor.poll(2000) == domain::HeartbeatAction::kSendPing);
  // A second poll in the same interval must not flood the peer.
  APPARCH_CHECK(monitor.poll(2100) == domain::HeartbeatAction::kNone);
  monitor.on_inbound(2150);
  APPARCH_CHECK_EQ(monitor.last_rtt_ms(), 150);
  APPARCH_CHECK_EQ(monitor.pings_sent(), 1);
  APPARCH_CHECK_EQ(monitor.pongs_seen(), 1);
}

APPARCH_TEST_CASE("heartbeat application traffic suppresses pings") {
  domain::HeartbeatMonitor monitor;
  monitor.start(0);
  monitor.on_activity(900);
  APPARCH_CHECK(monitor.poll(1800) == domain::HeartbeatAction::kNone);
  APPARCH_CHECK(monitor.poll(1900) == domain::HeartbeatAction::kSendPing);
  APPARCH_CHECK_EQ(monitor.pings_sent(), 1);
}

APPARCH_TEST_CASE("heartbeat declares a silent peer dead") {
  domain::HeartbeatPolicy policy;
  policy.timeout_ms = 3000;
  domain::HeartbeatMonitor monitor(policy);
  monitor.start(0);
  APPARCH_CHECK(monitor.poll(2999) == domain::HeartbeatAction::kSendPing);
  APPARCH_CHECK(monitor.poll(3000) == domain::HeartbeatAction::kPeerDead);
  monitor.on_inbound(3001);
  APPARCH_CHECK(monitor.poll(3002) == domain::HeartbeatAction::kNone);
  monitor.stop();
  APPARCH_CHECK(monitor.poll(99999) == domain::HeartbeatAction::kNone);
}

// --- domain/net/protocol.hpp ------------------------------------------------

APPARCH_TEST_CASE("protocol header values escape delimiters and UTF-8 survives") {
  const std::string original = "a b=c%d\n\t中文";
  const std::string escaped = domain::escape_header_value(original);
  APPARCH_CHECK(escaped.find(' ') == std::string::npos);
  APPARCH_CHECK(escaped.find('=') == std::string::npos);
  APPARCH_CHECK(escaped.find('\n') == std::string::npos);
  const auto restored = domain::unescape_header_value(escaped);
  APPARCH_CHECK(restored.ok());
  APPARCH_CHECK_EQ(restored.value(), original);

  APPARCH_CHECK(!domain::unescape_header_value("bad%2").ok());
  APPARCH_CHECK(!domain::unescape_header_value("bad%ZZ").ok());
}

APPARCH_TEST_CASE("protocol message round trip keeps multi-line bodies") {
  domain::Message message;
  message.kind = domain::MessageKind::kChat;
  message.name = "张三";
  message.channel = "大厅 1";
  message.stamp_ms = 1730000000000LL;
  message.text = "第一行\n第二行 = with delimiter";

  const std::string wire = domain::encode_message(message);
  const auto decoded = domain::decode_message(wire);
  APPARCH_CHECK(decoded.ok());
  APPARCH_CHECK_EQ(decoded.value().kind, domain::MessageKind::kChat);
  APPARCH_CHECK_EQ(decoded.value().name, message.name);
  APPARCH_CHECK_EQ(decoded.value().channel, message.channel);
  APPARCH_CHECK_EQ(decoded.value().stamp_ms, message.stamp_ms);
  APPARCH_CHECK_EQ(decoded.value().text, message.text);
  APPARCH_CHECK_EQ(std::string(domain::to_string(message.kind)),
                   std::string("chat"));
  APPARCH_CHECK(domain::parse_message_kind("future") ==
                domain::MessageKind::kUnknown);
}

APPARCH_TEST_CASE("protocol rejects malformed envelopes and ignores new keys") {
  APPARCH_CHECK(!domain::decode_message("v2 kind=chat\nbody").ok());
  APPARCH_CHECK(!domain::decode_message("kind=chat\nbody").ok());
  APPARCH_CHECK(!domain::decode_message("v1 kindchat\nbody").ok());
  APPARCH_CHECK(!domain::decode_message("v1 kind=chat ts=12abc\nbody").ok());
  APPARCH_CHECK(!domain::decode_message("v1 kind=chat name=%GG\nbody").ok());

  const auto decoded = domain::decode_message(
      "v1 kind=notice future=yes\nserver restarting");
  APPARCH_CHECK(decoded.ok());
  APPARCH_CHECK_EQ(decoded.value().kind, domain::MessageKind::kNotice);
  APPARCH_CHECK_EQ(decoded.value().text, std::string("server restarting"));
}

// --- platform/socket.hpp ----------------------------------------------------

APPARCH_TEST_CASE("endpoint parsing describes hosts and ports") {
  const auto endpoint = platform::parse_endpoint("127.0.0.1:8080");
  APPARCH_CHECK(endpoint.ok());
  APPARCH_CHECK_EQ(endpoint.value().host, std::string("127.0.0.1"));
  APPARCH_CHECK_EQ(endpoint.value().port, std::uint16_t(8080));
  APPARCH_CHECK_EQ(platform::describe_endpoint(endpoint.value()),
                   std::string("127.0.0.1:8080"));
  APPARCH_CHECK(!platform::parse_endpoint("127.0.0.1").ok());
  APPARCH_CHECK(!platform::parse_endpoint("127.0.0.1:70000").ok());
  APPARCH_CHECK(platform::network_available());
  const auto numeric = platform::resolve_host("127.0.0.1");
  APPARCH_CHECK(numeric.ok());
  if (numeric.ok()) APPARCH_CHECK_EQ(numeric.value(), std::string("127.0.0.1"));
}

APPARCH_TEST_CASE("tcp loopback carries framed messages in both directions") {
  const auto bound = platform::TcpListener::bind({"127.0.0.1", 0});
  APPARCH_CHECK(bound.ok());
  if (!bound.ok()) return;
  platform::TcpListener& listener = *bound.value();
  APPARCH_CHECK(listener.port() != 0);

  platform::AcceptResult accepted;
  std::thread acceptor([&listener, &accepted] {
    accepted = listener.accept(3000);
  });

  auto client = platform::tcp_connect({"127.0.0.1", listener.port()}, 3000);
  APPARCH_CHECK(client.ok());
  acceptor.join();
  APPARCH_CHECK(accepted.status == platform::AcceptStatus::kAccepted);
  if (accepted.status != platform::AcceptStatus::kAccepted || !client.ok()) {
    listener.close();
    return;
  }

  auto& server = *accepted.connection;
  auto& peer = *client.value();
  APPARCH_CHECK_EQ(peer.peer().port, listener.port());
  APPARCH_CHECK(server.peer_text().find("127.0.0.1") != std::string::npos);

  const std::vector<std::uint8_t> outbound = domain::encode_frame("ping-wire");
  const auto sent_a = peer.send(outbound.data(), outbound.size());
  APPARCH_CHECK(sent_a.ok());
  APPARCH_CHECK_EQ(sent_a.value(), outbound.size());

  std::array<std::uint8_t, 64> buffer{};
  platform::IoResult incoming = server.receive(buffer.data(), buffer.size(), 3000);
  APPARCH_CHECK(incoming.status == platform::IoStatus::kOk);
  domain::FrameDecoder decoder;
  decoder.feed(buffer.data(), incoming.bytes);
  std::string text;
  APPARCH_CHECK(decoder.next(&text) == domain::DecodeStatus::kFrame);
  APPARCH_CHECK_EQ(text, std::string("ping-wire"));

  const std::vector<std::uint8_t> answer = domain::encode_frame("pong-wire");
  const auto sent_b = server.send(answer.data(), answer.size());
  APPARCH_CHECK(sent_b.ok());
  APPARCH_CHECK_EQ(sent_b.value(), answer.size());
  incoming = peer.receive(buffer.data(), buffer.size(), 3000);
  APPARCH_CHECK(incoming.status == platform::IoStatus::kOk);
  decoder.reset();
  decoder.feed(buffer.data(), incoming.bytes);
  APPARCH_CHECK(decoder.next(&text) == domain::DecodeStatus::kFrame);
  APPARCH_CHECK_EQ(text, std::string("pong-wire"));

  server.close();
  peer.close();
  listener.close();
}

APPARCH_TEST_CASE("tcp receive honours the timeout on an idle connection") {
  const auto bound = platform::TcpListener::bind({"127.0.0.1", 0});
  APPARCH_CHECK(bound.ok());
  if (!bound.ok()) return;
  platform::AcceptResult accepted;
  std::thread acceptor([&bound, &accepted] {
    accepted = bound.value()->accept(3000);
  });
  auto client = platform::tcp_connect({"127.0.0.1", bound.value()->port()}, 3000);
  APPARCH_CHECK(client.ok());
  acceptor.join();
  if (!client.ok() || accepted.status != platform::AcceptStatus::kAccepted) {
    bound.value()->close();
    return;
  }
  std::array<char, 16> buffer{};
  const platform::IoResult result = client.value()->receive(buffer.data(), 16, 60);
  APPARCH_CHECK(result.status == platform::IoStatus::kTimeout);
  APPARCH_CHECK_EQ(result.bytes, std::size_t(0));
  client.value()->close();
  accepted.connection->close();
  bound.value()->close();
}

APPARCH_TEST_CASE("udp loopback delivers one datagram per message") {
  const auto bound = platform::UdpSocket::bind({"127.0.0.1", 0});
  APPARCH_CHECK(bound.ok());
  if (!bound.ok()) return;
  platform::UdpSocket& socket = *bound.value();
  APPARCH_CHECK(socket.port() != 0);

  const std::string payload = "udp-payload";
  const auto sent_udp = socket.send_to({"127.0.0.1", socket.port()},
                                       payload.data(), payload.size());
  APPARCH_CHECK(sent_udp.ok());
  APPARCH_CHECK_EQ(sent_udp.value(), payload.size());
  std::array<char, 64> buffer{};
  platform::Endpoint from;
  const platform::IoResult result =
      socket.receive_from(buffer.data(), buffer.size(), 3000, &from);
  APPARCH_CHECK(result.status == platform::IoStatus::kOk);
  APPARCH_CHECK_EQ(std::string(buffer.data(), result.bytes), payload);
  APPARCH_CHECK_EQ(from.port, socket.port());
  socket.close();
}

APPARCH_TEST_CASE("named pipe loopback carries framed messages") {
  const std::string name = "apparch-test-" + std::to_string(
      static_cast<unsigned long long>(std::hash<std::thread::id>{}(
          std::this_thread::get_id()) & 0xFFFFFFFFu));
  const auto served = platform::PipeServer::listen(name);
  APPARCH_CHECK(served.ok());
  if (!served.ok()) return;

  platform::AcceptResult accepted;
  std::thread acceptor([&served, &accepted] {
    accepted = served.value()->accept(3000);
  });
  // On Windows the first pipe instance is created inside accept(), which runs
  // on the acceptor thread. WaitNamedPipe() reports "not found" until then, so
  // give that thread a few ticks before declaring the connection failed.
  std::unique_ptr<platform::ByteChannel> client;
  for (int attempt = 0; attempt < 50 && client == nullptr; ++attempt) {
    auto opened = platform::pipe_connect(name, 100);
    if (opened.ok()) {
      client = std::move(opened.value());
      break;
    }
    std::this_thread::sleep_for(20ms);
  }
  APPARCH_CHECK(client != nullptr);
  acceptor.join();
  if (client == nullptr || accepted.status != platform::AcceptStatus::kAccepted) {
    served.value()->close();
    return;
  }

  const std::vector<std::uint8_t> outbound = domain::encode_frame("pipe-hello");
  const auto sent_pipe = client->send(outbound.data(), outbound.size());
  APPARCH_CHECK(sent_pipe.ok());
  APPARCH_CHECK_EQ(sent_pipe.value(), outbound.size());
  std::array<std::uint8_t, 64> buffer{};
  const platform::IoResult result =
      accepted.connection->receive(buffer.data(), buffer.size(), 3000);
  APPARCH_CHECK(result.status == platform::IoStatus::kOk);
  domain::FrameDecoder decoder;
  decoder.feed(buffer.data(), result.bytes);
  std::string text;
  APPARCH_CHECK(decoder.next(&text) == domain::DecodeStatus::kFrame);
  APPARCH_CHECK_EQ(text, std::string("pipe-hello"));

  client->close();
  accepted.connection->close();
  served.value()->close();
}
