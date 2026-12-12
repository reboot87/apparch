// Communication stack tests. The policy half lives in domain/ and is pure;
// the transport half exercises the real platform sockets on loopback so a
// regression in framing, timeouts or Winsock initialisation is caught here
// rather than by clicking buttons in the GUI.
#include "application/net_console.hpp"
#include "domain/net/backoff.hpp"
#include "domain/net/fragment.hpp"
#include "domain/net/frame.hpp"
#include "domain/net/heartbeat.hpp"
#include "domain/net/protocol.hpp"
#include "foundation/diagnostics/test.hpp"
#include "foundation/system/file.hpp"
#include "foundation/text/checksum.hpp"
#include "platform/socket.hpp"

#ifdef _WIN32
#include <winsock2.h>
#else
#include <sys/select.h>
#endif

#include <array>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <cstring>
#include <functional>
#include <iomanip>
#include <memory>
#include <sstream>
#include <random>
#include <string>
#include <thread>
#include <vector>

using namespace apparch;
using namespace std::chrono_literals;

namespace {

std::string as_text(const std::vector<std::uint8_t>& bytes) {
  return std::string(bytes.begin(), bytes.end());
}

bool log_contains(const apparch::application::NetView& view,
                  const std::string& needle) {
  for (const auto& line : view.log) {
    if (line.text.find(needle) != std::string::npos) return true;
  }
  return false;
}

std::uint16_t bound_port(const std::string& text) {
  const std::size_t colon = text.rfind(':');
  if (colon == std::string::npos || colon + 1 >= text.size()) return 0;
  return static_cast<std::uint16_t>(std::stoul(text.substr(colon + 1)));
}

template <typename Predicate>
bool wait_for(Predicate predicate, int timeout_ms) {
  for (int waited = 0; waited <= timeout_ms; waited += 20) {
    if (predicate()) return true;
    std::this_thread::sleep_for(20ms);
  }
  return predicate();
}

bool all_handshaked(const application::NetView& view, std::size_t count) {
  if (view.peers.size() != count) return false;
  for (const auto& peer : view.peers) {
    if (!peer.handshaked) return false;
  }
  return true;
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
  domain::FrameLimits tight_limits;
  tight_limits.max_frame_size = 2;
  APPARCH_CHECK(!domain::append_frame(out, "abc", tight_limits));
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
  message.message_id = 42;
  message.text = "第一行\n第二行 = with delimiter";

  const std::string wire = domain::encode_message(message);
  const auto decoded = domain::decode_message(wire);
  APPARCH_CHECK(decoded.ok());
  APPARCH_CHECK_EQ(decoded.value().kind, domain::MessageKind::kChat);
  APPARCH_CHECK_EQ(decoded.value().name, message.name);
  APPARCH_CHECK_EQ(decoded.value().channel, message.channel);
  APPARCH_CHECK_EQ(decoded.value().stamp_ms, message.stamp_ms);
  APPARCH_CHECK_EQ(decoded.value().message_id, std::uint64_t(42));
  APPARCH_CHECK_EQ(decoded.value().text, message.text);
  APPARCH_CHECK_EQ(std::string(domain::to_string(message.kind)),
                   std::string("chat"));
  APPARCH_CHECK(domain::parse_message_kind("future") ==
                domain::MessageKind::kUnknown);

  domain::Message ack;
  ack.kind = domain::MessageKind::kUdpAck;
  ack.message_id = 42;
  const auto ack_decoded =
      domain::decode_message(domain::encode_message(ack));
  APPARCH_CHECK(ack_decoded.ok());
  APPARCH_CHECK_EQ(ack_decoded.value().kind, domain::MessageKind::kUdpAck);
  APPARCH_CHECK_EQ(ack_decoded.value().message_id, std::uint64_t(42));
  APPARCH_CHECK_EQ(std::string(domain::to_string(ack.kind)),
                   std::string("udp_ack"));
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

APPARCH_TEST_CASE("protocol carries binary file chunks and metadata") {
  domain::Message chunk;
  chunk.kind = domain::MessageKind::kFileChunk;
  chunk.file_id = "f-42";
  chunk.file_name = "报告 2026.bin";
  chunk.file_size = 4096;
  chunk.file_offset = 1024;
  chunk.file_sha256 = std::string(64, 'a');
  chunk.text.assign("\0\x01\x02\n\xFF", 5);

  const auto decoded = domain::decode_message(domain::encode_message(chunk));
  APPARCH_CHECK(decoded.ok());
  APPARCH_CHECK_EQ(decoded.value().kind, domain::MessageKind::kFileChunk);
  APPARCH_CHECK_EQ(decoded.value().file_id, std::string("f-42"));
  APPARCH_CHECK_EQ(decoded.value().file_name, std::string("报告 2026.bin"));
  APPARCH_CHECK_EQ(decoded.value().file_size, std::uint64_t(4096));
  APPARCH_CHECK_EQ(decoded.value().file_offset, std::uint64_t(1024));
  APPARCH_CHECK_EQ(decoded.value().file_sha256, std::string(64, 'a'));
  APPARCH_CHECK_EQ(decoded.value().text.size(), std::size_t(5));
  APPARCH_CHECK_EQ(static_cast<unsigned char>(decoded.value().text[0]), 0U);
  APPARCH_CHECK_EQ(static_cast<unsigned char>(decoded.value().text[4]), 255U);
  APPARCH_CHECK(!domain::decode_message("v1 kind=file_chunk fsize=-1\n").ok());
  APPARCH_CHECK(!domain::decode_message("v1 kind=file_ack off=1x\n").ok());
}

APPARCH_TEST_CASE("protocol carries challenge and response fields") {
  domain::Message auth;
  auth.kind = domain::MessageKind::kAuth;
  auth.challenge = std::string(32, 'a');
  auth.response = std::string(64, 'b');
  auth.token = "plain-text-secret";

  const std::string wire = domain::encode_message(auth);
  APPARCH_CHECK(wire.find("challenge=aaaa") != std::string::npos);
  APPARCH_CHECK(wire.find("response=bbbb") != std::string::npos);
  APPARCH_CHECK(wire.find("token=plain-text-secret") != std::string::npos);

  auto decoded = domain::decode_message(wire);
  APPARCH_CHECK(decoded.ok());
  APPARCH_CHECK_EQ(decoded.value().kind, domain::MessageKind::kAuth);
  APPARCH_CHECK_EQ(decoded.value().challenge, auth.challenge);
  APPARCH_CHECK_EQ(decoded.value().response, auth.response);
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

APPARCH_TEST_CASE("reactor waits for listeners and byte channels") {
  auto created = platform::IoReactor::create();
  APPARCH_CHECK(created.ok());
  if (!created.ok()) return;
  platform::IoReactor& reactor = *created.value();

  const auto bound = platform::TcpListener::bind({"127.0.0.1", 0});
  APPARCH_CHECK(bound.ok());
  if (!bound.ok()) return;
  auto listener_watch = reactor.watch(*bound.value());
  APPARCH_CHECK(listener_watch.ok());
  if (!listener_watch.ok()) return;

  std::vector<platform::IoReactor::Event> events;
  APPARCH_CHECK_EQ(reactor.wait(events, 40), 0);  // nothing pending yet

  auto client = platform::tcp_connect({"127.0.0.1", bound.value()->port()}, 3000);
  APPARCH_CHECK(client.ok());
  if (!client.ok()) {
    reactor.unwatch(listener_watch.value());
    return;
  }
  APPARCH_CHECK(reactor.wait(events, 2000) > 0);
  bool listener_ready = false;
  for (const auto& event : events) {
    if (event.token == listener_watch.value() && event.readable) {
      listener_ready = true;
    }
  }
  APPARCH_CHECK(listener_ready);
  reactor.unwatch(listener_watch.value());

  const platform::AcceptResult accepted = bound.value()->accept(0);
  APPARCH_CHECK(accepted.status == platform::AcceptStatus::kAccepted);
  if (accepted.status != platform::AcceptStatus::kAccepted) return;
  auto channel_watch = reactor.watch(*accepted.connection);
  APPARCH_CHECK(channel_watch.ok());
  if (!channel_watch.ok()) return;

  const std::vector<std::uint8_t> wire = domain::encode_frame("reactor");
  const platform::IoResult sent = client.value()->try_send(wire.data(), wire.size());
  APPARCH_CHECK(sent.status == platform::IoStatus::kOk);
  APPARCH_CHECK_EQ(sent.bytes, wire.size());
  APPARCH_CHECK(reactor.wait(events, 2000) > 0);
  bool channel_ready = false;
  for (const auto& event : events) {
    if (event.token == channel_watch.value() && event.readable) {
      channel_ready = true;
    }
  }
  APPARCH_CHECK(channel_ready);

  reactor.unwatch(channel_watch.value());
  accepted.connection->close();
  client.value()->close();
  bound.value()->close();
}


APPARCH_TEST_CASE("protocol carries an escaped handshake token") {
  domain::Message message;
  message.kind = domain::MessageKind::kHello;
  message.name = "alice";
  message.token = "secret token%1";
  const auto decoded = domain::decode_message(domain::encode_message(message));
  APPARCH_CHECK(decoded.ok());
  APPARCH_CHECK_EQ(decoded.value().token, std::string("secret token%1"));
}

APPARCH_TEST_CASE("console rejects a peer with the wrong token") {
  application::NetConsole server;
  application::NetConsole client;
  server.set_token("correct-horse");
  client.set_token("wrong-horse");
  APPARCH_CHECK(server.listen_tcp(0).ok());
  APPARCH_CHECK(wait_for([&server] { return bound_port(server.view().local_text) != 0; },
                         2000));
  const std::uint16_t port = bound_port(server.view().local_text);
  APPARCH_CHECK(port != 0);
  APPARCH_CHECK(client.connect_tcp("127.0.0.1", port).ok());
  APPARCH_CHECK(wait_for(
      [&client] {
        return log_contains(client.view(), "服务器认证响应无效");
      },
      3000));
  server.stop();
  client.stop();
}

APPARCH_TEST_CASE("token handshake keeps the secret off the wire") {
  const std::string secret = "never-on-wire-123";
  application::NetConsole server;
  server.set_token(secret);
  APPARCH_CHECK(server.listen_tcp(0).ok());
  APPARCH_CHECK(wait_for(
      [&server] { return bound_port(server.view().local_text) != 0; }, 2000));
  const std::uint16_t port = bound_port(server.view().local_text);
  APPARCH_CHECK(port != 0);

  auto link = platform::tcp_connect({"127.0.0.1", port}, 2000);
  APPARCH_CHECK(link.ok());
  if (!link.ok()) {
    server.stop();
    return;
  }

  domain::Message hello;
  hello.kind = domain::MessageKind::kHello;
  hello.name = "probe";
  hello.channel = "lobby";
  const std::vector<std::uint8_t> frame = domain::encode_frame(
      domain::encode_message(hello));
  auto written = link.value()->send(frame.data(), frame.size());
  APPARCH_CHECK(written.ok());

  std::vector<std::uint8_t> buffer(4096);
  const auto read = link.value()->receive(buffer.data(), buffer.size(), 2000);
  APPARCH_CHECK_EQ(read.status, platform::IoStatus::kOk);
  domain::FrameDecoder decoder;
  decoder.feed(buffer.data(), read.bytes);
  std::vector<std::uint8_t> payload;
  APPARCH_CHECK_EQ(decoder.next(&payload), domain::DecodeStatus::kFrame);
  const std::string wire(payload.begin(), payload.end());
  APPARCH_CHECK(wire.find(secret) == std::string::npos);
  auto welcome = domain::decode_message(wire);
  APPARCH_CHECK(welcome.ok());
  if (welcome.ok()) {
    APPARCH_CHECK_EQ(welcome.value().kind, domain::MessageKind::kWelcome);
    APPARCH_CHECK(welcome.value().token.empty());
    APPARCH_CHECK_EQ(welcome.value().challenge.size(), std::size_t(32));
    APPARCH_CHECK_EQ(welcome.value().response.size(), std::size_t(64));
  }
  link.value()->close();
  server.stop();
}

APPARCH_TEST_CASE("udp fragments reassemble in any order") {
  std::string payload;
  for (int index = 0; index < 3000; ++index) {
    payload.push_back(static_cast<char>('a' + index % 26));
  }
  constexpr std::size_t kMtu = 200U;
  const auto datagrams = domain::fragment_datagram(payload, kMtu);
  APPARCH_CHECK(datagrams.size() > 1U);
  for (const std::string& datagram : datagrams) {
    APPARCH_CHECK(datagram.size() <= kMtu);
  }

  domain::FragmentReassembler reassembler;
  std::optional<std::string> complete;
  for (auto it = datagrams.rbegin(); it != datagrams.rend(); ++it) {
    auto done = reassembler.add(*it);
    if (done) complete = std::move(done);
  }
  APPARCH_CHECK(complete.has_value());
  if (complete) APPARCH_CHECK_EQ(*complete, payload);
  APPARCH_CHECK_EQ(reassembler.pending_count(), std::size_t(0));

  // A datagram that already fits stays unframed for older peers.
  const auto single = domain::fragment_datagram("hello", kMtu);
  APPARCH_CHECK_EQ(single.size(), std::size_t(1));
  APPARCH_CHECK_EQ(single.front(), std::string("hello"));
  APPARCH_CHECK(domain::fragment_datagram(payload, 8U).empty());
}

APPARCH_TEST_CASE("udp fragment envelopes reject malformed input") {
  const std::string payload(500, 'x');
  const auto datagrams = domain::fragment_datagram(payload, 120U);
  APPARCH_CHECK(!datagrams.empty());
  if (!datagrams.empty()) {
    const auto decoded = domain::decode_fragment(datagrams.front());
    APPARCH_CHECK(decoded.ok());
    if (decoded.ok()) {
      APPARCH_CHECK_EQ(decoded.value().count, datagrams.size());
      APPARCH_CHECK_EQ(decoded.value().total_size, payload.size());
    }
  }
  APPARCH_CHECK(!domain::decode_fragment("plain message").ok());
  APPARCH_CHECK(!domain::decode_fragment("AF1 1234").ok());
  APPARCH_CHECK(!domain::decode_fragment("AF1 00000000 2/2 4\nhello").ok());
  APPARCH_CHECK(!domain::decode_fragment("AF1 00000000 2/2 4\n").ok());

  // Conflicting metadata clears the in-flight group instead of mixing data.
  domain::FragmentReassembler reassembler;
  const auto parts = domain::fragment_datagram(std::string(300, 'y'), 120U);
  APPARCH_CHECK(parts.size() >= 2U);
  if (parts.size() >= 2U) {
    const auto first = domain::decode_fragment(parts[0]);
    APPARCH_CHECK(first.ok());
    if (first.ok()) {
      std::ostringstream id_stream;
      id_stream << std::hex << std::setw(8) << std::setfill('0')
                << first.value().id;
      const std::string conflicting =
          "AF1 " + id_stream.str() + " 1/" +
          std::to_string(first.value().count) + " 999\n" +
          first.value().payload;
      APPARCH_CHECK(!reassembler.add(parts[0]).has_value());
      APPARCH_CHECK(!reassembler.add(conflicting).has_value());
      APPARCH_CHECK_EQ(reassembler.pending_count(), std::size_t(0));
    }
  }
}

APPARCH_TEST_CASE("console splits oversized UDP messages across datagrams") {
  application::NetConsole console;
  console.set_token("udp-limit");
  APPARCH_CHECK(console.bind_udp(0).ok());
  APPARCH_CHECK(wait_for(
      [&console] { return bound_port(console.view().local_text) != 0; }, 2000));
  const std::uint16_t port = bound_port(console.view().local_text);
  APPARCH_CHECK(port != 0);
  APPARCH_CHECK(console.send_datagram("127.0.0.1", port,
                                      std::string(2000, 'x')).ok());
  APPARCH_CHECK(wait_for(
      [&console] { return log_contains(console.view(), "UDP 分片重组"); },
      2000));
  console.stop();
}

APPARCH_TEST_CASE("udp reliable send waits for an ack and clears pending") {
  application::NetConsole sender;
  application::NetConsole receiver;
  sender.set_token("udp-arq");
  receiver.set_token("udp-arq");
  application::NetConsoleConfig config;
  config.udp_retransmit_ms = 200;
  config.udp_max_attempts = 5;
  sender.configure(config);
  APPARCH_CHECK(sender.bind_udp(0).ok());
  APPARCH_CHECK(receiver.bind_udp(0).ok());
  APPARCH_CHECK(wait_for(
      [&sender] { return bound_port(sender.view().local_text) != 0; }, 2000));
  APPARCH_CHECK(wait_for(
      [&receiver] { return bound_port(receiver.view().local_text) != 0; },
      2000));
  const std::uint16_t port = bound_port(receiver.view().local_text);
  APPARCH_CHECK(port != 0);
  APPARCH_CHECK(sender.send_datagram("127.0.0.1", port, "hello arq").ok());
  APPARCH_CHECK(wait_for(
      [&receiver] { return log_contains(receiver.view(), "hello arq"); }, 2000));
  APPARCH_CHECK(wait_for(
      [&sender] { return log_contains(sender.view(), "UDP 确认"); }, 3000));
  APPARCH_CHECK_EQ(sender.view().udp_pending, std::size_t(0));
  sender.stop();
  receiver.stop();
}

APPARCH_TEST_CASE("udp reliable send retransmits until the attempt limit") {
  application::NetConsole sender;
  sender.set_token("udp-arq");
  application::NetConsoleConfig config;
  config.udp_retransmit_ms = 40;
  config.udp_max_attempts = 3;
  sender.configure(config);
  APPARCH_CHECK(sender.bind_udp(0).ok());
  APPARCH_CHECK(wait_for(
      [&sender] { return bound_port(sender.view().local_text) != 0; }, 2000));

  auto silent = platform::UdpSocket::bind({"127.0.0.1", 0});
  APPARCH_CHECK(silent.ok());
  if (!silent.ok()) {
    sender.stop();
    return;
  }
  APPARCH_CHECK(sender
                    .send_datagram("127.0.0.1", silent.value()->port(),
                                   "no ack here")
                    .ok());
  APPARCH_CHECK(wait_for(
      [&sender] { return log_contains(sender.view(), "UDP 重传"); }, 2000));
  APPARCH_CHECK(wait_for(
      [&sender] { return sender.view().udp_pending == 0U; }, 2000));
  APPARCH_CHECK(sender.view().udp_retransmits >= 1U);
  silent.value()->close();
  sender.stop();
}

APPARCH_TEST_CASE("checked frame encoding reports rejected payloads") {
  auto rejected = domain::try_encode_frame("");
  APPARCH_CHECK(!rejected.ok());
  APPARCH_CHECK(!rejected.error().message.empty());
  auto accepted = domain::try_encode_frame("payload");
  APPARCH_CHECK(accepted.ok());
  APPARCH_CHECK_EQ(accepted.value().size(), std::size_t(11));
}


APPARCH_TEST_CASE("frame decoder survives random chunk boundaries") {
  std::mt19937 rng(20261209);
  std::uniform_int_distribution<int> size_dist(1, 180);
  std::uniform_int_distribution<int> chunk_dist(1, 37);

  std::vector<std::string> messages;
  std::vector<std::uint8_t> stream;
  for (int index = 0; index < 120; ++index) {
    messages.emplace_back(static_cast<std::size_t>(size_dist(rng)),
                          static_cast<char>('a' + (index % 26)));
    const auto frame = domain::encode_frame(messages.back());
    stream.insert(stream.end(), frame.begin(), frame.end());
  }

  domain::FrameDecoder decoder;
  std::size_t decoded = 0;
  std::size_t offset = 0;
  while (offset < stream.size()) {
    const std::size_t chunk = std::min<std::size_t>(
        static_cast<std::size_t>(chunk_dist(rng)), stream.size() - offset);
    decoder.feed(stream.data() + offset, chunk);
    offset += chunk;
    std::string payload;
    for (;;) {
      const domain::DecodeStatus status = decoder.next(&payload);
      if (status == domain::DecodeStatus::kNeedMore) break;
      APPARCH_CHECK(status == domain::DecodeStatus::kFrame);
      APPARCH_CHECK(decoded < messages.size());
      if (decoded < messages.size()) {
        APPARCH_CHECK_EQ(payload, messages[decoded]);
      }
      ++decoded;
    }
  }
  APPARCH_CHECK_EQ(decoded, messages.size());
  APPARCH_CHECK_EQ(decoder.buffered(), std::size_t(0));
}

APPARCH_TEST_CASE("asynchronous tcp connect completes without blocking") {
  auto created = platform::AsyncTcpConnect::create();
  APPARCH_CHECK(created.ok());
  if (!created.ok()) return;
  platform::AsyncTcpConnect& connector = *created.value();

  const auto bound = platform::TcpListener::bind({"127.0.0.1", 0});
  APPARCH_CHECK(bound.ok());
  if (!bound.ok()) return;

  // "localhost" exercises the resolver thread and may return ::1 first; the
  // connector must fall through to 127.0.0.1 without blocking.
  APPARCH_CHECK(connector.start({"localhost", bound.value()->port()}, 2000).ok());
  platform::ConnectAttempt attempt;
  for (int i = 0; i < 200; ++i) {
    attempt = connector.step();
    if (attempt.progress != platform::ConnectProgress::kPending) break;
    std::this_thread::sleep_for(5ms);
  }
  APPARCH_CHECK(attempt.progress == platform::ConnectProgress::kConnected);
  if (attempt.progress != platform::ConnectProgress::kConnected) return;
  APPARCH_CHECK(attempt.connection != nullptr);
  APPARCH_CHECK(connector.finished());

  const std::vector<std::uint8_t> wire = domain::encode_frame("async-hello");
  const auto sent = attempt.connection->send(wire.data(), wire.size());
  APPARCH_CHECK(sent.ok());
  const platform::AcceptResult accepted = bound.value()->accept(1000);
  APPARCH_CHECK(accepted.status == platform::AcceptStatus::kAccepted);
  std::array<std::uint8_t, 64> buffer{};
  const platform::IoResult got =
      accepted.connection->receive(buffer.data(), buffer.size(), 2000);
  APPARCH_CHECK(got.status == platform::IoStatus::kOk);
  domain::FrameDecoder decoder;
  decoder.feed(buffer.data(), got.bytes);
  std::string text;
  APPARCH_CHECK(decoder.next(&text) == domain::DecodeStatus::kFrame);
  APPARCH_CHECK_EQ(text, std::string("async-hello"));
  bound.value()->close();
}

APPARCH_TEST_CASE("console drops a peer whose outbound queue exceeds the limit") {
  application::NetConsole server;
  application::NetConsole client;
  APPARCH_CHECK(server.listen_tcp(0).ok());
  APPARCH_CHECK(wait_for([&server] { return bound_port(server.view().local_text) != 0; },
                         2000));
  const std::uint16_t port = bound_port(server.view().local_text);
  APPARCH_CHECK(port != 0);
  APPARCH_CHECK(client.connect_tcp("127.0.0.1", port).ok());
  APPARCH_CHECK(wait_for([&server] { return server.view().connected; }, 3000));

  application::NetConsoleConfig tight;
  tight.max_outbound_bytes = 1;
  server.configure(tight);
  // Let the configure command land on the I/O thread.
  std::this_thread::sleep_for(50ms);
  APPARCH_CHECK(server.send_text("this will never fit").ok());
  APPARCH_CHECK(wait_for(
      [&server] { return log_contains(server.view(), "出站队列超过"); }, 2000));
  server.stop();
  client.stop();
}

APPARCH_TEST_CASE("udp receivers drop datagrams with a different token") {
  application::NetConsole receiver;
  application::NetConsole sender;
  receiver.set_token("right-token");
  sender.set_token("wrong-token");
  APPARCH_CHECK(receiver.bind_udp(0).ok());
  APPARCH_CHECK(sender.bind_udp(0).ok());
  APPARCH_CHECK(wait_for([&receiver] { return bound_port(receiver.view().local_text) != 0; },
                         2000));
  const std::uint16_t port = bound_port(receiver.view().local_text);
  APPARCH_CHECK(port != 0);
  APPARCH_CHECK(sender.send_datagram("127.0.0.1", port, "spoofed").ok());
  APPARCH_CHECK(wait_for(
      [&receiver] { return log_contains(receiver.view(), "UDP 令牌不匹配"); },
      2000));
  APPARCH_CHECK(!log_contains(receiver.view(), "spoofed"));
  receiver.stop();
  sender.stop();
}

APPARCH_TEST_CASE("reactor reports descriptor overflow before touching fd_set") {
  auto created = platform::IoReactor::create();
  APPARCH_CHECK(created.ok());
  if (!created.ok()) return;
  platform::IoReactor& reactor = *created.value();
  std::vector<std::unique_ptr<platform::UdpSocket>> sockets;
  for (int index = 0; index < FD_SETSIZE + 2; ++index) {
    auto bound = platform::UdpSocket::bind({"127.0.0.1", 0});
    if (!bound.ok()) break;
    auto watched = reactor.watch(*bound.value());
    if (!watched.ok()) break;
    sockets.push_back(std::move(bound).take());
  }
  std::vector<platform::IoReactor::Event> events;
  APPARCH_CHECK(reactor.wait(events, 0) == -1);
  APPARCH_CHECK(reactor.error_text().find("FD_SETSIZE") != std::string::npos);
  for (auto& socket : sockets) socket->close();
}

APPARCH_TEST_CASE("server relays chat only to the same channel") {
  application::NetConsole server;
  application::NetConsole alice;
  application::NetConsole bob;
  server.listen_tcp(0);
  APPARCH_CHECK(wait_for([&server] { return bound_port(server.view().local_text) != 0; },
                         2000));
  const std::uint16_t port = bound_port(server.view().local_text);

  alice.set_name("alice");
  alice.set_channel("lobby");
  bob.set_name("bob");
  bob.set_channel("lobby");
  alice.connect_tcp("127.0.0.1", port);
  APPARCH_CHECK(wait_for([&alice] { return all_handshaked(alice.view(), 1); },
                         3000));
  bob.connect_tcp("127.0.0.1", port);
  APPARCH_CHECK(wait_for([&bob] { return all_handshaked(bob.view(), 1); },
                         3000));
  APPARCH_CHECK(wait_for([&server] { return all_handshaked(server.view(), 2); },
                         3000));

  alice.send_text("hi-lobby");
  APPARCH_CHECK(wait_for(
      [&bob] { return log_contains(bob.view(), "alice: hi-lobby"); }, 3000));
  APPARCH_CHECK(wait_for(
      [&server] { return log_contains(server.view(), "alice: hi-lobby"); },
      3000));
  // The sender must not receive its own message back.
  APPARCH_CHECK(!log_contains(alice.view(), "alice: hi-lobby"));

  server.stop();
  alice.stop();
  bob.stop();
}

APPARCH_TEST_CASE("channels do not leak messages across rooms") {
  application::NetConsole server;
  application::NetConsole alice;
  application::NetConsole bob;
  server.listen_tcp(0);
  APPARCH_CHECK(wait_for([&server] { return bound_port(server.view().local_text) != 0; },
                         2000));
  const std::uint16_t port = bound_port(server.view().local_text);

  alice.set_name("alice");
  alice.set_channel("room-a");
  bob.set_name("bob");
  bob.set_channel("room-b");
  alice.connect_tcp("127.0.0.1", port);
  APPARCH_CHECK(wait_for([&alice] { return all_handshaked(alice.view(), 1); },
                         3000));
  bob.connect_tcp("127.0.0.1", port);
  APPARCH_CHECK(wait_for([&bob] { return all_handshaked(bob.view(), 1); },
                         3000));
  APPARCH_CHECK(wait_for([&server] { return all_handshaked(server.view(), 2); },
                         3000));

  alice.send_text("secret-a");
  APPARCH_CHECK(wait_for(
      [&server] { return log_contains(server.view(), "alice: secret-a"); }, 3000));
  std::this_thread::sleep_for(100ms);
  APPARCH_CHECK(!log_contains(bob.view(), "secret-a"));

  server.stop();
  alice.stop();
  bob.stop();
}

APPARCH_TEST_CASE("operator can send to one selected peer") {
  application::NetConsole server;
  application::NetConsole alice;
  application::NetConsole bob;
  server.listen_tcp(0);
  APPARCH_CHECK(wait_for([&server] { return bound_port(server.view().local_text) != 0; },
                         2000));
  const std::uint16_t port = bound_port(server.view().local_text);

  alice.set_name("alice");
  alice.set_channel("lobby");
  bob.set_name("bob");
  bob.set_channel("lobby");
  alice.connect_tcp("127.0.0.1", port);
  bob.connect_tcp("127.0.0.1", port);
  APPARCH_CHECK(wait_for([&server] { return all_handshaked(server.view(), 2); },
                         3000));

  std::size_t alice_index = application::NetConsole::kAllPeers;
  const auto peers = server.view().peers;
  for (std::size_t index = 0; index < peers.size(); ++index) {
    if (peers[index].name == "alice") alice_index = index;
  }
  APPARCH_CHECK(alice_index != application::NetConsole::kAllPeers);
  APPARCH_CHECK(server.send_text_to(alice_index, "only-alice").ok());

  APPARCH_CHECK(wait_for(
      [&alice] { return log_contains(alice.view(), "only-alice"); }, 3000));
  std::this_thread::sleep_for(100ms);
  APPARCH_CHECK(!log_contains(bob.view(), "only-alice"));

  server.stop();
  alice.stop();
  bob.stop();
}

APPARCH_TEST_CASE("join, part and duplicate names are visible to the channel") {
  application::NetConsole server;
  application::NetConsole alice;
  application::NetConsole bob;
  application::NetConsole twin;
  server.listen_tcp(0);
  APPARCH_CHECK(wait_for([&server] { return bound_port(server.view().local_text) != 0; },
                         2000));
  const std::uint16_t port = bound_port(server.view().local_text);

  alice.set_name("alice");
  alice.set_channel("lobby");
  alice.connect_tcp("127.0.0.1", port);
  APPARCH_CHECK(wait_for([&alice] { return all_handshaked(alice.view(), 1); },
                         3000));

  bob.set_name("bob");
  bob.set_channel("lobby");
  bob.connect_tcp("127.0.0.1", port);
  APPARCH_CHECK(wait_for([&bob] { return all_handshaked(bob.view(), 1); },
                         3000));
  APPARCH_CHECK(wait_for(
      [&alice] { return log_contains(alice.view(), "bob 加入 #lobby"); }, 3000));

  twin.set_name("bob");
  twin.set_channel("lobby");
  twin.connect_tcp("127.0.0.1", port);
  APPARCH_CHECK(wait_for([&twin] { return all_handshaked(twin.view(), 1); },
                         3000));
  APPARCH_CHECK(wait_for([&twin] {
    return log_contains(twin.view(), "name=bob-2");
  }, 3000));

  bob.stop();
  APPARCH_CHECK(wait_for(
      [&alice] { return log_contains(alice.view(), "bob 离开 #lobby"); }, 3000));

  server.stop();
  alice.stop();
  twin.stop();
}

APPARCH_TEST_CASE("tcp listener can bind and accept IPv6 loopback") {
  const auto bound = platform::TcpListener::bind({"::1", 0});
  if (!bound.ok()) return;  // IPv6 disabled on this host
  auto client = platform::tcp_connect({"::1", bound.value()->port()}, 3000);
  APPARCH_CHECK(client.ok());
  if (!client.ok()) {
    bound.value()->close();
    return;
  }
  const platform::AcceptResult accepted = bound.value()->accept(1000);
  APPARCH_CHECK(accepted.status == platform::AcceptStatus::kAccepted);
  if (accepted.status == platform::AcceptStatus::kAccepted) {
    const std::vector<std::uint8_t> wire = domain::encode_frame("v6");
    APPARCH_CHECK(client.value()->send(wire.data(), wire.size()).ok());
    std::array<std::uint8_t, 32> buffer{};
    const platform::IoResult got =
        accepted.connection->receive(buffer.data(), buffer.size(), 2000);
    APPARCH_CHECK(got.status == platform::IoStatus::kOk);
    accepted.connection->close();
  }
  client.value()->close();
  bound.value()->close();
}

APPARCH_TEST_CASE("named pipe server accepts several clients from its pool") {
  const std::string name = "apparch-pool-" + std::to_string(
      static_cast<unsigned long long>(std::hash<std::thread::id>{}(
          std::this_thread::get_id()) & 0xFFFFFFFFu));
  const auto served = platform::PipeServer::listen(name);
  APPARCH_CHECK(served.ok());
  if (!served.ok()) return;

  auto first = platform::pipe_connect(name, 2000);
  auto second = platform::pipe_connect(name, 2000);
  APPARCH_CHECK(first.ok());
  APPARCH_CHECK(second.ok());
  const platform::AcceptResult a = served.value()->accept(2000);
  const platform::AcceptResult b = served.value()->accept(2000);
  APPARCH_CHECK(a.status == platform::AcceptStatus::kAccepted);
  APPARCH_CHECK(b.status == platform::AcceptStatus::kAccepted);
  if (first.ok()) first.value()->close();
  if (second.ok()) second.value()->close();
  if (a.connection) a.connection->close();
  if (b.connection) b.connection->close();
  served.value()->close();
}

APPARCH_TEST_CASE("console streams a verified binary file between peers") {
  const std::filesystem::path root =
      std::filesystem::temp_directory_path() /
      ("apparch-file-" + std::to_string(
          static_cast<unsigned long long>(std::chrono::steady_clock::now()
                                              .time_since_epoch()
                                              .count())));
  std::string payload;
  payload.reserve(257);
  for (int index = 0; index < 257; ++index) {
    payload.push_back(static_cast<char>((index * 37 + 11) & 0xFF));
  }
  const std::filesystem::path source = root / "source" / "sample.bin";
  APPARCH_CHECK(foundation::write_file(source, payload).ok());

  application::NetConsoleConfig config;
  config.file_chunk_bytes = 31;  // force several acknowledged chunks
  config.max_file_bytes = 1U << 20;

  {
    application::NetConsole server;
    application::NetConsole client;
    server.configure(config);
    client.configure(config);
    server.set_token("file-secret");
    client.set_token("file-secret");
    server.set_download_directory((root / "received").string());

    APPARCH_CHECK(server.listen_tcp(0).ok());
    APPARCH_CHECK(wait_for(
        [&server] { return bound_port(server.view().local_text) != 0; },
        2000));
    const std::uint16_t port = bound_port(server.view().local_text);
    APPARCH_CHECK(port != 0);
    APPARCH_CHECK(client.connect_tcp("127.0.0.1", port).ok());
    APPARCH_CHECK(wait_for(
        [&] { return all_handshaked(server.view(), 1) &&
                     all_handshaked(client.view(), 1); },
        5000));

    APPARCH_CHECK(client.send_file(source.string()).ok());
    const auto completed = [](const application::NetView& view) {
      for (const auto& transfer : view.transfers) {
        if (transfer.state == "完成" && transfer.size == 257) return true;
      }
      return false;
    };
    APPARCH_CHECK(wait_for([&] { return completed(server.view()); }, 8000));
    if (!completed(server.view())) return;
    APPARCH_CHECK(wait_for([&] { return completed(client.view()); }, 8000));

    const auto received = foundation::read_file(root / "received" / "sample.bin");
    APPARCH_CHECK(received.ok());
    if (received.ok()) APPARCH_CHECK_EQ(received.value(), payload);
    server.stop();
    client.stop();
  }

  std::error_code ignored;
  std::filesystem::remove_all(root, ignored);
}

APPARCH_TEST_CASE("console resumes a file transfer from a partial part file") {
  const std::filesystem::path root =
      std::filesystem::temp_directory_path() /
      ("apparch-resume-" + std::to_string(
          static_cast<unsigned long long>(std::chrono::steady_clock::now()
                                              .time_since_epoch()
                                              .count())));
  std::string payload;
  payload.reserve(257);
  for (int index = 0; index < 257; ++index) {
    payload.push_back(static_cast<char>((index * 37 + 11) & 0xFF));
  }
  const std::filesystem::path source = root / "source" / "sample.bin";
  APPARCH_CHECK(foundation::write_file(source, payload).ok());
  std::error_code ignored;
  std::filesystem::create_directories(root / "received", ignored);
  APPARCH_CHECK(foundation::write_file(
                    root / "received" / "sample.bin.part",
                    payload.substr(0U, 100U)).ok());

  application::NetConsoleConfig config;
  config.file_chunk_bytes = 31;
  config.max_file_bytes = 1U << 20;
  {
    application::NetConsole server;
    application::NetConsole client;
    server.configure(config);
    client.configure(config);
    server.set_token("resume-secret");
    client.set_token("resume-secret");
    server.set_download_directory((root / "received").string());
    APPARCH_CHECK(server.listen_tcp(0).ok());
    APPARCH_CHECK(wait_for(
        [&server] { return bound_port(server.view().local_text) != 0; },
        2000));
    APPARCH_CHECK(client.connect_tcp(
        "127.0.0.1", bound_port(server.view().local_text)).ok());
    APPARCH_CHECK(wait_for(
        [&] { return all_handshaked(server.view(), 1) &&
                     all_handshaked(client.view(), 1); },
        5000));

    APPARCH_CHECK(client.send_file(source.string()).ok());
    const auto completed = [](const application::NetView& view) {
      for (const auto& transfer : view.transfers) {
        if (transfer.state == "完成" && transfer.size == 257) return true;
      }
      return false;
    };
    APPARCH_CHECK(wait_for([&] { return completed(server.view()); }, 8000));
    if (!completed(server.view())) {
      server.stop();
      client.stop();
      std::filesystem::remove_all(root, ignored);
      return;
    }
    APPARCH_CHECK(wait_for([&] { return completed(client.view()); }, 8000));
    APPARCH_CHECK(log_contains(server.view(), "续传"));

    const auto received = foundation::read_file(root / "received" / "sample.bin");
    APPARCH_CHECK(received.ok());
    if (received.ok()) APPARCH_CHECK_EQ(received.value(), payload);
    server.stop();
    client.stop();
  }
  std::filesystem::remove_all(root, ignored);
}
