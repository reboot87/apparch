// RFC 6455 WebSocket tests: frame codec, handshake helpers and a loopback
// connection over real TCP sockets. Separate translation unit like the other
// protocol suites.
#include "support/test_helpers.hpp"

#include "foundation/diagnostics/test.hpp"
#include "foundation/text/compress.hpp"
#include "foundation/text/deflate_stream.hpp"
#include "platform/http.hpp"
#include "platform/websocket.hpp"

#include <string>
#include <thread>
#include <vector>

namespace {

using apparch::platform::WsFrame;
using apparch::platform::WsMessage;
using apparch::platform::WsOpcode;
using apparch::platform::WebSocketConnection;

// Parses header lines from `start` up to `end` into (name, value) pairs.
bool parse_header_lines(
    const std::string& text, std::size_t start, std::size_t end,
    std::vector<std::pair<std::string, std::string>>& out) {
  while (start < end) {
    const std::size_t line_end = text.find("\r\n", start);
    if (line_end == std::string::npos || line_end > end) break;
    const std::string line = text.substr(start, line_end - start);
    const std::size_t colon = line.find(':');
    if (colon != std::string::npos) {
      std::string name = line.substr(0U, colon);
      std::string value = line.substr(colon + 1U);
      while (!value.empty() && value.front() == ' ') value.erase(0U, 1U);
      out.emplace_back(std::move(name), std::move(value));
    }
    start = line_end + 2U;
  }
  return true;
}

// Parses one HTTP response head into (status, headers) for the client-side
// handshake validation in the loopback test.
bool parse_response_head(const std::string& text, int& status,
                         std::vector<std::pair<std::string, std::string>>& out) {
  const std::size_t head_end = text.find("\r\n\r\n");
  if (head_end == std::string::npos) return false;
  std::string_view view(text);
  const std::size_t eol = view.find("\r\n");
  if (eol == std::string::npos) return false;
  const std::string status_line(view.substr(0U, eol));
  if (status_line.rfind("HTTP/1.1 ", 0U) != 0U) return false;
  status = std::atoi(status_line.c_str() + 9U);
  return parse_header_lines(text, eol + 2U, head_end, out);
}

std::string read_http_head(apparch::platform::ByteChannel& channel) {
  std::string head;
  char buffer[512];
  for (;;) {
    const auto received = channel.receive(buffer, sizeof(buffer), 3000);
    if (received.status != apparch::platform::IoStatus::kOk ||
        received.bytes == 0U) {
      return head;
    }
    head.append(buffer, received.bytes);
    if (head.find("\r\n\r\n") != std::string::npos) return head;
  }
}

}  // namespace

APPARCH_TEST_CASE("websocket accept key matches RFC 6455 example") {
  // Section 1.3: the opening handshake example.
  const auto key = apparch::platform::websocket_server_key(
      {{"Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="}});
  APPARCH_CHECK(key.ok());
  if (key.ok()) {
    APPARCH_CHECK_EQ(apparch::platform::websocket_accept_key(key.value()),
                     std::string("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
  }
}

APPARCH_TEST_CASE("websocket frame codec roundtrip") {
  struct Case {
    std::size_t size;
  };
  // Covers 7-bit, 16-bit and 64-bit payload length encodings.
  for (const std::size_t size : {std::size_t{5U}, std::size_t{300U},
                                 std::size_t{70000U}}) {
    const std::string payload(size, 'w');

    const WsFrame client_frame{true, WsOpcode::kBinary, payload};
    const std::string wire =
        apparch::platform::ws_encode_frame(client_frame, true);
    WsFrame decoded;
    auto parsed = apparch::platform::ws_decode_frame(wire, decoded);
    APPARCH_CHECK(parsed.ok());
    if (parsed.ok()) {
      APPARCH_CHECK_EQ(parsed.value(), wire.size());
      APPARCH_CHECK(decoded.fin);
      APPARCH_CHECK_EQ(decoded.opcode, WsOpcode::kBinary);
      APPARCH_CHECK_EQ(decoded.payload, payload);
    }

    const WsFrame server_frame{true, WsOpcode::kText, payload};
    const std::string server_wire =
        apparch::platform::ws_encode_frame(server_frame, false);
    WsFrame server_decoded;
    auto server_parsed =
        apparch::platform::ws_decode_frame(server_wire, server_decoded);
    APPARCH_CHECK(server_parsed.ok());
    if (server_parsed.ok()) {
      APPARCH_CHECK_EQ(server_decoded.payload, payload);
      APPARCH_CHECK_EQ(server_decoded.opcode, WsOpcode::kText);
    }
  }

  // Fragmented data frame and empty payload control frame roundtrip.
  WsFrame part{false, WsOpcode::kText, "hello "};
  auto encoded = apparch::platform::ws_encode_frame(part, true);
  WsFrame decoded_part;
  auto parsed = apparch::platform::ws_decode_frame(encoded, decoded_part);
  APPARCH_CHECK(parsed.ok());
  if (parsed.ok()) {
    APPARCH_CHECK(!decoded_part.fin);
    APPARCH_CHECK_EQ(decoded_part.payload, std::string("hello "));
  }
}

APPARCH_TEST_CASE("websocket decode needs more bytes for partial frames") {
  const WsFrame frame{true, WsOpcode::kText, "1234567890"};
  const std::string wire = apparch::platform::ws_encode_frame(frame, true);
  WsFrame decoded;
  // Every strict prefix except the whole frame must ask for more bytes.
  for (std::size_t cut = 1U; cut < wire.size(); ++cut) {
    auto parsed = apparch::platform::ws_decode_frame(wire.substr(0U, cut),
                                                    decoded);
    APPARCH_CHECK(parsed.ok());
    if (!parsed.ok()) return;
    APPARCH_CHECK_EQ(parsed.value(), std::size_t{0});
  }
  auto parsed = apparch::platform::ws_decode_frame(wire, decoded);
  APPARCH_CHECK(parsed.ok());
  if (parsed.ok()) APPARCH_CHECK_EQ(parsed.value(), wire.size());
}

APPARCH_TEST_CASE("websocket rejects malformed frames") {
  WsFrame decoded;
  auto bad = [&decoded](const std::string& wire) {
    return apparch::platform::ws_decode_frame(wire, decoded);
  };

  // Reserved RSV bits set (0x40 on the first byte).
  std::string rsv = apparch::platform::ws_encode_frame(
      WsFrame{true, WsOpcode::kText, "hi"}, false);
  rsv[0] = static_cast<char>(static_cast<unsigned char>(rsv[0]) | 0x40U);
  APPARCH_CHECK(!bad(rsv).ok());

  // Unknown opcode 0x3.
  std::string unknown = apparch::platform::ws_encode_frame(
      WsFrame{true, static_cast<WsOpcode>(0x3U), "hi"}, false);
  APPARCH_CHECK(!bad(unknown).ok());

  // Un-FINed control frame.
  std::string unfinned_ping = apparch::platform::ws_encode_frame(
      WsFrame{false, WsOpcode::kPing, "1"}, false);
  APPARCH_CHECK(!bad(unfinned_ping).ok());

  // Control frame with a 126-byte payload.
  std::string big_ping = apparch::platform::ws_encode_frame(
      WsFrame{true, WsOpcode::kPing, std::string(126U, 'p')}, false);
  APPARCH_CHECK(!bad(big_ping).ok());

  // Non-minimal length encoding: 126 marker with a small payload.
  std::string nonminimal = std::string{static_cast<char>(0x81), '\xFE'};
  nonminimal += std::string{static_cast<char>(0x00), '\x05'};
  nonminimal += "hello";
  APPARCH_CHECK(!bad(nonminimal).ok());

  // Payload above the caller's cap.
  const std::string oversized_wire = apparch::platform::ws_encode_frame(
      WsFrame{true, WsOpcode::kBinary, std::string(40U, 'x')}, true);
  auto capped = apparch::platform::ws_decode_frame(oversized_wire, decoded, 16U);
  APPARCH_CHECK(!capped.ok());
}

APPARCH_TEST_CASE("websocket decodes the RFC 6455 masked example") {
  // Section 5.7: a masked client "Hello" with mask key 0x37fa213d.
  const std::string wire = std::string{static_cast<char>(0x81),
                                       static_cast<char>(0x85),
                                       static_cast<char>(0x37),
                                       static_cast<char>(0xfa),
                                       static_cast<char>(0x21),
                                       static_cast<char>(0x3d),
                                       static_cast<char>(0x7f),
                                       static_cast<char>(0x9f),
                                       static_cast<char>(0x4d),
                                       static_cast<char>(0x51),
                                       static_cast<char>(0x58)};
  WsFrame decoded;
  auto parsed = apparch::platform::ws_decode_frame(wire, decoded);
  APPARCH_CHECK(parsed.ok());
  if (!parsed.ok()) return;
  APPARCH_CHECK_EQ(parsed.value(), wire.size());
  APPARCH_CHECK(decoded.fin);
  APPARCH_CHECK_EQ(decoded.opcode, WsOpcode::kText);
  APPARCH_CHECK_EQ(decoded.payload, std::string("Hello"));
}

APPARCH_TEST_CASE("websocket handshake helpers") {
  const std::string key = "dGhlIHNhbXBsZSBub25jZQ==";

  const std::string request = apparch::platform::websocket_client_request(
      "example.com:8080", "/chat", key, {"X-Demo: 1"});
  APPARCH_CHECK(request.rfind("GET /chat HTTP/1.1\r\n", 0U) == 0U);
  APPARCH_CHECK(request.find("Host: example.com:8080\r\n") !=
                std::string::npos);
  APPARCH_CHECK(request.find("Upgrade: websocket\r\n") != std::string::npos);
  APPARCH_CHECK(request.find("Connection: Upgrade\r\n") != std::string::npos);
  APPARCH_CHECK(request.find("Sec-WebSocket-Key: " + key) !=
                std::string::npos);
  APPARCH_CHECK(request.find("Sec-WebSocket-Version: 13\r\n") !=
                std::string::npos);
  APPARCH_CHECK(request.find("X-Demo: 1\r\n") != std::string::npos);

  // Empty path becomes "/".
  const std::string root = apparch::platform::websocket_client_request(
      "example.com", "", key);
  APPARCH_CHECK(root.rfind("GET / HTTP/1.1\r\n", 0U) == 0U);

  const std::string accept = apparch::platform::websocket_accept_key(key);
  const std::string response = apparch::platform::websocket_server_response(key);
  APPARCH_CHECK(response.rfind("HTTP/1.1 101 Switching Protocols\r\n", 0U) ==
                0U);
  APPARCH_CHECK(response.find("Sec-WebSocket-Accept: " + accept) !=
                std::string::npos);

  // Client-side validation accepts the correct 101 and rejects deviations.
  std::vector<std::pair<std::string, std::string>> headers = {
      {"Upgrade", "WebSocket"}, {"Connection", "keep-alive, Upgrade"},
      {"sec-websocket-ACCEPT", accept}};
  APPARCH_CHECK(
      apparch::platform::websocket_client_validate_response(101, headers, key)
          .ok());
  APPARCH_CHECK(!apparch::platform::websocket_client_validate_response(
                     200, headers, key)
                     .ok());
  APPARCH_CHECK(!apparch::platform::websocket_client_validate_response(
                     101, {{"Upgrade", "websocket"}, {"Connection", "Upgrade"}}, key)
                     .ok());  // missing/incorrect accept
  APPARCH_CHECK(!apparch::platform::websocket_client_validate_response(
                     101, {{"Connection", "Upgrade"},
                           {"Sec-WebSocket-Accept", accept}},
                     key)
                     .ok());  // missing Upgrade

  // Server-side key extraction is case-insensitive and rejects absence.
  auto extracted = apparch::platform::websocket_server_key(
      {{"SEC-WEBSOCKET-KEY", key}});
  APPARCH_CHECK(extracted.ok());
  if (extracted.ok()) APPARCH_CHECK_EQ(extracted.value(), key);
  APPARCH_CHECK(!apparch::platform::websocket_server_key({{"Host", "x"}}).ok());
}

APPARCH_TEST_CASE("websocket connection performs handshake and echo") {
  namespace pf = apparch::platform;
  const auto bound = pf::TcpListener::bind({"127.0.0.1", 0});
  APPARCH_CHECK(bound.ok());
  if (!bound.ok()) return;
  pf::TcpListener& listener = *bound.value();

  pf::AcceptResult accepted;
  std::thread acceptor([&listener, &accepted] { accepted = listener.accept(3000); });
  auto raw_client = pf::tcp_connect({"127.0.0.1", listener.port()}, 3000);
  APPARCH_CHECK(raw_client.ok());
  acceptor.join();
  if (accepted.status != pf::AcceptStatus::kAccepted || !raw_client.ok()) {
    listener.close();
    return;
  }

  // Real RFC 6455 opening handshake over the raw sockets.
  const std::string key = "Zm9vYmFyIG5vbmNlIQ==";
  const std::string request =
      pf::websocket_client_request("127.0.0.1:" + std::to_string(listener.port()),
                                   "/echo", key);
  auto sent = raw_client.value()->send(request.data(), request.size());
  APPARCH_CHECK(sent.ok());

  // Server side: read the request head, extract the key, answer 101.
  const std::string request_head = read_http_head(*accepted.connection);
  const std::size_t request_head_end = request_head.find("\r\n\r\n");
  const std::size_t request_eol = request_head.find("\r\n");
  if (request_eol == std::string::npos ||
      request_head_end == std::string::npos) {
    listener.close();
    return;
  }
  std::vector<std::pair<std::string, std::string>> request_headers;
  parse_header_lines(request_head, request_eol + 2U, request_head_end,
                     request_headers);
  auto server_key = pf::websocket_server_key(request_headers);
  APPARCH_CHECK(server_key.ok());
  if (!server_key.ok()) {
    listener.close();
    return;
  }
  const std::string response = pf::websocket_server_response(server_key.value());
  auto response_sent = accepted.connection->send(response.data(), response.size());
  APPARCH_CHECK(response_sent.ok());

  // Client side: read and validate the 101.
  const std::string head = read_http_head(*raw_client.value());
  int status = 0;
  std::vector<std::pair<std::string, std::string>> headers;
  APPARCH_CHECK(parse_response_head(head, status, headers));
  if (!parse_response_head(head, status, headers)) {
    listener.close();
    return;
  }
  auto validated =
      pf::websocket_client_validate_response(status, headers, key);
  APPARCH_CHECK(validated.ok());
  if (!validated.ok()) {
    listener.close();
    return;
  }

  auto client_ws =
      WebSocketConnection::adopt(std::move(raw_client).take(), true);
  APPARCH_CHECK(client_ws.ok());
  if (!client_ws.ok()) {
    listener.close();
    return;
  }
  auto server_ws =
      WebSocketConnection::adopt(std::move(accepted.connection), false);
  APPARCH_CHECK(server_ws.ok());
  if (!server_ws.ok()) {
    listener.close();
    return;
  }

  // Text echo.
  APPARCH_CHECK(client_ws.value().send_text("hello websocket"));
  auto message = server_ws.value().read(3000);
  APPARCH_CHECK(message.ok() && message.value().has_value());
  if (!message.ok() || !message.value().has_value()) {
    listener.close();
    return;
  }
  APPARCH_CHECK_EQ(message.value().value().opcode, WsOpcode::kText);
  APPARCH_CHECK_EQ(message.value().value().payload,
                   std::string("hello websocket"));

  // Ping is answered with an automatic pong carrying the same payload. The
  // connection is caller-driven: the server's read() pumps the ping, replies
  // with the pong and then waits for a data message that never comes, so it
  // reports the timeout while the pong is already on the wire.
  APPARCH_CHECK(client_ws.value().send_ping("keep-alive"));
  auto pump_result = server_ws.value().read(500);
  APPARCH_CHECK(!pump_result.ok());  // expected: no data message arrived
  auto pong = client_ws.value().read(3000);
  APPARCH_CHECK(pong.ok() && pong.value().has_value());
  if (pong.ok() && pong.value().has_value()) {
    APPARCH_CHECK_EQ(pong.value().value().opcode, WsOpcode::kPong);
    APPARCH_CHECK_EQ(pong.value().value().payload, std::string("keep-alive"));
  }

  // Fragmented binary message reassembles on the server.
  const std::string big(100000U, 'f');
  APPARCH_CHECK(client_ws.value().send_fragment(WsOpcode::kBinary,
                                                big.substr(0U, 60000U), false)
                    .ok());
  APPARCH_CHECK(client_ws.value()
                    .send_fragment(WsOpcode::kContinuation, big.substr(60000U),
                                   true)
                    .ok());
  auto assembled = server_ws.value().read(3000);
  APPARCH_CHECK(assembled.ok() && assembled.value().has_value());
  if (assembled.ok() && assembled.value().has_value()) {
    APPARCH_CHECK_EQ(assembled.value().value().payload, big);
  }

  // Closing handshake: client initiates, server observes the close, replies,
  // and the client's read then ends the connection.
  APPARCH_CHECK(client_ws.value().close(1000, "done"));
  auto server_close = server_ws.value().read(3000);
  APPARCH_CHECK(server_close.ok() && !server_close.value().has_value());
  APPARCH_CHECK(server_ws.value().closed());
  APPARCH_CHECK_EQ(server_ws.value().close_code(), 1000);
  APPARCH_CHECK_EQ(server_ws.value().close_reason(), std::string("done"));
  auto client_close = client_ws.value().read(3000);
  APPARCH_CHECK(client_close.ok() && !client_close.value().has_value());
  APPARCH_CHECK(client_ws.value().closed());

  listener.close();
}

APPARCH_TEST_CASE("websocket connection fails a protocol-violating peer") {
  namespace pf = apparch::platform;
  const auto bound = pf::TcpListener::bind({"127.0.0.1", 0});
  APPARCH_CHECK(bound.ok());
  if (!bound.ok()) return;
  pf::TcpListener& listener = *bound.value();

  pf::AcceptResult accepted;
  std::thread acceptor([&listener, &accepted] { accepted = listener.accept(3000); });
  auto raw_client = pf::tcp_connect({"127.0.0.1", listener.port()}, 3000);
  APPARCH_CHECK(raw_client.ok());
  acceptor.join();
  if (accepted.status != pf::AcceptStatus::kAccepted || !raw_client.ok()) {
    listener.close();
    return;
  }
  auto server_ws =
      WebSocketConnection::adopt(std::move(accepted.connection), false);
  APPARCH_CHECK(server_ws.ok());
  if (!server_ws.ok()) {
    listener.close();
    return;
  }

  // A continuation frame without a started message is a protocol error.
  const std::string bogus = pf::ws_encode_frame(
      WsFrame{true, WsOpcode::kContinuation, "orphan"}, false);
  auto sent = raw_client.value()->send(bogus.data(), bogus.size());
  APPARCH_CHECK(sent.ok());
  auto read = server_ws.value().read(3000);
  APPARCH_CHECK(!read.ok());
  APPARCH_CHECK(server_ws.value().closed());
  APPARCH_CHECK_EQ(server_ws.value().close_code(),
                   apparch::platform::kWsProtocolError);
  raw_client.value()->close();
  listener.close();
}

// A minimal RFC 6455 echo server used to exercise the full
// HttpSession::open_websocket path against a real peer.
class EchoServer {
 public:
  bool start() {
    auto bound = apparch::platform::TcpListener::bind({"127.0.0.1", 0});
    if (!bound.ok()) return false;
    listener_ = std::move(bound).take();
    thread_ = std::thread([this] { run(); });
    return true;
  }
  std::uint16_t port() const { return listener_->port(); }
  void stop() {
    listener_->close();
    thread_.join();
  }

 private:
  void run() {
    auto accepted = listener_->accept(3000);
    if (accepted.status != apparch::platform::AcceptStatus::kAccepted) return;
    // Read the handshake head, answer 101.
    std::string head;
    char buffer[1024];
    while (head.find("\r\n\r\n") == std::string::npos) {
      const auto received = accepted.connection->receive(buffer, sizeof(buffer), 3000);
      if (received.status != apparch::platform::IoStatus::kOk ||
          received.bytes == 0U) {
        return;
      }
      head.append(buffer, received.bytes);
    }
    std::vector<std::pair<std::string, std::string>> headers;
    const std::size_t head_end = head.find("\r\n\r\n");
    const std::size_t first_eol = head.find("\r\n");
    parse_header_lines(head, first_eol + 2U, head_end, headers);
    auto key = apparch::platform::websocket_server_key(headers);
    if (!key.ok()) return;
    auto negotiated =
        apparch::platform::websocket_negotiate_permessage_deflate(headers);
    if (!negotiated.ok()) return;
    std::string response =
        apparch::platform::websocket_server_response(key.value());
    if (negotiated.value().first.enabled) {
      response.resize(response.size() - 2U);
      response += "Sec-WebSocket-Extensions: " + negotiated.value().second +
                  "\r\n\r\n";
    }
    accepted.connection->send(response.data(), response.size());

    // Echo text/binary messages back; stop after one close.
    auto server = WebSocketConnection::adopt(
        std::move(accepted.connection), false, 8U * 1024U * 1024U,
        negotiated.value().first);
    if (!server.ok()) return;
    for (;;) {
      auto message = server.value().read(2000);
      if (!message.ok() || !message.value().has_value()) return;
      const WsMessage& received_message = message.value().value();
      if (received_message.opcode == WsOpcode::kText) {
        server.value().send_text(received_message.payload);
      } else if (received_message.opcode == WsOpcode::kBinary) {
        server.value().send_binary(received_message.payload);
      } else {
        return;  // pong or unexpected control traffic
      }
    }
  }

  std::unique_ptr<apparch::platform::TcpListener> listener_;
  std::thread thread_;
};

APPARCH_TEST_CASE("http session opens a websocket through the full stack") {
  namespace pf = apparch::platform;
  EchoServer server;
  const bool server_started = server.start();
  APPARCH_CHECK(server_started);
  if (!server_started) return;

  const std::string key = "c2Vzc2lvbiBvcGVuIHRlc3Qh";
  pf::HttpRequest request;
  request.url = "ws://127.0.0.1:" + std::to_string(server.port()) + "/echo";
  request.headers.push_back({"X-Demo", "1"});
  pf::HttpSession session;
  auto opened = session.open_websocket(request, key);
  APPARCH_CHECK(opened.ok());
  if (!opened.ok()) {
    server.stop();
    return;
  }
  WebSocketConnection ws = std::move(opened).take();

  // The extra header reached the server with the handshake (the server
  // answered the handshake, so it parsed). Text echoes back through the
  // upgraded connection.
  APPARCH_CHECK(ws.send_text("session echo"));
  auto message = ws.read(3000);
  APPARCH_CHECK(message.ok() && message.value().has_value());
  if (message.ok() && message.value().has_value()) {
    APPARCH_CHECK_EQ(message.value().value().opcode, WsOpcode::kText);
    APPARCH_CHECK_EQ(message.value().value().payload,
                     std::string("session echo"));
  }
  // Binary echo too.
  APPARCH_CHECK(ws.send_binary("\x01\x02\x03"));
  auto binary = ws.read(3000);
  APPARCH_CHECK(binary.ok() && binary.value().has_value());
  if (binary.ok() && binary.value().has_value()) {
    APPARCH_CHECK_EQ(binary.value().value().opcode, WsOpcode::kBinary);
    APPARCH_CHECK_EQ(binary.value().value().payload,
                     std::string("\x01\x02\x03"));
  }
  APPARCH_CHECK(ws.close(1000, "bye"));
  server.stop();
}

APPARCH_TEST_CASE("http session rejects a non-101 websocket handshake") {
  namespace pf = apparch::platform;
  apparch::test_support::ScriptedHttpServer server;
  // The scripted server answers the upgrade request with a plain 404.
  const bool started = server.start({"HTTP/1.1 404 Not Found\r\n"
                                     "Content-Length: 0\r\n"
                                     "Connection: close\r\n\r\n"});
  APPARCH_CHECK(started);
  if (!started) return;
  pf::HttpRequest request;
  request.url = "http://127.0.0.1:" + std::to_string(server.port()) + "/ws";
  pf::HttpSession session;
  auto opened = session.open_websocket(request);
  APPARCH_CHECK(!opened.ok());
  server.stop();
}

APPARCH_TEST_CASE("permessage-deflate extension negotiation") {
  namespace pf = apparch::platform;
  const auto offer = pf::websocket_permessage_deflate_offer();
  const bool backend =
      apparch::foundation::format_available(
          apparch::foundation::CompressionFormat::kDeflate);
  APPARCH_CHECK_EQ(offer.empty(), !backend);
  APPARCH_CHECK_EQ(pf::websocket_permessage_deflate_offer(7), std::string{});
  APPARCH_CHECK_EQ(pf::websocket_permessage_deflate_offer(16), std::string{});
  if (!backend) return;

  APPARCH_CHECK_EQ(pf::websocket_permessage_deflate_offer(10, true),
                   std::string("permessage-deflate; client_max_window_bits=10; "
                               "client_no_context_takeover"));
  // Client offers window 12 + no_context_takeover; server limits its compressor
  // window to 10 and also disables its own context takeover.
  const std::string client_offer =
      pf::websocket_permessage_deflate_offer(12, true);
  auto negotiated = pf::websocket_negotiate_permessage_deflate(
      {{"Sec-WebSocket-Extensions", client_offer}}, 10, true);
  APPARCH_CHECK(negotiated.ok());
  if (!negotiated.ok()) return;
  APPARCH_CHECK(negotiated.value().first.enabled);
  APPARCH_CHECK_EQ(negotiated.value().first.client_max_window_bits, 12);
  APPARCH_CHECK_EQ(negotiated.value().first.server_max_window_bits, 10);
  APPARCH_CHECK(negotiated.value().first.client_no_context_takeover);
  APPARCH_CHECK(negotiated.value().first.server_no_context_takeover);
  APPARCH_CHECK(negotiated.value().second.find("client_max_window_bits=12") !=
                std::string::npos);
  APPARCH_CHECK(negotiated.value().second.find("server_max_window_bits=10") !=
                std::string::npos);

  auto accepted = pf::websocket_accept_permessage_deflate(
      {{"Sec-WebSocket-Extensions", negotiated.value().second}}, 12, true);
  APPARCH_CHECK(accepted.ok());
  if (accepted.ok()) {
    APPARCH_CHECK(accepted.value().enabled);
    APPARCH_CHECK_EQ(accepted.value().server_max_window_bits, 10);
    APPARCH_CHECK_EQ(accepted.value().client_max_window_bits, 12);
    APPARCH_CHECK(accepted.value().client_no_context_takeover);
    APPARCH_CHECK(accepted.value().server_no_context_takeover);
  }

  // No offer from the client means the server declines cleanly.
  auto declined = pf::websocket_negotiate_permessage_deflate({}, 15, false);
  APPARCH_CHECK(declined.ok() && !declined.value().first.enabled &&
                declined.value().second.empty());
  // Unknown client parameter is declined rather than failing the handshake.
  auto unknown = pf::websocket_negotiate_permessage_deflate(
      {{"Sec-WebSocket-Extensions", "permessage-deflate; bogus=1"}}, 15, false);
  APPARCH_CHECK(unknown.ok() && !unknown.value().first.enabled);
  // Unsolicited client_no_context_takeover in a server response is a
  // handshake failure on the client (RFC 7692 section 7.1.2.2).
  auto unsolicited = pf::websocket_accept_permessage_deflate(
      {{"Sec-WebSocket-Extensions", "permessage-deflate; "
                                    "client_no_context_takeover"}},
      15, false);
  APPARCH_CHECK(!unsolicited.ok());
  auto bad_bits = pf::websocket_accept_permessage_deflate(
      {{"Sec-WebSocket-Extensions",
        "permessage-deflate; client_max_window_bits=16"}},
      15, false);
  APPARCH_CHECK(!bad_bits.ok());
  auto too_big_bits = pf::websocket_accept_permessage_deflate(
      {{"Sec-WebSocket-Extensions",
        "permessage-deflate; server_max_window_bits=7"}},
      15, false);
  APPARCH_CHECK(!too_big_bits.ok());
}

APPARCH_TEST_CASE("deflate stream preserves context and enforces output cap") {
  if (!apparch::foundation::format_available(
          apparch::foundation::CompressionFormat::kDeflate)) {
    return;
  }
  auto created = apparch::foundation::DeflateStream::create(12);
  APPARCH_CHECK(created.ok());
  if (!created.ok()) return;
  auto& stream = *created.value();
  APPARCH_CHECK_EQ(stream.window_bits(), 12);

  const std::string repeated(400U, 'a');
  for (int i = 0; i < 3; ++i) {
    const std::string message = repeated + std::to_string(i);
    auto compressed = stream.compress(message);
    APPARCH_CHECK(compressed.ok());
    if (!compressed.ok()) return;
    APPARCH_CHECK(!compressed.value().empty());
    auto decoded = stream.decompress(compressed.value());
    APPARCH_CHECK(decoded.ok());
    if (decoded.ok()) APPARCH_CHECK_EQ(decoded.value(), message);
  }
  // RFC 7692 section 7.2.1: an empty compressed message has an empty payload
  // (Z_SYNC_FLUSH yields no pending bits; the peer restores 00 00 ff ff).
  auto empty = stream.compress("");
  APPARCH_CHECK(empty.ok() && empty.value().empty());
  auto empty_decoded = stream.decompress(empty.value());
  APPARCH_CHECK(empty_decoded.ok() && empty_decoded.value().empty());

  stream.reset_context();
  auto after_reset = stream.compress("reset works");
  APPARCH_CHECK(after_reset.ok());
  auto after_reset_decoded = stream.decompress(after_reset.value());
  APPARCH_CHECK(after_reset_decoded.ok());
  if (after_reset_decoded.ok()) {
    APPARCH_CHECK_EQ(after_reset_decoded.value(), std::string("reset works"));
  }
  // Decompression cap protects against zip bombs.
  APPARCH_CHECK(!stream.decompress(after_reset.value(), 2U).ok());
  APPARCH_CHECK(!apparch::foundation::DeflateStream::create(7).ok());
}

APPARCH_TEST_CASE("websocket connection exchanges permessage-deflate messages") {
  namespace pf = apparch::platform;
  if (!apparch::foundation::format_available(
          apparch::foundation::CompressionFormat::kDeflate)) {
    return;
  }
  const auto bound = pf::TcpListener::bind({"127.0.0.1", 0});
  APPARCH_CHECK(bound.ok());
  if (!bound.ok()) return;
  pf::TcpListener& listener = *bound.value();

  const std::string offer = pf::websocket_permessage_deflate_offer();
  std::string response_head;
  std::thread server_thread([&] {
    auto accepted = listener.accept(3000);
    if (accepted.status != pf::AcceptStatus::kAccepted) return;
    std::string request_head;
    char buffer[1024];
    while (request_head.find("\r\n\r\n") == std::string::npos) {
      auto received =
          accepted.connection->receive(buffer, sizeof(buffer), 3000);
      if (received.status != pf::IoStatus::kOk || received.bytes == 0U) return;
      request_head.append(buffer, received.bytes);
    }
    const std::size_t head_end = request_head.find("\r\n\r\n");
    const std::size_t first_eol = request_head.find("\r\n");
    std::vector<std::pair<std::string, std::string>> headers;
    parse_header_lines(request_head, first_eol + 2U, head_end, headers);
    auto key = pf::websocket_server_key(headers);
    if (!key.ok()) return;
    auto negotiated = pf::websocket_negotiate_permessage_deflate(headers);
    if (!negotiated.ok() || !negotiated.value().first.enabled) return;
    response_head = pf::websocket_server_response(key.value());
    response_head.resize(response_head.size() - 2U);  // before final CRLF
    response_head += "Sec-WebSocket-Extensions: " + negotiated.value().second +
                     "\r\n\r\n";
    accepted.connection->send(response_head.data(), response_head.size());

    auto server = WebSocketConnection::adopt(
        std::move(accepted.connection), false, 8U * 1024U * 1024U,
        negotiated.value().first);
    if (!server.ok()) return;
    for (;;) {
      auto message = server.value().read(3000);
      if (!message.ok() || !message.value().has_value()) return;
      const WsMessage& received_message = message.value().value();
      if (received_message.opcode != WsOpcode::kText &&
          received_message.opcode != WsOpcode::kBinary) {
        return;
      }
      auto sent = received_message.opcode == WsOpcode::kText
                      ? server.value().send_text(received_message.payload)
                      : server.value().send_binary(received_message.payload);
      if (!sent.ok()) return;
    }
  });

  auto raw_client = pf::tcp_connect({"127.0.0.1", listener.port()}, 3000);
  APPARCH_CHECK(raw_client.ok());
  if (!raw_client.ok()) {
    listener.close();
    server_thread.join();
    return;
  }
  const std::string key = "cGVybWVzc2FnZS1kZWZsYXRlIQ==";
  const std::string request = pf::websocket_client_request(
      "127.0.0.1:" + std::to_string(listener.port()), "/pmd", key,
      {"Sec-WebSocket-Extensions: " + offer});
  auto sent = raw_client.value()->send(request.data(), request.size());
  APPARCH_CHECK(sent.ok());
  const std::string response = read_http_head(*raw_client.value());
  int status = 0;
  std::vector<std::pair<std::string, std::string>> headers;
  APPARCH_CHECK(parse_response_head(response, status, headers));
  APPARCH_CHECK_EQ(status, 101);
  auto deflate = pf::websocket_accept_permessage_deflate(headers);
  APPARCH_CHECK(deflate.ok() && deflate.value().enabled);
  if (!deflate.ok() || !deflate.value().enabled) {
    listener.close();
    server_thread.join();
    return;
  }
  auto client = WebSocketConnection::adopt(std::move(raw_client.value()), true,
                                           8U * 1024U * 1024U,
                                           std::move(deflate).take());
  APPARCH_CHECK(client.ok());
  if (!client.ok()) {
    listener.close();
    server_thread.join();
    return;
  }

  // Context takeover: repeated blocks compress to very few bytes across
  // messages, and every message still echoes byte-for-byte.
  const std::string block(1024U, 'z');
  for (int i = 0; i < 4; ++i) {
    const std::string message = block + std::to_string(i) + ":payload";
    APPARCH_CHECK(client.value().send_text(message));
    auto echoed = client.value().read(3000);
    APPARCH_CHECK(echoed.ok() && echoed.value().has_value());
    if (echoed.ok() && echoed.value().has_value()) {
      APPARCH_CHECK_EQ(echoed.value().value().opcode, WsOpcode::kText);
      APPARCH_CHECK_EQ(echoed.value().value().payload, message);
    }
  }
  APPARCH_CHECK(client.value().send_binary(std::string("\x00\xff\x01", 3U)));
  auto binary = client.value().read(3000);
  APPARCH_CHECK(binary.ok() && binary.value().has_value());
  if (binary.ok() && binary.value().has_value()) {
    APPARCH_CHECK_EQ(binary.value().value().opcode, WsOpcode::kBinary);
    APPARCH_CHECK_EQ(binary.value().value().payload,
                     std::string("\x00\xff\x01", 3U));
  }
  APPARCH_CHECK(client.value().close(1000, "done"));
  listener.close();
  server_thread.join();
}

APPARCH_TEST_CASE("http session negotiates permessage-deflate") {
  namespace pf = apparch::platform;
  if (!apparch::foundation::format_available(
          apparch::foundation::CompressionFormat::kDeflate)) {
    return;
  }
  EchoServer server;
  const bool server_started = server.start();
  APPARCH_CHECK(server_started);
  if (!server_started) return;
  const std::string key = "c2Vzc2lvbiBkZWZsYXRlIHRlc3Qh";
  pf::HttpRequest request;
  request.url = "ws://127.0.0.1:" + std::to_string(server.port()) + "/echo";
  request.websocket_permessage_deflate = true;
  pf::HttpSession session;
  auto opened = session.open_websocket(request, key);
  APPARCH_CHECK(opened.ok());
  if (!opened.ok()) {
    server.stop();
    return;
  }
  WebSocketConnection ws = std::move(opened).take();
  const std::string payload(2048U, 'q');
  APPARCH_CHECK(ws.send_text(payload));
  auto echoed = ws.read(3000);
  APPARCH_CHECK(echoed.ok() && echoed.value().has_value());
  if (echoed.ok() && echoed.value().has_value()) {
    APPARCH_CHECK_EQ(echoed.value().value().payload, payload);
  }
  APPARCH_CHECK(ws.close(1000, "bye"));
  server.stop();
}
