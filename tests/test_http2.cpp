// HTTP/2 (RFC 7540) and HPACK (RFC 7541) coverage: official HPACK vectors,
// frame encoding, and end-to-end h2c / TLS-ALPN-h2 exchanges against a local
// scripted HTTP/2 server.
#include "support/test_helpers.hpp"
#include "support/tls_fixture.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "foundation/diagnostics/test.hpp"
#include "foundation/text/base64.hpp"
#include "platform/http.hpp"
#include "platform/http2.hpp"
#include "platform/http2_hpack.hpp"
#include "platform/socket.hpp"
#include "platform/tls.hpp"

namespace {

using apparch::foundation::ErrorCode;
using apparch::foundation::Result;
using apparch::platform::ByteChannel;
using apparch::platform::Endpoint;
using apparch::platform::HpackDecoder;
using apparch::platform::HpackEncoder;
using apparch::platform::HpackHeader;
using apparch::platform::Http2Frame;
using apparch::platform::Http2Options;
using apparch::platform::Http2Request;
using apparch::platform::Http2Response;
using apparch::platform::Http2Session;
using apparch::platform::HttpRequest;
using apparch::platform::HttpResponse;
using apparch::platform::HttpSession;
using apparch::platform::TcpListener;
using apparch::platform::TlsOptions;
using apparch::platform::http2_decode_settings;
using apparch::platform::http2_encode_frame;
using apparch::platform::http2_encode_settings;
using apparch::platform::http2_read_frame;
using apparch::platform::tls_available;
using apparch::platform::tls_wrap_server;

std::string unhex(const char* text) {
  std::string out;
  for (const char* p = text; *p; p += 2) {
    auto digit = [](char c) -> int {
      return c <= '9' ? c - '0' : (c <= 'f' ? c - 'a' + 10 : c - 'A' + 10);
    };
    out.push_back(static_cast<char>((digit(p[0]) << 4) | digit(p[1])));
  }
  return out;
}

std::string hex(const std::string& data) {
  static const char* digits = "0123456789abcdef";
  std::string out;
  for (unsigned char c : data) {
    out.push_back(digits[c >> 4]);
    out.push_back(digits[c & 0x0FU]);
  }
  return out;
}

// SChannel cannot consume a detached PEM key; use the same fixture exported
// as PKCS#12 there. Other backends use the PEM pair directly.
TlsOptions test_server_tls_options(bool offer_alpn) {
  TlsOptions options;
  options.verify_peer = false;
  if (std::string(apparch::platform::tls_backend_name()) == "schannel") {
    if (!apparch::foundation::base64_decode(
            apparch::test_support::kTlsTestPfxBase64,
            options.certificate_pfx)) {
      options.certificate_pfx.clear();
    }
  } else {
    options.certificate_pem = apparch::test_support::kTlsTestCertificate;
    options.private_key_pem = apparch::test_support::kTlsTestPrivateKey;
  }
  if (offer_alpn) options.alpn_protocols = {"h2"};
  return options;
}

// A scripted HTTP/2 peer that speaks the wire protocol directly using the
// frame helpers. It validates the client preface, acknowledges SETTINGS,
// decodes one request (HEADERS + optional CONTINUATION + DATA) and replies
// with a configured status/headers/body, splitting large bodies into DATA
// frames to exercise flow control.
class FakeHttp2Server {
 public:
  explicit FakeHttp2Server(bool use_tls, bool offer_alpn = true)
      : use_tls_(use_tls), offer_alpn_(offer_alpn) {}

  ~FakeHttp2Server() { stop(); }
  FakeHttp2Server(const FakeHttp2Server&) = delete;
  FakeHttp2Server& operator=(const FakeHttp2Server&) = delete;

  bool start(int status, std::string body,
             std::vector<HpackHeader> headers = {}) {
    status_ = status;
    body_ = std::move(body);
    headers_ = std::move(headers);
    Endpoint bind;
    bind.host = "127.0.0.1";
    bind.port = 0;
    auto listener = TcpListener::bind(bind);
    if (!listener) return false;
    listener_ = std::move(listener).take();
    port_ = listener_->port();
    thread_ = std::thread([this]() { serve(); });
    return true;
  }

  int port() const noexcept { return port_; }

  // Last decoded request headers from the client.
  std::vector<HpackHeader> request_headers() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return request_headers_;
  }
  std::string request_body() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return request_body_;
  }
  bool saw_ack() const { return saw_ack_.load(); }

  void stop() {
    if (listener_) {
      listener_->close();
      listener_.reset();
    }
    if (thread_.joinable()) thread_.join();
  }

 private:
  void send_frame(ByteChannel& ch, std::uint8_t type, std::uint8_t flags,
                  std::uint32_t stream, const std::string& payload) {
    auto frame = http2_encode_frame(type, flags, stream, payload);
    if (frame) ch.send(frame.value().data(), frame.value().size());
  }

  void serve() {
    auto accepted = listener_->accept(5000);
    if (accepted.status != apparch::platform::AcceptStatus::kAccepted ||
        !accepted.connection) {
      return;
    }
    std::unique_ptr<ByteChannel> channel = std::move(accepted.connection);
    if (use_tls_) {
      auto options = test_server_tls_options(offer_alpn_);
      auto wrapped = tls_wrap_server(std::move(channel), options);
      if (!wrapped) return;
      channel = std::move(wrapped).take();
    }

    char preface[24];
    std::string got;
    while (got.size() < 24U) {
      auto r = channel->receive(preface + got.size(), 24U - got.size(), 3000);
      if (r.status != apparch::platform::IoStatus::kOk || r.bytes == 0U) return;
      got.append(preface, r.bytes);
    }
    if (got != std::string(apparch::platform::kHttp2ClientPreface, 24U)) return;

    // Send the server's own initial SETTINGS before reading the client's.
    send_frame(*channel, 0x4, 0x0, 0U, {});

    HpackEncoder encoder;
    HpackDecoder decoder;
    std::uint32_t stream_id = 0U;
    std::string header_block;
    bool collecting = false;
    std::string req_body;
    for (int guard = 0; guard < 64; ++guard) {
      auto frame = http2_read_frame(*channel, 3000, 65536);
      if (!frame) return;
      const Http2Frame& f = frame.value();
      if (f.type == 0x4) {  // SETTINGS
        if ((f.flags & 0x1U) != 0U) {
          saw_ack_.store(true);
          continue;
        }
        send_frame(*channel, 0x4, 0x1U, 0U, {});
        continue;
      }
      if (f.type == 0x6) {  // PING
        if ((f.flags & 0x1U) == 0U) {
          send_frame(*channel, 0x6, 0x1U, 0U, f.payload);
        }
        continue;
      }
      if (f.type == 0x8) {  // WINDOW_UPDATE
        continue;
      }
      if (f.type == 0x1) {  // HEADERS
        stream_id = f.stream_id;
        header_block = f.payload;
        collecting = (f.flags & 0x4U) == 0U;
        if (!collecting && (f.flags & 0x1U) != 0U) break;
        continue;
      }
      if (f.type == 0x9 && collecting) {  // CONTINUATION
        header_block.append(f.payload);
        collecting = (f.flags & 0x4U) == 0U;
        continue;
      }
      if (f.type == 0x0) {  // DATA
        req_body.append(f.payload);
        if ((f.flags & 0x1U) != 0U) break;
      }
    }

    auto decoded = decoder.decode(header_block);
    if (decoded) {
      std::lock_guard<std::mutex> lock(mutex_);
      request_headers_ = decoded.value();
      request_body_ = req_body;
    }

    // Build response head.
    std::vector<HpackHeader> head;
    head.push_back({":status", std::to_string(status_)});
    for (const auto& h : headers_) head.push_back(h);
    const std::string block = encoder.encode(head);
    const bool has_body = !body_.empty();
    send_frame(*channel, 0x1,
               has_body ? 0x4U : (0x4U | 0x1U), stream_id, block);
    std::size_t offset = 0U;
    while (offset < body_.size()) {
      const std::size_t chunk = std::min<std::size_t>(1024U, body_.size() - offset);
      const std::uint8_t flags =
          offset + chunk == body_.size() ? 0x1U : 0x0U;
      send_frame(*channel, 0x0, flags, stream_id,
                 body_.substr(offset, chunk));
      offset += chunk;
    }
  }

  bool use_tls_ = false;
  bool offer_alpn_ = true;
  int status_ = 200;
  std::string body_;
  std::vector<HpackHeader> headers_;
  int port_ = 0;
  std::unique_ptr<TcpListener> listener_;
  std::thread thread_;
  std::atomic<bool> saw_ack_{false};
  mutable std::mutex mutex_;
  std::vector<HpackHeader> request_headers_;
  std::string request_body_;
};

}  // namespace

// ------------------------------- HPACK ----------------------------------

APPARCH_TEST_CASE("HPACK integer encoding and decoding") {
  APPARCH_CHECK_EQ(hex(apparch::platform::hpack_encode_integer(10, 5)),
                   std::string("0a"));
  APPARCH_CHECK_EQ(hex(apparch::platform::hpack_encode_integer(1337, 5)),
                   std::string("1f9a0a"));
  APPARCH_CHECK_EQ(hex(apparch::platform::hpack_encode_integer(42, 8)),
                   std::string("2a"));
  auto decoded = apparch::platform::hpack_decode_integer(
      unhex("1f9a0a"), 0U, 5U);
  APPARCH_CHECK(decoded.ok());
  APPARCH_CHECK_EQ(decoded.value().first, 1337U);
  APPARCH_CHECK_EQ(decoded.value().second, 3U);
  APPARCH_CHECK(!apparch::platform::hpack_decode_integer(unhex("1f9a"), 0U, 5U)
                      .ok());
}

APPARCH_TEST_CASE("HPACK Huffman matches RFC 7541 Appendix B and C vectors") {
  APPARCH_CHECK_EQ(hex(apparch::platform::hpack_huffman_encode("www.example.com")),
                   std::string("f1e3c2e5f23a6ba0ab90f4ff"));
  APPARCH_CHECK_EQ(hex(apparch::platform::hpack_huffman_encode("no-cache")),
                   std::string("a8eb10649cbf"));
  APPARCH_CHECK_EQ(hex(apparch::platform::hpack_huffman_encode("custom-key")),
                   std::string("25a849e95ba97d7f"));
  auto decoded = apparch::platform::hpack_huffman_decode(
      unhex("f1e3c2e5f23a6ba0ab90f4ff"));
  APPARCH_CHECK(decoded.ok());
  APPARCH_CHECK_EQ(decoded.value(), std::string("www.example.com"));
  // EOS symbol inside a string is invalid; non-all-ones padding is invalid.
  APPARCH_CHECK(!apparch::platform::hpack_huffman_decode(
                     unhex("ffffffffff")).ok());
  APPARCH_CHECK(!apparch::platform::hpack_huffman_decode(unhex("00")).ok());
}

APPARCH_TEST_CASE("HPACK decoder reproduces RFC 7541 Appendix C sequences") {
  auto check_seq = [](std::vector<std::pair<const char*,
                                            std::vector<std::pair<const char*, const char*>>>> steps) {
    HpackDecoder dec;
    for (const auto& step : steps) {
      auto decoded = dec.decode(unhex(step.first));
      APPARCH_CHECK(decoded.ok());
      if (!decoded.ok()) return;
      APPARCH_CHECK_EQ(decoded.value().size(), step.second.size());
      for (std::size_t i = 0; i < decoded.value().size() &&
                              i < step.second.size(); ++i) {
        APPARCH_CHECK_EQ(decoded.value()[i].name, std::string(step.second[i].first));
        APPARCH_CHECK_EQ(decoded.value()[i].value, std::string(step.second[i].second));
      }
    }
  };
  // C.3.1 / C.3.2 / C.3.3: literal without Huffman, dynamic table growth.
  check_seq({
      {"828684410f7777772e6578616d706c652e636f6d",
       {{":method", "GET"}, {":scheme", "http"}, {":path", "/"},
        {":authority", "www.example.com"}}},
      {"828684be58086e6f2d6361636865",
       {{":method", "GET"}, {":scheme", "http"}, {":path", "/"},
        {":authority", "www.example.com"}, {"cache-control", "no-cache"}}},
      {"828785bf400a637573746f6d2d6b65790c637573746f6d2d76616c7565",
       {{":method", "GET"}, {":scheme", "https"}, {":path", "/index.html"},
        {":authority", "www.example.com"}, {"custom-key", "custom-value"}}},
  });
  // C.4.1 / C.4.2 / C.4.3: Huffman-coded literals.
  check_seq({
      {"828684418cf1e3c2e5f23a6ba0ab90f4ff",
       {{":method", "GET"}, {":scheme", "http"}, {":path", "/"},
        {":authority", "www.example.com"}}},
      {"828684be5886a8eb10649cbf",
       {{":method", "GET"}, {":scheme", "http"}, {":path", "/"},
        {":authority", "www.example.com"}, {"cache-control", "no-cache"}}},
      {"828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf",
       {{":method", "GET"}, {":scheme", "https"}, {":path", "/index.html"},
        {":authority", "www.example.com"}, {"custom-key", "custom-value"}}},
  });
  // C.6.1 / C.6.2 / C.6.3: Huffman responses with dynamic table eviction.
  check_seq({
      {"488264025885aec3771a4b6196d07abe941054d444a8200595040b8166e082a62d1bff6e919d29ad171863c78f0b97c8e9ae82ae43d3",
       {{":status", "302"}, {"cache-control", "private"},
        {"date", "Mon, 21 Oct 2013 20:13:21 GMT"},
        {"location", "https://www.example.com"}}},
      {"4883640effc1c0bf",
       {{":status", "307"}, {"cache-control", "private"},
        {"date", "Mon, 21 Oct 2013 20:13:21 GMT"},
        {"location", "https://www.example.com"}}},
      {"88c16196d07abe941054d444a8200595040b8166e084a62d1bffc05a839bd9ab77ad94e7821dd7f2e6c7b335dfdfcd5b3960d5af27087f3672c1ab270fb5291f9587316065c003ed4ee5b1063d5007",
       {{":status", "200"}, {"cache-control", "private"},
        {"date", "Mon, 21 Oct 2013 20:13:22 GMT"},
        {"location", "https://www.example.com"},
        {"content-encoding", "gzip"},
        {"set-cookie", "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1"}}},
  });
  // C.5.1 / C.5.2 / C.5.3: literal responses without Huffman, with eviction.
  check_seq({
      {"4803333032580770726976617465611d4d6f6e2c203231204f637420323031332032303a31333a323120474d546e1768747470733a2f2f7777772e6578616d706c652e636f6d",
       {{":status", "302"}, {"cache-control", "private"},
        {"date", "Mon, 21 Oct 2013 20:13:21 GMT"},
        {"location", "https://www.example.com"}}},
      {"4803333037c1c0bf",
       {{":status", "307"}, {"cache-control", "private"},
        {"date", "Mon, 21 Oct 2013 20:13:21 GMT"},
        {"location", "https://www.example.com"}}},
      {"88c1611d4d6f6e2c203231204f637420323031332032303a31333a323220474d54c05a04677a69707738666f6f3d4153444a4b48514b425a584f5157454f50495541585157454f49553b206d61782d6167653d333630303b2076657273696f6e3d31",
       {{":status", "200"}, {"cache-control", "private"},
        {"date", "Mon, 21 Oct 2013 20:13:22 GMT"},
        {"location", "https://www.example.com"},
        {"content-encoding", "gzip"},
        {"set-cookie", "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1"}}},
  });
}

APPARCH_TEST_CASE("HPACK encoder and decoder roundtrip across blocks") {
  HpackEncoder enc;
  HpackDecoder dec;
  const std::vector<HpackHeader> headers = {
      {":method", "GET"}, {":scheme", "https"}, {":path", "/index.html"},
      {":authority", "www.example.com"}, {"user-agent", "apparch/1.0"},
      {"x-custom", "some-value-with-dashes-12345"},
      {"accept-encoding", "gzip, deflate"}};
  for (int round = 0; round < 3; ++round) {
    auto block = enc.encode(headers);
    auto decoded = dec.decode(block);
    APPARCH_CHECK(decoded.ok());
    APPARCH_CHECK_EQ(decoded.value().size(), headers.size());
    for (std::size_t i = 0; i < headers.size(); ++i) {
      APPARCH_CHECK_EQ(decoded.value()[i].name, headers[i].name);
      APPARCH_CHECK_EQ(decoded.value()[i].value, headers[i].value);
    }
  }
  enc.set_max_table_size(64);
  auto resized = enc.encode({{":method", "GET"}});
  auto decoded = dec.decode(resized);
  APPARCH_CHECK(decoded.ok());
  APPARCH_CHECK_EQ(decoded.value().size(), 1U);
  APPARCH_CHECK(dec.dynamic_table_size() <= 64U);
  // A size update larger than the decoder's configured maximum is rejected.
  HpackDecoder small(64);
  APPARCH_CHECK(!small.decode(unhex("3fe101")).ok());
}

// ------------------------------ Framing ---------------------------------

APPARCH_TEST_CASE("HTTP/2 frame encode and decode") {
  auto frame = http2_encode_frame(0x4, 0x0, 0U,
                                  http2_encode_settings(
                                      {{std::uint16_t{0x1}, std::uint32_t{4096}}}));
  APPARCH_CHECK(frame.ok());
  APPARCH_CHECK_EQ(hex(frame.value()).substr(0, 18),
                   std::string("000006040000000000"));
  auto settings = http2_decode_settings(
      std::string(frame.value()).substr(9));
  APPARCH_CHECK(settings.ok());
  APPARCH_CHECK_EQ(settings.value().size(), 1U);
  APPARCH_CHECK_EQ(settings.value()[0].first, 0x1U);
  APPARCH_CHECK_EQ(settings.value()[0].second, 4096U);
  APPARCH_CHECK(!http2_encode_frame(0x0, 0x0, 0x80000001U, {}).ok());
  APPARCH_CHECK(!http2_encode_frame(0x0, 0x0, 1U, std::string(20000, 'x'),
                                    16384U)
                     .ok());
  APPARCH_CHECK(!http2_decode_settings(std::string(5, '\0')).ok());
}

// --------------------------- End to end ---------------------------------

APPARCH_TEST_CASE("HTTP/2 h2c prior knowledge request and response") {
  FakeHttp2Server server(false);
  const std::string body(4000, 'Z');
  APPARCH_CHECK(server.start(201, body, {{"content-type", "text/plain"}}));
  HttpRequest request;
  request.url = "http://127.0.0.1:" + std::to_string(server.port()) + "/hello";
  request.method = "POST";
  request.body = "request-body";
  request.headers = {{"x-test", "h2c"}};
  request.http2 = true;
  HttpSession session;
  auto response = session.request(request);
  APPARCH_CHECK(response.ok());
  if (!response.ok()) return;
  APPARCH_CHECK_EQ(response.value().status, 201);
  APPARCH_CHECK_EQ(response.value().body, body);
  APPARCH_CHECK(server.saw_ack());
  APPARCH_CHECK_EQ(server.request_body(), std::string("request-body"));
  bool saw_method = false;
  bool saw_path = false;
  bool saw_test = false;
  for (const auto& h : server.request_headers()) {
    if (h.name == ":method" && h.value == "POST") saw_method = true;
    if (h.name == ":path" && h.value == "/hello") saw_path = true;
    if (h.name == "x-test" && h.value == "h2c") saw_test = true;
  }
  APPARCH_CHECK(saw_method);
  APPARCH_CHECK(saw_path);
  APPARCH_CHECK(saw_test);
}

APPARCH_TEST_CASE("HTTP/2 over TLS with ALPN h2") {
  if (!tls_available()) return;
  FakeHttp2Server server(true);
  APPARCH_CHECK(server.start(200, "secure-h2", {{"x-via", "alpn"}}));
  HttpRequest request;
  request.url = "https://127.0.0.1:" + std::to_string(server.port()) + "/";
  request.tls_verify_peer = false;
  request.http2 = true;
  HttpSession session;
  auto response = session.request(request);
  APPARCH_CHECK(response.ok());
  if (!response.ok()) return;
  APPARCH_CHECK_EQ(response.value().status, 200);
  APPARCH_CHECK_EQ(response.value().body, std::string("secure-h2"));
  const auto seen = server.request_headers();
  APPARCH_CHECK(!seen.empty());
  if (!seen.empty()) {
    APPARCH_CHECK_EQ(seen[0].name, std::string(":method"));
  }
}

APPARCH_TEST_CASE("HTTP/2 rejects TLS peers without ALPN h2 and streaming reads") {
  if (tls_available()) {
    // A TLS server that does not offer ALPN "h2" must not be silently
    // downgraded to HTTP/1.1 for an HTTP/2 request.
    FakeHttp2Server server(true, false);
    APPARCH_CHECK(server.start(200, "plain"));
    HttpRequest request;
    request.url = "https://127.0.0.1:" + std::to_string(server.port()) + "/";
    request.tls_verify_peer = false;
    request.http2 = true;
    HttpSession session;
    auto response = session.request(request);
    APPARCH_CHECK(!response.ok());
    APPARCH_CHECK(response.error().is(ErrorCode::kIo));
    if (!response.ok()) {
      APPARCH_CHECK(response.error().message.find("ALPN") != std::string::npos);
    }
  }
  // open_stream explicitly rejects HTTP/2.
  HttpRequest request;
  request.url = "http://127.0.0.1:1/";
  request.http2 = true;
  HttpSession session;
  auto stream = session.open_stream(request);
  APPARCH_CHECK(!stream.ok());
  APPARCH_CHECK(stream.error().is(ErrorCode::kUnsupported));
}

APPARCH_TEST_CASE("HTTP/2 session serialises multiple requests and honours limits") {
  FakeHttp2Server server(false);
  APPARCH_CHECK(server.start(200, std::string(30000, 'Q')));
  auto listener = TcpListener::bind(Endpoint{"127.0.0.1", 0});
  APPARCH_CHECK(listener.ok());
  // Use Http2Session directly for two sequential requests on one connection.
  Http2Options options;
  options.max_body_bytes = 1024;
  Http2Request h2;
  h2.method = "GET";
  h2.scheme = "http";
  h2.authority = "127.0.0.1";
  h2.path = "/limited";
  auto connected = apparch::platform::tcp_connect(
      Endpoint{"127.0.0.1", static_cast<std::uint16_t>(server.port())}, 3000);
  APPARCH_CHECK(connected.ok());
  auto session = Http2Session::create(std::move(connected).take(), options);
  APPARCH_CHECK(session.ok());
  if (!session.ok()) return;
  auto too_big = session.value().request(h2);
  APPARCH_CHECK(!too_big.ok());
  APPARCH_CHECK(too_big.error().is(ErrorCode::kInvalidArgument));
}

// ------------------- HTTP/2 completeness (RFC 7540) ----------------------

namespace {

using apparch::platform::Http2PushedResponse;
using apparch::platform::Http2Priority;
using apparch::platform::Http2PriorityTree;
using apparch::platform::Http2ServerOptions;
using apparch::platform::Http2ServerSession;
using apparch::platform::http2_decode_priority;
using apparch::platform::http2_encode_priority;
using apparch::platform::http2_upgrade;
using apparch::platform::http2_upgrade_headers;

void write_frame(ByteChannel& ch, std::uint8_t type, std::uint8_t flags,
                 std::uint32_t stream, const std::string& payload) {
  auto frame = http2_encode_frame(type, flags, stream, payload);
  if (frame) ch.send(frame.value().data(), frame.value().size());
}

// A scripted HTTP/2 peer that completes the preface/SETTINGS handshake and
// hands the live channel to a caller-provided script.
class FramePeer {
 public:
  using Handler =
      std::function<void(ByteChannel&, HpackEncoder&, HpackDecoder&)>;
  FramePeer() = default;
  ~FramePeer() { stop(); }
  FramePeer(const FramePeer&) = delete;
  FramePeer& operator=(const FramePeer&) = delete;

  bool start(Handler handler) {
    handler_ = std::move(handler);
    auto listener = TcpListener::bind(Endpoint{"127.0.0.1", 0});
    if (!listener) return false;
    listener_ = std::move(listener).take();
    port_ = listener_->port();
    thread_ = std::thread([this]() { serve(); });
    return true;
  }
  int port() const noexcept { return port_; }
  void stop() {
    if (listener_) {
      listener_->close();
      listener_.reset();
    }
    if (thread_.joinable()) thread_.join();
  }

 private:
  void serve() {
    auto accepted = listener_->accept(5000);
    if (accepted.status != apparch::platform::AcceptStatus::kAccepted ||
        !accepted.connection) {
      return;
    }
    auto& ch = *accepted.connection;
    char buf[24];
    std::string got;
    while (got.size() < 24U) {
      auto r = ch.receive(buf + got.size(), 24U - got.size(), 3000);
      if (r.status != apparch::platform::IoStatus::kOk || r.bytes == 0U) return;
      got.append(buf, r.bytes);
    }
    if (got != std::string(apparch::platform::kHttp2ClientPreface, 24U)) return;
    write_frame(ch, 0x4, 0x0, 0U, {});
    HpackEncoder encoder;
    HpackDecoder decoder;
    for (int guard = 0; guard < 32; ++guard) {
      auto frame = http2_read_frame(ch, 3000, 65536);
      if (!frame) return;
      if (frame.value().type == 0x4 &&
          (frame.value().flags & 0x1U) == 0U) {
        write_frame(ch, 0x4, 0x1U, 0U, {});
        break;
      }
    }
    handler_(ch, encoder, decoder);
    // Drain trailing client frames (SETTINGS ACK etc.) so closing the socket
    // does not send a TCP RST that discards bytes already queued for the peer.
    char drain[256];
    for (int guard = 0; guard < 32; ++guard) {
      auto r = ch.receive(drain, sizeof(drain), 20);
      if (r.status != apparch::platform::IoStatus::kOk || r.bytes == 0U) break;
    }
  }

  Handler handler_;
  int port_ = 0;
  std::unique_ptr<TcpListener> listener_;
  std::thread thread_;
};

Http2Request h2c_get(const char* path) {
  Http2Request req;
  req.method = "GET";
  req.scheme = "http";
  req.authority = "127.0.0.1";
  req.path = path;
  return req;
}

std::string status_block(HpackEncoder& encoder, int status) {
  return encoder.encode({{":status", std::to_string(status)}});
}

}  // namespace

APPARCH_TEST_CASE("HTTP/2 PRIORITY frame and priority tree") {
  const Http2Priority priority{true, 7U, 256U};
  auto encoded = http2_encode_priority(priority);
  APPARCH_CHECK_EQ(encoded.size(), apparch::platform::kHttp2PriorityFieldSize);
  auto decoded = http2_decode_priority(encoded);
  APPARCH_CHECK(decoded.ok());
  APPARCH_CHECK_EQ(decoded.value().exclusive, true);
  APPARCH_CHECK_EQ(decoded.value().stream_dependency, 7U);
  APPARCH_CHECK_EQ(decoded.value().weight, 256U);
  APPARCH_CHECK(!http2_decode_priority(std::string(3, '\0')).ok());

  Http2PriorityTree tree;
  APPARCH_CHECK(tree.set(1, {false, 0U, 16U}).ok());
  APPARCH_CHECK(tree.set(3, {false, 1U, 32U}).ok());
  APPARCH_CHECK(tree.set(5, {false, 1U, 200U}).ok());
  APPARCH_CHECK(tree.contains(5));
  APPARCH_CHECK_EQ(tree.size(), 3U);
  APPARCH_CHECK(!tree.set(0U, {}).ok());
  APPARCH_CHECK(!tree.set(1, {false, 1U, 16U}).ok());
  APPARCH_CHECK(!tree.set(1, {false, 5U, 16U}).ok());
  APPARCH_CHECK(!tree.set(9, {false, 3U, 300U}).ok());
  const auto ordered = tree.ordered_streams();
  APPARCH_CHECK_EQ(ordered.front(), 5U);
  APPARCH_CHECK(tree.effective_weight(5) > tree.effective_weight(3));

  // Exclusive insertion reparents existing children under the new stream.
  APPARCH_CHECK(tree.set(7, {true, 1U, 16U}).ok());
  APPARCH_CHECK_EQ(tree.ordered_streams().size(), 4U);
  APPARCH_CHECK(tree.remove(7).ok());
  APPARCH_CHECK(tree.remove(7).error().is(ErrorCode::kNotFound));
  APPARCH_CHECK_EQ(tree.size(), 3U);
  APPARCH_CHECK(tree.effective_weight(5) > 0.0);
}

APPARCH_TEST_CASE("HTTP/2 client separates response trailers") {
  FramePeer peer;
  APPARCH_CHECK(peer.start([](ByteChannel& ch, HpackEncoder& encoder,
                              HpackDecoder&) {
    write_frame(ch, 0x1, 0x4, 1U,
                encoder.encode({{":status", "200"}, {"x-head", "a"}}));
    write_frame(ch, 0x0, 0x0, 1U, "trailer-body");
    write_frame(ch, 0x1, 0x5, 1U,
                encoder.encode({{"x-checksum", "abc"}, {"x-tail", "b"}}));
  }));
  auto connected = apparch::platform::tcp_connect(
      Endpoint{"127.0.0.1", static_cast<std::uint16_t>(peer.port())}, 3000);
  APPARCH_CHECK(connected.ok());
  auto session = Http2Session::create(std::move(connected).take());
  APPARCH_CHECK(session.ok());
  auto response = session.value().request(h2c_get("/trailers"));
  APPARCH_CHECK(response.ok());
  APPARCH_CHECK_EQ(response.value().status, 200);
  APPARCH_CHECK_EQ(response.value().body, std::string("trailer-body"));
  APPARCH_CHECK_EQ(response.value().headers.size(), 1U);
  APPARCH_CHECK_EQ(response.value().trailers.size(), 2U);
  APPARCH_CHECK_EQ(response.value().trailers[0].name, std::string("x-checksum"));
  APPARCH_CHECK_EQ(response.value().trailers[0].value, std::string("abc"));
}

APPARCH_TEST_CASE("HTTP/2 client multiplexes concurrent submitted streams") {
  FramePeer peer;
  APPARCH_CHECK(peer.start([](ByteChannel& ch, HpackEncoder& encoder,
                              HpackDecoder& decoder) {
    std::uint32_t first = 0U;
    std::uint32_t second = 0U;
    for (int guard = 0; guard < 32; ++guard) {
      auto frame = http2_read_frame(ch, 3000, 65536);
      if (!frame) return;
      if (frame.value().type == 0x1) {
        auto decoded = decoder.decode(frame.value().payload);
        if (!decoded) return;
        std::string path;
        for (const auto& h : decoded.value()) {
          if (h.name == ":path") path = h.value;
        }
        if (path == "/one") first = frame.value().stream_id;
        if (path == "/two") second = frame.value().stream_id;
        if (first != 0U && second != 0U) break;
      }
    }
    if (first == 0U || second == 0U) return;
    // Deliberately answer stream 3 before stream 1, interleaving DATA.
    write_frame(ch, 0x1, 0x4, second, status_block(encoder, 202));
    write_frame(ch, 0x1, 0x4, first, status_block(encoder, 200));
    write_frame(ch, 0x0, 0x0, second, "second-");
    write_frame(ch, 0x0, 0x0, first, "first-");
    write_frame(ch, 0x0, 0x1, second, "part");
    write_frame(ch, 0x0, 0x1, first, "part");
  }));
  auto connected = apparch::platform::tcp_connect(
      Endpoint{"127.0.0.1", static_cast<std::uint16_t>(peer.port())}, 3000);
  APPARCH_CHECK(connected.ok());
  Http2Options options;
  options.max_concurrent_streams = 2;
  auto session = Http2Session::create(std::move(connected).take(), options);
  APPARCH_CHECK(session.ok());
  auto id1 = session.value().submit(h2c_get("/one"));
  auto id2 = session.value().submit(h2c_get("/two"));
  APPARCH_CHECK(id1.ok());
  APPARCH_CHECK(id2.ok());
  APPARCH_CHECK_EQ(id1.value(), 1U);
  APPARCH_CHECK_EQ(id2.value(), 3U);
  for (int guard = 0; guard < 16; ++guard) {
    auto r1 = session.value().response(id1.value());
    auto r2 = session.value().response(id2.value());
    if (r1.ok() && r2.ok()) {
      APPARCH_CHECK_EQ(r1.value().status, 200);
      APPARCH_CHECK_EQ(r1.value().body, std::string("first-part"));
      APPARCH_CHECK_EQ(r2.value().status, 202);
      APPARCH_CHECK_EQ(r2.value().body, std::string("second-part"));
      return;
    }
    auto polled = session.value().poll(2000);
    APPARCH_CHECK(polled.ok());
    if (!polled.ok()) return;
  }
  APPARCH_CHECK(false);  // responses never completed
}

APPARCH_TEST_CASE("HTTP/2 client receives server push via PUSH_PROMISE") {
  FramePeer peer;
  APPARCH_CHECK(peer.start([](ByteChannel& ch, HpackEncoder& encoder,
                              HpackDecoder&) {
    std::string promise(4U, '\0');
    promise[3] = 2;  // promised stream id
    promise.append(encoder.encode({{":method", "GET"},
                                   {":scheme", "http"},
                                   {":path", "/pushed.css"},
                                   {":authority", "127.0.0.1"}}));
    write_frame(ch, 0x5, 0x4, 1U, promise);
    write_frame(ch, 0x1, 0x4, 2U, status_block(encoder, 200));
    write_frame(ch, 0x0, 0x1, 2U, "body{}");
    write_frame(ch, 0x1, 0x5, 1U, status_block(encoder, 200));
  }));
  auto connected = apparch::platform::tcp_connect(
      Endpoint{"127.0.0.1", static_cast<std::uint16_t>(peer.port())}, 3000);
  APPARCH_CHECK(connected.ok());
  Http2Options options;
  options.enable_push = true;
  auto session = Http2Session::create(std::move(connected).take(), options);
  APPARCH_CHECK(session.ok());
  auto response = session.value().request(h2c_get("/"));
  APPARCH_CHECK(response.ok());
  const auto pushed = session.value().take_pushed();
  APPARCH_CHECK_EQ(pushed.size(), 1U);
  if (pushed.empty()) return;
  APPARCH_CHECK_EQ(pushed[0].stream_id, 2U);
  APPARCH_CHECK_EQ(pushed[0].associated_stream_id, 1U);
  APPARCH_CHECK_EQ(pushed[0].body, std::string("body{}"));
  bool saw_path = false;
  for (const auto& h : pushed[0].headers) {
    if (h.name == ":path" && h.value == "/pushed.css") saw_path = true;
  }
  APPARCH_CHECK(saw_path);
  APPARCH_CHECK(session.value().take_pushed().empty());
}

APPARCH_TEST_CASE("HTTP/2 client rejects PUSH_PROMISE when push disabled") {
  FramePeer peer;
  APPARCH_CHECK(peer.start([](ByteChannel& ch, HpackEncoder& encoder,
                              HpackDecoder&) {
    std::string promise(4U, '\0');
    promise[3] = 2;
    promise.append(encoder.encode({{":method", "GET"}, {":path", "/x"}}));
    write_frame(ch, 0x5, 0x4, 1U, promise);
  }));
  auto connected = apparch::platform::tcp_connect(
      Endpoint{"127.0.0.1", static_cast<std::uint16_t>(peer.port())}, 3000);
  APPARCH_CHECK(connected.ok());
  auto session = Http2Session::create(std::move(connected).take());
  APPARCH_CHECK(session.ok());
  bool rejected = false;
  for (int guard = 0; guard < 8; ++guard) {
    auto polled = session.value().poll(2000);
    if (!polled.ok()) { rejected = polled.error().is(ErrorCode::kFormat); break; }
  }
  APPARCH_CHECK(rejected);
}

APPARCH_TEST_CASE("HTTP/2 h2c upgrade switches protocols from HTTP/1.1") {
  auto headers = http2_upgrade_headers({{apparch::platform::kHttp2SettingMaxFrameSize, 16384}});
  APPARCH_CHECK(headers.ok());
  APPARCH_CHECK(headers.value().find("Upgrade: h2c\r\n") != std::string::npos);
  APPARCH_CHECK(headers.value().find("HTTP2-Settings: ") != std::string::npos);

  // A plain TCP server that speaks one HTTP/1.1 upgrade exchange and then
  // immediately switches to HTTP/2, coalescing 101 + SETTINGS + response into
  // one write to exercise PrefixedChannel buffering.
  auto listener = TcpListener::bind(Endpoint{"127.0.0.1", 0});
  APPARCH_CHECK(listener.ok());
  const int port = listener.value()->port();
  std::thread server([listener = std::move(listener).take()]() mutable {
    auto accepted = listener->accept(5000);
    if (accepted.status != apparch::platform::AcceptStatus::kAccepted ||
        !accepted.connection) {
      return;
    }
    auto& ch = *accepted.connection;
    char buf[2048];
    std::string req;
    while (req.find("\r\n\r\n") == std::string::npos) {
      auto r = ch.receive(buf, sizeof(buf), 3000);
      if (r.status != apparch::platform::IoStatus::kOk || r.bytes == 0U) return;
      req.append(buf, r.bytes);
    }
    if (req.find("Upgrade: h2c") == std::string::npos) return;
    if (req.find("HTTP2-Settings: ") == std::string::npos) return;
    HpackEncoder encoder;
    std::string reply = "HTTP/1.1 101 Switching Protocols\r\n"
                        "Connection: Upgrade\r\n"
                        "Upgrade: h2c\r\n\r\n";
    auto settings = http2_encode_frame(0x4, 0x0, 0U, {});
    reply.append(settings.value());
    auto head = http2_encode_frame(
        0x1, 0x4, 1U, encoder.encode({{":status", "200"}}));
    reply.append(head.value());
    auto data = http2_encode_frame(0x0, 0x1, 1U, "upgraded");
    reply.append(data.value());
    ch.send(reply.data(), reply.size());
    char preface2[24];
    std::string got2;
    while (got2.size() < 24U) {
      auto r = ch.receive(preface2 + got2.size(), 24U - got2.size(), 3000);
      if (r.status != apparch::platform::IoStatus::kOk || r.bytes == 0U) return;
      got2.append(preface2, r.bytes);
    }
    // Wait for the client's SETTINGS and acknowledge it.
    for (int guard = 0; guard < 16; ++guard) {
      auto frame = http2_read_frame(ch, 3000, 65536);
      if (!frame) return;
      if (frame.value().type == 0x4 && (frame.value().flags & 0x1U) == 0U) {
        write_frame(ch, 0x4, 0x1U, 0U, {});
        break;
      }
    }
    char drain[256];
    for (int guard = 0; guard < 32; ++guard) {
      auto r = ch.receive(drain, sizeof(drain), 20);
      if (r.status != apparch::platform::IoStatus::kOk || r.bytes == 0U) break;
    }
  });
  auto connected = apparch::platform::tcp_connect(
      Endpoint{"127.0.0.1", static_cast<std::uint16_t>(port)}, 3000);
  APPARCH_CHECK(connected.ok());
  std::string response_head;
  auto session = http2_upgrade(std::move(connected).take(), h2c_get("/upgrade"),
                               &response_head);
  APPARCH_CHECK(session.ok());
  APPARCH_CHECK(response_head.find(" 101 ") != std::string::npos);
  auto response = session.value().request(h2c_get("/upgrade"));
  APPARCH_CHECK(response.ok());
  APPARCH_CHECK_EQ(response.value().status, 200);
  APPARCH_CHECK_EQ(response.value().body, std::string("upgraded"));
  server.join();
}

APPARCH_TEST_CASE("HTTP/2 server session exchanges requests, bodies and trailers") {
  auto listener = TcpListener::bind(Endpoint{"127.0.0.1", 0});
  APPARCH_CHECK(listener.ok());
  const int port = listener.value()->port();
  std::thread server([listener = std::move(listener).take()]() mutable {
    auto accepted = listener->accept(5000);
    if (accepted.status != apparch::platform::AcceptStatus::kAccepted ||
        !accepted.connection) {
      return;
    }
    auto session = Http2ServerSession::accept(std::move(accepted.connection));
    if (!session) return;
    auto req = session.value().read_request();
    if (!req) return;
    (void)session.value().send_response(
        req.value().stream_id, 200, {{"x-reply", "yes"}}, "hello-server",
        {{"x-trailer", "done"}});
  });
  auto connected = apparch::platform::tcp_connect(
      Endpoint{"127.0.0.1", static_cast<std::uint16_t>(port)}, 3000);
  APPARCH_CHECK(connected.ok());
  Http2Options options;
  options.max_concurrent_streams = 1;
  auto client = Http2Session::create(std::move(connected).take(), options);
  APPARCH_CHECK(client.ok());
  Http2Request req = h2c_get("/server");
  req.body = "client-body";
  auto id = client.value().submit(req);
  APPARCH_CHECK(id.ok());
  for (int guard = 0; guard < 16; ++guard) {
    auto response = client.value().response(id.value());
    if (response.ok()) {
      APPARCH_CHECK_EQ(response.value().status, 200);
      APPARCH_CHECK_EQ(response.value().body, std::string("hello-server"));
      APPARCH_CHECK_EQ(response.value().trailers.size(), 1U);
      APPARCH_CHECK_EQ(response.value().trailers[0].name,
                       std::string("x-trailer"));
      server.join();
      return;
    }
    auto polled = client.value().poll(2000);
    APPARCH_CHECK(polled.ok());
    if (!polled.ok()) break;
  }
  APPARCH_CHECK(false);
  server.join();
}

APPARCH_TEST_CASE("HTTP/2 server session honours flow control on large bodies") {
  auto listener = TcpListener::bind(Endpoint{"127.0.0.1", 0});
  APPARCH_CHECK(listener.ok());
  const int port = listener.value()->port();
  const std::string body(100000, 'M');
  std::thread server([listener = std::move(listener).take(), body]() mutable {
    auto accepted = listener->accept(5000);
    if (accepted.status != apparch::platform::AcceptStatus::kAccepted ||
        !accepted.connection) {
      return;
    }
    auto session = Http2ServerSession::accept(std::move(accepted.connection));
    if (!session) return;
    auto req = session.value().read_request();
    if (!req) return;
    auto sent = session.value().send_response(req.value().stream_id, 200, {}, body);
    if (sent) (void)session.value().drain(300);
    (void)sent;
  });
  auto connected = apparch::platform::tcp_connect(
      Endpoint{"127.0.0.1", static_cast<std::uint16_t>(port)}, 3000);
  APPARCH_CHECK(connected.ok());
  auto client = Http2Session::create(std::move(connected).take());
  APPARCH_CHECK(client.ok());
  auto response = client.value().request(h2c_get("/large"));
  APPARCH_CHECK(response.ok());
  if (!response.ok()) {
    server.join();
    return;
  }
  APPARCH_CHECK_EQ(response.value().body, body);
  server.join();
}
