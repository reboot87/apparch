// SOCKS5 and PAC tests. Separate translation unit to keep socket-heavy suites
// compilable on memory-constrained agents.
#include "support/test_helpers.hpp"

#include "foundation/diagnostics/test.hpp"
#include "foundation/text/base64.hpp"
#include "platform/http.hpp"
#include "platform/proxy.hpp"
#include "platform/socket.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

namespace {

using apparch::platform::ByteChannel;
using apparch::platform::HttpSession;
using apparch::platform::HttpRequest;
using apparch::platform::ProxyCredentials;
using apparch::platform::ProxyKind;
using apparch::platform::TcpListener;

std::int64_t now_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

bool read_exact(ByteChannel& channel, void* data, std::size_t size,
                int timeout_ms) {
  auto* bytes = static_cast<unsigned char*>(data);
  std::size_t done = 0;
  const std::int64_t deadline = now_ms() + timeout_ms;
  while (done < size) {
    const std::int64_t remaining = deadline - now_ms();
    if (remaining <= 0) return false;
    const auto result = channel.receive(
        bytes + done, size - done,
        static_cast<int>(std::min<std::int64_t>(remaining, 1000)));
    if (result.status != apparch::platform::IoStatus::kOk ||
        result.bytes == 0U) {
      return false;
    }
    done += result.bytes;
  }
  return true;
}

// Minimal SOCKS5 endpoint: performs the handshake, records the CONNECT target
// and then either echoes application bytes or answers one HTTP request.
class FakeSocks5Server {
 public:
  FakeSocks5Server() = default;
  ~FakeSocks5Server() { stop(); }
  FakeSocks5Server(const FakeSocks5Server&) = delete;
  FakeSocks5Server& operator=(const FakeSocks5Server&) = delete;

  bool start(std::string http_response = {}, bool expect_auth = false) {
    auto bound = TcpListener::bind({"127.0.0.1", 0});
    if (!bound) return false;
    listener_ = std::shared_ptr<TcpListener>(std::move(bound).take());
    port_ = listener_->port();
    http_response_ = std::move(http_response);
    expect_auth_ = expect_auth;
    thread_ = std::thread([this] { serve(); });
    return true;
  }

  std::uint16_t port() const noexcept { return port_; }

  std::string target_host() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return target_host_;
  }

  std::uint16_t target_port() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return target_port_;
  }

  std::string last_request() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return last_request_;
  }

  std::string auth_user() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return auth_user_;
  }

  std::string auth_password() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return auth_password_;
  }

  void stop() {
    if (listener_) listener_->close();
    if (thread_.joinable()) thread_.join();
  }

 private:
  void serve() {
    auto accepted = listener_->accept(2000);
    if (accepted.status != apparch::platform::AcceptStatus::kAccepted ||
        !accepted.connection) {
      return;
    }
    ByteChannel& channel = *accepted.connection;

    std::array<unsigned char, 2> greeting_head{};
    if (!read_exact(channel, greeting_head.data(), greeting_head.size(),
                    2000)) {
      return;
    }
    if (greeting_head[0] != 5U || greeting_head[1] == 0U) return;
    std::vector<unsigned char> methods(greeting_head[1]);
    if (!read_exact(channel, methods.data(), methods.size(), 2000)) return;
    const bool has_no_auth =
        std::find(methods.begin(), methods.end(), 0U) != methods.end();
    const bool has_userpass =
        std::find(methods.begin(), methods.end(), 2U) != methods.end();
    const unsigned char selected =
        expect_auth_ ? (has_userpass ? 2U : 0xFFU) : (has_no_auth ? 0U : 0xFFU);
    const std::array<unsigned char, 2> method_reply{5U, selected};
    channel.send(method_reply.data(), method_reply.size());
    if (selected == 0xFFU) return;
    if (expect_auth_) {
      std::array<unsigned char, 2> auth_head{};
      if (!read_exact(channel, auth_head.data(), auth_head.size(), 2000)) {
        return;
      }
      if (auth_head[0] != 1U) return;
      std::string username(auth_head[1], '\0');
      if (!username.empty() &&
          !read_exact(channel, username.data(), username.size(), 2000)) {
        return;
      }
      std::array<unsigned char, 1> password_length{};
      if (!read_exact(channel, password_length.data(),
                      password_length.size(), 2000)) {
        return;
      }
      std::string password(password_length[0], '\0');
      if (!password.empty() &&
          !read_exact(channel, password.data(), password.size(), 2000)) {
        return;
      }
      {
        std::lock_guard<std::mutex> lock(mutex_);
        auth_user_ = username;
        auth_password_ = password;
      }
      const std::array<unsigned char, 2> auth_reply{1U, 0U};
      channel.send(auth_reply.data(), auth_reply.size());
    }

    std::array<unsigned char, 4> request_head{};
    if (!read_exact(channel, request_head.data(), request_head.size(), 2000)) {
      return;
    }
    if (request_head[0] != 5U || request_head[1] != 1U) return;

    std::string host;
    if (request_head[3] == 3U) {
      std::array<unsigned char, 1> length{};
      if (!read_exact(channel, length.data(), length.size(), 2000)) return;
      std::string domain(length[0], '\0');
      if (!read_exact(channel, domain.data(), domain.size(), 2000)) return;
      host = domain;
    } else if (request_head[3] == 1U) {
      std::array<unsigned char, 4> ipv4{};
      if (!read_exact(channel, ipv4.data(), ipv4.size(), 2000)) return;
      host = std::to_string(ipv4[0]) + "." + std::to_string(ipv4[1]) + "." +
             std::to_string(ipv4[2]) + "." + std::to_string(ipv4[3]);
    } else {
      return;
    }
    std::array<unsigned char, 2> port_bytes{};
    if (!read_exact(channel, port_bytes.data(), port_bytes.size(), 2000)) {
      return;
    }
    const std::uint16_t port = static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(port_bytes[0]) << 8U) | port_bytes[1]);
    {
      std::lock_guard<std::mutex> lock(mutex_);
      target_host_ = host;
      target_port_ = port;
    }

    const std::array<unsigned char, 10> success{
        5U, 0U, 0U, 1U, 0U, 0U, 0U, 0U, 0U, 0U};
    channel.send(success.data(), success.size());

    if (http_response_.empty()) {
      char buffer[128] = {};
      const auto result = channel.receive(buffer, sizeof(buffer), 3000);
      if (result.bytes > 0U) channel.send(buffer, result.bytes);
      return;
    }
    std::string request;
    char buffer[2048] = {};
    while (request.find("\r\n\r\n") == std::string::npos) {
      const auto result = channel.receive(buffer, sizeof(buffer), 3000);
      if (result.status != apparch::platform::IoStatus::kOk ||
          result.bytes == 0U) {
        break;
      }
      request.append(buffer, result.bytes);
    }
    {
      std::lock_guard<std::mutex> lock(mutex_);
      last_request_ = request;
    }
    channel.send(http_response_.data(), http_response_.size());
  }

  std::shared_ptr<TcpListener> listener_;
  std::uint16_t port_ = 0;
  std::string http_response_;
  mutable std::mutex mutex_;
  std::string target_host_;
  std::string last_request_;
  std::string auth_user_;
  std::string auth_password_;
  std::uint16_t target_port_ = 0;
  bool expect_auth_ = false;
  std::thread thread_;
};

// Minimal HTTP CONNECT proxy: reads the CONNECT request line and headers,
// optionally requires Basic auth, replies 200/407 and then relays one HTTP
// response on the established tunnel.
class FakeConnectProxy {
 public:
  FakeConnectProxy() = default;
  ~FakeConnectProxy() { stop(); }
  FakeConnectProxy(const FakeConnectProxy&) = delete;
  FakeConnectProxy& operator=(const FakeConnectProxy&) = delete;

  bool start(std::string tunnel_response = {}, bool require_auth = false,
             std::string expected_user = {}, std::string expected_password = {}) {
    auto bound = TcpListener::bind({"127.0.0.1", 0});
    if (!bound) return false;
    listener_ = std::shared_ptr<TcpListener>(std::move(bound).take());
    port_ = listener_->port();
    tunnel_response_ = std::move(tunnel_response);
    require_auth_ = require_auth;
    expected_user_ = std::move(expected_user);
    expected_password_ = std::move(expected_password);
    thread_ = std::thread([this] { serve(); });
    return true;
  }

  std::uint16_t port() const noexcept { return port_; }

  std::string connect_line() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return connect_line_;
  }

  std::string authorization() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return authorization_;
  }

  std::string request() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return request_;
  }

  void stop() {
    if (listener_) listener_->close();
    if (thread_.joinable()) thread_.join();
  }

 private:
  void serve() {
    auto accepted = listener_->accept(3000);
    if (accepted.status != apparch::platform::AcceptStatus::kAccepted ||
        !accepted.connection) {
      return;
    }
    ByteChannel& channel = *accepted.connection;
    std::string head;
    char buffer[1024] = {};
    while (head.find("\r\n\r\n") == std::string::npos) {
      const auto result = channel.receive(buffer, sizeof(buffer), 3000);
      if (result.status != apparch::platform::IoStatus::kOk ||
          result.bytes == 0U) {
        return;
      }
      head.append(buffer, result.bytes);
    }
    const std::size_t line_end = head.find("\r\n");
    {
      std::lock_guard<std::mutex> lock(mutex_);
      connect_line_ = head.substr(0U, line_end);
    }
    for (const std::string_view header :
         {std::string_view("Proxy-Authorization: ")}) {
      const std::size_t at = head.find(header);
      if (at == std::string::npos) continue;
      std::size_t end = head.find("\r\n", at);
      if (end == std::string::npos) end = head.size();
      std::lock_guard<std::mutex> lock(mutex_);
      authorization_ = head.substr(at + header.size(), end - at - header.size());
    }
    if (require_auth_) {
      std::string observed;
      {
        std::lock_guard<std::mutex> lock(mutex_);
        observed = authorization_;
      }
      const bool ok = observed ==
                      "Basic " + apparch::foundation::base64_encode(
                                     expected_user_ + ":" + expected_password_);
      if (!ok) {
        const std::string reply =
            "HTTP/1.1 407 Proxy Authentication Required\r\n"
            "Proxy-Authenticate: Basic realm=\"proxy\"\r\n"
            "Content-Length: 0\r\n\r\n";
        channel.send(reply.data(), reply.size());
        return;
      }
    }
    const std::string reply =
        "HTTP/1.1 200 Connection established\r\n\r\n";
    if (!channel.send(reply.data(), reply.size()).ok()) return;

    std::string tunnel;
    while (tunnel.find("\r\n\r\n") == std::string::npos) {
      const auto result = channel.receive(buffer, sizeof(buffer), 3000);
      if (result.status != apparch::platform::IoStatus::kOk ||
          result.bytes == 0U) {
        return;
      }
      tunnel.append(buffer, result.bytes);
    }
    {
      std::lock_guard<std::mutex> lock(mutex_);
      request_ = tunnel;
    }
    if (!tunnel_response_.empty()) {
      channel.send(tunnel_response_.data(), tunnel_response_.size());
    }
  }

  std::shared_ptr<TcpListener> listener_;
  std::uint16_t port_ = 0;
  std::string tunnel_response_;
  bool require_auth_ = false;
  std::string expected_user_;
  std::string expected_password_;
  mutable std::mutex mutex_;
  std::string connect_line_;
  std::string authorization_;
  std::string request_;
  std::thread thread_;
};

}  // namespace

APPARCH_TEST_CASE("HTTP CONNECT builds a tunnel with authority-form target") {
  FakeConnectProxy proxy;
  APPARCH_CHECK(proxy.start("tunnel-ok"));
  if (!proxy.port()) return;

  auto connected = apparch::platform::http_connect(
      "http://127.0.0.1:" + std::to_string(proxy.port()), "example.test", 8443,
      3000);
  APPARCH_CHECK(connected.ok());
  if (!connected.ok()) {
    proxy.stop();
    return;
  }
  APPARCH_CHECK_EQ(proxy.connect_line(),
                   std::string("CONNECT example.test:8443 HTTP/1.1"));
  auto channel = std::move(connected).take();
  const std::string payload = "GET /inside HTTP/1.1\r\nHost: x\r\n\r\n";
  APPARCH_CHECK(channel->send(payload.data(), payload.size()).ok());
  proxy.stop();
}

APPARCH_TEST_CASE("HTTP CONNECT sends Basic credentials and reports 407") {
  FakeConnectProxy proxy;
  APPARCH_CHECK(proxy.start({}, true, "alice", "s@cret"));
  if (!proxy.port()) return;

  const std::string url =
      "http://alice:s%40cret@127.0.0.1:" + std::to_string(proxy.port());
  auto connected = apparch::platform::http_connect(url, "example.test", 443, 3000);
  APPARCH_CHECK(connected.ok());
  if (connected.ok()) {
    APPARCH_CHECK_EQ(
        proxy.authorization(),
        "Basic " + apparch::foundation::base64_encode("alice:s@cret"));
    connected.value()->close();
  }
  proxy.stop();

  FakeConnectProxy rejecting;
  APPARCH_CHECK(rejecting.start({}, true, "bob", "wrong"));
  if (!rejecting.port()) return;
  auto rejected = apparch::platform::http_connect(
      "http://alice:secret@127.0.0.1:" + std::to_string(rejecting.port()),
      "example.test", 443, 3000);
  APPARCH_CHECK(!rejected.ok());
  rejecting.stop();
}

APPARCH_TEST_CASE("HTTPS requests use an HTTP CONNECT proxy") {
  // No TLS server here; assert that the session routes https through a CONNECT
  // tunnel by observing the CONNECT line before the handshake fails.
  FakeConnectProxy proxy;
  APPARCH_CHECK(proxy.start());
  if (!proxy.port()) return;

  HttpRequest request;
  request.url = "https://127.0.0.1:9/";
  request.proxy_url = "http://127.0.0.1:" + std::to_string(proxy.port());
  request.timeout_millis = 2000;
  HttpSession session;
  auto response = session.request(request);
  APPARCH_CHECK(!response.ok());
  APPARCH_CHECK_EQ(proxy.connect_line(),
                   std::string("CONNECT 127.0.0.1:9 HTTP/1.1"));
  proxy.stop();
}

APPARCH_TEST_CASE("PAC resolves shExpMatch, direct rules and the default") {
  const std::string pac =
      "function FindProxyForURL(url, host) {"
      "  if (shExpMatch(url, \"https://internal.example.com/*\")) "
      "return \"PROXY 10.0.0.1:8080\";"
      "  if (dnsDomainIs(host, \".example.com\")) return \"DIRECT\";"
      "  return \"SOCKS5 127.0.0.1:1080\";"
      "}";

  auto first = apparch::platform::resolve_pac(
      pac, "https://internal.example.com/a", "internal.example.com");
  APPARCH_CHECK(first.ok());
  if (first.ok()) {
    APPARCH_CHECK_EQ(first.value().kind, ProxyKind::kHttp);
    APPARCH_CHECK_EQ(first.value().url, std::string("http://10.0.0.1:8080"));
  }

  auto direct = apparch::platform::resolve_pac(
      pac, "http://internal.example.com/a", "internal.example.com");
  APPARCH_CHECK(direct.ok());
  if (direct.ok()) {
    APPARCH_CHECK_EQ(direct.value().kind, ProxyKind::kDirect);
  }

  auto fallback = apparch::platform::resolve_pac(
      pac, "http://public.test/", "public.test");
  APPARCH_CHECK(fallback.ok());
  if (fallback.ok()) {
    APPARCH_CHECK_EQ(fallback.value().kind, ProxyKind::kSocks5);
    APPARCH_CHECK_EQ(fallback.value().url, std::string("socks5://127.0.0.1:1080"));
  }
}

APPARCH_TEST_CASE("PAC resolves isInNet and OR conditions") {
  const std::string pac =
      "function FindProxyForURL(url, host) {"
      "  if (isInNet(host, \"10.1.0.0\", \"255.255.0.0\") || "
      "host == \"proxy.test\") return \"PROXY proxy.test:3128\";"
      "  return \"DIRECT\";"
      "}";
  auto in_net = apparch::platform::resolve_pac(
      pac, "http://10.1.2.3/", "10.1.2.3");
  APPARCH_CHECK(in_net.ok());
  if (in_net.ok()) {
    APPARCH_CHECK_EQ(in_net.value().kind, ProxyKind::kHttp);
  }
  auto named = apparch::platform::resolve_pac(
      pac, "http://proxy.test/", "proxy.test");
  APPARCH_CHECK(named.ok());
  if (named.ok()) {
    APPARCH_CHECK_EQ(named.value().kind, ProxyKind::kHttp);
  }
  auto direct = apparch::platform::resolve_pac(
      pac, "http://elsewhere.test/", "elsewhere.test");
  APPARCH_CHECK(direct.ok());
  if (direct.ok()) {
    APPARCH_CHECK_EQ(direct.value().kind, ProxyKind::kDirect);
  }
}

APPARCH_TEST_CASE("PAC return values skip unsupported entries") {
  auto socks = apparch::platform::parse_proxy_return(
      "SOCKS4 127.0.0.1:1080; SOCKS5 127.0.0.1:1081; DIRECT");
  APPARCH_CHECK(socks.ok());
  if (socks.ok()) {
    APPARCH_CHECK_EQ(socks.value().kind, ProxyKind::kSocks5);
    APPARCH_CHECK_EQ(socks.value().url, std::string("socks5://127.0.0.1:1081"));
  }
  auto direct = apparch::platform::parse_proxy_return(
      "DIRECT; PROXY proxy.test:8080");
  APPARCH_CHECK(direct.ok());
  if (direct.ok()) APPARCH_CHECK_EQ(direct.value().kind, ProxyKind::kDirect);
}

APPARCH_TEST_CASE("proxy URLs keep credentials and default ports") {
  ProxyCredentials credentials;
  auto endpoint = apparch::platform::parse_proxy_endpoint(
      "socks5://user:p%40ss@proxy.test", &credentials);
  APPARCH_CHECK(endpoint.ok());
  if (endpoint.ok()) {
    APPARCH_CHECK_EQ(endpoint.value().host, std::string("proxy.test"));
    APPARCH_CHECK_EQ(endpoint.value().port, static_cast<std::uint16_t>(1080));
  }
  APPARCH_CHECK_EQ(credentials.username, std::string("user"));
  APPARCH_CHECK_EQ(credentials.password, std::string("p@ss"));

  auto bracketed = apparch::platform::parse_proxy_endpoint(
      "http://[::1]:3128");
  APPARCH_CHECK(bracketed.ok());
  if (bracketed.ok()) {
    APPARCH_CHECK_EQ(bracketed.value().host, std::string("::1"));
    APPARCH_CHECK_EQ(bracketed.value().port, static_cast<std::uint16_t>(3128));
  }
}

APPARCH_TEST_CASE("SOCKS5 CONNECT tunnels application bytes") {
  FakeSocks5Server proxy;
  APPARCH_CHECK(proxy.start());
  if (!proxy.port()) return;

  auto connected = apparch::platform::socks5_connect(
      "socks5://127.0.0.1:" + std::to_string(proxy.port()), "example.test",
      443, 3000);
  APPARCH_CHECK(connected.ok());
  if (!connected.ok()) {
    proxy.stop();
    return;
  }
  auto channel = std::move(connected).take();
  APPARCH_CHECK_EQ(proxy.target_host(), std::string("example.test"));
  APPARCH_CHECK_EQ(proxy.target_port(), static_cast<std::uint16_t>(443));

  const std::string payload = "tunnel-payload";
  auto sent = channel->send(payload.data(), payload.size());
  APPARCH_CHECK(sent.ok());
  std::string echo(payload.size(), '\0');
  APPARCH_CHECK(read_exact(*channel, echo.data(), echo.size(), 3000));
  APPARCH_CHECK_EQ(echo, payload);
  channel->close();
  proxy.stop();
}

APPARCH_TEST_CASE("SOCKS5 username and password authentication works") {
  FakeSocks5Server proxy;
  APPARCH_CHECK(proxy.start({}, true));
  if (!proxy.port()) return;

  auto connected = apparch::platform::socks5_connect(
      "socks5://alice:s%40cret@127.0.0.1:" + std::to_string(proxy.port()),
      "example.test", 80, 3000);
  APPARCH_CHECK(connected.ok());
  if (!connected.ok()) {
    proxy.stop();
    return;
  }
  APPARCH_CHECK_EQ(proxy.auth_user(), std::string("alice"));
  APPARCH_CHECK_EQ(proxy.auth_password(), std::string("s@cret"));
  APPARCH_CHECK_EQ(proxy.target_host(), std::string("example.test"));
  connected.value()->close();
  proxy.stop();
}

APPARCH_TEST_CASE("HTTP requests use the proxy selected by PAC") {
  FakeSocks5Server proxy;
  APPARCH_CHECK(proxy.start(
      "HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nproxied"));
  if (!proxy.port()) return;

  HttpRequest request;
  request.url = "http://example.test/path?q=1";
  request.pac_script =
      "function FindProxyForURL(url, host) { return \"SOCKS5 127.0.0.1:" +
      std::to_string(proxy.port()) + "\"; }";
  HttpSession session;
  auto response = session.request(request);
  APPARCH_CHECK(response.ok());
  if (response.ok()) {
    APPARCH_CHECK_EQ(response.value().status, 200);
    APPARCH_CHECK_EQ(response.value().body, std::string("proxied"));
  }
  APPARCH_CHECK_EQ(proxy.target_host(), std::string("example.test"));
  APPARCH_CHECK_EQ(proxy.last_request().find("GET /path?q=1 HTTP/1.1\r\n"),
                   std::size_t{0});
  APPARCH_CHECK(proxy.last_request().find("Host: example.test\r\n") !=
                std::string::npos);
  proxy.stop();
}
