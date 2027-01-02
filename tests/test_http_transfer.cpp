// HTTP caching, retry and parallel range helpers exercised against scripted
// loopback servers. The retry sleep is injected so tests never really wait.
#include "support/test_helpers.hpp"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "foundation/diagnostics/test.hpp"
#include "foundation/text/checksum.hpp"
#include "platform/http_transfer.hpp"

namespace {

using apparch::platform::HttpRangeDownloadOptions;
using apparch::platform::HttpRequest;
using apparch::platform::HttpResponse;
using apparch::platform::HttpRetryPolicy;
using apparch::platform::HttpSession;
using apparch::platform::HttpValidators;
using apparch::test_support::ScriptedHttpServer;

std::string response(int status, std::string_view reason,
                     const std::string& body,
                     const std::vector<std::string>& headers = {}) {
  std::string out = "HTTP/1.1 " + std::to_string(status) + " ";
  out += reason;
  out += "\r\nContent-Length: ";
  out += std::to_string(body.size());
  out += "\r\nConnection: close\r\n";
  for (const std::string& header : headers) out += header + "\r\n";
  out += "\r\n";
  out += body;
  return out;
}

std::string base_url(int port) { return "http://127.0.0.1:" + std::to_string(port) + "/x"; }

}  // namespace

APPARCH_TEST_CASE("HTTP validators parse and replay conditional headers") {
  HttpResponse response_200;
  response_200.status = 200;
  response_200.headers = {{"etag", "\"v1\""}, {"LAST-MODIFIED", "Wed, 01 Jan 2020 00:00:00 GMT"}};
  const HttpValidators validators = apparch::platform::http_validators(response_200);
  APPARCH_CHECK_EQ(validators.etag, std::string("\"v1\""));
  APPARCH_CHECK_EQ(validators.last_modified,
                   std::string("Wed, 01 Jan 2020 00:00:00 GMT"));

  HttpRequest request;
  request.url = "http://example.test/x";
  apparch::platform::http_apply_validators(&request, validators);
  APPARCH_CHECK_EQ(request.headers.size(), 2U);
  APPARCH_CHECK_EQ(request.headers[0].name, std::string("If-None-Match"));
  APPARCH_CHECK_EQ(request.headers[0].value, std::string("\"v1\""));
  APPARCH_CHECK_EQ(request.headers[1].name, std::string("If-Modified-Since"));

  // Existing conditional headers are not overwritten.
  HttpRequest custom;
  custom.headers = {{"If-None-Match", "\"custom\""}};
  apparch::platform::http_apply_validators(&custom, validators);
  APPARCH_CHECK_EQ(custom.headers.size(), 2U);  // only If-Modified-Since added
  APPARCH_CHECK_EQ(custom.headers[0].value, std::string("\"custom\""));
}

APPARCH_TEST_CASE("HTTP retry classifies status and computes backoff") {
  HttpRetryPolicy policy;
  policy.base_delay_ms = 10;
  policy.multiplier = 2.0;
  policy.max_delay_ms = 50;
  APPARCH_CHECK(apparch::platform::http_should_retry(policy, 503));
  APPARCH_CHECK(apparch::platform::http_should_retry(policy, 429));
  APPARCH_CHECK(!apparch::platform::http_should_retry(policy, 404));
  APPARCH_CHECK(apparch::platform::http_should_retry(policy, 0));
  APPARCH_CHECK_EQ(apparch::platform::http_retry_delay_ms(policy, 1), 10);
  APPARCH_CHECK_EQ(apparch::platform::http_retry_delay_ms(policy, 2), 20);
  APPARCH_CHECK_EQ(apparch::platform::http_retry_delay_ms(policy, 3), 40);
  APPARCH_CHECK_EQ(apparch::platform::http_retry_delay_ms(policy, 4), 50);  // capped
}

APPARCH_TEST_CASE("HTTP retry resends on 503 and stops on 200") {
  ScriptedHttpServer server;
  APPARCH_CHECK(server.start({
      response(503, "Service Unavailable", "busy"),
      response(200, "OK", "done"),
  }));
  if (!server.port()) return;

  HttpRetryPolicy policy;
  policy.max_attempts = 3;
  policy.base_delay_ms = 0;
  std::atomic<int> sleeps{0};
  policy.sleep = [&](int) { sleeps.fetch_add(1U); };

  HttpSession session;
  HttpRequest request;
  request.url = base_url(server.port());
  auto result = apparch::platform::http_request_with_retry(session, request, policy);
  APPARCH_CHECK(result.ok());
  APPARCH_CHECK_EQ(result.value().status, 200);
  APPARCH_CHECK_EQ(result.value().body, std::string("done"));
  APPARCH_CHECK_EQ(sleeps.load(), 1);  // one retry after the first 503
  APPARCH_CHECK_EQ(server.requests().size(), 2U);
}

APPARCH_TEST_CASE("HTTP retry stops after max attempts") {
  ScriptedHttpServer server;
  APPARCH_CHECK(server.start({
      response(500, "Internal Server Error", "a"),
      response(500, "Internal Server Error", "b"),
      response(500, "Internal Server Error", "c"),
  }));
  if (!server.port()) return;

  HttpRetryPolicy policy;
  policy.max_attempts = 2;
  policy.base_delay_ms = 0;
  policy.sleep = [](int) {};

  HttpSession session;
  HttpRequest request;
  request.url = base_url(server.port());
  auto result = apparch::platform::http_request_with_retry(session, request, policy);
  APPARCH_CHECK(result.ok());
  APPARCH_CHECK_EQ(result.value().status, 500);
  APPARCH_CHECK_EQ(server.requests().size(), 2U);
}

APPARCH_TEST_CASE("HTTP conditional GET reuses cached body on 304") {
  ScriptedHttpServer server;
  APPARCH_CHECK(server.start({
      response(304, "Not Modified", "", {"ETag: \"v1\""}),
  }));
  if (!server.port()) return;

  HttpSession session;
  HttpRequest request;
  request.url = base_url(server.port());
  HttpValidators validators{"\"v1\"", "Wed, 01 Jan 2020 00:00:00 GMT"};
  HttpRetryPolicy retry;
  retry.base_delay_ms = 0;
  auto result = apparch::platform::http_conditional_get(
      session, request, validators, "cached body", retry);
  APPARCH_CHECK(result.ok());
  APPARCH_CHECK(result.value().not_modified);
  APPARCH_CHECK_EQ(result.value().body, std::string("cached body"));
  const auto requests = server.requests();
  APPARCH_CHECK_EQ(requests.size(), 1U);
  APPARCH_CHECK(requests[0].find("If-None-Match: \"v1\"") != std::string::npos);
  APPARCH_CHECK(requests[0].find("If-Modified-Since:") != std::string::npos);
}

APPARCH_TEST_CASE("HTTP conditional GET refreshes body and validators on 200") {
  ScriptedHttpServer server;
  APPARCH_CHECK(server.start({
      response(200, "OK", "fresh", {"ETag: \"v2\""}),
  }));
  if (!server.port()) return;

  HttpSession session;
  HttpRequest request;
  request.url = base_url(server.port());
  auto result = apparch::platform::http_conditional_get(
      session, request, {"\"v1\"", ""}, "stale");
  APPARCH_CHECK(result.ok());
  APPARCH_CHECK(!result.value().not_modified);
  APPARCH_CHECK_EQ(result.value().body, std::string("fresh"));
  APPARCH_CHECK_EQ(result.value().validators.etag, std::string("\"v2\""));
}

// A tiny loopback server that answers a Range request with the matching slice
// of a fixed body. Unlike ScriptedHttpServer it does not depend on the order in
// which parallel workers connect, so the parallel test is deterministic.
class RangeAwareServer final {
 public:
  explicit RangeAwareServer(std::string body) : body_(std::move(body)) {}
  ~RangeAwareServer() { stop(); }
  RangeAwareServer(const RangeAwareServer&) = delete;
  RangeAwareServer& operator=(const RangeAwareServer&) = delete;

  bool start() {
    auto listener = apparch::platform::TcpListener::bind({"127.0.0.1", 0U});
    if (!listener) return false;
    listener_ = std::move(listener.value());
    port_ = listener_->port();
    thread_ = std::thread([this] { serve(); });
    return true;
  }
  int port() const noexcept { return port_; }

  void stop() {
    if (listener_) listener_->close();
    if (thread_.joinable()) thread_.join();
  }

 private:
  void serve() {
    // Serve exactly two requests (the test uses two chunks).
    for (int i = 0; i < 2; ++i) {
      auto accepted = listener_->accept(3000);
      if (accepted.status != apparch::platform::AcceptStatus::kAccepted) return;
      auto& channel = *accepted.connection;
      std::string request;
      char buffer[1024];
      while (request.find("\r\n\r\n") == std::string::npos) {
        auto got = channel.receive(buffer, sizeof(buffer), 3000);
        if (got.status != apparch::platform::IoStatus::kOk || got.bytes == 0U) break;
        request.append(buffer, got.bytes);
      }
      std::size_t first = 0U;
      std::size_t last = body_.size() - 1U;
      const std::size_t pos = request.find("Range: bytes=");
      if (pos != std::string::npos) {
        const std::size_t begin = pos + std::string("Range: bytes=").size();
        const std::size_t dash = request.find('-', begin);
        if (dash != std::string::npos) {
          first = static_cast<std::size_t>(std::strtoul(
              request.substr(begin, dash - begin).c_str(), nullptr, 10));
          last = static_cast<std::size_t>(std::strtoul(
              request.substr(dash + 1U).c_str(), nullptr, 10));
          last = std::min(last, body_.size() - 1U);
        }
      }
      const std::string slice = body_.substr(first, last - first + 1U);
      std::string out = "HTTP/1.1 206 Partial Content\r\nContent-Length: " +
                        std::to_string(slice.size()) +
                        "\r\nContent-Range: bytes " + std::to_string(first) +
                        "-" + std::to_string(last) + "/" +
                        std::to_string(body_.size()) +
                        "\r\nConnection: close\r\n\r\n" + slice;
      channel.send(out.data(), out.size());
    }
  }

  std::string body_;
  std::unique_ptr<apparch::platform::TcpListener> listener_;
  int port_ = 0;
  std::thread thread_;
};

APPARCH_TEST_CASE("HTTP parallel range download assembles byte ranges in order") {
  RangeAwareServer server("abcdefGHIJKL");
  APPARCH_CHECK(server.start());
  if (!server.port()) return;

  HttpRangeDownloadOptions options;
  options.chunk_size = 6U;
  options.max_parallel = 2U;
  options.max_per_host = 2U;
  options.retry.base_delay_ms = 0;
  options.retry.sleep = [](int) {};

  auto result = apparch::platform::http_download_ranges(
      base_url(server.port()), 12U, options);
  APPARCH_CHECK(result.ok());
  if (result.ok()) {
    APPARCH_CHECK_EQ(result.value().body, std::string("abcdefGHIJKL"));
    APPARCH_CHECK_EQ(result.value().requests, 2U);
  }
}

APPARCH_TEST_CASE("HTTP range download rejects mismatched Content-Range") {
  ScriptedHttpServer server;
  APPARCH_CHECK(server.start({
      response(206, "Partial Content", "abc",
               {"Content-Range: bytes 0-2/99"}),
  }));
  if (!server.port()) return;

  HttpRangeDownloadOptions options;
  options.chunk_size = 3U;
  options.max_parallel = 1U;
  options.retry.max_attempts = 1;
  auto result = apparch::platform::http_download_ranges(
      base_url(server.port()), 3U, options);
  APPARCH_CHECK(!result.ok());
}

APPARCH_TEST_CASE("HTTP Alt-Svc parses RFC 7838 header lists and rejects malformed values") {
  auto parsed = apparch::platform::http_parse_alt_svc(
      "h3=\":8443\"; ma=3600, h2=\"alt.example:443\"; persist=1; ma=86400",
      10000);
  APPARCH_CHECK(parsed.ok());
  if (!parsed.ok()) return;
  APPARCH_CHECK(!parsed.value().clear);
  APPARCH_CHECK_EQ(parsed.value().services.size(), std::size_t(2U));
  const auto& first = parsed.value().services[0];
  APPARCH_CHECK_EQ(first.protocol, std::string("h3"));
  APPARCH_CHECK(first.host.empty());
  APPARCH_CHECK_EQ(first.port, std::uint16_t(8443));
  APPARCH_CHECK_EQ(first.expires_ms, std::int64_t(10000 + 3600000));
  APPARCH_CHECK(!first.persist);
  const auto& second = parsed.value().services[1];
  APPARCH_CHECK_EQ(second.protocol, std::string("h2"));
  APPARCH_CHECK_EQ(second.host, std::string("alt.example"));
  APPARCH_CHECK_EQ(second.port, std::uint16_t(443));
  APPARCH_CHECK_EQ(second.expires_ms, std::int64_t(10000 + 86400000));
  APPARCH_CHECK(second.persist);

  // Default ma = 86400 s; freshness is reduced by the response Age.
  auto aged = apparch::platform::http_parse_alt_svc(
      "h3=\":443\"; ma=60", 10000, 30000);
  APPARCH_CHECK(aged.ok());
  if (aged.ok()) {
    APPARCH_CHECK_EQ(aged.value().services.at(0).expires_ms,
                     std::int64_t(40000));
  }
  auto defaulted = apparch::platform::http_parse_alt_svc("h3=\":443\"", 1000);
  APPARCH_CHECK(defaulted.ok());
  if (defaulted.ok()) {
    APPARCH_CHECK_EQ(defaulted.value().services.at(0).expires_ms,
                     std::int64_t(1000 + 86400000));
  }
  auto ipv6 = apparch::platform::http_parse_alt_svc("h3=\"[::1]:8443\"", 1000);
  APPARCH_CHECK(ipv6.ok());
  if (ipv6.ok()) {
    APPARCH_CHECK_EQ(ipv6.value().services.at(0).host, std::string("::1"));
    APPARCH_CHECK_EQ(ipv6.value().services.at(0).port, std::uint16_t(8443));
  }

  // "clear" is case-sensitive and overrides any services in the same reply.
  auto cleared = apparch::platform::http_parse_alt_svc("clear", 1000);
  APPARCH_CHECK(cleared.ok() && cleared.value().clear);
  APPARCH_CHECK(cleared.ok() && cleared.value().services.empty());
  auto mixed = apparch::platform::http_parse_alt_svc("clear, h3=\":443\"", 1000);
  APPARCH_CHECK(mixed.ok() && mixed.value().clear);
  APPARCH_CHECK(mixed.ok() && mixed.value().services.empty());
  APPARCH_CHECK(!apparch::platform::http_parse_alt_svc("CLEAR", 1000).ok());

  const std::vector<std::string> invalid = {
      "h3=\"example.com\"",          // missing port
      "h3=\":0\"",                   // port 0
      "h3=\":65536\"",               // port overflow
      "h3=:443",                     // alt-authority not quoted
      "h3=\":443\"; ma=10; ma=20",   // duplicate parameter
      "h3=\":443\"; ma=abc",         // non-numeric ma
      "h3=\":443\"; ma=\"60\"",      // quoted ma is not delta-seconds
      "h3 :443",                     // missing '='
      "h3=\":443\" trailing",        // trailing garbage
      "h3=\"[::1:443\"",             // malformed IPv6 literal
  };
  for (const std::string& item : invalid) {
    APPARCH_CHECK(!apparch::platform::http_parse_alt_svc(item, 1000).ok());
  }
}

APPARCH_TEST_CASE("HTTP Alt-Svc cache replaces per origin and honors clear, persist and expiry") {
  apparch::platform::HttpAltSvcCache cache;
  APPARCH_CHECK_EQ(cache.size(1000), std::size_t(0U));
  auto applied = cache.apply(
      "https://EXAMPLE.COM/a",
      "h3=\":8443\"; ma=60, h2=\"edge.example:443\"; ma=60; persist=1", 1000);
  APPARCH_CHECK(applied.ok());
  APPARCH_CHECK_EQ(applied.value(), std::size_t(2U));
  if (!applied.ok()) return;

  const auto h3 = cache.upgrade("https://example.com:443/path?q=1",
                                {"h3", "h2"}, 1000);
  APPARCH_CHECK(h3.has_value());
  if (h3) {
    APPARCH_CHECK_EQ(h3->url, std::string("https://example.com:8443/path?q=1"));
    APPARCH_CHECK_EQ(h3->origin_host, std::string("example.com"));
    APPARCH_CHECK_EQ(h3->origin, std::string("https://example.com:443"));
    APPARCH_CHECK_EQ(h3->service.protocol, std::string("h3"));
  }
  const auto h2 = cache.upgrade("https://example.com/path", {"h2"}, 1000);
  APPARCH_CHECK(h2.has_value());
  if (h2) {
    APPARCH_CHECK_EQ(h2->url, std::string("https://edge.example:443/path"));
    APPARCH_CHECK_EQ(h2->origin_host, std::string("example.com"));
  }
  const auto priority = cache.upgrade("https://example.com/p", {"h2", "h3"}, 1000);
  APPARCH_CHECK(priority.has_value());
  if (priority) {
    APPARCH_CHECK_EQ(priority->service.protocol, std::string("h2"));
  }

  APPARCH_CHECK(
      cache.apply("http://example.com/", "h2c=\":8080\"; ma=60", 1000).ok());
  const auto h2c = cache.upgrade("http://example.com/x", {"h2c"}, 1000);
  APPARCH_CHECK(h2c.has_value());
  if (h2c) {
    APPARCH_CHECK_EQ(h2c->url, std::string("http://example.com:8080/x"));
  }

  // RFC 7838 section 3: a new header replaces all prior ads for that origin.
  auto replaced = cache.apply("https://example.com:443",
                              "h3=\":9443\"; ma=60", 2000);
  APPARCH_CHECK(replaced.ok());
  APPARCH_CHECK_EQ(replaced.value(), std::size_t(1U));
  APPARCH_CHECK_EQ(cache.size(2000), std::size_t(2U));  // https h3 + http h2c
  const auto only_h3 = cache.upgrade("https://example.com/f", {"h2", "h3"}, 2000);
  APPARCH_CHECK(only_h3.has_value());
  if (only_h3) {
    APPARCH_CHECK_EQ(only_h3->url, std::string("https://example.com:9443/f"));
  }

  // Untrusted ads are ignored; 421 responses must not alter the cache.
  auto untrusted = cache.apply("https://example.com", "h3=\":1234\"", 2000,
                               false);
  APPARCH_CHECK(untrusted.ok());
  APPARCH_CHECK_EQ(untrusted.value(), std::size_t(0U));
  HttpResponse misdirected;
  misdirected.status = 421;
  misdirected.headers.push_back({"Alt-Svc", "clear"});
  auto ignored = cache.apply_response("https://example.com", misdirected, 2000);
  APPARCH_CHECK(ignored.ok());
  APPARCH_CHECK_EQ(ignored.value(), std::size_t(0U));
  APPARCH_CHECK_EQ(cache.size(2000), std::size_t(2U));

  // Network change drops non-persistent ads, but clear removes all.
  cache.on_network_change();
  APPARCH_CHECK_EQ(cache.size(2000), std::size_t(0U));
  APPARCH_CHECK(cache.apply("https://example.com",
      "h3=\":8443\"; ma=60; persist=1, h2=\":9443\"; ma=60", 3000).ok());
  HttpResponse with_clear;
  with_clear.status = 200;
  with_clear.headers.push_back({"Alt-Svc", "clear"});
  auto cleared_cache = cache.apply_response("https://example.com", with_clear,
                                            3000);
  APPARCH_CHECK(cleared_cache.ok());
  APPARCH_CHECK_EQ(cleared_cache.value(), std::size_t(0U));
  APPARCH_CHECK_EQ(cache.size(3000), std::size_t(0U));

  auto short_ma = cache.apply("https://example.com", "h3=\":8443\"; ma=10",
                              5000);
  APPARCH_CHECK(short_ma.ok());
  APPARCH_CHECK_EQ(short_ma.value(), std::size_t(1U));
  APPARCH_CHECK_EQ(cache.size(14999), std::size_t(1U));
  APPARCH_CHECK_EQ(cache.size(15000), std::size_t(0U));
  APPARCH_CHECK(!cache.upgrade("https://example.com/x", {"h3"}, 15000).has_value());
}

APPARCH_TEST_CASE("HTTP Alt-Svc discovers an h3 upgrade from response headers") {
  ScriptedHttpServer server;
  APPARCH_CHECK(server.start({
      response(200, "OK", "hello",
               {"Alt-Svc: h3=\":8443\"; ma=3600; persist=1"}),
  }));
  if (!server.port()) return;

  HttpSession session;
  HttpRequest request;
  request.url = base_url(server.port());
  auto fetched = session.request(request);
  APPARCH_CHECK(fetched.ok());
  if (!fetched.ok()) return;
  APPARCH_CHECK_EQ(fetched.value().status, 200);
  const auto values = apparch::platform::http_alt_svc_values(fetched.value());
  APPARCH_CHECK_EQ(values.size(), std::size_t(1U));

  apparch::platform::HttpAltSvcCache cache;
  auto applied = cache.apply_response(base_url(server.port()), fetched.value(),
                                      1000);
  APPARCH_CHECK(applied.ok());
  APPARCH_CHECK_EQ(applied.value(), std::size_t(1U));
  const auto upgraded = cache.upgrade(base_url(server.port()), {"h3"}, 1000);
  APPARCH_CHECK(upgraded.has_value());
  if (upgraded) {
    APPARCH_CHECK_EQ(upgraded->url, std::string("https://127.0.0.1:8443/x"));
    APPARCH_CHECK_EQ(upgraded->origin_host, std::string("127.0.0.1"));
  }
}

APPARCH_TEST_CASE("HTTP entity-tags implement RFC 9110 strong and weak comparison") {
  namespace pf = apparch::platform;
  pf::HttpETag tag;
  APPARCH_CHECK(pf::http_parse_etag("\"abc\"", tag));
  APPARCH_CHECK(!tag.weak && tag.opaque_tag == "abc");
  APPARCH_CHECK(pf::http_parse_etag("  W/\"a,b\\\"c\"  ", tag));
  APPARCH_CHECK(tag.weak && tag.opaque_tag == "a,b\\\"c");
  APPARCH_CHECK(!pf::http_parse_etag("abc", tag));
  APPARCH_CHECK(!pf::http_parse_etag("W/\"unterminated", tag));
  APPARCH_CHECK(!pf::http_parse_etag("\"bad\x01tag\"", tag));

  APPARCH_CHECK(pf::http_etag_strong_compare("\"v1\"", "\"v1\""));
  APPARCH_CHECK(!pf::http_etag_strong_compare("W/\"v1\"", "\"v1\""));
  APPARCH_CHECK(!pf::http_etag_strong_compare("\"v1\"", "W/\"v1\""));
  APPARCH_CHECK(pf::http_etag_weak_compare("W/\"v1\"", "\"v1\""));
  APPARCH_CHECK(!pf::http_etag_weak_compare("\"v1\"", "\"v2\""));

  APPARCH_CHECK(pf::http_if_match_matches("*", "\"v1\""));
  APPARCH_CHECK(pf::http_if_match_matches("\"other\", \"v1\"", "\"v1\""));
  APPARCH_CHECK(!pf::http_if_match_matches("W/\"v1\"", "\"v1\""));
  APPARCH_CHECK(pf::http_if_none_match_matches("W/\"v1\"", "\"v1\""));
  APPARCH_CHECK(pf::http_if_none_match_matches(
      "\"x,y\", \"v2\"", "\"x,y\""));  // comma inside the opaque tag
  APPARCH_CHECK(!pf::http_if_none_match_matches("\"v2\"", "\"v1\""));

  pf::HttpValidators strong;
  strong.etag = "\"v1\"";
  strong.last_modified = "Wed, 21 Oct 2015 07:28:00 GMT";
  APPARCH_CHECK_EQ(pf::http_if_range_validator(strong), std::string("\"v1\""));
  pf::HttpValidators weak = strong;
  weak.etag = "W/\"v1\"";
  APPARCH_CHECK_EQ(pf::http_if_range_validator(weak),
                   strong.last_modified);  // weak ETag is not usable
  APPARCH_CHECK(pf::http_if_range_validator({}).empty());
}

namespace {

// Range/validator-aware file server for disk download tests. Serves a mutable
// body+ETag and honors If-Range, Range and If-None-Match; can inject transient
// 503 failures to exercise retry backoff.
class FileDownloadServer {
 public:
  FileDownloadServer() = default;
  ~FileDownloadServer() { stop(); }
  FileDownloadServer(const FileDownloadServer&) = delete;
  FileDownloadServer& operator=(const FileDownloadServer&) = delete;

  bool start(std::string body, std::string etag = "\"v1\"") {
    body_ = std::move(body);
    etag_ = std::move(etag);
    auto listener = apparch::platform::TcpListener::bind({"127.0.0.1", 0U});
    if (!listener) return false;
    listener_ = std::move(listener.value());
    port_ = listener_->port();
    thread_ = std::thread([this] { serve(); });
    return true;
  }
  int port() const noexcept { return port_; }
  void set_failures(int count) { failures_.store(count); }
  void update(std::string body, std::string etag) {
    body_ = std::move(body);
    etag_ = std::move(etag);
  }
  void stop() {
    if (listener_) listener_->close();
    if (thread_.joinable()) thread_.join();
  }

 private:
  static std::string lower(std::string_view text) {
    std::string out(text);
    for (char& c : out) {
      if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return out;
  }

  void serve() {
    for (;;) {
      auto accepted = listener_->accept(3000);
      if (accepted.status != apparch::platform::AcceptStatus::kAccepted) return;
      auto& channel = *accepted.connection;
      std::string request;
      char buffer[1024];
      while (request.find("\r\n\r\n") == std::string::npos) {
        auto got = channel.receive(buffer, sizeof(buffer), 3000);
        if (got.status != apparch::platform::IoStatus::kOk || got.bytes == 0U) {
          return;
        }
        request.append(buffer, got.bytes);
      }
      const std::string lowered = lower(request);
      if (failures_.fetch_sub(1) > 0) {
        const std::string out =
            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n"
            "Connection: close\r\n\r\n";
        channel.send(out.data(), out.size());
        continue;
      }
      const std::size_t range_pos = lowered.find("range: bytes=");
      const std::size_t if_range_pos = lowered.find("if-range:");
      std::string if_range;
      if (if_range_pos != std::string::npos) {
        const std::size_t eol = request.find("\r\n", if_range_pos);
        const std::size_t colon = request.find(':', if_range_pos);
        if_range = request.substr(colon + 1U,
                                  (eol == std::string::npos ? request.size()
                                                            : eol) -
                                      colon - 1U);
        while (!if_range.empty() && if_range.front() == ' ') {
          if_range.erase(0U, 1U);
        }
      }
      if (range_pos != std::string::npos && !if_range.empty() &&
          if_range != etag_) {
        // Validator changed: ignore Range and send the full new body.
        const std::string out =
            "HTTP/1.1 200 OK\r\nContent-Length: " +
            std::to_string(body_.size()) + "\r\nETag: " + etag_ +
            "\r\nConnection: close\r\n\r\n" + body_;
        channel.send(out.data(), out.size());
        continue;
      }
      if (range_pos != std::string::npos) {
        const std::size_t begin = range_pos + std::string("range: bytes=").size();
        const std::size_t dash = lowered.find('-', begin);
        const std::size_t first = static_cast<std::size_t>(
            std::strtoul(request.substr(begin, dash - begin).c_str(),
                         nullptr, 10));
        if (first >= body_.size()) {
          const std::string out =
              "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 0\r\n"
              "Connection: close\r\n\r\n";
          channel.send(out.data(), out.size());
          continue;
        }
        const std::string slice = body_.substr(first);
        const std::string out =
            "HTTP/1.1 206 Partial Content\r\nContent-Length: " +
            std::to_string(slice.size()) + "\r\nContent-Range: bytes " +
            std::to_string(first) + "-" + std::to_string(body_.size() - 1U) +
            "/" + std::to_string(body_.size()) + "\r\nETag: " + etag_ +
            "\r\nConnection: close\r\n\r\n" + slice;
        channel.send(out.data(), out.size());
        continue;
      }
      if (lowered.find("if-none-match: " + lower(etag_)) !=
          std::string::npos) {
        const std::string out =
            "HTTP/1.1 304 Not Modified\r\nETag: " + etag_ +
            "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        channel.send(out.data(), out.size());
        continue;
      }
      const std::string out =
          "HTTP/1.1 200 OK\r\nContent-Length: " +
          std::to_string(body_.size()) + "\r\nETag: " + etag_ +
          "\r\nConnection: close\r\n\r\n" + body_;
      channel.send(out.data(), out.size());
    }
  }

  std::string body_;
  std::string etag_ = "\"v1\"";
  std::atomic<int> failures_{0};
  std::unique_ptr<apparch::platform::TcpListener> listener_;
  int port_ = 0;
  std::thread thread_;
};

std::string read_text_file(const std::filesystem::path& path) {
  std::ifstream input(path, std::ios::binary);
  return std::string(std::istreambuf_iterator<char>(input),
                     std::istreambuf_iterator<char>());
}

}  // namespace

APPARCH_TEST_CASE("HTTP file download streams, resumes and verifies SHA-256") {
  namespace pf = apparch::platform;
  namespace fs = std::filesystem;
  const std::string body = std::string(4000U, 'm') + "END";
  const std::string digest = apparch::foundation::sha256_hex(body);
  const fs::path dir = fs::temp_directory_path() / "apparch-file-download";
  fs::create_directories(dir);
  const fs::path destination = dir / "payload.bin";
  const fs::path part_path = fs::path(destination.string() + ".part");
  fs::remove(destination);
  fs::remove(part_path);

  FileDownloadServer server;
  APPARCH_CHECK(server.start(body));
  if (!server.port()) return;
  HttpRequest request;
  request.url = base_url(server.port());
  pf::HttpFileDownloadOptions options;
  options.expected_size = body.size();
  options.expected_sha256 = digest;
  options.retry.sleep = [](int) {};
  HttpSession session;

  // A transient 503 is retried before the body is streamed to .part.
  server.set_failures(1);
  auto fresh = pf::http_download_to_file(session, request, destination,
                                         options);
  APPARCH_CHECK(fresh.ok());
  if (fresh.ok()) {
    APPARCH_CHECK_EQ(fresh.value().total_size,
                     static_cast<std::uint64_t>(body.size()));
    APPARCH_CHECK_EQ(fresh.value().requests, 2U);
    APPARCH_CHECK_EQ(fresh.value().validators.etag, std::string("\"v1\""));
    APPARCH_CHECK(!fresh.value().resumed);
    APPARCH_CHECK_EQ(read_text_file(destination), body);
    APPARCH_CHECK(!fs::exists(part_path));
  }

  // A complete destination with matching expected_size/SHA-256 is reused.
  auto cached = pf::http_download_to_file(session, request, destination,
                                          options);
  APPARCH_CHECK(cached.ok() && cached.value().already_complete &&
                cached.value().requests == 0U);

  // Simulate an interrupted download: destination absent, .part has a prefix.
  fs::remove(destination);
  const std::size_t prefix = 1500U;
  {
    std::ofstream out(part_path, std::ios::binary | std::ios::trunc);
    out.write(body.data(), static_cast<std::streamsize>(prefix));
  }
  options.validators = {"\"v1\"", ""};
  auto resumed = pf::http_download_to_file(session, request, destination,
                                           options);
  APPARCH_CHECK(resumed.ok());
  if (resumed.ok()) {
    APPARCH_CHECK(resumed.value().resumed);
    APPARCH_CHECK_EQ(resumed.value().bytes_downloaded,
                     static_cast<std::uint64_t>(body.size() - prefix));
    APPARCH_CHECK_EQ(resumed.value().total_size,
                     static_cast<std::uint64_t>(body.size()));
    APPARCH_CHECK_EQ(read_text_file(destination), body);
  }

  // ETag changes while a .part exists: If-Range mismatch forces a full 200.
  fs::remove(destination);
  {
    std::ofstream out(part_path, std::ios::binary | std::ios::trunc);
    out.write(body.data(), 1000);
  }
  const std::string body2 = std::string(2500U, 'n') + "NEW";
  server.update(body2, "\"v2\"");
  pf::HttpFileDownloadOptions options2;
  options2.validators = {"\"v1\"", ""};
  options2.retry.sleep = [](int) {};
  auto refreshed = pf::http_download_to_file(session, request,
                                             destination, options2);
  APPARCH_CHECK(refreshed.ok());
  if (refreshed.ok()) {
    APPARCH_CHECK(!refreshed.value().resumed);
    APPARCH_CHECK_EQ(refreshed.value().bytes_downloaded,
                     static_cast<std::uint64_t>(body2.size()));
    APPARCH_CHECK_EQ(read_text_file(destination), body2);
    APPARCH_CHECK_EQ(refreshed.value().validators.etag, std::string("\"v2\""));
  }

  // SHA-256 mismatch rejects the download and cleans up the .part file.
  server.update(body2, "\"v2\"");
  fs::remove(destination);
  fs::remove(part_path);
  pf::HttpFileDownloadOptions bad_hash;
  bad_hash.expected_sha256 = std::string(64U, '0');
  bad_hash.retry.sleep = [](int) {};
  auto rejected = pf::http_download_to_file(session, request,
                                            destination, bad_hash);
  APPARCH_CHECK(!rejected.ok());
  APPARCH_CHECK(!fs::exists(part_path));
  APPARCH_CHECK(!fs::exists(destination));
  server.stop();
}
