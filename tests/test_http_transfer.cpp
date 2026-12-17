// HTTP caching, retry and parallel range helpers exercised against scripted
// loopback servers. The retry sleep is injected so tests never really wait.
#include "support/test_helpers.hpp"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "foundation/diagnostics/test.hpp"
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
