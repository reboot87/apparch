// Browser front-end tests. The page is deliberately thin, so what matters is
// the loopback HTTP contract: view JSON is produced from the real NetConsole
// and actions reach the same application layer the native GUI uses.
#include "application/net_console.hpp"
#include "foundation/diagnostics/test.hpp"
#include "foundation/text/json.hpp"
#include "platform/http.hpp"
#include "platform/socket.hpp"
#include "ui/web/web_console.hpp"

#include <chrono>
#include <thread>

namespace {

std::string json_text(const apparch::foundation::JsonValue& root,
                      const char* key) {
  return root[key].as_string();
}

}  // namespace

APPARCH_TEST_CASE("web console serves a page and a live view over HTTP") {
  apparch::application::NetConsole console;
  apparch::ui::WebConsoleServer server(console);
  apparch::ui::WebConsoleOptions options;
  options.host = "127.0.0.1";
  const auto started = server.start(options);
  APPARCH_CHECK(started.ok());
  if (!started.ok()) return;
  APPARCH_CHECK(server.port() != 0);

  const std::string base =
      "http://127.0.0.1:" + std::to_string(server.port());
  apparch::platform::HttpRequest page;
  page.url = base + "/";
  const auto html = apparch::platform::http_request(page);
  APPARCH_CHECK(html.ok());
  if (html.ok()) {
    APPARCH_CHECK(html.value().body.find("apparch 网络控制台") !=
                  std::string::npos);
    APPARCH_CHECK(html.value().body.find("/api/view") != std::string::npos);
  }

  apparch::platform::HttpRequest view;
  view.url = base + "/api/view";
  const auto response = apparch::platform::http_request(view);
  APPARCH_CHECK(response.ok());
  if (response.ok()) {
    auto parsed = apparch::foundation::JsonValue::parse(response.value().body);
    APPARCH_CHECK(parsed.ok());
    if (parsed.ok()) {
      APPARCH_CHECK_EQ(json_text(parsed.value()["view"], "transport"),
                       std::string("none"));
      APPARCH_CHECK(parsed.value()["view"].is_object());
      APPARCH_CHECK(parsed.value()["view"]["peers"].is_array());
    }
  }
  server.stop();
  APPARCH_CHECK(!server.running());
}

APPARCH_TEST_CASE("web console forwards commands to the application layer") {
  apparch::application::NetConsole console;
  apparch::ui::WebConsoleServer server(console);
  apparch::ui::WebConsoleOptions options;
  const auto started = server.start(options);
  APPARCH_CHECK(started.ok());
  if (!started.ok()) return;
  const std::string base =
      "http://127.0.0.1:" + std::to_string(server.port());

  apparch::platform::HttpRequest listen;
  listen.method = "POST";
  listen.url = base + "/api/action";
  listen.body = R"JSON({"action":"listen_tcp","host":"127.0.0.1","port":0})JSON";
  const auto accepted = apparch::platform::http_request(listen);
  APPARCH_CHECK(accepted.ok());
  if (accepted.ok()) {
    auto parsed = apparch::foundation::JsonValue::parse(accepted.value().body);
    APPARCH_CHECK(parsed.ok());
    if (parsed.ok()) APPARCH_CHECK(parsed.value()["ok"].as_bool());
  }

  bool listening = false;
  for (int attempt = 0; attempt < 50; ++attempt) {
    if (console.view().listening) {
      listening = true;
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }
  APPARCH_CHECK(listening);

  apparch::platform::HttpRequest stop;
  stop.method = "POST";
  stop.url = base + "/api/action";
  stop.body = R"JSON({"action":"stop"})JSON";
  APPARCH_CHECK(apparch::platform::http_request(stop).ok());
  for (int attempt = 0; attempt < 50; ++attempt) {
    if (!console.view().listening) break;
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }
  APPARCH_CHECK(!console.view().listening);
  server.stop();
}

APPARCH_TEST_CASE("web console API requires a token when one is configured") {
  apparch::application::NetConsole console;
  apparch::ui::WebConsoleServer server(console);
  apparch::ui::WebConsoleOptions options;
  options.auth_token = "local-secret";
  const auto started = server.start(options);
  APPARCH_CHECK(started.ok());
  if (!started.ok()) return;
  const std::string base =
      "http://127.0.0.1:" + std::to_string(server.port());

  apparch::platform::HttpRequest unauthorized;
  unauthorized.url = base + "/api/view";
  const auto denied = apparch::platform::http_request(unauthorized);
  APPARCH_CHECK(denied.ok());
  if (denied.ok()) APPARCH_CHECK_EQ(denied.value().status, 401);

  apparch::platform::HttpRequest authorized;
  authorized.url = base + "/api/view";
  authorized.headers.push_back({"X-AppArch-Token", options.auth_token});
  const auto allowed = apparch::platform::http_request(authorized);
  APPARCH_CHECK(allowed.ok());
  if (allowed.ok()) APPARCH_CHECK_EQ(allowed.value().status, 200);

  apparch::platform::HttpRequest page;
  page.url = base + "/";
  const auto html = apparch::platform::http_request(page);
  APPARCH_CHECK(html.ok());
  if (html.ok()) {
    APPARCH_CHECK(html.value().body.find("local-secret") ==
                  std::string::npos);
    APPARCH_CHECK(html.value().body.find("AUTH_REQUIRED=true") !=
                  std::string::npos);
  }
  server.stop();
}

APPARCH_TEST_CASE("web console refuses non-loopback binding without a token") {
  apparch::application::NetConsole console;
  apparch::ui::WebConsoleServer server(console);
  apparch::ui::WebConsoleOptions options;
  options.host = "0.0.0.0";
  const auto started = server.start(options);
  APPARCH_CHECK(!started.ok());
  APPARCH_CHECK(!server.running());
}

APPARCH_TEST_CASE("web console streams view updates over SSE") {
  apparch::application::NetConsole console;
  apparch::ui::WebConsoleServer server(console);
  apparch::ui::WebConsoleOptions options;
  options.auth_token = "sse-secret";
  const auto started = server.start(options);
  APPARCH_CHECK(started.ok());
  if (!started.ok()) return;

  auto link = apparch::platform::tcp_connect(
      {"127.0.0.1", server.port()}, 3000);
  APPARCH_CHECK(link.ok());
  if (!link.ok()) {
    server.stop();
    return;
  }
  const std::string request =
      "GET /api/events HTTP/1.1\r\n"
      "Host: 127.0.0.1\r\n"
      "X-AppArch-Token: sse-secret\r\n\r\n";
  APPARCH_CHECK(link.value()
                    ->send(request.data(), request.size())
                    .ok());

  std::string response;
  char buffer[2048];
  for (int attempt = 0; attempt < 20; ++attempt) {
    const auto read =
        link.value()->receive(buffer, sizeof(buffer), 500);
    if (read.status == apparch::platform::IoStatus::kOk && read.bytes > 0U) {
      response.append(buffer, read.bytes);
    }
    if (response.find("event: view") != std::string::npos &&
        response.find("\"transport\":\"none\"") != std::string::npos) {
      break;
    }
  }
  APPARCH_CHECK(response.find("text/event-stream") != std::string::npos);
  APPARCH_CHECK(response.find("event: view") != std::string::npos);
  APPARCH_CHECK(response.find("\"transport\":\"none\"") != std::string::npos);
  link.value()->close();
  server.stop();
}
