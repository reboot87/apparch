// Browser front-end tests. The page is deliberately thin, so what matters is
// the loopback HTTP contract: view JSON is produced from the real NetConsole
// and actions reach the same application layer the native GUI uses.
#include "application/net_console.hpp"
#include "foundation/diagnostics/test.hpp"
#include "foundation/text/json.hpp"
#include "platform/http.hpp"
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
