// Web-layer authorisation tests: token resolution, per-endpoint permissions,
// audit entries and backwards compatibility with the shared bearer token.
#include "application/auth.hpp"
#include "application/net_console.hpp"
#include "foundation/diagnostics/test.hpp"
#include "foundation/system/config.hpp"
#include "foundation/system/file.hpp"
#include "foundation/text/json.hpp"
#include "platform/http.hpp"
#include "platform/secret_store.hpp"
#include "ui/web/web_console.hpp"

#include <chrono>
#include <filesystem>
#include <string>

namespace {

using apparch::application::hash_password;
using apparch::foundation::Config;
using apparch::foundation::JsonValue;
using apparch::platform::HttpRequest;
using apparch::platform::HttpResponse;

std::filesystem::path temp_users_file() {
  const auto stamp =
      std::chrono::steady_clock::now().time_since_epoch().count();
  return std::filesystem::temp_directory_path() /
         ("apparch_web_auth_" + std::to_string(stamp) + ".ini");
}

std::filesystem::path write_two_users() {
  auto admin = hash_password("adminpw", 1000);
  auto viewer = hash_password("viewpw", 1000);
  if (!admin.ok() || !viewer.ok()) return {};
  Config config;
  config.set("users", "admin,viewer");
  config.set("user.admin.role", "admin");
  config.set("user.admin.enabled", "1");
  config.set("user.admin.hash", admin.value());
  config.set("user.viewer.role", "viewer");
  config.set("user.viewer.enabled", "1");
  config.set("user.viewer.hash", viewer.value());
  const auto path = temp_users_file();
  if (!config.save(path)) return {};
  return path;
}

HttpResponse call(const std::string& base, const std::string& method,
                  const std::string& target, const std::string& token = {},
                  const std::string& body = {}) {
  HttpRequest request;
  request.method = method;
  request.url = base + target;
  if (!token.empty()) {
    request.headers.push_back({"X-AppArch-Token", token});
  }
  if (!body.empty()) {
    request.body = body;
    request.headers.push_back({"Content-Type", "application/json"});
  }
  auto result = apparch::platform::http_request(request);
  return result ? result.value() : HttpResponse{};
}

std::string login_token(const std::string& base, const std::string& user,
                        const std::string& password) {
  const std::string body = "{\"user\":\"" + user + "\",\"password\":\"" +
                           password + "\"}";
  auto response = call(base, "POST", "/api/login", {}, body);
  auto parsed = JsonValue::parse(response.body);
  if (!parsed.ok()) return {};
  return parsed.value()["token"].as_string();
}

}  // namespace

APPARCH_TEST_CASE("metrics pull endpoint exposes Prometheus text with view permission") {
  const auto users_path = write_two_users();
  APPARCH_CHECK(!users_path.empty());
  if (users_path.empty()) return;
  apparch::foundation::MetricsRegistry metrics;
  metrics.increment("web_requests_total", {{"route", "view"}}, 7);
  apparch::application::NetConsole console;
  apparch::ui::WebConsoleOptions options;
  options.auth_users_path = users_path;
  options.metrics = &metrics;
  apparch::ui::WebConsoleServer server(console);
  const auto started = server.start(options);
  APPARCH_CHECK(started.ok());
  if (!started.ok()) {
    std::filesystem::remove(users_path);
    return;
  }
  const std::string base =
      "http://127.0.0.1:" + std::to_string(server.port());
  APPARCH_CHECK_EQ(call(base, "GET", "/api/metrics").status, 401);
  const std::string viewer_token = login_token(base, "viewer", "viewpw");
  APPARCH_CHECK(!viewer_token.empty());
  auto response = call(base, "GET", "/api/metrics", viewer_token);
  APPARCH_CHECK_EQ(response.status, 200);
  APPARCH_CHECK(response.body.find("# TYPE web_requests_total counter") !=
                std::string::npos);
  APPARCH_CHECK(response.body.find(
                    "web_requests_total{route=\"view\"} 7\n") !=
                std::string::npos);
  server.stop();
  std::filesystem::remove(users_path);
}

APPARCH_TEST_CASE("login sessions survive a restart without clear-text tokens") {
  if (!apparch::platform::secret_store_available()) return;
  const auto users_path = write_two_users();
  APPARCH_CHECK(!users_path.empty());
  if (users_path.empty()) return;
  const auto sessions_path = std::filesystem::temp_directory_path() /
      ("apparch_sessions_" +
       std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) +
       ".json");
  std::filesystem::remove(sessions_path);

  apparch::application::NetConsole console;
  apparch::ui::WebConsoleOptions options;
  options.auth_users_path = users_path;
  options.session_path = sessions_path;
  std::string token;
  {
    apparch::ui::WebConsoleServer server(console);
    const auto started = server.start(options);
    APPARCH_CHECK(started.ok());
    if (started.ok()) {
      const std::string base =
          "http://127.0.0.1:" + std::to_string(server.port());
      token = login_token(base, "admin", "adminpw");
      APPARCH_CHECK(!token.empty());
    }
  }
  if (token.empty()) {
    std::filesystem::remove(users_path);
    std::filesystem::remove(sessions_path);
    return;
  }

  // The persisted file must not contain the bearer token in clear text.
  auto content = apparch::foundation::read_file(sessions_path);
  APPARCH_CHECK(content.ok());
  if (content.ok()) {
    APPARCH_CHECK(content.value().find(token) == std::string::npos);
    APPARCH_CHECK(content.value().find("\"token\"") != std::string::npos);
  }

  {
    apparch::ui::WebConsoleServer server(console);
    const auto started = server.start(options);
    APPARCH_CHECK(started.ok());
    if (started.ok()) {
      const std::string base =
          "http://127.0.0.1:" + std::to_string(server.port());
      APPARCH_CHECK_EQ(call(base, "GET", "/api/view", token).status, 200);
      APPARCH_CHECK_EQ(call(base, "GET", "/api/identity", token).status, 200);
    }
  }
  std::filesystem::remove(users_path);
  std::filesystem::remove(sessions_path);
}

APPARCH_TEST_CASE("user database login enforces roles and writes audits") {
  const auto users_path = write_two_users();
  APPARCH_CHECK(!users_path.empty());
  if (users_path.empty()) return;
  apparch::application::NetConsole console;
  apparch::ui::WebConsoleServer server(console);
  apparch::ui::WebConsoleOptions options;
  options.auth_users_path = users_path;
  const auto started = server.start(options);
  APPARCH_CHECK(started.ok());
  if (!started.ok()) {
    std::filesystem::remove(users_path);
    return;
  }
  const std::string base =
      "http://127.0.0.1:" + std::to_string(server.port());

  // No token at all is rejected before dispatch.
  APPARCH_CHECK_EQ(call(base, "GET", "/api/view").status, 401);
  // A wrong password is a 200 with ok=false, so the page can show a message.
  auto bad = call(base, "POST", "/api/login", {},
                  "{\"user\":\"admin\",\"password\":\"wrong\"}");
  auto bad_json = JsonValue::parse(bad.body);
  APPARCH_CHECK(bad_json.ok());
  if (bad_json.ok()) {
    APPARCH_CHECK(!bad_json.value()["ok"].as_bool(true));
  }

  const std::string viewer_token = login_token(base, "viewer", "viewpw");
  APPARCH_CHECK(!viewer_token.empty());
  // A viewer can read but cannot act, audit or manage users.
  APPARCH_CHECK_EQ(call(base, "GET", "/api/view", viewer_token).status, 200);
  APPARCH_CHECK_EQ(call(base, "GET", "/api/identity", viewer_token).status, 200);
  APPARCH_CHECK_EQ(call(base, "POST", "/api/action", viewer_token,
                        "{\"action\":\"send_text\",\"text\":\"hi\"}")
                       .status,
                   403);
  APPARCH_CHECK_EQ(call(base, "GET", "/api/audit", viewer_token).status, 403);
  APPARCH_CHECK_EQ(call(base, "GET", "/api/users", viewer_token).status, 403);

  const std::string admin_token = login_token(base, "admin", "adminpw");
  APPARCH_CHECK(!admin_token.empty());
  auto identity = call(base, "GET", "/api/identity", admin_token);
  auto identity_json = JsonValue::parse(identity.body);
  APPARCH_CHECK(identity_json.ok());
  if (identity_json.ok()) {
    APPARCH_CHECK_EQ(identity_json.value()["user"].as_string(),
                     std::string("admin"));
    APPARCH_CHECK_EQ(identity_json.value()["role"].as_string(),
                     std::string("admin"));
    APPARCH_CHECK(identity_json.value()["permissions"].as_string().find("admin") !=
                  std::string::npos);
  }

  auto audit = call(base, "GET", "/api/audit", admin_token);
  APPARCH_CHECK_EQ(audit.status, 200);
  auto audit_json = JsonValue::parse(audit.body);
  APPARCH_CHECK(audit_json.ok());
  if (audit_json.ok()) {
    const auto& entries = audit_json.value()["entries"];
    bool saw_denied_action = false;
    for (std::size_t i = 0; i < entries.size(); ++i) {
      const auto& entry = entries[i];
      if (!entry["allowed"].as_bool(true) &&
          entry["action"].as_string() == "action") {
        saw_denied_action = true;
      }
    }
    APPARCH_CHECK(saw_denied_action);
  }

  auto users = call(base, "GET", "/api/users", admin_token);
  APPARCH_CHECK_EQ(users.status, 200);
  // The hash must never reach the browser, not even as a digest.
  APPARCH_CHECK(users.body.find("password_hash") == std::string::npos);
  APPARCH_CHECK(users.body.find("pbkdf2-sha256") == std::string::npos);

  // Logging out revokes only that session.
  APPARCH_CHECK_EQ(
      call(base, "POST", "/api/logout", viewer_token, "{}").status, 200);
  APPARCH_CHECK_EQ(call(base, "GET", "/api/view", viewer_token).status, 401);
  APPARCH_CHECK_EQ(call(base, "GET", "/api/view", admin_token).status, 200);

  server.stop();
  std::filesystem::remove(users_path);
}

APPARCH_TEST_CASE("legacy shared token keeps admin access") {
  apparch::application::NetConsole console;
  apparch::ui::WebConsoleServer server(console);
  apparch::ui::WebConsoleOptions options;
  options.auth_token = "shared-secret";
  const auto started = server.start(options);
  APPARCH_CHECK(started.ok());
  if (!started.ok()) return;
  const std::string base =
      "http://127.0.0.1:" + std::to_string(server.port());

  APPARCH_CHECK_EQ(call(base, "GET", "/api/view").status, 401);
  APPARCH_CHECK_EQ(call(base, "GET", "/api/view", "wrong").status, 401);
  auto identity = call(base, "GET", "/api/identity", options.auth_token);
  auto parsed = JsonValue::parse(identity.body);
  APPARCH_CHECK(parsed.ok());
  if (parsed.ok()) {
    APPARCH_CHECK(parsed.value()["bearer"].as_bool());
    APPARCH_CHECK_EQ(parsed.value()["role"].as_string(), std::string("admin"));
  }
  APPARCH_CHECK_EQ(call(base, "POST", "/api/action", options.auth_token,
                        "{\"action\":\"set_download_directory\",\"path\":\"\"}")
                       .status,
                   200);
  server.stop();
}

APPARCH_TEST_CASE("user management requires admin and persists hashes") {
  const auto users_path = temp_users_file();
  std::filesystem::remove(users_path);
  {
    Config config;
    config.set("users", "admin");
    auto hash = hash_password("adminpw", 1000);
    APPARCH_CHECK(hash.ok());
    if (!hash.ok()) return;
    config.set("user.admin.role", "admin");
    config.set("user.admin.enabled", "1");
    config.set("user.admin.hash", hash.value());
    APPARCH_CHECK(config.save(users_path));
  }
  apparch::application::NetConsole console;
  apparch::ui::WebConsoleServer server(console);
  apparch::ui::WebConsoleOptions options;
  options.auth_users_path = users_path;
  const auto started = server.start(options);
  APPARCH_CHECK(started.ok());
  if (!started.ok()) {
    std::filesystem::remove(users_path);
    return;
  }
  const std::string base =
      "http://127.0.0.1:" + std::to_string(server.port());
  const std::string admin_token = login_token(base, "admin", "adminpw");
  APPARCH_CHECK(!admin_token.empty());

  auto added = call(base, "POST", "/api/users", admin_token,
                    "{\"action\":\"add\",\"name\":\"ops\","
                    "\"role\":\"operator\",\"password\":\"opspw\"}");
  APPARCH_CHECK_EQ(added.status, 200);
  // The new user can act but cannot view the audit log.
  const std::string ops_token = login_token(base, "ops", "opspw");
  APPARCH_CHECK(!ops_token.empty());
  APPARCH_CHECK_EQ(call(base, "POST", "/api/action", ops_token,
                        "{\"action\":\"send_text\",\"text\":\"hi\"}")
                       .status,
                   200);
  APPARCH_CHECK_EQ(call(base, "GET", "/api/audit", ops_token).status, 403);

  // A role change takes effect on the next request with the same session.
  APPARCH_CHECK_EQ(call(base, "POST", "/api/users", admin_token,
                        "{\"action\":\"role\",\"name\":\"ops\","
                        "\"role\":\"viewer\"}")
                       .status,
                   200);
  APPARCH_CHECK_EQ(call(base, "POST", "/api/action", ops_token,
                        "{\"action\":\"send_text\",\"text\":\"hi\"}")
                       .status,
                   403);

  server.stop();
  // Reload from disk to prove /api/users wrote the PBKDF2 hash, not plaintext.
  auto loaded = Config::load(users_path);
  APPARCH_CHECK(loaded.ok());
  if (loaded.ok()) {
    const std::string hash = loaded.value().get("user.ops.hash", "");
    APPARCH_CHECK(hash.find("pbkdf2-sha256$") == 0U);
  }
  std::filesystem::remove(users_path);
}
