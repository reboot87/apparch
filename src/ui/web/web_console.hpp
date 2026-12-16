#pragma once

// Browser front end for the network console. The server binds to loopback by
// default and only exposes the application layer's NetView plus a small set of
// commands. No protocol framing or transfer logic lives here: JSON is produced
// from NetView and commands call the same NetConsole methods the Win32 view
// uses. Authentication and authorisation are delegated to application/auth.

#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>

#include "application/auth.hpp"
#include "application/net_console.hpp"
#include "foundation/core/result.hpp"
#include "foundation/diagnostics/metrics.hpp"

namespace apparch::ui {

struct WebConsoleOptions {
  std::string host = "127.0.0.1";
  std::uint16_t port = 0;  // 0 asks the OS for a free port
  int receive_timeout_ms = 250;
  // Path of the ini file used by /api/config. Empty disables persistence.
  std::string config_path;
  // Shared bearer secret for /api/* requests. Loopback bindings may leave it
  // empty for zero-config local use; non-loopback bindings must provide one.
  // It maps to an admin identity for backwards compatibility. Clients send it
  // in the X-AppArch-Token header; the embedded page asks for it and keeps it
  // in sessionStorage.
  std::string auth_token;
  // Optional user directory (ini, never stores plaintext). When set, POST
  // /api/login exchanges user+password for a session token and every endpoint
  // is checked against that user's permissions. auth_token keeps working as
  // an admin fallback. Empty means the legacy shared-secret mode.
  std::filesystem::path auth_users_path;
  // Optional sink for audit records; without it the in-memory /api/audit ring
  // is the only copy. Lifetime is owned by the caller.
  foundation::LoggerPtr auth_logger;
  // Optional metrics source exposed at GET /api/metrics in Prometheus text
  // format (requires kView). Lifetime is owned by the caller; when unset the
  // endpoint returns an empty document.
  foundation::MetricsRegistry* metrics = nullptr;
  // Session lifetime. Tokens are in-memory only unless session_path is set.
  std::int64_t session_ttl_seconds = application::kDefaultSessionTtlSeconds;
  // Optional file that keeps login sessions alive across a process restart.
  // Tokens are encrypted with platform::protect_secret before being written,
  // so the file never contains a usable bearer token in clear text. Setting a
  // path on a platform without an OS secret store returns kUnsupported from
  // start(); leaving it empty keeps the purely in-memory behaviour.
  std::filesystem::path session_path;
  // Optional HTTPS listener. A non-loopback binding must enable TLS; bind to
  // loopback and use a reverse proxy or SSH tunnel when TLS is terminated
  // elsewhere. PEM fields work with OpenSSL; PFX works with SChannel.
  bool tls_enabled = false;
  std::string tls_cert_file;
  std::string tls_key_file;
  std::string tls_certificate_pem;
  std::string tls_private_key_pem;
  std::string tls_pfx_file;
  std::string tls_pfx_password;
};

class WebConsoleServer final {
 public:
  explicit WebConsoleServer(application::NetConsole& console);
  ~WebConsoleServer();

  WebConsoleServer(const WebConsoleServer&) = delete;
  WebConsoleServer& operator=(const WebConsoleServer&) = delete;

  // Binds immediately and starts the serving thread. `options.port` is the
  // requested port; view().port / port() reports the effective one.
  foundation::Result<void> start(const WebConsoleOptions& options);
  void stop();

  std::uint16_t port() const noexcept;
  bool running() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace apparch::ui
