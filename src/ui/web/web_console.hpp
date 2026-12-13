#pragma once

// Browser front end for the network console. The server binds to loopback by
// default and only exposes the application layer's NetView plus a small set of
// commands. No protocol framing, authentication or transfer logic lives here:
// JSON is produced from NetView and commands call the same NetConsole methods
// the Win32 view uses.

#include <cstdint>
#include <memory>
#include <string>

#include "application/net_console.hpp"
#include "foundation/core/result.hpp"

namespace apparch::ui {

struct WebConsoleOptions {
  std::string host = "127.0.0.1";
  std::uint16_t port = 0;  // 0 asks the OS for a free port
  int receive_timeout_ms = 250;
  // Path of the ini file used by /api/config. Empty disables persistence.
  std::string config_path;
  // Shared secret for /api/* requests. Loopback bindings may leave it empty
  // for zero-config local use; non-loopback bindings must provide one.
  // Clients send it in the X-AppArch-Token header; the embedded page asks for
  // it and keeps it in sessionStorage.
  std::string auth_token;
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
