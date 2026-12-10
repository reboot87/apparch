#pragma once

// TLS is an optional platform backend. Public interfaces stay free of OpenSSL
// or SChannel types, so callers only see the same ByteChannel they already
// use for plaintext TCP and local pipes.

#include <memory>
#include <string>

#include "foundation/core/result.hpp"
#include "platform/socket.hpp"

namespace apparch::platform {

enum class TlsMode { kClient, kServer };

struct TlsOptions {
  // Client: verify the certificate chain and the host name. Never turn this
  // off for production traffic; it exists for local self-signed fixtures.
  bool verify_peer = true;
  std::string server_name;  // SNI and host-name check; defaults to peer host
  std::string ca_file;      // empty means the system trust store
  std::string cert_file;    // server certificate / client certificate
  std::string key_file;     // private key for cert_file
  // In-memory PEM alternative for embedded certificates and tests. File paths
  // take precedence when both are supplied.
  std::string certificate_pem;
  std::string private_key_pem;
  int handshake_timeout_ms = 5000;
};

// A ByteChannel whose send/receive methods are TLS records over a transport
// channel. The underlying descriptor stays visible to IoReactor.
class TlsChannel : public ByteChannel {};

// True when a real TLS backend was compiled in. A "false" build returns
// kNotConfigured from wrap_client/wrap_server instead of falling back to
// plaintext.
bool tls_available() noexcept;
const char* tls_backend_name() noexcept;

foundation::Result<std::unique_ptr<TlsChannel>> tls_wrap(
    std::unique_ptr<ByteChannel> transport, TlsMode mode,
    const TlsOptions& options);

inline foundation::Result<std::unique_ptr<TlsChannel>> tls_wrap_client(
    std::unique_ptr<ByteChannel> transport, const TlsOptions& options) {
  return tls_wrap(std::move(transport), TlsMode::kClient, options);
}

inline foundation::Result<std::unique_ptr<TlsChannel>> tls_wrap_server(
    std::unique_ptr<ByteChannel> transport, const TlsOptions& options) {
  return tls_wrap(std::move(transport), TlsMode::kServer, options);
}

}  // namespace apparch::platform
