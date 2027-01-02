#pragma once

// TLS is an optional platform backend. Public interfaces stay free of OpenSSL
// or SChannel types, so callers only see the same ByteChannel they already
// use for plaintext TCP and local pipes.

#include <memory>
#include <string>
#include <vector>

#include "foundation/core/result.hpp"
#include "platform/socket.hpp"

namespace apparch::platform {

enum class TlsMode { kClient, kServer };

// Revocation handling for the verified peer chain. kBestEffort accepts a
// peer when CRL/OCSP information is unavailable; kRequired rejects it. Pin
// checks are independent of this policy and still apply when verify_peer is
// disabled for a self-signed fixture.
enum class TlsRevocationPolicy { kOff, kBestEffort, kRequired };

// Opaque session state carried between handshakes. SChannel keeps its cache
// inside the OS, so `ticket` is empty for that backend and resumption happens
// automatically for the same process/credential/server name.
struct TlsSession {
  std::string backend;
  std::string ticket;  // opaque bytes; may contain NUL
  bool empty() const noexcept { return ticket.empty(); }
};

struct TlsOptions {
  // Client: verify the server certificate chain and host name. Server: when
  // request_client_cert is set, verify the client certificate chain. Never
  // turn this off for production traffic; it exists for local self-signed
  // fixtures.
  bool verify_peer = true;
  std::string server_name;  // SNI and host-name check; defaults to peer host
  // Server mode: ask for a client certificate. The certificate is required;
  // verify_peer decides whether its chain must validate.
  bool request_client_cert = false;
  // OpenSSL only: empty means the system trust store. SChannel always uses
  // the Windows trust store.
  std::string ca_file;
  // In-memory PEM trust anchor. OpenSSL adds it to the verify store; SChannel
  // uses it as an in-process root store instead of the machine trust store.
  std::string ca_certificate_pem;
  std::string cert_file;    // server certificate / client certificate
  std::string key_file;     // private key for cert_file
  // In-memory PEM alternative for embedded certificates and tests. File paths
  // take precedence when both are supplied.
  std::string certificate_pem;
  std::string private_key_pem;
  // PKCS#12 alternative used by the native Windows SChannel backend, which
  // cannot consume a detached PEM key. `certificate_pfx` is the raw blob;
  // `certificate_pfx_file` is read when `certificate_pfx` is empty. Both are
  // ignored by the OpenSSL backend, which keeps using the PEM fields above.
  std::string certificate_pfx;
  std::string certificate_pfx_file;
  std::string pfx_password;
  // Lower-case SHA-256 hex pins for the peer leaf. Certificate pins hash the
  // DER certificate; public-key pins hash DER SubjectPublicKeyInfo, so a
  // renewal with the same key keeps working. Colons and dashes are ignored.
  std::vector<std::string> pinned_certificate_sha256;
  std::vector<std::string> pinned_public_key_sha256;
  // PEM CRL file loaded into the OpenSSL verify store. SChannel uses the
  // Windows cache/AIA instead. OpenSSL also requests OCSP stapling when the
  // policy is not kOff; a missing staple is accepted only in kBestEffort.
  std::string crl_file;
  TlsRevocationPolicy revocation_policy = TlsRevocationPolicy::kOff;
  // Server-side OCSP staple (RFC 6066 / RFC 8446): DER-encoded OCSP response
  // sent when the client requests certificate status. `ocsp_staple_file` is
  // read when `ocsp_staple_der` is empty. OpenSSL only; SChannel ignores both
  // and relies on Windows OS stapling configuration.
  std::string ocsp_staple_der;
  std::string ocsp_staple_file;
  // Session exported by tls_export_session(). OpenSSL loads it before the
  // handshake; SChannel ignores it and resumes from its own cache.
  std::string resume_session;
  // Optional shared context. OpenSSL keeps its server-side session cache and
  // ticket keys here so several handshakes can resume. Reuse it only for the
  // same certificate/verification identity. SChannel ignores it.
  std::shared_ptr<void> session_context;
  // Ordered ALPN (RFC 7301) protocol identifiers, most preferred first. The
  // client offers this list during the handshake; the server selects the first
  // protocol in its own list that the client also offered. Empty on a side
  // disables ALPN negotiation for that side. Protocol IDs are byte strings up
  // to 255 bytes (typically "h2" or "http/1.1"); an empty ID or one longer
  // than 255 bytes is rejected before the handshake.
  std::vector<std::string> alpn_protocols;
  int handshake_timeout_ms = 5000;
};

// A ByteChannel whose send/receive methods are TLS records over a transport
// channel. The underlying descriptor stays visible to IoReactor.
class TlsChannel : public ByteChannel {
 public:
  // True when the peer sent a certificate during the handshake. Used to prove
  // that mutual TLS really happened instead of merely being requested.
  virtual bool peer_certificate_present() const noexcept { return false; }

  // True when this channel's handshake resumed an earlier session.
  virtual bool session_resumed() const noexcept { return false; }

  // Exports the negotiated session for a later handshake. Backends that keep
  // the cache internally return kUnsupported.
  virtual foundation::Result<TlsSession> export_session() const {
    return foundation::Error(foundation::ErrorCode::kUnsupported,
                             "TLS backend manages sessions internally");
  }

  // The ALPN protocol selected by the handshake (RFC 7301), or empty when ALPN
  // was not negotiated. Both peers observe the same identifier.
  virtual std::string alpn_protocol() const { return {}; }
};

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

inline foundation::Result<TlsSession> tls_export_session(
    const TlsChannel& channel) {
  return channel.export_session();
}

inline bool tls_session_resumed(const TlsChannel& channel) noexcept {
  return channel.session_resumed();
}

inline std::string tls_alpn_protocol(const TlsChannel& channel) {
  return channel.alpn_protocol();
}

// Creates an opaque context that shares session state between handshakes when
// passed through TlsOptions::session_context. Returns nullptr on backends
// whose session cache is managed by the OS (SChannel) or not compiled in.
std::shared_ptr<void> tls_create_session_context();

}  // namespace apparch::platform
