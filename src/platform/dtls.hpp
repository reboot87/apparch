#pragma once

// Datagram TLS session over an existing UdpSocket.
//
// The OpenSSL backend implements DTLS 1.2 client/server handshakes and record
// protection over a caller-owned UDP socket. The SChannel and no-TLS builds
// return kNotConfigured from connect()/accept() rather than silently sending
// plaintext. This is a session API, not a reliability layer: application
// messages are still datagrams and must fit the DTLS MTU (the backend caps
// records at 1200 bytes by default). On the OpenSSL backend, non-DTLS
// datagrams on a shared UDP socket (RFC 7983 first byte outside 20..63, such
// as STUN or SRTP) are skipped rather than fed into OpenSSL.

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "foundation/core/result.hpp"
#include "platform/socket.hpp"

namespace apparch::platform {

enum class DtlsMode { kClient, kServer };

struct DtlsOptions {
  // Client: verify the server chain and server_name. Server: verify a client
  // chain when request_client_cert is set. Disable only for local fixtures.
  bool verify_peer = true;
  // Client host-name check / SNI. Empty means no explicit host-name check.
  std::string server_name;
  // Server: require a client certificate (and verify it if verify_peer).
  bool request_client_cert = false;
  std::string ca_file;
  std::string ca_certificate_pem;
  std::string cert_file;
  std::string key_file;
  std::string certificate_pem;
  std::string private_key_pem;
  int handshake_timeout_ms = 5000;
  // DTLS-SRTP protection profile names in preference order (RFC 5764
  // use_srtp extension), e.g. "SRTP_AEAD_AES_128_GCM",
  // "SRTP_AES128_CM_SHA1_80". Empty disables the use_srtp extension. Only
  // honoured by the OpenSSL backend (returns kNotConfigured if OpenSSL was
  // compiled without SRTP support).
  std::vector<std::string> srtp_profiles;
};

// Custom datagram transport for running DTLS over an indirect leg such as a
// TURN relay instead of a directly bound UDP socket. Both callbacks must be
// non-empty for the transport overloads. `receive` waits up to timeout_ms and
// returns (payload, source_endpoint), or nullopt on timeout.
struct DtlsDatagramTransport {
  std::function<foundation::Result<void>(const Endpoint&, std::string_view)>
      send;
  std::function<foundation::Result<
      std::optional<std::pair<std::string, Endpoint>>>(int timeout_ms)>
      receive;
};

// True when a real DTLS backend was compiled in.
bool dtls_available() noexcept;
const char* dtls_backend_name() noexcept;

class DtlsSession final {
 public:
  DtlsSession();
  ~DtlsSession();

  DtlsSession(const DtlsSession&) = delete;
  DtlsSession& operator=(const DtlsSession&) = delete;
  DtlsSession(DtlsSession&&) noexcept;
  DtlsSession& operator=(DtlsSession&&) noexcept;

  // Client handshake to a known peer endpoint. The socket must stay alive and
  // remain bound for the session lifetime.
  foundation::Result<void> connect(UdpSocket& socket, const Endpoint& peer,
                                   const DtlsOptions& options);

  // Server handshake: waits for a ClientHello from any source on the socket,
  // records that peer, and completes the handshake.
  foundation::Result<void> accept(UdpSocket& socket,
                                  const DtlsOptions& options);

  // Overloads for indirect datagram transports (e.g. TURN relay). Non-DTLS
  // datagrams received via `transport` (first byte outside 20..63) are skipped
  // just like on a shared UDP socket. The transport must outlive the session.
  foundation::Result<void> connect(
      const DtlsDatagramTransport& transport, const Endpoint& peer,
      const DtlsOptions& options);
  foundation::Result<void> accept(
      const DtlsDatagramTransport& transport, const DtlsOptions& options);

  // Sends one application datagram through SSL_write. Payloads larger than the
  // configured MTU are rejected rather than fragmented.
  foundation::Result<void> send(std::string_view payload);

  // Receives one application datagram. Empty optional means timeout; a closed
  // or failed session returns an error.
  foundation::Result<std::optional<std::string>> receive(int timeout_ms);

  // RFC 5705 exporter: derives `length` bytes of keying material bound to this
  // handshake, using `label` (e.g. "EXTRACTOR-dtls_srtp" for SRTP). The same
  // call on both peers yields the same bytes; no context is used. Only valid
  // after connect()/accept() succeeded. Returns kNotConfigured on builds
  // without a DTLS backend.
  foundation::Result<std::string> export_keying_material(
      std::string_view label, std::size_t length);

  bool peer_certificate_present() const noexcept;
  // SHA-256 fingerprint of the peer certificate in "AA:BB:..." form. Returns
  // an error when no peer certificate was presented or the backend is absent.
  foundation::Result<std::string> peer_certificate_fingerprint_sha256() const;

  // DTLS-SRTP profile negotiated via use_srtp (RFC 5764): 0x0001 for
  // SRTP_AES128_CM_SHA1_80, 0x0007 for SRTP_AEAD_AES_128_GCM. Returns 0 (and
  // an empty name) when use_srtp was not negotiated or the session is closed.
  std::uint16_t selected_srtp_profile_id() const noexcept;
  std::string selected_srtp_profile() const;

  bool open() const noexcept;
  Endpoint peer() const;
  void close();

 private:
  foundation::Result<void> connect_impl(UdpSocket* socket,
                                        const DtlsDatagramTransport* transport,
                                        const Endpoint& peer,
                                        const DtlsOptions& options);
  foundation::Result<void> accept_impl(UdpSocket* socket,
                                       const DtlsDatagramTransport* transport,
                                       const DtlsOptions& options);
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace apparch::platform
