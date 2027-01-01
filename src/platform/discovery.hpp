#pragma once

// Best-effort NAT traversal and LAN/UDP service discovery.
//
// STUN Binding discovery follows RFC 5389 for IPv4/IPv6 MAPPED-ADDRESS and
// XOR-MAPPED-ADDRESS. UDP hole punching only sends keep-alives to a peer's
// observed endpoint; it cannot defeat symmetric NAT and never relays traffic.
// Service discovery carries optional HMAC-SHA-256 announcements: a shared
// secret gives authentication, timestamp skew checks and nonce replay
// suppression, but payloads are still cleartext and need a trusted LAN/VPN or
// an encrypted overlay when confidentiality matters.

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "foundation/core/result.hpp"
#include "platform/dtls.hpp"
#include "platform/socket.hpp"
#include "platform/tls.hpp"

namespace apparch::platform {

struct NatBinding {
  // Local socket port used for the Binding request; host is the bind address.
  Endpoint local;
  // Public mapping reported by the STUN server.
  Endpoint public_endpoint;
};

// Sends one STUN Binding request and returns the first mapped address. The
// timeout bounds the whole exchange, including retransmission-free waiting.
foundation::Result<NatBinding> discover_nat_binding(
    const Endpoint& stun_server, int timeout_ms);

// Transport used between the TURN client and the TURN server.
enum class TurnClientTransport { kUdp, kTcp, kTls, kDtls };

// Transport allocated on the TURN server for the server-to-peer relay hop.
// kUdp is RFC 8656; kTcp is the RFC 6062 TCP allocation extension and
// requires a TCP or TLS control connection.
enum class TurnRelayTransport { kUdp, kTcp };

struct TurnOptions {
  std::string username;
  std::string password;
  int timeout_ms = 5000;
  std::int64_t lifetime_seconds = 600;
  // Client-to-server transport. Defaults to UDP for backward compatibility.
  TurnClientTransport client_transport = TurnClientTransport::kUdp;
  // Relayed transport to allocate. Defaults to UDP (RFC 8656); kTcp requests
  // an RFC 6062 TCP allocation, which requires client_transport to be kTcp or
  // kTls.
  TurnRelayTransport relay_transport = TurnRelayTransport::kUdp;
  // TLS-over-TCP options used when client_transport is kTls. The caller should
  // normally set server_name and the trust anchors; verify_peer defaults on.
  TlsOptions tls;
  // DTLS-over-UDP options used when client_transport is kDtls.
  DtlsOptions dtls;
  // When set (>0), operations refresh the allocation automatically once less
  // than this many seconds remain. 0 disables automatic renewal; manual
  // refresh() is always available. The renewal is opportunistic (per call),
  // with no background thread.
  std::int64_t auto_refresh_margin_seconds = 60;
};

struct TurnAllocation {
  Endpoint server;
  Endpoint relayed;
  std::string username;
  std::int64_t expires_at_ms = 0;  // steady-clock deadline
  TurnRelayTransport relay_transport = TurnRelayTransport::kUdp;
};

struct TurnData {
  Endpoint peer;
  std::string payload;
};

// One bound RFC 6062 client data connection. Once ConnectionBind succeeds the
// channel carries raw application bytes with no STUN framing; closing it closes
// the corresponding peer data connection on the TURN server.
struct TurnTcpConnection {
  Endpoint peer;
  std::uint32_t connection_id = 0;
  std::unique_ptr<ByteChannel> channel;
};

// Minimal RFC 8656 TURN client with the RFC 6062 TCP allocation extension.
// The client-to-server leg can use UDP, TCP, TLS-over-TCP or DTLS-over-UDP
// (TurnOptions::client_transport); the server-to-peer relay leg is UDP by
// default or TCP when TurnOptions::relay_transport is kTcp. Long-term
// credentials, CreatePermission, ChannelBind, Send/Data Indications and
// ChannelData are implemented for UDP allocations; peers may be IPv4 or IPv6
// literals. Over TCP/TLS, STUN messages are delimited by their own message
// length and ChannelData is padded to a multiple of four bytes as required by
// RFC 8656 §12.5. Send Indications are unauthenticated by design, so peers
// must secure application payloads themselves. Automatic renewal is
// opportunistic (checked on each operation and via caller-driven step(), no
// background thread); when an allocation has already expired and automatic
// renewal is enabled, the session transparently allocates a new one on the
// same server/options (permissions and channel bindings reset with it). TCP
// relay uses Connect / ConnectionBind / ConnectionAttempt over a separate data
// connection per peer and requires a TCP or TLS control connection; incoming
// connections require a CreatePermission for the peer IP. Unsolicited
// ConnectionAttempt demultiplexing alongside UDP relay traffic is not
// implemented.
class TurnSession final {
 public:
  ~TurnSession();
  TurnSession(TurnSession&&) noexcept;
  TurnSession& operator=(TurnSession&&) noexcept;

  static foundation::Result<TurnSession> allocate(const Endpoint& server,
                                                  const TurnOptions& options);

  const TurnAllocation& allocation() const;
  // Installs a short-term peer permission (CreatePermission). bind_channel()
  // and send_to() call this automatically, so callers only need it when
  // expecting unsolicited Data Indications from a peer before sending anything
  // to that peer, or when accepting incoming RFC 6062 TCP connections from it.
  foundation::Result<void> allow_peer(const Endpoint& peer);
  foundation::Result<void> bind_channel(const Endpoint& peer,
                                        std::uint16_t channel);
  foundation::Result<void> send_to(const Endpoint& peer,
                                   std::string_view payload);
  // Sends payload in a ChannelData message (RFC 8656 section 11), binding a
  // channel number in 0x4000..0x4FFF to `peer` first when none is bound yet.
  // Subsequent sends reuse the binding. Requires a UDP allocation.
  foundation::Result<void> send_channel(const Endpoint& peer,
                                        std::string_view payload);
  foundation::Result<std::optional<TurnData>> receive(int timeout_ms);
  foundation::Result<void> refresh(std::int64_t lifetime_seconds);

  // Caller-driven maintenance without a background thread. step(now_ms)
  // refreshes once less than auto_refresh_margin_seconds remain; if now_ms is
  // at or past the allocation expiry and auto refresh is enabled (margin > 0),
  // it performs a fresh Allocate on the same server/options and resets
  // permissions and channel bindings. With auto refresh disabled (margin == 0)
  // an expired allocation returns kInvalidState; refresh() stays manual.
  // next_refresh_due_ms() returns the steady-clock deadline for the next
  // step() call (margin start, or expiry when auto refresh is disabled), or 0
  // when there is no allocation.
  foundation::Result<void> step(std::int64_t now_ms);
  std::int64_t next_refresh_due_ms() const;

  // RFC 6062 TCP relay, valid only for TCP allocations. connect_tcp() sends
  // Connect on the control connection and binds a fresh client data connection
  // with ConnectionBind; the returned channel carries raw application bytes.
  foundation::Result<TurnTcpConnection> connect_tcp(const Endpoint& peer);
  // Waits on the control connection for a ConnectionAttempt indication from a
  // peer with an installed permission, then binds a client data connection.
  // Returns nullopt on timeout.
  foundation::Result<std::optional<TurnTcpConnection>> accept_tcp(
      int timeout_ms);

 private:
  struct Impl;
  TurnSession();
  // Builds a fresh session state and performs Allocate on `server`. base_ms
  // overrides the steady clock used for the expiry deadline (0 = real clock).
  static foundation::Result<std::unique_ptr<Impl>> allocate_impl(
      const Endpoint& server, const TurnOptions& options,
      std::int64_t base_ms = 0);
  // Refreshes the allocation if it is within the configured margin of expiry,
  // or re-allocates it when already expired (auto refresh enabled only).
  foundation::Result<void> ensure_fresh();
  foundation::Result<void> refresh_impl(std::int64_t lifetime_seconds,
                                        std::int64_t base_ms);
  foundation::Result<void> reallocate(std::int64_t base_ms);
  // Opens a new client data connection and completes the ConnectionBind
  // handshake for `connection_id`.
  foundation::Result<std::unique_ptr<ByteChannel>> bind_tcp_connection(
      std::uint32_t connection_id, const char* function);
  std::unique_ptr<Impl> impl_;
};

// Sends small UDP keep-alives to `peer` for roughly `duration_ms`, receiving
// and discarding anything that arrives so the local NAT mapping stays warm.
// The caller must already know the peer's observed endpoint (for example from
// service attributes populated by discover_nat_binding()).
foundation::Result<void> punch_udp_endpoint(UdpSocket& socket,
                                            const Endpoint& peer,
                                            int duration_ms);

struct ServiceAttribute {
  std::string key;
  std::string value;
};

struct ServiceInfo {
  std::string service;   // e.g. "_apparch-net._udp"
  std::string instance;  // stable id for one publisher
  Endpoint endpoint;     // where peers should connect
  std::vector<ServiceAttribute> attributes;
  std::int64_t expires_at_ms = 0;  // steady-clock deadline, 0 = unknown
  // Set only on signed announcements: Unix millisecond timestamp and the
  // random nonce used by ServiceDiscovery for replay suppression.
  std::int64_t signed_at_ms = 0;
  std::string nonce;
};

// Empty shared_secret keeps the legacy unsigned protocol. When set, both
// encode and decode require HMAC-SHA-256, a fresh Unix timestamp and a nonce;
// ServiceDiscovery additionally drops repeated nonces within replay_window_ms.
struct ServiceDiscoverySecurity {
  std::string shared_secret;
  std::int64_t max_clock_skew_ms = 5LL * 60LL * 1000LL;
  std::int64_t replay_window_ms = 10LL * 60LL * 1000LL;
};

// Encodes/decodes one discovery datagram. Exposed for tests and for callers
// that want to carry announcements over another transport.
std::string encode_service_announcement(
    const ServiceInfo& info, int ttl_seconds,
    std::string_view shared_secret = {});
foundation::Result<ServiceInfo> decode_service_announcement(
    std::string_view datagram, std::string_view shared_secret = {},
    std::int64_t max_clock_skew_ms = 5LL * 60LL * 1000LL);

class ServiceDiscovery final {
 public:
  ServiceDiscovery();
  ~ServiceDiscovery();

  ServiceDiscovery(const ServiceDiscovery&) = delete;
  ServiceDiscovery& operator=(const ServiceDiscovery&) = delete;
  ServiceDiscovery(ServiceDiscovery&&) noexcept;
  ServiceDiscovery& operator=(ServiceDiscovery&&) noexcept;

  // Binds one UDP socket for sending and receiving announcements. Targets can
  // be unicast peers or the subnet broadcast address; the socket enables
  // SO_BROADCAST so broadcast targets work on all supported platforms.
  static foundation::Result<ServiceDiscovery> create(
      const Endpoint& bind, std::vector<Endpoint> targets = {},
      ServiceDiscoverySecurity security = {});

  void set_targets(std::vector<Endpoint> targets);
  const std::vector<Endpoint>& targets() const;
  void set_security(ServiceDiscoverySecurity security);
  const ServiceDiscoverySecurity& security() const;
  std::uint16_t port() const noexcept;

  // Publishes one announcement to every target. `ttl_seconds` is carried in
  // the datagram and used by receivers to expire stale entries.
  foundation::Result<void> announce(const ServiceInfo& info, int ttl_seconds);

  // Reads available datagrams until `timeout_ms` elapses. Malformed,
  // already-expired, wrongly signed and replayed datagrams are ignored rather
  // than failing the poll.
  foundation::Result<std::size_t> poll(int timeout_ms);

  // Removes expired entries. A service filter of empty string returns all.
  void expire();
  std::vector<ServiceInfo> services(std::string_view service = {}) const;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace apparch::platform
