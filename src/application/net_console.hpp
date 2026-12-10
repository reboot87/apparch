#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "domain/net/backoff.hpp"
#include "domain/net/protocol.hpp"
#include "foundation/core/result.hpp"
#include "foundation/diagnostics/log.hpp"

namespace apparch::application {

// Which transport the console is currently driving. Exactly one transport is
// active at a time: switching calls stop() first. The HTTP client is the
// exception, it is a separate one-shot request and can run alongside anything.
enum class TransportKind {
  kNone = 0,
  kTcpServer,
  kTcpClient,
  kUdp,
  kPipeServer,
  kPipeClient,
};

// Stable lowercase token for logs and tests.
const char* to_string(TransportKind kind) noexcept;

// Runtime limits. Values are applied on the I/O thread by configure(); the
// defaults keep the console predictable for an interactive diagnostic tool.
struct NetConsoleConfig {
  std::size_t max_peers = 8;
  std::size_t receive_chunk = 8192;
  std::size_t max_datagram_bytes = 1200;
  std::size_t max_frame_bytes = 1U << 20;
  std::size_t max_outbound_bytes = 4U << 20;
  // UDP datagrams carry the same handshake token. Receivers drop unmatched
  // datagrams unless this is disabled for an open test channel.
  bool udp_require_token = true;
  std::int64_t heartbeat_interval_ms = 1000;
  int heartbeat_missed_limit = 5;
  domain::BackoffPolicy backoff{};
};

// Colour class of a log line. The view maps these onto brushes; the console
// never formats anything for display beyond the text itself.
enum class LogKind { kInfo = 0, kInbound, kOutbound, kError };

struct NetLogLine {
  // Monotonic id, so a view can append only the lines it has not shown yet
  // even though the ring buffer drops old ones from the front.
  std::uint64_t seq = 0;
  std::string time_text;  // "HH:MM:SS.mmm" in local time
  LogKind kind = LogKind::kInfo;
  std::string text;
};

// One connected peer. A server can have several; a client has at most one.
struct NetPeerInfo {
  std::string peer;
  std::string name;
  std::string channel;
  std::uint64_t frames_in = 0;
  std::uint64_t frames_out = 0;
  bool handshaked = false;
};

// Everything a view needs to paint the console. Filled by the console, copied
// under its lock; a view assigns fields to widgets and never queries the
// console for state.
struct NetView {
  TransportKind transport = TransportKind::kNone;
  bool listening = false;
  bool connected = false;
  // A client that lost its peer and is waiting for the backoff timer.
  bool reconnecting = false;
  std::string name;
  std::string channel;
  // Ready-to-display status line, e.g. "监听中 :9000" or "重连中 第 3 次".
  std::string status_text;
  std::string local_text;
  std::string rtt_text;
  std::uint64_t bytes_in = 0;
  std::uint64_t bytes_out = 0;
  std::uint64_t frames_in = 0;
  std::uint64_t frames_out = 0;
  std::vector<NetPeerInfo> peers;
  std::vector<NetLogLine> log;
  bool http_busy = false;
  std::string http_status_text;
  std::string error;
};

// Application-level network console. It owns the I/O thread(s); a view only
// calls the action methods, receives a NetView for its widgets and never
// touches a socket. That is what makes the same console drivable from a GUI, a
// TUI or a test.
//
// Threading contract:
//  * Action methods are safe from any thread. They only validate arguments,
//    queue a command and return; no blocking call happens on the caller.
//  * listen_tcp / listen_pipe / bind_udp DO bind on the calling thread, because
//    "is this port free" is an immediate answer the caller needs.
//  * The view handler runs on the console's own thread. A GUI must marshal it
//    onto its message loop (PostMessage) before touching controls.
class NetConsole final {
 public:
  using ViewHandler = std::function<void(const NetView&)>;

  explicit NetConsole(foundation::LoggerPtr logger = nullptr);
  ~NetConsole();

  NetConsole(const NetConsole&) = delete;
  NetConsole& operator=(const NetConsole&) = delete;

  // --- transports ----------------------------------------------------------
  // Binds immediately and starts accepting on the I/O thread. An empty host
  // means IPv4 any; "::" asks for a dual-stack IPv6 listener.
  foundation::Result<void> listen_tcp(std::uint16_t port);
  foundation::Result<void> listen_tcp(std::string host, std::uint16_t port);
  foundation::Result<void> listen_pipe(std::string name);
  foundation::Result<void> bind_udp(std::uint16_t port);
  foundation::Result<void> bind_udp(std::string host, std::uint16_t port);

  // Validates and queues the attempt. The outcome arrives as a log line and in
  // the view, because DNS and the connect itself can take seconds.
  foundation::Result<void> connect_tcp(std::string host, std::uint16_t port);
  foundation::Result<void> connect_pipe(std::string name);

  // One datagram to an arbitrary destination; requires bind_udp() first.
  foundation::Result<void> send_datagram(std::string host,
                                         std::uint16_t port,
                                         std::string text);

  // --- messaging -----------------------------------------------------------
  // Sends a chat frame to every live peer. Queued, never blocks the caller.
  foundation::Result<void> send_text(std::string text);

  // Drops the peer at `index` in NetView::peers. Out-of-range is ignored.
  void drop_peer(std::size_t index);

  // Closes everything and returns to TransportKind::kNone. Safe to call twice.
  void stop();

  // --- http ----------------------------------------------------------------
  // One request on the HTTP thread. `method` is "GET", "POST", "HEAD" or
  // "PUT". https:// is rejected by the HTTP port and reported as an error.
  void request_http(std::string method, std::string url, std::string body);

  // --- identity ------------------------------------------------------------
  // Applies limits on the I/O thread; call before starting a transport for a
  // clean slate. Changing the backoff policy resets the failure counter.
  void configure(NetConsoleConfig config);
  void set_name(std::string name);
  void set_channel(std::string channel);
  // Shared secret sent in the handshake. An empty token disables the check;
  // both peers must be configured with the same value to talk to each other.
  void set_token(std::string token);

  // --- observation ---------------------------------------------------------
  void set_view_handler(ViewHandler handler);
  NetView view() const;
  TransportKind transport() const noexcept;
  bool running() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace apparch::application
