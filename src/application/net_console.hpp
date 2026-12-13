#pragma once

#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "domain/net/backoff.hpp"
#include "domain/net/protocol.hpp"
#include "foundation/core/result.hpp"
#include "foundation/diagnostics/log.hpp"
#include "platform/tls.hpp"

namespace apparch::application {

// Which transport the console is currently driving. Server transports can be
// combined (TCP and UDP listeners may run side by side); a client transport
// still replaces whatever was running. The HTTP client is the exception: it is
// a separate one-shot request and can run alongside anything.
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
  // Binary transfers are acknowledged one chunk at a time, so a large file
  // never fills the bounded outbound queue. The receiver writes chunks into a
  // .part file with an incremental SHA-256 and renames it into place only after
  // the final digest matches.
  std::size_t max_file_bytes = 64U << 20;
  std::size_t file_chunk_bytes = 32U << 10;
  // UDP datagrams carry the same handshake token. Receivers drop unmatched
  // datagrams unless this is disabled for an open test channel.
  bool udp_require_token = true;
  // Reliable UDP: every application message carries an id, the receiver ACKs
  // the complete message, and the sender retransmits until the ACK arrives.
  // This is deliberately a small stop-and-wait ARQ, not congestion control.
  bool udp_reliable = true;
  std::int64_t udp_retransmit_ms = 500;
  int udp_max_attempts = 5;
  // A configured token is never sent verbatim: TCP/pipe peers run a mutual
  // HMAC challenge-response, UDP messages carry a time-limited HMAC proof.
  // Too many failed proofs lock that peer out for auth_lock_ms.
  int auth_failures_limit = 5;
  std::int64_t auth_lock_ms = 30000;
  std::int64_t udp_replay_window_ms = 30000;
  // Optional TLS wrapper for TCP and pipe transports. Server mode needs
  // cert_file/key_file; client mode verifies the peer certificate by default.
  bool require_tls = false;
  bool tls_verify_peer = true;
  std::string tls_ca_file;
  std::string tls_cert_file;
  std::string tls_key_file;
  std::string tls_server_name;
  // Native Windows SChannel needs a PKCS#12 certificate with a private key.
  // These map to TlsOptions::certificate_pfx_file / pfx_password.
  std::string tls_pfx_file;
  std::string tls_pfx_password;
  // Optional certificate identity pins and revocation policy for the peer. Empty pins
  // disable pinning; kOff preserves the previous verification behaviour.
  std::vector<std::string> tls_pinned_certificate_sha256;
  std::vector<std::string> tls_pinned_public_key_sha256;
  std::string tls_crl_file;
  platform::TlsRevocationPolicy tls_revocation_policy =
      platform::TlsRevocationPolicy::kOff;
  std::int64_t heartbeat_interval_ms = 1000;
  int heartbeat_missed_limit = 5;
  domain::BackoffPolicy backoff{};
};

// Persisted UI choices for the console. Kept separate from NetConsoleConfig:
// the latter is an in-process runtime contract, while these fields are written
// to disk and can be restored by any front end (GUI, TUI or test harness).
struct NetConsoleSettings {
  TransportKind transport = TransportKind::kTcpServer;
  std::string host;
  std::string port;
  std::string name;
  // Comma-separated channel list, e.g. "lobby, ops". One string keeps the ini
  // and the UI text field simple; split_channels() turns it into a list.
  std::string channel;
  std::string token;
  std::string http_method = "GET";
  std::string http_url;
  bool tls_enable = false;
  bool tls_verify = true;
  std::string tls_ca;
  std::string tls_cert;
  std::string tls_key;
  std::string tls_server;
  std::string tls_pfx_file;
  // Persisted through the OS secret store when one is available; never written
  // as plain text to the ini file.
  std::string tls_pfx_password;
};

// Reads/writes the settings above through foundation::Config::load/save.
// Missing files are reported as kNotFound so callers can decide whether that
// is an error; malformed values fall back to defaults rather than failing the
// whole load, matching the behaviour of a human-edited ini file.
foundation::Result<NetConsoleSettings> load_net_console_settings(
    const std::filesystem::path& path);
foundation::Result<void> save_net_console_settings(
    const std::filesystem::path& path, const NetConsoleSettings& settings);

// Splits a comma-separated channel list into trimmed, non-empty, deduplicated
// names. An empty result means "use the default channel", never "no channels".
std::vector<std::string> split_channels(const std::string& text);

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

// One in-flight or recently finished binary transfer. `done` is bytes sent or
// received, depending on `outbound`; the console removes nothing until the
// next transfer with the same id starts or the user cancels it.
struct NetTransferInfo {
  std::string id;
  std::string name;
  std::string peer;
  std::uint64_t size = 0;
  std::uint64_t done = 0;
  bool outbound = false;
  std::string state;  // "发送中", "接收中", "完成", "失败", "已取消"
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
  // Channels this console joined. A single-channel console keeps one entry,
  // which is what set_channel() writes.
  std::vector<std::string> channels;
  // Comma-separated channels for compact display, e.g. "lobby, ops".
  std::string channel_text;
  // Ready-to-display status line, e.g. "监听中 :9000" or "重连中 第 3 次".
  std::string status_text;
  std::string local_text;
  std::string rtt_text;
  std::uint64_t bytes_in = 0;
  std::uint64_t bytes_out = 0;
  std::uint64_t frames_in = 0;
  std::uint64_t frames_out = 0;
  // Reliable UDP messages waiting for an ACK, and how many retransmissions
  // have happened since the last transport start.
  std::size_t udp_pending = 0;
  std::uint64_t udp_retransmits = 0;
  std::vector<NetPeerInfo> peers;
  std::vector<NetTransferInfo> transfers;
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
//
// Transport and channel model:
//  * Server transports (TCP listener, pipe server, UDP socket) coexist; each
//    has its own listener and its own local address. `NetView::transport`
//    reports the primary one (TCP, then pipe, then UDP) so single-transport
//    callers keep working, and the status line lists every live listener.
//  * Client transports are exclusive: connect_tcp()/connect_pipe() close the
//    listeners and any existing peers, because a client console has exactly
//    one peer.
//  * The channel list is a set of names, normalised on write. Outgoing frames
//    carry the first channel; a peer counts as a local member when its room
//    matches any entry. On a server the accepted room still comes from the
//    client's hello, so a multi-channel console acts as a lobby selector
//    rather than as a hard filter.
class NetConsole final {
 public:
  using ViewHandler = std::function<void(const NetView&)>;

  // Sentinel for the broadcast overloads send_text()/send_file().
  static constexpr std::size_t kAllPeers = static_cast<std::size_t>(-1);

  explicit NetConsole(foundation::LoggerPtr logger = nullptr);
  ~NetConsole();

  NetConsole(const NetConsole&) = delete;
  NetConsole& operator=(const NetConsole&) = delete;

  // --- transports ----------------------------------------------------------
  // Server transports may be combined: listen_tcp() and bind_udp() can both
  // run at once, and each new server listener adds to the set. Client
  // transports (connect_tcp / connect_pipe) still replace everything, because
  // a client console has exactly one peer.
  //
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

  // Stops only the transport of that kind, leaving the others running. Useful
  // when TCP and UDP listeners are combined and one of them must go away.
  void stop_transport(TransportKind kind);

  // --- messaging -----------------------------------------------------------
  // Sends a chat frame to every live peer. Queued, never blocks the caller.
  foundation::Result<void> send_text(std::string text);
  // Sends only to the peer at `index` in NetView::peers. kAllPeers broadcasts.
  foundation::Result<void> send_text_to(std::size_t index, std::string text);

  // Queues a binary transfer to every handshaked peer in the local channel.
  // Reading and hashing happen on a worker, so the caller never blocks on I/O.
  foundation::Result<void> send_file(std::string path);
  // Sends only to the peer at `index` in NetView::peers. kAllPeers broadcasts.
  foundation::Result<void> send_file_to(std::size_t index, std::string path);

  // Cancels a transfer by id (all peers with that id) and tells them to stop.
  void cancel_file(std::string transfer_id);

  // Directory for received files. The base name of the offered file is kept;
  // path separators from the sender are discarded.
  void set_download_directory(std::string directory);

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
  // Replaces the channel list with this single channel. Servers accept any
  // channel a client asks for; clients ask to join this one.
  void set_channel(std::string channel);
  // Replaces the channel list. A client joins all of them; a server accepts
  // peers on any channel. An empty list falls back to "lobby".
  void set_channels(std::vector<std::string> channels);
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
