#pragma once

// Communication ports: TCP, UDP and local IPC behind one byte-stream shape.
//
// No platform header is exposed here. Winsock and POSIX sockets are both
// implementation details of socket.cpp, so the application layer can move
// bytes without knowing which one is underneath -- the same rule the media
// ports follow for decoders and audio devices.
//
// Every blocking call takes a timeout in milliseconds, because a network
// worker thread must always be able to look at its stop flag. A timeout and a
// closed peer are reported as statuses rather than failures: only a broken
// socket is an error.

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "foundation/core/result.hpp"

namespace apparch::platform {

// Where to connect to. `host` is a name or a numeric address; an empty host
// means "any" when binding a listener.
struct Endpoint {
  std::string host;
  std::uint16_t port = 0;
};

// Outcome of one read. kTimeout and kClosed are normal states, not failures.
enum class IoStatus { kOk, kTimeout, kClosed };

struct IoResult {
  IoStatus status = IoStatus::kOk;
  std::size_t bytes = 0;
};

// Opaque readiness descriptor used only by IoReactor. The integer is a socket
// or pipe handle on the current platform; no platform type crosses this
// boundary. kind 0 = not pollable, 1 = socket, 2 = named pipe.
struct IoDescriptor {
  std::uintptr_t handle = 0;
  int kind = 0;
};

// Outcome of waiting for an incoming connection. Three states for the same
// reason as IoResult: "nothing yet" must not look like "broken".
enum class AcceptStatus { kAccepted, kTimeout, kFailed };

struct AcceptResult {
  AcceptStatus status = AcceptStatus::kTimeout;
  std::unique_ptr<class ByteChannel> connection;
  std::string error;  // only filled for kFailed
};

// A duplex byte stream: TCP connection or local IPC channel. Callers frame the
// stream themselves (see domain/net/frame.hpp) because a single read may
// return half a message or two messages at once.
class ByteChannel {
 public:
  virtual ~ByteChannel() = default;

  // Writes everything or fails; a partial write is retried internally.
  virtual foundation::Result<std::size_t> send(const void* data,
                                               std::size_t size) = 0;

  // Writes what the transport accepts right now. kTimeout means "try again
  // when writable"; it is not a failure. Used by the I/O reactor so a slow
  // peer cannot block the thread that serves every other connection.
  virtual IoResult try_send(const void* data, std::size_t size) = 0;

  // Reads what is available up to `capacity`. timeout_ms < 0 waits forever.
  virtual IoResult receive(void* data, std::size_t capacity,
                           int timeout_ms) = 0;

  virtual void close() = 0;
  virtual bool closed() const = 0;

  // Human-readable peer for logs, e.g. "127.0.0.1:5000" or "pipe:demo".
  virtual std::string peer_text() const = 0;

  // Readiness handle for IoReactor. Callers other than the reactor must not
  // interpret it.
  virtual IoDescriptor io_descriptor() const noexcept = 0;
};

class TcpConnection : public ByteChannel {
 public:
  virtual Endpoint peer() const = 0;
  virtual Endpoint local() const = 0;
};

// Outcome of one step of an asynchronous TCP connect.
enum class ConnectProgress { kPending, kConnected, kFailed };

struct ConnectAttempt {
  ConnectProgress progress = ConnectProgress::kPending;
  std::unique_ptr<TcpConnection> connection;
  std::string error;
};

// Non-blocking TCP connect. Resolution and connect() are started once; every
// later step() checks writability through the reactor and reads SO_ERROR. A
// caller can therefore keep serving other connections while a peer is slow or
// unreachable. Every candidate address is tried before the attempt fails.
class AsyncTcpConnect {
 public:
  virtual ~AsyncTcpConnect() = default;

  virtual foundation::Result<void> start(const Endpoint& endpoint,
                                         int timeout_ms) = 0;

  // Must be called when the reactor reports the descriptor writable, or on a
  // timer at least once per timeout. Never blocks.
  virtual ConnectAttempt step() = 0;

  virtual IoDescriptor io_descriptor() const noexcept = 0;
  virtual void close() = 0;
  virtual bool finished() const noexcept = 0;

  static foundation::Result<std::unique_ptr<AsyncTcpConnect>> create();
};

class TcpListener {
 public:
  virtual ~TcpListener() = default;

  virtual AcceptResult accept(int timeout_ms) = 0;
  virtual void close() = 0;
  virtual std::uint16_t port() const = 0;
  virtual IoDescriptor io_descriptor() const noexcept = 0;

  // Binds and listens. Port 0 asks the system for a free port, which port()
  // then reports; that is how tests stay off fixed ports.
  static foundation::Result<std::unique_ptr<TcpListener>> bind(
      const Endpoint& endpoint, int backlog = 8);
};

class UdpSocket {
 public:
  virtual ~UdpSocket() = default;

  virtual foundation::Result<std::size_t> send_to(const Endpoint& to,
                                                  const void* data,
                                                  std::size_t size) = 0;

  // Fills `from` with the sender when it is not null.
  virtual IoResult receive_from(void* data, std::size_t capacity,
                                int timeout_ms, Endpoint* from) = 0;

  virtual void close() = 0;
  virtual std::uint16_t port() const = 0;
  virtual IoDescriptor io_descriptor() const noexcept = 0;

  // Joins an IPv4 multicast group (for example "224.0.0.251" for mDNS).
  // `local` selects the interface to listen on; empty means the default
  // interface. Call after bind(), before receiving group traffic.
  virtual foundation::Result<void> join_multicast(
      std::string_view group, std::string_view local = {}) = 0;

  // Sets the TTL of outbound multicast datagrams. 1 keeps traffic on the
  // local link, which is the default for mDNS/DNS-SD.
  virtual foundation::Result<void> set_multicast_ttl(int ttl) = 0;

  static foundation::Result<std::unique_ptr<UdpSocket>> bind(
      const Endpoint& endpoint);
};

// Accept side of a local IPC channel: a named pipe on Windows, a Unix domain
// socket elsewhere.
class PipeServer {
 public:
  virtual ~PipeServer() = default;

  virtual AcceptResult accept(int timeout_ms) = 0;
  virtual void close() = 0;

  // `name` is a plain identifier; the backend adds whatever prefix it needs.
  static foundation::Result<std::unique_ptr<PipeServer>> listen(
      std::string_view name);
};

// Readiness reactor for one I/O thread. It watches listeners, datagram sockets
// and byte channels at once, so an idle connection costs no thread and a busy
// one cannot starve its neighbours. Named pipes are not selectable on Windows;
// the reactor polls those descriptors with PeekNamedPipe on each wait instead.
class IoReactor {
 public:
  using Token = std::uint64_t;

  struct Event {
    Token token = 0;
    bool readable = false;
    bool writable = false;
    bool failed = false;
  };

  virtual ~IoReactor() = default;

  virtual foundation::Result<Token> watch(ByteChannel& channel) = 0;
  virtual foundation::Result<Token> watch(TcpListener& listener) = 0;
  virtual foundation::Result<Token> watch(UdpSocket& socket) = 0;
  virtual foundation::Result<Token> watch(AsyncTcpConnect& connector) = 0;
  virtual foundation::Result<void> unwatch(Token token) = 0;

  // Writability is opt-in: sockets are writable nearly all the time, and
  // watching them unconditionally would spin the reactor.
  virtual foundation::Result<void> watch_write(Token token, bool enable) = 0;

  // Returns the number of ready descriptors, 0 on timeout and -1 on failure.
  virtual int wait(std::vector<Event>& events, int timeout_ms) = 0;

  // Explanation of the last -1 from wait(), e.g. a descriptor-count limit.
  virtual std::string error_text() const = 0;

  static foundation::Result<std::unique_ptr<IoReactor>> create();
};

// Connects to a TCP endpoint. `timeout_ms` bounds both name resolution and the
// handshake, so a dead host cannot stall a worker thread forever.
foundation::Result<std::unique_ptr<TcpConnection>> tcp_connect(
    const Endpoint& endpoint, int timeout_ms);

// Connects to a local IPC channel created by PipeServer::listen().
foundation::Result<std::unique_ptr<ByteChannel>> pipe_connect(
    std::string_view name, int timeout_ms);

// Resolves a host name to its first numeric address, for display and for
// filling Endpoint::host. Returns the input unchanged when it is already
// numeric.
foundation::Result<std::string> resolve_host(std::string_view host);

// "host:port" for logs; brackets IPv6 literals.
std::string describe_endpoint(const Endpoint& endpoint);

// Parses "host:port", "[v6]:port" and a bare port ("5000" -> any host).
foundation::Result<Endpoint> parse_endpoint(std::string_view text);

// True when the local networking stack came up. Cheap to call repeatedly.
bool network_available();

// Enumerates up, non-loopback local unicast addresses (IPv4 and IPv6). Useful
// for ICE host candidates and for detecting network changes. Loopback and
// link-local addresses are omitted so callers do not advertise endpoints that
// peers cannot reach. An empty result on a healthy stack is not an error; it
// just means the machine has only loopback connectivity.
foundation::Result<std::vector<Endpoint>> local_interfaces();

}  // namespace apparch::platform
