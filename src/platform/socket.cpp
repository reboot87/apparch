#include "platform/socket.hpp"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <sddl.h>
#include <iphlpapi.h>
#else
#include <arpa/inet.h>
#include <cerrno>
#include <fcntl.h>
#include <ifaddrs.h>
#include <netdb.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <limits>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace apparch::platform {
namespace {

using foundation::Error;
using foundation::ErrorCode;
using foundation::Result;

#if defined(_WIN32)
using SocketHandle = SOCKET;
using SockLen = int;
constexpr SocketHandle kInvalidSocket = INVALID_SOCKET;
int socket_error() noexcept { return ::WSAGetLastError(); }
void close_socket(SocketHandle handle) noexcept { ::closesocket(handle); }
bool error_would_block(int code) noexcept {
  return code == WSAEWOULDBLOCK || code == WSAEINPROGRESS;
}
bool error_interrupted(int code) noexcept { return code == WSAEINTR; }
#else
using SocketHandle = int;
using SockLen = socklen_t;
constexpr SocketHandle kInvalidSocket = -1;
int socket_error() noexcept { return errno; }
void close_socket(SocketHandle handle) noexcept { ::close(handle); }
bool error_would_block(int code) noexcept {
  return code == EAGAIN || code == EWOULDBLOCK || code == EINPROGRESS;
}
bool error_interrupted(int code) noexcept { return code == EINTR; }
#endif

// Winsock needs a process-wide start-up. std::call_once keeps it to one call;
// the stack then stays loaded until exit, as it does in every other Windows
// library. The flag is Windows-only so Clang does not warn about an unused
// global on POSIX.
#if defined(_WIN32)
std::once_flag g_stack_once;
bool g_stack_ok = false;
#endif

bool ensure_stack() noexcept {
#if defined(_WIN32)
  std::call_once(g_stack_once, []() {
    WSADATA data{};
    g_stack_ok = ::WSAStartup(MAKEWORD(2, 2), &data) == 0;
  });
  return g_stack_ok;
#else
  return true;
#endif
}

// 1 ready, 0 timed out, -1 failed. timeout_ms < 0 waits forever.
int wait_socket(SocketHandle handle, bool for_write, int timeout_ms) noexcept {
  fd_set read_set;
  fd_set write_set;
  FD_ZERO(&read_set);
  FD_ZERO(&write_set);
  FD_SET(handle, for_write ? &write_set : &read_set);
  timeval tv{};
  timeval* tvp = nullptr;
  if (timeout_ms >= 0) {
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = static_cast<long>((timeout_ms % 1000) * 1000);
    tvp = &tv;
  }
  const int rc = ::select(static_cast<int>(handle) + 1,
                          for_write ? nullptr : &read_set,
                          for_write ? &write_set : nullptr, nullptr, tvp);
  if (rc > 0) return 1;
  if (rc == 0) return 0;
  return error_interrupted(socket_error()) ? 1 : -1;
}

void set_non_blocking(SocketHandle handle) noexcept {
#if defined(_WIN32)
  u_long mode = 1;
  ::ioctlsocket(handle, FIONBIO, &mode);
#else
  const int flags = ::fcntl(handle, F_GETFL, 0);
  if (flags >= 0) ::fcntl(handle, F_SETFL, flags | O_NONBLOCK);
#endif
}

// POSIX send() raises SIGPIPE when the peer has gone away, which kills the
// whole process by default. A closed peer is a normal, reportable I/O error
// here, so writes are made signal-safe. Linux/BSD accept MSG_NOSIGNAL per
// call; Apple platforms lack it and need SO_NOSIGPIPE on the socket instead.
#if !defined(_WIN32)
constexpr int kSendFlags =
#if defined(MSG_NOSIGNAL)
    MSG_NOSIGNAL;
#else
    0;
#endif
#endif

// Flags for one send()/sendto() call. Windows has no SIGPIPE at all.
constexpr int send_flags() noexcept {
#if defined(_WIN32)
  return 0;
#else
  return kSendFlags;
#endif
}

// Apple platforms reject MSG_NOSIGNAL, so they need the per-socket option.
void set_no_sigpipe(SocketHandle handle) noexcept {
#if !defined(_WIN32) && defined(SO_NOSIGPIPE)
  int on = 1;
  ::setsockopt(handle, SOL_SOCKET, SO_NOSIGPIPE,
               reinterpret_cast<const char*>(&on), sizeof(on));
#else
  (void)handle;
#endif
}

void set_no_delay(SocketHandle handle) noexcept {
  int on = 1;
  ::setsockopt(handle, IPPROTO_TCP, TCP_NODELAY,
               reinterpret_cast<const char*>(&on), sizeof(on));
}

void set_broadcast(SocketHandle handle) noexcept {
  int on = 1;
  ::setsockopt(handle, SOL_SOCKET, SO_BROADCAST,
               reinterpret_cast<const char*>(&on), sizeof(on));
}

void set_dual_stack(SocketHandle handle, int family) noexcept {
  if (family != AF_INET6) return;
  int off = 0;
  ::setsockopt(handle, IPPROTO_IPV6, IPV6_V6ONLY,
               reinterpret_cast<const char*>(&off), sizeof(off));
}

void set_bind_reuse(SocketHandle handle) noexcept {
  int on = 1;
#if defined(_WIN32)
  // Reuse-address on Windows lets another process steal the port, so fail fast
  // instead: a port conflict should be visible, not silently shared.
  ::setsockopt(handle, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
               reinterpret_cast<const char*>(&on), sizeof(on));
#else
  ::setsockopt(handle, SOL_SOCKET, SO_REUSEADDR,
               reinterpret_cast<const char*>(&on), sizeof(on));
#endif
}

std::string numeric_host(const sockaddr_storage& storage, SockLen length) {
  char text[NI_MAXHOST]{};
  if (::getnameinfo(reinterpret_cast<const sockaddr*>(&storage), length, text,
                    NI_MAXHOST, nullptr, 0, NI_NUMERICHOST) != 0) {
    return {};
  }
  return text;
}

std::uint16_t port_of(const sockaddr_storage& storage) {
  if (storage.ss_family == AF_INET) {
    return ntohs(reinterpret_cast<const sockaddr_in*>(&storage)->sin_port);
  }
  if (storage.ss_family == AF_INET6) {
    return ntohs(reinterpret_cast<const sockaddr_in6*>(&storage)->sin6_port);
  }
  return 0;
}

Endpoint endpoint_of(const sockaddr_storage& storage, SockLen length) {
  Endpoint endpoint;
  endpoint.host = numeric_host(storage, length);
  endpoint.port = port_of(storage);
  return endpoint;
}

// True for addresses that peers on other hosts can reach: not loopback, link
// local (169.254.* / fe80::) or unspecified. Used by local_interfaces() so ICE
// does not advertise useless candidates.
bool routable_local_address(const sockaddr_storage& storage) {
  if (storage.ss_family == AF_INET) {
    const auto* addr = reinterpret_cast<const sockaddr_in*>(&storage);
    const std::uint8_t first = reinterpret_cast<const std::uint8_t*>(
        &addr->sin_addr)[0];
    const std::uint8_t second = reinterpret_cast<const std::uint8_t*>(
        &addr->sin_addr)[1];
    return first != 127U && !(first == 169U && second == 254U);
  }
  if (storage.ss_family == AF_INET6) {
    const auto* addr = reinterpret_cast<const sockaddr_in6*>(&storage);
    const std::uint8_t* bytes =
        reinterpret_cast<const std::uint8_t*>(&addr->sin6_addr);
    const bool loopback = addr->sin6_addr.s6_addr[15U] == 1U &&
        std::all_of(bytes, bytes + 15U,
                    [](std::uint8_t b) { return b == 0U; });
    const bool link_local = bytes[0] == 0xFEU && (bytes[1] & 0xC0U) == 0x80U;
    return !loopback && !link_local && !IN6_IS_ADDR_UNSPECIFIED(&addr->sin6_addr);
  }
  return false;
}

Result<std::vector<Endpoint>> enumerate_local_interfaces() {
  std::vector<Endpoint> result;
#if defined(_WIN32)
  ULONG size = 15'000U;
  std::vector<std::uint8_t> buffer(size);
  const DWORD flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
                      GAA_FLAG_SKIP_DNS_SERVER;
  ULONG attempt = 0;
  DWORD status;
  while ((status = ::GetAdaptersAddresses(AF_UNSPEC, flags, nullptr,
                        reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()),
                        &size)) == ERROR_BUFFER_OVERFLOW &&
         attempt++ < 3U) {
    buffer.resize(size);
  }
  if (status != NO_ERROR) {
    return Error(ErrorCode::kIo,
                 std::string(__func__) + ": GetAdaptersAddresses failed");
  }
  auto* adapter = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data());
  for (; adapter != nullptr; adapter = adapter->Next) {
    if (adapter->OperStatus != IfOperStatusUp) continue;
    if (adapter->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
    for (auto* address = adapter->FirstUnicastAddress; address != nullptr;
         address = address->Next) {
      sockaddr_storage storage{};
      if (address->Address.lpSockaddr == nullptr) continue;
      if (address->Address.iSockaddrLength > static_cast<int>(sizeof(storage)))
        continue;
      std::memcpy(&storage, address->Address.lpSockaddr,
                  address->Address.iSockaddrLength);
      if (!routable_local_address(storage)) continue;
      const SockLen length =
          static_cast<SockLen>(address->Address.iSockaddrLength);
      const std::string host = numeric_host(storage, length);
      if (host.empty()) continue;
      Endpoint endpoint;
      endpoint.host = host;
      result.push_back(std::move(endpoint));
    }
  }
#else
  ifaddrs* addresses = nullptr;
  if (::getifaddrs(&addresses) != 0) {
    return Error(ErrorCode::kIo,
                 std::string(__func__) + ": getifaddrs failed");
  }
  struct IfAddrsGuard {
    ifaddrs* pointer;
    ~IfAddrsGuard() { ::freeifaddrs(pointer); }
  } guard{addresses};
  for (ifaddrs* item = addresses; item != nullptr; item = item->ifa_next) {
    if (item->ifa_addr == nullptr || item->ifa_flags == 0U) continue;
    if ((item->ifa_flags & IFF_UP) == 0U ||
        (item->ifa_flags & IFF_LOOPBACK) != 0U) continue;
    const sa_family_t family = item->ifa_addr->sa_family;
    if (family != AF_INET && family != AF_INET6) continue;
    const SockLen length = family == AF_INET
        ? static_cast<SockLen>(sizeof(sockaddr_in))
        : static_cast<SockLen>(sizeof(sockaddr_in6));
    sockaddr_storage storage{};
    std::memcpy(&storage, item->ifa_addr, length);
    if (!routable_local_address(storage)) continue;
    const std::string host = numeric_host(storage, length);
    if (host.empty()) continue;
    Endpoint endpoint;
    endpoint.host = host;
    result.push_back(std::move(endpoint));
  }
#endif
  // De-duplicate interfaces that share an address (common with virtual NICs).
  std::sort(result.begin(), result.end(), [](const Endpoint& a,
                                             const Endpoint& b) {
    return a.host < b.host;
  });
  result.erase(std::unique(result.begin(), result.end(),
                           [](const Endpoint& a, const Endpoint& b) {
                             return a.host == b.host;
                           }),
               result.end());
  return result;
}

// One candidate address plus its sockaddr length.
struct ResolvedAddress {
  sockaddr_storage storage{};
  SockLen length = 0;
};

// Resolves host/port into every candidate address, in the order the resolver
// prefers. `socktype` selects TCP or UDP so the same code serves connect, bind
// and send.
Result<std::vector<ResolvedAddress>> resolve_addresses(std::string_view host,
                                                       std::uint16_t port,
                                                       int socktype,
                                                       bool passive) {
  if (!ensure_stack()) {
    return Error(ErrorCode::kNotConfigured,
                 std::string(__func__) + ": network stack unavailable");
  }
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = socktype;
  hints.ai_flags = passive ? AI_PASSIVE : 0;
  const std::string host_text(host);
  const std::string service = std::to_string(port);

  // "Listen on any address" means IPv4-any here, not IPv6-any. Winsock leaves
  // IPV6_V6ONLY enabled for an AF_INET6 socket, so binding to "::" would accept
  // ::1 and reject 127.0.0.1 -- a listener that looks fine and refuses every
  // IPv4 client. Callers that really want IPv6 pass "::" explicitly.
  if (passive && host_text.empty()) {
    hints.ai_family = AF_INET;
  }

  addrinfo* found = nullptr;
  const int rc = ::getaddrinfo(host_text.empty() ? nullptr : host_text.c_str(),
                               service.c_str(), &hints, &found);
  if (rc != 0 || found == nullptr) {
    return Error(ErrorCode::kNotFound,
                 std::string(__func__) + ": cannot resolve " +
                     (host_text.empty() ? std::string("*") : host_text) + ":" +
                     service);
  }

  std::vector<ResolvedAddress> addresses;
  for (const addrinfo* entry = found; entry != nullptr; entry = entry->ai_next) {
    if (entry->ai_addr == nullptr) continue;
    ResolvedAddress resolved;
    std::memcpy(&resolved.storage, entry->ai_addr,
                static_cast<std::size_t>(entry->ai_addrlen));
    resolved.length = static_cast<SockLen>(entry->ai_addrlen);
    addresses.push_back(resolved);
  }
  ::freeaddrinfo(found);
  if (addresses.empty()) {
    return Error(ErrorCode::kNotFound,
                 std::string(__func__) + ": no usable address for " +
                     (host_text.empty() ? std::string("*") : host_text));
  }
  return addresses;
}

// First candidate only. Bind and send do not need the rest: a listener has one
// family by definition, and a datagram goes to one address.
Result<sockaddr_storage> resolve_address(std::string_view host,
                                         std::uint16_t port, int socktype,
                                         bool passive, SockLen* length) {
  const Result<std::vector<ResolvedAddress>> addresses =
      resolve_addresses(host, port, socktype, passive);
  if (!addresses.ok()) return addresses.error();
  *length = addresses.value().front().length;
  return addresses.value().front().storage;
}

// Non-blocking byte pump over a connected socket. Shared by TCP connections and
// POSIX IPC channels so the timeout and partial-write rules live in one place.
class SocketStream {
 public:
  explicit SocketStream(SocketHandle handle) : handle_(handle) {
    set_non_blocking(handle_);
    set_no_sigpipe(handle_);
  }

  ~SocketStream() { close(); }

  SocketStream(const SocketStream&) = delete;
  SocketStream& operator=(const SocketStream&) = delete;

  Result<std::size_t> send(const void* data, std::size_t size) {
    if (closed()) {
      return Error(ErrorCode::kInvalidState,
                   "SocketStream::send: stream already closed");
    }
    const char* bytes = static_cast<const char*>(data);
    std::size_t sent = 0;
    while (sent < size) {
      const std::size_t chunk = std::min<std::size_t>(size - sent, 1U << 20U);
      const int written = ::send(handle_, bytes + sent,
                                 static_cast<int>(chunk), send_flags());
      if (written > 0) {
        sent += static_cast<std::size_t>(written);
        continue;
      }
      const int code = socket_error();
      if (error_interrupted(code)) continue;
      if (error_would_block(code) && wait_socket(handle_, true, 5000) == 1) {
        continue;
      }
      close();
      return Error(ErrorCode::kIo, "SocketStream::send: write failed");
    }
    return sent;
  }

  IoResult try_send(const void* data, std::size_t size) {
    if (closed()) return {IoStatus::kClosed, 0};
    const std::size_t bounded = std::min<std::size_t>(
        size, static_cast<std::size_t>(std::numeric_limits<int>::max()));
    const int written = ::send(handle_, static_cast<const char*>(data),
                               static_cast<int>(bounded), send_flags());
    if (written > 0) return {IoStatus::kOk, static_cast<std::size_t>(written)};
    const int code = socket_error();
    if (error_would_block(code) || error_interrupted(code)) {
      return {IoStatus::kTimeout, 0};
    }
    close();
    return {IoStatus::kClosed, 0};
  }

  IoResult receive(void* data, std::size_t capacity, int timeout_ms) {
    if (closed()) return {IoStatus::kClosed, 0};
    const std::size_t bounded = std::min<std::size_t>(
        capacity, static_cast<std::size_t>(std::numeric_limits<int>::max()));
    for (;;) {
      const int read =
          ::recv(handle_, static_cast<char*>(data), static_cast<int>(bounded), 0);
      if (read > 0) return {IoStatus::kOk, static_cast<std::size_t>(read)};
      if (read == 0) {
        close();
        return {IoStatus::kClosed, 0};
      }
      const int code = socket_error();
      if (error_interrupted(code)) continue;
      if (!error_would_block(code)) {
        close();
        return {IoStatus::kClosed, 0};
      }
      const int ready = wait_socket(handle_, false, timeout_ms);
      if (ready == 0) return {IoStatus::kTimeout, 0};
      if (ready < 0) {
        close();
        return {IoStatus::kClosed, 0};
      }
    }
  }

  void close() {
    if (handle_ == kInvalidSocket) return;
    // shutdown() first so the peer sees the close immediately instead of
    // waiting for the next keepalive probe.
#if defined(_WIN32)
    ::shutdown(handle_, SD_BOTH);
#else
    ::shutdown(handle_, SHUT_RDWR);
#endif
    close_socket(handle_);
    handle_ = kInvalidSocket;
  }

  bool closed() const { return handle_ == kInvalidSocket; }
  SocketHandle handle() const { return handle_; }

 private:
  SocketHandle handle_ = kInvalidSocket;
};

class TcpConnectionImpl final : public TcpConnection {
 public:
  explicit TcpConnectionImpl(SocketHandle handle) : stream_(handle) {
    sockaddr_storage storage{};
    SockLen length = sizeof(storage);
    if (::getpeername(handle, reinterpret_cast<sockaddr*>(&storage), &length) ==
        0) {
      peer_ = endpoint_of(storage, length);
    }
    length = sizeof(storage);
    if (::getsockname(handle, reinterpret_cast<sockaddr*>(&storage), &length) ==
        0) {
      local_ = endpoint_of(storage, length);
    }
    set_no_delay(handle);
    set_no_sigpipe(handle);
  }

  Result<std::size_t> send(const void* data, std::size_t size) override {
    return stream_.send(data, size);
  }

  IoResult try_send(const void* data, std::size_t size) override {
    return stream_.try_send(data, size);
  }

  IoResult receive(void* data, std::size_t capacity, int timeout_ms) override {
    return stream_.receive(data, capacity, timeout_ms);
  }

  void close() override { stream_.close(); }
  bool closed() const override { return stream_.closed(); }

  IoDescriptor io_descriptor() const noexcept override {
    if (closed()) return {};
    return {static_cast<std::uintptr_t>(stream_.handle()), 1};
  }

  std::string peer_text() const override { return describe_endpoint(peer_); }

  Endpoint peer() const override { return peer_; }
  Endpoint local() const override { return local_; }

 private:
  SocketStream stream_;
  Endpoint peer_;
  Endpoint local_;
};

class TcpListenerImpl final : public TcpListener {
 public:
  TcpListenerImpl(SocketHandle handle, std::uint16_t port)
      : handle_(handle), port_(port) {}

  ~TcpListenerImpl() override { close(); }

  AcceptResult accept(int timeout_ms) override {
    AcceptResult result;
    if (handle_ == kInvalidSocket) {
      result.status = AcceptStatus::kFailed;
      result.error = "TcpListener::accept: listener already closed";
      return result;
    }
    const int ready = wait_socket(handle_, false, timeout_ms);
    if (ready == 0) return result;
    if (ready < 0) {
      result.status = AcceptStatus::kFailed;
      result.error = "TcpListener::accept: wait failed";
      return result;
    }
    sockaddr_storage storage{};
    SockLen length = sizeof(storage);
    const SocketHandle client =
        ::accept(handle_, reinterpret_cast<sockaddr*>(&storage), &length);
    if (client == kInvalidSocket) {
      const int code = socket_error();
      if (error_interrupted(code) || error_would_block(code)) return result;
      result.status = AcceptStatus::kFailed;
      result.error = "TcpListener::accept: accept failed";
      return result;
    }
    result.status = AcceptStatus::kAccepted;
    result.connection = std::make_unique<TcpConnectionImpl>(client);
    return result;
  }

  void close() override {
    if (handle_ == kInvalidSocket) return;
#if defined(_WIN32)
    ::shutdown(handle_, SD_BOTH);
#else
    ::shutdown(handle_, SHUT_RDWR);
#endif
    close_socket(handle_);
    handle_ = kInvalidSocket;
  }

  std::uint16_t port() const override { return port_; }

  IoDescriptor io_descriptor() const noexcept override {
    if (handle_ == kInvalidSocket) return {};
    return {static_cast<std::uintptr_t>(handle_), 1};
  }

 private:
  SocketHandle handle_ = kInvalidSocket;
  std::uint16_t port_ = 0;
};

class UdpSocketImpl final : public UdpSocket {
 public:
  UdpSocketImpl(SocketHandle handle, std::uint16_t port, int family)
      : handle_(handle), port_(port), family_(family) {}

  ~UdpSocketImpl() override { close(); }

  Result<std::size_t> send_to(const Endpoint& to, const void* data,
                              std::size_t size) override {
    if (handle_ == kInvalidSocket) {
      return Error(ErrorCode::kInvalidState,
                   std::string(__func__) + ": socket already closed");
    }
    SockLen length = 0;
    const Result<sockaddr_storage> address =
        resolve_address(to.host, to.port, SOCK_DGRAM, false, &length);
    if (!address.ok()) return address.error();
    const int sent =
        ::sendto(handle_, static_cast<const char*>(data),
                 static_cast<int>(size), send_flags(),
                 reinterpret_cast<const sockaddr*>(&address.value()), length);
    if (sent < 0) {
      return Error(ErrorCode::kIo, std::string(__func__) + ": cannot send to " +
                                       describe_endpoint(to));
    }
    return static_cast<std::size_t>(sent);
  }

  IoResult receive_from(void* data, std::size_t capacity, int timeout_ms,
                        Endpoint* from) override {
    if (handle_ == kInvalidSocket) return {IoStatus::kClosed, 0};
    const int ready = wait_socket(handle_, false, timeout_ms);
    if (ready == 0) return {IoStatus::kTimeout, 0};
    if (ready < 0) return {IoStatus::kClosed, 0};
    sockaddr_storage storage{};
    SockLen length = sizeof(storage);
    const std::size_t bounded = std::min<std::size_t>(
        capacity, static_cast<std::size_t>(std::numeric_limits<int>::max()));
    const int read = ::recvfrom(handle_, static_cast<char*>(data),
                                static_cast<int>(bounded), 0,
                                reinterpret_cast<sockaddr*>(&storage), &length);
    if (read < 0) {
      const int code = socket_error();
      if (error_would_block(code) || error_interrupted(code)) {
        return {IoStatus::kTimeout, 0};
      }
      return {IoStatus::kClosed, 0};
    }
    if (from != nullptr) *from = endpoint_of(storage, length);
    return {IoStatus::kOk, static_cast<std::size_t>(read)};
  }

  void close() override {
    if (handle_ == kInvalidSocket) return;
    close_socket(handle_);
    handle_ = kInvalidSocket;
  }

  std::uint16_t port() const override { return port_; }

  IoDescriptor io_descriptor() const noexcept override {
    if (handle_ == kInvalidSocket) return {};
    return {static_cast<std::uintptr_t>(handle_), 1};
  }

  Result<void> join_multicast(std::string_view group,
                              std::string_view local) override {
    if (handle_ == kInvalidSocket) {
      return Error(ErrorCode::kInvalidState,
                   std::string(__func__) + ": socket already closed");
    }
    const std::string group_text(group);
    const std::string local_text(local);
    if (group_text.find(':') != std::string::npos) {
      ipv6_mreq membership{};
      if (::inet_pton(AF_INET6, group_text.c_str(),
                      &membership.ipv6mr_multiaddr) != 1) {
        return Error(ErrorCode::kInvalidArgument,
                     std::string(__func__) + ": invalid multicast group " +
                         group_text);
      }
      membership.ipv6mr_interface = 0U;
      if (!local.empty()) {
        // For IPv6 link-local multicast `local` is the interface index.
        char* end = nullptr;
        const unsigned long index =
            std::strtoul(local_text.c_str(), &end, 10);
        if (end == local_text.c_str() || *end != '\0' || index == 0UL) {
          return Error(ErrorCode::kInvalidArgument,
                       std::string(__func__) + ": invalid interface index " +
                           local_text);
        }
        membership.ipv6mr_interface =
            static_cast<decltype(membership.ipv6mr_interface)>(index);
      }
      if (::setsockopt(handle_, IPPROTO_IPV6, IPV6_JOIN_GROUP,
                       reinterpret_cast<const char*>(&membership),
                       sizeof(membership)) != 0) {
        return Error(ErrorCode::kIo, std::string(__func__) +
                                         ": cannot join multicast group " +
                                         std::string(group));
      }
      return {};
    }
    ip_mreq membership{};
    if (::inet_pton(AF_INET, group_text.c_str(), &membership.imr_multiaddr) !=
        1) {
      return Error(ErrorCode::kInvalidArgument,
                   std::string(__func__) + ": invalid multicast group " +
                       group_text);
    }
    membership.imr_interface.s_addr = htonl(INADDR_ANY);
    if (!local.empty()) {
      if (::inet_pton(AF_INET, local_text.c_str(),
                      &membership.imr_interface) != 1) {
        return Error(ErrorCode::kInvalidArgument,
                     std::string(__func__) + ": invalid local interface " +
                         local_text);
      }
    }
    if (::setsockopt(handle_, IPPROTO_IP, IP_ADD_MEMBERSHIP,
                     reinterpret_cast<const char*>(&membership),
                     sizeof(membership)) != 0) {
      return Error(ErrorCode::kIo, std::string(__func__) +
                                       ": cannot join multicast group " +
                                       std::string(group));
    }
    return {};
  }

  Result<void> set_multicast_ttl(int ttl) override {
    if (handle_ == kInvalidSocket) {
      return Error(ErrorCode::kInvalidState,
                   std::string(__func__) + ": socket already closed");
    }
    const int clamped = std::clamp(ttl, 0, 255);
    if (family_ == AF_INET6) {
      if (::setsockopt(handle_, IPPROTO_IPV6, IPV6_MULTICAST_HOPS,
                       reinterpret_cast<const char*>(&clamped),
                       sizeof(clamped)) != 0) {
        return Error(ErrorCode::kIo,
                     std::string(__func__) + ": cannot set multicast TTL");
      }
      return {};
    }
    const unsigned char value = static_cast<unsigned char>(clamped);
    if (::setsockopt(handle_, IPPROTO_IP, IP_MULTICAST_TTL,
                     reinterpret_cast<const char*>(&value), sizeof(value)) !=
        0) {
      return Error(ErrorCode::kIo,
                   std::string(__func__) + ": cannot set multicast TTL");
    }
    return {};
  }

 private:
  SocketHandle handle_ = kInvalidSocket;
  std::uint16_t port_ = 0;
  int family_ = AF_INET;
};

#if defined(_WIN32)

std::wstring pipe_path(std::string_view name) {
  std::wstring wide(L"\\\\.\\pipe\\apparch-");
  wide.reserve(name.size() + 15);
  for (const char character : name) {
    wide.push_back(static_cast<wchar_t>(static_cast<unsigned char>(character)));
  }
  return wide;
}

// Named pipe channel with overlapped I/O. Overlapped is what makes a timeout
// possible at all: a synchronous ReadFile on a pipe blocks until data arrives or
// the peer closes, which would pin the worker thread.
class PipeChannelImpl final : public ByteChannel {
 public:
  PipeChannelImpl(HANDLE pipe, std::string peer)
      : pipe_(pipe), peer_(std::move(peer)) {
    read_overlapped_.hEvent = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
    write_overlapped_.hEvent = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
  }

  ~PipeChannelImpl() override { close(); }

  Result<std::size_t> send(const void* data, std::size_t size) override {
    if (pipe_ == INVALID_HANDLE_VALUE) {
      return Error(ErrorCode::kInvalidState,
                   std::string(__func__) + ": pipe already closed");
    }
    const char* bytes = static_cast<const char*>(data);
    std::size_t sent = 0;
    while (sent < size) {
      const DWORD chunk =
          static_cast<DWORD>(std::min<std::size_t>(size - sent, 1U << 20U));
      ::ResetEvent(write_overlapped_.hEvent);
      DWORD written = 0;
      if (::WriteFile(pipe_, bytes + sent, chunk, &written,
                      &write_overlapped_) == FALSE) {
        if (::GetLastError() != ERROR_IO_PENDING ||
            ::WaitForSingleObject(write_overlapped_.hEvent, 5000) !=
                WAIT_OBJECT_0 ||
            ::GetOverlappedResult(pipe_, &write_overlapped_, &written, FALSE) ==
                FALSE) {
          close();
          return Error(ErrorCode::kIo,
                       std::string(__func__) + ": pipe write failed");
        }
      }
      if (written == 0) {
        close();
        return Error(ErrorCode::kIo,
                     std::string(__func__) + ": pipe write made no progress");
      }
      sent += written;
    }
    return sent;
  }

  IoResult try_send(const void* data, std::size_t size) override {
    if (pipe_ == INVALID_HANDLE_VALUE) return {IoStatus::kClosed, 0};
    const DWORD chunk = static_cast<DWORD>(
        std::min<std::size_t>(size, 1U << 20U));
    ::ResetEvent(write_overlapped_.hEvent);
    DWORD written = 0;
    if (::WriteFile(pipe_, data, chunk, &written, &write_overlapped_) == FALSE) {
      if (::GetLastError() != ERROR_IO_PENDING) {
        close();
        return {IoStatus::kClosed, 0};
      }
      if (::WaitForSingleObject(write_overlapped_.hEvent, 0) !=
          WAIT_OBJECT_0) {
        // Cancel and drain before the OVERLAPPED can be reused.
        ::CancelIoEx(pipe_, &write_overlapped_);
        ::WaitForSingleObject(write_overlapped_.hEvent, INFINITE);
        DWORD drained = 0;
        ::GetOverlappedResult(pipe_, &write_overlapped_, &drained, FALSE);
        return {IoStatus::kTimeout, 0};
      }
      if (::GetOverlappedResult(pipe_, &write_overlapped_, &written, FALSE) ==
          FALSE) {
        close();
        return {IoStatus::kClosed, 0};
      }
    }
    if (written == 0) {
      close();
      return {IoStatus::kClosed, 0};
    }
    return {IoStatus::kOk, static_cast<std::size_t>(written)};
  }

  IoResult receive(void* data, std::size_t capacity, int timeout_ms) override {
    if (pipe_ == INVALID_HANDLE_VALUE) return {IoStatus::kClosed, 0};
    ::ResetEvent(read_overlapped_.hEvent);
    DWORD read = 0;
    if (::ReadFile(pipe_, data, static_cast<DWORD>(capacity), &read,
                   &read_overlapped_) == FALSE) {
      const DWORD code = ::GetLastError();
      if (code == ERROR_BROKEN_PIPE || code == ERROR_PIPE_NOT_CONNECTED) {
        close();
        return {IoStatus::kClosed, 0};
      }
      if (code != ERROR_IO_PENDING) {
        close();
        return {IoStatus::kClosed, 0};
      }
      const DWORD wait = ::WaitForSingleObject(
          read_overlapped_.hEvent,
          timeout_ms < 0 ? INFINITE : static_cast<DWORD>(timeout_ms));
      if (wait == WAIT_TIMEOUT) {
        // CancelIoEx completes the operation with ERROR_OPERATION_ABORTED, and
        // the OVERLAPPED must be drained before it can be reused.
        ::CancelIoEx(pipe_, &read_overlapped_);
        ::WaitForSingleObject(read_overlapped_.hEvent, INFINITE);
        DWORD drained = 0;
        ::GetOverlappedResult(pipe_, &read_overlapped_, &drained, FALSE);
        return {IoStatus::kTimeout, 0};
      }
      if (::GetOverlappedResult(pipe_, &read_overlapped_, &read, FALSE) ==
          FALSE) {
        close();
        return {IoStatus::kClosed, 0};
      }
    }
    if (read == 0) {
      close();
      return {IoStatus::kClosed, 0};
    }
    return {IoStatus::kOk, read};
  }

  void close() override {
    if (pipe_ == INVALID_HANDLE_VALUE) return;
    ::CancelIoEx(pipe_, nullptr);
    ::CloseHandle(pipe_);
    pipe_ = INVALID_HANDLE_VALUE;
    if (read_overlapped_.hEvent != nullptr) {
      ::CloseHandle(read_overlapped_.hEvent);
      read_overlapped_.hEvent = nullptr;
    }
    if (write_overlapped_.hEvent != nullptr) {
      ::CloseHandle(write_overlapped_.hEvent);
      write_overlapped_.hEvent = nullptr;
    }
  }

  bool closed() const override { return pipe_ == INVALID_HANDLE_VALUE; }

  IoDescriptor io_descriptor() const noexcept override {
    if (pipe_ == INVALID_HANDLE_VALUE) return {};
    return {reinterpret_cast<std::uintptr_t>(pipe_), 2};
  }

  std::string peer_text() const override { return peer_; }

 private:
  HANDLE pipe_ = INVALID_HANDLE_VALUE;
  OVERLAPPED read_overlapped_{};
  OVERLAPPED write_overlapped_{};
  std::string peer_;
};

class PipeServerImpl final : public PipeServer {
 public:
  explicit PipeServerImpl(std::string name) : name_(std::move(name)) {
    path_ = pipe_path(name_);
    // Create the first instances immediately: a client may call connect right
    // after listen(), before the owner gets around to accept().
    ensure_pool();
  }

  ~PipeServerImpl() override { close(); }

  AcceptResult accept(int timeout_ms) override {
    AcceptResult result;
    if (closed_) {
      result.status = AcceptStatus::kFailed;
      result.error = "PipeServer::accept: server already closed";
      return result;
    }
    ensure_pool();
    if (pending_.empty()) {
      result.status = AcceptStatus::kFailed;
      result.error = "PipeServer::accept: cannot create pipe " + name_;
      return result;
    }

    const auto deadline =
        std::chrono::steady_clock::now() +
        std::chrono::milliseconds(timeout_ms < 0 ? 30000 : timeout_ms);
    for (;;) {
      for (auto it = pending_.begin(); it != pending_.end(); ++it) {
        if (::WaitForSingleObject(it->event, 0) != WAIT_OBJECT_0) continue;
        if (!it->ready) {
          DWORD drained = 0;
          if (::GetOverlappedResult(it->pipe, &it->overlapped, &drained,
                                    FALSE) == FALSE) {
            const DWORD code = ::GetLastError();
            if (code != ERROR_PIPE_CONNECTED) {
              close_pending(*it);
              pending_.erase(it);
              ensure_pool();
              break;  // restart the scan on the new vector
            }
          }
        }
        const HANDLE accepted = it->pipe;
        ::CloseHandle(it->event);
        pending_.erase(it);
        ensure_pool();
        result.status = AcceptStatus::kAccepted;
        result.connection = std::make_unique<PipeChannelImpl>(
            accepted, "pipe:" + name_);
        return result;
      }

      if (timeout_ms == 0) return result;  // kTimeout
      if (std::chrono::steady_clock::now() >= deadline) return result;

      std::vector<HANDLE> events;
      events.reserve(pending_.size());
      for (const auto& entry : pending_) events.push_back(entry.event);
      if (events.empty()) return result;
      const auto remaining =
          std::chrono::duration_cast<std::chrono::milliseconds>(
              deadline - std::chrono::steady_clock::now())
              .count();
      const DWORD wait = ::WaitForMultipleObjects(
          static_cast<DWORD>(events.size()), events.data(), FALSE,
          static_cast<DWORD>(std::max<std::int64_t>(remaining, 1)));
      if (wait == WAIT_TIMEOUT) return result;
      if (wait == WAIT_FAILED) {
        result.status = AcceptStatus::kFailed;
        result.error = "PipeServer::accept: wait failed for " + name_;
        return result;
      }
    }
  }

  void close() override {
    closed_ = true;
    for (auto& entry : pending_) close_pending(entry);
    pending_.clear();
  }

 private:
  struct Pending {
    HANDLE pipe = INVALID_HANDLE_VALUE;
    OVERLAPPED overlapped{};
    HANDLE event = nullptr;
    bool ready = false;  // completed synchronously
  };

  static constexpr std::size_t kPoolSize = 2;

  void close_pending(Pending& entry) {
    if (entry.pipe != INVALID_HANDLE_VALUE) {
      ::CancelIoEx(entry.pipe, &entry.overlapped);
      ::CloseHandle(entry.pipe);
      entry.pipe = INVALID_HANDLE_VALUE;
    }
    if (entry.event != nullptr) {
      ::CloseHandle(entry.event);
      entry.event = nullptr;
    }
  }

  void ensure_pool() {
    while (pending_.size() < kPoolSize) {
      // Restrict the pipe to SYSTEM, Administrators and the current owner.
      PSECURITY_DESCRIPTOR descriptor = nullptr;
      SECURITY_ATTRIBUTES attributes{};
      attributes.nLength = sizeof(attributes);
      if (::ConvertStringSecurityDescriptorToSecurityDescriptorW(
              L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)",
              SDDL_REVISION_1, &descriptor, nullptr) != FALSE) {
        attributes.lpSecurityDescriptor = descriptor;
      }
      const HANDLE pipe = ::CreateNamedPipeW(
          path_.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
          PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
          PIPE_UNLIMITED_INSTANCES, 64U * 1024U, 64U * 1024U, 0,
          descriptor == nullptr ? nullptr : &attributes);
      if (descriptor != nullptr) ::LocalFree(descriptor);
      if (pipe == INVALID_HANDLE_VALUE) return;

      // Construct in place: the OVERLAPPED address is handed to the kernel,
      // so moving the element afterwards would leave it pointing at freed
      // stack memory.
      pending_.emplace_back();
      Pending& entry = pending_.back();
      entry.pipe = pipe;
      entry.event = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
      entry.overlapped.hEvent = entry.event;
      const BOOL connected = ::ConnectNamedPipe(pipe, &entry.overlapped);
      if (connected != FALSE) {
        entry.ready = true;
        ::SetEvent(entry.event);
      } else {
        const DWORD code = ::GetLastError();
        if (code == ERROR_PIPE_CONNECTED) {
          entry.ready = true;
          ::SetEvent(entry.event);
        } else if (code != ERROR_IO_PENDING) {
          close_pending(entry);
          pending_.pop_back();
          return;
        }
      }
    }
  }

  std::string name_;
  std::wstring path_;
  std::deque<Pending> pending_;
  bool closed_ = false;
};

Result<std::unique_ptr<ByteChannel>> connect_pipe(std::string_view name,
                                                 int timeout_ms) {
  const std::wstring path = pipe_path(name);
  // WaitNamedPipe covers "the server has no instance waiting yet"; CreateFile
  // then either succeeds or reports a real error.
  if (timeout_ms > 0) {
    ::WaitNamedPipeW(path.c_str(), static_cast<DWORD>(timeout_ms));
  }
  HANDLE pipe = ::CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, 0,
                              nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED,
                              nullptr);
  if (pipe == INVALID_HANDLE_VALUE) {
    return Error(ErrorCode::kIo, std::string(__func__) + ": cannot open pipe " +
                                     std::string(name));
  }
  return std::unique_ptr<ByteChannel>(
      new PipeChannelImpl(pipe, "pipe:" + std::string(name)));
}

#else  // POSIX: a Unix domain socket plays the same role.

std::string pipe_path(std::string_view name) {
  return "/tmp/apparch-" + std::string(name) + ".sock";
}

class PipeChannelImpl final : public ByteChannel {
 public:
  PipeChannelImpl(SocketHandle handle, std::string peer)
      : stream_(handle), peer_(std::move(peer)) {}

  Result<std::size_t> send(const void* data, std::size_t size) override {
    return stream_.send(data, size);
  }

  IoResult try_send(const void* data, std::size_t size) override {
    return stream_.try_send(data, size);
  }

  IoResult receive(void* data, std::size_t capacity, int timeout_ms) override {
    return stream_.receive(data, capacity, timeout_ms);
  }

  void close() override { stream_.close(); }
  bool closed() const override { return stream_.closed(); }

  IoDescriptor io_descriptor() const noexcept override {
    if (closed()) return {};
    return {static_cast<std::uintptr_t>(stream_.handle()), 1};
  }

  std::string peer_text() const override { return peer_; }

 private:
  SocketStream stream_;
  std::string peer_;
};

class PipeServerImpl final : public PipeServer {
 public:
  PipeServerImpl(SocketHandle handle, std::string path)
      : handle_(handle), path_(std::move(path)) {}

  ~PipeServerImpl() override { close(); }

  AcceptResult accept(int timeout_ms) override {
    AcceptResult result;
    if (handle_ == kInvalidSocket) {
      result.status = AcceptStatus::kFailed;
      result.error = "PipeServer::accept: server already closed";
      return result;
    }
    const int ready = wait_socket(handle_, false, timeout_ms);
    if (ready == 0) return result;
    if (ready < 0) {
      result.status = AcceptStatus::kFailed;
      result.error = "PipeServer::accept: wait failed";
      return result;
    }
    const SocketHandle client = ::accept(handle_, nullptr, nullptr);
    if (client == kInvalidSocket) {
      result.status = AcceptStatus::kFailed;
      result.error = "PipeServer::accept: accept failed";
      return result;
    }
    result.status = AcceptStatus::kAccepted;
    result.connection = std::make_unique<PipeChannelImpl>(
        client, "pipe:" + std::string(path_));
    return result;
  }

  void close() override {
    if (handle_ == kInvalidSocket) return;
    close_socket(handle_);
    handle_ = kInvalidSocket;
    ::unlink(path_.c_str());
  }

 private:
  SocketHandle handle_ = kInvalidSocket;
  std::string path_;
};

Result<std::unique_ptr<ByteChannel>> connect_pipe(std::string_view name,
                                                 int timeout_ms) {
  // A Unix domain socket connect either succeeds or fails immediately; the
  // timeout only matters on Windows, where the server may not have an instance
  // waiting yet.
  (void)timeout_ms;
  const std::string path = pipe_path(name);
  sockaddr_un address{};
  address.sun_family = AF_UNIX;
  if (path.size() >= sizeof(address.sun_path)) {
    return Error(ErrorCode::kInvalidArgument,
                 std::string(__func__) + ": pipe name too long");
  }
  std::memcpy(address.sun_path, path.c_str(), path.size());
  const SocketHandle handle = ::socket(AF_UNIX, SOCK_STREAM, 0);
  if (handle == kInvalidSocket) {
    return Error(ErrorCode::kIo,
                 std::string(__func__) + ": cannot create socket");
  }
  if (::connect(handle, reinterpret_cast<sockaddr*>(&address),
                sizeof(address)) != 0) {
    close_socket(handle);
    return Error(ErrorCode::kIo,
                 std::string(__func__) + ": cannot connect to " + path);
  }
  set_no_delay(handle);
  set_no_sigpipe(handle);
  return std::unique_ptr<ByteChannel>(
      new PipeChannelImpl(handle, "pipe:" + std::string(name)));
}

#endif

class AsyncTcpConnectImpl final : public AsyncTcpConnect {
 public:
  Result<void> start(const Endpoint& endpoint, int timeout_ms) override {
    close();
    deadline_ = std::chrono::steady_clock::now() +
                std::chrono::milliseconds(std::max(timeout_ms, 1));
    target_ = endpoint;

    // getaddrinfo can block for seconds on a broken resolver. Run it on a
    // detached thread whose state is shared, so the I/O thread keeps serving
    // other peers and a late answer is simply discarded after close().
    auto state = std::make_shared<ResolveState>();
    resolver_ = state;
    const std::string host = endpoint.host;
    const std::uint16_t port = endpoint.port;
    std::thread([state, host, port] {
      auto resolved = resolve_addresses(host, port, SOCK_STREAM, false);
      std::lock_guard<std::mutex> lock(state->mutex);
      if (state->cancelled) return;
      if (resolved) {
        state->addresses = std::move(resolved).take();
      } else {
        state->error = resolved.error().message;
      }
      state->ready = true;
    }).detach();
    return Result<void>();
  }

  ConnectAttempt step() override {
    if (resolver_) {
      std::vector<ResolvedAddress> addresses;
      std::string error;
      {
        std::lock_guard<std::mutex> lock(resolver_->mutex);
        if (!resolver_->ready) {
          if (std::chrono::steady_clock::now() > deadline_) {
            error_ = std::string(__func__) + ": resolve " +
                     describe_endpoint(target_) + " timed out";
            close();
            return {ConnectProgress::kFailed, nullptr, error_};
          }
          return {ConnectProgress::kPending, nullptr, {}};
        }
        addresses = std::move(resolver_->addresses);
        error = resolver_->error;
      }
      resolver_.reset();
      if (!error.empty()) {
        error_ = error;
        return {ConnectProgress::kFailed, nullptr, error_};
      }
      candidates_ = std::move(addresses);
      next_ = 0;
      begin_next();
      if (handle_ == kInvalidSocket) {
        return {ConnectProgress::kFailed, nullptr, error_};
      }
    }

    if (handle_ == kInvalidSocket) {
      if (finished()) {
        return {ConnectProgress::kFailed, nullptr,
                error_.empty() ? "AsyncTcpConnect::step: no address"
                               : error_};
      }
      begin_next();
      if (handle_ == kInvalidSocket) {
        return {ConnectProgress::kFailed, nullptr, error_};
      }
    }
    const auto now = std::chrono::steady_clock::now();
    if (now > deadline_) {
      error_ = std::string(__func__) + ": connect to " +
               describe_endpoint(target_) + " timed out";
      close();
      return {ConnectProgress::kFailed, nullptr, error_};
    }
    // Do not spend the whole budget on one candidate: a host that resolves to
    // both ::1 and 127.0.0.1 must fall through quickly when only one listens.
    if (now > attempt_deadline_) {
      close_socket(handle_);
      handle_ = kInvalidSocket;
      begin_next();
      if (finished()) return {ConnectProgress::kFailed, nullptr, error_};
      return {ConnectProgress::kPending, nullptr, {}};
    }
    const int ready = wait_socket(handle_, true, 0);
    if (ready == 0) return {ConnectProgress::kPending, nullptr, {}};
    if (ready < 0) {
      error_ = std::string(__func__) + ": select failed for " +
               describe_endpoint(target_);
      close();
      return {ConnectProgress::kFailed, nullptr, error_};
    }

    int pending = 0;
    SockLen length = sizeof(pending);
    ::getsockopt(handle_, SOL_SOCKET, SO_ERROR,
                 reinterpret_cast<char*>(&pending), &length);
    if (pending == 0) {
      auto connection = std::make_unique<TcpConnectionImpl>(handle_);
      handle_ = kInvalidSocket;
      candidates_.clear();
      next_ = 0;
      return {ConnectProgress::kConnected, std::move(connection), {}};
    }

    close_socket(handle_);
    handle_ = kInvalidSocket;
    error_ = std::string(__func__) + ": connect to " +
             describe_endpoint(target_) + " failed";
    begin_next();
    if (finished()) return {ConnectProgress::kFailed, nullptr, error_};
    return {ConnectProgress::kPending, nullptr, {}};
  }

  IoDescriptor io_descriptor() const noexcept override {
    if (handle_ == kInvalidSocket) return {};
    return {static_cast<std::uintptr_t>(handle_), 1};
  }

  void close() override {
    if (resolver_) {
      {
        std::lock_guard<std::mutex> lock(resolver_->mutex);
        resolver_->cancelled = true;
      }
      resolver_.reset();
    }
    if (handle_ != kInvalidSocket) {
      close_socket(handle_);
      handle_ = kInvalidSocket;
    }
    candidates_.clear();
    next_ = 0;
  }

  bool finished() const noexcept override {
    if (resolver_) return false;
    return handle_ == kInvalidSocket && next_ >= candidates_.size();
  }

 private:
  struct ResolveState {
    std::mutex mutex;
    std::vector<ResolvedAddress> addresses;
    std::string error;
    bool ready = false;
    bool cancelled = false;
  };

  void begin_next() {
    const auto now = std::chrono::steady_clock::now();
    const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
                               deadline_ - now)
                               .count();
    attempt_deadline_ =
        now + std::chrono::milliseconds(std::max<std::int64_t>(
                  std::min<std::int64_t>(remaining, 400), 1));
    while (next_ < candidates_.size()) {
      const ResolvedAddress& address = candidates_[next_++];
      handle_ = ::socket(address.storage.ss_family, SOCK_STREAM, IPPROTO_TCP);
      if (handle_ == kInvalidSocket) continue;
      set_non_blocking(handle_);
      set_no_sigpipe(handle_);
      const int rc = ::connect(
          handle_, reinterpret_cast<const sockaddr*>(&address.storage),
          address.length);
      if (rc == 0) return;
      const int code = socket_error();
      if (error_would_block(code) || error_interrupted(code)) return;
      close_socket(handle_);
      handle_ = kInvalidSocket;
    }
    error_ = std::string(__func__) + ": no usable address for " +
             describe_endpoint(target_);
  }

  SocketHandle handle_ = kInvalidSocket;
  std::shared_ptr<ResolveState> resolver_;
  std::vector<ResolvedAddress> candidates_;
  std::size_t next_ = 0;
  Endpoint target_;
  std::string error_;
  std::chrono::steady_clock::time_point deadline_{};
  std::chrono::steady_clock::time_point attempt_deadline_{};
};

// One reactor serves one I/O thread. Sockets are ready when select() says so;
// Windows named pipes cannot be selected, so they are checked with
// PeekNamedPipe on every wait. A pipe check is a cheap kernel call and keeps
// the same interface for both transports.
class IoReactorImpl final : public IoReactor {
 public:
  Result<Token> watch(ByteChannel& channel) override {
    return add(channel.io_descriptor());
  }

  Result<Token> watch(TcpListener& listener) override {
    return add(listener.io_descriptor());
  }

  Result<Token> watch(UdpSocket& socket) override {
    return add(socket.io_descriptor());
  }

  Result<Token> watch(AsyncTcpConnect& connector) override {
    return add(connector.io_descriptor());
  }

  Result<void> unwatch(Token token) override {
    for (auto it = registrations_.begin(); it != registrations_.end(); ++it) {
      if (it->token == token) {
        registrations_.erase(it);
        return Result<void>();
      }
    }
    return Error(ErrorCode::kNotFound,
                 std::string(__func__) + ": unknown token " +
                     std::to_string(token));
  }

  Result<void> watch_write(Token token, bool enable) override {
    for (auto& registration : registrations_) {
      if (registration.token == token) {
        registration.want_write = enable;
        return Result<void>();
      }
    }
    return Error(ErrorCode::kNotFound,
                 std::string(__func__) + ": unknown token " +
                     std::to_string(token));
  }

  std::string error_text() const override { return error_; }

  int wait(std::vector<Event>& events, int timeout_ms) override {
    events.clear();
    error_.clear();
    if (timeout_ms < 0) timeout_ms = 1000;

#if defined(_WIN32)
    std::size_t socket_count = 0;
    for (const auto& registration : registrations_) {
      if (registration.descriptor.kind == 1) ++socket_count;
    }
    // Check before FD_SET: the macro writes into a fixed-size fd_set and a
    // 65th descriptor would already corrupt memory.
    if (socket_count > static_cast<std::size_t>(FD_SETSIZE)) {
      error_ = std::string(__func__) + ": " + std::to_string(socket_count) +
               " descriptors exceed FD_SETSIZE (" +
               std::to_string(FD_SETSIZE) + ")";
      return -1;
    }
    fd_set readable;
    fd_set writable;
    fd_set failed;
    FD_ZERO(&readable);
    FD_ZERO(&writable);
    FD_ZERO(&failed);

    for (const auto& registration : registrations_) {
      if (registration.descriptor.kind == 0) continue;
      if (registration.descriptor.kind == 2) {
        const HANDLE pipe =
            reinterpret_cast<HANDLE>(registration.descriptor.handle);
        DWORD available = 0;
        if (::PeekNamedPipe(pipe, nullptr, 0, nullptr, &available, nullptr) ==
            FALSE) {
          events.push_back({registration.token, false, false, true});
          continue;
        }
        if (available > 0) {
          events.push_back({registration.token, true, false, false});
        } else if (registration.want_write) {
          events.push_back({registration.token, false, true, false});
        }
        continue;
      }
      const SOCKET handle =
          static_cast<SOCKET>(registration.descriptor.handle);
      FD_SET(handle, &readable);
      FD_SET(handle, &failed);
      if (registration.want_write) FD_SET(handle, &writable);
    }

    if (socket_count == 0) {
      if (events.empty() && timeout_ms > 0) {
        ::Sleep(static_cast<DWORD>(timeout_ms));
      }
      return static_cast<int>(events.size());
    }

    timeval tv{};
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = static_cast<long>((timeout_ms % 1000) * 1000);
    const int rc = ::select(0, &readable, &writable, &failed, &tv);
    if (rc < 0) return -1;
    if (rc > 0) {
      for (const auto& registration : registrations_) {
        if (registration.descriptor.kind != 1) continue;
        const SOCKET handle =
            static_cast<SOCKET>(registration.descriptor.handle);
        Event event{registration.token, FD_ISSET(handle, &readable) != 0,
                    FD_ISSET(handle, &writable) != 0,
                    FD_ISSET(handle, &failed) != 0};
        if (event.readable || event.writable || event.failed) {
          events.push_back(event);
        }
      }
    }
    return static_cast<int>(events.size());
#else
    fd_set readable;
    fd_set writable;
    fd_set failed;
    FD_ZERO(&readable);
    FD_ZERO(&writable);
    FD_ZERO(&failed);
    int highest = -1;
    for (const auto& registration : registrations_) {
      if (registration.descriptor.kind == 0) continue;
      highest = std::max(highest,
                         static_cast<int>(registration.descriptor.handle));
    }
    if (highest >= FD_SETSIZE) {
      error_ = std::string(__func__) + ": descriptor " +
               std::to_string(highest) + " exceeds FD_SETSIZE (" +
               std::to_string(FD_SETSIZE) + ")";
      return -1;
    }
    if (highest < 0) {
      if (timeout_ms > 0) {
        std::this_thread::sleep_for(std::chrono::milliseconds(timeout_ms));
      }
      return 0;
    }
    for (const auto& registration : registrations_) {
      if (registration.descriptor.kind == 0) continue;
      const int handle = static_cast<int>(registration.descriptor.handle);
      FD_SET(handle, &readable);
      FD_SET(handle, &failed);
      if (registration.want_write) FD_SET(handle, &writable);
    }
    timeval tv{};
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = static_cast<long>((timeout_ms % 1000) * 1000);
    const int rc = ::select(highest + 1, &readable, &writable, &failed, &tv);
    if (rc < 0) {
      if (error_interrupted(socket_error())) return 0;
      return -1;
    }
    if (rc > 0) {
      for (const auto& registration : registrations_) {
        if (registration.descriptor.kind == 0) continue;
        const int handle = static_cast<int>(registration.descriptor.handle);
        Event event{registration.token, FD_ISSET(handle, &readable) != 0,
                    FD_ISSET(handle, &writable) != 0,
                    FD_ISSET(handle, &failed) != 0};
        if (event.readable || event.writable || event.failed) {
          events.push_back(event);
        }
      }
    }
    return static_cast<int>(events.size());
#endif
  }

 private:
  struct Registration {
    Token token = 0;
    IoDescriptor descriptor{};
    bool want_write = false;
  };

  Result<Token> add(IoDescriptor descriptor) {
    if (descriptor.kind == 0) {
      return Error(ErrorCode::kInvalidState,
                   std::string(__func__) + ": descriptor is closed");
    }
    const Token token = next_++;
    registrations_.push_back({token, descriptor, false});
    return token;
  }

  Token next_ = 1;
  std::string error_;
  std::vector<Registration> registrations_;
};

}  // namespace

bool network_available() { return ensure_stack(); }

Result<std::vector<Endpoint>> local_interfaces() {
  if (!ensure_stack()) {
    return Error(ErrorCode::kIo,
                 std::string(__func__) + ": network stack unavailable");
  }
  return enumerate_local_interfaces();
}

Result<std::unique_ptr<IoReactor>> IoReactor::create() {
  return std::unique_ptr<IoReactor>(new IoReactorImpl());
}

Result<std::unique_ptr<AsyncTcpConnect>> AsyncTcpConnect::create() {
  return std::unique_ptr<AsyncTcpConnect>(new AsyncTcpConnectImpl());
}

Result<std::string> resolve_host(std::string_view host) {
  SockLen length = 0;
  const Result<sockaddr_storage> address =
      resolve_address(host, 0, SOCK_STREAM, false, &length);
  if (!address.ok()) return address.error();
  return numeric_host(address.value(), length);
}

std::string describe_endpoint(const Endpoint& endpoint) {
  if (endpoint.host.find(':') != std::string::npos) {
    return "[" + endpoint.host + "]:" + std::to_string(endpoint.port);
  }
  return (endpoint.host.empty() ? std::string("*") : endpoint.host) + ":" +
         std::to_string(endpoint.port);
}

Result<Endpoint> parse_endpoint(std::string_view text) {
  if (text.empty()) {
    return Error(ErrorCode::kInvalidArgument,
                 std::string(__func__) + ": empty endpoint");
  }
  Endpoint endpoint;
  std::string_view port_text;
  if (text.front() == '[') {
    const std::size_t close = text.find(']');
    if (close == std::string_view::npos || close + 1 >= text.size() ||
        text[close + 1] != ':') {
      return Error(ErrorCode::kInvalidArgument,
                   std::string(__func__) + ": malformed IPv6 endpoint");
    }
    endpoint.host = std::string(text.substr(1, close - 1));
    port_text = text.substr(close + 2);
  } else {
    const std::size_t colon = text.rfind(':');
    if (colon == std::string_view::npos) {
      port_text = text;  // bare port: listen on every address
    } else {
      endpoint.host = std::string(text.substr(0, colon));
      port_text = text.substr(colon + 1);
    }
  }
  if (port_text.empty() ||
      !std::all_of(port_text.begin(), port_text.end(), [](char character) {
        return character >= '0' && character <= '9';
      })) {
    return Error(ErrorCode::kInvalidArgument,
                 std::string(__func__) + ": port is not a number");
  }
  const unsigned long port = std::stoul(std::string(port_text));
  if (port > 65535UL) {
    return Error(ErrorCode::kInvalidArgument,
                 std::string(__func__) + ": port out of range");
  }
  endpoint.port = static_cast<std::uint16_t>(port);
  return endpoint;
}

Result<std::unique_ptr<TcpListener>> TcpListener::bind(const Endpoint& endpoint,
                                                       int backlog) {
  SockLen length = 0;
  const Result<sockaddr_storage> address = resolve_address(
      endpoint.host, endpoint.port, SOCK_STREAM, true, &length);
  if (!address.ok()) return address.error();
  const SocketHandle handle =
      ::socket(reinterpret_cast<const sockaddr*>(&address.value())->sa_family,
               SOCK_STREAM, IPPROTO_TCP);
  if (handle == kInvalidSocket) {
    return Error(ErrorCode::kIo,
                 std::string(__func__) + ": cannot create socket");
  }
  set_bind_reuse(handle);
  set_dual_stack(handle,
                 reinterpret_cast<const sockaddr*>(&address.value())->sa_family);
  if (::bind(handle, reinterpret_cast<const sockaddr*>(&address.value()),
             length) != 0) {
    close_socket(handle);
    return Error(ErrorCode::kIo, std::string(__func__) + ": cannot bind " +
                                     describe_endpoint(endpoint));
  }
  if (::listen(handle, backlog) != 0) {
    close_socket(handle);
    return Error(ErrorCode::kIo, std::string(__func__) + ": cannot listen on " +
                                     describe_endpoint(endpoint));
  }
  sockaddr_storage bound{};
  SockLen bound_length = sizeof(bound);
  if (::getsockname(handle, reinterpret_cast<sockaddr*>(&bound),
                    &bound_length) != 0) {
    close_socket(handle);
    return Error(ErrorCode::kIo,
                 std::string(__func__) + ": cannot read bound port");
  }
  set_non_blocking(handle);
  set_no_sigpipe(handle);
  return std::unique_ptr<TcpListener>(
      new TcpListenerImpl(handle, port_of(bound)));
}

Result<std::unique_ptr<UdpSocket>> UdpSocket::bind(const Endpoint& endpoint) {
  SockLen length = 0;
  const Result<sockaddr_storage> address =
      resolve_address(endpoint.host, endpoint.port, SOCK_DGRAM, true, &length);
  if (!address.ok()) return address.error();
  const int family =
      reinterpret_cast<const sockaddr*>(&address.value())->sa_family;
  const SocketHandle handle = ::socket(family, SOCK_DGRAM, IPPROTO_UDP);
  if (handle == kInvalidSocket) {
    return Error(ErrorCode::kIo,
                 std::string(__func__) + ": cannot create socket");
  }
  set_bind_reuse(handle);
  set_broadcast(handle);
  set_dual_stack(handle, family);
  if (::bind(handle, reinterpret_cast<const sockaddr*>(&address.value()),
             length) != 0) {
    close_socket(handle);
    return Error(ErrorCode::kIo, std::string(__func__) + ": cannot bind " +
                                     describe_endpoint(endpoint));
  }
  sockaddr_storage bound{};
  SockLen bound_length = sizeof(bound);
  if (::getsockname(handle, reinterpret_cast<sockaddr*>(&bound),
                    &bound_length) != 0) {
    close_socket(handle);
    return Error(ErrorCode::kIo,
                 std::string(__func__) + ": cannot read bound port");
  }
  set_non_blocking(handle);
  set_no_sigpipe(handle);
  return std::unique_ptr<UdpSocket>(
      new UdpSocketImpl(handle, port_of(bound), family));
}

Result<std::unique_ptr<TcpConnection>> tcp_connect(const Endpoint& endpoint,
                                                   int timeout_ms) {
  // A name can resolve to several addresses ("localhost" is both ::1 and
  // 127.0.0.1). Try them in resolver order and keep the last failure: a
  // listener that only speaks one family is exactly the common case, and
  // giving up on the first candidate would make "localhost" unusable.
  const Result<std::vector<ResolvedAddress>> addresses =
      resolve_addresses(endpoint.host, endpoint.port, SOCK_STREAM, false);
  if (!addresses.ok()) return addresses.error();

  const std::size_t count = addresses.value().size();
  const int per_attempt =
      std::max(timeout_ms / static_cast<int>(count), 100);
  std::string last_failure;

  for (const ResolvedAddress& candidate : addresses.value()) {
    const SocketHandle handle =
        ::socket(reinterpret_cast<const sockaddr*>(&candidate.storage)
                     ->sa_family,
                 SOCK_STREAM, IPPROTO_TCP);
    if (handle == kInvalidSocket) {
      last_failure = std::string(__func__) + ": cannot create socket";
      continue;
    }
    // Non-blocking connect plus select, so a black-holed host fails inside the
    // caller's budget instead of hanging on the OS timeout.
    set_non_blocking(handle);
    set_no_sigpipe(handle);
    const int rc =
        ::connect(handle,
                  reinterpret_cast<const sockaddr*>(&candidate.storage),
                  candidate.length);
    if (rc == 0) {
      return std::unique_ptr<TcpConnection>(new TcpConnectionImpl(handle));
    }

    const int code = socket_error();
    if (!error_would_block(code)) {
      close_socket(handle);
      last_failure = std::string(__func__) + ": cannot connect to " +
                     describe_endpoint(endpoint);
      continue;
    }
    if (wait_socket(handle, true, per_attempt) != 1) {
      close_socket(handle);
      last_failure = std::string(__func__) + ": connect to " +
                     describe_endpoint(endpoint) + " timed out";
      continue;
    }
    int pending = 0;
    SockLen pending_length = sizeof(pending);
    ::getsockopt(handle, SOL_SOCKET, SO_ERROR,
                 reinterpret_cast<char*>(&pending), &pending_length);
    if (pending != 0) {
      close_socket(handle);
      last_failure = std::string(__func__) + ": connect to " +
                     describe_endpoint(endpoint) + " refused";
      continue;
    }
    return std::unique_ptr<TcpConnection>(new TcpConnectionImpl(handle));
  }

  if (last_failure.empty()) {
    last_failure = std::string(__func__) + ": cannot connect to " +
                   describe_endpoint(endpoint);
  }
  return Error(ErrorCode::kIo, last_failure);
}

Result<std::unique_ptr<PipeServer>> PipeServer::listen(std::string_view name) {
  if (name.empty()) {
    return Error(ErrorCode::kInvalidArgument,
                 std::string(__func__) + ": empty pipe name");
  }
#if defined(_WIN32)
  return std::unique_ptr<PipeServer>(new PipeServerImpl(std::string(name)));
#else
  const std::string path = pipe_path(name);
  sockaddr_un address{};
  address.sun_family = AF_UNIX;
  if (path.size() >= sizeof(address.sun_path)) {
    return Error(ErrorCode::kInvalidArgument,
                 std::string(__func__) + ": pipe name too long");
  }
  std::memcpy(address.sun_path, path.c_str(), path.size());
  ::unlink(path.c_str());
  const SocketHandle handle = ::socket(AF_UNIX, SOCK_STREAM, 0);
  if (handle == kInvalidSocket) {
    return Error(ErrorCode::kIo,
                 std::string(__func__) + ": cannot create socket");
  }
  if (::bind(handle, reinterpret_cast<sockaddr*>(&address), sizeof(address)) !=
          0 ||
      ::listen(handle, 4) != 0) {
    close_socket(handle);
    return Error(ErrorCode::kIo,
                 std::string(__func__) + ": cannot listen on " + path);
  }
  // The socket inherits the process umask; make the intent explicit so other
  // local users cannot connect to a diagnostic console by default.
  ::chmod(path.c_str(), 0600);
  set_non_blocking(handle);
  set_no_sigpipe(handle);
  return std::unique_ptr<PipeServer>(new PipeServerImpl(handle, path));
#endif
}

Result<std::unique_ptr<ByteChannel>> pipe_connect(std::string_view name,
                                                 int timeout_ms) {
  if (name.empty()) {
    return Error(ErrorCode::kInvalidArgument,
                 std::string(__func__) + ": empty pipe name");
  }
  return connect_pipe(name, timeout_ms);
}

}  // namespace apparch::platform
