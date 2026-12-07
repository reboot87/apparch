#pragma once

// Shared test fixtures: socket helpers, path probes and the one-shot loopback
// HTTP server. Winsock must be included before anything that pulls in
// windows.h, so every test translation unit includes this header first.

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <cstdint>
#include <filesystem>
#include <string>
#include <thread>
#include <utility>

#include "foundation/core/result.hpp"
#include "foundation/system/file.hpp"

namespace apparch::test_support {

#if defined(_WIN32)
using TestSocket = SOCKET;
constexpr TestSocket kBadSocket = INVALID_SOCKET;
inline void close_socket(TestSocket socket) { ::closesocket(socket); }
#else
using TestSocket = int;
constexpr TestSocket kBadSocket = -1;
inline void close_socket(TestSocket socket) { ::close(socket); }
#endif

inline bool path_exists(const std::filesystem::path& path) {
  const foundation::Result<bool> result = foundation::file_exists(path);
  return result.ok() && result.value();
}

inline std::uintmax_t path_size(const std::filesystem::path& path) {
  const foundation::Result<std::uintmax_t> result =
      foundation::file_size(path);
  return result.ok() ? result.value() : 0U;
}

// One-shot loopback HTTP server: accepts a single connection, ignores the
// request and writes a canned response. Keeps the HTTP client test offline and
// independent of any external service.
class LoopbackServer {
 public:
  LoopbackServer() = default;
  ~LoopbackServer() { stop(); }
  LoopbackServer(const LoopbackServer&) = delete;
  LoopbackServer& operator=(const LoopbackServer&) = delete;

  bool start(std::string response) {
#if defined(_WIN32)
    WSADATA data{};
    if (::WSAStartup(MAKEWORD(2, 2), &data) != 0) return false;
#endif
    listener_ = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listener_ == kBadSocket) return false;

    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = ::htonl(INADDR_LOOPBACK);
    address.sin_port = 0;
    if (::bind(listener_, reinterpret_cast<sockaddr*>(&address),
               static_cast<int>(sizeof(address))) != 0) {
      return false;
    }
    if (::listen(listener_, 1) != 0) return false;
#if defined(_WIN32)
    int length = static_cast<int>(sizeof(address));
#else
    socklen_t length = sizeof(address);
#endif
    if (::getsockname(listener_, reinterpret_cast<sockaddr*>(&address),
                      &length) != 0) {
      return false;
    }
    port_ = ::ntohs(address.sin_port);
    response_ = std::move(response);
    thread_ = std::thread([this]() {
      const TestSocket client = ::accept(listener_, nullptr, nullptr);
      if (client == kBadSocket) return;
      char buffer[2048];
      ::recv(client, buffer, static_cast<int>(sizeof(buffer)), 0);
      ::send(client, response_.data(), static_cast<int>(response_.size()), 0);
      close_socket(client);
    });
    return true;
  }

  int port() const noexcept { return port_; }

  void stop() {
    if (listener_ != kBadSocket) {
      // Wakes a blocked accept() on both platforms.
#if defined(_WIN32)
      ::shutdown(listener_, SD_BOTH);
#else
      ::shutdown(listener_, SHUT_RDWR);
#endif
      close_socket(listener_);
      listener_ = kBadSocket;
    }
    if (thread_.joinable()) thread_.join();
  }

 private:
  TestSocket listener_ = kBadSocket;
  int port_ = 0;
  std::string response_;
  std::thread thread_;
};

}  // namespace apparch::test_support
