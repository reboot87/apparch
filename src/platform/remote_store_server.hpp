#pragma once

// Minimal HTTP server implementing the RemoteFileStore contract.
//
// It is intentionally small: one request per connection, no TLS termination,
// no virtual hosts and no range other than `bytes=N-`. A bearer token is
// mandatory so the server is safe to expose on a non-loopback interface when
// TLS is terminated by a trusted reverse proxy. All paths are confined to the
// configured root, including existing symlinks.

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>

#include "foundation/core/result.hpp"

namespace apparch::platform {

struct RemoteStoreServerOptions {
  std::filesystem::path root;
  std::string host = "127.0.0.1";
  std::uint16_t port = 0;  // 0 asks the OS for a free port
  // Required. Clients send `Authorization: Bearer <token>`.
  std::string bearer_token;
  int receive_timeout_ms = 250;
  std::size_t max_upload_bytes = 64U * 1024U * 1024U;
};

class RemoteStoreServer final {
 public:
  ~RemoteStoreServer();

  RemoteStoreServer(const RemoteStoreServer&) = delete;
  RemoteStoreServer& operator=(const RemoteStoreServer&) = delete;
  RemoteStoreServer(RemoteStoreServer&&) noexcept;
  RemoteStoreServer& operator=(RemoteStoreServer&&) noexcept;

  // Creates the root directory, binds the listener and starts the serving
  // thread. An empty root or bearer token is rejected.
  static foundation::Result<RemoteStoreServer> create(
      RemoteStoreServerOptions options);

  std::uint16_t port() const noexcept;
  bool running() const noexcept;
  void stop();

 private:
  RemoteStoreServer();
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace apparch::platform
