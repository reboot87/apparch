#pragma once

// HTTP remote file store client.
//
// The server contract is deliberately small and language-neutral:
//   GET    {base}/list?prefix=...        -> {"files":[entry...]}
//   GET    {base}/stat?path=...          -> entry
//   GET    {base}/download?path=...      -> bytes; supports Range: bytes=N-
//   POST   {base}/upload?path=...        -> multipart/form-data part "file"
//   DELETE {base}/file?path=...          -> 200/204
// An entry is {"path":string,"size":number,"sha256":string,"modified_ms":number}.
// Paths are URL-decoded by the server; the client percent-encodes them.
//
// Downloads resume from `<local>.part` using Range and verify SHA-256 before
// moving the file into place. Uploads stream from disk through
// HttpFormFile::path, so a large file is never buffered in memory.

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

#include "foundation/core/result.hpp"
#include "platform/http.hpp"

namespace apparch::platform {

struct RemoteStoreOptions {
  // Base URL including scheme, host, port and optional path prefix, without a
  // trailing slash, e.g. "https://files.example.test/storage".
  std::string base_url;
  // Optional `Authorization: Bearer <token>` value.
  std::string bearer_token;
  std::size_t timeout_millis = 15000U;
};

struct RemoteFileEntry {
  std::string path;
  std::uint64_t size = 0U;
  std::string sha256;
  std::int64_t modified_ms = 0;
};

class RemoteFileStore final {
 public:
  explicit RemoteFileStore(RemoteStoreOptions options);

  RemoteFileStore(const RemoteFileStore&) = delete;
  RemoteFileStore& operator=(const RemoteFileStore&) = delete;

  foundation::Result<std::vector<RemoteFileEntry>> list(
      std::string_view prefix = {});

  foundation::Result<RemoteFileEntry> stat(std::string_view remote_path);

  // Streams `local_path` as multipart/form-data and parses the returned entry.
  foundation::Result<RemoteFileEntry> upload(
      const std::filesystem::path& local_path, std::string_view remote_path);

  // Downloads to `local_path`, resuming `<local_path>.part` when possible and
  // verifying the SHA-256 reported by stat(). The final rename is atomic on
  // the same filesystem.
  foundation::Result<void> download(std::string_view remote_path,
                                    const std::filesystem::path& local_path);

  foundation::Result<void> remove(std::string_view remote_path);

 private:
  foundation::Result<RemoteFileEntry> parse_entry(std::string_view json) const;
  foundation::Result<HttpResponse> send_request(HttpRequest request);

  RemoteStoreOptions options_;
  HttpSession session_;
};

}  // namespace apparch::platform
