#include "platform/remote_store_server.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <utility>

#include "foundation/system/file.hpp"
#include "foundation/text/checksum.hpp"
#include "foundation/text/json.hpp"
#include "foundation/text/string.hpp"
#include "platform/http.hpp"
#include "platform/remote_store.hpp"
#include "platform/socket.hpp"

namespace apparch::platform {

using foundation::Error;
using foundation::ErrorCode;
using foundation::Result;

namespace {

namespace fs = std::filesystem;

Error invalid_error(const char* function, std::string text) {
  return Error(ErrorCode::kInvalidArgument,
               std::string(function) + ": " + std::move(text));
}

Error io_error(const char* function, std::string text) {
  return Error(ErrorCode::kIo, std::string(function) + ": " + std::move(text));
}

std::string json_response(int status, std::string_view reason,
                          std::string_view body,
                          std::vector<std::string> extra_headers = {}) {
  std::string out = "HTTP/1.1 " + std::to_string(status) + " ";
  out += reason;
  out += "\r\nContent-Length: ";
  out += std::to_string(body.size());
  out += "\r\nConnection: close\r\n";
  out += "Content-Type: application/json; charset=utf-8\r\n";
  for (const std::string& header : extra_headers) {
    out += header;
    out += "\r\n";
  }
  out += "\r\n";
  out.append(body);
  return out;
}

std::string binary_response(int status, std::string_view reason,
                            std::string_view body,
                            std::vector<std::string> extra_headers) {
  std::string out = "HTTP/1.1 " + std::to_string(status) + " ";
  out += reason;
  out += "\r\nContent-Length: ";
  out += std::to_string(body.size());
  out += "\r\nConnection: close\r\n";
  out += "Content-Type: application/octet-stream\r\n";
  for (const std::string& header : extra_headers) {
    out += header;
    out += "\r\n";
  }
  out += "\r\n";
  out.append(body);
  return out;
}

std::string error_body(std::string_view message) {
  foundation::JsonValue root = foundation::JsonValue::object();
  root.set("error", foundation::JsonValue(std::string(message)));
  return root.dump();
}

std::string error_response(int status, std::string_view reason,
                           std::string_view message) {
  return json_response(status, reason, error_body(message));
}

foundation::JsonValue entry_to_json(const RemoteFileEntry& entry) {
  foundation::JsonValue root = foundation::JsonValue::object();
  root.set("path", foundation::JsonValue(entry.path));
  root.set("size", foundation::JsonValue(static_cast<std::int64_t>(entry.size)));
  root.set("sha256", foundation::JsonValue(entry.sha256));
  root.set("modified_ms", foundation::JsonValue(entry.modified_ms));
  return root;
}

std::string entry_json(const RemoteFileEntry& entry) {
  return entry_to_json(entry).dump();
}

struct RequestData {
  std::string method;
  std::string target;
  std::string body;
  std::map<std::string, std::string> headers;
};

std::string lower(std::string_view text) {
  std::string out;
  out.reserve(text.size());
  for (const char ch : text) {
    out.push_back(static_cast<char>(
        std::tolower(static_cast<unsigned char>(ch))));
  }
  return out;
}

std::string header_value(const RequestData& request, std::string_view name) {
  const auto found = request.headers.find(std::string(name));
  return found == request.headers.end() ? std::string{} : found->second;
}

Result<RequestData> read_request(ByteChannel& channel, int timeout_ms,
                                 std::size_t max_body) {
  constexpr std::size_t kMaxHead = 64U * 1024U;
  std::string incoming;
  std::array<char, 8192U> buffer{};
  while (incoming.find("\r\n\r\n") == std::string::npos) {
    if (incoming.size() >= kMaxHead) {
      return io_error(__func__, "HTTP head is too large");
    }
    const IoResult read = channel.receive(buffer.data(), buffer.size(),
                                          timeout_ms);
    if (read.status != IoStatus::kOk || read.bytes == 0U) break;
    incoming.append(buffer.data(), read.bytes);
  }
  const std::size_t head_end = incoming.find("\r\n\r\n");
  if (head_end == std::string::npos) {
    return io_error(__func__, "incomplete HTTP head");
  }
  const std::string head = incoming.substr(0U, head_end);
  RequestData request;
  std::size_t line = 0U;
  bool have_request_line = false;
  std::size_t content_length = 0U;
  while (line < head.size()) {
    const std::size_t eol = head.find("\r\n", line);
    const std::string field = head.substr(
        line, eol == std::string::npos ? std::string::npos : eol - line);
    if (!have_request_line) {
      const std::size_t first = field.find(' ');
      const std::size_t second = first == std::string::npos
                                     ? std::string::npos
                                     : field.find(' ', first + 1U);
      if (first == std::string::npos || second == std::string::npos) {
        return invalid_error(__func__, "malformed HTTP request line");
      }
      request.method = field.substr(0U, first);
      request.target = field.substr(first + 1U, second - first - 1U);
      have_request_line = true;
    } else {
      const std::size_t colon = field.find(':');
      if (colon != std::string::npos) {
        std::string name = lower(field.substr(0U, colon));
        std::string value = foundation::trim(field.substr(colon + 1U));
        if (name == "content-length") {
          content_length = static_cast<std::size_t>(
              std::strtoull(value.c_str(), nullptr, 10));
        }
        request.headers[std::move(name)] = std::move(value);
      }
    }
    if (eol == std::string::npos) break;
    line = eol + 2U;
  }
  if (!have_request_line || request.target.empty()) {
    return invalid_error(__func__, "HTTP request line is missing");
  }
  if (content_length > max_body) {
    return invalid_error(__func__, "HTTP body exceeds the configured limit");
  }
  const std::size_t head_bytes = head_end + 4U;
  while (incoming.size() - head_bytes < content_length) {
    const IoResult read = channel.receive(buffer.data(), buffer.size(),
                                          timeout_ms);
    if (read.status != IoStatus::kOk || read.bytes == 0U) break;
    incoming.append(buffer.data(), read.bytes);
  }
  if (incoming.size() - head_bytes < content_length) {
    return io_error(__func__, "incomplete HTTP body");
  }
  request.body = incoming.substr(head_bytes, content_length);
  return request;
}

std::map<std::string, std::string> parse_query(std::string_view query) {
  std::map<std::string, std::string> values;
  if (query.empty()) return values;
  const std::vector<std::string> pairs = foundation::split(query, '&');
  for (const std::string& pair : pairs) {
    const std::size_t equal = pair.find('=');
    if (equal == std::string::npos) {
      values[foundation::url_decode(pair)] = std::string{};
    } else {
      values[foundation::url_decode(std::string_view(pair).substr(0U, equal))] =
          foundation::url_decode(std::string_view(pair).substr(equal + 1U));
    }
  }
  return values;
}

std::string normalized_path_text(const fs::path& path) {
  std::string text = path.lexically_normal().u8string();
  std::replace(text.begin(), text.end(), '\\', '/');
  while (text.size() > 1U && text.back() == '/') text.pop_back();
  return text;
}

bool is_within(const fs::path& root, const fs::path& candidate) {
  const std::string root_text = normalized_path_text(root);
  const std::string candidate_text = normalized_path_text(candidate);
  if (candidate_text == root_text) return true;
  std::string prefix = root_text;
  if (!prefix.empty() && prefix.back() != '/') prefix.push_back('/');
  return candidate_text.rfind(prefix, 0U) == 0U;
}

Result<fs::path> resolve_path(const fs::path& root, std::string_view raw) {
  if (raw.empty()) return invalid_error(__func__, "remote path is empty");
  const std::string decoded = foundation::url_decode(raw);
  if (decoded.empty() || decoded.find('\0') != std::string::npos) {
    return invalid_error(__func__, "remote path contains invalid characters");
  }
  fs::path relative;
  for (const std::string& part : foundation::split(decoded, '/')) {
    if (part.empty() || part == "." || part == ".." ||
        part.find('\\') != std::string::npos ||
        part.find(':') != std::string::npos) {
      return invalid_error(__func__, "remote path escapes the store root");
    }
    relative /= fs::path(part);
  }
  const fs::path target = (root / relative).lexically_normal();
  if (!is_within(root, target)) {
    return invalid_error(__func__, "remote path escapes the store root");
  }
  // Walk up to the first existing component so symlinked directories cannot
  // redirect a write outside the root.
  std::error_code ec;
  fs::path existing = target;
  while (!fs::exists(existing, ec) && existing != root) {
    existing = existing.parent_path();
  }
  if (fs::exists(existing, ec)) {
    const fs::path real = fs::canonical(existing, ec);
    if (ec || !is_within(root, real)) {
      return invalid_error(__func__, "remote path escapes the store root");
    }
  }
  return target;
}

Result<std::string> hash_file(const fs::path& path) {
  std::ifstream input(path, std::ios::binary);
  if (!input) return io_error(__func__, "cannot open stored file");
  foundation::Sha256Stream hash;
  std::array<char, 64U * 1024U> buffer{};
  while (input) {
    input.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
    const std::streamsize got = input.gcount();
    if (got > 0) {
      hash.update(
          std::string_view(buffer.data(), static_cast<std::size_t>(got)));
    }
  }
  if (input.bad()) return io_error(__func__, "failed while reading stored file");
  return hash.finish().hex();
}

Result<RemoteFileEntry> make_entry(std::string_view relative,
                                   const fs::path& path) {
  std::error_code ec;
  const std::uintmax_t size = fs::file_size(path, ec);
  if (ec) return io_error(__func__, "cannot stat stored file");
  auto digest = hash_file(path);
  if (!digest) return digest.error();
  RemoteFileEntry entry;
  entry.path = std::string(relative);
  entry.size = static_cast<std::uint64_t>(size);
  entry.sha256 = std::move(digest).take();
  const auto modified = fs::last_write_time(path, ec);
  if (!ec) {
    entry.modified_ms = static_cast<std::int64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            modified.time_since_epoch())
            .count());
  }
  return entry;
}

Result<std::vector<RemoteFileEntry>> list_entries(const fs::path& root,
                                                  std::string_view prefix) {
  std::vector<RemoteFileEntry> entries;
  std::error_code ec;
  fs::recursive_directory_iterator it(root, ec);
  const fs::recursive_directory_iterator end;
  for (; !ec && it != end; it.increment(ec)) {
    if (!it->is_regular_file(ec)) continue;
    const std::string relative =
        fs::relative(it->path(), root, ec).generic_string();
    if (ec || relative.empty()) continue;
    if (!prefix.empty() && relative.rfind(prefix, 0U) != 0U) continue;
    auto entry = make_entry(relative, it->path());
    if (!entry) return entry.error();
    entries.push_back(std::move(entry).take());
  }
  if (ec) return io_error(__func__, "failed while listing the store root");
  std::sort(entries.begin(), entries.end(),
            [](const RemoteFileEntry& left, const RemoteFileEntry& right) {
              return left.path < right.path;
            });
  return entries;
}

std::optional<std::uint64_t> parse_range_start(std::string_view value) {
  const std::string text = foundation::trim(value);
  if (text.size() < 7U || lower(std::string_view(text).substr(0U, 6U)) !=
                              "bytes=") {
    return std::nullopt;
  }
  const std::string rest = text.substr(6U);
  if (rest.empty() || rest.back() != '-') return std::nullopt;
  for (std::size_t i = 0U; i + 1U < rest.size(); ++i) {
    if (!std::isdigit(static_cast<unsigned char>(rest[i]))) return std::nullopt;
  }
  const std::uint64_t start = std::strtoull(rest.c_str(), nullptr, 10);
  return start;
}

bool authorized(const RequestData& request, std::string_view token) {
  const std::string value = header_value(request, "authorization");
  const std::string prefix = "Bearer ";
  if (value.size() <= prefix.size() ||
      lower(std::string_view(value).substr(0U, prefix.size())) !=
          lower(prefix)) {
    return false;
  }
  return foundation::constant_time_equal(
      foundation::trim(std::string_view(value).substr(prefix.size())), token);
}

std::string handle_request(const RequestData& request,
                           const fs::path& root,
                           std::string_view bearer_token,
                           std::size_t /*max_upload_bytes*/) {
  if (!authorized(request, bearer_token)) {
    return error_response(401, "Unauthorized", "missing or invalid bearer token");
  }
  const std::size_t query_at = request.target.find('?');
  const std::string path = request.target.substr(
      0U, query_at == std::string::npos ? std::string::npos : query_at);
  const std::map<std::string, std::string> query = parse_query(
      query_at == std::string::npos ? std::string_view{}
                                    : std::string_view(request.target).substr(
                                          query_at + 1U));

  if (request.method == "GET" && path == "/list") {
    auto entries = list_entries(root, query.count("prefix") != 0U
                                          ? query.at("prefix")
                                          : std::string_view{});
    if (!entries) return error_response(500, "Internal Server Error",
                                        entries.error().message);
    foundation::JsonValue files = foundation::JsonValue::array();
    for (const RemoteFileEntry& entry : entries.value()) {
      files.push_back(entry_to_json(entry));
    }
    foundation::JsonValue response = foundation::JsonValue::object();
    response.set("files", std::move(files));
    return json_response(200, "OK", response.dump());
  }

  if (request.method == "GET" && (path == "/stat" || path == "/download")) {
    const auto found = query.find("path");
    if (found == query.end()) {
      return error_response(400, "Bad Request", "missing path parameter");
    }
    auto resolved = resolve_path(root, found->second);
    if (!resolved) {
      return error_response(400, "Bad Request", resolved.error().message);
    }
    std::error_code ec;
    if (!fs::is_regular_file(resolved.value(), ec)) {
      return error_response(404, "Not Found", "remote file does not exist");
    }
    auto relative = fs::relative(resolved.value(), root, ec).generic_string();
    if (ec) return error_response(500, "Internal Server Error",
                                  "cannot resolve stored path");
    auto entry = make_entry(relative, resolved.value());
    if (!entry) return error_response(500, "Internal Server Error",
                                      entry.error().message);
    if (path == "/stat") return json_response(200, "OK", entry_json(entry.value()));

    const std::uint64_t size = entry.value().size;
    std::uint64_t start = 0U;
    bool range = false;
    const std::string range_header = header_value(request, "range");
    if (!range_header.empty()) {
      const auto parsed = parse_range_start(range_header);
      if (!parsed || *parsed > size) {
        return error_response(416, "Range Not Satisfiable",
                              "invalid byte range");
      }
      start = *parsed;
      range = true;
    }
    if (start > size) start = size;
    const std::uint64_t length = size - start;
    std::ifstream input(resolved.value(), std::ios::binary);
    if (!input) return error_response(500, "Internal Server Error",
                                      "cannot open stored file");
    input.seekg(static_cast<std::streamoff>(start), std::ios::beg);
    std::string body;
    body.resize(static_cast<std::size_t>(length));
    if (length > 0U) {
      input.read(body.data(), static_cast<std::streamsize>(body.size()));
      if (input.gcount() != static_cast<std::streamsize>(body.size())) {
        return error_response(500, "Internal Server Error",
                              "short read while downloading");
      }
    }
    std::vector<std::string> headers{"Accept-Ranges: bytes"};
    if (range) {
      headers.push_back("Content-Range: bytes " + std::to_string(start) + "-" +
                        std::to_string(size == 0U ? 0U : size - 1U) + "/" +
                        std::to_string(size));
    }
    return binary_response(range ? 206 : 200,
                           range ? "Partial Content" : "OK", body,
                           std::move(headers));
  }

  if (request.method == "POST" && path == "/upload") {
    const auto found = query.find("path");
    if (found == query.end()) {
      return error_response(400, "Bad Request", "missing path parameter");
    }
    auto resolved = resolve_path(root, found->second);
    if (!resolved) {
      return error_response(400, "Bad Request", resolved.error().message);
    }
    const std::string content_type = header_value(request, "content-type");
    auto parts = decode_multipart_form(content_type, request.body);
    if (!parts) {
      return error_response(400, "Bad Request", parts.error().message);
    }
    std::optional<std::string> data;
    for (const HttpMultipartPart& part : parts.value()) {
      if (part.name == "file" && !part.filename.empty()) {
        data = part.data;
        break;
      }
    }
    if (!data) {
      return error_response(400, "Bad Request",
                            "multipart part 'file' is missing");
    }
    std::error_code ec;
    fs::create_directories(resolved.value().parent_path(), ec);
    if (ec) return error_response(500, "Internal Server Error",
                                  "cannot create target directory");
    fs::path temporary = resolved.value();
    temporary += ".uploading";
    auto written = foundation::write_file(temporary, *data);
    if (!written) return error_response(500, "Internal Server Error",
                                        written.error().message);
    fs::remove(resolved.value(), ec);
    fs::rename(temporary, resolved.value(), ec);
    if (ec) {
      fs::remove(temporary, ec);
      return error_response(500, "Internal Server Error",
                            "cannot commit uploaded file");
    }
    auto relative = fs::relative(resolved.value(), root, ec).generic_string();
    if (ec) return error_response(500, "Internal Server Error",
                                  "cannot resolve stored path");
    auto entry = make_entry(relative, resolved.value());
    if (!entry) return error_response(500, "Internal Server Error",
                                      entry.error().message);
    return json_response(201, "Created", entry_json(entry.value()));
  }

  if (request.method == "DELETE" && path == "/file") {
    const auto found = query.find("path");
    if (found == query.end()) {
      return error_response(400, "Bad Request", "missing path parameter");
    }
    auto resolved = resolve_path(root, found->second);
    if (!resolved) {
      return error_response(400, "Bad Request", resolved.error().message);
    }
    std::error_code ec;
    if (!fs::remove(resolved.value(), ec)) {
      return error_response(404, "Not Found", "remote file does not exist");
    }
    return json_response(200, "OK", "{\"ok\":true}");
  }

  return error_response(404, "Not Found", "unknown remote store endpoint");
}

}  // namespace

struct RemoteStoreServer::Impl {
  RemoteStoreServerOptions options;
  fs::path root;
  std::unique_ptr<TcpListener> listener;
  std::atomic<bool> running{false};
  std::thread worker;

  void handle_client(std::unique_ptr<ByteChannel> channel) {
    if (!channel) return;
    auto request = read_request(*channel, options.receive_timeout_ms,
                                options.max_upload_bytes);
    std::string response;
    if (!request) {
      response = error_response(400, "Bad Request", request.error().message);
    } else {
      response = handle_request(request.value(), root, options.bearer_token,
                                options.max_upload_bytes);
    }
    const auto sent = channel->send(response.data(), response.size());
    (void)sent;
  }

  void serve() {
    while (running.load()) {
      AcceptResult accepted = listener->accept(200);
      if (!running.load()) break;
      if (accepted.status != AcceptStatus::kAccepted || !accepted.connection) {
        continue;
      }
      try {
        handle_client(std::move(accepted.connection));
      } catch (...) {
      }
    }
  }
};

RemoteStoreServer::RemoteStoreServer() = default;
RemoteStoreServer::~RemoteStoreServer() { stop(); }
RemoteStoreServer::RemoteStoreServer(RemoteStoreServer&&) noexcept = default;
RemoteStoreServer& RemoteStoreServer::operator=(RemoteStoreServer&&) noexcept =
    default;

Result<RemoteStoreServer> RemoteStoreServer::create(
    RemoteStoreServerOptions options) {
  if (options.root.empty()) {
    return invalid_error(__func__, "store root is empty");
  }
  if (options.bearer_token.empty()) {
    return invalid_error(__func__, "bearer token is required");
  }
  std::error_code ec;
  fs::create_directories(options.root, ec);
  if (ec) return io_error(__func__, "cannot create the store root");
  const fs::path root = fs::canonical(options.root, ec);
  if (ec) return io_error(__func__, "cannot canonicalize the store root");

  RemoteStoreServer server;
  server.impl_ = std::make_unique<Impl>();
  server.impl_->options = std::move(options);
  server.impl_->root = root;
  auto listener = TcpListener::bind({server.impl_->options.host,
                                     server.impl_->options.port});
  if (!listener) return listener.error();
  server.impl_->listener = std::move(listener).take();
  server.impl_->running.store(true);
  Impl* self = server.impl_.get();
  server.impl_->worker = std::thread([self] { self->serve(); });
  return server;
}

std::uint16_t RemoteStoreServer::port() const noexcept {
  return impl_ && impl_->listener ? impl_->listener->port() : 0U;
}

bool RemoteStoreServer::running() const noexcept {
  return impl_ && impl_->running.load();
}

void RemoteStoreServer::stop() {
  if (!impl_) return;
  impl_->running.store(false);
  if (impl_->listener) impl_->listener->close();
  if (impl_->worker.joinable()) impl_->worker.join();
}

}  // namespace apparch::platform
