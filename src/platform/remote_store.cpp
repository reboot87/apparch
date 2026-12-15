#include "platform/remote_store.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

#include "foundation/text/checksum.hpp"
#include "foundation/text/json.hpp"
#include "foundation/text/string.hpp"

namespace apparch::platform {

using foundation::Error;
using foundation::ErrorCode;
using foundation::Result;

namespace {

Error invalid_error(const char* function, std::string text) {
  return Error(ErrorCode::kInvalidArgument,
               std::string(function) + ": " + std::move(text));
}

Error format_error(const char* function, std::string text) {
  return Error(ErrorCode::kFormat,
               std::string(function) + ": " + std::move(text));
}

Error io_error(const char* function, std::string text) {
  return Error(ErrorCode::kIo, std::string(function) + ": " + std::move(text));
}

std::string percent_encode(std::string_view text) {
  static constexpr char kHex[] = "0123456789ABCDEF";
  std::string out;
  out.reserve(text.size() * 3U);
  for (const char ch : text) {
    const unsigned char byte = static_cast<unsigned char>(ch);
    if (std::isalnum(byte) != 0 || ch == '-' || ch == '_' || ch == '.' ||
        ch == '~') {
      out.push_back(ch);
    } else {
      out.push_back('%');
      out.push_back(kHex[byte >> 4U]);
      out.push_back(kHex[byte & 0x0FU]);
    }
  }
  return out;
}

std::string endpoint_url(const RemoteStoreOptions& options,
                         std::string_view endpoint, std::string_view key,
                         std::string_view value) {
  std::string base = options.base_url;
  while (!base.empty() && base.back() == '/') base.pop_back();
  std::string url = base;
  url += '/';
  url += endpoint;
  url += '?';
  url += key;
  url += '=';
  url += percent_encode(value);
  return url;
}

Result<std::string> hash_file_prefix(const std::filesystem::path& path,
                                     std::uint64_t bytes) {
  std::ifstream input(path, std::ios::binary);
  if (!input) {
    return io_error(__func__, "cannot open '" + path.u8string() + "'");
  }
  foundation::Sha256Stream hash;
  std::array<char, 64U * 1024U> buffer{};
  std::uint64_t remaining = bytes;
  while (remaining > 0U) {
    const std::size_t want = static_cast<std::size_t>(
        std::min<std::uint64_t>(remaining, buffer.size()));
    input.read(buffer.data(), static_cast<std::streamsize>(want));
    const std::streamsize got = input.gcount();
    if (got <= 0) {
      return io_error(__func__, "short read while hashing '" + path.u8string() +
                                    "'");
    }
    hash.update(std::string_view(buffer.data(), static_cast<std::size_t>(got)));
    remaining -= static_cast<std::uint64_t>(got);
  }
  return hash.finish().hex();
}

bool parse_uint64(const foundation::JsonValue& value, std::uint64_t* out) {
  if (out == nullptr) return false;
  if (value.is_int()) {
    const std::int64_t number = value.as_int(-1);
    if (number < 0) return false;
    *out = static_cast<std::uint64_t>(number);
    return true;
  }
  return false;
}

Result<RemoteFileEntry> entry_from_json(const foundation::JsonValue& value) {
  if (!value.is_object()) {
    return format_error(__func__, "remote entry must be a JSON object");
  }
  RemoteFileEntry entry;
  entry.path = value["path"].as_string();
  if (entry.path.empty()) {
    return format_error(__func__, "remote entry has an empty path");
  }
  if (!parse_uint64(value["size"], &entry.size)) {
    return format_error(__func__, "remote entry has an invalid size");
  }
  entry.sha256 = value["sha256"].as_string();
  entry.modified_ms = value["modified_ms"].as_int(0);
  return entry;
}

}  // namespace

RemoteFileStore::RemoteFileStore(RemoteStoreOptions options)
    : options_(std::move(options)), session_() {}

Result<HttpResponse> RemoteFileStore::send_request(HttpRequest request) {
  if (options_.base_url.empty()) {
    return invalid_error(__func__, "remote store base_url is empty");
  }
  request.timeout_millis = options_.timeout_millis;
  if (!options_.bearer_token.empty()) {
    bool has_authorization = false;
    for (const HttpHeader& header : request.headers) {
      if (foundation::to_lower(header.name) == "authorization") {
        has_authorization = true;
        break;
      }
    }
    if (!has_authorization) {
      request.headers.push_back(
          {"Authorization", "Bearer " + options_.bearer_token});
    }
  }
  return session_.request(std::move(request));
}

Result<RemoteFileEntry> RemoteFileStore::parse_entry(std::string_view json) const {
  auto parsed = foundation::JsonValue::parse(json);
  if (!parsed) return parsed.error();
  const foundation::JsonValue& root = parsed.value();
  if (root.is_object() && root.contains("file")) {
    return entry_from_json(root["file"]);
  }
  return entry_from_json(root);
}

Result<std::vector<RemoteFileEntry>> RemoteFileStore::list(
    std::string_view prefix) {
  HttpRequest request;
  request.method = "GET";
  request.url = endpoint_url(options_, "list", "prefix", prefix);
  auto response = send_request(std::move(request));
  if (!response) return response.error();
  if (response.value().status != 200) {
    return io_error(__func__, "server returned status " +
                                  std::to_string(response.value().status));
  }
  auto parsed = foundation::JsonValue::parse(response.value().body);
  if (!parsed) return parsed.error();
  const foundation::JsonValue& root = parsed.value();
  const foundation::JsonValue* array = nullptr;
  if (root.is_array()) {
    array = &root;
  } else if (root.is_object() && root["files"].is_array()) {
    array = &root["files"];
  } else {
    return format_error(__func__, "list response has no files array");
  }
  std::vector<RemoteFileEntry> entries;
  entries.reserve(array->size());
  for (std::size_t i = 0; i < array->size(); ++i) {
    auto entry = entry_from_json((*array)[i]);
    if (!entry) return entry.error();
    entries.push_back(std::move(entry).take());
  }
  return entries;
}

Result<RemoteFileEntry> RemoteFileStore::stat(std::string_view remote_path) {
  HttpRequest request;
  request.method = "GET";
  request.url = endpoint_url(options_, "stat", "path", remote_path);
  auto response = send_request(std::move(request));
  if (!response) return response.error();
  if (response.value().status != 200) {
    return io_error(__func__, "server returned status " +
                                  std::to_string(response.value().status));
  }
  return parse_entry(response.value().body);
}

Result<RemoteFileEntry> RemoteFileStore::upload(
    const std::filesystem::path& local_path, std::string_view remote_path) {
  std::error_code ec;
  if (!std::filesystem::is_regular_file(local_path, ec) || ec) {
    return invalid_error(__func__, "local file '" + local_path.u8string() +
                                       "' is not a regular file");
  }
  HttpRequest request;
  request.method = "POST";
  request.url = endpoint_url(options_, "upload", "path", remote_path);
  HttpFormFile file;
  file.name = "file";
  file.filename = local_path.filename().u8string();
  file.path = local_path.u8string();
  request.form_files.push_back(std::move(file));
  auto response = send_request(std::move(request));
  if (!response) return response.error();
  if (response.value().status != 200 && response.value().status != 201) {
    return io_error(__func__, "server returned status " +
                                  std::to_string(response.value().status));
  }
  if (response.value().body.empty()) {
    RemoteFileEntry entry;
    entry.path = std::string(remote_path);
    auto size = std::filesystem::file_size(local_path, ec);
    if (!ec) entry.size = static_cast<std::uint64_t>(size);
    return entry;
  }
  return parse_entry(response.value().body);
}

Result<void> RemoteFileStore::download(
    std::string_view remote_path, const std::filesystem::path& local_path) {
  auto info = stat(remote_path);
  if (!info) return info.error();
  const RemoteFileEntry entry = info.value();

  std::error_code ec;
  const std::filesystem::path parent = local_path.parent_path();
  if (!parent.empty()) {
    std::filesystem::create_directories(parent, ec);
    if (ec) {
      return io_error(__func__, "cannot create '" + parent.u8string() +
                                    "': " + ec.message());
    }
  }
  std::filesystem::path part = local_path;
  part += ".part";
  std::uint64_t existing = 0U;
  if (std::filesystem::exists(part, ec) && !ec) {
    const auto size = std::filesystem::file_size(part, ec);
    if (!ec) existing = static_cast<std::uint64_t>(size);
  }
  if (existing > entry.size) {
    std::filesystem::remove(part, ec);
    existing = 0U;
  }
  auto promote = [&](const std::filesystem::path& source) -> Result<void> {
    std::error_code rename_error;
    std::filesystem::rename(source, local_path, rename_error);
    if (rename_error) {
      std::error_code ignored;
      std::filesystem::remove(local_path, ignored);
      rename_error.clear();
      std::filesystem::rename(source, local_path, rename_error);
    }
    if (rename_error) {
      return io_error(__func__, "cannot rename '" + source.u8string() +
                                    "' to '" + local_path.u8string() +
                                    "': " + rename_error.message());
    }
    return {};
  };
  if (existing == entry.size && existing > 0U) {
    auto hash = hash_file_prefix(part, existing);
    if (hash && (entry.sha256.empty() || hash.value() == entry.sha256)) {
      return promote(part);
    }
    std::filesystem::remove(part, ec);
    existing = 0U;
  }

  HttpRequest request;
  request.method = "GET";
  request.url = endpoint_url(options_, "download", "path", remote_path);
  request.timeout_millis = options_.timeout_millis;
  if (existing > 0U) {
    request.range_enabled = true;
    request.range_first = existing;
  }
  if (!options_.bearer_token.empty()) {
    request.headers.push_back(
        {"Authorization", "Bearer " + options_.bearer_token});
  }
  auto opened = session_.open_stream(std::move(request));
  if (!opened) return opened.error();
  HttpResponseStream stream = std::move(opened).take();
  const int status = stream.response().status;
  if (status != 200 && status != 206) {
    return io_error(__func__, "download returned status " +
                                  std::to_string(status));
  }
  const bool append = existing > 0U && status == 206;
  if (!append) existing = 0U;

  foundation::Sha256Stream hash;
  if (append) {
    // Hash the existing prefix before appending so the final digest covers
    // the whole file, not just the resumed suffix.
    std::ifstream prefix_input(part, std::ios::binary);
    if (!prefix_input) {
      return io_error(__func__, "cannot reopen '" + part.u8string() + "'");
    }
    std::array<char, 64U * 1024U> prefix_buffer{};
    std::uint64_t remaining = existing;
    while (remaining > 0U) {
      const std::size_t want = static_cast<std::size_t>(
          std::min<std::uint64_t>(remaining, prefix_buffer.size()));
      prefix_input.read(prefix_buffer.data(),
                        static_cast<std::streamsize>(want));
      const std::streamsize got = prefix_input.gcount();
      if (got <= 0) {
        return io_error(__func__, "short read while rehashing prefix");
      }
      hash.update(std::string_view(prefix_buffer.data(),
                                   static_cast<std::size_t>(got)));
      remaining -= static_cast<std::uint64_t>(got);
    }
    prefix_input.close();
  }

  std::ofstream output(part, std::ios::binary |
                                 (append ? std::ios::app : std::ios::trunc));
  if (!output) {
    return io_error(__func__, "cannot open '" + part.u8string() + "'");
  }
  std::array<char, 64U * 1024U> buffer{};
  std::uint64_t total = existing;
  for (;;) {
    auto read = stream.read(buffer.data(), buffer.size());
    if (!read) return read.error();
    if (read.value() == 0U) break;
    output.write(buffer.data(), static_cast<std::streamsize>(read.value()));
    if (!output) {
      return io_error(__func__, "write failed for '" + part.u8string() + "'");
    }
    hash.update(std::string_view(buffer.data(), read.value()));
    total += read.value();
  }
  output.close();
  if (total != entry.size) {
    return io_error(__func__, "download size mismatch for '" +
                                  std::string(remote_path) + "': expected " +
                                  std::to_string(entry.size) + ", got " +
                                  std::to_string(total));
  }
  const std::string digest = hash.finish().hex();
  if (!entry.sha256.empty() && digest != entry.sha256) {
    std::filesystem::remove(part, ec);
    return format_error(__func__, "SHA-256 mismatch for '" +
                                      std::string(remote_path) + "'");
  }
  return promote(part);
}

Result<void> RemoteFileStore::remove(std::string_view remote_path) {
  HttpRequest request;
  request.method = "DELETE";
  request.url = endpoint_url(options_, "file", "path", remote_path);
  auto response = send_request(std::move(request));
  if (!response) return response.error();
  if (response.value().status != 200 && response.value().status != 204) {
    return io_error(__func__, "server returned status " +
                                  std::to_string(response.value().status));
  }
  return {};
}

}  // namespace apparch::platform
