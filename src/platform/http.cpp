#include "platform/http.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <utility>

#include "foundation/text/string.hpp"
#include "platform/socket.hpp"

namespace apparch::platform {

// The public header spells these out; inside this file the short names keep
// the error paths readable.
using foundation::Error;
using foundation::ErrorCode;
using foundation::Result;

namespace {

Error unsupported_scheme(std::string_view scheme) {
  return Error{foundation::ErrorCode::kUnsupported,
               std::string(__func__) + ": scheme '" + std::string(scheme) +
                   "' needs a TLS backend, which this build does not ship"};
}

std::string lower(std::string_view text) {
  return foundation::to_lower(text);
}

bool starts_with_ci(std::string_view text, std::string_view prefix) {
  if (text.size() < prefix.size()) return false;
  return lower(text.substr(0U, prefix.size())) == lower(prefix);
}

std::string_view trim_view(std::string_view text) {
  std::size_t begin = 0;
  while (begin < text.size() &&
         std::isspace(static_cast<unsigned char>(text[begin])) != 0) {
    ++begin;
  }
  std::size_t end = text.size();
  while (end > begin &&
         std::isspace(static_cast<unsigned char>(text[end - 1U])) != 0) {
    --end;
  }
  return text.substr(begin, end - begin);
}

// Case-insensitive header lookup: field names are case-insensitive per RFC.
const HttpHeader* find_header(const std::vector<HttpHeader>& headers,
                              std::string_view name) {
  for (const HttpHeader& header : headers) {
    if (lower(header.name) == lower(name)) return &header;
  }
  return nullptr;
}

// Decodes "chunked" transfer coding. Returns kFormat on a malformed stream.
Result<std::string> decode_chunked(std::string_view input) {
  std::string output;
  std::size_t offset = 0;
  for (;;) {
    const std::size_t line_end = input.find("\r\n", offset);
    if (line_end == std::string_view::npos) {
      return Result<std::string>(Error{foundation::ErrorCode::kFormat,
                                       "decode_chunked: missing chunk size"});
    }
    const std::string_view size_text =
        trim_view(input.substr(offset, line_end - offset));
    // A chunk size may carry extensions after ';'; the number comes first.
    const std::size_t semicolon = size_text.find(';');
    const std::string digits(
        size_text.substr(0U, semicolon == std::string_view::npos
                                 ? size_text.size()
                                 : semicolon));
    if (digits.empty()) {
      return Result<std::string>(Error{foundation::ErrorCode::kFormat,
                                       "decode_chunked: empty chunk size"});
    }
    char* end = nullptr;
    const unsigned long long size = std::strtoull(digits.c_str(), &end, 16);
    if (end == digits.c_str() || *end != '\0') {
      return Result<std::string>(Error{foundation::ErrorCode::kFormat,
                                       "decode_chunked: bad chunk size '" +
                                           digits + "'"});
    }
    offset = line_end + 2U;
    if (size == 0U) {
      return output;  // terminal chunk; trailers are ignored
    }
    if (offset + size + 2U > input.size()) {
      return Result<std::string>(Error{foundation::ErrorCode::kFormat,
                                       "decode_chunked: truncated chunk"});
    }
    output.append(input.substr(offset, static_cast<std::size_t>(size)));
    offset += static_cast<std::size_t>(size) + 2U;  // skip trailing CRLF
  }
}

struct ParsedHead {
  int status = 0;
  std::string reason;
  std::vector<HttpHeader> headers;
  std::size_t body_offset = 0;
};

Result<ParsedHead> parse_head(std::string_view raw) {
  const std::size_t head_end = raw.find("\r\n\r\n");
  if (head_end == std::string_view::npos) {
    return Result<ParsedHead>(Error{foundation::ErrorCode::kFormat,
                                    "parse_head: incomplete response head"});
  }
  const std::string_view head = raw.substr(0U, head_end);

  ParsedHead parsed;
  parsed.body_offset = head_end + 4U;

  std::size_t line_start = 0;
  bool first = true;
  while (line_start <= head.size()) {
    const std::size_t line_end = head.find("\r\n", line_start);
    const std::string_view line =
        line_end == std::string_view::npos
            ? head.substr(line_start)
            : head.substr(line_start, line_end - line_start);
    if (first) {
      first = false;
      // "HTTP/1.1 200 OK"
      const std::size_t first_space = line.find(' ');
      if (!starts_with_ci(line, "HTTP/")) {
        return Result<ParsedHead>(Error{foundation::ErrorCode::kFormat,
                                        "parse_head: not an HTTP response"});
      }
      if (first_space == std::string_view::npos) {
        return Result<ParsedHead>(Error{foundation::ErrorCode::kFormat,
                                        "parse_head: missing status code"});
      }
      const std::size_t code_start = first_space + 1U;
      const std::size_t code_end = line.find(' ', code_start);
      const std::string code(
          line.substr(code_start, code_end == std::string_view::npos
                                      ? std::string_view::npos
                                      : code_end - code_start));
      char* end = nullptr;
      const long status = std::strtol(code.c_str(), &end, 10);
      if (end == code.c_str() || *end != '\0' || status < 100 || status > 599) {
        return Result<ParsedHead>(Error{foundation::ErrorCode::kFormat,
                                        "parse_head: bad status code '" + code +
                                            "'"});
      }
      parsed.status = static_cast<int>(status);
      if (code_end != std::string_view::npos) {
        parsed.reason = std::string(trim_view(line.substr(code_end + 1U)));
      }
    } else if (!line.empty()) {
      const std::size_t colon = line.find(':');
      if (colon != std::string_view::npos) {
        HttpHeader header;
        header.name = std::string(trim_view(line.substr(0U, colon)));
        header.value = std::string(trim_view(line.substr(colon + 1U)));
        if (!header.name.empty()) {
          parsed.headers.push_back(std::move(header));
        }
      }
    }
    if (line_end == std::string_view::npos) break;
    line_start = line_end + 2U;
  }
  return parsed;
}

}  // namespace

Result<HttpUrl> parse_http_url(std::string_view url) {
  const std::size_t scheme_end = url.find("://");
  if (scheme_end == std::string_view::npos) {
    return Result<HttpUrl>(Error{foundation::ErrorCode::kInvalidArgument,
                                 std::string(__func__) + ": '" +
                                     std::string(url) +
                                     "' has no scheme"});
  }

  HttpUrl parsed;
  parsed.scheme = lower(url.substr(0U, scheme_end));
  const std::string_view rest = url.substr(scheme_end + 3U);
  if (rest.empty()) {
    return Result<HttpUrl>(Error{foundation::ErrorCode::kInvalidArgument,
                                 std::string(__func__) + ": '" +
                                     std::string(url) + "' has no host"});
  }

  const std::size_t path_start = rest.find('/');
  const std::string_view authority =
      path_start == std::string_view::npos ? rest : rest.substr(0U, path_start);
  parsed.target =
      path_start == std::string_view::npos ? "/" : std::string(rest.substr(path_start));

  if (!authority.empty() && authority.front() == '[') {
    return Result<HttpUrl>(Error{foundation::ErrorCode::kUnsupported,
                                 std::string(__func__) +
                                     ": IPv6 literals are not supported yet"});
  }

  const std::size_t colon = authority.rfind(':');
  if (colon == std::string_view::npos) {
    parsed.host = std::string(authority);
    parsed.port = parsed.scheme == "https" ? "443" : "80";
  } else {
    parsed.host = std::string(authority.substr(0U, colon));
    parsed.port = std::string(authority.substr(colon + 1U));
  }

  if (parsed.host.empty()) {
    return Result<HttpUrl>(Error{foundation::ErrorCode::kInvalidArgument,
                                 std::string(__func__) + ": '" +
                                     std::string(url) + "' has no host"});
  }
  if (parsed.port.empty()) {
    parsed.port = parsed.scheme == "https" ? "443" : "80";
  }
  return parsed;
}

Result<HttpResponse> http_request(const HttpRequest& request) {
  const Result<HttpUrl> parsed = parse_http_url(request.url);
  if (!parsed) {
    return Result<HttpResponse>(parsed.error());
  }
  if (parsed.value().scheme == "https") {
    return Result<HttpResponse>(unsupported_scheme("https"));
  }
  if (parsed.value().scheme != "http") {
    return Result<HttpResponse>(Error{
        foundation::ErrorCode::kInvalidArgument,
        std::string(__func__) + ": unsupported scheme '" +
            parsed.value().scheme + "'"});
  }

  Endpoint endpoint;
  endpoint.host = parsed.value().host;
  endpoint.port = static_cast<std::uint16_t>(std::stoul(parsed.value().port));
  auto connection = tcp_connect(endpoint,
                                static_cast<int>(std::min<std::size_t>(
                                    request.timeout_millis, 60000U)));
  if (!connection) return connection.error();
  platform::ByteChannel& channel = *connection.value();

  // Build the request head. Connection: close keeps the read loop simple and
  // is allowed by HTTP/1.1.
  std::string head;
  head += request.method.empty() ? "GET" : request.method;
  head += ' ';
  head += parsed.value().target;
  head += " HTTP/1.1\r\nHost: ";
  head += parsed.value().host;
  const bool default_port =
      (parsed.value().scheme == "http" && parsed.value().port == "80");
  if (!default_port) {
    head += ':';
    head += parsed.value().port;
  }
  head += "\r\nConnection: close\r\n";
  bool has_content_length = false;
  for (const HttpHeader& header : request.headers) {
    if (lower(header.name) == "connection") continue;  // we own this one
    if (lower(header.name) == "content-length") has_content_length = true;
    head += header.name;
    head += ": ";
    head += header.value;
    head += "\r\n";
  }
  if (!request.body.empty() && !has_content_length) {
    head += "Content-Length: ";
    head += std::to_string(request.body.size());
    head += "\r\n";
  }
  head += "\r\n";
  head += request.body;

  const auto written = channel.send(head.data(), head.size());
  if (!written) {
    return Result<HttpResponse>(Error{
        foundation::ErrorCode::kIo,
        std::string(__func__) + ": send failed: " + written.error().message});
  }

  std::string raw;
  std::array<char, 16U * 1024U> buffer{};
  const auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::milliseconds(request.timeout_millis);
  for (;;) {
    const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
                               deadline - std::chrono::steady_clock::now())
                               .count();
    if (remaining <= 0) {
      return Result<HttpResponse>(Error{
          foundation::ErrorCode::kIo,
          std::string(__func__) + ": receive timed out"});
    }
    const IoResult result =
        channel.receive(buffer.data(), buffer.size(), static_cast<int>(remaining));
    if (result.status == IoStatus::kTimeout) {
      return Result<HttpResponse>(Error{
          foundation::ErrorCode::kIo,
          std::string(__func__) + ": receive timed out"});
    }
    if (result.status == IoStatus::kClosed || result.bytes == 0) break;
    raw.append(buffer.data(), result.bytes);
    if (raw.size() > request.max_body_bytes + (256U * 1024U)) {
      return Result<HttpResponse>(Error{
          foundation::ErrorCode::kFormat,
          std::string(__func__) + ": response exceeds " +
              std::to_string(request.max_body_bytes) + " bytes"});
    }
  }
  channel.close();

  const Result<ParsedHead> head_parsed = parse_head(raw);
  if (!head_parsed) {
    return Result<HttpResponse>(head_parsed.error());
  }

  HttpResponse response;
  response.status = head_parsed.value().status;
  response.reason = head_parsed.value().reason;
  response.headers = head_parsed.value().headers;

  const std::string_view body = std::string_view(raw).substr(
      head_parsed.value().body_offset);
  const HttpHeader* transfer_encoding =
      find_header(response.headers, "Transfer-Encoding");
  if (transfer_encoding != nullptr &&
      lower(transfer_encoding->value) == "chunked") {
    const Result<std::string> decoded = decode_chunked(body);
    if (!decoded) {
      return Result<HttpResponse>(decoded.error());
    }
    response.body = decoded.value();
  } else {
    response.body = std::string(body);
  }

  if (response.body.size() > request.max_body_bytes) {
    return Result<HttpResponse>(Error{
        foundation::ErrorCode::kFormat,
        std::string(__func__) + ": response body exceeds " +
            std::to_string(request.max_body_bytes) + " bytes"});
  }
  return response;
}

}  // namespace apparch::platform
