#include "platform/http.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <system_error>
#include <utility>

#include "foundation/system/error_text.hpp"
#include "foundation/text/string.hpp"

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
#include <cerrno>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#endif

namespace apparch::platform {

// The public header spells these out; inside this file the short names keep
// the error paths readable.
using foundation::Error;
using foundation::ErrorCode;
using foundation::Result;

namespace {

#if defined(_WIN32)
using SocketHandle = SOCKET;
constexpr SocketHandle kInvalidSocket = INVALID_SOCKET;

void close_socket(SocketHandle socket) noexcept {
  if (socket != kInvalidSocket) ::closesocket(socket);
}

std::error_code last_socket_error() noexcept {
  return std::error_code(::WSAGetLastError(), std::system_category());
}

// Winsock must be initialised per process; RAII keeps the pair balanced even
// when an early return happens in the middle of a request.
class WinsockScope {
 public:
  WinsockScope() {
    WSADATA data{};
    ok_ = ::WSAStartup(MAKEWORD(2, 2), &data) == 0;
  }
  ~WinsockScope() {
    if (ok_) ::WSACleanup();
  }
  WinsockScope(const WinsockScope&) = delete;
  WinsockScope& operator=(const WinsockScope&) = delete;
  bool ok() const noexcept { return ok_; }

 private:
  bool ok_ = false;
};

#else
using SocketHandle = int;
constexpr SocketHandle kInvalidSocket = -1;

void close_socket(SocketHandle socket) noexcept {
  if (socket != kInvalidSocket) ::close(socket);
}

std::error_code last_socket_error() noexcept {
  return std::error_code(errno, std::system_category());
}

class WinsockScope {
 public:
  bool ok() const noexcept { return true; }
};

#endif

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

  WinsockScope winsock;
  if (!winsock.ok()) {
    return Result<HttpResponse>(Error{foundation::ErrorCode::kNotConfigured,
                                      std::string(__func__) +
                                          ": WSAStartup failed"});
  }

  struct addrinfo hints {};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_protocol = IPPROTO_TCP;

  struct addrinfo* candidates = nullptr;
  const int resolved = ::getaddrinfo(parsed.value().host.c_str(),
                                     parsed.value().port.c_str(), &hints,
                                     &candidates);
  if (resolved != 0) {
#if defined(_WIN32)
    const std::string reason = std::to_string(resolved);
#else
    const std::string reason = ::gai_strerror(resolved);
#endif
    return Result<HttpResponse>(
        Error{foundation::ErrorCode::kNotFound,
              std::string(__func__) + ": cannot resolve '" +
                  parsed.value().host + "': " + reason});
  }

  SocketHandle socket = kInvalidSocket;
  for (struct addrinfo* candidate = candidates; candidate != nullptr;
       candidate = candidate->ai_next) {
    socket = ::socket(candidate->ai_family, candidate->ai_socktype,
                      candidate->ai_protocol);
    if (socket == kInvalidSocket) continue;
    if (::connect(socket, candidate->ai_addr,
                  static_cast<int>(candidate->ai_addrlen)) == 0) {
      break;
    }
    close_socket(socket);
    socket = kInvalidSocket;
  }
  ::freeaddrinfo(candidates);

  if (socket == kInvalidSocket) {
    return Result<HttpResponse>(foundation::platform_error(
        foundation::ErrorCode::kIo,
        std::string(__func__) + ": cannot connect to " + parsed.value().host +
            ":" + parsed.value().port,
        last_socket_error()));
  }

  // Bound both directions; a stalled peer must not hang the caller forever.
#if defined(_WIN32)
  const DWORD timeout = static_cast<DWORD>(request.timeout_millis);
  ::setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO,
               reinterpret_cast<const char*>(&timeout), sizeof(timeout));
  ::setsockopt(socket, SOL_SOCKET, SO_SNDTIMEO,
               reinterpret_cast<const char*>(&timeout), sizeof(timeout));
#else
  struct timeval timeout {};
  timeout.tv_sec = static_cast<time_t>(request.timeout_millis / 1000U);
  timeout.tv_usec =
      static_cast<suseconds_t>((request.timeout_millis % 1000U) * 1000U);
  ::setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
  ::setsockopt(socket, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
#endif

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

  std::size_t sent = 0;
  while (sent < head.size()) {
    const int written =
        ::send(socket, head.data() + sent,
               static_cast<int>(head.size() - sent), 0);
    if (written <= 0) {
      close_socket(socket);
      return Result<HttpResponse>(foundation::platform_error(
          foundation::ErrorCode::kIo,
          std::string(__func__) + ": send failed", last_socket_error()));
    }
    sent += static_cast<std::size_t>(written);
  }

  std::string raw;
  char buffer[16U * 1024U];
  for (;;) {
    const int received =
        ::recv(socket, buffer, static_cast<int>(sizeof(buffer)), 0);
    if (received < 0) {
      close_socket(socket);
      return Result<HttpResponse>(foundation::platform_error(
          foundation::ErrorCode::kIo,
          std::string(__func__) + ": receive failed", last_socket_error()));
    }
    if (received == 0) break;  // peer closed: end of response
    raw.append(buffer, static_cast<std::size_t>(received));
    if (raw.size() > request.max_body_bytes + (256U * 1024U)) {
      close_socket(socket);
      return Result<HttpResponse>(Error{
          foundation::ErrorCode::kFormat,
          std::string(__func__) + ": response exceeds " +
              std::to_string(request.max_body_bytes) + " bytes"});
    }
  }
  close_socket(socket);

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
