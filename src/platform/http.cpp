#include "platform/http.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <optional>
#include <random>
#include <system_error>
#include <utility>

#include "foundation/text/checksum.hpp"
#include "foundation/text/compress.hpp"
#include "foundation/text/string.hpp"
#include "foundation/system/random.hpp"
#include "foundation/text/base64.hpp"
#include "platform/http2.hpp"
#include "platform/proxy.hpp"
#include "platform/socket.hpp"
#include "platform/tls.hpp"
#include "platform/websocket.hpp"

namespace apparch::platform {

using foundation::Error;
using foundation::ErrorCode;
using foundation::Result;

namespace {

constexpr std::size_t kHeadSlack = 256U * 1024U;
constexpr std::size_t kChunkRead = 16U * 1024U;
constexpr std::size_t kMaxPooledConnections = 4;

std::int64_t now_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

std::string lower(std::string_view text) { return foundation::to_lower(text); }

bool iequals(std::string_view left, std::string_view right) {
  return lower(left) == lower(right);
}

bool starts_with_ci(std::string_view text, std::string_view prefix) {
  return text.size() >= prefix.size() &&
         iequals(text.substr(0U, prefix.size()), prefix);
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

Error format_error(const char* function, std::string text) {
  return Error{ErrorCode::kFormat,
               std::string(function) + ": " + std::move(text)};
}

Error invalid_error(const char* function, std::string text) {
  return Error{ErrorCode::kInvalidArgument,
               std::string(function) + ": " + std::move(text)};
}

Error io_error(const char* function, std::string text) {
  return Error{ErrorCode::kIo, std::string(function) + ": " + std::move(text)};
}

const HttpHeader* find_header(const std::vector<HttpHeader>& headers,
                              std::string_view name) {
  for (const HttpHeader& header : headers) {
    if (iequals(header.name, name)) return &header;
  }
  return nullptr;
}

bool has_token(std::string_view value, std::string_view token) {
  std::size_t start = 0;
  while (start <= value.size()) {
    const std::size_t comma = value.find(',', start);
    const std::string_view part =
        trim_view(value.substr(start, comma == std::string_view::npos
                                           ? std::string_view::npos
                                           : comma - start));
    if (iequals(part, token)) return true;
    if (comma == std::string_view::npos) break;
    start = comma + 1U;
  }
  return false;
}

bool parse_port_text(std::string_view text, std::uint16_t* out) {
  if (out == nullptr || text.empty()) return false;
  unsigned long value = 0;
  for (const char c : text) {
    if (c < '0' || c > '9') return false;
    value = value * 10UL + static_cast<unsigned long>(c - '0');
    if (value > 65535UL) return false;
  }
  if (value == 0UL) return false;
  *out = static_cast<std::uint16_t>(value);
  return true;
}

std::string authority_text(const HttpUrl& url) {
  std::string authority;
  if (url.host.find(':') != std::string::npos) {
    authority += '[';
    authority += url.host;
    authority += ']';
  } else {
    authority += url.host;
  }
  const bool default_port =
      (url.scheme == "https" && url.port == "443") ||
      (url.scheme == "http" && url.port == "80");
  if (!default_port && !url.port.empty()) {
    authority += ':';
    authority += url.port;
  }
  return authority;
}

// Chooses the proxy for one concrete hop. Redirects call this again with the
// new URL, so PAC rules see the URL/host that is actually about to be fetched.
Result<void> select_proxy(HttpRequest& request, const HttpUrl& target) {
  if (!request.proxy_url.empty() && !request.socks5_proxy_url.empty()) {
    return invalid_error(__func__,
                         "proxy_url and socks5_proxy_url cannot be combined");
  }
  if (request.proxy_url.empty() && request.socks5_proxy_url.empty() &&
      (!request.pac_script.empty() || !request.pac_file.empty())) {
    if (!request.pac_script.empty() && !request.pac_file.empty()) {
      return invalid_error(__func__, "pac_script and pac_file cannot be combined");
    }
    std::string script;
    if (!request.pac_file.empty()) {
      auto loaded = load_pac_file(request.pac_file);
      if (!loaded) return loaded.error();
      script = std::move(loaded).take();
    } else {
      script = request.pac_script;
    }
    auto decision = resolve_pac(script, request.url, target.host);
    if (!decision) return decision.error();
    if (decision.value().kind == ProxyKind::kHttp) {
      request.proxy_url = decision.value().url;
    } else if (decision.value().kind == ProxyKind::kSocks5) {
      request.socks5_proxy_url = decision.value().url;
    }
  }
  if (!request.proxy_url.empty()) {
    auto scheme = proxy_scheme(request.proxy_url);
    if (!scheme) return scheme.error();
    if (scheme.value() != "http") {
      return invalid_error(__func__, "only http:// proxies are supported");
    }
    auto endpoint = parse_proxy_endpoint(request.proxy_url);
    if (!endpoint) return endpoint.error();
  }
  if (!request.socks5_proxy_url.empty()) {
    auto scheme = proxy_scheme(request.socks5_proxy_url);
    if (!scheme) return scheme.error();
    if (scheme.value() != "socks5" && scheme.value() != "socks5h") {
      return invalid_error(__func__, "expected a socks5:// proxy URL");
    }
    auto endpoint = parse_proxy_endpoint(request.socks5_proxy_url);
    if (!endpoint) return endpoint.error();
  }
  return {};
}

std::string normalize_path(std::string path) {
  const std::size_t query = path.find('?');
  const std::string suffix =
      query == std::string::npos ? std::string{} : path.substr(query);
  if (query != std::string::npos) path.erase(query);

  std::vector<std::string> parts;
  std::size_t start = 0;
  while (start < path.size()) {
    const std::size_t slash = path.find('/', start);
    const std::string part =
        path.substr(start, slash == std::string::npos ? std::string::npos
                                                      : slash - start);
    if (part == "..") {
      if (!parts.empty()) parts.pop_back();
    } else if (!part.empty() && part != ".") {
      parts.push_back(part);
    }
    if (slash == std::string::npos) break;
    start = slash + 1U;
  }
  std::string out = "/";
  for (std::size_t index = 0; index < parts.size(); ++index) {
    if (index != 0U) out += '/';
    out += parts[index];
  }
  return out + suffix;
}

std::string resolve_url(const HttpUrl& base, std::string_view location) {
  if (location.find("://") != std::string_view::npos) {
    return std::string(location);
  }
  const std::string prefix = base.scheme + "://" + authority_text(base);
  if (location.size() >= 2U && location[0] == '/' && location[1] == '/') {
    return base.scheme + ":" + std::string(location);
  }
  if (!location.empty() && location.front() == '/') {
    return prefix + normalize_path(std::string(location));
  }
  std::string base_path = base.target;
  const std::size_t query = base_path.find('?');
  if (query != std::string::npos) base_path.erase(query);
  const std::size_t slash = base_path.rfind('/');
  const std::string directory =
      slash == std::string::npos ? "/" : base_path.substr(0U, slash + 1U);
  return prefix + normalize_path(directory + std::string(location));
}

struct ChunkResult {
  bool need_more = false;
  std::size_t consumed = 0;
  std::string body;
};

// Decodes chunked transfer coding. `need_more` means the stream is valid so
// far but the terminal chunk has not arrived yet.
Result<ChunkResult> decode_chunked(std::string_view input) {
  ChunkResult result;
  std::size_t offset = 0;
  for (;;) {
    const std::size_t line_end = input.find("\r\n", offset);
    if (line_end == std::string_view::npos) {
      result.need_more = true;
      return result;
    }
    std::string_view size_text =
        trim_view(input.substr(offset, line_end - offset));
    const std::size_t semicolon = size_text.find(';');
    if (semicolon != std::string_view::npos) size_text = size_text.substr(0U, semicolon);
    if (size_text.empty()) {
      return format_error(__func__, "empty chunk size");
    }
    char* end = nullptr;
    const std::string digits(size_text);
    const unsigned long long size = std::strtoull(digits.c_str(), &end, 16);
    if (end == digits.c_str() || *end != '\0') {
      return format_error(__func__, "bad chunk size '" + digits + "'");
    }
    if (size == 0ULL) {
      const std::size_t trailers = input.find("\r\n\r\n", line_end);
      if (trailers == std::string_view::npos) {
        result.need_more = true;
        return result;
      }
      result.consumed = trailers + 4U;
      return result;
    }
    offset = line_end + 2U;
    if (size > input.size() - offset || offset + 2U > input.size()) {
      result.need_more = true;
      return result;
    }
    result.body.append(input.substr(offset, static_cast<std::size_t>(size)));
    offset += static_cast<std::size_t>(size);
    if (input.substr(offset, 2U) != "\r\n") {
      return format_error(__func__, "chunk is not followed by CRLF");
    }
    offset += 2U;
  }
}

struct ParsedHead {
  int status = 0;
  std::string reason;
  std::vector<HttpHeader> headers;
  std::size_t body_offset = 0;
  bool http10 = false;
};

Result<ParsedHead> parse_head(std::string_view raw) {
  const std::size_t head_end = raw.find("\r\n\r\n");
  if (head_end == std::string_view::npos) {
    return format_error(__func__, "incomplete response head");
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
      const std::size_t first_space = line.find(' ');
      if (!starts_with_ci(line, "HTTP/")) {
        return format_error(__func__, "not an HTTP response");
      }
      parsed.http10 = starts_with_ci(line, "HTTP/1.0");
      if (first_space == std::string_view::npos) {
        return format_error(__func__, "missing status code");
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
        return format_error(__func__, "bad status code '" + code + "'");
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
        if (!header.name.empty()) parsed.headers.push_back(std::move(header));
      }
    }
    if (line_end == std::string_view::npos) break;
    line_start = line_end + 2U;
  }
  return parsed;
}

enum class BodyKind { kNone, kLength, kChunked, kUntilClose };

struct BodyPlan {
  BodyKind kind = BodyKind::kNone;
  std::size_t length = 0;
};

BodyPlan plan_body(const ParsedHead& head, const std::string& method) {
  BodyPlan plan;
  if (method == "HEAD" || (head.status >= 100 && head.status < 200) ||
      head.status == 204 || head.status == 304) {
    return plan;
  }
  const HttpHeader* transfer = find_header(head.headers, "Transfer-Encoding");
  if (transfer != nullptr && has_token(lower(transfer->value), "chunked")) {
    plan.kind = BodyKind::kChunked;
    return plan;
  }
  const HttpHeader* length = find_header(head.headers, "Content-Length");
  if (length != nullptr) {
    char* end = nullptr;
    const unsigned long long value =
        std::strtoull(length->value.c_str(), &end, 10);
    if (end != length->value.c_str() && *end == '\0') {
      plan.kind = BodyKind::kLength;
      plan.length = static_cast<std::size_t>(value);
      return plan;
    }
  }
  plan.kind = BodyKind::kUntilClose;
  return plan;
}

struct ReadResult {
  HttpResponse response;
  std::size_t consumed = 0;
  bool reusable = false;
  std::string leftover;
};

Result<ReadResult> read_response(ByteChannel& channel, std::string initial,
                                 std::int64_t deadline_ms,
                                 std::size_t max_body_bytes,
                                 const std::string& method) {
  std::string raw = std::move(initial);
  ParsedHead head;
  bool have_head = false;
  BodyPlan plan;
  std::string body;
  bool complete = false;

  for (;;) {
    if (!have_head) {
      auto parsed = parse_head(raw);
      if (parsed) {
        head = parsed.value();
        have_head = true;
        plan = plan_body(head, method);
      } else if (!parsed.error().is(ErrorCode::kFormat)) {
        return parsed.error();
      }
    }
    if (!complete && have_head) {
      if (plan.kind == BodyKind::kNone) {
        complete = true;
      } else if (plan.kind == BodyKind::kLength) {
        const std::size_t needed = head.body_offset + plan.length;
        if (raw.size() >= needed) {
          body = raw.substr(head.body_offset, plan.length);
          ReadResult done;
          done.response.status = head.status;
          done.response.reason = head.reason;
          done.response.headers = head.headers;
          done.response.body = body;
          done.consumed = needed;
          const HttpHeader* connection =
              find_header(head.headers, "Connection");
          const bool close = head.http10 ||
                             (connection != nullptr &&
                              has_token(lower(connection->value), "close"));
          done.reusable = !close && !channel.closed();
          done.leftover = raw.substr(needed);
          return done;
        }
      } else if (plan.kind == BodyKind::kChunked) {
        auto decoded = decode_chunked(
            std::string_view(raw).substr(head.body_offset));
        if (!decoded) return decoded.error();
        if (!decoded.value().need_more) {
          body = decoded.value().body;
          ReadResult done;
          done.response.status = head.status;
          done.response.reason = head.reason;
          done.response.headers = head.headers;
          done.response.body = body;
          done.consumed = head.body_offset + decoded.value().consumed;
          const HttpHeader* connection =
              find_header(head.headers, "Connection");
          const bool close = head.http10 ||
                             (connection != nullptr &&
                              has_token(lower(connection->value), "close"));
          done.reusable = !close && !channel.closed();
          done.leftover = raw.substr(done.consumed);
          return done;
        }
      }
    }
    if (complete) {
      ReadResult done;
      done.response.status = head.status;
      done.response.reason = head.reason;
      done.response.headers = head.headers;
      done.consumed = raw.size();
      return done;
    }

    const std::int64_t remaining = deadline_ms - now_ms();
    if (remaining <= 0) return io_error(__func__, "receive timed out");
    std::array<char, kChunkRead> buffer{};
    const IoResult result =
        channel.receive(buffer.data(), buffer.size(), static_cast<int>(
                                                         std::min<std::int64_t>(remaining, 60000)));
    if (result.status == IoStatus::kTimeout) {
      return io_error(__func__, "receive timed out");
    }
    if (result.status == IoStatus::kClosed || result.bytes == 0) {
      if (!have_head) return format_error(__func__, "connection closed before head");
      if (plan.kind == BodyKind::kUntilClose) {
        ReadResult done;
        done.response.status = head.status;
        done.response.reason = head.reason;
        done.response.headers = head.headers;
        done.response.body = raw.substr(head.body_offset);
        done.consumed = raw.size();
        return done;
      }
      return format_error(__func__, "connection closed before body completed");
    }
    raw.append(buffer.data(), result.bytes);
    if (raw.size() > max_body_bytes + kHeadSlack) {
      return format_error(__func__, "response exceeds " +
                                       std::to_string(max_body_bytes) +
                                       " bytes");
    }
  }
}

Result<std::string> decompress_body(const HttpResponse& response,
                                    std::size_t max_body_bytes) {
  const HttpHeader* encoding =
      find_header(response.headers, "Content-Encoding");
  if (encoding == nullptr) return response.body;
  const std::string value = lower(encoding->value);
  if (value.empty() || value == "identity") return response.body;
  if (value.find("gzip") != std::string::npos) {
    return foundation::decompress(response.body,
                                  foundation::CompressionFormat::kGzip,
                                  max_body_bytes);
  }
  if (value.find("deflate") != std::string::npos) {
    // HTTP/1.1 means zlib-wrapped deflate, but a few servers still send raw.
    auto decoded = foundation::decompress(
        response.body, foundation::CompressionFormat::kZlib, max_body_bytes);
    if (decoded) return std::move(decoded).take();
    return foundation::decompress(response.body,
                                  foundation::CompressionFormat::kDeflate,
                                  max_body_bytes);
  }
  if (value.find("br") != std::string::npos) {
    return foundation::decompress(response.body,
                                  foundation::CompressionFormat::kBrotli,
                                  max_body_bytes);
  }
  return format_error(__func__, "unsupported Content-Encoding '" +
                                   encoding->value + "'");
}

bool domain_matches(std::string_view host, std::string_view domain) {
  if (iequals(host, domain)) return true;
  return host.size() > domain.size() && host.substr(host.size() - domain.size()) == domain &&
         host[host.size() - domain.size() - 1U] == '.';
}

}  // namespace

Result<HttpUrl> parse_http_url(std::string_view url) {
  const std::size_t scheme_end = url.find("://");
  if (scheme_end == std::string_view::npos) {
    return invalid_error(__func__, "'" + std::string(url) + "' has no scheme");
  }
  HttpUrl parsed;
  parsed.scheme = lower(url.substr(0U, scheme_end));
  if (parsed.scheme != "http" && parsed.scheme != "https") {
    return invalid_error(__func__, "unsupported scheme '" + parsed.scheme + "'");
  }
  const std::string_view rest = url.substr(scheme_end + 3U);
  if (rest.empty()) return invalid_error(__func__, "no host");

  const std::size_t path_start = rest.find('/');
  const std::string_view authority =
      path_start == std::string_view::npos ? rest : rest.substr(0U, path_start);
  parsed.target =
      path_start == std::string_view::npos ? "/" : std::string(rest.substr(path_start));
  if (!parsed.target.empty() && parsed.target.front() != '/') {
    parsed.target.insert(parsed.target.begin(), '/');
  }

  if (!authority.empty() && authority.front() == '[') {
    const std::size_t close = authority.find(']');
    if (close == std::string_view::npos || close <= 1U) {
      return invalid_error(__func__, "malformed IPv6 literal");
    }
    parsed.host = std::string(authority.substr(1U, close - 1U));
    if (close + 1U < authority.size()) {
      if (authority[close + 1U] != ':') {
        return invalid_error(__func__, "malformed IPv6 authority");
      }
      parsed.port = std::string(authority.substr(close + 2U));
    }
  } else {
    const std::size_t colon = authority.rfind(':');
    if (authority.find(':') != std::string_view::npos && colon == std::string_view::npos) {
      return invalid_error(__func__, "malformed authority");
    }
    if (colon == std::string_view::npos) {
      parsed.host = std::string(authority);
    } else {
      parsed.host = std::string(authority.substr(0U, colon));
      parsed.port = std::string(authority.substr(colon + 1U));
    }
  }
  if (parsed.host.empty()) return invalid_error(__func__, "no host");
  if (parsed.port.empty()) {
    parsed.port = parsed.scheme == "https" ? "443" : "80";
  }
  std::uint16_t checked = 0;
  if (!parse_port_text(parsed.port, &checked)) {
    return invalid_error(__func__, "invalid port '" + parsed.port + "'");
  }
  return parsed;
}

Result<HttpCookie> parse_http_cookie(std::string_view header,
                                     std::string_view host) {
  const std::size_t first_semicolon = header.find(';');
  const std::string_view pair =
      trim_view(header.substr(0U, first_semicolon));
  const std::size_t equals = pair.find('=');
  if (equals == std::string_view::npos || equals == 0U) {
    return invalid_error(__func__, "cookie has no name=value pair");
  }
  HttpCookie cookie;
  cookie.name = std::string(trim_view(pair.substr(0U, equals)));
  cookie.value = std::string(trim_view(pair.substr(equals + 1U)));
  if (cookie.name.empty()) return invalid_error(__func__, "empty cookie name");
  cookie.domain = std::string(host);
  cookie.host_only = true;

  std::size_t cursor = first_semicolon;
  while (cursor != std::string_view::npos && cursor < header.size()) {
    ++cursor;
    const std::size_t semicolon = header.find(';', cursor);
    const std::string_view attribute = trim_view(
        header.substr(cursor, semicolon == std::string_view::npos
                                  ? std::string_view::npos
                                  : semicolon - cursor));
    const std::size_t split = attribute.find('=');
    const std::string_view key =
        trim_view(split == std::string_view::npos ? attribute
                                                  : attribute.substr(0U, split));
    const std::string_view value =
        split == std::string_view::npos ? std::string_view{}
                                        : trim_view(attribute.substr(split + 1U));
    if (iequals(key, "Domain") && !value.empty()) {
      std::string domain = lower(value);
      while (!domain.empty() && domain.front() == '.') domain.erase(domain.begin());
      if (domain.empty() || !domain_matches(host, domain)) {
        return invalid_error(__func__, "cookie domain does not match host");
      }
      cookie.domain = domain;
      cookie.host_only = false;
    } else if (iequals(key, "Path") && !value.empty()) {
      cookie.path = std::string(value);
      if (cookie.path.front() != '/') cookie.path.insert(cookie.path.begin(), '/');
    } else if (iequals(key, "Secure")) {
      cookie.secure = true;
    } else if (iequals(key, "HttpOnly")) {
      cookie.http_only = true;
    } else if (iequals(key, "Max-Age") && !value.empty()) {
      char* end = nullptr;
      const long long seconds = std::strtoll(std::string(value).c_str(), &end, 10);
      if (end != std::string(value).c_str() && *end == '\0') {
        cookie.expires_at_ms =
            seconds <= 0 ? 1 : now_ms() + seconds * 1000LL;
      }
    }
    cursor = semicolon;
  }
  return cookie;
}

// ---------------------------------------------------------------------------
// multipart/form-data
// ---------------------------------------------------------------------------

namespace {

bool multipart_bchar(char c) {
  if (std::isalnum(static_cast<unsigned char>(c)) != 0) return true;
  switch (c) {
    case '\'':
    case '(':
    case ')':
    case '+':
    case '_':
    case ',':
    case '-':
    case '.':
    case '/':
    case ':':
    case '=':
    case '?':
    case ' ':
      return true;
    default:
      return false;
  }
}

void skip_spaces(std::string_view text, std::size_t* cursor) {
  while (*cursor < text.size() &&
         std::isspace(static_cast<unsigned char>(text[*cursor])) != 0) {
    ++*cursor;
  }
}

bool has_crlf(std::string_view text) {
  return text.find('\r') != std::string_view::npos ||
         text.find('\n') != std::string_view::npos;
}

std::string generate_boundary() {
  static std::atomic<std::uint64_t> counter{0};
  std::random_device device;
  std::uint64_t value =
      (static_cast<std::uint64_t>(device()) << 32U) ^
      static_cast<std::uint64_t>(device());
  value ^= static_cast<std::uint64_t>(
      std::chrono::steady_clock::now().time_since_epoch().count());
  value += counter.fetch_add(1U, std::memory_order_relaxed);
  static const char digits[] = "0123456789abcdef";
  std::string boundary = "----AppArchBoundary";
  for (int shift = 60; shift >= 0; shift -= 4) {
    boundary.push_back(digits[(value >> shift) & 0x0FU]);
  }
  return boundary;
}

using ParamList = std::vector<std::pair<std::string, std::string>>;

// Parses `; key=value; key="value"` parameters. Quoted values may contain
// escaped quotes and backslashes, and semicolons inside quotes are data.
bool parse_params(std::string_view text, ParamList* out) {
  std::size_t cursor = 0;
  while (cursor < text.size()) {
    skip_spaces(text, &cursor);
    if (cursor >= text.size()) break;
    if (text[cursor] == ';') {
      ++cursor;
      continue;
    }
    const std::size_t equals = text.find('=', cursor);
    const std::size_t semicolon = text.find(';', cursor);
    if (equals == std::string_view::npos ||
        (semicolon != std::string_view::npos && equals > semicolon)) {
      cursor =
          semicolon == std::string_view::npos ? text.size() : semicolon + 1U;
      continue;
    }
    const std::string key =
        std::string(trim_view(text.substr(cursor, equals - cursor)));
    cursor = equals + 1U;
    skip_spaces(text, &cursor);
    std::string value;
    if (cursor < text.size() && text[cursor] == '"') {
      ++cursor;
      bool closed = false;
      while (cursor < text.size()) {
        const char c = text[cursor++];
        if (c == '\\' && cursor < text.size()) {
          value.push_back(text[cursor++]);
        } else if (c == '"') {
          closed = true;
          break;
        } else {
          value.push_back(c);
        }
      }
      if (!closed) return false;
    } else {
      const std::size_t end = text.find(';', cursor);
      value = std::string(trim_view(text.substr(
          cursor, end == std::string_view::npos ? std::string_view::npos
                                                : end - cursor)));
      cursor = end == std::string_view::npos ? text.size() : end;
    }
    if (!key.empty()) out->emplace_back(key, std::move(value));
    const std::size_t next = text.find(';', cursor);
    cursor = next == std::string_view::npos ? text.size() : next + 1U;
  }
  return true;
}

bool parse_disposition(std::string_view header, std::string* name,
                       std::string* filename) {
  const std::size_t semicolon = header.find(';');
  if (semicolon == std::string_view::npos ||
      !iequals(trim_view(header.substr(0U, semicolon)), "form-data")) {
    return false;
  }
  ParamList params;
  if (!parse_params(header.substr(semicolon + 1U), &params)) return false;
  for (const auto& param : params) {
    if (iequals(param.first, "name")) *name = param.second;
    if (iequals(param.first, "filename")) *filename = param.second;
  }
  return !name->empty();
}

bool append_quoted(std::string* out, std::string_view value) {
  if (has_crlf(value)) return false;
  out->push_back('"');
  for (const char c : value) {
    if (c == '"' || c == '\\') out->push_back('\\');
    out->push_back(c);
  }
  out->push_back('"');
  return true;
}

bool append_multipart_head(std::string* out, const std::string& boundary,
                           std::string_view name, std::string_view filename,
                           std::string_view content_type) {
  if (name.empty() || has_crlf(name) || has_crlf(filename) ||
      has_crlf(content_type)) {
    return false;
  }
  *out += "--";
  *out += boundary;
  *out += "\r\n";
  *out += "Content-Disposition: form-data; name=";
  if (!append_quoted(out, name)) return false;
  if (!filename.empty()) {
    *out += "; filename=";
    if (!append_quoted(out, filename)) return false;
  }
  *out += "\r\n";
  if (!content_type.empty()) {
    *out += "Content-Type: ";
    out->append(content_type);
    *out += "\r\n";
  }
  *out += "\r\n";
  return true;
}

bool append_multipart_part(std::string* body, const std::string& boundary,
                           std::string_view name, std::string_view filename,
                           std::string_view content_type,
                           std::string_view data) {
  if (!append_multipart_head(body, boundary, name, filename, content_type)) {
    return false;
  }
  body->append(data);
  *body += "\r\n";
  return true;
}

bool parse_part_headers(std::string_view head, std::string* disposition,
                        std::string* content_type) {
  std::size_t cursor = 0;
  while (cursor < head.size()) {
    const std::size_t end = head.find("\r\n", cursor);
    const std::string_view line = head.substr(
        cursor, end == std::string_view::npos ? std::string_view::npos
                                              : end - cursor);
    const std::size_t colon = line.find(':');
    if (colon != std::string_view::npos) {
      const std::string_view name = trim_view(line.substr(0U, colon));
      const std::string_view value = trim_view(line.substr(colon + 1U));
      if (iequals(name, "Content-Disposition")) *disposition = std::string(value);
      if (iequals(name, "Content-Type")) *content_type = std::string(value);
    }
    if (end == std::string_view::npos) break;
    cursor = end + 2U;
  }
  return !disposition->empty();
}

}  // namespace

Result<std::string> multipart_content_type(std::string_view boundary) {
  if (boundary.empty() || boundary.size() > 70U ||
      boundary.back() == ' ') {
    return invalid_error(__func__, "invalid multipart boundary");
  }
  for (const char c : boundary) {
    if (!multipart_bchar(c)) {
      return invalid_error(__func__, "invalid multipart boundary character");
    }
  }
  return std::string("multipart/form-data; boundary=") + std::string(boundary);
}

Result<std::string> multipart_boundary(std::string_view content_type) {
  const std::size_t first = content_type.find(';');
  if (first == std::string_view::npos ||
      !starts_with_ci(trim_view(content_type.substr(0U, first)),
                      "multipart/form-data")) {
    return invalid_error(__func__, "Content-Type is not multipart/form-data");
  }
  ParamList params;
  if (!parse_params(content_type.substr(first + 1U), &params)) {
    return invalid_error(__func__, "invalid multipart Content-Type parameters");
  }
  for (const auto& param : params) {
    if (!iequals(param.first, "boundary")) continue;
    const auto checked = multipart_content_type(param.second);
    if (!checked) return checked.error();
    return param.second;
  }
  return invalid_error(__func__,
                       "multipart Content-Type has no boundary parameter");
}

Result<std::string> encode_multipart_form(
    const std::vector<HttpFormField>& fields,
    const std::vector<HttpFormFile>& files, std::string* boundary_out,
    std::string_view boundary_override) {
  if (fields.empty() && files.empty()) {
    return invalid_error(__func__, "no multipart form parts");
  }
  std::string boundary;
  if (!boundary_override.empty()) {
    const auto checked = multipart_content_type(boundary_override);
    if (!checked) return checked.error();
    boundary.assign(boundary_override);
  } else {
    boundary = generate_boundary();
  }
  std::string body;
  for (const HttpFormField& field : fields) {
    if (!append_multipart_part(&body, boundary, field.name, {},
                               field.content_type, field.value)) {
      return invalid_error(__func__, "invalid form field name or content type");
    }
  }
  for (const HttpFormFile& file : files) {
    if (!file.path.empty()) {
      return invalid_error(
          __func__, "file path requires HttpSession streaming upload");
    }
    if (!append_multipart_part(&body, boundary, file.name, file.filename,
                               file.content_type, file.data)) {
      return invalid_error(__func__, "invalid file part name or filename");
    }
  }
  body += "--";
  body += boundary;
  body += "--\r\n";
  if (boundary_out != nullptr) *boundary_out = boundary;
  return body;
}

std::string multipart_file_name(const HttpFormFile& file) {
  if (!file.filename.empty()) return file.filename;
  if (file.path.empty()) return {};
  return std::filesystem::path(file.path).filename().u8string();
}

Result<std::size_t> multipart_stream_length(
    const std::vector<HttpFormField>& fields,
    const std::vector<HttpFormFile>& files, std::string_view boundary) {
  std::size_t total = 0U;
  for (const HttpFormField& field : fields) {
    std::string head;
    if (!append_multipart_head(&head, std::string(boundary), field.name, {},
                               field.content_type)) {
      return invalid_error(__func__, "invalid form field name or content type");
    }
    total += head.size() + field.value.size() + 2U;
  }
  for (const HttpFormFile& file : files) {
    std::uintmax_t size = file.data.size();
    if (!file.path.empty()) {
      if (!file.data.empty()) {
        return invalid_error(__func__, "file data and path cannot be combined");
      }
      std::error_code error;
      size = std::filesystem::file_size(file.path, error);
      if (error) {
        return io_error(__func__,
                        "cannot stat '" + file.path + "': " + error.message());
      }
    }
    std::string head;
    if (!append_multipart_head(&head, std::string(boundary), file.name,
                               multipart_file_name(file), file.content_type)) {
      return invalid_error(__func__, "invalid file part name or filename");
    }
    total += head.size() + static_cast<std::size_t>(size) + 2U;
  }
  total += 2U + boundary.size() + 4U;
  return total;
}

Result<void> send_multipart_stream(
    platform::ByteChannel& channel, const std::vector<HttpFormField>& fields,
    const std::vector<HttpFormFile>& files, std::string_view boundary) {
  auto send_bytes = [&](std::string_view bytes) -> Result<void> {
    const auto written = channel.send(bytes.data(), bytes.size());
    if (!written) {
      return io_error(__func__, "send failed: " + written.error().message);
    }
    return {};
  };

  const std::string boundary_text(boundary);
  for (const HttpFormField& field : fields) {
    std::string head;
    if (!append_multipart_head(&head, boundary_text, field.name, {},
                               field.content_type)) {
      return invalid_error(__func__, "invalid form field name or content type");
    }
    auto sent = send_bytes(head);
    if (!sent) return sent;
    sent = send_bytes(field.value);
    if (!sent) return sent;
    sent = send_bytes("\r\n");
    if (!sent) return sent;
  }

  for (const HttpFormFile& file : files) {
    std::uintmax_t size = file.data.size();
    if (!file.path.empty()) {
      if (!file.data.empty()) {
        return invalid_error(__func__, "file data and path cannot be combined");
      }
      std::error_code error;
      size = std::filesystem::file_size(file.path, error);
      if (error) {
        return io_error(__func__,
                        "cannot stat '" + file.path + "': " + error.message());
      }
    }
    std::string head;
    if (!append_multipart_head(&head, boundary_text, file.name,
                               multipart_file_name(file), file.content_type)) {
      return invalid_error(__func__, "invalid file part name or filename");
    }
    auto sent = send_bytes(head);
    if (!sent) return sent;

    if (file.path.empty()) {
      sent = send_bytes(file.data);
      if (!sent) return sent;
    } else {
      std::ifstream input(file.path, std::ios::binary);
      if (!input) {
        return io_error(__func__, "cannot open '" + file.path + "'");
      }
      std::array<char, 64U * 1024U> buffer{};
      std::uintmax_t remaining = size;
      while (remaining > 0U) {
        const std::size_t want = static_cast<std::size_t>(
            std::min<std::uintmax_t>(remaining, buffer.size()));
        input.read(buffer.data(), static_cast<std::streamsize>(want));
        const std::streamsize got = input.gcount();
        if (got <= 0) {
          return io_error(__func__, "short read from '" + file.path + "'");
        }
        sent = send_bytes(
            std::string_view(buffer.data(), static_cast<std::size_t>(got)));
        if (!sent) return sent;
        remaining -= static_cast<std::uintmax_t>(got);
      }
    }
    sent = send_bytes("\r\n");
    if (!sent) return sent;
  }

  std::string tail = "--";
  tail += boundary_text;
  tail += "--\r\n";
  return send_bytes(tail);
}

Result<std::vector<HttpMultipartPart>> decode_multipart_form(
    std::string_view content_type, std::string_view body) {
  auto boundary = multipart_boundary(content_type);
  if (!boundary) return boundary.error();
  const std::string delimiter = "--" + std::move(boundary).take();
  const std::string marker = "\r\n" + delimiter;
  std::vector<HttpMultipartPart> parts;

  if (body.size() < delimiter.size() + 2U ||
      body.compare(0U, delimiter.size(), delimiter) != 0) {
    return format_error(__func__, "multipart body has no opening delimiter");
  }
  std::size_t cursor = delimiter.size();
  for (;;) {
    if (cursor > body.size()) {
      return format_error(__func__, "malformed multipart body");
    }
    if (body.compare(cursor, 2U, "--") == 0) {
      cursor += 2U;
      if (body.compare(cursor, 2U, "\r\n") == 0) cursor += 2U;
      if (cursor != body.size()) {
        return format_error(__func__,
                            "trailing bytes after multipart closing delimiter");
      }
      return parts;
    }
    if (body.compare(cursor, 2U, "\r\n") != 0) {
      return format_error(__func__, "malformed multipart delimiter");
    }
    cursor += 2U;

    const std::size_t head_end = body.find("\r\n\r\n", cursor);
    if (head_end == std::string_view::npos) {
      return format_error(__func__, "multipart part has no header terminator");
    }
    const std::string_view headers = body.substr(cursor, head_end - cursor);
    cursor = head_end + 4U;

    // A boundary-looking byte sequence inside file data is not a delimiter
    // unless it starts a line and is followed by CRLF or "--".
    std::size_t next = std::string_view::npos;
    for (std::size_t probe = body.find(marker, cursor);
         probe != std::string_view::npos;
         probe = body.find(marker, probe + 1U)) {
      const std::size_t tail = probe + marker.size();
      if (tail + 2U <= body.size() &&
          (body.compare(tail, 2U, "\r\n") == 0 ||
           body.compare(tail, 2U, "--") == 0)) {
        next = probe;
        break;
      }
    }
    if (next == std::string_view::npos) {
      return format_error(__func__, "multipart body has no closing delimiter");
    }
    const std::string_view data = body.substr(cursor, next - cursor);

    std::string disposition;
    std::string part_type;
    if (!parse_part_headers(headers, &disposition, &part_type)) {
      return format_error(__func__,
                          "multipart part has no Content-Disposition");
    }
    HttpMultipartPart part;
    if (!parse_disposition(disposition, &part.name, &part.filename)) {
      return format_error(__func__, "invalid multipart Content-Disposition");
    }
    part.content_type = std::move(part_type);
    part.data = std::string(data);
    parts.push_back(std::move(part));
    // Skip the whole "\r\n--boundary" marker; the next iteration starts just
    // after the delimiter, where "--" means the closing boundary.
    cursor = next + marker.size();
  }
}

// ---------------------------------------------------------------------------
// HttpSession
// ---------------------------------------------------------------------------

struct HttpSession::Impl {
  struct Pooled {
    std::unique_ptr<ByteChannel> channel;
    std::string pending;
  };

  std::map<std::string, Pooled> connections;
  std::vector<HttpCookie> cookies;

  static std::string pool_key(const Endpoint& endpoint, bool tls,
                              const HttpRequest& request,
                              const std::string& socks_target,
                              const std::string& connect_target,
                              bool http2 = false) {
    // TLS settings are part of the key: a session must never reuse a
    // connection that was established with different trust or identity
    // settings. Hash in-memory PFX blobs so the key stays log-safe.
    std::string identity;
    if (!request.tls_certificate_pfx.empty()) {
      identity = "pfx:" + foundation::sha256_hex(request.tls_certificate_pfx);
    } else {
      identity = "file:" + request.tls_cert_file + ":" + request.tls_key_file;
    }
    std::string key = std::string(tls ? "https:" : "http:") + endpoint.host +
                      ":" + std::to_string(endpoint.port) +
                      (request.tls_verify_peer ? ":v" : ":i") +
                      (request.tls_ca_file.empty()
                           ? ""
                           : ":" + request.tls_ca_file) +
                      (tls ? ":" + identity : "");
    if (tls) {
      for (const std::string& pin : request.tls_pinned_certificate_sha256) {
        key += ":cert=" + pin;
      }
      for (const std::string& pin : request.tls_pinned_public_key_sha256) {
        key += ":spki=" + pin;
      }
      key += ":crl=" + request.tls_crl_file;
      key += ":rev=" + std::to_string(static_cast<int>(
                           request.tls_revocation_policy));
    }
    // A tunnelled connection is bound to the target host, not just to the
    // proxy endpoint. Mixing these would send one origin's bytes to another.
    key += ":httpproxy=" + request.proxy_url;
    key += ":socksproxy=" + request.socks5_proxy_url;
    key += ":sockstarget=" + socks_target;
    // A CONNECT tunnel is bound to one origin; a pooled tunnel must never be
    // reused for a different target even though the proxy endpoint is shared.
    key += ":connecttarget=" + connect_target;
    key += http2 ? ":h2" : ":h1";
    return key;
  }

  Result<std::unique_ptr<ByteChannel>> acquire(
      const Endpoint& endpoint, std::string* prefix, int timeout_ms, bool tls,
      const HttpRequest& request, const std::string& server_name,
      const std::string& socks_target, std::uint16_t target_port,
      const std::string& connect_target, bool http2 = false) {
    const std::string key = pool_key(endpoint, tls, request, socks_target,
                                     connect_target, http2);
    auto found = connections.find(key);
    if (found != connections.end()) {
      if (!found->second.channel->closed()) {
        *prefix = std::move(found->second.pending);
        auto channel = std::move(found->second.channel);
        connections.erase(found);
        return std::unique_ptr<ByteChannel>(std::move(channel));
      }
      connections.erase(found);
    }
    Result<std::unique_ptr<TcpConnection>> connected =
        [&]() -> Result<std::unique_ptr<TcpConnection>> {
      if (!request.socks5_proxy_url.empty()) {
        return socks5_connect(request.socks5_proxy_url, socks_target,
                              target_port, timeout_ms);
      }
      if (tls && !request.proxy_url.empty()) {
        // CONNECT returns a tunnel positioned at the TLS handshake. The head
        // reader stops exactly at CRLFCRLF, so no handshake bytes are consumed.
        return http_connect(request.proxy_url, server_name, target_port,
                            timeout_ms);
      }
      return tcp_connect(endpoint, timeout_ms);
    }();
    if (!connected) return connected.error();
    prefix->clear();
    if (!tls) {
      return std::unique_ptr<ByteChannel>(std::move(connected).take());
    }
    TlsOptions options;
    options.verify_peer = request.tls_verify_peer;
    options.server_name = server_name.empty() ? endpoint.host : server_name;
    options.ca_file = request.tls_ca_file;
    options.cert_file = request.tls_cert_file;
    options.key_file = request.tls_key_file;
    options.certificate_pfx = request.tls_certificate_pfx;
    options.pfx_password = request.tls_pfx_password;
    options.pinned_certificate_sha256 =
        request.tls_pinned_certificate_sha256;
    options.pinned_public_key_sha256 = request.tls_pinned_public_key_sha256;
    options.crl_file = request.tls_crl_file;
    options.revocation_policy = request.tls_revocation_policy;
    options.handshake_timeout_ms = timeout_ms;
    if (http2) {
      // Offer only "h2" and fail if the peer does not select it, so an HTTP/2
      // request is never silently downgraded to HTTP/1.1 over a TLS channel.
      options.alpn_protocols = {"h2"};
    }
    auto wrapped = tls_wrap_client(std::move(connected).take(), options);
    if (!wrapped) return wrapped.error();
    if (http2 && tls_alpn_protocol(*wrapped.value()) != "h2") {
      return Error(ErrorCode::kNotConfigured,
                   "HTTP/2: TLS peer did not negotiate ALPN h2");
    }
    return std::unique_ptr<ByteChannel>(std::move(wrapped).take());
  }

  void release(const std::string& key, std::unique_ptr<ByteChannel> channel,
               const std::string& leftover) {
    if (!channel || channel->closed()) return;
    while (connections.size() >= kMaxPooledConnections) {
      connections.erase(connections.begin());
    }
    Pooled pooled;
    pooled.channel = std::move(channel);
    pooled.pending = leftover;
    connections[key] = std::move(pooled);
  }

  void store_cookie(HttpCookie cookie) {
    const std::int64_t now = now_ms();
    if (cookie.expires_at_ms != 0 && cookie.expires_at_ms <= now) return;
    for (auto it = cookies.begin(); it != cookies.end();) {
      if (it->name == cookie.name && it->domain == cookie.domain &&
          it->path == cookie.path) {
        it = cookies.erase(it);
      } else {
        ++it;
      }
    }
    cookies.push_back(std::move(cookie));
  }

  std::string cookie_header(const HttpUrl& url) const {
    const std::int64_t now = now_ms();
    std::string header;
    for (const HttpCookie& cookie : cookies) {
      if (cookie.expires_at_ms != 0 && cookie.expires_at_ms <= now) continue;
      if (cookie.secure && url.scheme != "https") continue;
      if (!domain_matches(url.host, cookie.domain)) continue;
      if (cookie.host_only && !iequals(url.host, cookie.domain)) continue;
      if (cookie.path != "/" &&
          url.target.rfind(cookie.path, 0U) != 0U) {
        continue;
      }
      if (!header.empty()) header += "; ";
      header += cookie.name;
      header += '=';
      header += cookie.value;
    }
    return header;
  }
};

HttpSession::HttpSession() : impl_(std::make_unique<Impl>()) {}
HttpSession::~HttpSession() = default;

void HttpSession::set_cookie(HttpCookie cookie) {
  impl_->store_cookie(std::move(cookie));
}

const std::vector<HttpCookie>& HttpSession::cookies() const {
  return impl_->cookies;
}

// Runs one HTTP/2 exchange over an already-connected channel (TLS with ALPN
// "h2" for https, or plain TCP for h2c prior knowledge). Returns a response
// with status/headers/body; cookies, decompression and redirects are handled
// by the caller just like the HTTP/1.1 path.
Result<HttpResponse> http2_exchange(std::unique_ptr<ByteChannel> channel,
                                    const HttpRequest& request,
                                    const HttpUrl& target,
                                    const std::string& cookies,
                                    const std::string& multipart_type,
                                    std::size_t body_size, int timeout) {
  Http2Options options;
  options.max_body_bytes = request.max_body_bytes;
  options.timeout_ms = timeout;
  auto session = Http2Session::create(std::move(channel), options);
  if (!session) return session.error();

  Http2Request h2;
  h2.method = request.method.empty() ? std::string("GET") : request.method;
  h2.scheme = target.scheme;
  h2.authority = authority_text(target);
  h2.path = target.target;
  bool has_cookie = false;
  for (const HttpHeader& header : request.headers) {
    const std::string name = lower(header.name);
    if (name == "host" || name == "connection" || name == "content-length" ||
        name == "cookie" || name == "accept-encoding" ||
        name == "transfer-encoding" || name == "proxy-connection") {
      if (name == "cookie") has_cookie = true;
      continue;
    }
    h2.headers.push_back({header.name, header.value});
  }
  if (!has_cookie && !cookies.empty()) {
    h2.headers.push_back({"cookie", cookies});
  }
  if (!multipart_type.empty()) {
    h2.headers.push_back({"content-type", multipart_type});
  }
  if (request.range_enabled) {
    std::string range = "bytes=" + std::to_string(request.range_first) + '-';
    if (request.range_has_last) range += std::to_string(request.range_last);
    h2.headers.push_back({"range", std::move(range)});
  }
  (void)body_size;
  h2.body = request.body;

  auto response = session.value().request(h2);
  if (!response) return response.error();
  HttpResponse result;
  result.status = response.value().status;
  for (auto& header : response.value().headers) {
    result.headers.push_back({std::move(header.name), std::move(header.value)});
  }
  result.body = std::move(response.value().body);
  return result;
}

Result<HttpResponse> HttpSession::request(HttpRequest request) {
  const std::string method =
      request.method.empty() ? std::string("GET") : request.method;
  const int max_redirects = std::max(0, request.max_redirects);
  // Keep explicit choices across redirects: each hop must re-run PAC against
  // its own URL instead of inheriting the previous hop's decision.
  const std::string explicit_proxy_url = request.proxy_url;
  const std::string explicit_socks5_proxy_url = request.socks5_proxy_url;
  std::string url = request.url;
  std::vector<std::string> chain;
  std::string body = request.body;
  std::string multipart_type;
  bool streaming_multipart = false;
  std::string stream_boundary;
  std::size_t stream_length = 0U;

  if (!request.form_fields.empty() || !request.form_files.empty()) {
    if (!body.empty()) {
      return invalid_error(__func__, "body and form parts cannot be combined");
    }
    for (const HttpHeader& header : request.headers) {
      if (iequals(header.name, "Content-Type")) {
        return invalid_error(
            __func__, "Content-Type is generated for multipart form parts");
      }
    }
    for (const HttpFormFile& file : request.form_files) {
      if (!file.path.empty()) streaming_multipart = true;
    }
    if (streaming_multipart && request.http2) {
      return invalid_error(__func__,
                           "streaming multipart upload is HTTP/1.1 only");
    }
    if (streaming_multipart) {
      if (!request.form_boundary.empty()) {
        auto checked = multipart_content_type(request.form_boundary);
        if (!checked) return checked.error();
        stream_boundary = request.form_boundary;
      } else {
        stream_boundary = generate_boundary();
      }
      auto length = multipart_stream_length(
          request.form_fields, request.form_files, stream_boundary);
      if (!length) return length.error();
      stream_length = length.value();
      auto content_type = multipart_content_type(stream_boundary);
      if (!content_type) return content_type.error();
      multipart_type = std::move(content_type).take();
    } else {
      std::string boundary;
      auto encoded = encode_multipart_form(
          request.form_fields, request.form_files, &boundary,
          request.form_boundary);
      if (!encoded) return encoded.error();
      body = std::move(encoded).take();
      auto content_type = multipart_content_type(boundary);
      if (!content_type) return content_type.error();
      multipart_type = std::move(content_type).take();
    }
  }

  if (request.range_enabled) {
    for (const HttpHeader& header : request.headers) {
      if (iequals(header.name, "Range")) {
        return invalid_error(__func__,
                             "range fields and a Range header cannot be combined");
      }
    }
  }

  for (int hop = 0; hop <= max_redirects; ++hop) {
    auto parsed = parse_http_url(url);
    if (!parsed) return parsed.error();
    const HttpUrl& target = parsed.value();
    const bool use_tls = target.scheme == "https";

    Endpoint endpoint;
    endpoint.host = target.host;
    if (!parse_port_text(target.port, &endpoint.port)) {
      return invalid_error(__func__, "invalid port '" + target.port + "'");
    }
    const std::uint16_t target_port = endpoint.port;
    request.proxy_url = explicit_proxy_url;
    request.socks5_proxy_url = explicit_socks5_proxy_url;
    auto selected = select_proxy(request, target);
    if (!selected) return selected.error();

    std::string request_target = target.target;
    std::string socks_target;
    std::string connect_target;
    if (!request.proxy_url.empty()) {
      auto proxy = parse_proxy_endpoint(request.proxy_url);
      if (!proxy) return proxy.error();
      endpoint = proxy.value();
      if (use_tls) {
        // CONNECT establishes a tunnel; inside it the request is origin-form
        // and TLS is end-to-end to the origin, not to the proxy.
        connect_target = authority_text(target);
      } else {
        request_target = "http://" + authority_text(target) + target.target;
      }
    } else if (!request.socks5_proxy_url.empty()) {
      auto proxy = parse_proxy_endpoint(request.socks5_proxy_url);
      if (!proxy) return proxy.error();
      endpoint = proxy.value();
      socks_target = target.host;
    }

    const int timeout = static_cast<int>(std::min<std::size_t>(
        request.timeout_millis, 60000U));
    std::string prefix;
    const std::string pool_key = HttpSession::Impl::pool_key(
        endpoint, use_tls, request, socks_target, connect_target,
        request.http2);
    auto acquired = impl_->acquire(endpoint, &prefix, timeout, use_tls, request,
                                   target.host, socks_target, target_port,
                                   connect_target, request.http2);
    if (!acquired) {
      return Error(ErrorCode::kIo,
                   __func__ + std::string(": connect to ") + endpoint.host +
                       ":" + std::to_string(endpoint.port) + " failed: " +
                       acquired.error().message);
    }
    auto channel = std::move(acquired).take();

    ReadResult result;
    if (request.http2) {
      auto h2 = http2_exchange(std::move(channel), request, target,
                               impl_->cookie_header(target), multipart_type,
                               streaming_multipart ? stream_length : body.size(),
                               timeout);
      if (!h2) return h2.error();
      result.response = std::move(h2.value());
    } else {
      std::string head;
      head += method;
      head += ' ';
      head += request_target;
      head += " HTTP/1.1\r\nHost: ";
      head += authority_text(target);
      head += "\r\nConnection: keep-alive\r\n";
      bool has_cookie = false;
      bool has_accept_encoding = false;
      for (const HttpHeader& header : request.headers) {
        const std::string name = lower(header.name);
        if (name == "host" || name == "connection" || name == "content-length" ||
            name == "cookie" || name == "accept-encoding" ||
            name == "transfer-encoding" || name == "proxy-connection") {
          if (name == "cookie") has_cookie = true;
          if (name == "accept-encoding") has_accept_encoding = true;
          continue;
        }
        head += header.name;
        head += ": ";
        head += header.value;
        head += "\r\n";
      }
      if (!has_cookie) {
        const std::string cookies = impl_->cookie_header(target);
        if (!cookies.empty()) {
          head += "Cookie: ";
          head += cookies;
          head += "\r\n";
        }
      }
      if (!has_accept_encoding) {
        head += "Accept-Encoding: gzip, deflate";
        if (foundation::format_available(
                foundation::CompressionFormat::kBrotli)) {
          head += ", br";
        }
        head += "\r\n";
      }
      if (!multipart_type.empty()) {
        head += "Content-Type: ";
        head += multipart_type;
        head += "\r\n";
      }
      if (request.range_enabled) {
        head += "Range: bytes=";
        head += std::to_string(request.range_first);
        head += '-';
        if (request.range_has_last) head += std::to_string(request.range_last);
        head += "\r\n";
      }
      head += "Content-Length: ";
      head += std::to_string(streaming_multipart ? stream_length : body.size());
      head += "\r\n\r\n";
      if (!streaming_multipart) head += body;

      auto written = channel->send(head.data(), head.size());
      if (!written) {
        return io_error(__func__, "send failed: " + written.error().message);
      }
      if (streaming_multipart) {
        auto streamed = send_multipart_stream(
            *channel, request.form_fields, request.form_files, stream_boundary);
        if (!streamed) return streamed.error();
      }
      const std::int64_t deadline = now_ms() + timeout;
      auto read = read_response(*channel, std::move(prefix), deadline,
                                request.max_body_bytes, method);
      if (!read) return read.error();
      result = std::move(read.value());
    }

    bool reused = false;
    if (result.reusable) {
      impl_->release(pool_key, std::move(channel), result.leftover);
      reused = true;
    }

    for (const HttpHeader& header : result.response.headers) {
      if (!iequals(header.name, "Set-Cookie")) continue;
      auto cookie = parse_http_cookie(header.value, target.host);
      if (cookie) impl_->store_cookie(std::move(cookie).take());
    }

    auto decoded = decompress_body(result.response, request.max_body_bytes);
    if (!decoded) return decoded.error();
    std::vector<HttpHeader> cleaned;
    for (const HttpHeader& header : result.response.headers) {
      if (iequals(header.name, "Content-Encoding") ||
          iequals(header.name, "Content-Length")) {
        continue;
      }
      cleaned.push_back(header);
    }
    result.response.headers = std::move(cleaned);
    result.response.body = std::move(decoded).take();
    result.response.final_url = url;
    result.response.redirect_chain = chain;

    const bool redirect = result.response.status == 301 ||
                          result.response.status == 302 ||
                          result.response.status == 303 ||
                          result.response.status == 307 ||
                          result.response.status == 308;
    const HttpHeader* location =
        find_header(result.response.headers, "Location");
    if (!request.follow_redirects || !redirect || location == nullptr ||
        location->value.empty()) {
      return result.response;
    }
    if (hop == max_redirects) {
      return format_error(__func__, "too many redirects");
    }
    chain.push_back(url);
    url = resolve_url(target, location->value);
    if (result.response.status == 303 ||
        ((result.response.status == 301 || result.response.status == 302) &&
         method == "POST")) {
      request.method = "GET";
      body.clear();
      request.form_fields.clear();
      request.form_files.clear();
      request.form_boundary.clear();
      multipart_type.clear();
      streaming_multipart = false;
      stream_boundary.clear();
      stream_length = 0U;
    }
    (void)reused;
  }
  return format_error(__func__, "redirect loop");
}

Result<HttpResponse> http_request(const HttpRequest& request) {
  HttpSession session;
  return session.request(request);
}

// ---- Incremental response streaming ---------------------------------------

struct HttpResponseStream::Impl {
  std::unique_ptr<ByteChannel> channel;
  HttpResponse response;
  BodyPlan plan;
  std::string pending;  // raw bytes not yet decoded/consumed
  std::string ready;    // decoded bytes waiting for the caller
  std::size_t delivered = 0;   // decoded bytes handed to the caller
  std::size_t consumed = 0;    // decoded bytes taken out of pending
  std::int64_t deadline_ms = 0;
  std::size_t max_body_bytes = 0;
  bool complete = false;
  bool failed = false;

  // Content-Encoding decoding. `decoder` is created lazily on the first raw
  // body bytes so the "deflate" flavor can be picked from the zlib wrapper's
  // first two bytes (RFC 9110 section 8.4.1.2: usually zlib-wrapped, sometimes
  // raw). The sniff buffer holds those first bytes because chunked framing
  // interleaves them with size lines in `pending`.
  std::optional<foundation::CompressionFormat> encoding;
  bool deflate_auto = false;
  std::unique_ptr<foundation::DecompressStream> decoder;
  bool decoder_finished = false;
  // Raw body has been fully consumed; only decoder finish output remains.
  bool raw_done = false;
  std::string sniff_prefix;

  // Chunked decoder state. `decode_chunked` is fine for whole bodies but
  // cannot report a consumed prefix on a partial chunk, so streaming needs an
  // incremental state machine.
  enum class ChunkState { kSize, kData, kDataEnd, kTrailer, kDone };
  ChunkState chunk_state = ChunkState::kSize;
  std::size_t chunk_remaining = 0;

  // Creates the decoder once the deflate flavor is decidable.
  Result<void> create_decoder() {
    foundation::CompressionFormat format = *encoding;
    if (deflate_auto) {
      deflate_auto = false;
      if (sniff_prefix.size() >= 2U) {
        // Sniff the zlib wrapper: CMF low nibble must be 8 and (CMF<<8|FLG)
        // must be divisible by 31 (RFC 1950 section 2.2).
        const auto b0 = static_cast<unsigned char>(sniff_prefix[0]);
        const auto b1 = static_cast<unsigned char>(sniff_prefix[1]);
        format = ((b0 & 0x0FU) == 8U && ((b0 << 8U) | b1) % 31U == 0U)
                     ? foundation::CompressionFormat::kZlib
                     : foundation::CompressionFormat::kDeflate;
      } else {
        // Shorter than two bytes cannot be a valid stream; create the default
        // flavor so finish() reports the truncation cleanly.
        format = foundation::CompressionFormat::kZlib;
      }
    }
    auto created = foundation::DecompressStream::create(
        format, max_body_bytes > 0U ? max_body_bytes : 256U * 1024U * 1024U);
    if (!created) {
      failed = true;
      return created.error();
    }
    decoder = std::move(created).take();
    return {};
  }

  // Moves raw body bytes through the decoder (or straight to `ready` when the
  // body is not compressed). Buffers the first two bytes until the deflate
  // flavor can be sniffed.
  Result<void> emit_raw(std::string_view bytes) {
    if (!encoding) {
      ready.append(bytes);
      return {};
    }
    if (!decoder) {
      if (sniff_prefix.size() < 2U && !raw_done) {
        const std::size_t take =
            std::min<std::size_t>(2U - sniff_prefix.size(), bytes.size());
        sniff_prefix.append(bytes.substr(0U, take));
        bytes.remove_prefix(take);
        if (sniff_prefix.size() < 2U) return {};
      }
      auto created = create_decoder();
      if (!created) return created.error();
      auto out = decoder->push(sniff_prefix);
      if (!out) {
        failed = true;
        return out.error();
      }
      ready += out.value();
      sniff_prefix.clear();
    }
    if (bytes.empty()) return {};
    auto out = decoder->push(bytes);
    if (!out) {
      failed = true;
      return out.error();
    }
    ready += out.value();
    return {};
  }

  // Consumes whole chunks from `pending` into `ready`. Sets `terminal` when the
  // zero-size terminator has been fully consumed. A partial chunk is left in
  // `pending` untouched so the next receive can continue decoding it.
  Result<void> pump_chunked(bool& terminal) {
    terminal = false;
    while (!pending.empty()) {
      if (chunk_state == ChunkState::kDone) {
        terminal = true;
        return {};
      }
      if (chunk_state == ChunkState::kSize) {
        const std::size_t eol = pending.find("\r\n");
        if (eol == std::string::npos) return {};  // need more bytes
        std::string_view size_text(pending.data(), eol);
        const std::size_t semicolon = size_text.find(';');
        if (semicolon != std::string_view::npos) {
          size_text = size_text.substr(0U, semicolon);
        }
        size_text = trim_view(size_text);
        if (size_text.empty()) {
          return format_error(__func__, "empty chunk size");
        }
        const std::string digits(size_text);
        char* end = nullptr;
        const unsigned long long size = std::strtoull(digits.c_str(), &end, 16);
        if (end == digits.c_str() || *end != '\0') {
          return format_error(__func__, "bad chunk size '" + digits + "'");
        }
        pending.erase(0U, eol + 2U);
        if (size == 0ULL) {
          chunk_state = ChunkState::kTrailer;
        } else {
          chunk_remaining = static_cast<std::size_t>(size);
          chunk_state = ChunkState::kData;
        }
        continue;
      }
      if (chunk_state == ChunkState::kData) {
        const std::size_t take = std::min(chunk_remaining, pending.size());
        if (take == 0U) return {};
        auto emitted = emit_raw(std::string_view(pending.data(), take));
        if (!emitted) return emitted.error();
        pending.erase(0U, take);
        chunk_remaining -= take;
        if (chunk_remaining == 0U) chunk_state = ChunkState::kDataEnd;
        continue;
      }
      if (chunk_state == ChunkState::kDataEnd) {
        if (pending.size() < 2U) return {};
        if (pending.compare(0U, 2U, "\r\n") != 0) {
          return format_error(__func__, "chunk is not followed by CRLF");
        }
        pending.erase(0U, 2U);
        chunk_state = ChunkState::kSize;
        continue;
      }
      // kTrailer: consume optional trailer headers through the blank line.
      if (pending.size() >= 2U && pending.compare(0U, 2U, "\r\n") == 0) {
        pending.erase(0U, 2U);
      } else {
        const std::size_t eol = pending.find("\r\n\r\n");
        if (eol == std::string::npos) return {};
        pending.erase(0U, eol + 4U);
      }
      chunk_state = ChunkState::kDone;
      terminal = true;
      return {};
    }
    return {};
  }

  bool finished() const noexcept {
    if (plan.kind == BodyKind::kNone) return true;
    if (plan.kind == BodyKind::kLength) return consumed >= plan.length;
    // Chunked and until-close are only known to end at the terminator/close.
    return complete;
  }

  // Fills `ready` with more decoded body bytes. Returns 0 bytes via an empty
  // `ready` when the body is complete; errors are returned explicitly.
  Result<void> fill() {
    if (failed) {
      return format_error(__func__, "stream is in a failed state");
    }
    while (ready.empty() && !complete) {
      if (plan.kind == BodyKind::kNone) {
        complete = true;
        break;
      }
      if (!raw_done) {
        if (plan.kind == BodyKind::kLength) {
          const std::size_t need = plan.length - consumed;
          const std::size_t take = std::min(need, pending.size());
          if (take > 0U) {
            auto emitted = emit_raw(std::string_view(pending.data(), take));
            if (!emitted) return emitted.error();
            pending.erase(0U, take);
            consumed += take;
            continue;
          }
          if (consumed >= plan.length) {
            raw_done = true;
            continue;
          }
        } else if (plan.kind == BodyKind::kChunked) {
          if (!pending.empty()) {
            bool terminal = false;
            auto pumped = pump_chunked(terminal);
            if (!pumped) {
              failed = true;
              return pumped.error();
            }
            if (terminal) raw_done = true;
            if (raw_done || !ready.empty()) continue;
          }
        } else {  // kUntilClose
          if (!pending.empty()) {
            auto emitted = emit_raw(pending);
            if (!emitted) return emitted.error();
            pending.clear();
            continue;
          }
        }
      } else {
        if (encoding && !decoder) {
          // The raw body ended before the flavor decision; force-create the
          // decoder so finish() reports the malformed stream properly.
          auto created = create_decoder();
          if (!created) return created.error();
        }
        if (decoder && !decoder_finished) {
          auto rest = decoder->finish();
          decoder_finished = true;
          if (!rest) {
            failed = true;
            return rest.error();
          }
          ready += rest.value();
          continue;
        }
        complete = true;
        break;
      }

      const std::int64_t remaining = deadline_ms - now_ms();
      if (remaining <= 0) {
        failed = true;
        return io_error(__func__, "stream receive timed out");
      }
      std::array<char, kChunkRead> buffer{};
      const IoResult result = channel->receive(
          buffer.data(), buffer.size(),
          static_cast<int>(std::min<std::int64_t>(remaining, 60000)));
      if (result.status == IoStatus::kTimeout) {
        failed = true;
        return io_error(__func__, "stream receive timed out");
      }
      if (result.status == IoStatus::kClosed || result.bytes == 0) {
        if (plan.kind == BodyKind::kUntilClose) {
          raw_done = true;
          continue;
        }
        failed = true;
        return format_error(__func__, "connection closed before body completed");
      }
      pending.append(buffer.data(), result.bytes);
      // Bound total decoded + buffered bytes by the caller's cap. Chunked
      // framing adds a little overhead, hence a small slack on top of the cap.
      if (delivered + ready.size() + pending.size() >
          max_body_bytes + kHeadSlack) {
        failed = true;
        return format_error(__func__, "stream response exceeds " +
                                         std::to_string(max_body_bytes) +
                                         " bytes");
      }
    }
    return {};
  }
};

HttpResponseStream::HttpResponseStream() = default;
HttpResponseStream::~HttpResponseStream() = default;
HttpResponseStream::HttpResponseStream(HttpResponseStream&&) noexcept = default;
HttpResponseStream& HttpResponseStream::operator=(HttpResponseStream&&) noexcept = default;

const HttpResponse& HttpResponseStream::response() const {
  return impl_->response;
}

bool HttpResponseStream::open() const noexcept { return impl_ != nullptr; }

Result<std::size_t> HttpResponseStream::read(char* dst, std::size_t max) {
  if (!impl_) return invalid_error(__func__, "stream is not open");
  if (max == 0U) return std::size_t{0};
  if (impl_->ready.empty()) {
    auto filled = impl_->fill();
    if (!filled) return filled.error();
  }
  const std::size_t take = std::min(max, impl_->ready.size());
  if (take > 0U) {
    std::memcpy(dst, impl_->ready.data(), take);
    impl_->ready.erase(0U, take);
    impl_->delivered += take;
  }
  return take;
}

Result<HttpResponseStream> HttpSession::open_stream(HttpRequest request) {
  return open_stream_impl(std::move(request), 0, {});
}

Result<HttpResponseStream> HttpSession::open_stream_impl(
    HttpRequest request, int hop, std::vector<std::string> redirect_chain) {
  if (request.http2) {
    return Error(ErrorCode::kUnsupported,
                 "HTTP/2 streaming reads are not supported; use request()");
  }
  const std::string method =
      request.method.empty() ? std::string("GET") : request.method;
  const std::string url = request.url;
  const int max_redirects = std::max(0, request.max_redirects);
  if (hop > max_redirects) {
    return format_error(__func__, "too many redirects");
  }

  // Each hop owns its own connection; once a 3xx head is parsed we close it
  // and replay on the Location channel before producing a live stream.
  const bool follow_redirects = request.follow_redirects;
  request.follow_redirects = false;
  if (!request.form_fields.empty() || !request.form_files.empty()) {
    return invalid_error(__func__, "open_stream cannot send form parts");
  }

  auto parsed = parse_http_url(url);
  if (!parsed) return parsed.error();
  const HttpUrl& target = parsed.value();
  const bool use_tls = target.scheme == "https";
  Endpoint endpoint;
  endpoint.host = target.host;
  if (!parse_port_text(target.port, &endpoint.port)) {
    return invalid_error(__func__, "invalid port '" + target.port + "'");
  }
  const std::uint16_t target_port = endpoint.port;
  auto selected = select_proxy(request, target);
  if (!selected) return selected.error();

  std::string request_target = target.target;
  std::string socks_target;
  std::string connect_target;
  if (!request.proxy_url.empty()) {
    auto proxy = parse_proxy_endpoint(request.proxy_url);
    if (!proxy) return proxy.error();
    endpoint = proxy.value();
    if (use_tls) {
      connect_target = authority_text(target);
    } else {
      request_target = "http://" + authority_text(target) + target.target;
    }
  } else if (!request.socks5_proxy_url.empty()) {
    auto proxy = parse_proxy_endpoint(request.socks5_proxy_url);
    if (!proxy) return proxy.error();
    endpoint = proxy.value();
    socks_target = target.host;
  }

  const int timeout = static_cast<int>(std::min<std::size_t>(
      request.timeout_millis, 60000U));
  std::string prefix;
  const std::string key = HttpSession::Impl::pool_key(
      endpoint, use_tls, request, socks_target, connect_target);
  auto acquired = impl_->acquire(endpoint, &prefix, timeout, use_tls, request,
                                 target.host, socks_target, target_port,
                                 connect_target);
  if (!acquired) {
    return Error(ErrorCode::kIo, __func__ + std::string(": connect to ") +
                                     endpoint.host + ":" +
                                     std::to_string(endpoint.port) +
                                     " failed: " + acquired.error().message);
  }
  auto channel = std::move(acquired).take();

  std::string head;
  head += method;
  head += ' ';
  head += request_target;
  head += " HTTP/1.1\r\nHost: ";
  head += authority_text(target);
  head += "\r\nConnection: close\r\n";  // stream owns the connection
  bool has_accept_encoding = false;
  for (const HttpHeader& header : request.headers) {
    const std::string name = lower(header.name);
    if (name == "host" || name == "connection" || name == "cookie" ||
        name == "accept-encoding" || name == "content-length" ||
        name == "transfer-encoding" || name == "proxy-connection") {
      if (name == "accept-encoding") has_accept_encoding = true;
      continue;
    }
    head += header.name;
    head += ": ";
    head += header.value;
    head += "\r\n";
  }
  if (!has_accept_encoding) {
    // Streams decode Content-Encoding transparently now, so compressed
    // bodies are as safe here as they are in request().
    head += "Accept-Encoding: gzip, deflate";
    if (foundation::format_available(foundation::CompressionFormat::kBrotli)) {
      head += ", br";
    }
    head += "\r\n";
  }
  const std::string cookies = impl_->cookie_header(target);
  if (!cookies.empty()) {
    head += "Cookie: ";
    head += cookies;
    head += "\r\n";
  }
  if (request.range_enabled) {
    head += "Range: bytes=";
    head += std::to_string(request.range_first);
    head += '-';
    if (request.range_has_last) head += std::to_string(request.range_last);
    head += "\r\n";
  }
  head += "Content-Length: ";
  head += std::to_string(request.body.size());
  head += "\r\n\r\n";
  head += request.body;

  auto written = channel->send(head.data(), head.size());
  if (!written) {
    return io_error(__func__, "send failed: " + written.error().message);
  }

  const std::int64_t deadline = now_ms() + timeout;
  std::string raw = std::move(prefix);
  ParsedHead parsed_head;
  for (;;) {
    auto parsed_result = parse_head(raw);
    if (parsed_result) {
      parsed_head = parsed_result.value();
      break;
    }
    if (!parsed_result.error().is(ErrorCode::kFormat)) {
      return parsed_result.error();
    }
    const std::int64_t remaining = deadline - now_ms();
    if (remaining <= 0) return io_error(__func__, "receive head timed out");
    std::array<char, kChunkRead> buffer{};
    const IoResult result = channel->receive(
        buffer.data(), buffer.size(),
        static_cast<int>(std::min<std::int64_t>(remaining, 60000)));
    if (result.status == IoStatus::kTimeout || result.bytes == 0) {
      return io_error(__func__, "receive head timed out or closed");
    }
    raw.append(buffer.data(), result.bytes);
    if (raw.size() > kHeadSlack) {
      return format_error(__func__, "response head is too large");
    }
  }

  // Content-Encoding is decoded transparently; unsupported encodings fail at
  // open time so a caller cannot get mangled bytes.
  std::optional<foundation::CompressionFormat> stream_encoding;
  const HttpHeader* encoding = find_header(parsed_head.headers, "Content-Encoding");
  if (encoding != nullptr) {
    const std::string value = lower(encoding->value);
    if (!value.empty() && value != "identity") {
      if (value.find("gzip") != std::string::npos) {
        stream_encoding = foundation::CompressionFormat::kGzip;
      } else if (value.find("deflate") != std::string::npos) {
        // Flavor (zlib-wrapped vs raw) is sniffed from the first bytes.
        stream_encoding = foundation::CompressionFormat::kZlib;
      } else if (value.find("br") != std::string::npos) {
        stream_encoding = foundation::CompressionFormat::kBrotli;
      } else {
        return invalid_error(
            __func__, "open_stream does not support Content-Encoding '" +
                          encoding->value + "'");
      }
    }
  }
  for (const HttpHeader& header : parsed_head.headers) {
    if (!iequals(header.name, "Set-Cookie")) continue;
    auto cookie = parse_http_cookie(header.value, target.host);
    if (cookie) impl_->store_cookie(std::move(cookie).take());
  }

  const bool redirect = parsed_head.status == 301 ||
                        parsed_head.status == 302 ||
                        parsed_head.status == 303 ||
                        parsed_head.status == 307 ||
                        parsed_head.status == 308;
  const HttpHeader* location =
      find_header(parsed_head.headers, "Location");
  if (follow_redirects && redirect && location != nullptr &&
      !location->value.empty()) {
    if (hop >= max_redirects) {
      return format_error(__func__, "too many redirects");
    }
    HttpRequest next = request;
    next.url = resolve_url(target, location->value);
    next.follow_redirects = follow_redirects;
    if (parsed_head.status == 303 ||
        ((parsed_head.status == 301 || parsed_head.status == 302) &&
         method == "POST")) {
      next.method = "GET";
      next.body.clear();
      next.form_fields.clear();
      next.form_files.clear();
      next.range_enabled = false;
    }
    redirect_chain.push_back(url);
    return open_stream_impl(std::move(next), hop + 1,
                            std::move(redirect_chain));
  }

  auto stream = std::make_unique<HttpResponseStream::Impl>();
  stream->channel = std::move(channel);
  stream->response.status = parsed_head.status;
  stream->response.reason = parsed_head.reason;
  stream->response.headers = parsed_head.headers;
  stream->response.final_url = url;
  stream->response.redirect_chain = redirect_chain;
  stream->plan = plan_body(parsed_head, method);
  stream->pending = raw.substr(parsed_head.body_offset);
  stream->deadline_ms = deadline;
  stream->max_body_bytes = request.max_body_bytes;
  if (stream_encoding) {
    stream->encoding = stream_encoding;
    stream->deflate_auto =
        *stream_encoding == foundation::CompressionFormat::kZlib;
  }

  HttpResponseStream result;
  result.impl_ = std::move(stream);
  return result;
}

Result<WebSocketConnection> HttpSession::open_websocket(
    HttpRequest request, std::string_view key) {
  return open_websocket_impl(std::move(request), key, 0);
}

Result<WebSocketConnection> HttpSession::open_websocket_impl(
    HttpRequest request, std::string_view key, int hop) {
  const int max_redirects = std::max(0, request.max_redirects);
  if (hop > max_redirects) {
    return format_error(__func__, "too many redirects");
  }
  if (request.http2) {
    return Error(ErrorCode::kUnsupported,
                 "WebSocket upgrades are not supported on HTTP/2");
  }
  if (!request.form_fields.empty() || !request.form_files.empty()) {
    return invalid_error(__func__, "open_websocket cannot send form parts");
  }

  // WebSocket URLs map onto the plain/TLS transport selection.
  std::string url = request.url;
  if (url.rfind("ws://", 0U) == 0U) {
    url = "http://" + url.substr(5U);
  } else if (url.rfind("wss://", 0U) == 0U) {
    url = "https://" + url.substr(6U);
  }
  const bool follow_redirects = request.follow_redirects;
  request.follow_redirects = false;  // recursion handles each hop

  auto parsed = parse_http_url(url);
  if (!parsed) return parsed.error();
  const HttpUrl& target = parsed.value();
  const bool use_tls = target.scheme == "https";
  Endpoint endpoint;
  endpoint.host = target.host;
  if (!parse_port_text(target.port, &endpoint.port)) {
    return invalid_error(__func__, "invalid port '" + target.port + "'");
  }
  const std::uint16_t target_port = endpoint.port;
  auto selected = select_proxy(request, target);
  if (!selected) return selected.error();

  std::string request_target = target.target;
  std::string socks_target;
  std::string connect_target;
  if (!request.proxy_url.empty()) {
    auto proxy = parse_proxy_endpoint(request.proxy_url);
    if (!proxy) return proxy.error();
    endpoint = proxy.value();
    if (use_tls) {
      connect_target = authority_text(target);
    } else {
      request_target = "http://" + authority_text(target) + target.target;
    }
  } else if (!request.socks5_proxy_url.empty()) {
    auto proxy = parse_proxy_endpoint(request.socks5_proxy_url);
    if (!proxy) return proxy.error();
    endpoint = proxy.value();
    socks_target = target.host;
  }

  // Sec-WebSocket-Key: caller-pinned or a fresh random nonce (RFC 6455
  // section 4.1 wants 16 bytes of entropy, base64-encoded).
  std::string nonce(key);
  if (nonce.empty()) {
    auto bytes = foundation::secure_random_bytes(16U);
    if (!bytes.ok() || bytes.value().size() != 16U) {
      return Error(ErrorCode::kExternal,
                   "WebSocket: secure random source unavailable");
    }
    nonce = foundation::base64_encode(bytes.value().data(),
                                      bytes.value().size());
  }

  // Forward caller headers except the managed handshake ones.
  std::vector<std::string> extra;
  for (const HttpHeader& header : request.headers) {
    const std::string name = lower(header.name);
    if (name == "host" || name == "connection" || name == "upgrade" ||
        name == "sec-websocket-key" || name == "sec-websocket-version" ||
        name == "sec-websocket-accept" || name == "cookie" ||
        name == "content-length" || name == "transfer-encoding" ||
        name == "proxy-connection" || name == "accept-encoding") {
      continue;
    }
    extra.push_back(header.name + ": " + header.value);
  }
  const std::string cookies = impl_->cookie_header(target);
  if (!cookies.empty()) {
    extra.push_back("Cookie: " + cookies);
  }
  const std::string extension_offer = request.websocket_permessage_deflate
      ? websocket_permessage_deflate_offer(
            request.websocket_deflate_window_bits,
            request.websocket_deflate_no_context_takeover)
      : std::string{};
  if (!extension_offer.empty()) {
    extra.push_back("Sec-WebSocket-Extensions: " + extension_offer);
  }

  const int timeout =
      static_cast<int>(std::min<std::size_t>(request.timeout_millis, 60000U));
  std::string prefix;
  auto acquired = impl_->acquire(endpoint, &prefix, timeout, use_tls, request,
                                 target.host, socks_target, target_port,
                                 connect_target);
  if (!acquired) {
    return Error(ErrorCode::kIo,
                 __func__ + std::string(": connect to ") + endpoint.host +
                     ":" + std::to_string(endpoint.port) +
                     " failed: " + acquired.error().message);
  }
  auto channel = std::move(acquired).take();
  // Leftover bytes from a pooled keep-alive connection would corrupt the
  // handshake framing; fail instead of silently misparsing.
  if (!prefix.empty()) {
    return invalid_error(__func__,
                         "pooled connection has unexpected leftover data");
  }

  // `request_target` is origin-form for direct/CONNECT/SOCKS5 and absolute-form
  // for plain HTTP proxy upgrades (RFC 7230 section 5.3.2).
  const std::string handshake = websocket_client_request(
      authority_text(target), request_target, nonce, extra);
  auto sent = channel->send(handshake.data(), handshake.size());
  if (!sent) {
    return io_error(__func__, "send failed: " + sent.error().message);
  }

  const std::int64_t deadline = now_ms() + timeout;
  std::string raw;
  ParsedHead parsed_head;
  for (;;) {
    auto parsed_result = parse_head(raw);
    if (parsed_result) {
      parsed_head = parsed_result.value();
      break;
    }
    if (!parsed_result.error().is(ErrorCode::kFormat)) {
      return parsed_result.error();
    }
    const std::int64_t remaining = deadline - now_ms();
    if (remaining <= 0) return io_error(__func__, "handshake timed out");
    std::array<char, kChunkRead> buffer{};
    const IoResult result = channel->receive(
        buffer.data(), buffer.size(),
        static_cast<int>(std::min<std::int64_t>(remaining, 60000)));
    if (result.status == IoStatus::kTimeout || result.bytes == 0) {
      return io_error(__func__, "handshake timed out or closed");
    }
    raw.append(buffer.data(), result.bytes);
    if (raw.size() > kHeadSlack) {
      return format_error(__func__, "response head is too large");
    }
  }

  for (const HttpHeader& header : parsed_head.headers) {
    if (!iequals(header.name, "Set-Cookie")) continue;
    auto cookie = parse_http_cookie(header.value, target.host);
    if (cookie) impl_->store_cookie(std::move(cookie).take());
  }

  const bool redirect = parsed_head.status == 301 ||
                        parsed_head.status == 302 ||
                        parsed_head.status == 303 ||
                        parsed_head.status == 307 ||
                        parsed_head.status == 308;
  const HttpHeader* location =
      find_header(parsed_head.headers, "Location");
  if (follow_redirects && redirect && location != nullptr &&
      !location->value.empty()) {
    // The upgrade failed before it started; the connection is dropped and
    // the handshake replayed on the Location channel.
    HttpRequest next = request;
    next.url = resolve_url(target, location->value);
    next.follow_redirects = follow_redirects;
    next.method = "GET";
    next.body.clear();
    return open_websocket_impl(std::move(next), nonce, hop + 1);
  }

  std::vector<std::pair<std::string, std::string>> response_headers;
  for (const HttpHeader& header : parsed_head.headers) {
    response_headers.emplace_back(header.name, header.value);
  }
  auto validated = websocket_client_validate_response(
      parsed_head.status, response_headers, nonce);
  if (!validated) {
    return Error(ErrorCode::kIo,
                 "WebSocket handshake failed with status " +
                     std::to_string(parsed_head.status) + ": " +
                     validated.error().message);
  }

  std::vector<std::pair<std::string, std::string>> extension_headers;
  if (request.websocket_permessage_deflate) {
    for (const HttpHeader& header : parsed_head.headers) {
      if (iequals(header.name, "Sec-WebSocket-Extensions")) {
        extension_headers.emplace_back(header.name, header.value);
      }
    }
  }
  auto deflate = websocket_accept_permessage_deflate(
      extension_headers, request.websocket_deflate_window_bits,
      request.websocket_deflate_no_context_takeover);
  if (!deflate) return deflate.error();

  return WebSocketConnection::adopt(std::move(channel), true,
                                    8U * 1024U * 1024U,
                                    std::move(deflate).take());
}

}  // namespace apparch::platform
