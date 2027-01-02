#include "platform/http_transfer.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdint>
#include <fstream>
#include <limits>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include "foundation/text/checksum.hpp"
#include "foundation/text/string.hpp"

namespace apparch::platform {

using foundation::Error;
using foundation::ErrorCode;
using foundation::Result;

namespace {

bool iequals(std::string_view left, std::string_view right) {
  return left.size() == right.size() &&
         foundation::to_lower(left) == foundation::to_lower(right);
}

const HttpHeader* find_header(const std::vector<HttpHeader>& headers,
                              std::string_view name) {
  for (const HttpHeader& header : headers) {
    if (iequals(header.name, name)) return &header;
  }
  return nullptr;
}

void default_sleep(int millis) {
  if (millis <= 0) return;
  std::this_thread::sleep_for(std::chrono::milliseconds(millis));
}

// Bounded counter shared by all range workers. Gating is per host: the
// download URL is parsed once, and each worker asks for a token for that host.
class HostGate final {
 public:
  explicit HostGate(std::size_t limit) : limit_(std::max<std::size_t>(1U, limit)) {}

  bool acquire() {
    std::unique_lock<std::mutex> lock(mutex_);
    cv_.wait(lock, [&] { return active_ < limit_; });
    ++active_;
    ++total_concurrent_;
    return true;
  }

  void release() {
    std::unique_lock<std::mutex> lock(mutex_);
    if (active_ > 0U) --active_;
    if (total_concurrent_ > 0U) --total_concurrent_;
    lock.unlock();
    cv_.notify_one();
  }

 private:
  std::mutex mutex_;
  std::condition_variable cv_;
  std::size_t limit_ = 1U;
  std::size_t active_ = 0U;
  std::size_t total_concurrent_ = 0U;
};

std::atomic<std::size_t>& concurrent_counter() {
  static std::atomic<std::size_t> counter{0U};
  return counter;
}

// Parses Content-Range "bytes start-end/total". Returns false on mismatch.
bool parse_content_range(std::string_view value, std::uint64_t* first,
                         std::uint64_t* last, std::uint64_t* total) {
  constexpr std::string_view prefix = "bytes ";
  if (value.size() <= prefix.size() ||
      !iequals(value.substr(0U, prefix.size()), prefix)) {
    return false;
  }
  value.remove_prefix(prefix.size());
  const std::size_t slash = value.find('/');
  const std::size_t dash = value.find('-');
  if (dash == std::string_view::npos || slash == std::string_view::npos ||
      dash >= slash) {
    return false;
  }
  auto parse_number = [](std::string_view text, std::uint64_t* out) {
    if (text.empty()) return false;
    std::uint64_t result = 0U;
    for (const char ch : text) {
      if (ch < '0' || ch > '9') return false;
      result = result * 10U + static_cast<std::uint64_t>(ch - '0');
    }
    *out = result;
    return true;
  };
  return parse_number(value.substr(0U, dash), first) &&
         parse_number(value.substr(dash + 1U, slash - dash - 1U), last) &&
         parse_number(value.substr(slash + 1U), total);
}

bool increment_http_concurrent() {
  concurrent_counter().fetch_add(1U);
  return true;
}

void decrement_http_concurrent() { concurrent_counter().fetch_sub(1U); }

}  // namespace

HttpValidators http_validators(const HttpResponse& response) {
  HttpValidators result;
  if (const HttpHeader* etag = find_header(response.headers, "ETag")) {
    result.etag = etag->value;
  }
  if (const HttpHeader* modified =
          find_header(response.headers, "Last-Modified")) {
    result.last_modified = modified->value;
  }
  return result;
}

void http_apply_validators(HttpRequest* request,
                           const HttpValidators& validators) {
  if (request == nullptr || validators.empty()) return;
  if (find_header(request->headers, "If-None-Match") == nullptr &&
      !validators.etag.empty()) {
    request->headers.push_back({"If-None-Match", validators.etag});
  }
  if (find_header(request->headers, "If-Modified-Since") == nullptr &&
      !validators.last_modified.empty()) {
    request->headers.push_back({"If-Modified-Since", validators.last_modified});
  }
}

std::string_view etag_trim(std::string_view text) {
  while (!text.empty() &&
         (text.front() == ' ' || text.front() == '\t')) {
    text.remove_prefix(1U);
  }
  while (!text.empty() &&
         (text.back() == ' ' || text.back() == '\t')) {
    text.remove_suffix(1U);
  }
  return text;
}

bool parse_one_etag(std::string_view text, HttpETag& out) {
  text = etag_trim(text);
  out = {};
  if (text.size() >= 2U && text.substr(0U, 2U) == "W/") {
    out.weak = true;
    text.remove_prefix(2U);
  }
  if (text.size() < 2U || text.front() != '"' || text.back() != '"') {
    return false;
  }
  const std::string_view inner = text.substr(1U, text.size() - 2U);
  for (std::size_t i = 0U; i < inner.size(); ++i) {
    const unsigned char c = static_cast<unsigned char>(inner[i]);
    if (c == '"' || (c < 0x20U && c != '\t') || c >= 0x7FU) return false;
    if (inner[i] == '\\') {
      if (i + 1U >= inner.size()) return false;
      ++i;  // escaped character is part of the opaque tag
    }
  }
  out.opaque_tag.assign(inner);
  return true;
}

// Splits an If-Match / If-None-Match list on commas that are outside quoted
// strings, so opaque tags containing commas stay intact.
std::vector<std::string_view> split_etag_list(std::string_view header) {
  std::vector<std::string_view> items;
  std::size_t start = 0U;
  bool in_quotes = false;
  for (std::size_t i = 0U; i < header.size(); ++i) {
    const char c = header[i];
    if (in_quotes) {
      if (c == '\\' && i + 1U < header.size()) {
        ++i;
      } else if (c == '"') {
        in_quotes = false;
      }
    } else if (c == '"') {
      in_quotes = true;
    } else if (c == ',') {
      items.push_back(etag_trim(header.substr(start, i - start)));
      start = i + 1U;
    }
  }
  items.push_back(etag_trim(header.substr(start)));
  return items;
}

bool etag_list_matches(std::string_view header, std::string_view etag,
                       bool strong) {
  HttpETag target;
  if (!parse_one_etag(etag, target)) return false;
  if (strong && target.weak) return false;
  for (std::string_view item : split_etag_list(header)) {
    if (item.empty()) continue;
    if (item == "*") return true;
    HttpETag candidate;
    if (!parse_one_etag(item, candidate)) continue;
    if (strong && candidate.weak) continue;
    if (candidate.opaque_tag == target.opaque_tag) return true;
  }
  return false;
}

bool http_parse_etag(std::string_view value, HttpETag& out) {
  return parse_one_etag(value, out);
}

bool http_etag_strong_compare(std::string_view left, std::string_view right) {
  HttpETag a;
  HttpETag b;
  if (!parse_one_etag(left, a) || !parse_one_etag(right, b)) return false;
  return !a.weak && !b.weak && a.opaque_tag == b.opaque_tag;
}

bool http_etag_weak_compare(std::string_view left, std::string_view right) {
  HttpETag a;
  HttpETag b;
  if (!parse_one_etag(left, a) || !parse_one_etag(right, b)) return false;
  return a.opaque_tag == b.opaque_tag;
}

bool http_if_match_matches(std::string_view header, std::string_view etag) {
  return etag_list_matches(header, etag, true);
}

bool http_if_none_match_matches(std::string_view header,
                                std::string_view etag) {
  return etag_list_matches(header, etag, false);
}

std::string http_if_range_validator(const HttpValidators& validators) {
  if (!validators.etag.empty()) {
    HttpETag parsed;
    if (parse_one_etag(validators.etag, parsed) && !parsed.weak) {
      return validators.etag;
    }
  }
  return validators.last_modified;
}

bool http_should_retry(const HttpRetryPolicy& policy, int status) {
  if (status <= 0) return true;
  if (std::find(policy.retry_statuses.begin(), policy.retry_statuses.end(),
                status) != policy.retry_statuses.end()) {
    return true;
  }
  return status >= 500 && status <= 599;
}

int http_retry_delay_ms(const HttpRetryPolicy& policy, int attempt) {
  if (attempt <= 0 || policy.base_delay_ms <= 0) return 0;
  const double factor =
      std::pow(std::max(1.0, policy.multiplier),
               static_cast<double>(attempt - 1));
  const double raw = static_cast<double>(policy.base_delay_ms) * factor;
  const double capped = std::min(raw, static_cast<double>(policy.max_delay_ms));
  return static_cast<int>(capped);
}

Result<HttpResponse> http_request_with_retry(HttpSession& session,
                                             HttpRequest request,
                                             const HttpRetryPolicy& policy) {
  const int attempts = std::max(1, policy.max_attempts);
  for (int attempt = 1; attempt <= attempts; ++attempt) {
    auto response = session.request(request);
    if (response) {
      if (!http_should_retry(policy, response.value().status) ||
          attempt == attempts) {
        return response;
      }
    } else if (attempt == attempts) {
      return response;
    }
    const int delay = http_retry_delay_ms(policy, attempt);
    if (policy.sleep) {
      policy.sleep(delay);
    } else {
      default_sleep(delay);
    }
  }
  return Error(ErrorCode::kIo, "http_request_with_retry: exhausted attempts");
}

Result<HttpConditionalResult> http_conditional_get(
    HttpSession& session, HttpRequest request, const HttpValidators& validators,
    std::string_view cached_body, const HttpRetryPolicy& retry) {
  HttpRequest conditional = request;
  http_apply_validators(&conditional, validators);
  auto response = http_request_with_retry(session, conditional, retry);
  if (!response) return response.error();

  HttpConditionalResult result;
  result.response = response.value();
  if (response.value().status == 304) {
    result.not_modified = true;
    result.body.assign(cached_body);
    result.validators = validators;
    return result;
  }
  if (response.value().status >= 200 && response.value().status < 300) {
    result.body = response.value().body;
    result.validators = http_validators(response.value());
  }
  return result;
}

Result<HttpRangeDownloadResult> http_download_ranges(
    std::string_view url, std::uint64_t total_size,
    const HttpRangeDownloadOptions& options) {
  if (url.empty()) {
    return Error(ErrorCode::kInvalidArgument,
                 "http_download_ranges: empty URL");
  }
  if (options.chunk_size == 0U || options.max_parallel == 0U) {
    return Error(ErrorCode::kInvalidArgument,
                 "http_download_ranges: chunk_size and max_parallel must be > 0");
  }

  struct RangeTask {
    std::uint64_t first = 0U;
    std::uint64_t last = 0U;
    std::size_t index = 0U;
  };
  std::vector<RangeTask> tasks;
  for (std::uint64_t first = 0U; first < total_size;
       first += options.chunk_size) {
    RangeTask task;
    task.first = first;
    task.last = std::min(first + options.chunk_size - 1U, total_size - 1U);
    task.index = tasks.size();
    tasks.push_back(task);
  }

  const std::size_t workers =
      std::min<std::size_t>(options.max_parallel, tasks.size());
  std::vector<std::string> chunks(tasks.size());
  std::vector<std::string> errors(tasks.size());
  std::atomic<std::size_t> next_task{0U};
  std::atomic<std::size_t> request_count{0U};
  std::atomic<bool> failed{false};
  HostGate gate(options.max_per_host);

  auto worker = [&]() {
    for (;;) {
      const std::size_t index = next_task.fetch_add(1U);
      if (index >= tasks.size() || failed.load()) break;
      const RangeTask& task = tasks[index];

      HttpRequest request;
      request.url = std::string(url);
      request.range_enabled = true;
      request.range_first = task.first;
      request.range_last = task.last;
      request.range_has_last = true;
      request.follow_redirects = true;

      HttpSession session;  // one session per worker; sessions are not shared
      gate.acquire();
      increment_http_concurrent();
      auto response = http_request_with_retry(session, request, options.retry);
      decrement_http_concurrent();
      gate.release();
      request_count.fetch_add(1U);

      if (!response) {
        errors[index] = response.error().message;
        failed.store(true);
        continue;
      }
      if (response.value().status != 206) {
        errors[index] = "range request returned status " +
                        std::to_string(response.value().status);
        failed.store(true);
        continue;
      }
      const HttpHeader* range =
          find_header(response.value().headers, "Content-Range");
      std::uint64_t first = 0U;
      std::uint64_t last = 0U;
      std::uint64_t total = 0U;
      if (range == nullptr ||
          !parse_content_range(range->value, &first, &last, &total) ||
          first != task.first || last != task.last || total != total_size) {
        errors[index] = "range response has mismatched Content-Range";
        failed.store(true);
        continue;
      }
      const std::uint64_t expected = task.last - task.first + 1U;
      if (response.value().body.size() != expected) {
        errors[index] = "range response body length mismatch";
        failed.store(true);
        continue;
      }
      chunks[index] = std::move(response.value().body);
    }
  };

  std::vector<std::thread> threads;
  threads.reserve(workers);
  for (std::size_t i = 0U; i < workers; ++i) threads.emplace_back(worker);
  for (std::thread& thread : threads) thread.join();

  if (failed.load()) {
    std::string message = "http_download_ranges: one or more ranges failed";
    for (const std::string& error : errors) {
      if (!error.empty()) {
        message += "; " + error;
        break;
      }
    }
    return Error(ErrorCode::kIo, std::move(message));
  }

  HttpRangeDownloadResult result;
  result.requests = request_count.load();
  std::size_t size = 0U;
  for (const std::string& chunk : chunks) size += chunk.size();
  result.body.reserve(size);
  for (const std::string& chunk : chunks) result.body.append(chunk);
  return result;
}

std::size_t http_concurrent_requests() {
  return concurrent_counter().load();
}

namespace {

// RFC 7230 token characters (used by protocol-id, parameter names/values).
bool alt_is_tchar(char c) {
  if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
      (c >= '0' && c <= '9')) {
    return true;
  }
  switch (c) {
    case '!':
    case '#':
    case '$':
    case '%':
    case '&':
    case '\'':
    case '*':
    case '+':
    case '-':
    case '.':
    case '^':
    case '_':
    case '`':
    case '|':
    case '~':
      return true;
    default:
      return false;
  }
}

std::string_view alt_trim_ows(std::string_view s) {
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) {
    s.remove_prefix(1U);
  }
  while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) {
    s.remove_suffix(1U);
  }
  return s;
}

bool alt_parse_token(std::string_view s, std::size_t* consumed,
                     std::string* out) {
  std::size_t i = 0U;
  while (i < s.size() && alt_is_tchar(s[i])) ++i;
  if (i == 0U) return false;
  out->assign(s.substr(0U, i));
  *consumed = i;
  return true;
}

bool alt_parse_quoted_string(std::string_view s, std::size_t* consumed,
                             std::string* out) {
  if (s.empty() || s.front() != '"') return false;
  out->clear();
  std::size_t i = 1U;
  while (i < s.size()) {
    const char c = s[i++];
    if (c == '"') {
      *consumed = i;
      return true;
    }
    if (c == '\\') {
      if (i >= s.size()) return false;
      out->push_back(s[i++]);
      continue;
    }
    const auto byte = static_cast<unsigned char>(c);
    if (byte < 0x20U || byte == 0x7FU) return false;
    out->push_back(c);
  }
  return false;
}

bool alt_parse_delta_seconds(std::string_view s, std::uint64_t* out) {
  if (s.empty()) return false;
  std::uint64_t value = 0U;
  for (char c : s) {
    if (c < '0' || c > '9') return false;
    const auto digit = static_cast<std::uint64_t>(c - '0');
    if (value > (std::numeric_limits<std::uint64_t>::max() - digit) / 10U) {
      return false;
    }
    value = value * 10U + digit;
  }
  *out = value;
  return true;
}

// alt-authority = [ uri-host ] ":" port ; IPv6 literals are bracketed.
bool alt_parse_authority(std::string_view text, std::string* host,
                         std::uint16_t* port) {
  std::size_t colon = std::string_view::npos;
  if (text.empty()) return false;
  if (text.front() == '[') {
    const std::size_t close = text.find(']');
    if (close == std::string_view::npos || close <= 1U) return false;
    *host = std::string(text.substr(1U, close - 1U));
    if (close + 1U >= text.size() || text[close + 1U] != ':') return false;
    colon = close + 1U;
  } else {
    colon = text.rfind(':');
    if (colon == std::string_view::npos) return false;
    if (text.substr(0U, colon).find(':') != std::string_view::npos) {
      return false;
    }
    *host = std::string(text.substr(0U, colon));
  }
  std::uint64_t parsed_port = 0U;
  if (!alt_parse_delta_seconds(text.substr(colon + 1U), &parsed_port) ||
      parsed_port == 0U || parsed_port > 65535U) {
    return false;
  }
  for (char c : *host) {
    const auto byte = static_cast<unsigned char>(c);
    if (byte <= 0x20U || byte >= 0x7FU || c == '[' || c == ']' || c == '"' ||
        c == '\\') {
      return false;
    }
  }
  *port = static_cast<std::uint16_t>(parsed_port);
  return true;
}

std::vector<std::string_view> alt_split_list(std::string_view header) {
  std::vector<std::string_view> parts;
  std::size_t start = 0U;
  bool in_quotes = false;
  bool escaped = false;
  for (std::size_t i = 0U; i < header.size(); ++i) {
    const char c = header[i];
    if (in_quotes) {
      if (escaped) {
        escaped = false;
      } else if (c == '\\') {
        escaped = true;
      } else if (c == '"') {
        in_quotes = false;
      }
    } else if (c == '"') {
      in_quotes = true;
    } else if (c == ',') {
      parts.push_back(alt_trim_ows(header.substr(start, i - start)));
      start = i + 1U;
    }
  }
  parts.push_back(alt_trim_ows(header.substr(start)));
  return parts;
}

Result<HttpAltService> alt_parse_service(std::string_view item,
                                         std::int64_t now_ms,
                                         std::int64_t age_ms) {
  std::size_t pos = 0U;
  std::string protocol;
  if (!alt_parse_token(item, &pos, &protocol)) {
    return Error(ErrorCode::kFormat, "Alt-Svc: malformed protocol-id");
  }
  if (pos >= item.size() || item[pos] != '=') {
    return Error(ErrorCode::kFormat, "Alt-Svc: missing '=' after protocol-id");
  }
  const std::string_view rest = alt_trim_ows(item.substr(pos + 1U));
  std::string authority_text;
  std::size_t consumed = 0U;
  if (!alt_parse_quoted_string(rest, &consumed, &authority_text)) {
    return Error(ErrorCode::kFormat, "Alt-Svc: malformed quoted alt-authority");
  }
  HttpAltService service;
  service.protocol = std::move(protocol);
  if (!alt_parse_authority(authority_text, &service.host, &service.port)) {
    return Error(ErrorCode::kFormat, "Alt-Svc: malformed alt-authority");
  }

  // RFC 7838 section 3.1: freshness defaults to 24 hours (86400 s) and is
  // reduced by the response's age.
  std::uint64_t ma = 86400U;
  std::set<std::string> seen_params;
  std::size_t cursor = consumed;
  while (cursor < rest.size()) {
    const std::size_t semi = rest.find(';', cursor);
    const std::string_view param = alt_trim_ows(
        rest.substr(cursor, semi == std::string_view::npos
                                ? std::string_view::npos
                                : semi - cursor));
    if (!param.empty()) {
      std::size_t ppos = 0U;
      std::string name;
      if (!alt_parse_token(param, &ppos, &name)) {
        return Error(ErrorCode::kFormat, "Alt-Svc: malformed parameter name");
      }
      if (ppos >= param.size() || param[ppos] != '=') {
        return Error(ErrorCode::kFormat, "Alt-Svc: missing '=' in parameter");
      }
      const std::string_view raw_value = alt_trim_ows(param.substr(ppos + 1U));
      const bool quoted = !raw_value.empty() && raw_value.front() == '"';
      std::string value;
      std::size_t vlen = 0U;
      if (quoted) {
        if (!alt_parse_quoted_string(raw_value, &vlen, &value)) {
          return Error(ErrorCode::kFormat, "Alt-Svc: malformed quoted parameter");
        }
      } else if (!alt_parse_token(raw_value, &vlen, &value)) {
        return Error(ErrorCode::kFormat, "Alt-Svc: malformed parameter value");
      }
      if (vlen != raw_value.size()) {
        return Error(ErrorCode::kFormat, "Alt-Svc: trailing parameter data");
      }
      if (!seen_params.insert(name).second) {
        return Error(ErrorCode::kFormat, "Alt-Svc: duplicate parameter");
      }
      if (iequals(name, "ma")) {
        if (quoted || !alt_parse_delta_seconds(value, &ma)) {
          return Error(ErrorCode::kFormat, "Alt-Svc: invalid ma parameter");
        }
      } else if (iequals(name, "persist")) {
        // RFC 7838 section 3.1: only "1" is defined; other values MUST be
        // ignored (persist stays false).
        service.persist = value == "1";
      }
    }
    if (semi == std::string_view::npos) break;
    cursor = semi + 1U;
  }

  constexpr std::int64_t kMax = std::numeric_limits<std::int64_t>::max();
  const std::uint64_t ma_ms = ma > static_cast<std::uint64_t>(kMax) / 1000U
                                  ? static_cast<std::uint64_t>(kMax)
                                  : ma * 1000U;
  std::int64_t expires =
      ma_ms >= static_cast<std::uint64_t>(kMax - now_ms)
          ? kMax
          : now_ms + static_cast<std::int64_t>(ma_ms);
  const std::int64_t age = std::max<std::int64_t>(0, age_ms);
  expires = (expires <= std::numeric_limits<std::int64_t>::min() + age)
                ? std::numeric_limits<std::int64_t>::min()
                : expires - age;
  service.expires_ms = expires;
  return service;
}

Result<std::string> alt_normalize_origin(std::string_view url) {
  auto parsed = parse_http_url(url);
  if (!parsed) return parsed.error();
  return parsed.value().scheme + "://" +
         foundation::to_lower(parsed.value().host) + ":" + parsed.value().port;
}

std::string alt_scheme_for_protocol(std::string_view protocol,
                                    std::string_view origin_scheme) {
  if (protocol == "h2" || protocol == "h3") return "https";
  if (protocol == "h2c") return "http";
  if (protocol.size() >= 3U && protocol.substr(0U, 3U) == "h3-") return "https";
  return std::string(origin_scheme);
}

std::string alt_authority_text(const std::string& host, std::uint16_t port) {
  std::string out;
  if (host.find(':') != std::string::npos) {
    out.push_back('[');
    out.append(host);
    out.push_back(']');
  } else {
    out.append(host);
  }
  out.push_back(':');
  out.append(std::to_string(port));
  return out;
}

}  // namespace

Result<HttpAltSvcHeader> http_parse_alt_svc(
    const std::vector<std::string>& values, std::int64_t now_ms,
    std::int64_t age_ms) {
  // RFC 7838 section 3: "clear" invalidates all cached alternatives, even
  // when mixed with malformed or valid advertisements in the same response.
  for (const std::string& value : values) {
    for (std::string_view item : alt_split_list(value)) {
      if (item == "clear") {
        HttpAltSvcHeader cleared;
        cleared.clear = true;
        return cleared;
      }
    }
  }
  HttpAltSvcHeader header;
  for (const std::string& value : values) {
    for (std::string_view item : alt_split_list(value)) {
      if (item.empty()) continue;
      auto parsed = alt_parse_service(item, now_ms, age_ms);
      if (!parsed) return parsed.error();
      header.services.push_back(std::move(parsed).take());
    }
  }
  return header;
}

Result<HttpAltSvcHeader> http_parse_alt_svc(std::string_view value,
                                            std::int64_t now_ms,
                                            std::int64_t age_ms) {
  return http_parse_alt_svc(std::vector<std::string>{std::string(value)},
                            now_ms, age_ms);
}

std::vector<std::string> http_alt_svc_values(const HttpResponse& response) {
  std::vector<std::string> out;
  for (const HttpHeader& header : response.headers) {
    if (iequals(header.name, "Alt-Svc")) out.push_back(header.value);
  }
  return out;
}

Result<std::size_t> HttpAltSvcCache::apply(
    std::string_view origin_url, const std::vector<std::string>& values,
    std::int64_t now_ms, bool trusted, std::int64_t age_ms) {
  auto origin = alt_normalize_origin(origin_url);
  if (!origin) return origin.error();
  if (!trusted) return std::size_t(0U);
  auto parsed = http_parse_alt_svc(values, now_ms, age_ms);
  if (!parsed) return parsed.error();

  // RFC 7838 section 3: an Alt-Svc field value replaces every previously
  // cached advertisement for that origin; "clear" invalidates them all.
  for (auto it = services_.begin(); it != services_.end();) {
    if (it->first.first == origin.value()) {
      it = services_.erase(it);
    } else {
      ++it;
    }
  }
  if (parsed.value().clear) return std::size_t(0U);

  std::size_t stored = 0U;
  for (const HttpAltService& service : parsed.value().services) {
    if (service.expires_ms <= now_ms) continue;
    services_[{origin.value(), service.protocol}] = service;
    ++stored;
  }
  return stored;
}

Result<std::size_t> HttpAltSvcCache::apply(
    std::string_view origin_url, std::string_view value, std::int64_t now_ms,
    bool trusted, std::int64_t age_ms) {
  return apply(origin_url, std::vector<std::string>{std::string(value)},
               now_ms, trusted, age_ms);
}

Result<std::size_t> HttpAltSvcCache::apply_response(
    std::string_view origin_url, const HttpResponse& response,
    std::int64_t now_ms, bool trusted, std::int64_t age_ms) {
  // RFC 7838 section 4: ignore Alt-Svc in a 421 (Misdirected Request).
  if (response.status == 421) return std::size_t(0U);
  return apply(origin_url, http_alt_svc_values(response), now_ms, trusted,
               age_ms);
}

std::optional<HttpAltUpgrade> HttpAltSvcCache::upgrade(
    std::string_view url, const std::vector<std::string>& protocols,
    std::int64_t now_ms) const {
  auto parsed = parse_http_url(url);
  if (!parsed) return std::nullopt;
  const HttpUrl& origin_url = parsed.value();
  const std::string origin = origin_url.scheme + "://" +
                             foundation::to_lower(origin_url.host) + ":" +
                             origin_url.port;
  for (const std::string& protocol : protocols) {
    auto it = services_.find({origin, protocol});
    if (it == services_.end() || it->second.expires_ms <= now_ms) continue;
    const HttpAltService& service = it->second;
    HttpAltUpgrade result;
    result.service = service;
    result.origin = origin;
    result.origin_host = origin_url.host;
    const std::string host =
        service.host.empty() ? origin_url.host : service.host;
    result.url = alt_scheme_for_protocol(protocol, origin_url.scheme) + "://" +
                 alt_authority_text(host, service.port) + origin_url.target;
    return result;
  }
  return std::nullopt;
}

void HttpAltSvcCache::on_network_change() {
  for (auto it = services_.begin(); it != services_.end();) {
    if (it->second.persist) {
      ++it;
    } else {
      it = services_.erase(it);
    }
  }
}

void HttpAltSvcCache::clear(std::string_view origin_url) {
  auto origin = alt_normalize_origin(origin_url);
  if (!origin) return;
  for (auto it = services_.begin(); it != services_.end();) {
    if (it->first.first == origin.value()) {
      it = services_.erase(it);
    } else {
      ++it;
    }
  }
}

void HttpAltSvcCache::clear_all() { services_.clear(); }

std::size_t HttpAltSvcCache::size(std::int64_t now_ms) const {
  std::size_t count = 0U;
  for (const auto& entry : services_) {
    if (entry.second.expires_ms > now_ms) ++count;
  }
  return count;
}

Result<HttpFileDownloadResult> http_download_to_file(
    HttpSession& session, HttpRequest request,
    const std::filesystem::path& destination,
    const HttpFileDownloadOptions& options) {
  namespace fs = std::filesystem;
  HttpFileDownloadResult result;
  if (destination.empty()) {
    return Error(ErrorCode::kInvalidArgument,
                 "http_download_to_file: empty destination");
  }
  const std::string suffix =
      options.part_suffix.empty() ? ".part" : options.part_suffix;
  fs::path part = destination;
  part += suffix;
  std::error_code ec;

  auto file_size = [&](const fs::path& path,
                       std::uint64_t* size) -> bool {
    if (!fs::exists(path, ec) || ec) return false;
    const auto bytes = fs::file_size(path, ec);
    if (ec) return false;
    *size = static_cast<std::uint64_t>(bytes);
    return true;
  };
  auto hash_prefix = [&](const fs::path& path, std::uint64_t length,
                         foundation::Sha256Stream* hash) -> Result<void> {
    std::ifstream input(path, std::ios::binary);
    if (!input) {
      return Error(ErrorCode::kIo,
                   "http_download_to_file: cannot open '" + path.string() +
                       "' for hashing");
    }
    std::array<char, 64U * 1024U> buffer{};
    std::uint64_t remaining = length;
    while (remaining > 0U) {
      const auto want = static_cast<std::streamsize>(
          std::min<std::uint64_t>(remaining, buffer.size()));
      input.read(buffer.data(), want);
      const auto got = input.gcount();
      if (got <= 0) {
        return Error(ErrorCode::kIo,
                     "http_download_to_file: short read while hashing prefix");
      }
      hash->update(std::string_view(buffer.data(),
                                    static_cast<std::size_t>(got)));
      remaining -= static_cast<std::uint64_t>(got);
    }
    return {};
  };
  auto commit = [&]() -> Result<void> {
    fs::rename(part, destination, ec);
    if (ec) {
      // On Windows rename fails when the target exists; remove the stale
      // destination and retry once.
      fs::remove(destination, ec);
      ec.clear();
      fs::rename(part, destination, ec);
    }
    if (ec) {
      return Error(ErrorCode::kIo,
                   "http_download_to_file: cannot commit '" +
                       destination.string() + "': " + ec.message());
    }
    return {};
  };

  // A complete destination with a matching expected hash/size is reused.
  std::uint64_t final_size = 0U;
  if (file_size(destination, &final_size)) {
    bool matches = true;
    if (!options.expected_sha256.empty()) {
      foundation::Sha256Stream hash;
      auto hashed = hash_prefix(destination, final_size, &hash);
      if (!hashed) return hashed.error();
      matches = iequals(hash.finish().hex(), options.expected_sha256);
    } else if (options.expected_size > 0U) {
      matches = final_size == options.expected_size;
    }
    if (matches) {
      result.already_complete = true;
      result.total_size = final_size;
      result.validators = options.validators;
      return result;
    }
    fs::remove(destination, ec);
    ec.clear();
  }

  HttpValidators validators = options.validators;
  const int attempts = std::max(1, options.retry.max_attempts);
  for (int attempt = 1; attempt <= attempts; ++attempt) {
    std::uint64_t existing = 0U;
    file_size(part, &existing);
    if (options.expected_size > 0U && existing > options.expected_size) {
      fs::remove(part, ec);
      ec.clear();
      existing = 0U;
    }

    HttpRequest attempt_request = request;
    bool has_accept_encoding = false;
    for (HttpHeader& header : attempt_request.headers) {
      if (iequals(header.name, "Accept-Encoding")) {
        header.value = "identity";
        has_accept_encoding = true;
      }
    }
    if (!has_accept_encoding) {
      attempt_request.headers.push_back({"Accept-Encoding", "identity"});
    }
    if (existing > 0U) {
      attempt_request.range_enabled = true;
      attempt_request.range_first = existing;
      const std::string if_range = http_if_range_validator(validators);
      if (!if_range.empty()) {
        attempt_request.headers.push_back({"If-Range", if_range});
      }
    }

    auto stream = session.open_stream(attempt_request);
    ++result.requests;
    if (!stream) {
      if (attempt == attempts) return stream.error();
      const int delay = http_retry_delay_ms(options.retry, attempt);
      if (options.retry.sleep) {
        options.retry.sleep(delay);
      } else {
        default_sleep(delay);
      }
      continue;
    }
    const HttpResponse& head = stream.value().response();
    result.final_url = head.final_url;
    const HttpValidators fresh = http_validators(head);
    if (!fresh.empty()) validators = fresh;

    if (head.status == 304) {
      if (existing == 0U) {
        return Error(ErrorCode::kInvalidState,
                     "http_download_to_file: 304 without a cached .part file");
      }
      if (options.expected_size == 0U || existing == options.expected_size) {
        result.already_complete = true;
        result.total_size = existing;
        result.validators = validators;
        return result;
      }
      // The .part file cannot be trusted as complete; restart.
      fs::remove(part, ec);
      ec.clear();
      if (attempt == attempts) {
        return Error(ErrorCode::kFormat,
                     "http_download_to_file: 304 does not match expected size");
      }
      continue;
    }

    std::uint64_t first = 0U;
    std::uint64_t last = 0U;
    std::uint64_t total = 0U;
    bool append = false;
    if (head.status == 200) {
      // Validator changed (or the server ignored our If-Range): restart.
      if (existing > 0U) {
        fs::remove(part, ec);
        ec.clear();
        existing = 0U;
      }
      if (const HttpHeader* cl =
              find_header(head.headers, "Content-Length")) {
        std::uint64_t parsed = 0U;
        for (char c : cl->value) {
          if (c < '0' || c > '9') {
            parsed = 0U;
            break;
          }
          parsed = parsed * 10U + static_cast<std::uint64_t>(c - '0');
        }
        total = parsed;
      }
      if (options.expected_size > 0U && total > 0U &&
          total != options.expected_size) {
        return Error(ErrorCode::kFormat,
                     "http_download_to_file: Content-Length " +
                         std::to_string(total) + " != expected_size " +
                         std::to_string(options.expected_size));
      }
    } else if (head.status == 206) {
      const HttpHeader* cr = find_header(head.headers, "Content-Range");
      if (cr == nullptr ||
          !parse_content_range(cr->value, &first, &last, &total) ||
          first != existing || last < first) {
        fs::remove(part, ec);
        ec.clear();
        if (http_should_retry(options.retry, 206) && attempt < attempts) {
          const int delay = http_retry_delay_ms(options.retry, attempt);
          if (options.retry.sleep) {
            options.retry.sleep(delay);
          } else {
            default_sleep(delay);
          }
          continue;
        }
        return Error(ErrorCode::kFormat,
                     "http_download_to_file: invalid Content-Range for resume");
      }
      if (options.expected_size > 0U && total != options.expected_size) {
        return Error(ErrorCode::kFormat,
                     "http_download_to_file: Content-Range total " +
                         std::to_string(total) + " != expected_size " +
                         std::to_string(options.expected_size));
      }
      append = true;
      result.resumed = true;
    } else {
      if (http_should_retry(options.retry, head.status) &&
          attempt < attempts) {
        const int delay = http_retry_delay_ms(options.retry, attempt);
        if (options.retry.sleep) {
          options.retry.sleep(delay);
        } else {
          default_sleep(delay);
        }
        continue;
      }
      return Error(ErrorCode::kIo,
                   "http_download_to_file: unexpected HTTP status " +
                       std::to_string(head.status));
    }
    if (total > options.max_body_bytes) {
      return Error(ErrorCode::kFormat,
                   "http_download_to_file: body exceeds max_body_bytes");
    }

    foundation::Sha256Stream hash;
    if (!options.expected_sha256.empty() && existing > 0U) {
      auto hashed = hash_prefix(part, existing, &hash);
      if (!hashed) return hashed.error();
    }
    std::ofstream output(part, std::ios::binary |
                                   (append ? std::ios::app
                                           : std::ios::trunc));
    if (!output) {
      return Error(ErrorCode::kIo, "http_download_to_file: cannot open '" +
                                       part.string() + "' for writing");
    }
    std::array<char, 64U * 1024U> buffer{};
    std::uint64_t written = existing;
    for (;;) {
      auto read = stream.value().read(buffer.data(), buffer.size());
      if (!read) return read.error();
      if (read.value() == 0U) break;
      output.write(buffer.data(),
                   static_cast<std::streamsize>(read.value()));
      if (!output) {
        return Error(ErrorCode::kIo,
                     "http_download_to_file: short write to '" +
                         part.string() + "'");
      }
      if (!options.expected_sha256.empty()) {
        hash.update(std::string_view(buffer.data(), read.value()));
      }
      written += read.value();
      result.bytes_downloaded += read.value();
      if (written > options.max_body_bytes) {
        return Error(ErrorCode::kFormat,
                     "http_download_to_file: body exceeds max_body_bytes");
      }
    }
    output.close();
    if (!output) {
      return Error(ErrorCode::kIo,
                   "http_download_to_file: cannot flush '" + part.string() +
                       "'");
    }
    if ((total > 0U && written != total) ||
        (options.expected_size > 0U && written != options.expected_size)) {
      return Error(ErrorCode::kFormat,
                   "http_download_to_file: truncated body (" +
                       std::to_string(written) + " bytes)");
    }
    if (!options.expected_sha256.empty() &&
        !iequals(hash.finish().hex(), options.expected_sha256)) {
      fs::remove(part, ec);
      return Error(ErrorCode::kFormat,
                   "http_download_to_file: SHA-256 mismatch");
    }
    auto committed = commit();
    if (!committed) return committed.error();
    result.total_size = written;
    result.validators = validators;
    return result;
  }
  return Error(ErrorCode::kIo,
               "http_download_to_file: exhausted retry attempts");
}

}  // namespace apparch::platform
