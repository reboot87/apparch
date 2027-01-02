#pragma once

// HTTP caching, retry, parallel range download and RFC 7838 Alt-Svc helpers
// built on HttpSession.
//
// RemoteFileStore already resumes a single download from a .part file. This
// module turns that into a complete downloader: validators (ETag / Last-
// Modified) make conditional requests cheap, transient failures are retried
// with backoff, and large bodies are fetched as several byte ranges in
// parallel with a per-host concurrency cap so one server is not flooded.
//
// Everything is caller-driven and synchronous; no background thread is owned
// by these helpers. HttpSession remains single-threaded, so each range worker
// gets its own session. The in-memory helpers keep bodies as bytes
// (std::string), while http_download_to_file() streams to a .part file with
// bounded memory and optional SHA-256 verification.

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "foundation/core/result.hpp"
#include "platform/http.hpp"

namespace apparch::platform {

// Validators parsed from a 200 response and replayed as conditional headers.
struct HttpValidators {
  std::string etag;
  std::string last_modified;
  bool empty() const noexcept { return etag.empty() && last_modified.empty(); }
};

// Extracts ETag / Last-Modified from response headers (case-insensitive).
HttpValidators http_validators(const HttpResponse& response);

// Adds If-None-Match / If-Modified-Since to a request. Existing headers of
// those names are left untouched so callers can override the policy.
void http_apply_validators(HttpRequest* request, const HttpValidators& validators);

// RFC 9110 section 8.8.3 entity-tags: `W/"opaque-tag"` is weak, `"opaque-tag"`
// is strong. Parsing rejects empty tags and unquoted values.
struct HttpETag {
  bool weak = false;
  std::string opaque_tag;  // contents inside the quotes, escapes kept verbatim
};
bool http_parse_etag(std::string_view value, HttpETag& out);

// RFC 9110 section 8.8.3.2: strong comparison requires both tags strong and
// opaque tags identical; weak comparison ignores strength.
bool http_etag_strong_compare(std::string_view left, std::string_view right);
bool http_etag_weak_compare(std::string_view left, std::string_view right);

// If-Match (strong comparison, "*" matches any existing representation) and
// If-None-Match (weak comparison) per RFC 9110 sections 13.1.1 / 13.1.2.
bool http_if_match_matches(std::string_view header, std::string_view etag);
bool http_if_none_match_matches(std::string_view header, std::string_view etag);

// Returns a strong validator suitable for If-Range (RFC 9110 section 13.1.5):
// a strong ETag when present, otherwise Last-Modified, otherwise empty.
std::string http_if_range_validator(const HttpValidators& validators);

// Returns a strong validator suitable for If-Range (RFC 9110 section 13.1.5):
// a strong ETag when present, otherwise Last-Modified, otherwise empty.
std::string http_if_range_validator(const HttpValidators& validators);

// Retry policy for transient failures. A request is retried when the transport
// fails or the status is one of `retry_statuses` (default: 408, 425, 429 and
// all 5xx). Delays grow exponentially: base * multiplier^attempt, capped at
// max_delay_ms. `sleep` is injectable so tests do not actually wait.
struct HttpRetryPolicy {
  int max_attempts = 3;  // total attempts, including the first
  int base_delay_ms = 20;
  int max_delay_ms = 1000;
  double multiplier = 2.0;
  std::vector<int> retry_statuses = {408U, 425U, 429U, 500U, 502U,
                                     503U, 504U};
  std::function<void(int)> sleep = {};  // empty => std::this_thread::sleep_for
};

bool http_should_retry(const HttpRetryPolicy& policy, int status);
int http_retry_delay_ms(const HttpRetryPolicy& policy, int attempt);

// Issues `request` through `session`, retrying transient failures. The returned
// response is the last one received (or the transport error of the last try).
// The request is copied per attempt, so callers can pass a temporary.
foundation::Result<HttpResponse> http_request_with_retry(
    HttpSession& session, HttpRequest request, const HttpRetryPolicy& policy);

// Fetches a URL conditionally: replays cached validators, returns the cached
// body on 304, and refreshes the cache on 200. `cached_body` is only consulted
// when the response is 304; pass an empty string on the first fetch.
struct HttpConditionalResult {
  HttpResponse response;
  std::string body;
  HttpValidators validators;
  bool not_modified = false;  // true when the cached body was reused
};
foundation::Result<HttpConditionalResult> http_conditional_get(
    HttpSession& session, HttpRequest request,
    const HttpValidators& validators, std::string_view cached_body,
    const HttpRetryPolicy& retry = {});

// Multi-range parallel download of a known-length body.
struct HttpRangeDownloadOptions {
  std::uint64_t chunk_size = 1U * 1024U * 1024U;
  std::size_t max_parallel = 4U;      // worker threads (also each a session)
  std::size_t max_per_host = 2U;      // concurrent requests to one host
  HttpRetryPolicy retry;
};

struct HttpRangeDownloadResult {
  std::string body;
  std::size_t requests = 0U;
};

// Downloads `url` in `chunk_size` ranges using up to `max_parallel` workers,
// limiting in-flight requests per host. Each range must return 206 with a
// matching Content-Range; anything else fails the whole download. Bytes are
// assembled in range order so the result is byte-identical to a plain GET.
// `total_size` must match the server's Content-Range totals.
foundation::Result<HttpRangeDownloadResult> http_download_ranges(
    std::string_view url, std::uint64_t total_size,
    const HttpRangeDownloadOptions& options);

// Simple process-wide counter used by the per-host gate; exposed for tests.
std::size_t http_concurrent_requests();

// Streaming, resumable download to disk. The body is written to
// `destination + ".part"` while in flight and atomically renamed to
// `destination` only once complete. On an interrupted download the .part file
// is kept so the next call can resume with Range + If-Range (RFC 9110 13.1.5).
// `Accept-Encoding: identity` is enforced so cached byte offsets stay valid.
struct HttpFileDownloadOptions {
  std::uint64_t expected_size = 0;  // 0 = unknown; non-zero enables size check
  std::string expected_sha256;      // optional lower-case hex, checked on commit
  HttpValidators validators;        // cached ETag/Last-Modified for If-Range
  HttpRetryPolicy retry;
  std::size_t max_body_bytes = 256U * 1024U * 1024U;
  std::string part_suffix = ".part";
};

struct HttpFileDownloadResult {
  std::string final_url;
  std::uint64_t bytes_downloaded = 0;  // bytes transferred in this call
  std::uint64_t total_size = 0;
  HttpValidators validators;
  bool resumed = false;           // started from an existing .part file
  bool already_complete = false;  // destination (or complete .part) reused
  std::size_t requests = 0;
};

// Downloads `request.url` to `destination`, streaming through
// HttpSession::open_stream() so arbitrarily large bodies use bounded memory.
// A 200 from the server replaces a partial .part file; a 206 must start at the
// exact cached offset and report a consistent total. 304 reuses a complete
// .part file. A changed strong validator or size mismatch restarts from zero.
// On success `expected_sha256`, when set, is verified over the entire file
// before committing; a mismatch fails with kFormat and removes the .part file.
foundation::Result<HttpFileDownloadResult> http_download_to_file(
    HttpSession& session, HttpRequest request,
    const std::filesystem::path& destination,
    const HttpFileDownloadOptions& options = {});

// RFC 7838 Alt-Svc service discovery and upgrade helpers.
//
// A trusted, authoritative HTTP response may advertise alternative services
// for its origin via `Alt-Svc: h3=":443"; ma=86400, h2="alt.example:8443";
// persist=1`. The parsed advertisements are cached per origin (scheme, host,
// port) and consumed by upgrade()/upgrade_url() to obtain a target URL for a
// preferred protocol such as "h3". This module is pure parsing/state: the
// caller is responsible for actually establishing the HTTP/3 (or HTTP/2)
// connection and for RFC 7838 section 2.1/2.3 security: TLS certificates must
// be validated for the ORIGIN host (not the alternative host), and the Origin
// host must be used for SNI and the Host header.

struct HttpAltService {
  std::string protocol;        // ALPN protocol-id, e.g. "h3" or "h2"
  std::string host;            // bare host; empty means the origin's host
  std::uint16_t port = 0U;     // always explicit in a parsed advertisement
  std::int64_t expires_ms = 0; // freshness deadline on the caller's clock
  bool persist = false;        // persist=1 survives network changes
};

struct HttpAltSvcHeader {
  std::vector<HttpAltService> services;
  bool clear = false;  // case-sensitive "clear" (invalidates all services)
};

// Parses one or more Alt-Svc header values (each may hold a comma-separated
// list). `ma` defaults to 86400 seconds (RFC 7838 section 3.1); `age_ms`
// subtracts the response's age from freshness. Malformed syntax, invalid
// ports and duplicate parameters return kFormat; "clear" mixed with services
// yields clear=true with no services (RFC 7838 section 3).
foundation::Result<HttpAltSvcHeader> http_parse_alt_svc(
    const std::vector<std::string>& values, std::int64_t now_ms,
    std::int64_t age_ms = 0);
foundation::Result<HttpAltSvcHeader> http_parse_alt_svc(
    std::string_view value, std::int64_t now_ms, std::int64_t age_ms = 0);

// Collects all Alt-Svc header values from a response in order (case-insensitive
// header names).
std::vector<std::string> http_alt_svc_values(const HttpResponse& response);

struct HttpAltUpgrade {
  std::string url;          // rewritten URL for the alternative service
  std::string origin_host;  // use for Host/SNI and TLS certificate checks
  std::string origin;       // canonical scheme://host[:port] of the origin
  HttpAltService service;
};

class HttpAltSvcCache final {
 public:
  // Applies Alt-Svc header values advertised for `origin_url`. RFC 7838
  // section 3: a new header replaces all cached services for that origin;
  // "clear" drops them. `trusted` must be true only for advertisements from
  // an authoritative, TLS-authenticated connection (section 2.1); untrusted
  // values are ignored. Returns the number of fresh services stored.
  foundation::Result<std::size_t> apply(
      std::string_view origin_url, const std::vector<std::string>& values,
      std::int64_t now_ms, bool trusted = true, std::int64_t age_ms = 0);
  foundation::Result<std::size_t> apply(
      std::string_view origin_url, std::string_view value,
      std::int64_t now_ms, bool trusted = true, std::int64_t age_ms = 0);

  // Convenience wrapper over apply() for an HTTP response. RFC 7838 section 4:
  // an Alt-Svc header in a 421 (Misdirected Request) response is ignored.
  foundation::Result<std::size_t> apply_response(
      std::string_view origin_url, const HttpResponse& response,
      std::int64_t now_ms, bool trusted = true, std::int64_t age_ms = 0);

  // Selects the first fresh service for `url`'s origin whose protocol matches
  // `protocols` (priority order) and returns the rewritten URL plus the
  // origin host that must still be used for TLS/Host validation. Known
  // protocol IDs map to their scheme (h3/h2 -> https, h2c -> http); other
  // protocols keep the origin's scheme. Returns nullopt when no fresh match.
  std::optional<HttpAltUpgrade> upgrade(
      std::string_view url, const std::vector<std::string>& protocols,
      std::int64_t now_ms) const;

  // RFC 7838 section 3.1: drop advertisements without persist=1 on a detected
  // network change; clear_all() drops everything including persistent entries.
  void on_network_change();
  void clear(std::string_view origin_url);
  void clear_all();
  std::size_t size(std::int64_t now_ms) const;

 private:
  std::map<std::pair<std::string, std::string>, HttpAltService> services_;
};

}  // namespace apparch::platform
