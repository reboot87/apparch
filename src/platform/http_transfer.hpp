#pragma once

// HTTP caching, retry and parallel range download helpers built on HttpSession.
//
// RemoteFileStore already resumes a single download from a .part file. This
// module turns that into a complete downloader: validators (ETag / Last-
// Modified) make conditional requests cheap, transient failures are retried
// with backoff, and large bodies are fetched as several byte ranges in
// parallel with a per-host concurrency cap so one server is not flooded.
//
// Everything is caller-driven and synchronous; no background thread is owned
// by these helpers. HttpSession remains single-threaded, so each range worker
// gets its own session. Bodies stay as bytes (std::string) -- decompression and
// framing are the caller's concern, exactly as in HttpSession.

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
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

}  // namespace apparch::platform
