#include "platform/http_transfer.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdint>
#include <limits>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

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

}  // namespace apparch::platform
