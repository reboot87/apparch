#pragma once

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

#include "foundation/core/result.hpp"

namespace apparch::platform {

struct HttpHeader {
  std::string name;
  std::string value;
};

struct HttpRequest {
  std::string method = "GET";
  // http://host[:port]/path?query — https is rejected, see http_request().
  std::string url;
  std::vector<HttpHeader> headers;
  std::string body;
  std::size_t timeout_millis = 10000;
  // Response body cap; a larger body is an error rather than an allocation.
  std::size_t max_body_bytes = 16U * 1024U * 1024U;
};

struct HttpResponse {
  int status = 0;
  std::string reason;
  std::vector<HttpHeader> headers;
  std::string body;
};

// Parts of an http:// URL.
struct HttpUrl {
  std::string scheme;  // lower-case, "http" or "https"
  std::string host;
  std::string port;    // decimal text, defaulted when absent
  std::string target;  // path plus query, always starts with '/'
};

// Parses an absolute http(s) URL. IPv6 literals in brackets are not supported
// yet and are reported as kUnsupported.
foundation::Result<HttpUrl> parse_http_url(std::string_view url);

// Plain HTTP/1.1 client: one request, one response, no connection reuse.
// Redirects are not followed and cookies are not stored — callers that need
// those get the status and headers and decide themselves.
//
// https:// is kUnsupported: TLS needs a backend this layer does not ship, and
// silently downgrading to plaintext would be worse than failing.
foundation::Result<HttpResponse> http_request(const HttpRequest& request);

}  // namespace apparch::platform
