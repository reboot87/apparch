#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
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
  // http://host[:port]/path?query or https://... IPv6 literals use brackets,
  // e.g. http://[::1]:8080/. https requires a TLS backend.
  std::string url;
  // TLS settings for https:// targets. Host-name verification defaults on;
  // ca_file empty means the system trust store.
  bool tls_verify_peer = true;
  std::string tls_ca_file;
  std::vector<HttpHeader> headers;
  std::string body;
  std::size_t timeout_millis = 10000;
  // Response body cap; a larger body is an error rather than an allocation.
  std::size_t max_body_bytes = 16U * 1024U * 1024U;
  // Optional HTTP forward proxy. Only http:// proxies are supported; the
  // request target is sent in absolute form, as HTTP/1.1 requires.
  std::string proxy_url;
  // Redirect handling is on by default. A loop or an excessive chain is an
  // error rather than an infinite request stream.
  bool follow_redirects = true;
  int max_redirects = 5;
};

struct HttpResponse {
  int status = 0;
  std::string reason;
  std::vector<HttpHeader> headers;
  std::string body;
  // Set after following redirects. `body` always belongs to final_url.
  std::string final_url;
  std::vector<std::string> redirect_chain;
};

// Parts of an http:// URL. `host` is the bare address without brackets so it
// can be passed straight to tcp_connect().
struct HttpUrl {
  std::string scheme;  // lower-case, "http" or "https"
  std::string host;
  std::string port;    // decimal text, defaulted when absent
  std::string target;  // path plus query, always starts with '/'
};

// A session cookie parsed from Set-Cookie. Max-Age is kept as a monotonic
// deadline in milliseconds; 0 means a session cookie.
struct HttpCookie {
  std::string name;
  std::string value;
  std::string domain;
  std::string path = "/";
  bool host_only = true;
  bool secure = false;
  bool http_only = false;
  std::int64_t expires_at_ms = 0;
};

// Reusable HTTP/1.1 client. One session keeps a small keep-alive connection
// pool and a cookie jar, so a redirect chain and successive requests behave
// like a normal browser session. A session is not thread-safe: give each
// worker its own instance.
class HttpSession final {
 public:
  HttpSession();
  ~HttpSession();

  HttpSession(const HttpSession&) = delete;
  HttpSession& operator=(const HttpSession&) = delete;

  foundation::Result<HttpResponse> request(HttpRequest request);

  // Preloads a cookie (useful when the caller already has one from a config).
  void set_cookie(HttpCookie cookie);
  const std::vector<HttpCookie>& cookies() const;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

// Parses an absolute http(s) URL, including bracketed IPv6 literals.
foundation::Result<HttpUrl> parse_http_url(std::string_view url);

// Parses one Set-Cookie header against the domain that served it.
foundation::Result<HttpCookie> parse_http_cookie(std::string_view header,
                                                 std::string_view host);

// Convenience one-shot request with a fresh session. No cookies or pooled
// connections survive it; use HttpSession when that matters.
//
// https:// is kNotConfigured when no TLS backend is linked, and silently
// downgrading to plaintext is never attempted.
foundation::Result<HttpResponse> http_request(const HttpRequest& request);

}  // namespace apparch::platform
