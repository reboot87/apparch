#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "foundation/core/result.hpp"
#include "platform/tls.hpp"
#include "platform/websocket.hpp"

namespace apparch::platform {

struct HttpHeader {
  std::string name;
  std::string value;
};

// One text field of a multipart/form-data request. `content_type` is optional;
// when empty no per-part Content-Type header is emitted.
struct HttpFormField {
  std::string name;
  std::string value;
  std::string content_type;
};

// One file part. `data` is byte-safe, so arbitrary binary content is allowed.
// Set `path` instead to stream a file from disk without loading it into memory;
// `data` must then be empty. Streaming is only available through
// HttpSession::request(); encode_multipart_form() rejects path-only parts.
struct HttpFormFile {
  std::string name;
  std::string filename;
  std::string content_type = "application/octet-stream";
  std::string data;
  std::string path;
};

// Parsed view of one multipart part. A part with an empty `filename` is a
// regular field; otherwise it is a file upload.
struct HttpMultipartPart {
  std::string name;
  std::string filename;
  std::string content_type;
  std::string data;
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
  // Optional client certificate for mutual TLS. PEM fields are used by the
  // OpenSSL backend; the PFX fields are used by Windows SChannel.
  std::string tls_cert_file;
  std::string tls_key_file;
  std::string tls_certificate_pfx;
  std::string tls_pfx_password;
  // Optional peer identity pins and revocation policy for https:// requests.
  std::vector<std::string> tls_pinned_certificate_sha256;
  std::vector<std::string> tls_pinned_public_key_sha256;
  std::string tls_crl_file;
  TlsRevocationPolicy tls_revocation_policy = TlsRevocationPolicy::kOff;
  std::vector<HttpHeader> headers;
  std::string body;
  // multipart/form-data parts. When either vector is non-empty, HttpSession
  // builds the body and Content-Type automatically; supplying `body` or a
  // manual Content-Type together with form parts is an error.
  std::vector<HttpFormField> form_fields;
  std::vector<HttpFormFile> form_files;
  // Optional explicit boundary. Must contain only RFC 2046 bchars; a safe
  // random boundary is generated when empty.
  std::string form_boundary;
  // Optional Range request. When enabled, emits `Range: bytes=first-` or
  // `Range: bytes=first-last`; a manual Range header is rejected to avoid
  // ambiguous requests. A 206 response is returned like any other response.
  bool range_enabled = false;
  std::uint64_t range_first = 0;
  std::uint64_t range_last = 0;
  bool range_has_last = false;
  std::size_t timeout_millis = 10000;
  // Response body cap; a larger body is an error rather than an allocation.
  std::size_t max_body_bytes = 16U * 1024U * 1024U;
  // Optional HTTP forward proxy (http:// only). Plain HTTP requests use the
  // absolute-form target; https requests use CONNECT and then handshake end to
  // end through the tunnel. Credentials in the URL are sent as Basic
  // Proxy-Authorization.
  std::string proxy_url;
  // Optional SOCKS5 forward proxy (`socks5://host:port`, credentials allowed).
  // The target is tunnelled with CONNECT, so HTTPS works through SOCKS5.
  std::string socks5_proxy_url;
  // Optional PAC source used when no explicit proxy is set. `pac_script` holds
  // the script text; `pac_file` is read from disk (file:// URLs accepted).
  // Both fields set at once is an error. A PAC decision of DIRECT clears any
  // proxy for that request.
  std::string pac_script;
  std::string pac_file;
  // Redirect handling is on by default. A loop or an excessive chain is an
  // error rather than an infinite request stream.
  bool follow_redirects = true;
  int max_redirects = 5;
  // Opt in to HTTP/2. For https:// the TLS handshake offers ALPN "h2" and
  // fails if the peer does not select it (no silent downgrade to HTTP/1.1);
  // for http:// it uses h2c prior knowledge. The request is sent through
  // Http2Session on a dedicated connection (not pooled with HTTP/1.1).
  // Streaming reads (open_stream) do not support HTTP/2.
  bool http2 = false;
  // RFC 7692 permessage-deflate for WebSocket upgrades (open_websocket only):
  // offers Sec-WebSocket-Extensions and negotiates the response. Ignored by
  // ordinary HTTP requests; a build without the zlib backend sends no offer.
  bool websocket_permessage_deflate = false;
  int websocket_deflate_window_bits = 15;
  bool websocket_deflate_no_context_takeover = false;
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

// Incremental reader for an HTTP response body. Unlike HttpResponse::request,
// which buffers the whole body (capped by max_body_bytes), a stream lets the
// caller consume arbitrarily large responses chunk by chunk with bounded
// memory. Produced by HttpSession::open_stream().
//
// The stream owns its connection: it is closed on destruction and is never
// returned to the session's keep-alive pool, so a session stays usable for
// other requests while a stream is alive. `read()` returns the number of bytes
// written to `dst`; 0 means the body is complete. Errors are returned as a
// Result. Content-Length, chunked and close-delimited bodies are supported.
// Compressed bodies are decoded transparently: Content-Encoding gzip/deflate
// (with the RFC 9110 "deflate" flavor sniffed from the zlib wrapper) and br
// (brotli backend required) are incrementally decompressed inside read(), so
// a caller never sees compressed bytes. Unsupported encodings fail at open
// time; decompression failures fail the stream.
class HttpResponseStream final {
 public:
  HttpResponseStream();
  ~HttpResponseStream();

  HttpResponseStream(const HttpResponseStream&) = delete;
  HttpResponseStream& operator=(const HttpResponseStream&) = delete;
  HttpResponseStream(HttpResponseStream&&) noexcept;
  HttpResponseStream& operator=(HttpResponseStream&&) noexcept;

  // Response head (status, headers, final_url); body is always empty.
  const HttpResponse& response() const;

  // Reads up to `max` bytes into `dst`. Returns 0 at end of body.
  foundation::Result<std::size_t> read(char* dst, std::size_t max);

  bool open() const noexcept;

 private:
  friend class HttpSession;
  struct Impl;
  std::unique_ptr<Impl> impl_;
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

  // Opens an incremental response stream. Redirects are followed up to
  // `HttpRequest::max_redirects`; the returned response carries final_url and
  // redirect_chain. Content-Encoding gzip/deflate/br are decoded transparently
  // inside read() (br requires the brotli backend); unsupported encodings fail
  // at open time. The connection is taken out of the pool until the stream is
  // destroyed. Useful for large downloads where buffering the whole body
  // would exceed max_body_bytes.
  foundation::Result<HttpResponseStream> open_stream(HttpRequest request);

  // Performs the RFC 6455 opening handshake for `request.url` -- "ws://" and
  // "wss://" (mapped to plain/TLS), plain "http(s)://" also accepted -- over
  // the session's usual transport stack: keep-alive pool, TLS with the
  // request's certificate/pinning/revocation options, HTTP CONNECT and
  // SOCKS5 proxies, cookies. The returned WebSocketConnection owns the
  // upgraded connection, which is never returned to the pool. Request
  // method, body and form parts are ignored; extra request headers are
  // forwarded except the managed handshake headers (Host, Connection,
  // Upgrade, Sec-WebSocket-*), Cookie and Content-Length. `key` pins the
  // Sec-WebSocket-Key (a fresh random nonce when empty) so tests can compute
  // the expected Sec-WebSocket-Accept. 3xx responses are followed like any
  // request; anything other than the final 101 fails.
  foundation::Result<WebSocketConnection> open_websocket(
      HttpRequest request, std::string_view key = {});

  // Preloads a cookie (useful when the caller already has one from a config).
  void set_cookie(HttpCookie cookie);
  const std::vector<HttpCookie>& cookies() const;

 private:
  foundation::Result<HttpResponseStream> open_stream_impl(
      HttpRequest request, int hop, std::vector<std::string> redirect_chain);
  foundation::Result<WebSocketConnection> open_websocket_impl(
      HttpRequest request, std::string_view key, int hop);
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

// Parses an absolute http(s) URL, including bracketed IPv6 literals.
foundation::Result<HttpUrl> parse_http_url(std::string_view url);

// Parses one Set-Cookie header against the domain that served it.
foundation::Result<HttpCookie> parse_http_cookie(std::string_view header,
                                                 std::string_view host);

// Serializes form parts into a multipart/form-data body. When `boundary` is
// non-null it receives the boundary actually used, which the caller must put
// in the Content-Type header (see the helpers below).
foundation::Result<std::string> encode_multipart_form(
    const std::vector<HttpFormField>& fields,
    const std::vector<HttpFormFile>& files, std::string* boundary = nullptr,
    std::string_view boundary_override = {});

// Parses a multipart/form-data body. `content_type` is the full header value
// and must carry a boundary parameter. CRLF line endings and a final closing
// delimiter are required, as specified by RFC 2046/7578.
foundation::Result<std::vector<HttpMultipartPart>> decode_multipart_form(
    std::string_view content_type, std::string_view body);

// Builds / parses the `multipart/form-data; boundary=...` Content-Type value.
foundation::Result<std::string> multipart_content_type(
    std::string_view boundary);
foundation::Result<std::string> multipart_boundary(
    std::string_view content_type);

// Convenience one-shot request with a fresh session. No cookies or pooled
// connections survive it; use HttpSession when that matters.
//
// https:// is kNotConfigured when no TLS backend is linked, and silently
// downgrading to plaintext is never attempted.
foundation::Result<HttpResponse> http_request(const HttpRequest& request);

}  // namespace apparch::platform
