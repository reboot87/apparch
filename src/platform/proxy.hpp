#pragma once

// Forward-proxy support: HTTP CONNECT, SOCKS5 CONNECT and a deterministic
// subset of PAC.
//
// SOCKS5 follows RFC 1928/1929 with username/password authentication. PAC is
// deliberately *not* a JavaScript interpreter: it understands the common
// FindProxyForURL patterns used by desktop clients (shExpMatch, dnsDomainIs,
// isInNet, isPlainHostName, localHostOrDomainIs, isResolvable and host/url
// comparisons combined with &&, || and !). Unsupported expressions are treated
// as false, and scripts should always end with a plain `return "DIRECT"`.

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

#include "foundation/core/result.hpp"
#include "platform/socket.hpp"

namespace apparch::platform {

enum class ProxyKind { kDirect, kHttp, kSocks5 };

struct ProxyDecision {
  ProxyKind kind = ProxyKind::kDirect;
  // Empty for kDirect; otherwise `http://host:port` or `socks5://host:port`.
  std::string url;
};

struct ProxyCredentials {
  std::string username;
  std::string password;
};

// Parses `http[s]://`, `socks5://` and `socks5h://` proxy URLs, including
// percent-encoded credentials and bracketed IPv6 literals. When `url` has no
// port, 80/443/1080 is supplied from the scheme. The caller decides which
// schemes it accepts.
foundation::Result<Endpoint> parse_proxy_endpoint(
    std::string_view url, ProxyCredentials* credentials = nullptr);

// Lower-case scheme of a proxy URL, without "://".
foundation::Result<std::string> proxy_scheme(std::string_view url);

// Opens a TCP connection to the proxy, performs the SOCKS5 handshake and
// returns a byte channel positioned at the start of the target protocol.
// `target_host` may be a DNS name, an IPv4 literal or a bracket-free IPv6
// literal; domain names are sent unchanged so the proxy performs the lookup.
foundation::Result<std::unique_ptr<TcpConnection>> socks5_connect(
    std::string_view proxy_url, std::string_view target_host,
    std::uint16_t target_port, int timeout_ms);

// Opens a TCP connection to an http:// proxy, performs an HTTP/1.1 CONNECT for
// `target_host:target_port` and returns a byte channel positioned at the start
// of the tunnelled protocol (normally a TLS handshake). Proxy credentials from
// the URL are sent as a Basic Proxy-Authorization header. A non-2xx status is
// an error; the response head is read up to CRLFCRLF and any bytes already
// delivered after it are preserved for the caller through `prefix`.
// `target_host` may be a DNS name, an IPv4 literal or a bracket-free IPv6
// literal; bracketed IPv6 is added for the CONNECT authority line.
foundation::Result<std::unique_ptr<TcpConnection>> http_connect(
    std::string_view proxy_url, std::string_view target_host,
    std::uint16_t target_port, int timeout_ms, std::string* prefix = nullptr);

// Evaluates a PAC script for `url` and `host`. The first matching rule wins,
// and the final return statement is the default. See the file header for the
// supported expression subset.
foundation::Result<ProxyDecision> resolve_pac(std::string_view script,
                                              std::string_view url,
                                              std::string_view host);

// Parses a PAC return value such as
// `PROXY 10.0.0.1:8080; SOCKS5 127.0.0.1:1080; DIRECT` and returns the first
// supported entry.
foundation::Result<ProxyDecision> parse_proxy_return(std::string_view value);

// Reads a local PAC file. `file://` URLs are accepted; no network fetch is
// performed here, so a remote PAC must be downloaded by the caller first.
foundation::Result<std::string> load_pac_file(std::string_view location);

}  // namespace apparch::platform
