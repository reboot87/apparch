#include "application/net_console.hpp"

#include <algorithm>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "foundation/system/config.hpp"
#include "platform/secret_store.hpp"

namespace apparch::application {
namespace {

std::optional<TransportKind> parse_transport(std::string_view token) {
  if (token == to_string(TransportKind::kNone)) return TransportKind::kNone;
  if (token == to_string(TransportKind::kTcpServer)) {
    return TransportKind::kTcpServer;
  }
  if (token == to_string(TransportKind::kTcpClient)) {
    return TransportKind::kTcpClient;
  }
  if (token == to_string(TransportKind::kUdp)) return TransportKind::kUdp;
  if (token == to_string(TransportKind::kPipeServer)) {
    return TransportKind::kPipeServer;
  }
  if (token == to_string(TransportKind::kPipeClient)) {
    return TransportKind::kPipeClient;
  }
  return std::nullopt;
}

// Compatibility with ini files written by the old Win32 view, which stored the
// combo-box index instead of a transport token.
std::optional<TransportKind> legacy_transport(int index) {
  switch (index) {
    case 0: return TransportKind::kTcpServer;
    case 1: return TransportKind::kTcpClient;
    case 2: return TransportKind::kUdp;
    case 3: return TransportKind::kPipeServer;
    case 4: return TransportKind::kPipeClient;
    default: return std::nullopt;
  }
}

bool valid_http_method(std::string_view method) {
  return method == "GET" || method == "POST" || method == "HEAD" ||
         method == "PUT";
}

std::string legacy_http_method(int index) {
  switch (index) {
    case 0: return "GET";
    case 1: return "POST";
    case 2: return "HEAD";
    case 3: return "PUT";
    default: return {};
  }
}

foundation::Error with_context(const char* function, foundation::Error error) {
  error.message = std::string(function) + ": " + std::move(error.message);
  return error;
}

}  // namespace

std::vector<std::string> split_channels(const std::string& text) {
  std::vector<std::string> channels;
  std::size_t start = 0;
  while (start <= text.size()) {
    std::size_t comma = text.find(',', start);
    if (comma == std::string::npos) comma = text.size();
    std::string name = text.substr(start, comma - start);
    // Trim so "lobby, ops" yields two clean names, not " ops".
    std::size_t begin = 0;
    std::size_t end = name.size();
    while (begin < end && (name[begin] == ' ' || name[begin] == '\t')) ++begin;
    while (end > begin && (name[end - 1] == ' ' || name[end - 1] == '\t')) {
      --end;
    }
    name = name.substr(begin, end - begin);
    if (!name.empty() &&
        std::find(channels.begin(), channels.end(), name) == channels.end()) {
      channels.push_back(std::move(name));
    }
    if (comma == text.size()) break;
    start = comma + 1;
  }
  return channels;
}

foundation::Result<NetConsoleSettings> load_net_console_settings(
    const std::filesystem::path& path) {
  foundation::Result<foundation::Config> loaded = foundation::Config::load(path);
  if (!loaded) {
    return foundation::Result<NetConsoleSettings>(
        with_context(__func__, loaded.error()));
  }
  const foundation::Config& config = loaded.value();
  NetConsoleSettings settings;

  std::optional<TransportKind> transport =
      parse_transport(config.get("transport", ""));
  if (!transport) {
    const auto legacy = config.get_int("transport");
    if (legacy && legacy.value() >= 0 && legacy.value() <= 5) {
      transport = legacy_transport(static_cast<int>(legacy.value()));
    }
  }
  if (transport) settings.transport = transport.value();

  settings.host = config.get("host", settings.host);
  settings.port = config.get("port", settings.port);
  settings.name = config.get("name", settings.name);
  settings.channel = config.get("channel", settings.channel);
  settings.token = config.get("token", settings.token);

  std::string method = config.get("http_method", "");
  if (!valid_http_method(method)) {
    const auto legacy = config.get_int("http_method");
    if (legacy && legacy.value() >= 0 && legacy.value() <= 3) {
      method = legacy_http_method(static_cast<int>(legacy.value()));
    }
  }
  if (valid_http_method(method)) settings.http_method = method;
  settings.http_url = config.get("http_url", settings.http_url);

  const auto tls_enable = config.get_bool("tls_enable");
  if (tls_enable) settings.tls_enable = tls_enable.value();
  const auto tls_verify = config.get_bool("tls_verify");
  if (tls_verify) settings.tls_verify = tls_verify.value();

  settings.tls_ca = config.get("tls_ca", settings.tls_ca);
  settings.tls_cert = config.get("tls_cert", settings.tls_cert);
  settings.tls_key = config.get("tls_key", settings.tls_key);
  settings.tls_server = config.get("tls_server", settings.tls_server);
  settings.tls_pfx_file = config.get("tls_pfx_file", settings.tls_pfx_file);

  // Never read a clear-text password when a protected one is available. If an
  // older ini still has the plaintext key, migrate it in memory; the next save
  // rewrites the file without that key.
  const std::string protected_password =
      config.get("tls_pfx_password_protected", "");
  if (!protected_password.empty()) {
    auto unlocked = platform::unprotect_secret(protected_password);
    if (unlocked) settings.tls_pfx_password = unlocked.value();
  } else {
    settings.tls_pfx_password =
        config.get("tls_pfx_password", settings.tls_pfx_password);
  }
  return settings;
}

foundation::Result<void> save_net_console_settings(
    const std::filesystem::path& path, const NetConsoleSettings& settings) {
  foundation::Config config;
  config.set("transport", to_string(settings.transport));
  config.set("host", settings.host);
  config.set("port", settings.port);
  config.set("name", settings.name);
  config.set("channel", settings.channel);
  config.set("token", settings.token);
  config.set("http_method", settings.http_method);
  config.set("http_url", settings.http_url);
  config.set("tls_enable", settings.tls_enable ? "1" : "0");
  config.set("tls_verify", settings.tls_verify ? "1" : "0");
  config.set("tls_ca", settings.tls_ca);
  config.set("tls_cert", settings.tls_cert);
  config.set("tls_key", settings.tls_key);
  config.set("tls_server", settings.tls_server);
  config.set("tls_pfx_file", settings.tls_pfx_file);
  if (!settings.tls_pfx_password.empty()) {
    auto protected_password =
        platform::protect_secret(settings.tls_pfx_password);
    if (protected_password) {
      config.set("tls_pfx_password_protected", protected_password.value());
    } else if (!protected_password.error().is(
                   foundation::ErrorCode::kUnsupported)) {
      return foundation::Result<void>(
          with_context(__func__, protected_password.error()));
    }
    // Platforms without an OS store simply do not persist the password.
  }

  const foundation::Result<void> saved = config.save(path);
  if (!saved) {
    return foundation::Result<void>(with_context(__func__, saved.error()));
  }
  return {};
}

}  // namespace apparch::application
