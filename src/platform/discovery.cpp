#include "platform/discovery.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "foundation/system/random.hpp"
#include "foundation/text/checksum.hpp"
#include "foundation/text/json.hpp"
#include "foundation/text/string.hpp"

namespace apparch::platform {

using foundation::Error;
using foundation::ErrorCode;
using foundation::Result;

namespace {

constexpr std::array<std::uint8_t, 4> kStunMagic{0x21U, 0x12U, 0xA4U, 0x42U};
constexpr std::uint16_t kStunBindingRequest = 0x0001U;
constexpr std::uint16_t kStunBindingSuccess = 0x0101U;
constexpr std::uint16_t kStunAttrMappedAddress = 0x0001U;
constexpr std::uint16_t kStunAttrXorMappedAddress = 0x0020U;
constexpr std::uint16_t kStunAttrSoftware = 0x8022U;
constexpr char kDiscoveryType[] = "apparch.service";
constexpr char kDiscoveryAlg[] = "hmac-sha256";

Error invalid_error(const char* function, std::string text) {
  return Error(ErrorCode::kInvalidArgument,
               std::string(function) + ": " + std::move(text));
}

Error format_error(const char* function, std::string text) {
  return Error(ErrorCode::kFormat,
               std::string(function) + ": " + std::move(text));
}

Error io_error(const char* function, std::string text) {
  return Error(ErrorCode::kIo, std::string(function) + ": " + std::move(text));
}

std::int64_t now_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

std::int64_t now_unix_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

char hex_digit(unsigned value) noexcept {
  return value < 10U ? static_cast<char>('0' + value)
                     : static_cast<char>('a' + (value - 10U));
}

std::string random_hex(std::size_t byte_count) {
  auto bytes = foundation::secure_random_bytes(byte_count);
  if (!bytes || bytes.value().size() != byte_count) return {};
  std::string out;
  out.reserve(byte_count * 2U);
  for (const std::uint8_t byte : bytes.value()) {
    out.push_back(hex_digit(byte >> 4U));
    out.push_back(hex_digit(byte & 0x0FU));
  }
  return out;
}

std::uint16_t read_u16(const std::uint8_t* data) {
  return static_cast<std::uint16_t>(
      (static_cast<std::uint16_t>(data[0]) << 8U) | data[1]);
}

std::string format_ipv6(const std::uint8_t* bytes) {
  std::string text;
  for (std::size_t i = 0; i < 8U; ++i) {
    if (i > 0U) text += ':';
    const std::uint16_t group = static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(bytes[i * 2U]) << 8U) |
        bytes[i * 2U + 1U]);
    char buffer[8] = {};
    std::snprintf(buffer, sizeof(buffer), "%x", group);
    text += buffer;
  }
  return text;
}

Endpoint decode_stun_address(const std::uint8_t* value, bool xor_address,
                             const std::uint8_t* transaction_id) {
  Endpoint endpoint;
  std::uint16_t port = read_u16(value + 2U);
  if (xor_address) {
    port ^= static_cast<std::uint16_t>(kStunMagic[0]) << 8U |
            static_cast<std::uint16_t>(kStunMagic[1]);
  }
  endpoint.port = port;
  if (value[1] == 1U) {
    for (std::size_t i = 0; i < 4U; ++i) {
      const std::uint8_t byte = xor_address
                                    ? static_cast<std::uint8_t>(value[4U + i] ^
                                                                kStunMagic[i])
                                    : value[4U + i];
      if (i > 0U) endpoint.host += '.';
      endpoint.host += std::to_string(byte);
    }
  } else if (value[1] == 2U) {
    std::array<std::uint8_t, 16> ipv6{};
    for (std::size_t i = 0; i < ipv6.size(); ++i) {
      ipv6[i] = xor_address
                    ? static_cast<std::uint8_t>(
                          value[4U + i] ^
                          (i < 4U ? kStunMagic[i] : transaction_id[i - 4U]))
                    : value[4U + i];
    }
    endpoint.host = format_ipv6(ipv6.data());
  }
  return endpoint;
}

Result<Endpoint> parse_stun_response(const std::uint8_t* data, std::size_t size,
                                     const std::uint8_t* transaction_id) {
  if (size < 20U) return format_error(__func__, "STUN response is too short");
  if (read_u16(data) != kStunBindingSuccess) {
    return format_error(__func__, "unexpected STUN message type");
  }
  if (std::memcmp(data + 4U, kStunMagic.data(), kStunMagic.size()) != 0) {
    return format_error(__func__, "STUN magic cookie mismatch");
  }
  if (std::memcmp(data + 8U, transaction_id, 12U) != 0) {
    return format_error(__func__, "STUN transaction id mismatch");
  }

  std::optional<Endpoint> mapped;
  std::optional<Endpoint> xor_mapped;
  std::size_t offset = 20U;
  while (offset + 4U <= size) {
    const std::uint16_t type = read_u16(data + offset);
    const std::size_t length = read_u16(data + offset + 2U);
    offset += 4U;
    if (length > size - offset) {
      return format_error(__func__, "truncated STUN attribute");
    }
    if (type == kStunAttrMappedAddress && length >= 8U) {
      mapped = decode_stun_address(data + offset, false, transaction_id);
    } else if (type == kStunAttrXorMappedAddress && length >= 8U) {
      xor_mapped = decode_stun_address(data + offset, true, transaction_id);
    }
    const std::size_t padded = (length + 3U) & ~std::size_t{3U};
    if (padded > size - offset) break;
    offset += padded;
  }
  if (xor_mapped) return *xor_mapped;
  if (mapped) return *mapped;
  return format_error(__func__, "STUN response has no mapped address");
}

bool same_service(const ServiceInfo& left, const ServiceInfo& right) {
  return left.service == right.service && left.instance == right.instance &&
         left.endpoint.host == right.endpoint.host &&
         left.endpoint.port == right.endpoint.port;
}

}  // namespace

Result<NatBinding> discover_nat_binding(const Endpoint& stun_server,
                                        int timeout_ms) {
  auto random = foundation::secure_random_bytes(12U);
  if (!random) return random.error();
  if (random.value().size() != 12U) {
    return io_error(__func__, "secure random returned a short transaction id");
  }
  const std::vector<std::uint8_t>& transaction_id = random.value();

  constexpr char software[] = "apparch";
  std::vector<std::uint8_t> request;
  request.reserve(20U + 4U + 8U);
  request.push_back(static_cast<std::uint8_t>(kStunBindingRequest >> 8U));
  request.push_back(static_cast<std::uint8_t>(kStunBindingRequest & 0xFFU));
  request.push_back(0U);
  request.push_back(0U);
  request.insert(request.end(), kStunMagic.begin(), kStunMagic.end());
  request.insert(request.end(), transaction_id.begin(), transaction_id.end());
  request.push_back(static_cast<std::uint8_t>(kStunAttrSoftware >> 8U));
  request.push_back(static_cast<std::uint8_t>(kStunAttrSoftware & 0xFFU));
  request.push_back(static_cast<std::uint8_t>(sizeof(software) - 1U));
  request.push_back(0U);
  request.insert(request.end(), software, software + sizeof(software) - 1U);
  request.push_back(0U);  // 7-byte value padded to a 4-byte boundary.

  auto socket = UdpSocket::bind({"0.0.0.0", 0U});
  if (!socket) return socket.error();
  auto sent = socket.value()->send_to(stun_server, request.data(),
                                      request.size());
  if (!sent) return sent.error();

  const std::int64_t deadline = now_ms() + std::max(1, timeout_ms);
  std::array<char, 1500> buffer{};
  while (now_ms() < deadline) {
    const std::int64_t remaining = deadline - now_ms();
    Endpoint from;
    const IoResult received = socket.value()->receive_from(
        buffer.data(), buffer.size(),
        static_cast<int>(std::min<std::int64_t>(remaining, 60000)), &from);
    if (received.status == IoStatus::kTimeout || received.bytes == 0U) continue;
    auto endpoint = parse_stun_response(
        reinterpret_cast<const std::uint8_t*>(buffer.data()), received.bytes,
        transaction_id.data());
    if (!endpoint) return endpoint.error();
    NatBinding binding;
    binding.local = {"0.0.0.0", socket.value()->port()};
    binding.public_endpoint = endpoint.value();
    return binding;
  }
  return io_error(__func__, "timed out waiting for STUN Binding response");
}

Result<void> punch_udp_endpoint(UdpSocket& socket, const Endpoint& peer,
                                int duration_ms) {
  constexpr char payload[] = "APPARCH-UDP-PUNCH";
  const std::int64_t deadline = now_ms() + std::max(0, duration_ms);
  bool sent_once = false;
  while (now_ms() < deadline || !sent_once) {
    auto sent = socket.send_to(peer, payload, sizeof(payload) - 1U);
    if (!sent) return sent.error();
    sent_once = true;
    if (now_ms() >= deadline) break;
    std::array<char, 512> buffer{};
    Endpoint from;
    socket.receive_from(buffer.data(), buffer.size(), 100, &from);
  }
  return {};
}

Result<std::string> encode_announcement(const ServiceInfo& info,
                                        int ttl_seconds,
                                        std::string_view shared_secret) {
  foundation::JsonValue root = foundation::JsonValue::object();
  root.set("type", foundation::JsonValue(kDiscoveryType));
  root.set("version", foundation::JsonValue(1));
  root.set("service", foundation::JsonValue(info.service));
  root.set("instance", foundation::JsonValue(info.instance));
  root.set("host", foundation::JsonValue(info.endpoint.host));
  root.set("port", foundation::JsonValue(
                       static_cast<std::int64_t>(info.endpoint.port)));
  root.set("ttl", foundation::JsonValue(
                      static_cast<std::int64_t>(std::max(0, ttl_seconds))));
  foundation::JsonValue attributes = foundation::JsonValue::object();
  for (const ServiceAttribute& attribute : info.attributes) {
    attributes.set(attribute.key, foundation::JsonValue(attribute.value));
  }
  root.set("attributes", std::move(attributes));
  if (!shared_secret.empty()) {
    const std::string nonce = random_hex(16U);
    if (nonce.empty()) {
      return io_error(__func__, "secure random failed for discovery nonce");
    }
    root.set("alg", foundation::JsonValue(kDiscoveryAlg));
    root.set("ts", foundation::JsonValue(now_unix_ms()));
    root.set("nonce", foundation::JsonValue(nonce));
    const std::string signed_payload = root.dump();
    root.set("sig", foundation::JsonValue(
                        foundation::hmac_sha256_hex(shared_secret,
                                                    signed_payload)));
  }
  return root.dump();
}

std::string encode_service_announcement(const ServiceInfo& info,
                                        int ttl_seconds,
                                        std::string_view shared_secret) {
  auto encoded = encode_announcement(info, ttl_seconds, shared_secret);
  return encoded ? std::move(encoded).take() : std::string{};
}

Result<ServiceInfo> decode_service_announcement(
    std::string_view datagram, std::string_view shared_secret,
    std::int64_t max_clock_skew_ms) {
  auto parsed = foundation::JsonValue::parse(datagram);
  if (!parsed) return parsed.error();
  const foundation::JsonValue& root = parsed.value();
  if (!root.is_object()) {
    return format_error(__func__, "service announcement must be an object");
  }
  if (root["type"].as_string() != kDiscoveryType ||
      root["version"].as_int() != 1) {
    return format_error(__func__, "unsupported service announcement version");
  }
  ServiceInfo info;
  info.service = root["service"].as_string();
  info.instance = root["instance"].as_string();
  info.endpoint.host = root["host"].as_string();
  const std::int64_t port = root["port"].as_int();
  if (info.service.empty() || info.instance.empty() ||
      info.endpoint.host.empty() || port < 1 || port > 65535) {
    return invalid_error(__func__, "service announcement has invalid fields");
  }
  info.endpoint.port = static_cast<std::uint16_t>(port);
  const foundation::JsonValue& attributes = root["attributes"];
  if (attributes.is_object()) {
    for (const std::string& key : attributes.keys()) {
      info.attributes.push_back(
          {key, attributes[key].as_string()});
    }
  }
  const std::int64_t ttl =
      std::min<std::int64_t>(root["ttl"].as_int(0), 86400);
  info.expires_at_ms = now_ms() + std::max<std::int64_t>(0, ttl) * 1000;

  if (!shared_secret.empty()) {
    const std::string signature = root["sig"].as_string();
    if (signature.size() != 64U ||
        root["alg"].as_string() != kDiscoveryAlg) {
      return format_error(__func__,
                          "service announcement is missing a signature");
    }
    const std::int64_t signed_at = root["ts"].as_int(0);
    const std::string nonce = root["nonce"].as_string();
    if (signed_at <= 0 || nonce.empty()) {
      return format_error(__func__, "signed announcement has invalid freshness");
    }
    const std::int64_t now = now_unix_ms();
    const std::int64_t skew = std::max<std::int64_t>(0, max_clock_skew_ms);
    const std::int64_t delta = now >= signed_at ? now - signed_at
                                                : signed_at - now;
    if (delta > skew) {
      return format_error(__func__, "signed announcement is outside the time window");
    }
    foundation::JsonValue unsigned_root = root;
    unsigned_root.erase("sig");
    const std::string expected = foundation::hmac_sha256_hex(
        shared_secret, unsigned_root.dump());
    if (!foundation::constant_time_equal(signature, expected)) {
      return format_error(__func__, "service announcement signature mismatch");
    }
    info.signed_at_ms = signed_at;
    info.nonce = nonce;
  }
  return info;
}

struct ServiceDiscovery::Impl {
  std::unique_ptr<UdpSocket> socket;
  std::vector<Endpoint> targets;
  std::vector<ServiceInfo> services;
  ServiceDiscoverySecurity security;
  std::map<std::string, std::int64_t> seen_nonces;
};

ServiceDiscovery::ServiceDiscovery() = default;
ServiceDiscovery::~ServiceDiscovery() = default;
ServiceDiscovery::ServiceDiscovery(ServiceDiscovery&&) noexcept = default;
ServiceDiscovery& ServiceDiscovery::operator=(ServiceDiscovery&&) noexcept =
    default;

Result<ServiceDiscovery> ServiceDiscovery::create(
    const Endpoint& bind, std::vector<Endpoint> targets,
    ServiceDiscoverySecurity security) {
  auto socket = UdpSocket::bind(bind);
  if (!socket) return socket.error();
  ServiceDiscovery discovery;
  discovery.impl_ = std::make_unique<Impl>();
  discovery.impl_->socket = std::move(socket).take();
  discovery.impl_->targets = std::move(targets);
  discovery.impl_->security = std::move(security);
  return discovery;
}

void ServiceDiscovery::set_targets(std::vector<Endpoint> targets) {
  if (impl_) impl_->targets = std::move(targets);
}

const std::vector<Endpoint>& ServiceDiscovery::targets() const {
  static const std::vector<Endpoint> empty;
  return impl_ ? impl_->targets : empty;
}

void ServiceDiscovery::set_security(ServiceDiscoverySecurity security) {
  if (!impl_) return;
  impl_->security = std::move(security);
  impl_->seen_nonces.clear();
}

const ServiceDiscoverySecurity& ServiceDiscovery::security() const {
  static const ServiceDiscoverySecurity empty;
  return impl_ ? impl_->security : empty;
}

std::uint16_t ServiceDiscovery::port() const noexcept {
  return impl_ && impl_->socket ? impl_->socket->port() : 0U;
}

Result<void> ServiceDiscovery::announce(const ServiceInfo& info,
                                        int ttl_seconds) {
  if (!impl_ || !impl_->socket) {
    return invalid_error(__func__, "discovery is not open");
  }
  auto datagram = encode_announcement(info, ttl_seconds,
                                      impl_->security.shared_secret);
  if (!datagram) return datagram.error();
  for (const Endpoint& target : impl_->targets) {
    const std::string& payload = datagram.value();
    auto sent = impl_->socket->send_to(target, payload.data(),
                                       payload.size());
    if (!sent) return sent.error();
  }
  return {};
}

Result<std::size_t> ServiceDiscovery::poll(int timeout_ms) {
  if (!impl_ || !impl_->socket) {
    return invalid_error(__func__, "discovery is not open");
  }
  expire();
  std::size_t received_count = 0;
  const std::int64_t deadline = now_ms() + std::max(1, timeout_ms);
  std::array<char, 4096> buffer{};
  while (now_ms() < deadline) {
    const std::int64_t remaining = deadline - now_ms();
    Endpoint from;
    const IoResult received = impl_->socket->receive_from(
        buffer.data(), buffer.size(),
        static_cast<int>(std::min<std::int64_t>(remaining, 60000)), &from);
    if (received.status == IoStatus::kTimeout || received.bytes == 0U) break;
    auto decoded = decode_service_announcement(
        std::string_view(buffer.data(), received.bytes),
        impl_->security.shared_secret, impl_->security.max_clock_skew_ms);
    if (!decoded || decoded.value().expires_at_ms <= now_ms()) continue;
    ServiceInfo announcement = std::move(decoded).take();
    if (!impl_->security.shared_secret.empty()) {
      const std::int64_t replay_now = now_unix_ms();
      const std::int64_t window =
          std::max<std::int64_t>(0, impl_->security.replay_window_ms);
      for (auto it = impl_->seen_nonces.begin();
           it != impl_->seen_nonces.end();) {
        const std::int64_t age = replay_now >= it->second
                                     ? replay_now - it->second
                                     : it->second - replay_now;
        if (age > window) {
          it = impl_->seen_nonces.erase(it);
        } else {
          ++it;
        }
      }
      const std::string key =
          announcement.service + "\n" + announcement.instance + "\n" +
          announcement.nonce;
      if (announcement.nonce.empty() || announcement.signed_at_ms <= 0 ||
          !impl_->seen_nonces.emplace(key, announcement.signed_at_ms).second) {
        continue;
      }
    }
    bool replaced = false;
    for (ServiceInfo& known : impl_->services) {
      if (same_service(known, announcement)) {
        known = std::move(announcement);
        replaced = true;
        break;
      }
    }
    if (!replaced) impl_->services.push_back(std::move(announcement));
    ++received_count;
  }
  expire();
  return received_count;
}

void ServiceDiscovery::expire() {
  if (!impl_) return;
  const std::int64_t now = now_ms();
  std::vector<ServiceInfo> kept;
  kept.reserve(impl_->services.size());
  for (ServiceInfo& info : impl_->services) {
    if (info.expires_at_ms > now) kept.push_back(std::move(info));
  }
  impl_->services = std::move(kept);
}

std::vector<ServiceInfo> ServiceDiscovery::services(
    std::string_view service) const {
  std::vector<ServiceInfo> result;
  if (!impl_) return result;
  for (const ServiceInfo& info : impl_->services) {
    if (service.empty() || info.service == service) result.push_back(info);
  }
  return result;
}

}  // namespace apparch::platform
