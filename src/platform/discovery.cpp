#include "platform/discovery.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <deque>
#include <map>
#include <optional>
#include <set>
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
constexpr std::uint16_t kStunAttrUsername = 0x0006U;
constexpr std::uint16_t kStunAttrMessageIntegrity = 0x0008U;
constexpr std::uint16_t kStunAttrErrorCode = 0x0009U;
constexpr std::uint16_t kStunAttrChannelNumber = 0x000CU;
constexpr std::uint16_t kStunAttrLifetime = 0x000DU;
constexpr std::uint16_t kStunAttrXorPeerAddress = 0x0012U;
constexpr std::uint16_t kStunAttrData = 0x0013U;
constexpr std::uint16_t kStunAttrRealm = 0x0014U;
constexpr std::uint16_t kStunAttrNonce = 0x0015U;
constexpr std::uint16_t kStunAttrXorRelayedAddress = 0x0016U;
constexpr std::uint16_t kStunAttrRequestedTransport = 0x0019U;
constexpr std::uint16_t kStunAttrConnectionId = 0x002AU;
constexpr std::uint16_t kTurnAllocate = 0x0003U;
constexpr std::uint16_t kTurnAllocateSuccess = 0x0103U;
constexpr std::uint16_t kTurnRefresh = 0x0004U;
constexpr std::uint16_t kTurnRefreshSuccess = 0x0104U;
constexpr std::uint16_t kTurnCreatePermission = 0x0008U;
constexpr std::uint16_t kTurnCreatePermissionSuccess = 0x0108U;
constexpr std::uint16_t kTurnChannelBind = 0x0009U;
constexpr std::uint16_t kTurnChannelBindSuccess = 0x0109U;
constexpr std::uint16_t kTurnConnect = 0x000AU;
constexpr std::uint16_t kTurnConnectSuccess = 0x010AU;
constexpr std::uint16_t kTurnConnectionBind = 0x000BU;
constexpr std::uint16_t kTurnConnectionBindSuccess = 0x010BU;
constexpr std::uint16_t kTurnConnectionAttempt = 0x000CU;
constexpr std::uint16_t kTurnSendIndication = 0x0016U;
constexpr std::uint16_t kTurnDataIndication = 0x0017U;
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

int hex_value(char ch) noexcept {
  if (ch >= '0' && ch <= '9') return ch - '0';
  if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
  if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
  return -1;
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

Result<std::array<std::uint8_t, 12>> turn_transaction_id(
    const char* function) {
  auto random = foundation::secure_random_bytes(12U);
  if (!random || random.value().size() != 12U) {
    return io_error(function,
                    "secure random returned a short TURN transaction id");
  }
  std::array<std::uint8_t, 12> txid{};
  std::copy(random.value().begin(), random.value().end(), txid.begin());
  return txid;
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

struct StunAttribute {
  std::uint16_t type = 0U;
  std::string_view value;
};

struct StunResponse {
  std::uint16_t type = 0U;
  std::vector<std::uint8_t> data;
};

void set_u16(std::vector<std::uint8_t>* out, std::size_t offset,
             std::uint16_t value) {
  (*out)[offset] = static_cast<std::uint8_t>(value >> 8U);
  (*out)[offset + 1U] = static_cast<std::uint8_t>(value & 0xFFU);
}

void append_stun_attribute(std::vector<std::uint8_t>* out,
                           std::uint16_t type, std::string_view value) {
  out->push_back(0U);
  out->push_back(0U);
  set_u16(out, out->size() - 2U, type);
  out->push_back(0U);
  out->push_back(0U);
  set_u16(out, out->size() - 2U,
          static_cast<std::uint16_t>(value.size()));
  const std::size_t begin = out->size();
  out->insert(out->end(), value.begin(), value.end());
  while ((out->size() - begin) % 4U != 0U) out->push_back(0U);
}

std::vector<std::uint8_t> stun_message(
    std::uint16_t type, const std::array<std::uint8_t, 12>& transaction_id) {
  std::vector<std::uint8_t> message(20U, 0U);
  set_u16(&message, 0U, type);
  std::copy(kStunMagic.begin(), kStunMagic.end(), message.begin() + 4U);
  std::copy(transaction_id.begin(), transaction_id.end(),
            message.begin() + 8U);
  return message;
}

void finalize_stun(std::vector<std::uint8_t>* message) {
  set_u16(message, 2U,
          static_cast<std::uint16_t>(message->size() - 20U));
}

Result<std::vector<StunAttribute>> parse_stun_attributes(
    const std::uint8_t* data, std::size_t size) {
  if (size < 20U) return format_error(__func__, "STUN message is too short");
  std::vector<StunAttribute> attributes;
  std::size_t offset = 20U;
  while (offset + 4U <= size) {
    const std::uint16_t type = read_u16(data + offset);
    const std::size_t length = read_u16(data + offset + 2U);
    offset += 4U;
    if (length > size - offset) {
      return format_error(__func__, "truncated STUN attribute");
    }
    attributes.push_back({type, std::string_view(
                                    reinterpret_cast<const char*>(data + offset),
                                    length)});
    const std::size_t padded = (length + 3U) & ~std::size_t{3U};
    if (padded > size - offset) break;
    offset += padded;
  }
  return attributes;
}

std::string_view find_stun_attribute(
    const std::vector<StunAttribute>& attributes, std::uint16_t type) {
  for (const StunAttribute& attribute : attributes) {
    if (attribute.type == type) return attribute.value;
  }
  return {};
}

std::string connection_id_attribute(std::uint32_t id) {
  std::string value(4U, '\0');
  value[0] = static_cast<char>((id >> 24U) & 0xFFU);
  value[1] = static_cast<char>((id >> 16U) & 0xFFU);
  value[2] = static_cast<char>((id >> 8U) & 0xFFU);
  value[3] = static_cast<char>(id & 0xFFU);
  return value;
}

std::optional<std::uint32_t> parse_connection_id(std::string_view value) {
  if (value.size() != 4U) return std::nullopt;
  const auto* bytes = reinterpret_cast<const std::uint8_t*>(value.data());
  return (static_cast<std::uint32_t>(bytes[0]) << 24U) |
         (static_cast<std::uint32_t>(bytes[1]) << 16U) |
         (static_cast<std::uint32_t>(bytes[2]) << 8U) |
         static_cast<std::uint32_t>(bytes[3]);
}

bool has_stun_magic(const std::uint8_t* data, std::size_t size) {
  return size >= 20U && (data[0] & 0xC0U) == 0U &&
         std::memcmp(data + 4U, kStunMagic.data(), kStunMagic.size()) == 0;
}

bool parse_ipv4_text(std::string_view text, std::uint8_t* bytes) {
  std::size_t start = 0U;
  for (std::size_t part = 0U; part < 4U; ++part) {
    const std::size_t dot = text.find('.', start);
    const std::string_view segment =
        dot == std::string_view::npos ? text.substr(start)
                                      : text.substr(start, dot - start);
    if (segment.empty() || segment.size() > 3U) return false;
    unsigned value = 0U;
    for (const char ch : segment) {
      if (ch < '0' || ch > '9') return false;
      value = value * 10U + static_cast<unsigned>(ch - '0');
    }
    if (value > 255U) return false;
    bytes[part] = static_cast<std::uint8_t>(value);
    if (dot == std::string_view::npos) return part == 3U;
    start = dot + 1U;
  }
  return false;
}

// Parses a textual IPv6 address (with at most one "::") into 16 bytes. IPv4
// mapped tails are not needed for TURN peer literals and are left unsupported.
bool parse_ipv6_text(std::string_view text, std::uint8_t* out) {
  if (out == nullptr || text.empty()) return false;
  std::array<std::uint16_t, 8> groups{};
  const std::size_t compressed = text.find("::");
  if (compressed != std::string_view::npos &&
      text.find("::", compressed + 2U) != std::string_view::npos) {
    return false;
  }
  auto parse_group = [](std::string_view part, std::uint16_t* value) {
    if (part.empty() || part.size() > 4U) return false;
    unsigned result = 0U;
    for (const char ch : part) {
      const int digit = hex_value(ch);
      if (digit < 0) return false;
      result = result * 16U + static_cast<unsigned>(digit);
    }
    *value = static_cast<std::uint16_t>(result);
    return true;
  };

  std::size_t left_count = 0U;
  std::size_t right_count = 0U;
  if (compressed == std::string_view::npos) {
    std::size_t start = 0U;
    for (;;) {
      const std::size_t colon = text.find(':', start);
      const std::string_view part =
          text.substr(start, colon == std::string_view::npos
                                 ? std::string_view::npos
                                 : colon - start);
      if (!parse_group(part, &groups[left_count++])) return false;
      if (colon == std::string_view::npos) break;
      start = colon + 1U;
    }
    if (left_count != 8U) return false;
  } else {
    const std::string_view left = text.substr(0U, compressed);
    const std::string_view right = text.substr(compressed + 2U);
    std::size_t start = 0U;
    if (!left.empty()) {
      for (;;) {
        const std::size_t colon = left.find(':', start);
        const std::string_view part =
            left.substr(start, colon == std::string_view::npos
                                   ? std::string_view::npos
                                   : colon - start);
        if (!parse_group(part, &groups[left_count++])) return false;
        if (colon == std::string_view::npos) break;
        start = colon + 1U;
      }
    }
    start = 0U;
    std::array<std::uint16_t, 8> right_groups{};
    if (!right.empty()) {
      for (;;) {
        const std::size_t colon = right.find(':', start);
        const std::string_view part =
            right.substr(start, colon == std::string_view::npos
                                    ? std::string_view::npos
                                    : colon - start);
        if (!parse_group(part, &right_groups[right_count++])) return false;
        if (right_count == 8U) return false;
        if (colon == std::string_view::npos) break;
        start = colon + 1U;
      }
    }
    if (left_count + right_count >= 8U) return false;
    for (std::size_t i = 0U; i < right_count; ++i) {
      groups[8U - right_count + i] = right_groups[i];
    }
  }
  for (std::size_t i = 0U; i < groups.size(); ++i) {
    out[i * 2U] = static_cast<std::uint8_t>(groups[i] >> 8U);
    out[i * 2U + 1U] = static_cast<std::uint8_t>(groups[i] & 0xFFU);
  }
  return true;
}

std::vector<std::uint8_t> encode_xor_address(
    const Endpoint& endpoint, const std::array<std::uint8_t, 12>& transaction_id) {
  const std::uint16_t xor_port = static_cast<std::uint16_t>(
      endpoint.port ^ (static_cast<std::uint16_t>(kStunMagic[0]) << 8U |
                       static_cast<std::uint16_t>(kStunMagic[1])));
  std::array<std::uint8_t, 4> ipv4{};
  if (parse_ipv4_text(endpoint.host, ipv4.data())) {
    std::vector<std::uint8_t> value(8U, 0U);
    value[1] = 1U;
    set_u16(&value, 2U, xor_port);
    for (std::size_t i = 0U; i < ipv4.size(); ++i) {
      value[4U + i] = static_cast<std::uint8_t>(ipv4[i] ^ kStunMagic[i]);
    }
    return value;
  }
  std::array<std::uint8_t, 16> ipv6{};
  if (parse_ipv6_text(endpoint.host, ipv6.data())) {
    std::vector<std::uint8_t> value(20U, 0U);
    value[1] = 2U;
    set_u16(&value, 2U, xor_port);
    for (std::size_t i = 0U; i < ipv6.size(); ++i) {
      const std::uint8_t mask =
          i < 4U ? kStunMagic[i] : transaction_id[i - 4U];
      value[4U + i] = static_cast<std::uint8_t>(ipv6[i] ^ mask);
    }
    return value;
  }
  return {};
}

std::string long_term_key(std::string_view username, std::string_view realm,
                          std::string_view password) {
  std::string material(username);
  material += ':';
  material += realm;
  material += ':';
  material += password;
  const foundation::Md5Digest digest = foundation::md5(material);
  return std::string(reinterpret_cast<const char*>(digest.bytes.data()),
                     digest.bytes.size());
}

void append_message_integrity(std::vector<std::uint8_t>* message,
                              std::string_view key) {
  set_u16(message, 2U,
          static_cast<std::uint16_t>(message->size() - 20U + 24U));
  const foundation::Sha1Digest mac = foundation::hmac_sha1(
      key, std::string_view(reinterpret_cast<const char*>(message->data()),
                            message->size()));
  std::string value(reinterpret_cast<const char*>(mac.bytes.data()),
                    mac.bytes.size());
  append_stun_attribute(message, kStunAttrMessageIntegrity, value);
}

void append_long_term_auth(std::vector<std::uint8_t>* message,
                           const TurnOptions& options,
                           std::string_view realm, std::string_view nonce,
                           std::string_view key) {
  append_stun_attribute(message, kStunAttrUsername, options.username);
  append_stun_attribute(message, kStunAttrRealm, realm);
  append_stun_attribute(message, kStunAttrNonce, nonce);
  append_message_integrity(message, key);
}

bool verify_message_integrity(const StunResponse& response,
                              std::string_view key) {
  auto attributes = parse_stun_attributes(response.data.data(),
                                          response.data.size());
  if (!attributes) return false;
  std::size_t integrity_offset = 0U;
  std::size_t offset = 20U;
  const std::uint8_t* data = response.data.data();
  while (offset + 4U <= response.data.size()) {
    const std::uint16_t type = read_u16(data + offset);
    const std::size_t length = read_u16(data + offset + 2U);
    if (type == kStunAttrMessageIntegrity) {
      integrity_offset = offset;
      break;
    }
    const std::size_t padded = (length + 3U) & ~std::size_t{3U};
    if (padded > response.data.size() - offset - 4U) return false;
    offset += 4U + padded;
  }
  if (integrity_offset == 0U || integrity_offset + 24U > response.data.size()) {
    return false;
  }
  // RFC 8489 requires the header length used by MESSAGE-INTEGRITY to cover
  // the integrity attribute itself but not attributes that follow it (for
  // example FINGERPRINT). Rebuild that length from the attribute offset so a
  // server appending extra attributes cannot break verification.
  std::vector<std::uint8_t> mac_input(
      response.data.begin(), response.data.begin() + integrity_offset);
  set_u16(&mac_input, 2U,
          static_cast<std::uint16_t>(integrity_offset - 20U + 24U));
  const foundation::Sha1Digest expected = foundation::hmac_sha1(
      key, std::string_view(reinterpret_cast<const char*>(mac_input.data()),
                            mac_input.size()));
  return std::memcmp(expected.bytes.data(), data + integrity_offset + 4U,
                     expected.bytes.size()) == 0;
}

int parse_error_code(std::string_view value) {
  if (value.size() < 4U) return 0;
  const auto* bytes = reinterpret_cast<const std::uint8_t*>(value.data());
  return static_cast<int>((bytes[2] & 0x07U) * 100U + bytes[3]);
}

bool same_endpoint(const Endpoint& left, const Endpoint& right) {
  return left.host == right.host && left.port == right.port;
}

// A frame on the client-to-server leg. Over UDP a frame is one datagram. Over
// TCP the STUN message length (or ChannelData length + 4) delimits it; TURN
// does not add the RFC 4571 two-byte prefix (RFC 8656 §12.5, RFC 8489 §6.2.2).
struct TurnFrame {
  std::vector<std::uint8_t> data;
};

bool is_turn_channel_data(const std::uint8_t* data) {
  return data[0] >= 0x40U && data[0] <= 0x4FU;
}

std::size_t turn_frame_length(const std::uint8_t* data, bool stream) {
  if (is_turn_channel_data(data)) {
    const std::size_t length = read_u16(data + 2U);
    return stream ? ((4U + length + 3U) & ~std::size_t{3U}) : 4U + length;
  }
  if ((data[0] & 0xC0U) != 0U) return 0U;
  const std::size_t length = read_u16(data + 2U);
  return 20U + ((length + 3U) & ~std::size_t{3U});
}

class TurnTransport {
 public:
  TurnTransport(std::unique_ptr<UdpSocket> udp,
                std::unique_ptr<TcpConnection> tcp,
                std::unique_ptr<TlsChannel> tls,
                std::unique_ptr<DtlsSession> dtls, Endpoint server,
                bool stream)
      : udp_(std::move(udp)),
        tcp_(std::move(tcp)),
        tls_(std::move(tls)),
        dtls_(std::move(dtls)),
        server_(std::move(server)),
        stream_(stream) {}

  bool open() const {
    return udp_ != nullptr || tcp_ != nullptr || tls_ != nullptr ||
           dtls_ != nullptr;
  }

  Result<void> send(const std::vector<std::uint8_t>& message) {
    if (dtls_) {
      const std::string_view payload(
          reinterpret_cast<const char*>(message.data()), message.size());
      auto sent = dtls_->send(payload);
      if (!sent) return sent.error();
      return {};
    }
    if (udp_) {
      auto sent = udp_->send_to(server_, message.data(), message.size());
      if (!sent) return sent.error();
      if (sent.value() != message.size()) {
        return io_error(__func__, "short TURN datagram write");
      }
      return {};
    }
    if (!tcp_ && !tls_) return io_error(__func__, "TURN transport is not open");
    std::vector<std::uint8_t> wire(message);
    if (is_turn_channel_data(wire.data())) {
      while (wire.size() % 4U != 0U) wire.push_back(0U);
    }
    if (tls_) {
      auto sent = tls_->send(wire.data(), wire.size());
      if (!sent) return sent.error();
      if (sent.value() != wire.size()) {
        return io_error(__func__, "short TURN TLS write");
      }
      return {};
    }
    auto sent = tcp_->send(wire.data(), wire.size());
    if (!sent) return sent.error();
    if (sent.value() != wire.size()) {
      return io_error(__func__, "short TURN stream write");
    }
    return {};
  }

  Result<std::optional<TurnFrame>> wait_frame(int timeout_ms) {
    const std::int64_t deadline = now_ms() + std::max(1, timeout_ms);
    while (now_ms() < deadline) {
      if (auto frame = poll_frame()) return frame;
      const int remaining = static_cast<int>(
          std::min<std::int64_t>(deadline - now_ms(), 60000));
      if (remaining <= 0) break;
      const IoResult received = read_more(remaining);
      if (received.status == IoStatus::kClosed) {
        if (!read_error_.empty()) return io_error(__func__, read_error_);
        return io_error(__func__, "TURN transport closed");
      }
    }
    return std::optional<TurnFrame>{};
  }

  Result<StunResponse> request(const std::vector<std::uint8_t>& message,
                               const std::array<std::uint8_t, 12>& txid,
                               int timeout_ms) {
    auto sent = send(message);
    if (!sent) return sent.error();
    const std::int64_t deadline = now_ms() + std::max(1, timeout_ms);
    // Non-matching frames (e.g. relayed Data/ChannelData arriving during a
    // CreatePermission/Refresh transaction) must NOT be pushed straight back
    // onto pending_ during the loop: poll_frame() reads pending_.front(), so
    // doing so would spin on that same frame forever and starve the response
    // still waiting on the transport. Defer them aside and restore order on
    // exit.
    std::deque<TurnFrame> deferred;
    auto restore_deferred = [&]() {
      std::deque<TurnFrame> merged = std::move(deferred);
      for (TurnFrame& f : pending_) merged.push_back(std::move(f));
      pending_ = std::move(merged);
    };
    // RFC 8656 section 7.2.1 / RFC 5389 section 7.2.1: UDP transactions must
    // be retransmitted over an exponentially backed off RTO while the total
    // transaction time stays within `timeout_ms`. Stream/DTLS transports have
    // their own reliability layer and do not duplicate requests here.
    const bool retransmit = !stream_ && dtls_ == nullptr;
    std::int64_t rto =
        std::min<std::int64_t>(500, std::max<std::int64_t>(50, timeout_ms / 4));
    std::int64_t next_retransmit = now_ms() + rto;
    int retransmits = 0;
    while (now_ms() < deadline) {
      const std::int64_t slice =
          std::min(deadline, retransmit ? next_retransmit : deadline) - now_ms();
      const int remaining = static_cast<int>(std::min<std::int64_t>(
          std::max<std::int64_t>(1, slice), 60000));
      auto waited = wait_frame(remaining);
      if (!waited) {
        restore_deferred();
        return waited.error();
      }
      if (!waited.value().has_value()) {
        if (retransmit && now_ms() < deadline &&
            now_ms() >= next_retransmit && retransmits < 8) {
          auto retry = send(message);
          if (!retry) {
            restore_deferred();
            return retry.error();
          }
          ++retransmits;
          rto = std::min<std::int64_t>(rto * 2, timeout_ms);
          next_retransmit = now_ms() + rto;
          continue;
        }
        restore_deferred();
        return io_error(__func__, "timed out waiting for TURN response");
      }
      TurnFrame candidate = std::move(waited.value().value());
      const auto* data = candidate.data.data();
      const bool stun = candidate.data.size() >= 20U &&
                        (data[0] & 0xC0U) == 0U &&
                        std::memcmp(data + 4U, kStunMagic.data(),
                                    kStunMagic.size()) == 0;
      if (stun && std::memcmp(data + 8U, txid.data(), txid.size()) == 0) {
        StunResponse response;
        response.type = read_u16(data);
        response.data = std::move(candidate.data);
        restore_deferred();
        return response;
      }
      deferred.push_back(std::move(candidate));
    }
    restore_deferred();
    return io_error(__func__, "timed out waiting for TURN response");
  }

 private:
  std::optional<TurnFrame> poll_frame() {
    if (!pending_.empty()) {
      TurnFrame frame = std::move(pending_.front());
      pending_.pop_front();
      return frame;
    }
    if (!stream_) return std::nullopt;
    while (buffer_.size() >= 2U) {
      if (buffer_.size() >= 8U &&
          std::memcmp(buffer_.data() + 4U, kStunMagic.data(),
                      kStunMagic.size()) != 0 &&
          !is_turn_channel_data(buffer_.data())) {
        buffer_.erase(buffer_.begin());
        continue;
      }
      const std::size_t length = turn_frame_length(buffer_.data(), true);
      if (length == 0U) {
        buffer_.erase(buffer_.begin());
        continue;
      }
      if (buffer_.size() < length) return std::nullopt;
      TurnFrame frame;
      frame.data.assign(buffer_.begin(), buffer_.begin() + length);
      buffer_.erase(buffer_.begin(), buffer_.begin() + length);
      return frame;
    }
    return std::nullopt;
  }

  IoResult read_more(int timeout_ms) {
    read_error_.clear();
    std::array<char, 4096> buffer{};
    if (dtls_) {
      auto received = dtls_->receive(timeout_ms);
      if (!received) {
        read_error_ = received.error().message;
        return {IoStatus::kClosed, 0U};
      }
      if (!received.value().has_value() || received.value()->empty()) {
        return {IoStatus::kTimeout, 0U};
      }
      const std::string& payload = received.value().value();
      TurnFrame frame;
      frame.data.assign(payload.begin(), payload.end());
      pending_.push_back(std::move(frame));
      return {IoStatus::kOk, payload.size()};
    }
    if (udp_) {
      Endpoint from;
      const IoResult received = udp_->receive_from(
          buffer.data(), buffer.size(), timeout_ms, &from);
      if (received.status != IoStatus::kOk || received.bytes == 0U) {
        return received;
      }
      if (!same_endpoint(from, server_)) return {IoStatus::kTimeout, 0U};
      // UDP datagrams are already framed; some fake servers leave the STUN
      // length field at zero, so keep the whole datagram instead of slicing it.
      const auto* data = reinterpret_cast<const std::uint8_t*>(buffer.data());
      TurnFrame frame;
      frame.data.assign(data, data + received.bytes);
      pending_.push_back(std::move(frame));
      return received;
    }
    if (!tcp_ && !tls_) return {IoStatus::kClosed, 0U};
    const IoResult received =
        tls_ ? tls_->receive(buffer.data(), buffer.size(), timeout_ms)
             : tcp_->receive(buffer.data(), buffer.size(), timeout_ms);
    if (received.status == IoStatus::kOk && received.bytes > 0U) {
      buffer_.insert(buffer_.end(), buffer.data(),
                     buffer.data() + received.bytes);
    }
    return received;
  }

  // Member order matters: dtls_ must be destroyed before udp_ because the
  // DtlsSession keeps a non-owning pointer to the socket.
  std::unique_ptr<UdpSocket> udp_;
  std::unique_ptr<TcpConnection> tcp_;
  std::unique_ptr<TlsChannel> tls_;
  std::unique_ptr<DtlsSession> dtls_;
  Endpoint server_;
  bool stream_ = false;
  std::vector<std::uint8_t> buffer_;
  std::deque<TurnFrame> pending_;
  std::string read_error_;
};

// Wraps a bound RFC 6062 client data connection. Bytes that arrived in the same
// read as the ConnectionBind response (raw application data from the peer) are
// prefixed ahead of the channel. The prefix is only visible to receive(), not
// to io_descriptor(), so callers should consume this channel with receive()
// rather than an IoReactor.
class TurnDataChannel final : public ByteChannel {
 public:
  TurnDataChannel(std::unique_ptr<ByteChannel> base, std::string prefix)
      : base_(std::move(base)), prefix_(std::move(prefix)) {}

  Result<std::size_t> send(const void* data, std::size_t size) override {
    return base_->send(data, size);
  }
  IoResult try_send(const void* data, std::size_t size) override {
    return base_->try_send(data, size);
  }
  IoResult receive(void* data, std::size_t capacity, int timeout_ms) override {
    if (capacity == 0U) return {IoStatus::kOk, 0U};
    if (!prefix_.empty()) {
      const std::size_t count = std::min(capacity, prefix_.size());
      std::memcpy(data, prefix_.data(), count);
      prefix_.erase(0U, count);
      return {IoStatus::kOk, count};
    }
    return base_->receive(data, capacity, timeout_ms);
  }
  void close() override { base_->close(); }
  bool closed() const override { return base_->closed(); }
  std::string peer_text() const override { return base_->peer_text(); }
  IoDescriptor io_descriptor() const noexcept override {
    return base_->io_descriptor();
  }

 private:
  std::unique_ptr<ByteChannel> base_;
  std::string prefix_;
};

// Opens a fresh TCP/TLS connection to the TURN server (RFC 6062 §4.3 requires
// a different local transport address than the control connection) and completes
// the ConnectionBind handshake. STUN framing stops at the response boundary;
// everything after it belongs to the raw data connection.
Result<std::unique_ptr<ByteChannel>> bind_turn_data_connection(
    const Endpoint& server, const TurnOptions& options, std::string_view realm,
    std::string& nonce, std::string_view key, std::uint32_t connection_id,
    const char* function) {
  if (options.client_transport != TurnClientTransport::kTcp &&
      options.client_transport != TurnClientTransport::kTls) {
    return invalid_error(function,
                         "TCP relay requires a TCP or TLS control connection");
  }
  auto connected = tcp_connect(server, options.timeout_ms);
  if (!connected) return connected.error();
  std::unique_ptr<ByteChannel> base;
  if (options.client_transport == TurnClientTransport::kTls) {
    TlsOptions tls_options = options.tls;
    if (tls_options.server_name.empty()) tls_options.server_name = server.host;
    auto wrapped = tls_wrap_client(std::move(connected).take(), tls_options);
    if (!wrapped) return wrapped.error();
    base = std::move(wrapped).take();
  } else {
    base = std::move(connected).take();
  }

  for (int attempt = 0; attempt < 2; ++attempt) {
    auto txid = turn_transaction_id(function);
    if (!txid) return txid.error();
    std::vector<std::uint8_t> message =
        stun_message(kTurnConnectionBind, txid.value());
    append_stun_attribute(&message, kStunAttrConnectionId,
                          connection_id_attribute(connection_id));
    append_long_term_auth(&message, options, realm, nonce, key);
    finalize_stun(&message);
    auto sent = base->send(message.data(), message.size());
    if (!sent) return sent.error();
    if (sent.value() != message.size()) {
      return io_error(function, "short TURN ConnectionBind write");
    }

    std::vector<std::uint8_t> buffer;
    std::size_t frame_length = 0U;
    const std::int64_t deadline = now_ms() + std::max(1, options.timeout_ms);
    while (now_ms() < deadline) {
      if (buffer.size() >= 20U) {
        if (!has_stun_magic(buffer.data(), buffer.size())) {
          return format_error(
              function, "TURN ConnectionBind response has a bad magic cookie");
        }
        frame_length =
            20U + ((read_u16(buffer.data() + 2U) + 3U) & ~std::size_t{3U});
        if (buffer.size() >= frame_length) break;
      }
      const int remaining = static_cast<int>(
          std::min<std::int64_t>(deadline - now_ms(), 60000));
      if (remaining <= 0) break;
      std::array<char, 4096> chunk{};
      const IoResult received =
          base->receive(chunk.data(), chunk.size(), remaining);
      if (received.status == IoStatus::kClosed) {
        return io_error(function, "TURN ConnectionBind connection closed");
      }
      if (received.status == IoStatus::kOk && received.bytes > 0U) {
        buffer.insert(buffer.end(), chunk.data(),
                      chunk.data() + received.bytes);
      }
    }
    if (frame_length == 0U || buffer.size() < frame_length) {
      return io_error(function,
                      "timed out waiting for TURN ConnectionBind response");
    }
    StunResponse response;
    response.type = read_u16(buffer.data());
    response.data.assign(buffer.begin(), buffer.begin() + frame_length);
    if (std::memcmp(response.data.data() + 8U, txid.value().data(), 12U) !=
        0U) {
      return format_error(function,
                          "TURN ConnectionBind transaction id mismatch");
    }
    auto attributes = parse_stun_attributes(response.data.data(),
                                            response.data.size());
    if (!attributes) return attributes.error();
    const std::string_view error =
        find_stun_attribute(attributes.value(), kStunAttrErrorCode);
    const std::string_view fresh_nonce =
        find_stun_attribute(attributes.value(), kStunAttrNonce);
    if (parse_error_code(error) == 438 && attempt == 0 &&
        !fresh_nonce.empty()) {
      nonce.assign(fresh_nonce);
      continue;
    }
    if (response.type != kTurnConnectionBindSuccess ||
        !verify_message_integrity(response, key)) {
      return format_error(function,
                          "TURN ConnectionBind was rejected with code " +
                              std::to_string(parse_error_code(error)));
    }
    std::string prefix(
        reinterpret_cast<const char*>(buffer.data() + frame_length),
        buffer.size() - frame_length);
    return std::unique_ptr<ByteChannel>(
        std::make_unique<TurnDataChannel>(std::move(base), std::move(prefix)));
  }
  return io_error(function,
                  "TURN ConnectionBind failed after stale nonce retry");
}

struct TurnRequestSpec {
  std::uint16_t type = 0U;
  std::vector<std::pair<std::uint16_t, std::string>> attributes;
};

template <typename Builder>
Result<StunResponse> turn_authenticated_request(
    TurnTransport& transport, const TurnOptions& options,
    std::string_view realm, std::string& nonce, std::string& key,
    Builder&& build_spec, const char* function) {
  for (int attempt = 0; attempt < 2; ++attempt) {
    auto txid = turn_transaction_id(function);
    if (!txid) return txid.error();
    const TurnRequestSpec spec = build_spec(txid.value());
    std::vector<std::uint8_t> message = stun_message(spec.type, txid.value());
    for (const auto& attribute : spec.attributes) {
      append_stun_attribute(&message, attribute.first, attribute.second);
    }
    append_long_term_auth(&message, options, realm, nonce, key);
    auto response =
        transport.request(message, txid.value(), options.timeout_ms);
    if (!response) return response.error();

    auto attributes = parse_stun_attributes(response.value().data.data(),
                                            response.value().data.size());
    if (!attributes) return attributes.error();
    const std::string_view error =
        find_stun_attribute(attributes.value(), kStunAttrErrorCode);
    const std::string_view fresh_nonce =
        find_stun_attribute(attributes.value(), kStunAttrNonce);
    if (parse_error_code(error) == 438 && attempt == 0 &&
        !fresh_nonce.empty()) {
      nonce.assign(fresh_nonce);
      continue;
    }
    return response;
  }
  return io_error(function, "TURN request failed after stale nonce retry");
}

bool same_service(const ServiceInfo& left, const ServiceInfo& right) {
  return left.service == right.service && left.instance == right.instance &&
         left.endpoint.host == right.endpoint.host &&
         left.endpoint.port == right.endpoint.port;
}

std::int64_t stun_lifetime(std::string_view value) {
  if (value.size() < 4U) return 0;
  const auto* bytes = reinterpret_cast<const std::uint8_t*>(value.data());
  return (static_cast<std::int64_t>(bytes[0]) << 24U) |
         (static_cast<std::int64_t>(bytes[1]) << 16U) |
         (static_cast<std::int64_t>(bytes[2]) << 8U) | bytes[3];
}

std::string lifetime_attribute(std::int64_t seconds) {
  if (seconds < 0 || seconds > 0xFFFFFFFFLL) return {};
  const auto value = static_cast<std::uint32_t>(seconds);
  return std::string{
      static_cast<char>((value >> 24U) & 0xFFU),
      static_cast<char>((value >> 16U) & 0xFFU),
      static_cast<char>((value >> 8U) & 0xFFU),
      static_cast<char>(value & 0xFFU)};
}

}  // namespace

struct TurnSession::Impl {
  std::unique_ptr<TurnTransport> transport;
  TurnOptions options;
  TurnAllocation allocation;
  std::string realm;
  std::string nonce;
  std::string key;
  std::set<std::string> permissions;
  std::map<std::uint16_t, Endpoint> channels;
};

TurnSession::TurnSession() = default;
TurnSession::~TurnSession() = default;
TurnSession::TurnSession(TurnSession&&) noexcept = default;
TurnSession& TurnSession::operator=(TurnSession&&) noexcept = default;

Result<std::unique_ptr<TurnSession::Impl>> TurnSession::allocate_impl(
    const Endpoint& server, const TurnOptions& options, std::int64_t base_ms) {
  if (options.username.empty() || options.password.empty()) {
    return invalid_error(__func__, "TURN username and password are required");
  }
  if (options.relay_transport == TurnRelayTransport::kTcp &&
      options.client_transport != TurnClientTransport::kTcp &&
      options.client_transport != TurnClientTransport::kTls) {
    return invalid_error(
        __func__, "TCP relay requires a TCP or TLS control connection");
  }
  TurnOptions normalized = options;
  if (normalized.client_transport == TurnClientTransport::kTls &&
      normalized.tls.server_name.empty()) {
    normalized.tls.server_name = server.host;
  }
  if (normalized.client_transport == TurnClientTransport::kDtls &&
      normalized.dtls.server_name.empty()) {
    normalized.dtls.server_name = server.host;
  }
  const TurnOptions& effective = normalized;
  Endpoint server_endpoint = server;
  auto resolved = resolve_host(server.host);
  if (!resolved) return resolved.error();
  server_endpoint.host = resolved.value();

  auto txid = turn_transaction_id(__func__);
  if (!txid) return txid.error();

  std::unique_ptr<UdpSocket> udp;
  std::unique_ptr<TcpConnection> tcp;
  std::unique_ptr<TlsChannel> tls;
  std::unique_ptr<DtlsSession> dtls;
  bool stream = false;
  if (effective.client_transport == TurnClientTransport::kUdp) {
    auto created = UdpSocket::bind({"0.0.0.0", 0U});
    if (!created) return created.error();
    udp = std::move(created).take();
  } else if (effective.client_transport == TurnClientTransport::kTcp) {
    auto connected = tcp_connect(server_endpoint, effective.timeout_ms);
    if (!connected) return connected.error();
    tcp = std::move(connected).take();
    stream = true;
  } else if (effective.client_transport == TurnClientTransport::kTls) {
    auto connected = tcp_connect(server_endpoint, effective.timeout_ms);
    if (!connected) return connected.error();
    auto wrapped =
        tls_wrap_client(std::move(connected).take(), effective.tls);
    if (!wrapped) return wrapped.error();
    tls = std::move(wrapped).take();
    stream = true;
  } else if (effective.client_transport == TurnClientTransport::kDtls) {
    auto created = UdpSocket::bind({"0.0.0.0", 0U});
    if (!created) return created.error();
    auto socket = std::move(created).take();
    auto session = std::make_unique<DtlsSession>();
    auto connected =
        session->connect(*socket, server_endpoint, effective.dtls);
    if (!connected) return connected.error();
    udp = std::move(socket);
    dtls = std::move(session);
  } else {
    return invalid_error(__func__, "unknown TURN client transport");
  }
  auto transport = std::make_unique<TurnTransport>(
      std::move(udp), std::move(tcp), std::move(tls), std::move(dtls),
      server_endpoint, stream);
  const std::string relay_transport =
      effective.relay_transport == TurnRelayTransport::kTcp
          ? std::string{static_cast<char>(6), 0, 0, 0}
          : std::string{static_cast<char>(17), 0, 0, 0};

  std::vector<std::uint8_t> request = stun_message(kTurnAllocate, txid.value());
  append_stun_attribute(&request, kStunAttrRequestedTransport,
                        relay_transport);
  finalize_stun(&request);
  auto response =
      transport->request(request, txid.value(), effective.timeout_ms);
  if (!response) return response.error();

  auto attributes = parse_stun_attributes(response.value().data.data(),
                                          response.value().data.size());
  if (!attributes) return attributes.error();
  const std::string_view error =
      find_stun_attribute(attributes.value(), kStunAttrErrorCode);
  std::string realm;
  std::string nonce;
  std::string key;
  if (parse_error_code(error) == 401) {
    const std::string_view challenge_realm =
        find_stun_attribute(attributes.value(), kStunAttrRealm);
    const std::string_view challenge_nonce =
        find_stun_attribute(attributes.value(), kStunAttrNonce);
    if (challenge_realm.empty() || challenge_nonce.empty()) {
      return format_error(__func__, "TURN 401 response lacks realm or nonce");
    }
    realm.assign(challenge_realm);
    nonce.assign(challenge_nonce);
    key = long_term_key(effective.username, realm, effective.password);
    auto authenticated = turn_authenticated_request(
        *transport, effective, realm, nonce, key,
        [&relay_transport](const std::array<std::uint8_t, 12>&) {
          TurnRequestSpec spec;
          spec.type = kTurnAllocate;
          spec.attributes.emplace_back(kStunAttrRequestedTransport,
                                       relay_transport);
          return spec;
        },
        __func__);
    if (!authenticated) return authenticated.error();
    response = std::move(authenticated);
    attributes = parse_stun_attributes(response.value().data.data(),
                                       response.value().data.size());
    if (!attributes) return attributes.error();
  }
  if (response.value().type != kTurnAllocateSuccess) {
    const std::string_view failure =
        find_stun_attribute(attributes.value(), kStunAttrErrorCode);
    const int failure_code = failure.empty() ? 0 : parse_error_code(failure);
    return format_error(__func__, "TURN Allocate failed with code " +
                                      std::to_string(failure_code));
  }
  if (key.empty()) {
    return format_error(__func__, "TURN Allocate succeeded without a challenge");
  }
  if (!verify_message_integrity(response.value(), key)) {
    return format_error(__func__, "TURN Allocate response has a bad integrity");
  }
  const std::string_view relayed = find_stun_attribute(
      attributes.value(), kStunAttrXorRelayedAddress);
  if (relayed.size() < 8U) {
    return format_error(__func__, "TURN Allocate response lacks relayed address");
  }
  const std::int64_t lifetime =
      stun_lifetime(find_stun_attribute(attributes.value(), kStunAttrLifetime));
  if (lifetime <= 0) {
    return format_error(__func__, "TURN Allocate response lacks a lifetime");
  }

  auto impl = std::make_unique<Impl>();
  impl->transport = std::move(transport);
  impl->options = effective;
  impl->realm = realm;
  impl->nonce = nonce;
  impl->key = key;
  impl->allocation.server = server_endpoint;
  impl->allocation.relayed = decode_stun_address(
      reinterpret_cast<const std::uint8_t*>(relayed.data()), true,
      response.value().data.data() + 8U);
  impl->allocation.username = effective.username;
  impl->allocation.relay_transport = effective.relay_transport;
  impl->allocation.expires_at_ms =
      (base_ms > 0 ? base_ms : now_ms()) +
      std::min<std::int64_t>(lifetime, 86400) * 1000;
  return impl;
}

Result<TurnSession> TurnSession::allocate(const Endpoint& server,
                                          const TurnOptions& options) {
  auto impl = allocate_impl(server, options);
  if (!impl) return impl.error();
  TurnSession session;
  session.impl_ = std::move(impl).take();
  return session;
}

const TurnAllocation& TurnSession::allocation() const {
  static const TurnAllocation empty;
  return impl_ ? impl_->allocation : empty;
}

Result<void> TurnSession::allow_peer(const Endpoint& peer) {
  if (!impl_ || !impl_->transport || !impl_->transport->open()) {
    return invalid_error(__func__, "TURN session is not open");
  }
  auto refreshed = ensure_fresh();
  if (!refreshed) return refreshed.error();
  if (encode_xor_address(peer, std::array<std::uint8_t, 12>{}).empty()) {
    return invalid_error(__func__, "TURN permission supports IPv4 or IPv6 peers");
  }
  const std::string peer_key =
      peer.host + ":" + std::to_string(peer.port);
  if (impl_->permissions.count(peer_key) != 0U) return {};

  auto response = turn_authenticated_request(
      *impl_->transport, impl_->options, impl_->realm, impl_->nonce,
      impl_->key,
      [&peer](const std::array<std::uint8_t, 12>& txid) {
        TurnRequestSpec spec;
        spec.type = kTurnCreatePermission;
        const std::vector<std::uint8_t> address = encode_xor_address(peer, txid);
        spec.attributes.emplace_back(
            kStunAttrXorPeerAddress,
            std::string(reinterpret_cast<const char*>(address.data()),
                        address.size()));
        return spec;
      },
      __func__);
  if (!response) return response.error();
  if (response.value().type != kTurnCreatePermissionSuccess ||
      !verify_message_integrity(response.value(), impl_->key)) {
    return format_error(__func__, "TURN CreatePermission was rejected");
  }
  impl_->permissions.insert(peer_key);
  return {};
}

Result<void> TurnSession::bind_channel(const Endpoint& peer,
                                       std::uint16_t channel) {
  if (!impl_ || !impl_->transport || !impl_->transport->open()) {
    return invalid_error(__func__, "TURN session is not open");
  }
  if (impl_->allocation.relay_transport != TurnRelayTransport::kUdp) {
    return invalid_error(__func__, "ChannelBind requires a UDP allocation");
  }
  if (channel < 0x4000U || channel > 0x4FFFU) {
    return invalid_error(__func__, "TURN channel must be 0x4000..0x4fff");
  }
  if (encode_xor_address(peer, std::array<std::uint8_t, 12>{}).empty()) {
    return invalid_error(__func__, "TURN ChannelBind supports IPv4 or IPv6 peers");
  }
  auto permitted = allow_peer(peer);
  if (!permitted) return permitted.error();
  auto response = turn_authenticated_request(
      *impl_->transport, impl_->options, impl_->realm, impl_->nonce,
      impl_->key,
      [&peer, channel](const std::array<std::uint8_t, 12>& txid) {
        TurnRequestSpec spec;
        spec.type = kTurnChannelBind;
        const std::vector<std::uint8_t> address = encode_xor_address(peer, txid);
        const std::string channel_value{
            static_cast<char>(channel >> 8U),
            static_cast<char>(channel & 0xFFU), 0, 0};
        spec.attributes.emplace_back(kStunAttrChannelNumber, channel_value);
        spec.attributes.emplace_back(
            kStunAttrXorPeerAddress,
            std::string(reinterpret_cast<const char*>(address.data()),
                        address.size()));
        return spec;
      },
      __func__);
  if (!response) return response.error();
  if (response.value().type != kTurnChannelBindSuccess ||
      !verify_message_integrity(response.value(), impl_->key)) {
    return format_error(__func__, "TURN ChannelBind was rejected");
  }
  impl_->channels[channel] = peer;
  return {};
}

Result<void> TurnSession::send_to(const Endpoint& peer,
                                  std::string_view payload) {
  if (!impl_ || !impl_->transport || !impl_->transport->open()) {
    return invalid_error(__func__, "TURN session is not open");
  }
  if (impl_->allocation.relay_transport != TurnRelayTransport::kUdp) {
    return invalid_error(__func__, "Send Indication requires a UDP allocation");
  }
  auto random = foundation::secure_random_bytes(12U);
  if (!random || random.value().size() != 12U) {
    return io_error(__func__, "secure random returned a short transaction id");
  }
  std::array<std::uint8_t, 12> txid{};
  std::copy(random.value().begin(), random.value().end(), txid.begin());
  const std::vector<std::uint8_t> address = encode_xor_address(peer, txid);
  if (address.empty()) {
    return invalid_error(__func__, "TURN Send supports IPv4 or IPv6 peers");
  }
  auto permitted = allow_peer(peer);
  if (!permitted) return permitted.error();
  std::vector<std::uint8_t> indication =
      stun_message(kTurnSendIndication, txid);
  append_stun_attribute(
      &indication, kStunAttrXorPeerAddress,
      std::string_view(reinterpret_cast<const char*>(address.data()),
                       address.size()));
  append_stun_attribute(&indication, kStunAttrData, payload);
  finalize_stun(&indication);
  auto sent = impl_->transport->send(indication);
  if (!sent) return sent.error();
  return {};
}

Result<void> TurnSession::send_channel(const Endpoint& peer,
                                       std::string_view payload) {
  if (!impl_ || !impl_->transport || !impl_->transport->open()) {
    return invalid_error(__func__, "TURN session is not open");
  }
  if (impl_->allocation.relay_transport != TurnRelayTransport::kUdp) {
    return invalid_error(__func__, "ChannelData requires a UDP allocation");
  }
  auto refreshed = ensure_fresh();
  if (!refreshed) return refreshed.error();
  if (payload.size() > 0xFFFFU) {
    return invalid_error(__func__, "ChannelData payload exceeds 65535 bytes");
  }
  if (encode_xor_address(peer, std::array<std::uint8_t, 12>{}).empty()) {
    return invalid_error(__func__,
                         "TURN ChannelData supports IPv4 or IPv6 peers");
  }
  std::optional<std::uint16_t> channel;
  for (const auto& entry : impl_->channels) {
    if (entry.second.host == peer.host && entry.second.port == peer.port) {
      channel = entry.first;
      break;
    }
  }
  if (!channel.has_value()) {
    std::uint16_t candidate = 0x4000U;
    for (; candidate <= 0x4FFFU; ++candidate) {
      if (impl_->channels.find(candidate) == impl_->channels.end()) break;
    }
    if (candidate > 0x4FFFU) {
      return Error(ErrorCode::kUnsupported,
                   "TURN channel number space is exhausted");
    }
    auto bound = bind_channel(peer, candidate);
    if (!bound) return bound.error();
    channel = candidate;
  }

  std::vector<std::uint8_t> frame;
  frame.reserve(4U + payload.size());
  const auto ch = channel.value();
  frame.push_back(static_cast<std::uint8_t>(ch >> 8U));
  frame.push_back(static_cast<std::uint8_t>(ch & 0xFFU));
  const auto len = static_cast<std::uint16_t>(payload.size());
  frame.push_back(static_cast<std::uint8_t>(len >> 8U));
  frame.push_back(static_cast<std::uint8_t>(len & 0xFFU));
  frame.insert(frame.end(), payload.begin(), payload.end());
  return impl_->transport->send(frame);
}

Result<std::optional<TurnData>> TurnSession::receive(int timeout_ms) {
  if (!impl_ || !impl_->transport || !impl_->transport->open()) {
    return invalid_error(__func__, "TURN session is not open");
  }
  if (impl_->allocation.relay_transport != TurnRelayTransport::kUdp) {
    return invalid_error(__func__, "UDP relay receive requires a UDP allocation");
  }
  auto refreshed = ensure_fresh();
  if (!refreshed) return refreshed.error();
  const std::int64_t deadline = now_ms() + std::max(1, timeout_ms);
  while (now_ms() < deadline) {
    const int remaining = static_cast<int>(
        std::min<std::int64_t>(deadline - now_ms(), 60000));
    auto frame = impl_->transport->wait_frame(remaining);
    if (!frame) return frame.error();
    if (!frame.value().has_value()) return std::optional<TurnData>{};
    const std::vector<std::uint8_t>& data = frame.value()->data;
    if (data.size() < 4U) continue;
    const std::uint16_t first = read_u16(data.data());
    if (first >= 0x4000U && first <= 0x4FFFU) {
      const std::size_t length = read_u16(data.data() + 2U);
      if (4U + length > data.size()) continue;
      const auto found = impl_->channels.find(first);
      if (found == impl_->channels.end()) continue;
      TurnData result;
      result.peer = found->second;
      result.payload.assign(
          reinterpret_cast<const char*>(data.data() + 4U), length);
      return std::optional<TurnData>(std::move(result));
    }
    if (first != kTurnDataIndication || data.size() < 20U) continue;
    auto attributes = parse_stun_attributes(data.data(), data.size());
    if (!attributes) continue;
    const std::string_view address = find_stun_attribute(
        attributes.value(), kStunAttrXorPeerAddress);
    const std::string_view payload =
        find_stun_attribute(attributes.value(), kStunAttrData);
    if (address.size() < 8U) continue;
    TurnData result;
    result.peer = decode_stun_address(
        reinterpret_cast<const std::uint8_t*>(address.data()), true,
        data.data() + 8U);
    result.payload = std::string(payload);
    return std::optional<TurnData>(std::move(result));
  }
  return std::optional<TurnData>{};
}

Result<void> TurnSession::refresh(std::int64_t lifetime_seconds) {
  return refresh_impl(lifetime_seconds, now_ms());
}

Result<void> TurnSession::refresh_impl(std::int64_t lifetime_seconds,
                                       std::int64_t base_ms) {
  if (!impl_ || !impl_->transport || !impl_->transport->open()) {
    return invalid_error(__func__, "TURN session is not open");
  }
  const std::string lifetime = lifetime_attribute(lifetime_seconds);
  if (lifetime.empty()) {
    return invalid_error(__func__, "TURN lifetime is out of range");
  }
  auto response = turn_authenticated_request(
      *impl_->transport, impl_->options, impl_->realm, impl_->nonce,
      impl_->key,
      [&lifetime](const std::array<std::uint8_t, 12>&) {
        TurnRequestSpec spec;
        spec.type = kTurnRefresh;
        spec.attributes.emplace_back(kStunAttrLifetime, lifetime);
        return spec;
      },
      __func__);
  if (!response) return response.error();
  if (response.value().type != kTurnRefreshSuccess ||
      !verify_message_integrity(response.value(), impl_->key)) {
    return format_error(__func__, "TURN Refresh was rejected");
  }
  if (lifetime_seconds > 0) {
    impl_->allocation.expires_at_ms =
        base_ms + std::min<std::int64_t>(lifetime_seconds, 86400) * 1000;
  }
  return {};
}

Result<void> TurnSession::reallocate(std::int64_t base_ms) {
  if (!impl_) return invalid_error(__func__, "TURN session is not open");
  auto reopened =
      allocate_impl(impl_->allocation.server, impl_->options, base_ms);
  if (!reopened) return reopened.error();
  impl_ = std::move(reopened).take();
  return {};
}

Result<void> TurnSession::ensure_fresh() {
  if (!impl_ || !impl_->transport || !impl_->transport->open()) {
    return invalid_error(__func__, "TURN session is not open");
  }
  const std::int64_t margin = impl_->options.auto_refresh_margin_seconds;
  if (margin <= 0) return {};
  const std::int64_t current = now_ms();
  const std::int64_t remaining =
      impl_->allocation.expires_at_ms - current;
  if (remaining > margin * 1000) return {};
  if (remaining <= 0) return reallocate(current);
  return refresh_impl(impl_->options.lifetime_seconds, current);
}

Result<void> TurnSession::step(std::int64_t at_ms) {
  if (!impl_) return invalid_error(__func__, "TURN session is not open");
  if (at_ms <= 0) at_ms = now_ms();
  if (at_ms >= impl_->allocation.expires_at_ms) {
    if (impl_->options.auto_refresh_margin_seconds <= 0) {
      return Error(ErrorCode::kInvalidState,
                   "TURN step: allocation has expired");
    }
    return reallocate(at_ms);
  }
  const std::int64_t margin = impl_->options.auto_refresh_margin_seconds;
  if (margin <= 0) return {};
  if (impl_->allocation.expires_at_ms - at_ms > margin * 1000) return {};
  return refresh_impl(impl_->options.lifetime_seconds, at_ms);
}

std::int64_t TurnSession::next_refresh_due_ms() const {
  if (!impl_) return 0;
  const std::int64_t margin = impl_->options.auto_refresh_margin_seconds;
  if (margin <= 0) return impl_->allocation.expires_at_ms;
  return impl_->allocation.expires_at_ms - margin * 1000;
}

Result<std::unique_ptr<ByteChannel>> TurnSession::bind_tcp_connection(
    std::uint32_t connection_id, const char* function) {
  if (!impl_ || !impl_->transport || !impl_->transport->open()) {
    return invalid_error(function, "TURN session is not open");
  }
  return bind_turn_data_connection(
      impl_->allocation.server, impl_->options, impl_->realm, impl_->nonce,
      impl_->key, connection_id, function);
}

Result<TurnTcpConnection> TurnSession::connect_tcp(const Endpoint& peer) {
  if (!impl_ || !impl_->transport || !impl_->transport->open()) {
    return invalid_error(__func__, "TURN session is not open");
  }
  if (impl_->allocation.relay_transport != TurnRelayTransport::kTcp) {
    return invalid_error(__func__, "TCP relay requires a TCP allocation");
  }
  auto refreshed = ensure_fresh();
  if (!refreshed) return refreshed.error();
  if (encode_xor_address(peer, std::array<std::uint8_t, 12>{}).empty()) {
    return invalid_error(__func__, "TURN Connect supports IPv4 or IPv6 peers");
  }
  auto response = turn_authenticated_request(
      *impl_->transport, impl_->options, impl_->realm, impl_->nonce,
      impl_->key,
      [&peer](const std::array<std::uint8_t, 12>& txid) {
        TurnRequestSpec spec;
        spec.type = kTurnConnect;
        const std::vector<std::uint8_t> address = encode_xor_address(peer, txid);
        spec.attributes.emplace_back(
            kStunAttrXorPeerAddress,
            std::string(reinterpret_cast<const char*>(address.data()),
                        address.size()));
        return spec;
      },
      __func__);
  if (!response) return response.error();
  auto attributes = parse_stun_attributes(response.value().data.data(),
                                          response.value().data.size());
  if (!attributes) return attributes.error();
  const std::string_view error =
      find_stun_attribute(attributes.value(), kStunAttrErrorCode);
  const int error_code = error.empty() ? 0 : parse_error_code(error);
  if (response.value().type != kTurnConnectSuccess ||
      !verify_message_integrity(response.value(), impl_->key)) {
    return format_error(__func__, "TURN Connect was rejected with code " +
                                      std::to_string(error_code));
  }
  const auto connection_id = parse_connection_id(
      find_stun_attribute(attributes.value(), kStunAttrConnectionId));
  if (!connection_id) {
    return format_error(__func__, "TURN Connect response lacks CONNECTION-ID");
  }
  auto channel = bind_tcp_connection(*connection_id, __func__);
  if (!channel) return channel.error();
  TurnTcpConnection result;
  result.peer = peer;
  result.connection_id = *connection_id;
  result.channel = std::move(channel).take();
  return result;
}

Result<std::optional<TurnTcpConnection>> TurnSession::accept_tcp(
    int timeout_ms) {
  if (!impl_ || !impl_->transport || !impl_->transport->open()) {
    return invalid_error(__func__, "TURN session is not open");
  }
  if (impl_->allocation.relay_transport != TurnRelayTransport::kTcp) {
    return invalid_error(__func__, "TCP relay requires a TCP allocation");
  }
  auto refreshed = ensure_fresh();
  if (!refreshed) return refreshed.error();
  const std::int64_t deadline = now_ms() + std::max(1, timeout_ms);
  while (now_ms() < deadline) {
    const int remaining = static_cast<int>(
        std::min<std::int64_t>(deadline - now_ms(), 60000));
    auto frame = impl_->transport->wait_frame(remaining);
    if (!frame) return frame.error();
    if (!frame.value().has_value()) break;
    const std::vector<std::uint8_t>& data = frame.value()->data;
    if (!has_stun_magic(data.data(), data.size()) ||
        read_u16(data.data()) != kTurnConnectionAttempt) {
      continue;
    }
    auto attributes = parse_stun_attributes(data.data(), data.size());
    if (!attributes) continue;
    const auto connection_id = parse_connection_id(
        find_stun_attribute(attributes.value(), kStunAttrConnectionId));
    const std::string_view address =
        find_stun_attribute(attributes.value(), kStunAttrXorPeerAddress);
    if (!connection_id || address.size() < 8U) continue;
    const Endpoint peer = decode_stun_address(
        reinterpret_cast<const std::uint8_t*>(address.data()), true,
        data.data() + 8U);
    auto channel = bind_tcp_connection(*connection_id, __func__);
    if (!channel) return channel.error();
    TurnTcpConnection result;
    result.peer = peer;
    result.connection_id = *connection_id;
    result.channel = std::move(channel).take();
    return std::optional<TurnTcpConnection>(std::move(result));
  }
  return std::optional<TurnTcpConnection>{};
}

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
