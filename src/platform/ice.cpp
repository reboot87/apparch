#include "platform/ice.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "foundation/system/random.hpp"
#include "foundation/text/checksum.hpp"

namespace apparch::platform {

using foundation::Error;
using foundation::ErrorCode;
using foundation::Result;

namespace {

constexpr std::array<std::uint8_t, 4> kMagic{0x21U, 0x12U, 0xA4U, 0x42U};
constexpr std::uint16_t kBindingRequest = 0x0001U;
constexpr std::uint16_t kBindingSuccess = 0x0101U;
constexpr std::uint16_t kBadRequest = 0x0111U;
constexpr std::uint16_t kAttrXorMapped = 0x0020U;
constexpr std::uint16_t kAttrUsername = 0x0006U;
constexpr std::uint16_t kAttrMessageIntegrity = 0x0008U;
constexpr std::uint16_t kAttrErrorCode = 0x0009U;
constexpr std::uint16_t kAttrPriority = 0x0024U;
constexpr std::uint16_t kAttrUseCandidate = 0x0025U;
constexpr std::uint16_t kAttrIceControlled = 0x8029U;
constexpr std::uint16_t kAttrIceControlling = 0x802AU;

// RFC 8445 section 5.1.2.1 recommended type preferences.
constexpr std::uint16_t kPrefHost = 126U;
constexpr std::uint16_t kPrefPeerReflexive = 110U;
constexpr std::uint16_t kPrefServerReflexive = 100U;
constexpr std::uint16_t kPrefRelay = 0U;

std::int64_t now_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

std::uint16_t read_u16(const std::uint8_t* data) {
  return static_cast<std::uint16_t>(
      (static_cast<std::uint16_t>(data[0]) << 8U) | data[1]);
}

void set_u16(std::vector<std::uint8_t>* out, std::size_t offset,
             std::uint16_t value) {
  (*out)[offset] = static_cast<std::uint8_t>(value >> 8U);
  (*out)[offset + 1U] = static_cast<std::uint8_t>(value & 0xFFU);
}

void append_attribute(std::vector<std::uint8_t>* out, std::uint16_t type,
                      std::string_view value) {
  out->push_back(0U);
  out->push_back(0U);
  set_u16(out, out->size() - 2U, type);
  out->push_back(0U);
  out->push_back(0U);
  set_u16(out, out->size() - 2U, static_cast<std::uint16_t>(value.size()));
  const std::size_t begin = out->size();
  out->insert(out->end(), value.begin(), value.end());
  while ((out->size() - begin) % 4U != 0U) out->push_back(0U);
}

std::vector<std::uint8_t> stun_message(
    std::uint16_t type, const std::array<std::uint8_t, 12>& txid) {
  std::vector<std::uint8_t> message(20U, 0U);
  set_u16(&message, 0U, type);
  std::copy(kMagic.begin(), kMagic.end(), message.begin() + 4U);
  std::copy(txid.begin(), txid.end(), message.begin() + 8U);
  return message;
}

void finalize_stun(std::vector<std::uint8_t>* message) {
  set_u16(message, 2U,
          static_cast<std::uint16_t>(message->size() - 20U));
}

void append_integrity(std::vector<std::uint8_t>* message,
                      std::string_view key) {
  set_u16(message, 2U,
          static_cast<std::uint16_t>(message->size() - 20U + 24U));
  const foundation::Sha1Digest mac = foundation::hmac_sha1(
      key, std::string_view(reinterpret_cast<const char*>(message->data()),
                            message->size()));
  append_attribute(message, kAttrMessageIntegrity,
                   std::string_view(
                       reinterpret_cast<const char*>(mac.bytes.data()),
                       mac.bytes.size()));
  finalize_stun(message);
}

std::string u32_attribute(std::uint32_t value) {
  return std::string{static_cast<char>((value >> 24U) & 0xFFU),
                     static_cast<char>((value >> 16U) & 0xFFU),
                     static_cast<char>((value >> 8U) & 0xFFU),
                     static_cast<char>(value & 0xFFU)};
}

std::string u64_attribute(std::uint64_t value) {
  std::string out;
  out.reserve(8U);
  for (int shift = 56; shift >= 0; shift -= 8) {
    out.push_back(static_cast<char>((value >> shift) & 0xFFU));
  }
  return out;
}

struct StunAttribute {
  std::uint16_t type = 0U;
  std::string_view value;
};

Result<std::vector<StunAttribute>> parse_attributes(const std::uint8_t* data,
                                                    std::size_t size) {
  if (size < 20U) {
    return Error(ErrorCode::kFormat, "parse_attributes: message too short");
  }
  std::vector<StunAttribute> attributes;
  std::size_t offset = 20U;
  while (offset + 4U <= size) {
    const std::uint16_t type = read_u16(data + offset);
    const std::size_t length = read_u16(data + offset + 2U);
    offset += 4U;
    if (length > size - offset) {
      return Error(ErrorCode::kFormat, "parse_attributes: truncated attribute");
    }
    attributes.push_back(
        {type, std::string_view(reinterpret_cast<const char*>(data + offset),
                                length)});
    const std::size_t padded = (length + 3U) & ~std::size_t{3U};
    if (padded > size - offset) break;
    offset += padded;
  }
  return attributes;
}

std::string_view find_attribute(const std::vector<StunAttribute>& attributes,
                                std::uint16_t type) {
  for (const StunAttribute& attribute : attributes) {
    if (attribute.type == type) return attribute.value;
  }
  return {};
}

bool verify_integrity(const std::uint8_t* data, std::size_t size,
                      std::string_view key) {
  auto attributes = parse_attributes(data, size);
  if (!attributes) return false;
  std::size_t integrity_offset = 0U;
  std::size_t offset = 20U;
  while (offset + 4U <= size) {
    const std::uint16_t type = read_u16(data + offset);
    const std::size_t length = read_u16(data + offset + 2U);
    if (type == kAttrMessageIntegrity) {
      integrity_offset = offset;
      break;
    }
    const std::size_t padded = (length + 3U) & ~std::size_t{3U};
    if (padded > size - offset - 4U) return false;
    offset += 4U + padded;
  }
  if (integrity_offset == 0U || integrity_offset + 24U > size) return false;
  // RFC 8489: MESSAGE-INTEGRITY covers the header length set to include the
  // integrity attribute itself, but not attributes that follow it.
  std::vector<std::uint8_t> mac_input(data, data + integrity_offset);
  set_u16(&mac_input, 2U,
          static_cast<std::uint16_t>(integrity_offset - 20U + 24U));
  const foundation::Sha1Digest expected = foundation::hmac_sha1(
      key, std::string_view(reinterpret_cast<const char*>(mac_input.data()),
                            mac_input.size()));
  return std::memcmp(expected.bytes.data(), data + integrity_offset + 4U,
                     expected.bytes.size()) == 0;
}

// Encodes an Endpoint into an XOR-MAPPED-ADDRESS value (IPv4 or IPv6).
std::string encode_xor_address(const Endpoint& endpoint,
                               const std::array<std::uint8_t, 12>& txid) {
  std::string value;
  const std::uint16_t port = static_cast<std::uint16_t>(
      endpoint.port ^
      (static_cast<std::uint16_t>(kMagic[0]) << 8U |
       static_cast<std::uint16_t>(kMagic[1])));
  value.push_back(static_cast<char>(0U));
  if (endpoint.host.find(':') == std::string::npos) {
    unsigned parts[4] = {};
    std::size_t begin = 0U;
    bool ok = true;
    for (std::size_t i = 0U; i < 4U; ++i) {
      const std::size_t dot = endpoint.host.find('.', begin);
      const std::string segment = endpoint.host.substr(
          begin, dot == std::string::npos ? std::string::npos : dot - begin);
      if (segment.empty() || segment.size() > 3U) {
        ok = false;
        break;
      }
      unsigned number = 0U;
      for (char c : segment) {
        if (c < '0' || c > '9') {
          ok = false;
          break;
        }
        number = number * 10U + static_cast<unsigned>(c - '0');
      }
      if (!ok || number > 255U) {
        ok = false;
        break;
      }
      parts[i] = number;
      if (dot == std::string::npos) {
        ok = (i == 3U);
        break;
      }
      begin = dot + 1U;
    }
    if (!ok) return {};
    value.push_back(static_cast<char>(1U));
    value.push_back(static_cast<char>(port >> 8U));
    value.push_back(static_cast<char>(port & 0xFFU));
    for (std::size_t i = 0U; i < 4U; ++i) {
      value.push_back(
          static_cast<char>(static_cast<unsigned char>(parts[i]) ^ kMagic[i]));
    }
    return value;
  }

  // IPv6: parse 8 groups of 16-bit hex words, supporting a single "::".
  std::uint16_t words[8] = {};
  int left = 0;
  int right = 7;
  bool compressed = false;
  std::size_t pos = 0U;
  const std::string& host = endpoint.host;
  while (pos < host.size()) {
    if (host.compare(pos, 2U, "::") == 0U) {
      if (compressed) return {};
      compressed = true;
      pos += 2U;
      if (pos == host.size()) break;
      continue;
    }
    const std::size_t colon = host.find(':', pos);
    const std::string token =
        host.substr(pos, colon == std::string::npos ? std::string::npos
                                                    : colon - pos);
    if (token.empty() || token.size() > 4U) return {};
    unsigned word = 0U;
    for (char c : token) {
      word <<= 4U;
      if (c >= '0' && c <= '9') word |= static_cast<unsigned>(c - '0');
      else if (c >= 'a' && c <= 'f') word |= static_cast<unsigned>(c - 'a' + 10);
      else if (c >= 'A' && c <= 'F') word |= static_cast<unsigned>(c - 'A' + 10);
      else return {};
    }
    if (compressed) {
      if (right < 0) return {};
      words[right--] = static_cast<std::uint16_t>(word);
    } else {
      if (left > 7) return {};
      words[left++] = static_cast<std::uint16_t>(word);
    }
    if (colon == std::string::npos) break;
    pos = colon + 1U;
    if (pos == host.size()) return {};
  }
  if (!compressed && left != 8) return {};
  if (compressed && left > right) return {};
  value.push_back(static_cast<char>(2U));
  value.push_back(static_cast<char>(port >> 8U));
  value.push_back(static_cast<char>(port & 0xFFU));
  for (std::size_t i = 0U; i < 16U; ++i) {
    const std::uint8_t byte = static_cast<std::uint8_t>(
        (words[i / 2U] >> (i % 2U == 0U ? 8U : 0U)) & 0xFFU);
    const std::uint8_t mask = i < 4U ? kMagic[i] : txid[i - 4U];
    value.push_back(static_cast<char>(byte ^ mask));
  }
  return value;
}

Endpoint decode_xor_address(std::string_view value,
                            const std::array<std::uint8_t, 12>& txid) {
  if (value.size() < 8U) return {};
  const auto* data = reinterpret_cast<const std::uint8_t*>(value.data());
  Endpoint endpoint;
  std::uint16_t port = read_u16(data + 2U);
  port ^= static_cast<std::uint16_t>(kMagic[0]) << 8U |
          static_cast<std::uint16_t>(kMagic[1]);
  endpoint.port = port;
  if (data[1] == 1U) {
    for (std::size_t i = 0U; i < 4U; ++i) {
      if (i > 0U) endpoint.host += '.';
      endpoint.host +=
          std::to_string(static_cast<unsigned>(data[4U + i] ^ kMagic[i]));
    }
  } else if (data[1] == 2U && value.size() >= 20U) {
    for (std::size_t i = 0U; i < 16U; ++i) {
      const std::uint8_t mask =
          i < 4U ? kMagic[i] : txid[i - 4U];
      const std::uint8_t byte = data[4U + i] ^ mask;
      if (i > 0U && i % 2U == 0U) endpoint.host += ':';
      char buffer[4] = {};
      std::snprintf(buffer, sizeof(buffer), "%x", byte);
      endpoint.host += buffer;
    }
  }
  return endpoint;
}

std::uint64_t random_tie_breaker() {
  auto bytes = foundation::secure_random_bytes(8U);
  if (!bytes || bytes.value().size() != 8U) return 0U;
  std::uint64_t value = 0U;
  for (const std::uint8_t byte : bytes.value()) {
    value = (value << 8U) | byte;
  }
  return value;
}

std::array<std::uint8_t, 12> random_txid() {
  std::array<std::uint8_t, 12> txid{};
  auto bytes = foundation::secure_random_bytes(12U);
  if (!bytes || bytes.value().size() != 12U) return txid;
  std::copy(bytes.value().begin(), bytes.value().end(), txid.begin());
  return txid;
}

bool same_endpoint(const Endpoint& left, const Endpoint& right) {
  return left.host == right.host && left.port == right.port;
}

}  // namespace

std::uint16_t ice_type_preference(IceCandidateType type) noexcept {
  switch (type) {
    case IceCandidateType::kHost:
      return kPrefHost;
    case IceCandidateType::kPeerReflexive:
      return kPrefPeerReflexive;
    case IceCandidateType::kServerReflexive:
      return kPrefServerReflexive;
    case IceCandidateType::kRelay:
      return kPrefRelay;
  }
  return 0U;
}

std::uint32_t ice_candidate_priority(IceCandidateType type,
                                     std::uint16_t local_preference,
                                     int component) {
  const int component_id =
      component < 1 || component > 256 ? 1 : component;
  return (static_cast<std::uint32_t>(ice_type_preference(type)) << 24U) |
         (static_cast<std::uint32_t>(local_preference) << 8U) |
         static_cast<std::uint32_t>(256 - component_id);
}

std::uint64_t ice_pair_priority(std::uint32_t local_priority,
                                std::uint32_t remote_priority,
                                bool local_controlling) noexcept {
  const std::uint32_t g = local_controlling ? local_priority : remote_priority;
  const std::uint32_t d = local_controlling ? remote_priority : local_priority;
  const std::uint64_t low = static_cast<std::uint64_t>(std::min(g, d));
  const std::uint64_t high = static_cast<std::uint64_t>(std::max(g, d));
  return (low << 32U) + 2U * high + (g > d ? 1U : 0U);
}

Result<std::vector<IceCandidate>> ice_gather_candidates(
    const IceGatherOptions& options) {
  std::vector<IceCandidate> candidates;

  auto interfaces = local_interfaces();
  if (interfaces) {
    for (const Endpoint& address : interfaces.value()) {
      IceCandidate candidate;
      candidate.type = IceCandidateType::kHost;
      candidate.foundation = "host:" + address.host;
      candidate.endpoint = address;
      candidate.base = address;
      candidate.priority = ice_candidate_priority(
          IceCandidateType::kHost, std::numeric_limits<std::uint16_t>::max(),
          1);
      candidates.push_back(std::move(candidate));
    }
  }

  if (!options.stun_server.host.empty() && options.stun_server.port != 0U) {
    auto binding = discover_nat_binding(options.stun_server, options.timeout_ms);
    if (binding) {
      IceCandidate candidate;
      candidate.type = IceCandidateType::kServerReflexive;
      candidate.foundation = "srflx:" + binding.value().public_endpoint.host;
      candidate.endpoint = binding.value().public_endpoint;
      candidate.base = {binding.value().local.host, 0U};
      candidate.priority = ice_candidate_priority(
          IceCandidateType::kServerReflexive,
          std::numeric_limits<std::uint16_t>::max(), 1);
      candidates.push_back(std::move(candidate));
    }
  }

  if (!options.turn_server_host.empty() && options.turn_server_port != 0U &&
      !options.turn_username.empty()) {
    TurnOptions turn_options;
    turn_options.username = options.turn_username;
    turn_options.password = options.turn_password;
    turn_options.timeout_ms = options.timeout_ms;
    turn_options.lifetime_seconds = options.turn_lifetime_seconds;
    auto session = TurnSession::allocate(
        {options.turn_server_host, options.turn_server_port}, turn_options);
    if (session) {
      IceCandidate candidate;
      candidate.type = IceCandidateType::kRelay;
      candidate.foundation =
          "relay:" + session.value().allocation().relayed.host;
      candidate.endpoint = session.value().allocation().relayed;
      candidate.base = {"0.0.0.0", 0U};
      candidate.priority = ice_candidate_priority(
          IceCandidateType::kRelay, std::numeric_limits<std::uint16_t>::max(),
          1);
      candidates.push_back(std::move(candidate));
      // Hand the allocation to the caller when requested; otherwise it lives
      // only for this call and the relay candidate is for signaling only.
      if (options.turn_session_out != nullptr) {
        *options.turn_session_out = std::move(session).take();
      }
    }
  }

  if (candidates.empty()) {
    return Error(ErrorCode::kIo,
                 "ice_gather_candidates: no local interfaces available");
  }
  std::stable_sort(candidates.begin(), candidates.end(),
                   [](const IceCandidate& left, const IceCandidate& right) {
                     return left.priority > right.priority;
                   });
  return candidates;
}

struct BindingRequest {
  std::vector<std::uint8_t> message;
  std::array<std::uint8_t, 12> txid{};
};

Result<BindingRequest> build_binding_request(
    std::uint32_t local_priority, const IceCredentials& credentials,
    const IceCheckOptions& options) {
  if (credentials.local_ufrag.empty() || credentials.remote_ufrag.empty() ||
      credentials.remote_password.empty()) {
    return Error(ErrorCode::kInvalidArgument, "incomplete ICE credentials");
  }
  BindingRequest request;
  request.txid = random_txid();
  request.message = stun_message(kBindingRequest, request.txid);

  // USERNAME is "remote fragment : local fragment"; the short-term key is the
  // password provided by the peer (RFC 8445 section 7.2.2).
  append_attribute(&request.message, kAttrUsername,
                   credentials.remote_ufrag + ":" + credentials.local_ufrag);
  // PRIORITY carries the local candidate computed with the peer-reflexive type
  // preference but the same local preference and component (RFC 8445 7.1.1).
  const std::uint16_t local_pref =
      static_cast<std::uint16_t>((local_priority >> 8U) & 0xFFFFU);
  const int component = 256 - static_cast<int>(local_priority & 0xFFU);
  append_attribute(&request.message, kAttrPriority,
                   u32_attribute(ice_candidate_priority(
                       IceCandidateType::kPeerReflexive, local_pref,
                       component)));
  const std::uint64_t tie_breaker =
      options.tie_breaker != 0U ? options.tie_breaker : random_tie_breaker();
  append_attribute(&request.message,
                   options.controlling ? kAttrIceControlling
                                       : kAttrIceControlled,
                   u64_attribute(tie_breaker));
  if (options.controlling && options.use_candidate) {
    append_attribute(&request.message, kAttrUseCandidate, {});
  }
  append_integrity(&request.message, credentials.remote_password);
  return request;
}

// Returns a result when `data` is a matching, authenticated Binding response
// (or 487 Role Conflict) for `txid` from `remote`.
std::optional<IceCheckResult> classify_binding_response(
    const std::uint8_t* data, std::size_t size, const Endpoint& from,
    const Endpoint& remote, const std::array<std::uint8_t, 12>& txid,
    const IceCredentials& credentials) {
  if (size < 20U || !same_endpoint(from, remote)) return std::nullopt;
  if (std::memcmp(data + 4U, kMagic.data(), kMagic.size()) != 0 ||
      std::memcmp(data + 8U, txid.data(), txid.size()) != 0) {
    return std::nullopt;
  }
  const std::uint16_t type = read_u16(data);
  if (type != kBindingSuccess && type != kBadRequest) return std::nullopt;
  // Responses use the same peer-provided password as the request and carry
  // no USERNAME attribute (RFC 8445 section 7.2.2).
  if (!verify_integrity(data, size, credentials.remote_password)) {
    return std::nullopt;
  }
  auto attributes = parse_attributes(data, size);
  if (!attributes) return std::nullopt;

  IceCheckResult result;
  if (type == kBadRequest) {
    const std::string_view error =
        find_attribute(attributes.value(), kAttrErrorCode);
    const int code = error.size() >= 4U
                         ? (static_cast<unsigned char>(error[2]) & 0x07U) *
                                   100U +
                               static_cast<unsigned char>(error[3])
                         : 0;
    if (code == 487) {
      result.role_conflict = true;
      result.peer_claims_controlled =
          !find_attribute(attributes.value(), kAttrIceControlled).empty();
      return result;
    }
    return std::nullopt;
  }
  result.succeeded = true;
  result.mapped = decode_xor_address(
      find_attribute(attributes.value(), kAttrXorMapped), txid);
  return result;
}

Result<IceCheckResult> ice_connectivity_check(
    UdpSocket& socket, const Endpoint& remote, std::uint32_t local_priority,
    const IceCredentials& credentials, const IceCheckOptions& options) {
  auto request = build_binding_request(local_priority, credentials, options);
  if (!request) return request.error();
  auto sent = socket.send_to(remote, request.value().message.data(),
                             request.value().message.size());
  if (!sent) return sent.error();

  const std::int64_t deadline = now_ms() + std::max(1, options.timeout_ms);
  std::array<char, 1500> buffer{};
  while (now_ms() < deadline) {
    Endpoint from;
    const IoResult received = socket.receive_from(
        buffer.data(), buffer.size(),
        static_cast<int>(
            std::min<std::int64_t>(deadline - now_ms(), 60000)),
        &from);
    if (received.status == IoStatus::kTimeout || received.bytes < 20U) continue;
    const auto* data = reinterpret_cast<const std::uint8_t*>(buffer.data());
    if (auto classified = classify_binding_response(
            data, received.bytes, from, remote, request.value().txid,
            credentials)) {
      return *classified;
    }
  }
  return Error(ErrorCode::kIo,
               "ice_connectivity_check: timed out waiting for response");
}

Result<IceCheckResult> ice_relay_connectivity_check(
    TurnSession& turn, const Endpoint& remote, std::uint32_t local_priority,
    const IceCredentials& credentials, const IceCheckOptions& options) {
  auto request = build_binding_request(local_priority, credentials, options);
  if (!request) return request.error();
  auto sent = turn.send_to(
      remote, std::string_view(
                  reinterpret_cast<const char*>(request.value().message.data()),
                  request.value().message.size()));
  if (!sent) return sent.error();

  const std::int64_t deadline = now_ms() + std::max(1, options.timeout_ms);
  while (now_ms() < deadline) {
    auto received = turn.receive(static_cast<int>(
        std::min<std::int64_t>(deadline - now_ms(), 60000)));
    if (!received) return received.error();
    if (!received.value().has_value()) continue;
    const TurnData& data = received.value().value();
    if (data.payload.size() < 20U) continue;
    const auto* bytes =
        reinterpret_cast<const std::uint8_t*>(data.payload.data());
    if (auto classified = classify_binding_response(
            bytes, data.payload.size(), data.peer, remote, request.value().txid,
            credentials)) {
      return *classified;
    }
  }
  return Error(ErrorCode::kIo,
               "ice_relay_connectivity_check: timed out waiting for response");
}

// Validates one datagram as an ICE Binding Request and builds the response
// (200 OK with XOR-MAPPED-ADDRESS, or 487 Role Conflict). Returns nullopt for
// malformed, unrelated or wrongly signed datagrams.
std::optional<std::pair<IceInboundRequest, std::vector<std::uint8_t>>>
process_binding_request(const std::uint8_t* data, std::size_t size,
                        const Endpoint& from,
                        const IceCredentials& credentials,
                        const IceCheckOptions& options,
                        std::uint64_t local_tie_breaker) {
  if (size < 20U || read_u16(data) != kBindingRequest) return std::nullopt;
  if (std::memcmp(data + 4U, kMagic.data(), kMagic.size()) != 0) {
    return std::nullopt;
  }
  std::array<std::uint8_t, 12> txid{};
  std::copy(data + 8U, data + 20U, txid.begin());
  // The peer signed with our local password (RFC 8445 section 7.2.2).
  if (!verify_integrity(data, size, credentials.local_password)) {
    return std::nullopt;
  }
  auto attributes = parse_attributes(data, size);
  if (!attributes) return std::nullopt;
  if (find_attribute(attributes.value(), kAttrUsername) !=
      credentials.local_ufrag + ":" + credentials.remote_ufrag) {
    return std::nullopt;
  }

  IceInboundRequest request;
  request.from = from;
  // USE-CANDIDATE is a zero-length attribute, so presence must be checked
  // by attribute type rather than a non-empty value.
  for (const StunAttribute& attribute : attributes.value()) {
    if (attribute.type == kAttrUseCandidate) request.use_candidate = true;
  }
  const std::string_view priority =
      find_attribute(attributes.value(), kAttrPriority);
  if (priority.size() == 4U) {
    const auto* bytes = reinterpret_cast<const std::uint8_t*>(priority.data());
    request.priority =
        (static_cast<std::uint32_t>(bytes[0]) << 24U) |
        (static_cast<std::uint32_t>(bytes[1]) << 16U) |
        (static_cast<std::uint32_t>(bytes[2]) << 8U) |
        static_cast<std::uint32_t>(bytes[3]);
  }
  const std::string_view controlling =
      find_attribute(attributes.value(), kAttrIceControlling);
  const std::string_view controlled =
      find_attribute(attributes.value(), kAttrIceControlled);
  request.peer_controlling = controlling.size() == 8U;
  const bool peer_controlled = controlled.size() == 8U;
  if (request.peer_controlling || peer_controlled) {
    const std::string_view tie =
        request.peer_controlling ? controlling : controlled;
    const auto* bytes = reinterpret_cast<const std::uint8_t*>(tie.data());
    for (std::size_t i = 0U; i < 8U; ++i) {
      request.peer_tie_breaker = (request.peer_tie_breaker << 8U) | bytes[i];
    }
  }

  // RFC 8445 section 7.3.1.1: identical role claims are a conflict. The
  // agent with the higher tie-breaker keeps its role and answers 487; the
  // other flips its role and answers normally.
  const bool conflict = (options.controlling && request.peer_controlling) ||
                        (!options.controlling && peer_controlled);
  std::vector<std::uint8_t> response;
  if (conflict) {
    if (local_tie_breaker >= request.peer_tie_breaker) {
      response = stun_message(kBadRequest, txid);
      std::string error(4U, '\0');
      error[2] = 4;
      error[3] = 87;
      append_attribute(&response, kAttrErrorCode, error);
      append_attribute(&response,
                       options.controlling ? kAttrIceControlling
                                           : kAttrIceControlled,
                       u64_attribute(local_tie_breaker));
    } else {
      request.role_flip = true;
    }
  }
  if (response.empty()) {
    response = stun_message(kBindingSuccess, txid);
    const std::string mapped = encode_xor_address(from, txid);
    if (mapped.empty()) return std::nullopt;
    append_attribute(&response, kAttrXorMapped, mapped);
  }
  append_integrity(&response, credentials.local_password);
  return std::make_pair(request, std::move(response));
}

Result<IceInboundRequest> ice_handle_binding_request(
    UdpSocket& socket, const IceCredentials& credentials,
    const IceCheckOptions& options) {
  if (credentials.local_ufrag.empty() || credentials.remote_ufrag.empty() ||
      credentials.local_password.empty()) {
    return Error(ErrorCode::kInvalidArgument,
                 "ice_handle_binding_request: incomplete ICE credentials");
  }
  const std::uint64_t local_tie_breaker =
      options.tie_breaker != 0U ? options.tie_breaker : random_tie_breaker();

  const std::int64_t deadline = now_ms() + std::max(1, options.timeout_ms);
  std::array<char, 1500> buffer{};
  while (now_ms() < deadline) {
    Endpoint from;
    const IoResult received = socket.receive_from(
        buffer.data(), buffer.size(),
        static_cast<int>(std::min<std::int64_t>(deadline - now_ms(), 60000)),
        &from);
    if (received.status == IoStatus::kTimeout || received.bytes < 20U) continue;
    const auto* data = reinterpret_cast<const std::uint8_t*>(buffer.data());
    auto processed = process_binding_request(data, received.bytes, from,
                                              credentials, options,
                                              local_tie_breaker);
    if (!processed) continue;
    const auto sent = socket.send_to(
        from, processed->second.data(), processed->second.size());
    if (!sent) return sent.error();
    return processed->first;
  }
  return Error(ErrorCode::kIo,
               "ice_handle_binding_request: timed out waiting for request");
}

bool ice_is_stun(std::string_view datagram) noexcept {
  if (datagram.size() < 20U) return false;
  const auto* bytes = reinterpret_cast<const std::uint8_t*>(datagram.data());
  if ((bytes[0] & 0xC0U) != 0U) return false;
  return std::memcmp(bytes + 4U, kMagic.data(), kMagic.size()) == 0;
}

std::uint64_t ice_random_tie_breaker() { return random_tie_breaker(); }

Result<std::string> ice_build_binding_request_packet(
    std::uint32_t local_priority, const IceCredentials& credentials,
    const IceCheckOptions& options, std::array<std::uint8_t, 12>* txid_out) {
  auto request = build_binding_request(local_priority, credentials, options);
  if (!request) return request.error();
  if (txid_out != nullptr) *txid_out = request.value().txid;
  const auto* bytes = reinterpret_cast<const char*>(
      request.value().message.data());
  return std::string(bytes, request.value().message.size());
}

Result<std::optional<IceCheckResult>> ice_classify_binding_response_packet(
    std::string_view datagram, const Endpoint& from, const Endpoint& remote,
    const std::array<std::uint8_t, 12>& txid,
    const IceCredentials& credentials) {
  const auto* data = reinterpret_cast<const std::uint8_t*>(datagram.data());
  return classify_binding_response(data, datagram.size(), from, remote, txid,
                                   credentials);
}

Result<std::optional<IceBindingPacket>> ice_process_binding_datagram(
    std::string_view datagram, const Endpoint& from,
    const IceCredentials& credentials, bool local_controlling,
    std::uint64_t local_tie_breaker) {
  if (credentials.local_ufrag.empty() || credentials.remote_ufrag.empty() ||
      credentials.local_password.empty()) {
    return Error(ErrorCode::kInvalidArgument,
                 std::string(__func__) + ": incomplete ICE credentials");
  }
  IceCheckOptions options;
  options.controlling = local_controlling;
  options.tie_breaker = local_tie_breaker;
  const auto* data = reinterpret_cast<const std::uint8_t*>(datagram.data());
  auto processed = process_binding_request(data, datagram.size(), from,
                                           credentials, options,
                                           local_tie_breaker);
  if (!processed) {
    return std::optional<IceBindingPacket>(std::nullopt);
  }
  IceBindingPacket packet;
  packet.inbound = processed->first;
  const auto& reply_bytes = processed->second;
  packet.reply.assign(reinterpret_cast<const char*>(reply_bytes.data()),
                      reply_bytes.size());
  return std::optional<IceBindingPacket>(std::move(packet));
}

Result<IceInboundRequest> ice_handle_relay_binding_request(
    TurnSession& turn, const IceCredentials& credentials,
    const IceCheckOptions& options) {
  if (credentials.local_ufrag.empty() || credentials.remote_ufrag.empty() ||
      credentials.local_password.empty()) {
    return Error(ErrorCode::kInvalidArgument,
                 "ice_handle_relay_binding_request: incomplete ICE credentials");
  }
  const std::uint64_t local_tie_breaker =
      options.tie_breaker != 0U ? options.tie_breaker : random_tie_breaker();

  const std::int64_t deadline = now_ms() + std::max(1, options.timeout_ms);
  while (now_ms() < deadline) {
    auto received = turn.receive(static_cast<int>(
        std::min<std::int64_t>(deadline - now_ms(), 60000)));
    if (!received) return received.error();
    if (!received.value().has_value()) continue;
    const TurnData& data = received.value().value();
    if (data.payload.size() < 20U) continue;
    const auto* bytes =
        reinterpret_cast<const std::uint8_t*>(data.payload.data());
    auto processed = process_binding_request(bytes, data.payload.size(),
                                              data.peer, credentials, options,
                                              local_tie_breaker);
    if (!processed) continue;
    auto sent = turn.send_to(
        data.peer, std::string_view(
                       reinterpret_cast<const char*>(processed->second.data()),
                       processed->second.size()));
    if (!sent) return sent.error();
    return processed->first;
  }
  return Error(ErrorCode::kIo,
               "ice_handle_relay_binding_request: timed out waiting for request");
}

// Sends `request` (identical bytes and transaction id on every retransmission,
// RFC 8445 section 7.2.4) and waits one RTO for a matching response. Retries up
// to `max_retransmits` times. Returns a classified result when a matching,
// authenticated response arrives, or nullopt when all transmissions time out.
// Transport errors are returned as Error.
Result<std::optional<IceCheckResult>> exchange_check_frames(
    IceCandidatePair& pair, const BindingRequest& request, UdpSocket* socket,
    TurnSession* turn, const IceCredentials& credentials, int rto_ms,
    int max_retransmits) {
  const bool via_relay = turn != nullptr;
  for (int attempt = 0; attempt <= max_retransmits; ++attempt) {
    if (via_relay) {
      auto sent = turn->send_to(
          pair.remote.endpoint,
          std::string_view(
              reinterpret_cast<const char*>(request.message.data()),
              request.message.size()));
      if (!sent) return sent.error();
    } else {
      auto sent = socket->send_to(pair.remote.endpoint, request.message.data(),
                                  request.message.size());
      if (!sent) return sent.error();
    }

    const std::int64_t deadline = now_ms() + std::max(1, rto_ms);
    while (now_ms() < deadline) {
      const int wait_ms = static_cast<int>(
          std::min<std::int64_t>(deadline - now_ms(), 60000));
      if (via_relay) {
        auto received = turn->receive(wait_ms);
        if (!received) return received.error();
        if (!received.value().has_value()) continue;
        const TurnData& data = received.value().value();
        if (data.payload.size() < 20U) continue;
        const auto* bytes =
            reinterpret_cast<const std::uint8_t*>(data.payload.data());
        if (auto classified = classify_binding_response(
                bytes, data.payload.size(), data.peer, pair.remote.endpoint,
                request.txid, credentials)) {
          return classified;
        }
      } else {
        std::array<char, 1500> buffer{};
        Endpoint from;
        const IoResult received =
            socket->receive_from(buffer.data(), buffer.size(), wait_ms, &from);
        if (received.status == IoStatus::kTimeout || received.bytes < 20U) {
          continue;
        }
        const auto* data = reinterpret_cast<const std::uint8_t*>(buffer.data());
        if (auto classified = classify_binding_response(
                data, received.bytes, from, pair.remote.endpoint, request.txid,
                credentials)) {
          return classified;
        }
      }
    }
  }
  return std::optional<IceCheckResult>(std::nullopt);
}

struct IceAgent::Impl {
  std::vector<IceCandidate> local;
  std::vector<IceCandidate> remote;
  std::vector<IceCandidatePair> pairs;
  IceCredentials credentials;
  bool controlling = true;
  int timeout_ms = 3000;
  IceScheduleOptions schedule;
  std::uint64_t tie_breaker = 0U;
  TurnSession* turn = nullptr;  // non-owning; provided by create_with_relay()
  std::int64_t next_ta_ms = 0U;
  std::size_t checked_count = 0U;
  std::optional<IceCandidatePair> selected;

  Impl(std::vector<IceCandidate> local_candidates,
       std::vector<IceCandidate> remote_candidates, IceCredentials creds,
       bool is_controlling, int check_timeout, IceScheduleOptions sched)
      : local(std::move(local_candidates)),
        remote(std::move(remote_candidates)),
        credentials(std::move(creds)),
        controlling(is_controlling),
        timeout_ms(check_timeout),
        schedule(sched),
        tie_breaker(random_tie_breaker()) {
    for (const IceCandidate& local_candidate : local) {
      for (const IceCandidate& remote_candidate : remote) {
        IceCandidatePair pair;
        pair.local = local_candidate;
        pair.remote = remote_candidate;
        pair.priority = ice_pair_priority(local_candidate.priority,
                                          remote_candidate.priority,
                                          controlling);
        pairs.push_back(std::move(pair));
      }
    }
    sort_pairs();
  }

  void sort_pairs() {
    std::stable_sort(pairs.begin(), pairs.end(),
                     [](const IceCandidatePair& left,
                        const IceCandidatePair& right) {
                       return left.priority > right.priority;
                     });
  }

  void flip_role_and_recompute() {
    controlling = !controlling;
    for (IceCandidatePair& item : pairs) {
      item.priority = ice_pair_priority(item.local.priority,
                                        item.remote.priority, controlling);
    }
    sort_pairs();
  }

  // Only candidates reachable from a socket we own can be actively checked:
  // host / server-reflexive bases are bindable locally; relay needs the
  // attached TurnSession (create_with_relay).
  bool checkable(const IceCandidate& candidate) const {
    if (candidate.type == IceCandidateType::kHost ||
        candidate.type == IceCandidateType::kServerReflexive) {
      return true;
    }
    if (candidate.type == IceCandidateType::kRelay) {
      return turn != nullptr;
    }
    return false;
  }

  bool due_pair(const IceCandidatePair& pair) const {
    return pair.state == IcePairState::kWaiting && !pair.checked &&
           !pair.valid && checkable(pair.local);
  }

  bool has_checkable_work() const {
    for (const IceCandidatePair& pair : pairs) {
      if (due_pair(pair)) return true;
    }
    return false;
  }

  // Returns the index of the next pair to check: triggered checks first
  // (RFC 8445 section 7.3.1.4), then ordinary pairs in priority order.
  std::optional<std::size_t> select_next_pair() const {
    for (std::size_t i = 0U; i < pairs.size(); ++i) {
      if (pairs[i].triggered && due_pair(pairs[i])) return i;
    }
    for (std::size_t i = 0U; i < pairs.size(); ++i) {
      if (due_pair(pairs[i])) return i;
    }
    return std::nullopt;
  }

  // Runs one full check transaction for `pair` (RTO retransmissions and at
  // most one role-conflict retry), updating its state. A timeout is a normal
  // kFailed transition, not an API error; transport failures are returned.
  Result<void> run_check(IceCandidatePair& pair) {
    pair.state = IcePairState::kInProgress;
    const bool via_relay = pair.local.type == IceCandidateType::kRelay;
    std::unique_ptr<UdpSocket> socket;
    if (!via_relay) {
      auto bound = UdpSocket::bind(pair.local.base);
      if (!bound) return bound.error();
      socket = std::move(bound).take();
    }
    const int rto_ms = std::max(1, schedule.rto_ms);
    const int max_retransmits = std::max(0, schedule.max_retransmits);

    bool flipped = false;
    for (;;) {
      IceCheckOptions options;
      options.controlling = controlling;
      options.tie_breaker = tie_breaker;
      options.use_candidate = schedule.aggressive_nomination && controlling;
      options.timeout_ms = rto_ms;
      auto request =
          build_binding_request(pair.local.priority, credentials, options);
      if (!request) return request.error();

      auto exchange = exchange_check_frames(
          pair, request.value(), socket.get(), via_relay ? turn : nullptr,
          credentials, rto_ms, max_retransmits);
      if (!exchange) return exchange.error();
      if (exchange.value().has_value()) {
        const IceCheckResult& result = exchange.value().value();
        if (result.role_conflict && !flipped) {
          // RFC 8445 section 7.2.5.1: repair the role from what THIS agent
          // advertised and retry the same pair once with fresh credentials.
          flip_role_and_recompute();
          flipped = true;
          continue;
        }
        if (result.succeeded) {
          pair.state = IcePairState::kSucceeded;
          pair.valid = true;
          pair.checked = true;
          pair.triggered = false;
          ++checked_count;
          return {};
        }
      }
      pair.state = IcePairState::kFailed;
      pair.checked = true;
      pair.triggered = false;
      ++checked_count;
      return {};
    }
  }

  // Shared post-processing for UDP and relay inbound Binding requests.
  Result<IceCandidatePair> promote_inbound(const IceInboundRequest& inbound,
                                           const char* function) {
    if (inbound.role_flip) flip_role_and_recompute();

    // RFC 8445 section 7.3.1.4: the source address of a validated inbound
    // request becomes a peer-reflexive remote candidate. Its priority comes
    // from the peer's PRIORITY attribute when present.
    IceCandidate peer_reflexive;
    peer_reflexive.type = IceCandidateType::kPeerReflexive;
    peer_reflexive.foundation = "prflx:" + inbound.from.host;
    peer_reflexive.endpoint = inbound.from;
    peer_reflexive.base = inbound.from;
    peer_reflexive.priority =
        inbound.priority != 0U
            ? inbound.priority
            : ice_candidate_priority(IceCandidateType::kPeerReflexive,
                                     std::numeric_limits<std::uint16_t>::max(),
                                     1);
    add_pairs(peer_reflexive, true);

    // Mark checkable local pairs to that observed address valid (the peer
    // proved it can reach us from there) and check-wrapped so step() and
    // check_next() skip them. Other pairs to this remote become triggered
    // checks so step() verifies them first.
    std::optional<std::size_t> best;
    for (std::size_t i = 0U; i < pairs.size(); ++i) {
      const IceCandidatePair& pair = pairs[i];
      if (!same_endpoint(pair.remote.endpoint, peer_reflexive.endpoint) ||
          pair.remote.type != IceCandidateType::kPeerReflexive ||
          !checkable(pair.local)) {
        continue;
      }
      if (!best.has_value() || pair.priority > pairs[*best].priority) best = i;
    }
    if (!best.has_value()) {
      return Error(ErrorCode::kInvalidState,
                   std::string(function) + ": no checkable pair for peer address");
    }
    // The peer proved it can reach us from this address, so the highest-priority
    // matching pair is immediately valid; the remaining pairs to this remote
    // become triggered checks (RFC 8445 section 7.3.1.4) for step().
    for (std::size_t i = 0U; i < pairs.size(); ++i) {
      IceCandidatePair& pair = pairs[i];
      if (!same_endpoint(pair.remote.endpoint, peer_reflexive.endpoint) ||
          pair.remote.type != IceCandidateType::kPeerReflexive ||
          !checkable(pair.local)) {
        continue;
      }
      if (i == *best) {
        if (!pair.checked) {
          pair.checked = true;
          ++checked_count;
        }
        pair.valid = true;
        pair.state = IcePairState::kSucceeded;
        pair.triggered = false;
        if (inbound.use_candidate && !controlling) {
          // RFC 8445 section 6.2.4.2.1: a controlled agent nominates the
          // pair on which it receives a valid USE-CANDIDATE request.
          pair.nominated = true;
          selected = pair;
        }
      } else if (pair.state == IcePairState::kWaiting) {
        pair.triggered = true;
      }
    }
    return pairs[*best];
  }

  // Forms pairs between `candidate` and the opposite side, skipping duplicates,
  // and keeps `pairs` sorted by descending priority. Returns the count added.
  std::size_t add_pairs(const IceCandidate& candidate, bool is_remote) {
    std::size_t added = 0U;
    if (is_remote) {
      remote.push_back(candidate);
      for (const IceCandidate& local_candidate : local) {
        if (insert_pair(local_candidate, candidate)) ++added;
      }
    } else {
      local.push_back(candidate);
      for (const IceCandidate& remote_candidate : remote) {
        if (insert_pair(candidate, remote_candidate)) ++added;
      }
    }
    sort_pairs();
    return added;
  }

  bool insert_pair(const IceCandidate& local_candidate,
                   const IceCandidate& remote_candidate) {
    for (const IceCandidatePair& existing : pairs) {
      if (same_endpoint(existing.local.endpoint, local_candidate.endpoint) &&
          same_endpoint(existing.remote.endpoint, remote_candidate.endpoint) &&
          existing.local.type == local_candidate.type &&
          existing.remote.type == remote_candidate.type) {
        return false;
      }
    }
    IceCandidatePair pair;
    pair.local = local_candidate;
    pair.remote = remote_candidate;
    pair.priority = ice_pair_priority(local_candidate.priority,
                                      remote_candidate.priority, controlling);
    pairs.push_back(std::move(pair));
    return true;
  }
};

IceAgent::IceAgent() = default;
IceAgent::~IceAgent() = default;
IceAgent::IceAgent(IceAgent&&) noexcept = default;
IceAgent& IceAgent::operator=(IceAgent&&) noexcept = default;

Result<IceAgent> IceAgent::create(std::vector<IceCandidate> local,
                                  std::vector<IceCandidate> remote,
                                  IceCredentials credentials, bool controlling,
                                  int timeout_ms, IceScheduleOptions schedule) {
  if (local.empty() || remote.empty()) {
    return Error(ErrorCode::kInvalidArgument,
                 "IceAgent::create: need at least one candidate per side");
  }
  IceAgent agent;
  agent.impl_ = std::make_unique<Impl>(std::move(local), std::move(remote),
                                       std::move(credentials), controlling,
                                       timeout_ms, schedule);
  return agent;
}

Result<IceAgent> IceAgent::create_with_relay(
    std::vector<IceCandidate> local, std::vector<IceCandidate> remote,
    IceCredentials credentials, bool controlling, TurnSession& turn,
    int timeout_ms, IceScheduleOptions schedule) {
  auto agent = create(std::move(local), std::move(remote),
                      std::move(credentials), controlling, timeout_ms,
                      schedule);
  if (!agent) return agent.error();
  agent.value().impl_->turn = &turn;
  return agent;
}

Result<std::size_t> IceAgent::check_next() {
  if (impl_->selected.has_value()) {
    return Error(ErrorCode::kInvalidState,
                 "IceAgent::check_next: a pair has been nominated");
  }
  for (IceCandidatePair& pair : impl_->pairs) {
    if (pair.checked) continue;
    pair.checked = true;
    ++impl_->checked_count;
    if (pair.valid || !impl_->checkable(pair.local)) continue;

    // RFC 8445 section 7.2.5.1: after a 487, switch the role based on what THIS
    // agent advertised and retry the pair once with the corrected role.
    bool flipped = false;
    for (;;) {
      auto socket = UdpSocket::bind(pair.local.base);
      if (!socket) return socket.error();
      IceCheckOptions check_options;
      check_options.controlling = impl_->controlling;
      check_options.timeout_ms = impl_->timeout_ms;
      auto result = ice_connectivity_check(*socket.value(), pair.remote.endpoint,
                                           pair.local.priority,
                                           impl_->credentials, check_options);
      if (!result) return result.error();
      if (result.value().role_conflict && !flipped) {
        impl_->flip_role_and_recompute();
        flipped = true;
        continue;  // retry the same pair with the new role
      }
      if (result.value().succeeded) {
        pair.valid = true;
        pair.state = IcePairState::kSucceeded;
      } else {
        pair.state = IcePairState::kFailed;
      }
      break;
    }
    return impl_->checked_count;
  }
  return impl_->checked_count;
}

Result<std::size_t> IceAgent::step(std::int64_t now_ms) {
  if (impl_->selected.has_value()) return 0U;
  if (now_ms < impl_->next_ta_ms) return 0U;
  const auto index = impl_->select_next_pair();
  if (!index.has_value()) return 0U;
  // Ta pacing applies to check starts, not to their blocking duration.
  impl_->next_ta_ms = now_ms + std::max(1, impl_->schedule.ta_ms);
  auto ran = impl_->run_check(impl_->pairs[*index]);
  if (!ran) return ran.error();
  if (impl_->schedule.aggressive_nomination && impl_->controlling &&
      impl_->pairs[*index].state == IcePairState::kSucceeded) {
    impl_->pairs[*index].nominated = true;
    impl_->selected = impl_->pairs[*index];
  }
  return 1U;
}

std::int64_t IceAgent::next_due_ms(std::int64_t now_ms) const {
  if (impl_->selected.has_value() || !impl_->has_checkable_work()) return 0U;
  return std::max(now_ms, impl_->next_ta_ms);
}

Result<IceCandidatePair> IceAgent::nominate() {
  if (!impl_->controlling) {
    return Error(ErrorCode::kInvalidState,
                 "IceAgent::nominate: only the controlling agent nominates");
  }
  IceCandidatePair* best = nullptr;
  for (IceCandidatePair& pair : impl_->pairs) {
    if (!pair.valid) continue;
    if (best == nullptr || pair.priority > best->priority) best = &pair;
  }
  if (best == nullptr) {
    return Error(ErrorCode::kInvalidState,
                 "IceAgent::nominate: no valid pair available");
  }

  IceCheckOptions check_options;
  check_options.controlling = true;
  check_options.use_candidate = true;
  check_options.timeout_ms = impl_->timeout_ms;
  IceCheckResult result;
  if (best->local.type == IceCandidateType::kRelay) {
    auto relayed = ice_relay_connectivity_check(
        *impl_->turn, best->remote.endpoint, best->local.priority,
        impl_->credentials, check_options);
    if (!relayed) return relayed.error();
    result = relayed.value();
  } else {
    auto socket = UdpSocket::bind(best->local.base);
    if (!socket) return socket.error();
    auto checked = ice_connectivity_check(
        *socket.value(), best->remote.endpoint, best->local.priority,
        impl_->credentials, check_options);
    if (!checked) return checked.error();
    result = checked.value();
  }
  if (!result.succeeded) {
    return Error(ErrorCode::kIo,
                 "IceAgent::nominate: nomination check was not accepted");
  }
  best->nominated = true;
  impl_->selected = *best;
  return *best;
}

Result<std::size_t> IceAgent::add_remote_candidate(
    const IceCandidate& candidate) {
  if (impl_->selected.has_value()) {
    return Error(ErrorCode::kInvalidState,
                 "IceAgent::add_remote_candidate: a pair has been nominated");
  }
  if (candidate.endpoint.host.empty() || candidate.endpoint.port == 0U) {
    return Error(ErrorCode::kInvalidArgument,
                 "IceAgent::add_remote_candidate: invalid candidate endpoint");
  }
  return impl_->add_pairs(candidate, true);
}

Result<IceCandidatePair> IceAgent::handle_inbound(UdpSocket& socket,
                                                  int timeout_ms) {
  IceCheckOptions options;
  options.controlling = impl_->controlling;
  options.tie_breaker = impl_->tie_breaker;
  options.timeout_ms = timeout_ms;
  auto inbound = ice_handle_binding_request(socket, impl_->credentials, options);
  if (!inbound) return inbound.error();
  // Once a pair is nominated we still answer retransmitted Binding Requests
  // (including USE-CANDIDATE) without disturbing the selected pair.
  if (impl_->selected.has_value()) return *impl_->selected;
  return impl_->promote_inbound(inbound.value(), "IceAgent::handle_inbound");
}

Result<IceCandidatePair> IceAgent::handle_relay_inbound(int timeout_ms) {
  if (impl_->turn == nullptr) {
    return Error(ErrorCode::kInvalidState,
                 "IceAgent::handle_relay_inbound: requires create_with_relay()");
  }
  IceCheckOptions options;
  options.controlling = impl_->controlling;
  options.tie_breaker = impl_->tie_breaker;
  options.timeout_ms = timeout_ms;
  auto inbound = ice_handle_relay_binding_request(
      *impl_->turn, impl_->credentials, options);
  if (!inbound) return inbound.error();
  if (impl_->selected.has_value()) return *impl_->selected;
  return impl_->promote_inbound(inbound.value(),
                                "IceAgent::handle_relay_inbound");
}

const std::vector<IceCandidatePair>& IceAgent::pairs() const {
  return impl_->pairs;
}

std::optional<IceCandidatePair> IceAgent::selected() const {
  return impl_->selected;
}

bool IceAgent::controlling() const noexcept { return impl_->controlling; }

}  // namespace apparch::platform
