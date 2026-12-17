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
      // The allocation lives only for this call. The relay candidate is a
      // description for signaling; callers that actually relay traffic must
      // create and keep their own TurnSession.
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

Result<IceCheckResult> ice_connectivity_check(
    UdpSocket& socket, const Endpoint& remote, std::uint32_t local_priority,
    const IceCredentials& credentials, const IceCheckOptions& options) {
  if (credentials.local_ufrag.empty() || credentials.remote_ufrag.empty() ||
      credentials.remote_password.empty()) {
    return Error(ErrorCode::kInvalidArgument,
                 "ice_connectivity_check: incomplete ICE credentials");
  }
  const std::array<std::uint8_t, 12> txid = random_txid();
  std::vector<std::uint8_t> message =
      stun_message(kBindingRequest, txid);

  // USERNAME is "remote fragment : local fragment"; the short-term key is the
  // password provided by the peer (RFC 8445 section 7.2.2).
  append_attribute(&message, kAttrUsername,
                   credentials.remote_ufrag + ":" + credentials.local_ufrag);
  // PRIORITY carries the local candidate computed with the peer-reflexive type
  // preference but the same local preference and component (RFC 8445 7.1.1).
  const std::uint16_t local_pref =
      static_cast<std::uint16_t>((local_priority >> 8U) & 0xFFFFU);
  const int component = 256 - static_cast<int>(local_priority & 0xFFU);
  append_attribute(&message, kAttrPriority,
                   u32_attribute(ice_candidate_priority(
                       IceCandidateType::kPeerReflexive, local_pref,
                       component)));
  const std::uint64_t tie_breaker =
      options.tie_breaker != 0U ? options.tie_breaker : random_tie_breaker();
  append_attribute(&message,
                   options.controlling ? kAttrIceControlling
                                       : kAttrIceControlled,
                   u64_attribute(tie_breaker));
  if (options.controlling && options.use_candidate) {
    append_attribute(&message, kAttrUseCandidate, {});
  }
  append_integrity(&message, credentials.remote_password);

  auto sent = socket.send_to(remote, message.data(), message.size());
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
    if (!same_endpoint(from, remote)) continue;
    const auto* data = reinterpret_cast<const std::uint8_t*>(buffer.data());
    if (std::memcmp(data + 4U, kMagic.data(), kMagic.size()) != 0 ||
        std::memcmp(data + 8U, txid.data(), txid.size()) != 0) {
      continue;
    }
    const std::uint16_t type = read_u16(data);
    if (type != kBindingSuccess && type != kBadRequest) continue;
    // Responses use the same peer-provided password as the request and carry
    // no USERNAME attribute (RFC 8445 section 7.2.2).
    if (!verify_integrity(data, received.bytes, credentials.remote_password)) {
      continue;
    }
    auto attributes = parse_attributes(data, received.bytes);
    if (!attributes) continue;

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
      }
      return result;
    }
    result.succeeded = true;
    result.mapped = decode_xor_address(
        find_attribute(attributes.value(), kAttrXorMapped), txid);
    return result;
  }
  return Error(ErrorCode::kIo,
               "ice_connectivity_check: timed out waiting for response");
}

struct IceAgent::Impl {
  std::vector<IceCandidate> local;
  std::vector<IceCandidate> remote;
  std::vector<IceCandidatePair> pairs;
  IceCredentials credentials;
  bool controlling = true;
  int timeout_ms = 3000;
  std::size_t checked = 0U;
  std::optional<IceCandidatePair> selected;

  Impl(std::vector<IceCandidate> local_candidates,
       std::vector<IceCandidate> remote_candidates, IceCredentials creds,
       bool is_controlling, int check_timeout)
      : local(std::move(local_candidates)),
        remote(std::move(remote_candidates)),
        credentials(std::move(creds)),
        controlling(is_controlling),
        timeout_ms(check_timeout) {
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
    std::stable_sort(pairs.begin(), pairs.end(),
                     [](const IceCandidatePair& left,
                        const IceCandidatePair& right) {
                       return left.priority > right.priority;
                     });
  }

  // Only candidates reachable from a local socket can be actively checked.
  // Relay pairs need a TURN allocation and are left for the caller (documented
  // boundary); host and server-reflexive bases are bindable locally.
  bool checkable(const IceCandidate& candidate) const {
    return candidate.type == IceCandidateType::kHost ||
           candidate.type == IceCandidateType::kServerReflexive;
  }
};

IceAgent::IceAgent() = default;
IceAgent::~IceAgent() = default;
IceAgent::IceAgent(IceAgent&&) noexcept = default;
IceAgent& IceAgent::operator=(IceAgent&&) noexcept = default;

Result<IceAgent> IceAgent::create(std::vector<IceCandidate> local,
                                  std::vector<IceCandidate> remote,
                                  IceCredentials credentials, bool controlling,
                                  int timeout_ms) {
  if (local.empty() || remote.empty()) {
    return Error(ErrorCode::kInvalidArgument,
                 "IceAgent::create: need at least one candidate per side");
  }
  IceAgent agent;
  agent.impl_ = std::make_unique<Impl>(std::move(local), std::move(remote),
                                       std::move(credentials), controlling,
                                       timeout_ms);
  return agent;
}

Result<std::size_t> IceAgent::check_next() {
  if (impl_->selected.has_value()) {
    return Error(ErrorCode::kInvalidState,
                 "IceAgent::check_next: a pair has been nominated");
  }
  for (std::size_t index = impl_->checked; index < impl_->pairs.size();
       ++index) {
    IceCandidatePair& pair = impl_->pairs[index];
    if (pair.valid || !impl_->checkable(pair.local)) {
      impl_->checked = index + 1U;
      continue;
    }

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
        impl_->controlling = !impl_->controlling;
        // Pair priorities depend on the role; recompute them (nominate() picks
        // the maximum over all pairs, so re-sorting is not required here).
        for (IceCandidatePair& item : impl_->pairs) {
          item.priority = ice_pair_priority(item.local.priority,
                                            item.remote.priority,
                                            impl_->controlling);
        }
        flipped = true;
        continue;  // retry the same pair with the new role
      }
      if (result.value().succeeded) pair.valid = true;
      break;
    }
    impl_->checked = index + 1U;
    return impl_->checked;
  }
  impl_->checked = impl_->pairs.size();
  return impl_->checked;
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

  auto socket = UdpSocket::bind(best->local.base);
  if (!socket) return socket.error();
  IceCheckOptions check_options;
  check_options.controlling = true;
  check_options.use_candidate = true;
  check_options.timeout_ms = impl_->timeout_ms;
  auto result = ice_connectivity_check(*socket.value(), best->remote.endpoint,
                                       best->local.priority,
                                       impl_->credentials, check_options);
  if (!result) return result.error();
  if (!result.value().succeeded) {
    return Error(ErrorCode::kIo,
                 "IceAgent::nominate: nomination check was not accepted");
  }
  best->nominated = true;
  impl_->selected = *best;
  return *best;
}

const std::vector<IceCandidatePair>& IceAgent::pairs() const {
  return impl_->pairs;
}

std::optional<IceCandidatePair> IceAgent::selected() const {
  return impl_->selected;
}

bool IceAgent::controlling() const noexcept { return impl_->controlling; }

}  // namespace apparch::platform
