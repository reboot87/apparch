// Minimal RFC 8445 ICE exercised against a local fake peer. The fake peer
// checks the parts that matter for interop: USERNAME = remote:local, the
// short-term MESSAGE-INTEGRITY key, PRIORITY, the role attribute and
// USE-CANDIDATE on nomination. It can also answer with a 487 Role Conflict.
#include "support/test_helpers.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include "foundation/diagnostics/test.hpp"
#include "foundation/text/checksum.hpp"
#include "platform/ice.hpp"

namespace {

using apparch::foundation::Sha1Digest;
using apparch::foundation::hmac_sha1;
using apparch::platform::Endpoint;
using apparch::platform::IceAgent;
using apparch::platform::IceCandidate;
using apparch::platform::IceCandidateType;
using apparch::platform::IceCheckOptions;
using apparch::platform::IceCredentials;
using apparch::platform::IoStatus;
using apparch::platform::UdpSocket;

constexpr std::uint16_t kBadRequest = 0x0111U;
constexpr std::uint16_t kSuccess = 0x0101U;
constexpr std::uint16_t kAttrUsername = 0x0006U;
constexpr std::uint16_t kAttrMessageIntegrity = 0x0008U;
constexpr std::uint16_t kAttrErrorCode = 0x0009U;
constexpr std::uint16_t kAttrXorMapped = 0x0020U;
constexpr std::uint16_t kAttrPriority = 0x0024U;
constexpr std::uint16_t kAttrUseCandidate = 0x0025U;
constexpr std::uint16_t kAttrIceControlled = 0x8029U;
constexpr std::uint16_t kAttrIceControlling = 0x802AU;
constexpr std::array<std::uint8_t, 4> kMagic{0x21U, 0x12U, 0xA4U, 0x42U};

constexpr std::string_view kLocalUfrag = "LFRAG";
constexpr std::string_view kLocalPassword = "LPASS";
constexpr std::string_view kRemoteUfrag = "RFRAG";
constexpr std::string_view kRemotePassword = "RPASS";

std::uint16_t read_u16(const std::uint8_t* data) {
  return static_cast<std::uint16_t>(
      (static_cast<std::uint16_t>(data[0]) << 8U) | data[1]);
}

void write_u16(std::uint8_t* data, std::uint16_t value) {
  data[0] = static_cast<std::uint8_t>(value >> 8U);
  data[1] = static_cast<std::uint8_t>(value & 0xFFU);
}

struct Attribute {
  std::uint16_t type = 0U;
  std::size_t offset = 0U;
  std::string_view value;
};

std::vector<Attribute> attributes(const std::uint8_t* data, std::size_t size) {
  std::vector<Attribute> result;
  std::size_t offset = 20U;
  while (offset + 4U <= size) {
    const std::uint16_t type = read_u16(data + offset);
    const std::size_t length = read_u16(data + offset + 2U);
    offset += 4U;
    if (length > size - offset) break;
    result.push_back(
        {type, offset - 4U,
         std::string_view(reinterpret_cast<const char*>(data + offset),
                          length)});
    const std::size_t padded = (length + 3U) & ~std::size_t{3U};
    if (padded > size - offset) break;
    offset += padded;
  }
  return result;
}

std::string_view find(const std::vector<Attribute>& list,
                      std::uint16_t type) {
  for (const Attribute& attribute : list) {
    if (attribute.type == type) return attribute.value;
  }
  return {};
}

bool has(const std::vector<Attribute>& list, std::uint16_t type) {
  for (const Attribute& attribute : list) {
    if (attribute.type == type) return true;
  }
  return false;
}

bool verify(const std::uint8_t* data, std::size_t size,
            const std::vector<Attribute>& list, std::string_view key) {
  std::size_t offset = 0U;
  for (const Attribute& attribute : list) {
    if (attribute.type == kAttrMessageIntegrity) {
      offset = attribute.offset;
      break;
    }
  }
  if (offset == 0U || offset + 24U > size) return false;
  std::vector<std::uint8_t> input(data, data + offset);
  write_u16(input.data() + 2U,
            static_cast<std::uint16_t>(offset - 20U + 24U));
  const Sha1Digest expected = hmac_sha1(
      key, std::string_view(reinterpret_cast<const char*>(input.data()),
                            input.size()));
  return std::memcmp(expected.bytes.data(), data + offset + 4U,
                     expected.bytes.size()) == 0;
}

std::vector<std::uint8_t> message(
    std::uint16_t type, const std::array<std::uint8_t, 12>& txid) {
  std::vector<std::uint8_t> out(20U, 0U);
  write_u16(out.data(), type);
  std::copy(kMagic.begin(), kMagic.end(), out.begin() + 4U);
  std::copy(txid.begin(), txid.end(), out.begin() + 8U);
  return out;
}

void append_attribute(std::vector<std::uint8_t>* out, std::uint16_t type,
                      std::string_view value) {
  out->push_back(0U);
  out->push_back(0U);
  write_u16(out->data() + out->size() - 2U, type);
  out->push_back(0U);
  out->push_back(0U);
  write_u16(out->data() + out->size() - 2U,
            static_cast<std::uint16_t>(value.size()));
  const std::size_t begin = out->size();
  out->insert(out->end(), value.begin(), value.end());
  while ((out->size() - begin) % 4U != 0U) out->push_back(0U);
}

void sign(std::vector<std::uint8_t>* out, std::string_view key) {
  write_u16(out->data() + 2U,
            static_cast<std::uint16_t>(out->size() - 20U + 24U));
  const Sha1Digest mac = hmac_sha1(
      key, std::string_view(reinterpret_cast<const char*>(out->data()),
                            out->size()));
  append_attribute(out, kAttrMessageIntegrity,
                   std::string_view(
                       reinterpret_cast<const char*>(mac.bytes.data()),
                       mac.bytes.size()));
  write_u16(out->data() + 2U,
            static_cast<std::uint16_t>(out->size() - 20U));
}

std::string xor_address(const Endpoint& endpoint,
                        const std::array<std::uint8_t, 12>& txid) {
  std::array<unsigned, 4> parts{};
  std::size_t part = 0U;
  std::size_t begin = 0U;
  while (part < 4U && begin <= endpoint.host.size()) {
    const std::size_t dot = endpoint.host.find('.', begin);
    const std::string segment = endpoint.host.substr(
        begin, dot == std::string_view::npos ? std::string_view::npos
                                             : dot - begin);
    parts[part++] = static_cast<unsigned>(std::stoul(segment));
    if (dot == std::string_view::npos) break;
    begin = dot + 1U;
  }
  std::string value(8U, '\0');
  value[1] = 1;
  const std::uint16_t port = static_cast<std::uint16_t>(
      endpoint.port ^
      (static_cast<std::uint16_t>(kMagic[0]) << 8U | kMagic[1]));
  write_u16(reinterpret_cast<std::uint8_t*>(value.data()) + 2U, port);
  for (std::size_t i = 0U; i < 4U; ++i) {
    value[4U + i] = static_cast<char>(parts[i] ^ kMagic[i]);
  }
  (void)txid;
  return value;
}

enum class PeerMode { kSuccess, kBadIntegrity, kRoleConflict };

struct FakePeerState {
  std::atomic<bool> done{false};
  std::atomic<int> requests{0};
  std::atomic<bool> saw_username{false};
  std::atomic<bool> saw_priority{false};
  std::atomic<bool> saw_controlling{false};
  std::atomic<bool> saw_controlled{false};
  std::atomic<bool> saw_use_candidate{false};
  std::atomic<bool> verified{false};
  PeerMode mode = PeerMode::kSuccess;
  Endpoint relay;
  FakePeerState() { relay = {"203.0.113.9", 40000U}; }
};

void serve_peer(UdpSocket& socket, FakePeerState& state) {
  while (!state.done.load()) {
    std::array<char, 1500> buffer{};
    Endpoint from;
    const auto received =
        socket.receive_from(buffer.data(), buffer.size(), 100, &from);
    if (received.status != IoStatus::kOk || received.bytes < 20U) continue;
    const auto* data = reinterpret_cast<const std::uint8_t*>(buffer.data());
    std::array<std::uint8_t, 12> txid{};
    std::copy(data + 8U, data + 20U, txid.begin());
    const std::vector<Attribute> list = attributes(data, received.bytes);

    state.requests.fetch_add(1U);
    state.saw_username.store(find(list, kAttrUsername) ==
                             std::string_view("RFRAG:LFRAG"));
    state.saw_priority.store(find(list, kAttrPriority).size() == 4U);
    state.saw_controlling.store(has(list, kAttrIceControlling));
    state.saw_controlled.store(has(list, kAttrIceControlled));
    state.saw_use_candidate.store(has(list, kAttrUseCandidate));
    state.verified.store(verify(data, received.bytes, list, kRemotePassword));

    std::vector<std::uint8_t> response;
    if (state.mode == PeerMode::kRoleConflict) {
      response = message(kBadRequest, txid);
      std::string error(4U, '\0');
      error[2] = 4;
      error[3] = 87;
      append_attribute(&response, kAttrErrorCode, error);
      append_attribute(&response, kAttrIceControlled, std::string(8U, '\0'));
      sign(&response, kRemotePassword);
    } else if (state.mode == PeerMode::kBadIntegrity) {
      response = message(kSuccess, txid);
      append_attribute(&response, kAttrXorMapped,
                       xor_address(state.relay, txid));
      sign(&response, "WRONGKEY");
    } else {
      response = message(kSuccess, txid);
      append_attribute(&response, kAttrXorMapped,
                       xor_address(state.relay, txid));
      sign(&response, kRemotePassword);
    }
    const auto sent = socket.send_to(from, response.data(), response.size());
    if (!sent.ok()) APPARCH_CHECK(false);
  }
}

IceCredentials credentials() {
  return IceCredentials{std::string(kLocalUfrag), std::string(kLocalPassword),
                        std::string(kRemoteUfrag),
                        std::string(kRemotePassword)};
}

struct PeerFixture {
  UdpSocket& socket;
  FakePeerState& state;
  std::thread thread;
  Endpoint endpoint;

  PeerFixture(UdpSocket& s, FakePeerState& st, PeerMode mode)
      : socket(s), state(st) {
    state.mode = mode;  // set before the server thread starts
    thread = std::thread([&] { serve_peer(socket, state); });
    endpoint = {"127.0.0.1", socket.port()};
  }
  ~PeerFixture() {
    state.done.store(true);
    thread.join();
  }
};

}  // namespace

APPARCH_TEST_CASE("ICE type preferences and candidate priority follow RFC 8445") {
  using apparch::platform::ice_candidate_priority;
  using apparch::platform::ice_type_preference;
  APPARCH_CHECK_EQ(ice_type_preference(IceCandidateType::kHost), 126U);
  APPARCH_CHECK_EQ(ice_type_preference(IceCandidateType::kPeerReflexive), 110U);
  APPARCH_CHECK_EQ(ice_type_preference(IceCandidateType::kServerReflexive), 100U);
  APPARCH_CHECK_EQ(ice_type_preference(IceCandidateType::kRelay), 0U);

  // host: 126<<24 | 65535<<8 | (256-1) = 2130706431
  APPARCH_CHECK_EQ(
      ice_candidate_priority(IceCandidateType::kHost, 65535U, 1), 2130706431U);
  // srflx: 100<<24 | 65535<<8 | 255 = 1694498815
  APPARCH_CHECK_EQ(ice_candidate_priority(IceCandidateType::kServerReflexive,
                                          65535U, 1),
                   1694498815U);
  // relay: 0<<24 | 65535<<8 | 255 = 16776960 + 255 = 16777215
  APPARCH_CHECK_EQ(
      ice_candidate_priority(IceCandidateType::kRelay, 65535U, 1), 16777215U);
}

APPARCH_TEST_CASE("ICE pair priority uses controlling/controlled formula") {
  using apparch::platform::ice_pair_priority;
  const std::uint32_t g = 2130706431U;  // controlling
  const std::uint32_t d = 1694498815U;  // controlled
  const std::uint64_t expected =
      (static_cast<std::uint64_t>(d) << 32U) + 2ULL * g + 1ULL;
  APPARCH_CHECK_EQ(ice_pair_priority(g, d, true), expected);
  // Symmetric when roles flip.
  const std::uint64_t expected_flipped =
      (static_cast<std::uint64_t>(d) << 32U) + 2ULL * g + 0ULL;
  APPARCH_CHECK_EQ(ice_pair_priority(g, d, false), expected_flipped);
}

APPARCH_TEST_CASE("ICE connectivity check validates credentials and reports mapped address") {
  auto server = UdpSocket::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(server.ok());
  FakePeerState state;
  PeerFixture peer(*server.value(), state, PeerMode::kSuccess);

  auto client = UdpSocket::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(client.ok());
  IceCheckOptions options;
  options.controlling = true;
  options.timeout_ms = 2000;
  const std::uint32_t local_priority =
      apparch::platform::ice_candidate_priority(IceCandidateType::kHost, 65535U,
                                                1);
  auto result = apparch::platform::ice_connectivity_check(
      *client.value(), peer.endpoint, local_priority, credentials(), options);

  APPARCH_CHECK(result.ok());
  APPARCH_CHECK(result.value().succeeded);
  APPARCH_CHECK_EQ(result.value().mapped.host, std::string("203.0.113.9"));
  APPARCH_CHECK_EQ(result.value().mapped.port, 40000U);
  APPARCH_CHECK(state.verified.load());
  APPARCH_CHECK(state.saw_username.load());
  APPARCH_CHECK(state.saw_priority.load());
  APPARCH_CHECK(state.saw_controlling.load());
  APPARCH_CHECK(!state.saw_controlled.load());
  APPARCH_CHECK(!state.saw_use_candidate.load());
}

APPARCH_TEST_CASE("ICE connectivity check rejects a wrongly signed response") {
  auto server = UdpSocket::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(server.ok());
  FakePeerState state;
  PeerFixture peer(*server.value(), state, PeerMode::kBadIntegrity);

  auto client = UdpSocket::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(client.ok());
  IceCheckOptions options;
  options.timeout_ms = 300;
  auto result = apparch::platform::ice_connectivity_check(
      *client.value(), peer.endpoint, 2130706431U, credentials(), options);
  // The only (badly signed) response is ignored, so the check times out.
  APPARCH_CHECK(!result.ok());
  if (!result.ok()) {
    APPARCH_CHECK(result.error().is(apparch::foundation::ErrorCode::kIo));
  }
}

APPARCH_TEST_CASE("ICE connectivity check surfaces role conflict") {
  auto server = UdpSocket::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(server.ok());
  FakePeerState state;
  PeerFixture peer(*server.value(), state, PeerMode::kRoleConflict);

  auto client = UdpSocket::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(client.ok());
  IceCheckOptions options;
  options.controlling = true;
  options.timeout_ms = 2000;
  auto result = apparch::platform::ice_connectivity_check(
      *client.value(), peer.endpoint, 2130706431U, credentials(), options);
  APPARCH_CHECK(result.ok());
  APPARCH_CHECK(result.value().role_conflict);
  APPARCH_CHECK(result.value().peer_claims_controlled);
}

APPARCH_TEST_CASE("ICE nomination sends USE-CANDIDATE on a valid pair") {
  auto server = UdpSocket::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(server.ok());
  FakePeerState state;
  PeerFixture peer(*server.value(), state, PeerMode::kSuccess);

  IceCandidate local;
  local.type = IceCandidateType::kHost;
  local.base = {"127.0.0.1", 0U};
  local.endpoint = {"127.0.0.1", 0U};
  local.priority = 2130706431U;
  IceCandidate remote;
  remote.type = IceCandidateType::kHost;
  remote.endpoint = peer.endpoint;
  remote.priority = 1694498815U;

  auto agent = IceAgent::create({local}, {remote}, credentials(), true, 2000);
  APPARCH_CHECK(agent.ok());
  APPARCH_CHECK_EQ(agent.value().pairs().size(), 1U);

  auto checked = agent.value().check_next();
  APPARCH_CHECK(checked.ok());
  APPARCH_CHECK_EQ(checked.value(), 1U);
  APPARCH_CHECK(agent.value().pairs()[0].valid);

  auto nominated = agent.value().nominate();
  APPARCH_CHECK(nominated.ok());
  APPARCH_CHECK(nominated.value().nominated);
  APPARCH_CHECK(state.saw_use_candidate.load());
  APPARCH_CHECK(agent.value().selected().has_value());
}

APPARCH_TEST_CASE("ICE agent flips role on conflict and retries") {
  auto server = UdpSocket::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(server.ok());
  FakePeerState state;
  PeerFixture peer(*server.value(), state, PeerMode::kRoleConflict);

  IceCandidate local;
  local.base = {"127.0.0.1", 0U};
  local.priority = 2130706431U;
  IceCandidate remote;
  remote.endpoint = peer.endpoint;
  remote.priority = 1694498815U;

  auto agent = IceAgent::create({local}, {remote}, credentials(), true, 2000);
  APPARCH_CHECK(agent.ok());
  APPARCH_CHECK(agent.value().controlling());
  auto checked = agent.value().check_next();
  APPARCH_CHECK(checked.ok());
  // This agent advertised ICE-CONTROLLING, so a 487 makes it switch to the
  // controlled role (RFC 8445 section 7.2.5.1). The fake peer keeps answering
  // 487, so the single retry cannot validate the pair, but the role flip is
  // observable and the pair is consumed.
  APPARCH_CHECK_EQ(checked.value(), 1U);
  APPARCH_CHECK(!agent.value().controlling());
}
