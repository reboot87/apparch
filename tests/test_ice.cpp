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
using apparch::platform::IceInboundRequest;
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

std::size_t integrity_offset(const std::vector<Attribute>& list) {
  for (const Attribute& attribute : list) {
    if (attribute.type == kAttrMessageIntegrity) return attribute.offset;
  }
  return 0U;
}

bool same_endpoint(const Endpoint& left, const Endpoint& right) {
  return left.host == right.host && left.port == right.port;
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

// Builds an inbound STUN Binding Request as a peer would send it: USERNAME is
// "local_ufrag:remote_ufrag" and the MESSAGE-INTEGRITY key is our local
// password (the peer signed with the password we gave it).
std::vector<std::uint8_t> inbound_request(
    const std::array<std::uint8_t, 12>& txid, std::uint32_t priority,
    bool controlling, std::uint64_t tie_breaker, bool use_candidate,
    std::string_view key = kLocalPassword) {
  std::vector<std::uint8_t> out = message(0x0001U, txid);
  append_attribute(
      &out, kAttrUsername,
      std::string(kLocalUfrag) + ":" + std::string(kRemoteUfrag));
  std::string prio(4U, '\0');
  prio[0] = static_cast<char>((priority >> 24U) & 0xFFU);
  prio[1] = static_cast<char>((priority >> 16U) & 0xFFU);
  prio[2] = static_cast<char>((priority >> 8U) & 0xFFU);
  prio[3] = static_cast<char>(priority & 0xFFU);
  append_attribute(&out, kAttrPriority, prio);
  std::string tie(8U, '\0');
  for (std::size_t i = 0U; i < 8U; ++i) {
    tie[i] = static_cast<char>((tie_breaker >> (56U - 8U * i)) & 0xFFU);
  }
  append_attribute(&out, controlling ? kAttrIceControlling : kAttrIceControlled,
                   tie);
  if (use_candidate) append_attribute(&out, kAttrUseCandidate, {});
  sign(&out, key);
  return out;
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

// Minimal fake TURN relay for testing ICE relay checks through a real
// TurnSession: Allocate (long-term credential), CreatePermission, Send
// Indication (forwarded to the fake ICE peer) and Data Indication (peer traffic
// routed back to the client). The peer-facing `relay` socket doubles as the
// relayed transport address so the peer can also initiate a Binding Request.
struct RelayTurnFixture {
  std::unique_ptr<UdpSocket> server;
  std::unique_ptr<UdpSocket> relay;
  std::unique_ptr<UdpSocket> peer;
  Endpoint peer_endpoint;
  std::thread turn_thread;
  std::thread peer_thread;
  std::atomic<bool> done{false};
  std::string key;
  std::string_view realm = "apparch.test";
  std::string_view nonce = "relaynonce";

  RelayTurnFixture(std::string_view username, std::string_view password) {
    server = UdpSocket::bind({"127.0.0.1", 0U}).take();
    relay = UdpSocket::bind({"127.0.0.1", 0U}).take();
    peer = UdpSocket::bind({"127.0.0.1", 0U}).take();
    peer_endpoint = {"127.0.0.1", peer->port()};
    std::string material(username);
    material += ':';
    material += realm;
    material += ':';
    material += password;
    const auto digest = apparch::foundation::md5(material);
    key.assign(reinterpret_cast<const char*>(digest.bytes.data()),
               digest.bytes.size());
    turn_thread = std::thread([this] { serve_relay(); });
    peer_thread = std::thread([this] { serve_peer_leg(); });
  }

  ~RelayTurnFixture() {
    done.store(true);
    turn_thread.join();
    peer_thread.join();
  }

  void send_from_server(const Endpoint& to,
                        const std::vector<std::uint8_t>& frame) {
    const auto sent = server->send_to(to, frame.data(), frame.size());
    if (!sent.ok()) APPARCH_CHECK(false);
  }

  void serve_peer_leg() {
    while (!done.load()) {
      std::array<char, 1500> buffer{};
      Endpoint from;
      const auto received =
          peer->receive_from(buffer.data(), buffer.size(), 50, &from);
      if (received.status != IoStatus::kOk || received.bytes < 20U) continue;
      const auto* data = reinterpret_cast<const std::uint8_t*>(buffer.data());
      if (read_u16(data) != 0x0001U) continue;
      std::array<std::uint8_t, 12> txid{};
      std::copy(data + 8U, data + 20U, txid.begin());
      std::vector<std::uint8_t> response = message(kSuccess, txid);
      append_attribute(&response, kAttrXorMapped, xor_address(from, txid));
      sign(&response, kRemotePassword);
      const auto sent =
          peer->send_to(from, response.data(), response.size());
      if (!sent.ok()) APPARCH_CHECK(false);
    }
  }

  void serve_relay() {
    std::string permitted_ip;
    Endpoint client;
    bool have_client = false;
    while (!done.load()) {
      std::array<char, 1500> buffer{};
      Endpoint from;
      const auto received =
          server->receive_from(buffer.data(), buffer.size(), 20, &from);
      if (received.status == IoStatus::kOk && received.bytes >= 20U) {
        const auto* data =
            reinterpret_cast<const std::uint8_t*>(buffer.data());
        const std::uint16_t type = read_u16(data);
        std::array<std::uint8_t, 12> txid{};
        std::copy(data + 8U, data + 20U, txid.begin());
        const std::vector<Attribute> list =
            attributes(data, received.bytes);
        client = from;
        have_client = true;

        if (type == 0x0003U) {  // Allocate
          if (integrity_offset(list) == 0U) {
            std::vector<std::uint8_t> response = message(0x0113U, txid);
            std::string error(4U, '\0');
            error[2] = 4;
            error[3] = 1;
            append_attribute(&response, kAttrErrorCode, error);
            append_attribute(&response, 0x0014U, realm);  // REALM
            append_attribute(&response, 0x0015U, nonce);  // NONCE
            send_from_server(from, response);
          } else {
            std::vector<std::uint8_t> response = message(0x0103U, txid);
            append_attribute(&response, 0x0016U,  // XOR-RELAYED-ADDRESS
                             xor_address({"127.0.0.1", relay->port()}, txid));
            std::string lifetime(4U, '\0');
            lifetime[2] = 0x02;  // 600 seconds
            lifetime[3] = 0x58;
            append_attribute(&response, 0x000DU, lifetime);  // LIFETIME
            append_attribute(&response, 0x0014U, realm);
            append_attribute(&response, 0x0015U, nonce);
            sign(&response, key);
            send_from_server(from, response);
          }
        } else if (type == 0x0008U) {  // CreatePermission
          const std::string_view peer_attr =
              find(list, 0x0012U);  // XOR-PEER-ADDRESS
          if (peer_attr.size() >= 8U) {
            const auto* bytes =
                reinterpret_cast<const std::uint8_t*>(peer_attr.data());
            permitted_ip = std::to_string(bytes[4U] ^ kMagic[0]) + "." +
                           std::to_string(bytes[5U] ^ kMagic[1]) + "." +
                           std::to_string(bytes[6U] ^ kMagic[2]) + "." +
                           std::to_string(bytes[7U] ^ kMagic[3]);
          }
          std::vector<std::uint8_t> response = message(0x0108U, txid);
          sign(&response, key);
          send_from_server(from, response);
        } else if (type == 0x0016U) {  // Send Indication
          const std::string_view peer_attr =
              find(list, 0x0012U);  // XOR-PEER-ADDRESS
          const std::string_view payload = find(list, 0x0013U);  // DATA
          if (peer_attr.size() >= 8U && payload.size() >= 20U) {
            const auto* bytes =
                reinterpret_cast<const std::uint8_t*>(peer_attr.data());
            const std::string ip =
                std::to_string(bytes[4U] ^ kMagic[0]) + "." +
                std::to_string(bytes[5U] ^ kMagic[1]) + "." +
                std::to_string(bytes[6U] ^ kMagic[2]) + "." +
                std::to_string(bytes[7U] ^ kMagic[3]);
            if (ip == permitted_ip) {
              const auto sent = relay->send_to(
                  peer_endpoint, payload.data(), payload.size());
              if (!sent.ok()) APPARCH_CHECK(false);
            }
          }
        }
      }
      // Route peer-facing datagrams back to the client as a Data Indication.
      std::array<char, 1500> inbound{};
      Endpoint peer_from;
      const auto relayed = relay->receive_from(
          inbound.data(), inbound.size(), 20, &peer_from);
      if (have_client && relayed.status == IoStatus::kOk &&
          relayed.bytes >= 20U) {
        const std::array<std::uint8_t, 12> zero_txid{};
        std::vector<std::uint8_t> indication =
            message(0x0017U, zero_txid);  // Data Indication
        append_attribute(&indication, 0x0012U,
                         xor_address(peer_from, zero_txid));
        append_attribute(
            &indication, 0x0013U,
            std::string_view(inbound.data(), relayed.bytes));
        send_from_server(client, indication);
      }
    }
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

APPARCH_TEST_CASE("ICE inbound Binding request is answered with XOR-MAPPED-ADDRESS") {
  auto responder = UdpSocket::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(responder.ok());
  auto peer = UdpSocket::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(peer.ok());

  std::array<std::uint8_t, 12> txid{};
  for (std::size_t i = 0U; i < txid.size(); ++i) {
    txid[i] = static_cast<std::uint8_t>(0xA0U + i);
  }
  const std::uint32_t priority = 1845493503U;
  const std::uint64_t tie = 0x0102030405060708ULL;
  auto request =
      inbound_request(txid, priority, true, tie, true);
  auto sent = peer.value()->send_to({"127.0.0.1", responder.value()->port()},
                            request.data(), request.size());
  APPARCH_CHECK(sent.ok());

  IceCheckOptions options;
  options.controlling = false;  // peer claims controlling; no conflict
  options.tie_breaker = 99U;
  options.timeout_ms = 2000;
  auto inbound = apparch::platform::ice_handle_binding_request(
      *responder.value(), credentials(), options);
  APPARCH_CHECK(inbound.ok());
  APPARCH_CHECK_EQ(inbound.value().from.host, std::string("127.0.0.1"));
  APPARCH_CHECK_EQ(inbound.value().from.port, peer.value()->port());
  APPARCH_CHECK_EQ(inbound.value().priority, priority);
  APPARCH_CHECK(inbound.value().use_candidate);
  APPARCH_CHECK(inbound.value().peer_controlling);
  APPARCH_CHECK_EQ(inbound.value().peer_tie_breaker, tie);
  APPARCH_CHECK(!inbound.value().role_flip);

  // The response must carry our observed address in XOR-MAPPED-ADDRESS and a
  // valid MESSAGE-INTEGRITY signed with our local password.
  std::array<char, 1500> buffer{};
  Endpoint from;
  const auto received = peer.value()->receive_from(buffer.data(), buffer.size(), 2000, &from);
  APPARCH_CHECK(received.status == IoStatus::kOk);
  const auto* data = reinterpret_cast<const std::uint8_t*>(buffer.data());
  const std::vector<Attribute> list = attributes(data, received.bytes);
  APPARCH_CHECK_EQ(read_u16(data), kSuccess);
  APPARCH_CHECK(verify(data, received.bytes, list, kLocalPassword));
  APPARCH_CHECK(has(list, kAttrXorMapped));
  const std::string_view mapped = find(list, kAttrXorMapped);
  APPARCH_CHECK_EQ(mapped.size(), 8U);
  // XOR-MAPPED-ADDRESS echoes the peer's source address (127.0.0.1:peer_port).
  const auto* mapped_bytes =
      reinterpret_cast<const std::uint8_t*>(mapped.data());
  APPARCH_CHECK_EQ(mapped_bytes[1], 1U);
  std::uint16_t mapped_port = read_u16(mapped_bytes + 2U);
  mapped_port ^= static_cast<std::uint16_t>(kMagic[0]) << 8U | kMagic[1];
  APPARCH_CHECK_EQ(mapped_port, peer.value()->port());
  const unsigned char expected_ip[4] = {127U, 0U, 0U, 1U};
  for (std::size_t i = 0U; i < 4U; ++i) {
    APPARCH_CHECK_EQ(mapped_bytes[4U + i] ^ kMagic[i],
                     static_cast<std::uint8_t>(expected_ip[i]));
  }
}

APPARCH_TEST_CASE("ICE inbound Binding request ignores wrongly signed datagrams") {
  auto responder = UdpSocket::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(responder.ok());
  auto peer = UdpSocket::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(peer.ok());

  std::array<std::uint8_t, 12> txid{};
  txid.fill(0x11U);
  auto bad = inbound_request(txid, 100U, false, 1U, false, "WRONGKEY");
  auto sent = peer.value()->send_to({"127.0.0.1", responder.value()->port()},
                            bad.data(), bad.size());
  APPARCH_CHECK(sent.ok());

  IceCheckOptions options;
  options.controlling = false;
  options.timeout_ms = 300;
  auto inbound = apparch::platform::ice_handle_binding_request(
      *responder.value(), credentials(), options);
  APPARCH_CHECK(!inbound.ok());
  APPARCH_CHECK(inbound.error().is(apparch::foundation::ErrorCode::kIo));
  std::array<char, 64> buffer{};
  Endpoint from;
  const auto received =
      responder.value()->receive_from(buffer.data(), buffer.size(), 100, &from);
  APPARCH_CHECK(received.status == IoStatus::kTimeout);
}

APPARCH_TEST_CASE("ICE inbound role conflict answers 487 or flips by tie-breaker") {
  // Our tie-breaker is higher: keep role and answer 487.
  {
    auto responder = UdpSocket::bind({"127.0.0.1", 0U});
    auto peer = UdpSocket::bind({"127.0.0.1", 0U});
    APPARCH_CHECK(responder.ok());
    APPARCH_CHECK(peer.ok());
    std::array<std::uint8_t, 12> txid{};
    txid.fill(0x22U);
    auto request = inbound_request(txid, 100U, true, 0x100ULL, false);
    auto sent = peer.value()->send_to({"127.0.0.1", responder.value()->port()},
                              request.data(), request.size());
    APPARCH_CHECK(sent.ok());
    IceCheckOptions options;
    options.controlling = true;  // same role as peer => conflict
    options.tie_breaker = 0x200ULL;  // higher => we keep role, send 487
    options.timeout_ms = 2000;
    auto inbound = apparch::platform::ice_handle_binding_request(
        *responder.value(), credentials(), options);
    APPARCH_CHECK(inbound.ok());
    APPARCH_CHECK(!inbound.value().role_flip);

    std::array<char, 1500> buffer{};
    Endpoint from;
    const auto received =
        peer.value()->receive_from(buffer.data(), buffer.size(), 2000, &from);
    APPARCH_CHECK(received.status == IoStatus::kOk);
    const auto* data = reinterpret_cast<const std::uint8_t*>(buffer.data());
    const std::vector<Attribute> list = attributes(data, received.bytes);
    APPARCH_CHECK_EQ(read_u16(data), kBadRequest);
    const std::string_view error = find(list, kAttrErrorCode);
    APPARCH_CHECK_EQ(static_cast<unsigned char>(error[2]) * 100U +
                         static_cast<unsigned char>(error[3]),
                     487U);
    APPARCH_CHECK(verify(data, received.bytes, list, kLocalPassword));
  }
  // Our tie-breaker is lower: flip role and answer 200 OK.
  {
    auto responder = UdpSocket::bind({"127.0.0.1", 0U});
    auto peer = UdpSocket::bind({"127.0.0.1", 0U});
    APPARCH_CHECK(responder.ok());
    APPARCH_CHECK(peer.ok());
    std::array<std::uint8_t, 12> txid{};
    txid.fill(0x33U);
    auto request = inbound_request(txid, 100U, true, 0x900ULL, false);
    auto sent = peer.value()->send_to({"127.0.0.1", responder.value()->port()},
                              request.data(), request.size());
    APPARCH_CHECK(sent.ok());
    IceCheckOptions options;
    options.controlling = true;
    options.tie_breaker = 0x100ULL;  // lower => flip, answer normally
    options.timeout_ms = 2000;
    auto inbound = apparch::platform::ice_handle_binding_request(
        *responder.value(), credentials(), options);
    APPARCH_CHECK(inbound.ok());
    APPARCH_CHECK(inbound.value().role_flip);

    std::array<char, 1500> buffer{};
    Endpoint from;
    const auto received =
        peer.value()->receive_from(buffer.data(), buffer.size(), 2000, &from);
    APPARCH_CHECK(received.status == IoStatus::kOk);
    APPARCH_CHECK_EQ(read_u16(reinterpret_cast<const std::uint8_t*>(buffer.data())),
                     kSuccess);
  }
}

APPARCH_TEST_CASE("ICE agent trickle adds remote candidate and reorders pairs") {
  IceCandidate local;
  local.type = IceCandidateType::kHost;
  local.base = {"127.0.0.1", 0U};
  local.endpoint = {"127.0.0.1", 0U};
  local.priority = 2130706431U;
  IceCandidate first;
  first.type = IceCandidateType::kRelay;
  first.endpoint = {"198.51.100.1", 5000U};
  first.priority = 16777215U;
  auto agent = IceAgent::create({local}, {first}, credentials(), true, 500);
  APPARCH_CHECK(agent.ok());
  APPARCH_CHECK_EQ(agent.value().pairs().size(), 1U);

  IceCandidate second;
  second.type = IceCandidateType::kHost;
  second.endpoint = {"198.51.100.2", 5001U};
  second.priority = 2130706431U;
  auto added = agent.value().add_remote_candidate(second);
  APPARCH_CHECK(added.ok());
  APPARCH_CHECK_EQ(added.value(), 1U);
  APPARCH_CHECK_EQ(agent.value().pairs().size(), 2U);
  // Higher priority host pair sorts ahead of the relay pair.
  APPARCH_CHECK_EQ(agent.value().pairs()[0].remote.endpoint.host,
                   std::string("198.51.100.2"));
  // Duplicate is ignored.
  auto duplicate = agent.value().add_remote_candidate(second);
  APPARCH_CHECK(duplicate.ok());
  APPARCH_CHECK_EQ(duplicate.value(), 0U);
  APPARCH_CHECK_EQ(agent.value().pairs().size(), 2U);
}

APPARCH_TEST_CASE("ICE agent handle_inbound promotes peer-reflexive candidate") {
  auto agent_socket = UdpSocket::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(agent_socket.ok());
  auto peer = UdpSocket::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(peer.ok());

  IceCandidate local;
  local.type = IceCandidateType::kHost;
  local.base = {"127.0.0.1", 0U};  // bindable by check_next()
  local.endpoint = {"127.0.0.1", agent_socket.value()->port()};
  local.priority = 2130706431U;
  IceCandidate initial_remote;
  initial_remote.type = IceCandidateType::kHost;
  initial_remote.endpoint = {"198.51.100.7", 6000U};
  initial_remote.priority = 1694498815U;
  auto agent = IceAgent::create({local}, {initial_remote}, credentials(), true, 300);
  APPARCH_CHECK(agent.ok());
  APPARCH_CHECK_EQ(agent.value().pairs().size(), 1U);

  std::array<std::uint8_t, 12> txid{};
  txid.fill(0x44U);
  const std::uint32_t peer_priority = 1845493503U;
  auto request = inbound_request(txid, peer_priority, false, 77U, false);
  auto sent = peer.value()->send_to({"127.0.0.1", agent_socket.value()->port()},
                            request.data(), request.size());
  APPARCH_CHECK(sent.ok());

  auto promoted = agent.value().handle_inbound(*agent_socket.value(), 2000);
  APPARCH_CHECK(promoted.ok());
  APPARCH_CHECK(promoted.value().valid);
  APPARCH_CHECK_EQ(promoted.value().remote.type, IceCandidateType::kPeerReflexive);
  APPARCH_CHECK_EQ(promoted.value().remote.endpoint.host,
                   std::string("127.0.0.1"));
  APPARCH_CHECK_EQ(promoted.value().remote.endpoint.port,
                   peer.value()->port());
  APPARCH_CHECK_EQ(promoted.value().remote.priority, peer_priority);
  APPARCH_CHECK_EQ(agent.value().pairs().size(), 2U);

  // The promoted peer-reflexive pair is valid and marked checked, so it is
  // ready for nomination without an active check. The initial (unreachable)
  // pair remains unchecked; check_next() returns an error when it times out
  // trying to reach 198.51.100.7, but does not disturb the valid pair.
  bool saw_valid_prflx = false;
  for (const auto& pair : agent.value().pairs()) {
    if (pair.remote.type == IceCandidateType::kPeerReflexive && pair.valid &&
        pair.checked) {
      saw_valid_prflx = true;
    }
  }
  APPARCH_CHECK(saw_valid_prflx);
  auto checked = agent.value().check_next();
  APPARCH_CHECK(!checked.ok());
  APPARCH_CHECK(saw_valid_prflx);
}

APPARCH_TEST_CASE("ICE agent step paces checks by Ta and advances pair states") {
  using apparch::platform::IcePairState;
  using apparch::platform::IceScheduleOptions;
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

  IceScheduleOptions schedule;
  schedule.ta_ms = 100;
  schedule.rto_ms = 200;
  schedule.max_retransmits = 1;
  auto agent =
      IceAgent::create({local}, {remote}, credentials(), true, 200, schedule);
  APPARCH_CHECK(agent.ok());
  APPARCH_CHECK_EQ(agent.value().pairs().size(), 1U);
  APPARCH_CHECK_EQ(agent.value().pairs()[0].state, IcePairState::kWaiting);
  APPARCH_CHECK_EQ(agent.value().next_due_ms(1000), 1000);

  auto stepped = agent.value().step(1000);
  APPARCH_CHECK(stepped.ok());
  APPARCH_CHECK_EQ(stepped.value(), 1U);
  APPARCH_CHECK_EQ(agent.value().pairs()[0].state, IcePairState::kSucceeded);
  APPARCH_CHECK(agent.value().pairs()[0].valid);
  APPARCH_CHECK(agent.value().pairs()[0].checked);
  APPARCH_CHECK_EQ(agent.value().next_due_ms(1000), 0U);
  auto skipped = agent.value().step(1050);
  APPARCH_CHECK(skipped.ok());
  APPARCH_CHECK_EQ(skipped.value(), 0U);

  auto nominated = agent.value().nominate();
  APPARCH_CHECK(nominated.ok());
  APPARCH_CHECK(agent.value().selected().has_value());
}

APPARCH_TEST_CASE("ICE agent step retransmits with RTO and marks timeout Failed") {
  using apparch::platform::IcePairState;
  using apparch::platform::IceScheduleOptions;
  IceCandidate local;
  local.type = IceCandidateType::kHost;
  local.base = {"127.0.0.1", 0U};
  local.priority = 2130706431U;
  // Reserve then release a loopback port so send_to succeeds but no peer
  // answers, exercising RTO retransmission and the Failed transition.
  auto silent = UdpSocket::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(silent.ok());
  const std::uint16_t silent_port = silent.value()->port();
  silent.value()->close();

  IceCandidate remote;
  remote.type = IceCandidateType::kHost;
  remote.endpoint = {"127.0.0.1", silent_port};
  remote.priority = 1694498815U;

  IceScheduleOptions schedule;
  schedule.ta_ms = 20;
  schedule.rto_ms = 60;
  schedule.max_retransmits = 1;
  auto agent =
      IceAgent::create({local}, {remote}, credentials(), true, 60, schedule);
  APPARCH_CHECK(agent.ok());
  auto stepped = agent.value().step(1000);
  APPARCH_CHECK(stepped.ok());
  APPARCH_CHECK_EQ(stepped.value(), 1U);
  APPARCH_CHECK_EQ(agent.value().pairs()[0].state, IcePairState::kFailed);
  APPARCH_CHECK(!agent.value().pairs()[0].valid);
  APPARCH_CHECK(agent.value().pairs()[0].checked);
  APPARCH_CHECK_EQ(agent.value().next_due_ms(1000), 0U);
  auto skipped = agent.value().step(2000);
  APPARCH_CHECK(skipped.ok());
  APPARCH_CHECK_EQ(skipped.value(), 0U);
}

APPARCH_TEST_CASE("ICE agent aggressive nomination selects on first step") {
  using apparch::platform::IcePairState;
  using apparch::platform::IceScheduleOptions;
  auto server = UdpSocket::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(server.ok());
  FakePeerState state;
  PeerFixture peer(*server.value(), state, PeerMode::kSuccess);

  IceCandidate local;
  local.type = IceCandidateType::kHost;
  local.base = {"127.0.0.1", 0U};
  local.priority = 2130706431U;
  IceCandidate remote;
  remote.type = IceCandidateType::kHost;
  remote.endpoint = peer.endpoint;
  remote.priority = 1694498815U;

  IceScheduleOptions schedule;
  schedule.ta_ms = 10;
  schedule.rto_ms = 200;
  schedule.max_retransmits = 0;
  schedule.aggressive_nomination = true;
  auto agent =
      IceAgent::create({local}, {remote}, credentials(), true, 200, schedule);
  APPARCH_CHECK(agent.ok());
  auto stepped = agent.value().step(1000);
  APPARCH_CHECK(stepped.ok());
  APPARCH_CHECK_EQ(stepped.value(), 1U);
  APPARCH_CHECK_EQ(agent.value().pairs()[0].state, IcePairState::kSucceeded);
  APPARCH_CHECK(state.saw_use_candidate.load());
  APPARCH_CHECK(agent.value().selected().has_value());
  APPARCH_CHECK(agent.value().selected().value().nominated);
  APPARCH_CHECK_EQ(agent.value().next_due_ms(1000), 0U);
}

APPARCH_TEST_CASE("ICE agent step drains triggered checks ahead of waiting pairs") {
  using apparch::platform::IceCandidateType;
  using apparch::platform::IcePairState;
  using apparch::platform::IceScheduleOptions;
  auto agent_socket = UdpSocket::bind({"127.0.0.1", 0U});
  auto peer = UdpSocket::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(agent_socket.ok());
  APPARCH_CHECK(peer.ok());

  // Original remote has higher pair priority than the peer-reflexive pair so
  // only the triggered flag can make step() choose the latter first.
  IceCandidate high_local;
  high_local.type = IceCandidateType::kHost;
  high_local.base = {"127.0.0.1", 0U};
  high_local.endpoint = {"127.0.0.1", 9001U};
  high_local.priority = 2130706431U;
  IceCandidate low_local;
  low_local.type = IceCandidateType::kHost;
  low_local.base = {"127.0.0.1", 0U};
  low_local.endpoint = {"127.0.0.1", 9002U};
  low_local.priority = 2130706175U;
  IceCandidate initial_remote;
  initial_remote.type = IceCandidateType::kHost;
  initial_remote.endpoint = {"198.51.100.11", 7000U};
  initial_remote.priority = 2130706431U;

  IceScheduleOptions schedule;
  schedule.ta_ms = 10;
  schedule.rto_ms = 60;
  schedule.max_retransmits = 0;
  auto agent = IceAgent::create({high_local, low_local}, {initial_remote},
                                credentials(), true, 60, schedule);
  APPARCH_CHECK(agent.ok());
  APPARCH_CHECK_EQ(agent.value().pairs().size(), 2U);

  std::array<std::uint8_t, 12> txid{};
  txid.fill(0x55U);
  auto request = inbound_request(txid, 1845493503U, false, 77U, false);
  auto sent = peer.value()->send_to(
      {"127.0.0.1", agent_socket.value()->port()}, request.data(),
      request.size());
  APPARCH_CHECK(sent.ok());
  auto promoted = agent.value().handle_inbound(*agent_socket.value(), 2000);
  APPARCH_CHECK(promoted.ok());
  APPARCH_CHECK(promoted.value().valid);

  bool saw_triggered = false;
  std::size_t triggered_index = 0U;
  for (std::size_t i = 0U; i < agent.value().pairs().size(); ++i) {
    if (agent.value().pairs()[i].triggered) {
      saw_triggered = true;
      triggered_index = i;
    }
  }
  APPARCH_CHECK(saw_triggered);

  // The triggered check targets the peer-reflexive address and is consumed
  // before the higher-priority but unreachable initial pair.
  auto stepped = agent.value().step(1000);
  APPARCH_CHECK(stepped.ok());
  APPARCH_CHECK_EQ(stepped.value(), 1U);
  APPARCH_CHECK_EQ(agent.value().pairs()[triggered_index].state,
                   IcePairState::kFailed);
  APPARCH_CHECK_EQ(agent.value().pairs()[triggered_index].remote.endpoint.port,
                   peer.value()->port());
  for (const auto& pair : agent.value().pairs()) {
    if (same_endpoint(pair.remote.endpoint, initial_remote.endpoint)) {
      APPARCH_CHECK_EQ(pair.state, IcePairState::kWaiting);
    }
  }
}

APPARCH_TEST_CASE("ICE relay checks and inbound run through a TurnSession") {
  using apparch::platform::IceGatherOptions;
  using apparch::platform::IcePairState;
  using apparch::platform::IceScheduleOptions;
  using apparch::platform::TurnOptions;
  using apparch::platform::TurnSession;
  RelayTurnFixture relay("turnuser", "turnpass");

  TurnOptions turn_options;
  turn_options.username = "turnuser";
  turn_options.password = "turnpass";
  turn_options.timeout_ms = 2000;
  auto allocated = TurnSession::allocate(
      {"127.0.0.1", relay.server->port()}, turn_options);
  APPARCH_CHECK(allocated.ok());
  TurnSession turn = std::move(allocated).take();

  // ice_gather_candidates hands off a live allocation when requested.
  IceGatherOptions gather;
  gather.stun_server = {"127.0.0.1", 0U};
  gather.turn_server_host = "127.0.0.1";
  gather.turn_server_port = relay.server->port();
  gather.turn_username = "turnuser";
  gather.turn_password = "turnpass";
  gather.timeout_ms = 2000;
  gather.turn_session_out = &turn;
  auto candidates = apparch::platform::ice_gather_candidates(gather);
  APPARCH_CHECK(candidates.ok());
  bool saw_relay = false;
  for (const auto& candidate : candidates.value()) {
    if (candidate.type == IceCandidateType::kRelay) saw_relay = true;
  }
  APPARCH_CHECK(saw_relay);

  // A relay connectivity check sends a STUN Binding Request through the
  // allocation and classifies the relayed response.
  IceCheckOptions check_options;
  check_options.controlling = true;
  check_options.timeout_ms = 2000;
  auto check = apparch::platform::ice_relay_connectivity_check(
      turn, relay.peer_endpoint, 16777215U, credentials(), check_options);
  APPARCH_CHECK(check.ok());
  APPARCH_CHECK(check.value().succeeded);
  APPARCH_CHECK_EQ(check.value().mapped.host, std::string("127.0.0.1"));
  // Through TURN the peer observes the relay's address in XOR-MAPPED-ADDRESS.
  APPARCH_CHECK_EQ(check.value().mapped.port, relay.relay->port());

  // An inbound Binding request arriving as a relayed Data Indication is
  // answered and its source promoted by IceAgent::handle_relay_inbound().
  IceScheduleOptions schedule;
  schedule.ta_ms = 10;
  schedule.rto_ms = 200;
  schedule.max_retransmits = 0;
  IceCandidate local;
  local.type = IceCandidateType::kRelay;
  local.endpoint = turn.allocation().relayed;
  local.base = {"0.0.0.0", 0U};
  local.priority = 16777215U;
  IceCandidate remote;
  remote.type = IceCandidateType::kHost;
  remote.endpoint = relay.peer_endpoint;
  remote.priority = 1694498815U;
  auto agent = IceAgent::create_with_relay(
      {local}, {remote}, credentials(), true, turn, 2000, schedule);
  APPARCH_CHECK(agent.ok());

  std::array<std::uint8_t, 12> txid{};
  txid.fill(0x66U);
  auto request = inbound_request(txid, 1845493503U, false, 77U, false);
  auto sent = relay.peer->send_to(
      {"127.0.0.1", relay.relay->port()}, request.data(), request.size());
  APPARCH_CHECK(sent.ok());
  auto promoted = agent.value().handle_relay_inbound(2000);
  APPARCH_CHECK(promoted.ok());
  APPARCH_CHECK(promoted.value().valid);
  APPARCH_CHECK_EQ(promoted.value().remote.type,
                   IceCandidateType::kPeerReflexive);

  // A fresh relay pair is actively checked and nominated through the same
  // allocation (USE-CANDIDATE rides over TurnData).
  auto agent2 = IceAgent::create_with_relay(
      {local}, {remote}, credentials(), true, turn, 2000, schedule);
  APPARCH_CHECK(agent2.ok());
  auto stepped = agent2.value().step(1000);
  APPARCH_CHECK(stepped.ok());
  APPARCH_CHECK_EQ(stepped.value(), 1U);
  APPARCH_CHECK_EQ(agent2.value().pairs()[0].state, IcePairState::kSucceeded);
  auto nominated = agent2.value().nominate();
  APPARCH_CHECK(nominated.ok());
  APPARCH_CHECK(nominated.value().nominated);
  APPARCH_CHECK(agent2.value().selected().has_value());
}

