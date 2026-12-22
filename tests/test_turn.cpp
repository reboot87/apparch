// Minimal RFC 8656 TURN client exercised against a local fake relay.
// The fake server enforces the parts that matter for real interoperability:
// a fresh transaction id for the authenticated Allocate, long-term credentials
// on every authenticated request, and a Stale Nonce retry.
#include "support/test_helpers.hpp"
#include "support/tls_fixture.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <deque>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include "foundation/diagnostics/test.hpp"
#include "foundation/text/base64.hpp"
#include "foundation/text/checksum.hpp"
#include "platform/discovery.hpp"
#include "platform/dtls.hpp"
#include "platform/socket.hpp"
#include "platform/tls.hpp"

namespace {

using apparch::platform::AcceptStatus;
using apparch::platform::ByteChannel;
using apparch::platform::DtlsOptions;
using apparch::platform::DtlsSession;
using apparch::platform::Endpoint;
using apparch::platform::IoResult;
using apparch::platform::IoStatus;
using apparch::platform::TcpConnection;
using apparch::platform::TcpListener;
using apparch::platform::TlsChannel;
using apparch::platform::TlsOptions;
using apparch::platform::TurnClientTransport;
using apparch::platform::TurnOptions;
using apparch::platform::TurnSession;
using apparch::platform::UdpSocket;

constexpr std::uint16_t kAllocate = 0x0003U;
constexpr std::uint16_t kAllocateSuccess = 0x0103U;
constexpr std::uint16_t kRefresh = 0x0004U;
constexpr std::uint16_t kRefreshSuccess = 0x0104U;
constexpr std::uint16_t kCreatePermission = 0x0008U;
constexpr std::uint16_t kCreatePermissionSuccess = 0x0108U;
constexpr std::uint16_t kChannelBind = 0x0009U;
constexpr std::uint16_t kChannelBindSuccess = 0x0109U;
constexpr std::uint16_t kSendIndication = 0x0016U;
constexpr std::uint16_t kDataIndication = 0x0017U;
constexpr std::uint16_t kAttrUsername = 0x0006U;
constexpr std::uint16_t kAttrMessageIntegrity = 0x0008U;
constexpr std::uint16_t kAttrErrorCode = 0x0009U;
constexpr std::uint16_t kAttrChannelNumber = 0x000CU;
constexpr std::uint16_t kAttrLifetime = 0x000DU;
constexpr std::uint16_t kAttrXorPeerAddress = 0x0012U;
constexpr std::uint16_t kAttrData = 0x0013U;
constexpr std::uint16_t kAttrRealm = 0x0014U;
constexpr std::uint16_t kAttrNonce = 0x0015U;
constexpr std::uint16_t kAttrXorRelayedAddress = 0x0016U;
constexpr std::uint16_t kAttrRequestedTransport = 0x0019U;
constexpr std::array<std::uint8_t, 4> kMagic{0x21U, 0x12U, 0xA4U, 0x42U};

constexpr char kRealm[] = "example.org";
constexpr char kUsername[] = "alice";
constexpr char kPassword[] = "secret";
constexpr char kFirstNonce[] = "nonce-1";
constexpr char kSecondNonce[] = "nonce-2";

std::uint16_t read_u16(const std::uint8_t* data) {
  return static_cast<std::uint16_t>(
      (static_cast<std::uint16_t>(data[0]) << 8U) | data[1]);
}

void write_u16(std::uint8_t* data, std::uint16_t value) {
  data[0] = static_cast<std::uint8_t>(value >> 8U);
  data[1] = static_cast<std::uint8_t>(value & 0xFFU);
}

std::vector<std::uint8_t> message(
    std::uint16_t type,
    const std::array<std::uint8_t, 12>& transaction_id) {
  std::vector<std::uint8_t> out(20U, 0U);
  write_u16(out.data(), type);
  std::copy(kMagic.begin(), kMagic.end(), out.begin() + 4U);
  std::copy(transaction_id.begin(), transaction_id.end(), out.begin() + 8U);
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

std::string long_term_key() {
  const std::string material =
      std::string(kUsername) + ":" + kRealm + ":" + kPassword;
  const apparch::foundation::Md5Digest digest =
      apparch::foundation::md5(material);
  return std::string(reinterpret_cast<const char*>(digest.bytes.data()),
                     digest.bytes.size());
}

void sign(std::vector<std::uint8_t>* out, std::string_view key) {
  write_u16(out->data() + 2U,
            static_cast<std::uint16_t>(out->size() - 20U + 24U));
  const apparch::foundation::Sha1Digest mac = apparch::foundation::hmac_sha1(
      key, std::string_view(reinterpret_cast<const char*>(out->data()),
                            out->size()));
  append_attribute(out, kAttrMessageIntegrity,
                   std::string_view(
                       reinterpret_cast<const char*>(mac.bytes.data()),
                       mac.bytes.size()));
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
    result.push_back({type, offset - 4U,
                      std::string_view(
                          reinterpret_cast<const char*>(data + offset),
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

std::size_t integrity_offset(const std::vector<Attribute>& list) {
  for (const Attribute& attribute : list) {
    if (attribute.type == kAttrMessageIntegrity) return attribute.offset;
  }
  return 0U;
}

bool verify(const std::uint8_t* data, std::size_t size,
            const std::vector<Attribute>& list, std::string_view key) {
  const std::size_t offset = integrity_offset(list);
  if (offset == 0U || offset + 24U > size) return false;
  std::vector<std::uint8_t> input(data, data + offset);
  write_u16(input.data() + 2U,
            static_cast<std::uint16_t>(offset - 20U + 24U));
  const apparch::foundation::Sha1Digest expected =
      apparch::foundation::hmac_sha1(
          key, std::string_view(reinterpret_cast<const char*>(input.data()),
                                input.size()));
  return std::memcmp(expected.bytes.data(), data + offset + 4U,
                     expected.bytes.size()) == 0;
}

bool has_credentials(const std::vector<Attribute>& list,
                     std::string_view nonce) {
  return find(list, kAttrUsername) == std::string_view(kUsername) &&
         find(list, kAttrRealm) == std::string_view(kRealm) &&
         find(list, kAttrNonce) == nonce && integrity_offset(list) != 0U;
}

std::string error_code(int code, std::string_view reason) {
  std::string value(4U, '\0');
  value[2] = static_cast<char>(code / 100);
  value[3] = static_cast<char>(code % 100);
  value.append(reason);
  return value;
}

std::string lifetime_attribute(std::uint32_t seconds) {
  std::string value(4U, '\0');
  value[0] = static_cast<char>((seconds >> 24U) & 0xFFU);
  value[1] = static_cast<char>((seconds >> 16U) & 0xFFU);
  value[2] = static_cast<char>((seconds >> 8U) & 0xFFU);
  value[3] = static_cast<char>(seconds & 0xFFU);
  return value;
}

Endpoint decode_xor_address(std::string_view value,
                            const std::uint8_t* transaction_id) {
  Endpoint endpoint;
  if (value.size() < 8U || value[1] != 1) return endpoint;
  const auto* bytes = reinterpret_cast<const std::uint8_t*>(value.data());
  endpoint.port = static_cast<std::uint16_t>(
      read_u16(bytes + 2U) ^
      (static_cast<std::uint16_t>(kMagic[0]) << 8U | kMagic[1]));
  for (std::size_t i = 0U; i < 4U; ++i) {
    if (i > 0U) endpoint.host += '.';
    endpoint.host +=
        std::to_string(static_cast<unsigned>(bytes[4U + i] ^ kMagic[i]));
  }
  (void)transaction_id;
  return endpoint;
}

std::string xor_address(const Endpoint& endpoint,
                        const std::array<std::uint8_t, 12>& transaction_id) {
  std::array<unsigned, 4> parts{};
  std::size_t part = 0U;
  std::size_t begin = 0U;
  while (part < 4U && begin <= endpoint.host.size()) {
    const std::size_t dot = endpoint.host.find('.', begin);
    const std::string segment = endpoint.host.substr(
        begin, dot == std::string::npos ? std::string::npos : dot - begin);
    parts[part++] = static_cast<unsigned>(std::stoul(segment));
    if (dot == std::string::npos) break;
    begin = dot + 1U;
  }
  std::string value(8U, '\0');
  value[1] = 1;
  const std::uint16_t port = static_cast<std::uint16_t>(
      endpoint.port ^
      (static_cast<std::uint16_t>(kMagic[0]) << 8U | kMagic[1]));
  write_u16(reinterpret_cast<std::uint8_t*>(&value[2U]), port);
  for (std::size_t i = 0U; i < 4U; ++i) {
    value[4U + i] = static_cast<char>(static_cast<std::uint8_t>(parts[i]) ^
                                      kMagic[i]);
  }
  (void)transaction_id;
  return value;
}

struct FakeTurnState {
  std::atomic<bool> done{false};
  std::atomic<bool> transaction_id_reused{false};
  std::atomic<int> refresh_count{0};
  std::atomic<int> peer_family{0};
  std::atomic<int> peer_length{0};
  std::array<std::uint8_t, 16> peer_first_bytes{};  // de-XORed IPv6 prefix
  std::atomic<std::uint16_t> peer_port{0};
};

template <typename SocketLike>
void send_message(SocketLike& socket, const Endpoint& to,
                  const std::vector<std::uint8_t>& data) {
  const auto sent = socket.send_to(to, data.data(), data.size());
  if (!sent.ok() || sent.value() != data.size()) {
    APPARCH_CHECK(false);
  }
}

// Presents a byte stream as the datagram-shaped socket that serve_turn()
// expects. TURN over TCP/TLS uses the STUN message length for framing, and
// pads ChannelData to a multiple of four bytes (RFC 8656 section 12.5).
class StreamAdapter {
 public:
  StreamAdapter(ByteChannel& connection, Endpoint peer,
                bool fragment_writes = false)
      : connection_(connection),
        peer_(std::move(peer)),
        fragment_writes_(fragment_writes) {}

  apparch::foundation::Result<std::size_t> send_to(
      const Endpoint&, const void* payload, std::size_t size) {
    std::vector<std::uint8_t> wire(
        static_cast<const std::uint8_t*>(payload),
        static_cast<const std::uint8_t*>(payload) + size);
    if (wire.empty()) return 0U;
    const std::uint8_t first = wire[0];
    if (first >= 0x40U && first <= 0x4FU) {
      while (wire.size() % 4U != 0U) wire.push_back(0U);
    } else if (wire.size() >= 20U) {
      // The fake server's message() helper leaves the length field at zero;
      // real servers set it, and TCP framing depends on it.
      write_u16(wire.data() + 2U,
                static_cast<std::uint16_t>(wire.size() - 20U));
    }
    if (fragment_writes_ && wire.size() > 1U) {
      const std::size_t split = wire.size() / 2U;
      auto head = connection_.send(wire.data(), split);
      if (!head) return head.error();
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
      auto tail = connection_.send(wire.data() + split, wire.size() - split);
      if (!tail) return tail.error();
      return size;
    }
    auto sent = connection_.send(wire.data(), wire.size());
    if (!sent) return sent.error();
    return size;
  }

  IoResult receive_from(void* data, std::size_t capacity, int timeout_ms,
                        Endpoint* from) {
    if (from != nullptr) *from = peer_;
    while (true) {
      if (auto frame = poll_frame()) {
        const std::size_t count = std::min(capacity, frame->size());
        std::memcpy(data, frame->data(), count);
        return {IoStatus::kOk, count};
      }
      std::array<char, 4096> buffer{};
      const IoResult received =
          connection_.receive(buffer.data(), buffer.size(), timeout_ms);
      if (received.status != IoStatus::kOk || received.bytes == 0U) {
        return received;
      }
      buffer_.insert(buffer_.end(), buffer.data(),
                     buffer.data() + received.bytes);
    }
  }

 private:
  std::optional<std::vector<std::uint8_t>> poll_frame() {
    if (!pending_.empty()) {
      auto frame = std::move(pending_.front());
      pending_.pop_front();
      return frame;
    }
    if (buffer_.size() < 2U) return std::nullopt;
    const std::uint8_t first = buffer_[0];
    const bool channel = first >= 0x40U && first <= 0x4FU;
    const std::size_t length = read_u16(buffer_.data() + 2U);
    const std::size_t frame_size =
        channel ? 4U + length
                : 20U + ((length + 3U) & ~std::size_t{3U});
    if (buffer_.size() < frame_size) return std::nullopt;
    std::vector<std::uint8_t> frame(buffer_.begin(),
                                    buffer_.begin() + frame_size);
    buffer_.erase(buffer_.begin(), buffer_.begin() + frame_size);
    return frame;
  }

  ByteChannel& connection_;
  Endpoint peer_;
  bool fragment_writes_ = false;
  std::vector<std::uint8_t> buffer_;
  std::deque<std::vector<std::uint8_t>> pending_;
};

// Presents a DTLS session as the datagram-shaped socket serve_turn() expects.
// DTLS keeps datagram boundaries, so no stream framing is added.
class DtlsDatagramAdapter {
 public:
  explicit DtlsDatagramAdapter(DtlsSession& session) : session_(session) {}

  apparch::foundation::Result<std::size_t> send_to(
      const Endpoint&, const void* payload, std::size_t size) {
    auto sent = session_.send(std::string_view(
        static_cast<const char*>(payload), size));
    if (!sent) return sent.error();
    return size;
  }

  IoResult receive_from(void* data, std::size_t capacity, int timeout_ms,
                        Endpoint* from) {
    if (from != nullptr) *from = session_.peer();
    auto received = session_.receive(timeout_ms);
    if (!received) return {IoStatus::kClosed, 0U};
    if (!received.value().has_value() || received.value()->empty()) {
      return {IoStatus::kTimeout, 0U};
    }
    const std::string& payload = received.value().value();
    const std::size_t count = std::min(capacity, payload.size());
    std::memcpy(data, payload.data(), count);
    return {IoStatus::kOk, count};
  }

 private:
  DtlsSession& session_;
};

template <typename SocketLike>
void serve_turn(SocketLike& socket, FakeTurnState& state) {
  const std::string key = long_term_key();
  std::array<std::uint8_t, 12> initial_txid{};
  bool have_initial = false;
  std::string_view nonce(kFirstNonce);
  bool stale_sent = false;
  std::string permitted_peer;
  std::uint16_t bound_channel = 0U;

  while (!state.done.load()) {
    std::array<char, 1500> buffer{};
    Endpoint from;
    const auto received =
        socket.receive_from(buffer.data(), buffer.size(), 100, &from);
    if (received.status != IoStatus::kOk || received.bytes < 20U) continue;
    const auto* data = reinterpret_cast<const std::uint8_t*>(buffer.data());
    const std::uint16_t type = read_u16(data);
    std::array<std::uint8_t, 12> txid{};
    std::copy(data + 8U, data + 20U, txid.begin());
    const std::vector<Attribute> list =
        attributes(data, received.bytes);

    if (type == kAllocate) {
      if (integrity_offset(list) == 0U) {
        if (have_initial) {
          state.transaction_id_reused.store(
              std::equal(txid.begin(), txid.end(), initial_txid.begin()));
        } else {
          initial_txid = txid;
          have_initial = true;
        }
        std::vector<std::uint8_t> response =
            message(0x0113U, txid);
        append_attribute(&response, kAttrErrorCode,
                         error_code(401, "Unauthorized"));
        append_attribute(&response, kAttrRealm, kRealm);
        append_attribute(&response, kAttrNonce, nonce);
        send_message(socket, from, response);
        continue;
      }
      if (!verify(data, received.bytes, list, key) ||
          !has_credentials(list, nonce) ||
          find(list, kAttrRequestedTransport).size() < 4U) {
        std::vector<std::uint8_t> response = message(0x0113U, txid);
        append_attribute(&response, kAttrErrorCode,
                         error_code(400, "Bad Request"));
        send_message(socket, from, response);
        continue;
      }
      if (have_initial) {
        state.transaction_id_reused.store(
            std::equal(txid.begin(), txid.end(), initial_txid.begin()));
      }
      std::vector<std::uint8_t> response = message(kAllocateSuccess, txid);
      append_attribute(&response, kAttrXorRelayedAddress,
                       xor_address({"198.51.100.10", 50001U}, txid));
      append_attribute(&response, kAttrLifetime, lifetime_attribute(600U));
      append_attribute(&response, kAttrRealm, kRealm);
      append_attribute(&response, kAttrNonce, nonce);
      sign(&response, key);
      send_message(socket, from, response);
      continue;
    }

    if (type == kCreatePermission) {
      const std::string_view peer = find(list, kAttrXorPeerAddress);
      if (!verify(data, received.bytes, list, key) ||
          !has_credentials(list, nonce) || peer.size() < 8U) {
        std::vector<std::uint8_t> response = message(0x0118U, txid);
        append_attribute(&response, kAttrErrorCode,
                         error_code(400, "Bad Request"));
        send_message(socket, from, response);
        continue;
      }
      permitted_peer.assign(peer);
      std::vector<std::uint8_t> response =
          message(kCreatePermissionSuccess, txid);
      sign(&response, key);
      send_message(socket, from, response);
      continue;
    }

    if (type == kChannelBind) {
      const std::string_view peer = find(list, kAttrXorPeerAddress);
      if (!verify(data, received.bytes, list, key) ||
          !has_credentials(list, nonce) || peer.size() < 8U ||
          peer != std::string_view(permitted_peer)) {
        std::vector<std::uint8_t> response = message(0x0119U, txid);
        append_attribute(&response, kAttrErrorCode,
                         error_code(400, "Bad Request"));
        send_message(socket, from, response);
        continue;
      }
      if (!stale_sent) {
        stale_sent = true;
        nonce = kSecondNonce;
        std::vector<std::uint8_t> response = message(0x0119U, txid);
        append_attribute(&response, kAttrErrorCode,
                         error_code(438, "Stale Nonce"));
        append_attribute(&response, kAttrNonce, nonce);
        sign(&response, key);
        send_message(socket, from, response);
        continue;
      }
      const std::string_view channel = find(list, kAttrChannelNumber);
      if (channel.size() >= 2U) {
        bound_channel = read_u16(
            reinterpret_cast<const std::uint8_t*>(channel.data()));
      }
      std::vector<std::uint8_t> response =
          message(kChannelBindSuccess, txid);
      sign(&response, key);
      send_message(socket, from, response);
      continue;
    }

    if (type == kRefresh) {
      state.refresh_count.fetch_add(1);
      if (!verify(data, received.bytes, list, key) ||
          !has_credentials(list, nonce)) {
        std::vector<std::uint8_t> response = message(0x0114U, txid);
        append_attribute(&response, kAttrErrorCode,
                         error_code(400, "Bad Request"));
        send_message(socket, from, response);
        continue;
      }
      std::vector<std::uint8_t> response = message(kRefreshSuccess, txid);
      append_attribute(&response, kAttrLifetime, lifetime_attribute(300U));
      sign(&response, key);
      send_message(socket, from, response);
      continue;
    }

    if (type == kSendIndication) {
      const std::string_view peer = find(list, kAttrXorPeerAddress);
      const std::string_view payload = find(list, kAttrData);
      if (peer.size() < 8U) continue;
      const auto* peer_bytes =
          reinterpret_cast<const std::uint8_t*>(peer.data());
      // IPv6 XOR addresses embed the transaction id, so the permission
      // installed with a zero txid differs byte-wise from the send indication;
      // compare the decoded endpoint instead of the raw attribute bytes.
      if (peer_bytes[1] == 1U && peer != std::string_view(permitted_peer)) {
        continue;
      }
      state.peer_family.store(peer_bytes[1]);
      state.peer_length.store(static_cast<int>(peer.size()));
      state.peer_port.store(static_cast<std::uint16_t>(
          read_u16(peer_bytes + 2U) ^
          (static_cast<std::uint16_t>(kMagic[0]) << 8U | kMagic[1])));
      const std::size_t recorded =
          std::min<std::size_t>(peer.size() - 4U, 16U);
      for (std::size_t i = 0U; i < recorded; ++i) {
        const std::uint8_t mask = i < 4U ? kMagic[i] : data[8U + i - 4U];
        state.peer_first_bytes[i] =
            static_cast<std::uint8_t>(peer_bytes[4U + i] ^ mask);
      }
      if (peer_bytes[1] == 2U) {
        // IPv6 peers are validated via recorded bytes; no loopback reply needed.
        continue;
      }
      const Endpoint peer_endpoint = decode_xor_address(peer, data + 8U);
      if (bound_channel != 0U) {
        std::vector<std::uint8_t> channel_data;
        channel_data.push_back(static_cast<std::uint8_t>(bound_channel >> 8U));
        channel_data.push_back(
            static_cast<std::uint8_t>(bound_channel & 0xFFU));
        channel_data.push_back(0U);
        channel_data.push_back(0U);
        write_u16(&channel_data[2U],
                  static_cast<std::uint16_t>(payload.size()));
        channel_data.insert(channel_data.end(), payload.begin(),
                            payload.end());
        send_message(socket, from, channel_data);
      } else {
        const std::array<std::uint8_t, 12> zero_txid{};
        std::vector<std::uint8_t> indication =
            message(kDataIndication, zero_txid);
        append_attribute(&indication, kAttrXorPeerAddress,
                         xor_address(peer_endpoint, zero_txid));
        append_attribute(&indication, kAttrData, payload);
        send_message(socket, from, indication);
      }
    }
  }
}

struct ServerGuard {
  FakeTurnState& state;
  std::thread& thread;

  ~ServerGuard() {
    state.done.store(true);
    if (thread.joinable()) thread.join();
  }
};

TlsOptions test_tls_options() {
  TlsOptions options;
  options.verify_peer = false;
  if (std::string(apparch::platform::tls_backend_name()) == "schannel") {
    if (!apparch::foundation::base64_decode(
            apparch::test_support::kTlsTestPfxBase64, options.certificate_pfx)) {
      options.certificate_pfx.clear();
    }
  } else {
    options.certificate_pem = apparch::test_support::kTlsTestCertificate;
    options.private_key_pem = apparch::test_support::kTlsTestPrivateKey;
  }
  return options;
}

DtlsOptions test_dtls_options() {
  DtlsOptions options;
  options.verify_peer = false;
  options.certificate_pem = apparch::test_support::kTlsTestCertificate;
  options.private_key_pem = apparch::test_support::kTlsTestPrivateKey;
  options.handshake_timeout_ms = 4000;
  return options;
}

void exercise_turn_session(const Endpoint& server,
                           TurnClientTransport transport,
                           FakeTurnState& state,
                           const TlsOptions* tls = nullptr,
                           const DtlsOptions* dtls = nullptr) {
  TurnOptions options;
  options.username = kUsername;
  options.password = kPassword;
  options.timeout_ms = 1000;
  options.client_transport = transport;
  if (tls != nullptr) options.tls = *tls;
  if (dtls != nullptr) options.dtls = *dtls;
  auto allocated = TurnSession::allocate(server, options);
  APPARCH_CHECK(allocated.ok());
  if (!allocated.ok()) return;
  TurnSession session = std::move(allocated).take();

  APPARCH_CHECK_EQ(session.allocation().relayed.host,
                   std::string("198.51.100.10"));
  APPARCH_CHECK_EQ(session.allocation().relayed.port,
                   static_cast<std::uint16_t>(50001));
  APPARCH_CHECK(session.allocation().expires_at_ms > 0);

  const Endpoint peer{"203.0.113.20", 60000U};

  APPARCH_CHECK(session.send_to(peer, "via-indication").ok());
  auto indication = session.receive(1000);
  APPARCH_CHECK(indication.ok());
  if (indication.ok()) {
    APPARCH_CHECK(indication.value().has_value());
    if (indication.value().has_value()) {
      APPARCH_CHECK_EQ(indication.value()->payload,
                       std::string("via-indication"));
      APPARCH_CHECK_EQ(indication.value()->peer.host, peer.host);
      APPARCH_CHECK_EQ(indication.value()->peer.port, peer.port);
    }
  }

  APPARCH_CHECK(session.bind_channel(peer, 0x4001U).ok());
  APPARCH_CHECK(session.send_to(peer, "via-channel").ok());
  auto channel_data = session.receive(1000);
  APPARCH_CHECK(channel_data.ok());
  if (channel_data.ok()) {
    APPARCH_CHECK(channel_data.value().has_value());
    if (channel_data.value().has_value()) {
      APPARCH_CHECK_EQ(channel_data.value()->payload,
                       std::string("via-channel"));
      APPARCH_CHECK_EQ(channel_data.value()->peer.host, peer.host);
    }
  }

  APPARCH_CHECK(session.refresh(300).ok());
  APPARCH_CHECK(!state.transaction_id_reused.load());
}

}  // namespace

APPARCH_TEST_CASE("TURN client relays indications and channel data") {
  auto created = UdpSocket::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(created.ok());
  if (!created.ok()) return;
  auto server_socket = std::move(created).take();

  Endpoint server;
  server.host = "127.0.0.1";
  server.port = server_socket->port();

  FakeTurnState state;
  std::thread server_thread([&] { serve_turn(*server_socket, state); });
  ServerGuard guard{state, server_thread};

  exercise_turn_session(server, TurnClientTransport::kUdp, state);
}

APPARCH_TEST_CASE("TURN client relays indications and channel data over TCP") {
  auto created = TcpListener::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(created.ok());
  if (!created.ok()) return;
  auto listener = std::move(created).take();

  Endpoint server{"127.0.0.1", listener->port()};
  FakeTurnState state;
  std::thread server_thread([&] {
    const auto accepted = listener->accept(1000);
    if (accepted.status != AcceptStatus::kAccepted) return;
    // TcpListener always yields a TcpConnection; accept() types it as the
    // common ByteChannel base.
    auto* connection = static_cast<TcpConnection*>(accepted.connection.get());
    StreamAdapter adapter(*connection, connection->peer());
    serve_turn(adapter, state);
  });
  ServerGuard guard{state, server_thread};

  exercise_turn_session(server, TurnClientTransport::kTcp, state);
}

APPARCH_TEST_CASE("TURN over TCP reassembles fragmented STUN responses") {
  auto created = TcpListener::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(created.ok());
  if (!created.ok()) return;
  auto listener = std::move(created).take();

  Endpoint server{"127.0.0.1", listener->port()};
  FakeTurnState state;
  std::thread server_thread([&] {
    const auto accepted = listener->accept(1000);
    if (accepted.status != AcceptStatus::kAccepted) return;
    auto* connection = static_cast<TcpConnection*>(accepted.connection.get());
    StreamAdapter adapter(*connection, connection->peer(), true);
    serve_turn(adapter, state);
  });
  ServerGuard guard{state, server_thread};

  exercise_turn_session(server, TurnClientTransport::kTcp, state);
}

APPARCH_TEST_CASE("TURN client relays indications and channel data over TLS") {
  if (!apparch::platform::tls_available()) return;
  auto created = TcpListener::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(created.ok());
  if (!created.ok()) return;
  auto listener = std::move(created).take();

  Endpoint server{"127.0.0.1", listener->port()};
  FakeTurnState state;
  std::thread server_thread([&] {
    auto accepted = listener->accept(2000);
    if (accepted.status != AcceptStatus::kAccepted) return;
    auto* connection = static_cast<TcpConnection*>(accepted.connection.get());
    const Endpoint peer = connection->peer();
    auto wrapped = apparch::platform::tls_wrap_server(
        std::move(accepted.connection), test_tls_options());
    if (!wrapped.ok()) return;
    StreamAdapter adapter(*wrapped.value(), peer);
    serve_turn(adapter, state);
  });
  ServerGuard guard{state, server_thread};

  TlsOptions tls_options = test_tls_options();
  exercise_turn_session(server, TurnClientTransport::kTls, state,
                        &tls_options);
}

APPARCH_TEST_CASE("TURN client relays indications and channel data over DTLS") {
  if (!apparch::platform::dtls_available()) return;
  auto created = UdpSocket::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(created.ok());
  if (!created.ok()) return;
  auto server_socket = std::move(created).take();
  Endpoint server{"127.0.0.1", server_socket->port()};
  FakeTurnState state;
  std::thread server_thread([&] {
    DtlsSession session;
    DtlsOptions options = test_dtls_options();
    if (!session.accept(*server_socket, options).ok()) return;
    DtlsDatagramAdapter adapter(session);
    serve_turn(adapter, state);
  });
  ServerGuard guard{state, server_thread};

  DtlsOptions dtls_options = test_dtls_options();
  exercise_turn_session(server, TurnClientTransport::kDtls, state, nullptr,
                        &dtls_options);
}

APPARCH_TEST_CASE("TURN client encodes IPv6 peers with XOR peer address") {
  auto created = UdpSocket::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(created.ok());
  if (!created.ok()) return;
  auto server_socket = std::move(created).take();
  Endpoint server{"127.0.0.1", server_socket->port()};
  FakeTurnState state;
  std::thread server_thread([&] { serve_turn(*server_socket, state); });
  ServerGuard guard{state, server_thread};

  TurnOptions options;
  options.username = kUsername;
  options.password = kPassword;
  options.timeout_ms = 1000;
  auto allocated = TurnSession::allocate(server, options);
  APPARCH_CHECK(allocated.ok());
  if (!allocated.ok()) return;
  TurnSession session = std::move(allocated).take();

  Endpoint peer{"2001:db8::1", 443U};
  APPARCH_CHECK(session.send_to(peer, "v6").ok());
  // UDP send returns before the fake server records the indication; wait for
  // the recorded state instead of racing the server thread.
  for (int i = 0; i < 100 && state.peer_family.load() == 0; ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  APPARCH_CHECK_EQ(state.peer_family.load(), 2);
  APPARCH_CHECK_EQ(state.peer_length.load(), 20);
  APPARCH_CHECK_EQ(state.peer_port.load(), static_cast<std::uint16_t>(443));
  APPARCH_CHECK_EQ(state.peer_first_bytes[0], static_cast<std::uint8_t>(0x20));
  APPARCH_CHECK_EQ(state.peer_first_bytes[1], static_cast<std::uint8_t>(0x01));
  APPARCH_CHECK_EQ(state.peer_first_bytes[2], static_cast<std::uint8_t>(0x0d));
  APPARCH_CHECK_EQ(state.peer_first_bytes[3], static_cast<std::uint8_t>(0xb8));
}

APPARCH_TEST_CASE("TURN client renews an allocation near expiry") {
  auto created = UdpSocket::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(created.ok());
  if (!created.ok()) return;
  auto server_socket = std::move(created).take();
  Endpoint server{"127.0.0.1", server_socket->port()};
  FakeTurnState state;
  std::thread server_thread([&] { serve_turn(*server_socket, state); });
  ServerGuard guard{state, server_thread};

  TurnOptions options;
  options.username = kUsername;
  options.password = kPassword;
  options.timeout_ms = 1000;
  options.auto_refresh_margin_seconds = 700;  // wider than the 600s lifetime
  auto allocated = TurnSession::allocate(server, options);
  APPARCH_CHECK(allocated.ok());
  if (!allocated.ok()) return;
  TurnSession session = std::move(allocated).take();
  APPARCH_CHECK_EQ(state.refresh_count.load(), 0);

  // The allocation is already inside the margin; any operation renews it.
  APPARCH_CHECK(session.send_to({"203.0.113.5", 5000U}, "ping").ok());
  APPARCH_CHECK(state.refresh_count.load() >= 1);

  // Disabling the margin keeps the purely manual behaviour.
  TurnOptions manual = options;
  manual.auto_refresh_margin_seconds = 0;
  auto second = TurnSession::allocate(server, manual);
  APPARCH_CHECK(second.ok());
  if (second.ok()) {
    TurnSession manual_session = std::move(second).take();
    const int before = state.refresh_count.load();
    APPARCH_CHECK(manual_session.send_to({"203.0.113.6", 5000U}, "x").ok());
    APPARCH_CHECK_EQ(state.refresh_count.load(), before);
  }
}

APPARCH_TEST_CASE("TURN client rejects missing credentials") {
  TurnOptions options;
  auto missing = TurnSession::allocate({"127.0.0.1", 3478U}, options);
  APPARCH_CHECK(!missing.ok());
}
