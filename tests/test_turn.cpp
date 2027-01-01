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
#include <map>
#include <mutex>
#include <optional>
#include <set>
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
using apparch::platform::TurnRelayTransport;
using apparch::platform::TurnTcpConnection;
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
constexpr std::uint16_t kAttrConnectionId = 0x002AU;
constexpr std::uint16_t kConnect = 0x000AU;
constexpr std::uint16_t kConnectSuccess = 0x010AU;
constexpr std::uint16_t kConnectionBind = 0x000BU;
constexpr std::uint16_t kConnectionBindSuccess = 0x010BU;
constexpr std::uint16_t kConnectionAttempt = 0x000CU;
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
  std::atomic<int> allocate_count{0};
  std::atomic<int> create_permission_count{0};
  std::atomic<std::uint32_t> allocate_lifetime_seconds{600U};
  std::atomic<std::uint32_t> refresh_lifetime_seconds{300U};
  std::atomic<int> peer_family{0};
  std::atomic<int> peer_length{0};
  std::array<std::uint8_t, 16> peer_first_bytes{};  // de-XORed IPv6 prefix
  std::atomic<std::uint16_t> peer_port{0};
  std::atomic<int> client_channel_data_count{0};
  std::atomic<int> bound_channel_last{0};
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
        channel ? ((4U + length + 3U) & ~std::size_t{3U})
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
    if (received.status != IoStatus::kOk || received.bytes < 4U) continue;
    const auto* raw = reinterpret_cast<const std::uint8_t*>(buffer.data());
    const std::uint16_t first_word = read_u16(raw);
    if (first_word >= 0x4000U && first_word <= 0x4FFFU) {
      const std::size_t dlen = read_u16(raw + 2U);
      if (4U + dlen > static_cast<std::size_t>(received.bytes)) continue;
      state.client_channel_data_count.fetch_add(1);
      state.bound_channel_last.store(first_word);
      std::vector<std::uint8_t> echo(raw, raw + 4U + dlen);
      send_message(socket, from, echo);
      continue;
    }
    if (received.bytes < 20U) continue;
    const auto* data = raw;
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
      append_attribute(
          &response, kAttrLifetime,
          lifetime_attribute(state.allocate_lifetime_seconds.load()));
      append_attribute(&response, kAttrRealm, kRealm);
      append_attribute(&response, kAttrNonce, nonce);
      sign(&response, key);
      send_message(socket, from, response);
      state.allocate_count.fetch_add(1);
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
      state.create_permission_count.fetch_add(1);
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
      append_attribute(
          &response, kAttrLifetime,
          lifetime_attribute(state.refresh_lifetime_seconds.load()));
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

  const int cd_before = state.client_channel_data_count.load();
  APPARCH_CHECK(session.send_channel(peer, "via-send-channel").ok());
  auto echoed = session.receive(1000);
  APPARCH_CHECK(echoed.ok() && echoed.value().has_value());
  if (echoed.ok() && echoed.value().has_value()) {
    APPARCH_CHECK_EQ(echoed.value()->payload, std::string("via-send-channel"));
    APPARCH_CHECK_EQ(echoed.value()->peer.host, peer.host);
  }
  APPARCH_CHECK_EQ(state.client_channel_data_count.load(), cd_before + 1);
  APPARCH_CHECK_EQ(state.bound_channel_last.load(), 0x4001);

  // Auto-binding on a fresh peer allocates a channel in 0x4000..0x4FFF and
  // reuses it on the next send_channel() call.
  Endpoint peer2{"127.0.0.1", static_cast<std::uint16_t>(peer.port + 1U)};
  APPARCH_CHECK(session.send_channel(peer2, "auto-1").ok());
  APPARCH_CHECK(session.send_channel(peer2, "auto-2").ok());
  auto auto1 = session.receive(1000);
  auto auto2 = session.receive(1000);
  APPARCH_CHECK(auto1.ok() && auto1.value().has_value() &&
                auto2.ok() && auto2.value().has_value());
  if (auto1.ok() && auto1.value().has_value() && auto2.ok() &&
      auto2.value().has_value()) {
    APPARCH_CHECK_EQ(auto1.value()->payload, std::string("auto-1"));
    APPARCH_CHECK_EQ(auto2.value()->payload, std::string("auto-2"));
    APPARCH_CHECK_EQ(auto1.value()->peer.port, peer2.port);
    APPARCH_CHECK_EQ(auto2.value()->peer.port, peer2.port);
  }
  APPARCH_CHECK_EQ(state.client_channel_data_count.load(), cd_before + 3);
  APPARCH_CHECK(!session.send_channel(peer2, std::string(70000U, 'x')).ok());

  APPARCH_CHECK(session.refresh(300).ok());
  APPARCH_CHECK(!state.transaction_id_reused.load());
}

// ---- RFC 6062 TCP allocation fake server ---------------------------------

std::string connection_id_value(std::uint32_t id) {
  std::string value(4U, '\0');
  value[0] = static_cast<char>((id >> 24U) & 0xFFU);
  value[1] = static_cast<char>((id >> 16U) & 0xFFU);
  value[2] = static_cast<char>((id >> 8U) & 0xFFU);
  value[3] = static_cast<char>(id & 0xFFU);
  return value;
}

std::uint32_t decode_connection_id(std::string_view value) {
  if (value.size() != 4U) return 0U;
  const auto* bytes = reinterpret_cast<const std::uint8_t*>(value.data());
  return (static_cast<std::uint32_t>(bytes[0]) << 24U) |
         (static_cast<std::uint32_t>(bytes[1]) << 16U) |
         (static_cast<std::uint32_t>(bytes[2]) << 8U) |
         static_cast<std::uint32_t>(bytes[3]);
}

// Reads one STUN frame from a byte stream, returning nullopt on timeout and an
// empty vector when the channel closed.
std::optional<std::vector<std::uint8_t>> read_stun_frame(
    ByteChannel& channel, std::vector<std::uint8_t>* buffer, int timeout_ms) {
  const auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::milliseconds(std::max(1, timeout_ms));
  while (std::chrono::steady_clock::now() < deadline) {
    if (buffer->size() >= 20U) {
      if (std::memcmp(buffer->data() + 4U, kMagic.data(), kMagic.size()) != 0) {
        buffer->erase(buffer->begin());
        continue;
      }
      const std::size_t frame_size =
          20U + ((read_u16(buffer->data() + 2U) + 3U) & ~std::size_t{3U});
      if (buffer->size() >= frame_size) {
        std::vector<std::uint8_t> frame(buffer->begin(),
                                        buffer->begin() + frame_size);
        buffer->erase(buffer->begin(), buffer->begin() + frame_size);
        return frame;
      }
    }
    const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
                               deadline - std::chrono::steady_clock::now())
                               .count();
    if (remaining <= 0) break;
    std::array<char, 4096> chunk{};
    const IoResult received =
        channel.receive(chunk.data(), chunk.size(),
                        static_cast<int>(std::min<std::int64_t>(remaining, 200)));
    if (received.status == IoStatus::kClosed) {
      return std::vector<std::uint8_t>{};
    }
    if (received.status == IoStatus::kOk && received.bytes > 0U) {
      buffer->insert(buffer->end(), chunk.data(),
                     chunk.data() + received.bytes);
    }
  }
  return std::nullopt;
}

void send_stun_frame(ByteChannel& channel, std::vector<std::uint8_t> frame) {
  if (frame.size() >= 20U && (frame[0] & 0xC0U) == 0U) {
    write_u16(frame.data() + 2U,
              static_cast<std::uint16_t>(frame.size() - 20U));
  }
  const auto sent = channel.send(frame.data(), frame.size());
  if (!sent.ok() || sent.value() != frame.size()) APPARCH_CHECK(false);
}

struct PendingTcpRelay {
  std::unique_ptr<ByteChannel> peer;
  Endpoint peer_endpoint;
  std::string buffered;
};

struct TcpTurnState {
  std::atomic<bool> done{false};
  std::atomic<bool> allocate_requested_tcp{false};
  std::atomic<bool> connect_authenticated{false};
  std::atomic<bool> bind_authenticated{false};
  std::atomic<bool> duplicate_rejected{false};
  std::atomic<bool> failure_rejected{false};
  std::atomic<bool> attempt_sent{false};
  std::atomic<int> bind_count{0};
  std::atomic<std::uint32_t> next_id{0x1001U};
  std::atomic<ByteChannel*> control{nullptr};
  std::mutex mutex;
  std::map<std::uint32_t, std::unique_ptr<PendingTcpRelay>> pending;
  std::set<std::string> connected_peers;
  std::string permitted_ip;
  std::string nonce = kFirstNonce;
};

std::string peer_ip(std::string_view xor_address_value) {
  if (xor_address_value.size() < 8U || xor_address_value[1] != 1) return {};
  const auto* bytes =
      reinterpret_cast<const std::uint8_t*>(xor_address_value.data());
  std::string ip;
  for (std::size_t i = 0U; i < 4U; ++i) {
    if (i > 0U) ip += '.';
    ip += std::to_string(static_cast<unsigned>(bytes[4U + i] ^ kMagic[i]));
  }
  return ip;
}

void pump_raw(ByteChannel& from, ByteChannel& to, std::string prefix,
              std::atomic<bool>& stop, const std::atomic<bool>& done) {
  if (!prefix.empty()) {
    const auto sent = to.send(prefix.data(), prefix.size());
    if (!sent.ok()) {
      stop.store(true);
      to.close();
      return;
    }
  }
  std::array<char, 4096> chunk{};
  while (!stop.load() && !done.load()) {
    const IoResult received = from.receive(chunk.data(), chunk.size(), 50);
    if (received.status == IoStatus::kClosed) break;
    if (received.status == IoStatus::kOk && received.bytes > 0U) {
      const auto sent = to.send(chunk.data(), received.bytes);
      if (!sent.ok()) break;
    }
  }
  stop.store(true);
  from.close();
  to.close();
}

void handle_tcp_data_connection(ByteChannel& data, TcpTurnState& state) {
  std::vector<std::uint8_t> buffer;
  auto frame = read_stun_frame(data, &buffer, 1500);
  if (!frame || frame->empty()) return;
  const auto* bytes = frame->data();
  const std::vector<Attribute> list = attributes(bytes, frame->size());
  const std::string_view connection_id = find(list, kAttrConnectionId);
  const std::string key = long_term_key();
  if (read_u16(bytes) != kConnectionBind ||
      decode_connection_id(connection_id) == 0U ||
      !verify(bytes, frame->size(), list, key) ||
      !has_credentials(list, state.nonce)) {
    std::vector<std::uint8_t> response =
        message(0x010BU, std::array<std::uint8_t, 12>{});
    append_attribute(&response, kAttrErrorCode, error_code(400, "Bad Request"));
    send_stun_frame(data, response);
    return;
  }
  std::array<std::uint8_t, 12> txid{};
  std::copy(bytes + 8U, bytes + 20U, txid.begin());
  state.bind_authenticated.store(true);
  std::uint32_t id = decode_connection_id(connection_id);
  std::unique_ptr<PendingTcpRelay> pending;
  {
    std::lock_guard<std::mutex> lock(state.mutex);
    auto it = state.pending.find(id);
    if (it == state.pending.end()) {
      std::vector<std::uint8_t> response = message(0x010BU, txid);
      append_attribute(&response, kAttrErrorCode,
                       error_code(400, "Bad Request"));
      send_stun_frame(data, response);
      return;
    }
    pending = std::move(it->second);
    state.pending.erase(it);
  }
  state.bind_count.fetch_add(1);
  std::vector<std::uint8_t> response =
      message(kConnectionBindSuccess, txid);
  sign(&response, key);
  send_stun_frame(data, response);

  std::string data_prefix(reinterpret_cast<const char*>(buffer.data()),
                          buffer.size());
  std::atomic<bool> stop{false};
  std::thread client_to_peer([&] {
    pump_raw(data, *pending->peer, data_prefix, stop, state.done);
  });
  std::thread peer_to_client([&] {
    pump_raw(*pending->peer, data, pending->buffered, stop, state.done);
  });
  client_to_peer.join();
  peer_to_client.join();
}

void serve_tcp_turn_control(ByteChannel& control, const Endpoint& relayed,
                            TcpTurnState& state) {
  std::vector<std::uint8_t> buffer;
  const std::string key = long_term_key();
  while (!state.done.load()) {
    auto frame = read_stun_frame(control, &buffer, 100);
    if (!frame || frame->empty()) continue;
    const auto* bytes = frame->data();
    const std::uint16_t type = read_u16(bytes);
    std::array<std::uint8_t, 12> txid{};
    std::copy(bytes + 8U, bytes + 20U, txid.begin());
    const std::vector<Attribute> list = attributes(bytes, frame->size());

    if (type == kAllocate) {
      if (integrity_offset(list) == 0U) {
        std::vector<std::uint8_t> response = message(0x0113U, txid);
        append_attribute(&response, kAttrErrorCode,
                         error_code(401, "Unauthorized"));
        append_attribute(&response, kAttrRealm, kRealm);
        append_attribute(&response, kAttrNonce, state.nonce);
        send_stun_frame(control, response);
        continue;
      }
      const std::string_view transport = find(list, kAttrRequestedTransport);
      if (!verify(bytes, frame->size(), list, key) ||
          !has_credentials(list, state.nonce) || transport.size() < 4U ||
          static_cast<std::uint8_t>(transport[0]) != 6U) {
        std::vector<std::uint8_t> response = message(0x0113U, txid);
        append_attribute(&response, kAttrErrorCode,
                         error_code(442, "Unsupported Transport Protocol"));
        send_stun_frame(control, response);
        continue;
      }
      state.allocate_requested_tcp.store(true);
      std::vector<std::uint8_t> response = message(kAllocateSuccess, txid);
      append_attribute(&response, kAttrXorRelayedAddress,
                       xor_address(relayed, txid));
      append_attribute(&response, kAttrLifetime, lifetime_attribute(600U));
      append_attribute(&response, kAttrRealm, kRealm);
      append_attribute(&response, kAttrNonce, state.nonce);
      sign(&response, key);
      send_stun_frame(control, response);
      continue;
    }

    if (type == kCreatePermission) {
      const std::string_view peer = find(list, kAttrXorPeerAddress);
      if (!verify(bytes, frame->size(), list, key) ||
          !has_credentials(list, state.nonce) || peer.size() < 8U) {
        std::vector<std::uint8_t> response = message(0x0118U, txid);
        append_attribute(&response, kAttrErrorCode,
                         error_code(400, "Bad Request"));
        send_stun_frame(control, response);
        continue;
      }
      {
        std::lock_guard<std::mutex> lock(state.mutex);
        state.permitted_ip = peer_ip(peer);
      }
      std::vector<std::uint8_t> response =
          message(kCreatePermissionSuccess, txid);
      sign(&response, key);
      send_stun_frame(control, response);
      continue;
    }

    if (type == kConnect) {
      const std::string_view peer = find(list, kAttrXorPeerAddress);
      if (!verify(bytes, frame->size(), list, key) ||
          !has_credentials(list, state.nonce) || peer.size() < 8U) {
        std::vector<std::uint8_t> response = message(0x010AU, txid);
        append_attribute(&response, kAttrErrorCode,
                         error_code(400, "Bad Request"));
        send_stun_frame(control, response);
        continue;
      }
      state.connect_authenticated.store(true);
      const std::string ip = peer_ip(peer);
      const Endpoint peer_endpoint = decode_xor_address(peer, bytes + 8U);
      const std::string peer_key =
          peer_endpoint.host + ":" + std::to_string(peer_endpoint.port);
      {
        std::lock_guard<std::mutex> lock(state.mutex);
        if (state.connected_peers.count(peer_key) != 0U) {
          state.duplicate_rejected.store(true);
          std::vector<std::uint8_t> response = message(0x010AU, txid);
          append_attribute(&response, kAttrErrorCode,
                           error_code(446, "Connection Already Exists"));
          send_stun_frame(control, response);
          continue;
        }
      }
      // Sentinel peer that fails immediately (avoids OS connect-backoff races).
      std::unique_ptr<TcpConnection> connected;
      if (peer_endpoint.host != "203.0.113.99") {
        auto attempt = tcp_connect(peer_endpoint, 1000);
        if (attempt.ok()) connected = std::move(attempt).take();
      }
      if (!connected) {
        state.failure_rejected.store(true);
        std::vector<std::uint8_t> response = message(0x010AU, txid);
        append_attribute(&response, kAttrErrorCode,
                         error_code(447, "Connection Timeout or Failure"));
        send_stun_frame(control, response);
        continue;
      }
      const std::uint32_t id = state.next_id.fetch_add(1);
      {
        std::lock_guard<std::mutex> lock(state.mutex);
        state.connected_peers.insert(peer_key);
        auto pending = std::make_unique<PendingTcpRelay>();
        pending->peer = std::move(connected);
        pending->peer_endpoint = peer_endpoint;
        state.pending[id] = std::move(pending);
      }
      std::vector<std::uint8_t> response = message(kConnectSuccess, txid);
      append_attribute(&response, kAttrConnectionId,
                       connection_id_value(id));
      sign(&response, key);
      send_stun_frame(control, response);
      continue;
    }

    if (type == kRefresh) {
      if (!verify(bytes, frame->size(), list, key) ||
          !has_credentials(list, state.nonce)) {
        std::vector<std::uint8_t> response = message(0x0114U, txid);
        append_attribute(&response, kAttrErrorCode,
                         error_code(400, "Bad Request"));
        send_stun_frame(control, response);
        continue;
      }
      std::vector<std::uint8_t> response = message(kRefreshSuccess, txid);
      append_attribute(&response, kAttrLifetime, lifetime_attribute(300U));
      sign(&response, key);
      send_stun_frame(control, response);
      continue;
    }
  }
}

// Owns the listener accept loop and all per-connection worker threads.
struct TcpTurnServer {
  TcpTurnState state;
  std::thread accept_thread;
  std::vector<std::thread> workers;

  void start(TcpListener& listener, Endpoint relayed, bool use_tls) {
    // Capture relayed/use_tls by value: start()'s parameters would otherwise
    // dangle once this thread begins running (stack-use-after-return under
    // ASan, and garbage use_tls on MSVC/macOS).
    accept_thread = std::thread([this, &listener, relayed, use_tls] {
      bool first = true;
      while (!state.done.load()) {
        auto accepted = listener.accept(100);
        if (accepted.status != AcceptStatus::kAccepted) continue;
        std::unique_ptr<ByteChannel> transport =
            std::move(accepted.connection);
        if (use_tls) {
          auto wrapped =
              apparch::platform::tls_wrap_server(std::move(transport),
                                                 test_tls_options());
          if (!wrapped.ok()) continue;
          transport = std::move(wrapped).take();
        }
        if (first) {
          first = false;
          state.control.store(transport.get());
          workers.emplace_back(
              [this, relayed, owned = std::move(transport)] {
                serve_tcp_turn_control(*owned, relayed, state);
              });
        } else {
          workers.emplace_back([this, owned = std::move(transport)] {
            handle_tcp_data_connection(*owned, state);
          });
        }
      }
    });
  }

  ~TcpTurnServer() {
    state.done.store(true);
    state.control.store(nullptr);
    if (accept_thread.joinable()) accept_thread.join();
    for (auto& worker : workers) {
      if (worker.joinable()) worker.join();
    }
  }
};

// Echoes everything received on one end back to the sender.
void echo_loop(ByteChannel& channel, std::atomic<bool>& done) {
  std::array<char, 1024> buffer{};
  while (!done.load()) {
    const IoResult received = channel.receive(buffer.data(), buffer.size(), 50);
    if (received.status == IoStatus::kClosed) break;
    if (received.status == IoStatus::kOk && received.bytes > 0U) {
      const auto sent = channel.send(buffer.data(), received.bytes);
      if (!sent.ok()) break;
    }
  }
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

APPARCH_TEST_CASE("TURN caller-driven step refreshes and rebuilds an expired allocation") {
  auto created = UdpSocket::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(created.ok());
  if (!created.ok()) return;
  auto server_socket = std::move(created).take();
  Endpoint server{"127.0.0.1", server_socket->port()};
  FakeTurnState state;
  state.allocate_lifetime_seconds.store(10U);
  std::thread server_thread([&] { serve_turn(*server_socket, state); });
  ServerGuard guard{state, server_thread};

  TurnOptions options;
  options.username = kUsername;
  options.password = kPassword;
  options.timeout_ms = 1000;
  options.lifetime_seconds = 600;
  options.auto_refresh_margin_seconds = 1;
  auto allocated = TurnSession::allocate(server, options);
  APPARCH_CHECK(allocated.ok());
  if (!allocated.ok()) return;
  TurnSession session = std::move(allocated).take();
  const std::int64_t first_expiry = session.allocation().expires_at_ms;
  APPARCH_CHECK_EQ(session.next_refresh_due_ms(), first_expiry - 1000);
  APPARCH_CHECK_EQ(state.allocate_count.load(), 1);

  // Before the margin: step() is a no-op.
  APPARCH_CHECK(session.step(first_expiry - 5000).ok());
  APPARCH_CHECK_EQ(state.refresh_count.load(), 0);

  // Inside the margin: step() sends Refresh and extends from the injected clock.
  const std::int64_t inside = first_expiry - 500;
  APPARCH_CHECK(session.step(inside).ok());
  APPARCH_CHECK_EQ(state.refresh_count.load(), 1);
  APPARCH_CHECK_EQ(session.allocation().expires_at_ms, inside + 600000);

  // Permissions and channel bindings live on the old allocation and must be
  // recreated after an expiry-driven rebuild.
  const Endpoint peer{"203.0.113.5", 5000U};
  APPARCH_CHECK(session.allow_peer(peer).ok());
  APPARCH_CHECK_EQ(state.create_permission_count.load(), 1);
  APPARCH_CHECK(session.send_channel(peer, "chan").ok());
  APPARCH_CHECK_EQ(state.allocate_count.load(), 1);

  const std::int64_t after_expiry = session.allocation().expires_at_ms + 1;
  APPARCH_CHECK(session.step(after_expiry).ok());
  APPARCH_CHECK_EQ(state.allocate_count.load(), 2);
  APPARCH_CHECK(session.allocation().expires_at_ms > after_expiry);
  APPARCH_CHECK(session.allow_peer(peer).ok());
  APPARCH_CHECK_EQ(state.create_permission_count.load(), 2);
  APPARCH_CHECK(session.send_channel(peer, "chan2").ok());
  APPARCH_CHECK_EQ(state.allocate_count.load(), 2);

  // Disabled auto refresh: step() never renews or rebuilds automatically and
  // reports an expired allocation as kInvalidState.
  TurnOptions manual = options;
  manual.auto_refresh_margin_seconds = 0;
  auto second = TurnSession::allocate(server, manual);
  APPARCH_CHECK(second.ok());
  if (second.ok()) {
    TurnSession manual_session = std::move(second).take();
    const std::int64_t expiry = manual_session.allocation().expires_at_ms;
    APPARCH_CHECK_EQ(manual_session.next_refresh_due_ms(), expiry);
    const int refreshes_before = state.refresh_count.load();
    APPARCH_CHECK(manual_session.step(expiry - 1).ok());
    APPARCH_CHECK_EQ(state.refresh_count.load(), refreshes_before);
    auto expired = manual_session.step(expiry + 1);
    APPARCH_CHECK(!expired.ok());
    if (!expired.ok()) {
      APPARCH_CHECK(expired.error().is(
          apparch::foundation::ErrorCode::kInvalidState));
    }
  }
}

APPARCH_TEST_CASE("TURN client rejects missing credentials") {
  TurnOptions options;
  auto missing = TurnSession::allocate({"127.0.0.1", 3478U}, options);
  APPARCH_CHECK(!missing.ok());
}

APPARCH_TEST_CASE("TURN TCP relay allocates a TCP connection and relays data") {
  auto listener = TcpListener::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(listener.ok());
  if (!listener.ok()) return;
  auto peer_listener = TcpListener::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(peer_listener.ok());
  if (!peer_listener.ok()) return;
  const Endpoint relayed{"198.51.100.10", 50002U};
  TcpTurnServer server;
  server.start(*listener.value(), relayed, false);

  std::atomic<bool> echo_done{false};
  std::thread echo_thread([&] {
    auto accepted = peer_listener.value()->accept(2000);
    if (accepted.status != AcceptStatus::kAccepted) return;
    echo_loop(*accepted.connection, echo_done);
  });

  TurnOptions options;
  options.username = kUsername;
  options.password = kPassword;
  options.timeout_ms = 1000;
  options.client_transport = TurnClientTransport::kTcp;
  options.relay_transport = TurnRelayTransport::kTcp;
  auto allocated = TurnSession::allocate({"127.0.0.1", listener.value()->port()},
                                         options);
  APPARCH_CHECK(allocated.ok());
  if (!allocated.ok()) return;
  TurnSession session = std::move(allocated).take();
  APPARCH_CHECK_EQ(session.allocation().relayed.host, relayed.host);
  APPARCH_CHECK_EQ(session.allocation().relayed.port, relayed.port);
  APPARCH_CHECK(server.state.allocate_requested_tcp.load());

  const Endpoint peer{"127.0.0.1", peer_listener.value()->port()};
  auto connected = session.connect_tcp(peer);
  APPARCH_CHECK(connected.ok());
  if (!connected.ok()) return;
  TurnTcpConnection connection = std::move(connected).take();
  APPARCH_CHECK(connection.connection_id != 0U);
  APPARCH_CHECK_EQ(connection.peer.host, peer.host);
  APPARCH_CHECK_EQ(connection.peer.port, peer.port);
  APPARCH_CHECK(server.state.connect_authenticated.load());
  APPARCH_CHECK(server.state.bind_authenticated.load());
  APPARCH_CHECK_EQ(server.state.bind_count.load(), 1);

  APPARCH_CHECK(connection.channel->send("tcp-relay-ping", 14U).ok());
  std::array<char, 64> echo{};
  IoResult received = connection.channel->receive(echo.data(), echo.size(), 1000);
  APPARCH_CHECK_EQ(received.status, IoStatus::kOk);
  APPARCH_CHECK_EQ(std::string(echo.data(), received.bytes),
                   std::string("tcp-relay-ping"));

  // 446 Connection Already Exists for the same peer.
  APPARCH_CHECK(!session.connect_tcp(peer).ok());
  APPARCH_CHECK(server.state.duplicate_rejected.load());
  // 447 Connection Timeout or Failure for an unreachable peer.
  APPARCH_CHECK(!session.connect_tcp({"203.0.113.99", 9U}).ok());
  APPARCH_CHECK(server.state.failure_rejected.load());
  // UDP-only API is rejected on a TCP allocation.
  APPARCH_CHECK(!session.send_to(peer, "no").ok());
  APPARCH_CHECK(!session.bind_channel(peer, 0x4001U).ok());
  APPARCH_CHECK(!session.receive(10).ok());
  APPARCH_CHECK(session.refresh(300).ok());

  echo_done.store(true);
  connection.channel->close();
  echo_thread.join();
}

APPARCH_TEST_CASE("TURN TCP relay over TLS wraps both control and data") {
  if (!apparch::platform::tls_available()) return;
  auto listener = TcpListener::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(listener.ok());
  if (!listener.ok()) return;
  auto peer_listener = TcpListener::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(peer_listener.ok());
  if (!peer_listener.ok()) return;
  const Endpoint relayed{"198.51.100.10", 50003U};
  TcpTurnServer server;
  server.start(*listener.value(), relayed, true);

  std::atomic<bool> echo_done{false};
  std::thread echo_thread([&] {
    auto accepted = peer_listener.value()->accept(2000);
    if (accepted.status != AcceptStatus::kAccepted) return;
    echo_loop(*accepted.connection, echo_done);
  });

  TurnOptions options;
  options.username = kUsername;
  options.password = kPassword;
  options.timeout_ms = 1500;
  options.client_transport = TurnClientTransport::kTls;
  options.relay_transport = TurnRelayTransport::kTcp;
  options.tls = test_tls_options();
  auto allocated = TurnSession::allocate({"127.0.0.1", listener.value()->port()},
                                         options);
  APPARCH_CHECK(allocated.ok());
  if (!allocated.ok()) return;
  TurnSession session = std::move(allocated).take();
  APPARCH_CHECK(server.state.allocate_requested_tcp.load());

  const Endpoint peer{"127.0.0.1", peer_listener.value()->port()};
  auto connected = session.connect_tcp(peer);
  APPARCH_CHECK(connected.ok());
  if (!connected.ok()) return;
  TurnTcpConnection connection = std::move(connected).take();
  APPARCH_CHECK(connection.channel->send("tls-relay", 9U).ok());
  std::array<char, 64> echo{};
  IoResult received = connection.channel->receive(echo.data(), echo.size(), 1000);
  APPARCH_CHECK_EQ(received.status, IoStatus::kOk);
  APPARCH_CHECK_EQ(std::string(echo.data(), received.bytes),
                   std::string("tls-relay"));
  APPARCH_CHECK_EQ(server.state.bind_count.load(), 1);

  echo_done.store(true);
  connection.channel->close();
  echo_thread.join();
}

APPARCH_TEST_CASE("TURN TCP relay accepts an incoming ConnectionAttempt") {
  auto listener = TcpListener::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(listener.ok());
  if (!listener.ok()) return;
  auto relayed_listener = TcpListener::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(relayed_listener.ok());
  if (!relayed_listener.ok()) return;
  const Endpoint relayed{"127.0.0.1", relayed_listener.value()->port()};
  TcpTurnServer server;
  server.start(*listener.value(), relayed, false);

  TurnOptions options;
  options.username = kUsername;
  options.password = kPassword;
  options.timeout_ms = 1000;
  options.client_transport = TurnClientTransport::kTcp;
  options.relay_transport = TurnRelayTransport::kTcp;
  auto allocated = TurnSession::allocate({"127.0.0.1", listener.value()->port()},
                                         options);
  APPARCH_CHECK(allocated.ok());
  if (!allocated.ok()) return;
  TurnSession session = std::move(allocated).take();
  APPARCH_CHECK(session.allow_peer({"127.0.0.1", 12345U}).ok());

  std::atomic<bool> incoming_done{false};
  std::thread incoming_thread([&] {
    auto accepted = relayed_listener.value()->accept(2000);
    if (accepted.status != AcceptStatus::kAccepted) return;
    auto* peer = static_cast<TcpConnection*>(accepted.connection.get());
    const Endpoint peer_endpoint = peer->local();
    ByteChannel* control = nullptr;
    for (int i = 0; i < 100 && control == nullptr; ++i) {
      control = server.state.control.load();
      if (control == nullptr) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
      }
    }
    if (control == nullptr) return;
    const std::uint32_t id = 0xCAFEBABEU;
    auto pending = std::make_unique<PendingTcpRelay>();
    pending->peer = std::move(accepted.connection);
    pending->peer_endpoint = peer_endpoint;
    // Peer sends data before ConnectionBind; the server must buffer it.
    std::array<char, 64> early{};
    const IoResult early_read =
        pending->peer->receive(early.data(), early.size(), 150);
    if (early_read.status == IoStatus::kOk && early_read.bytes > 0U) {
      pending->buffered.assign(early.data(), early_read.bytes);
    }
    {
      std::lock_guard<std::mutex> lock(server.state.mutex);
      server.state.pending[id] = std::move(pending);
    }
    const std::array<std::uint8_t, 12> zero_txid{};
    std::vector<std::uint8_t> indication =
        message(kConnectionAttempt, zero_txid);
    append_attribute(&indication, kAttrConnectionId,
                     connection_id_value(id));
    append_attribute(&indication, kAttrXorPeerAddress,
                     xor_address(peer_endpoint, zero_txid));
    send_stun_frame(*control, indication);
    server.state.attempt_sent.store(true);
    // Once bound, handle_tcp_data_connection owns the relay.
    while (!incoming_done.load() && !server.state.done.load()) {
      bool bound = false;
      {
        std::lock_guard<std::mutex> lock(server.state.mutex);
        bound = server.state.pending.find(id) == server.state.pending.end();
      }
      if (bound) break;
      std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
  });

  auto peer_connection = apparch::platform::tcp_connect(relayed, 1000);
  APPARCH_CHECK(peer_connection.ok());
  if (!peer_connection.ok()) return;
  APPARCH_CHECK(peer_connection.value()->send("hello-from-peer", 15U).ok());

  auto accepted = session.accept_tcp(2000);
  APPARCH_CHECK(accepted.ok());
  if (!accepted.ok()) return;
  APPARCH_CHECK(accepted.value().has_value());
  if (!accepted.value().has_value()) return;
  TurnTcpConnection connection = std::move(accepted.value().value());
  APPARCH_CHECK(server.state.attempt_sent.load());
  APPARCH_CHECK_EQ(connection.connection_id, static_cast<std::uint32_t>(0xCAFEBABEU));
  APPARCH_CHECK_EQ(connection.peer.host, std::string("127.0.0.1"));
  APPARCH_CHECK_EQ(server.state.bind_count.load(), 1);

  std::array<char, 64> buffer{};
  IoResult early = connection.channel->receive(buffer.data(), buffer.size(), 1000);
  APPARCH_CHECK_EQ(early.status, IoStatus::kOk);
  APPARCH_CHECK_EQ(std::string(buffer.data(), early.bytes),
                   std::string("hello-from-peer"));
  APPARCH_CHECK(connection.channel->send("hello-from-client", 17U).ok());
  IoResult reply = peer_connection.value()->receive(buffer.data(),
                                                    buffer.size(), 1000);
  APPARCH_CHECK_EQ(reply.status, IoStatus::kOk);
  APPARCH_CHECK_EQ(std::string(buffer.data(), reply.bytes),
                   std::string("hello-from-client"));

  // With nothing pending, accept_tcp reports a timeout rather than an error.
  auto idle = session.accept_tcp(50);
  APPARCH_CHECK(idle.ok());
  if (idle.ok()) APPARCH_CHECK(!idle.value().has_value());

  incoming_done.store(true);
  connection.channel->close();
  incoming_thread.join();
}

APPARCH_TEST_CASE("TURN TCP relay rejects a UDP control connection") {
  TurnOptions options;
  options.username = kUsername;
  options.password = kPassword;
  options.client_transport = TurnClientTransport::kUdp;
  options.relay_transport = TurnRelayTransport::kTcp;
  auto allocated = TurnSession::allocate({"127.0.0.1", 3478U}, options);
  APPARCH_CHECK(!allocated.ok());
}

APPARCH_TEST_CASE("TURN UDP Allocate retransmits a dropped transaction") {
  class DropFirstProxy {
   public:
    explicit DropFirstProxy(UdpSocket& socket) : socket_(socket) {}

    apparch::foundation::Result<std::size_t> send_to(
        const Endpoint& to, const void* payload, std::size_t size) {
      if (attempts.fetch_add(1) == 0) {
        dropped.fetch_add(1);
        return size;
      }
      return socket_.send_to(to, payload, size);
    }

    IoResult receive_from(void* data, std::size_t capacity, int timeout_ms,
                          Endpoint* from) {
      return socket_.receive_from(data, capacity, timeout_ms, from);
    }

    std::atomic<int> attempts{0};
    std::atomic<int> dropped{0};

   private:
    UdpSocket& socket_;
  };

  auto bound = UdpSocket::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(bound.ok());
  if (!bound.ok()) return;
  auto udp = std::move(bound).take();
  DropFirstProxy proxy(*udp);
  FakeTurnState state;
  std::thread server([&] { serve_turn(proxy, state); });
  ServerGuard guard{state, server};

  TurnOptions options;
  options.username = kUsername;
  options.password = kPassword;
  options.timeout_ms = 2000;
  auto allocated =
      TurnSession::allocate({"127.0.0.1", udp->port()}, options);
  APPARCH_CHECK(allocated.ok());
  APPARCH_CHECK_EQ(proxy.dropped.load(), 1);
  if (allocated.ok()) {
    APPARCH_CHECK_EQ(allocated.value().allocation().relayed.host,
                     std::string("198.51.100.10"));
    APPARCH_CHECK_EQ(allocated.value().allocation().relayed.port,
                     static_cast<std::uint16_t>(50001));
  }
}
