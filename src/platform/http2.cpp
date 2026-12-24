#include "platform/http2.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstring>
#include <deque>
#include <limits>
#include <map>
#include <utility>

#include "foundation/core/result.hpp"
#include "foundation/text/base64.hpp"

namespace apparch::platform {

using foundation::Error;
using foundation::ErrorCode;
using foundation::Result;

const char kHttp2ClientPreface[] =
    "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

namespace {

std::int64_t steady_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

std::uint32_t read_u32(const char* p) {
  const auto* b = reinterpret_cast<const unsigned char*>(p);
  return (static_cast<std::uint32_t>(b[0]) << 24) |
         (static_cast<std::uint32_t>(b[1]) << 16) |
         (static_cast<std::uint32_t>(b[2]) << 8) |
         static_cast<std::uint32_t>(b[3]);
}

std::uint16_t read_u16(const char* p) {
  const auto* b = reinterpret_cast<const unsigned char*>(p);
  return (static_cast<std::uint16_t>(b[0]) << 8) |
         static_cast<std::uint16_t>(b[1]);
}

void write_u32(std::string& out, std::uint32_t value) {
  out.push_back(static_cast<char>((value >> 24) & 0xFFU));
  out.push_back(static_cast<char>((value >> 16) & 0xFFU));
  out.push_back(static_cast<char>((value >> 8) & 0xFFU));
  out.push_back(static_cast<char>(value & 0xFFU));
}

void write_u16(std::string& out, std::uint16_t value) {
  out.push_back(static_cast<char>((value >> 8) & 0xFFU));
  out.push_back(static_cast<char>(value & 0xFFU));
}

Result<std::string> read_exact(ByteChannel& channel, std::size_t count,
                               int timeout_ms) {
  const std::int64_t deadline =
      timeout_ms < 0 ? INT64_MAX : steady_ms() + timeout_ms;
  std::string out;
  out.reserve(count);
  char buffer[4096];
  while (out.size() < count) {
    int wait = -1;
    if (deadline != INT64_MAX) {
      wait = static_cast<int>(std::max<std::int64_t>(
          0, deadline - steady_ms()));
    }
    const std::size_t want = std::min(count - out.size(), sizeof(buffer));
    const IoResult r = channel.receive(buffer, want, wait);
    if (r.status == IoStatus::kClosed) {
      return Error(ErrorCode::kIo, "HTTP/2: transport closed");
    }
    if (r.status == IoStatus::kTimeout || r.bytes == 0U) {
      return Error(ErrorCode::kIo, "HTTP/2: frame read timed out");
    }
    out.append(buffer, r.bytes);
    if (deadline != INT64_MAX && steady_ms() >= deadline &&
        out.size() < count) {
      return Error(ErrorCode::kIo, "HTTP/2: frame read timed out");
    }
  }
  return out;
}

// Strips PADDED and PRIORITY fields from HEADERS/CONTINUATION/PUSH_PROMISE and
// PADDED from DATA. Returns the fragment with framing fields removed.
Result<std::string_view> strip_framing(std::uint8_t type, std::uint8_t flags,
                                       std::string_view payload) {
  std::size_t start = 0U;
  std::size_t end = payload.size();
  if ((flags & kHttp2FlagPadded) != 0U) {
    if (payload.empty()) {
      return Error(ErrorCode::kInvalidArgument, "HTTP/2: missing Pad Length");
    }
    const std::size_t pad = static_cast<unsigned char>(payload[0]);
    start = 1U;
    if (pad > end - start) {
      return Error(ErrorCode::kInvalidArgument, "HTTP/2: padding exceeds frame");
    }
    end -= pad;
  }
  if (type == static_cast<std::uint8_t>(Http2FrameType::kHeaders) &&
      (flags & kHttp2FlagPriority) != 0U) {
    if (end - start < kHttp2PriorityFieldSize) {
      return Error(ErrorCode::kInvalidArgument,
                   "HTTP/2: HEADERS PRIORITY field truncated");
    }
    start += kHttp2PriorityFieldSize;
  }
  if (end < start) {
    return Error(ErrorCode::kInvalidArgument, "HTTP/2: invalid frame padding");
  }
  return payload.substr(start, end - start);
}

bool is_hop_by_hop(std::string_view name) {
  static const char* const kHop[] = {
      "connection", "keep-alive", "proxy-connection", "transfer-encoding",
      "upgrade", "te"};
  for (const char* h : kHop) {
    if (name.size() == std::strlen(h)) {
      bool same = true;
      for (std::size_t i = 0; i < name.size(); ++i) {
        const char a = name[i] >= 'A' && name[i] <= 'Z'
                           ? static_cast<char>(name[i] - 'A' + 'a')
                           : name[i];
        if (a != h[i]) {
          same = false;
          break;
        }
      }
      if (same) return true;
    }
  }
  return false;
}

std::string base64url_encode(std::string_view bytes) {
  const auto* data = reinterpret_cast<const std::uint8_t*>(bytes.data());
  std::string out = foundation::base64_encode(data, bytes.size());
  for (char& c : out) {
    if (c == '+') c = '-';
    else if (c == '/') c = '_';
  }
  while (!out.empty() && out.back() == '=') out.pop_back();
  return out;
}

// RFC 7540 section 6.5.2 settings shared by client and server.
struct PeerSettings {
  std::uint32_t header_table_size = 4096U;
  std::uint32_t initial_window_size = kHttp2InitialWindowSize;
  std::uint32_t max_frame_size = kHttp2DefaultMaxFrameSize;
  std::uint32_t enable_push = 1U;
  std::uint32_t max_concurrent_streams = 0xFFFFFFFFU;
  std::uint32_t max_header_list_size = 0xFFFFFFFFU;
};

Result<void> apply_peer_settings(std::string_view payload,
                                 HpackEncoder& encoder, PeerSettings& peer) {
  auto parsed = http2_decode_settings(payload);
  if (!parsed) return parsed.error();
  for (const auto& s : parsed.value()) {
    switch (s.first) {
      case kHttp2SettingHeaderTableSize:
        if (s.second > (1U << 20)) {
          return Error(ErrorCode::kInvalidArgument,
                       "HTTP/2: unreasonable peer header table size");
        }
        peer.header_table_size = s.second;
        encoder.set_max_table_size(s.second);
        break;
      case kHttp2SettingMaxFrameSize:
        if (s.second < kHttp2DefaultMaxFrameSize ||
            s.second > 0x7FFFFFFFU) {
          return Error(ErrorCode::kInvalidArgument,
                       "HTTP/2: invalid peer max_frame_size");
        }
        peer.max_frame_size = s.second;
        break;
      case kHttp2SettingInitialWindowSize:
        if (s.second > 0x7FFFFFFFU) {
          return Error(ErrorCode::kInvalidArgument,
                       "HTTP/2: invalid peer initial window size");
        }
        peer.initial_window_size = s.second;
        break;
      case kHttp2SettingEnablePush:
        if (s.second != 0U && s.second != 1U) {
          return Error(ErrorCode::kInvalidArgument,
                       "HTTP/2: invalid ENABLE_PUSH value");
        }
        peer.enable_push = s.second;
        break;
      case kHttp2SettingMaxConcurrentStreams:
        peer.max_concurrent_streams = s.second;
        break;
      case kHttp2SettingMaxHeaderListSize:
        peer.max_header_list_size = s.second;
        break;
      default:
        break;  // unknown settings are ignored (RFC 7540 6.5.2)
    }
  }
  return {};
}

int parse_status(std::string_view value) {
  if (value.size() != 3 || value[0] < '1' || value[0] > '9' ||
      value[1] < '0' || value[1] > '9' || value[2] < '0' || value[2] > '9') {
    return 0;
  }
  return (value[0] - '0') * 100 + (value[1] - '0') * 10 + (value[2] - '0');
}

// Decodes one complete header block into status, headers or trailers.
Result<int> decode_response_block(
    HpackDecoder& decoder, std::string_view block,
    std::vector<HpackHeader>* headers, std::vector<HpackHeader>* trailers) {
  auto decoded = decoder.decode(block);
  if (!decoded) return decoded.error();
  int status = 0;
  const bool is_trailer = headers == nullptr;
  for (auto& h : decoded.value()) {
    if (h.name == ":status") {
      if (is_trailer || status != 0) {
        return Error(ErrorCode::kFormat,
                     "HTTP/2: duplicate or misplaced :status");
      }
      status = parse_status(h.value);
      if (status == 0) {
        return Error(ErrorCode::kFormat, "HTTP/2: invalid :status");
      }
    } else if (!h.name.empty() && h.name[0] == ':') {
      return Error(ErrorCode::kFormat,
                   "HTTP/2: unexpected pseudo-header in response");
    } else if (is_trailer) {
      trailers->push_back(std::move(h));
    } else {
      headers->push_back(std::move(h));
    }
  }
  if (!is_trailer && status == 0) {
    return Error(ErrorCode::kFormat, "HTTP/2: response missing :status");
  }
  return status;
}

std::vector<HpackHeader> build_request_headers(const Http2Request& request) {
  std::vector<HpackHeader> headers;
  headers.push_back({":method", request.method});
  headers.push_back({":scheme", request.scheme});
  headers.push_back({":path", request.path});
  if (!request.authority.empty()) {
    headers.push_back({":authority", request.authority});
  }
  for (const HpackHeader& h : request.headers) {
    if (!h.name.empty() && h.name[0] != ':' && !is_hop_by_hop(h.name)) {
      headers.push_back(h);
    }
  }
  return headers;
}

// A ByteChannel wrapper that replays buffered bytes before the underlying
// transport. Used after an HTTP/1.1 101 response whose single read may have
// already delivered the first HTTP/2 frames.
class PrefixedChannel final : public ByteChannel {
 public:
  PrefixedChannel(std::unique_ptr<ByteChannel> inner, std::string prefix)
      : inner_(std::move(inner)), prefix_(std::move(prefix)) {}

  Result<std::size_t> send(const void* data, std::size_t size) override {
    return inner_->send(data, size);
  }
  IoResult try_send(const void* data, std::size_t size) override {
    return inner_->try_send(data, size);
  }
  IoResult receive(void* data, std::size_t capacity, int timeout_ms) override {
    if (prefix_.empty()) return inner_->receive(data, capacity, timeout_ms);
    const std::size_t take = std::min(prefix_.size(), capacity);
    std::memcpy(data, prefix_.data(), take);
    prefix_.erase(0U, take);
    return {IoStatus::kOk, take};
  }
  void close() override { inner_->close(); }
  bool closed() const override { return inner_->closed(); }
  std::string peer_text() const override { return inner_->peer_text(); }
  IoDescriptor io_descriptor() const noexcept override {
    return prefix_.empty() ? inner_->io_descriptor() : IoDescriptor{};
  }

 private:
  std::unique_ptr<ByteChannel> inner_;
  std::string prefix_;
};

}  // namespace

Result<std::string> http2_encode_frame(std::uint8_t type, std::uint8_t flags,
                                       std::uint32_t stream_id,
                                       std::string_view payload,
                                       std::uint32_t max_frame_size) {
  if (payload.size() > max_frame_size || (stream_id & 0x80000000U) != 0U) {
    return Error(ErrorCode::kInvalidArgument, "HTTP/2: invalid frame fields");
  }
  std::string out;
  out.reserve(9U + payload.size());
  const auto length = static_cast<std::uint32_t>(payload.size());
  out.push_back(static_cast<char>((length >> 16) & 0xFFU));
  out.push_back(static_cast<char>((length >> 8) & 0xFFU));
  out.push_back(static_cast<char>(length & 0xFFU));
  out.push_back(static_cast<char>(type));
  out.push_back(static_cast<char>(flags));
  write_u32(out, stream_id & 0x7FFFFFFFU);
  out.append(payload);
  return out;
}

Result<Http2Frame> http2_read_frame(ByteChannel& channel, int timeout_ms,
                                    std::uint32_t max_frame_size) {
  auto head = read_exact(channel, 9U, timeout_ms);
  if (!head) return head.error();
  const auto* b = reinterpret_cast<const unsigned char*>(head.value().data());
  Http2Frame frame;
  frame.length = (static_cast<std::uint32_t>(b[0]) << 16) |
                 (static_cast<std::uint32_t>(b[1]) << 8) |
                 static_cast<std::uint32_t>(b[2]);
  frame.type = b[3];
  frame.flags = b[4];
  frame.stream_id = read_u32(head.value().data() + 5U) & 0x7FFFFFFFU;
  if (b[5] & 0x80U) {
    return Error(ErrorCode::kInvalidArgument,
                 "HTTP/2: reserved stream-id bit set");
  }
  if (frame.length > max_frame_size) {
    return Error(ErrorCode::kInvalidArgument,
                 "HTTP/2: frame exceeds max_frame_size");
  }
  if (frame.length > 0U) {
    auto body = read_exact(channel, frame.length, timeout_ms);
    if (!body) return body.error();
    frame.payload = std::move(body.value());
  }
  return frame;
}

std::string http2_encode_settings(
    const std::vector<std::pair<std::uint16_t, std::uint32_t>>& settings) {
  std::string out;
  out.reserve(settings.size() * 6U);
  for (const auto& s : settings) {
    write_u16(out, s.first);
    write_u32(out, s.second);
  }
  return out;
}

Result<std::vector<std::pair<std::uint16_t, std::uint32_t>>>
http2_decode_settings(std::string_view payload) {
  if (payload.size() % 6U != 0U) {
    return Error(ErrorCode::kInvalidArgument,
                 "HTTP/2: SETTINGS payload not a multiple of 6");
  }
  std::vector<std::pair<std::uint16_t, std::uint32_t>> out;
  out.reserve(payload.size() / 6U);
  for (std::size_t i = 0; i < payload.size(); i += 6U) {
    out.emplace_back(read_u16(payload.data() + i),
                     read_u32(payload.data() + i + 2U));
  }
  return out;
}

std::string http2_encode_priority(const Http2Priority& priority) {
  const std::uint32_t word =
      (priority.exclusive ? 0x80000000U : 0U) |
      (priority.stream_dependency & 0x7FFFFFFFU);
  std::string out;
  out.reserve(kHttp2PriorityFieldSize);
  write_u32(out, word);
  const std::uint32_t encoded = priority.weight == 0U
                                    ? 0U
                                    : std::min<std::uint32_t>(
                                          priority.weight - 1U, 255U);
  out.push_back(static_cast<char>(encoded & 0xFFU));
  return out;
}

Result<Http2Priority> http2_decode_priority(std::string_view payload) {
  if (payload.size() < kHttp2PriorityFieldSize) {
    return Error(ErrorCode::kInvalidArgument, "HTTP/2: PRIORITY truncated");
  }
  const std::uint32_t word = read_u32(payload.data());
  Http2Priority priority;
  priority.exclusive = (word & 0x80000000U) != 0U;
  priority.stream_dependency = word & 0x7FFFFFFFU;
  priority.weight =
      static_cast<unsigned char>(payload[4U]) + 1U;  // wire 0..255 => 1..256
  return priority;
}

// --------------------------- Priority tree -------------------------------

struct Http2PriorityTree::Impl {
  struct Node {
    std::uint32_t parent = 0U;
    std::uint32_t weight = 16U;
    bool exclusive = false;
  };
  std::map<std::uint32_t, Node> nodes;

  bool is_descendant(std::uint32_t ancestor, std::uint32_t candidate) const {
    std::uint32_t cur = candidate;
    while (cur != 0U) {
      if (cur == ancestor) return true;
      const auto it = nodes.find(cur);
      if (it == nodes.end()) break;
      cur = it->second.parent;
    }
    return false;
  }

  void remove_node(std::uint32_t id) {
    const auto it = nodes.find(id);
    if (it == nodes.end()) return;
    const Node old = it->second;
    std::vector<std::uint32_t> children;
    std::uint64_t total = 0U;
    for (const auto& entry : nodes) {
      if (entry.second.parent == id) {
        children.push_back(entry.first);
        total += entry.second.weight;
      }
    }
    nodes.erase(it);
    if (children.empty()) return;
    for (std::uint32_t child : children) {
      Node& node = nodes[child];
      std::uint32_t weight = old.weight;
      if (total != 0U) {
        const double scaled =
            static_cast<double>(node.weight) * old.weight / static_cast<double>(total);
        weight = static_cast<std::uint32_t>(
            std::llround(std::max(1.0, std::min(256.0, scaled))));
      }
      node.parent = old.parent;
      node.weight = weight;
    }
  }
};

Http2PriorityTree::Http2PriorityTree() : impl_(std::make_unique<Impl>()) {}
Http2PriorityTree::~Http2PriorityTree() = default;
Http2PriorityTree::Http2PriorityTree(Http2PriorityTree&&) noexcept = default;
Http2PriorityTree& Http2PriorityTree::operator=(Http2PriorityTree&&) noexcept =
    default;

Result<void> Http2PriorityTree::set(std::uint32_t stream_id,
                                    const Http2Priority& priority) {
  if (stream_id == 0U || priority.weight < 1U || priority.weight > 256U) {
    return Error(ErrorCode::kInvalidArgument,
                 "HTTP/2 priority: invalid stream id or weight");
  }
  if (priority.stream_dependency == stream_id) {
    return Error(ErrorCode::kInvalidArgument,
                 "HTTP/2 priority: stream cannot depend on itself");
  }
  if (impl_->is_descendant(stream_id, priority.stream_dependency)) {
    return Error(ErrorCode::kInvalidArgument,
                 "HTTP/2 priority: dependency cycle");
  }
  if (impl_->nodes.count(stream_id) != 0U) {
    impl_->remove_node(stream_id);
  }
  std::uint32_t dep = priority.stream_dependency;
  if (dep != 0U && impl_->nodes.count(dep) == 0U) {
    impl_->nodes[dep] = {0U, 16U, false};
  }
  if (priority.exclusive) {
    for (auto& entry : impl_->nodes) {
      if (entry.second.parent == dep) entry.second.parent = stream_id;
    }
  }
  impl_->nodes[stream_id] = {dep, priority.weight, priority.exclusive};
  return {};
}

Result<void> Http2PriorityTree::remove(std::uint32_t stream_id) {
  if (impl_->nodes.count(stream_id) == 0U) {
    return Error(ErrorCode::kNotFound, "HTTP/2 priority: unknown stream");
  }
  impl_->remove_node(stream_id);
  return {};
}

bool Http2PriorityTree::contains(std::uint32_t stream_id) const noexcept {
  return impl_->nodes.count(stream_id) != 0U;
}

std::size_t Http2PriorityTree::size() const noexcept {
  return impl_->nodes.size();
}

double Http2PriorityTree::effective_weight(std::uint32_t stream_id) const {
  std::uint64_t sum = 0U;
  std::size_t depth = 0U;
  std::uint32_t cur = stream_id;
  while (cur != 0U) {
    const auto it = impl_->nodes.find(cur);
    if (it == impl_->nodes.end()) break;
    sum += it->second.weight;
    ++depth;
    cur = it->second.parent;
  }
  return depth == 0U ? 0.0
                     : static_cast<double>(sum) / static_cast<double>(depth);
}

std::vector<std::uint32_t> Http2PriorityTree::ordered_streams() const {
  std::vector<std::uint32_t> ids;
  ids.reserve(impl_->nodes.size());
  for (const auto& entry : impl_->nodes) ids.push_back(entry.first);
  std::stable_sort(ids.begin(), ids.end(),
                   [this](std::uint32_t left, std::uint32_t right) {
                     const double lw = effective_weight(left);
                     const double rw = effective_weight(right);
                     if (lw != rw) return lw > rw;
                     return left < right;
                   });
  return ids;
}

// --------------------------- Client session ------------------------------

struct Http2Session::Impl {
  struct StreamState {
    std::uint32_t id = 0U;
    std::string pending_body;
    std::size_t body_offset = 0U;
    std::uint32_t send_window = 0U;
    std::uint32_t recv_credit = 0U;
    std::string header_block;
    bool in_headers = false;
    bool got_status = false;
    bool got_trailers = false;
    bool end_stream = false;
    bool failed = false;
    Http2Response response;
  };

  struct PushState {
    Http2PushedResponse pushed;
    std::string header_block;
    bool in_headers = false;
    bool got_push_headers = false;
    bool got_response_headers = false;
    bool got_trailers = false;
    bool end_stream = false;
    std::uint32_t recv_credit = 0U;
  };

  std::unique_ptr<ByteChannel> transport;
  Http2Options options;
  HpackEncoder encoder;
  HpackDecoder decoder;
  PeerSettings peer;
  Http2PriorityTree priorities;
  std::uint32_t next_stream_id = 1U;
  std::uint32_t highest_pushed_stream = 0U;
  std::int64_t deadline = INT64_MAX;
  std::uint32_t conn_send_window = kHttp2InitialWindowSize;
  std::uint32_t conn_recv_credit = 0U;
  std::map<std::uint32_t, StreamState> streams;
  std::map<std::uint32_t, PushState> pushes;
  std::vector<Http2PushedResponse> pushed_ready;

  Impl(std::unique_ptr<ByteChannel> t, Http2Options o)
      : transport(std::move(t)),
        options(o),
        encoder(o.header_table_size),
        decoder(o.header_table_size) {}

  int remaining_ms() const {
    if (deadline == INT64_MAX) return -1;
    return static_cast<int>(std::max<std::int64_t>(0, deadline - steady_ms()));
  }

  Result<void> send_frame(std::uint8_t type, std::uint8_t flags,
                          std::uint32_t stream_id, std::string_view payload) {
    auto frame = http2_encode_frame(type, flags, stream_id, payload,
                                    peer.max_frame_size);
    if (!frame) return frame.error();
    const auto sent = transport->send(frame.value().data(), frame.value().size());
    if (!sent) return sent.error();
    return {};
  }

  Result<void> send_header_block(std::uint32_t stream_id,
                                 const std::string& block, bool end_stream,
                                 const Http2Priority* priority = nullptr) {
    std::size_t offset = 0U;
    std::size_t frames = 0U;
    const std::size_t limit = peer.max_frame_size;
    do {
      const std::size_t chunk = std::min(limit, block.size() - offset);
      const bool last = offset + chunk == block.size();
      const std::uint8_t type = frames == 0U
          ? static_cast<std::uint8_t>(Http2FrameType::kHeaders)
          : static_cast<std::uint8_t>(Http2FrameType::kContinuation);
      std::uint8_t flags = last ? kHttp2FlagEndHeaders : 0U;
      if (frames == 0U && priority != nullptr) flags |= kHttp2FlagPriority;
      std::string payload;
      if (frames == 0U && priority != nullptr) {
        payload = http2_encode_priority(*priority);
      }
      payload.append(block, offset, chunk);
      if (frames == 0U && end_stream && last) flags |= kHttp2FlagEndStream;
      auto sent = send_frame(type, flags, stream_id, payload);
      if (!sent) return sent.error();
      offset += chunk;
      ++frames;
    } while (offset < block.size());
    if (end_stream && frames > 1U) {
      return send_frame(static_cast<std::uint8_t>(Http2FrameType::kData),
                        kHttp2FlagEndStream, stream_id, {});
    }
    return {};
  }

  // Sends as much of a stream's pending body as the flow-control windows allow.
  Result<void> flush_stream_body(StreamState& state) {
    while (state.body_offset < state.pending_body.size()) {
      if (conn_send_window == 0U || state.send_window == 0U) return {};
      const std::size_t limit =
          std::min<std::size_t>(peer.max_frame_size, 0x7FFFFFFFU);
      const std::size_t chunk = std::min<std::size_t>(
          limit, std::min<std::size_t>(
                     conn_send_window,
                     std::min<std::size_t>(state.send_window,
                                           state.pending_body.size() -
                                               state.body_offset)));
      const bool last = state.body_offset + chunk == state.pending_body.size();
      const std::uint8_t flags = last ? kHttp2FlagEndStream : 0U;
      auto sent = send_frame(static_cast<std::uint8_t>(Http2FrameType::kData),
                             flags, state.id,
                             std::string_view(state.pending_body)
                                 .substr(state.body_offset, chunk));
      if (!sent) return sent.error();
      conn_send_window -= static_cast<std::uint32_t>(chunk);
      state.send_window -= static_cast<std::uint32_t>(chunk);
      state.body_offset += chunk;
    }
    return {};
  }

  Result<void> flush_pending_bodies() {
    const std::vector<std::uint32_t> order = priorities.ordered_streams();
    std::vector<std::uint32_t> ids = order;
    for (const auto& entry : streams) {
      if (std::find(ids.begin(), ids.end(), entry.first) == ids.end()) {
        ids.push_back(entry.first);
      }
    }
    for (std::uint32_t id : ids) {
      const auto it = streams.find(id);
      if (it == streams.end()) continue;
      auto flushed = flush_stream_body(it->second);
      if (!flushed) return flushed.error();
    }
    return {};
  }

  Result<void> credit_window(std::uint32_t amount, std::uint32_t stream_id) {
    if (amount == 0U) return {};
    std::string inc;
    write_u32(inc, amount);
    auto conn = send_frame(static_cast<std::uint8_t>(Http2FrameType::kWindowUpdate),
                           0U, 0U, inc);
    if (!conn) return conn.error();
    if (stream_id != 0U) {
      auto stream = send_frame(
          static_cast<std::uint8_t>(Http2FrameType::kWindowUpdate), 0U,
          stream_id, inc);
      if (!stream) return stream.error();
    }
    return {};
  }

  // After END_STREAM the peer may already have closed the connection. A failed
  // best-effort credit must not discard a fully received response.
  void credit_window_best_effort(std::uint32_t amount,
                                 std::uint32_t stream_id) {
    if (amount == 0U) return;
    std::string inc;
    write_u32(inc, amount);
    (void)send_frame(
        static_cast<std::uint8_t>(Http2FrameType::kWindowUpdate), 0U, 0U, inc);
    if (stream_id != 0U) {
      (void)send_frame(
          static_cast<std::uint8_t>(Http2FrameType::kWindowUpdate), 0U,
          stream_id, inc);
    }
  }

  Result<void> finish_stream_headers(StreamState& state, std::uint8_t flags) {
    const bool is_trailer = state.got_status;
    if (is_trailer && state.got_trailers) {
      return Error(ErrorCode::kFormat, "HTTP/2: duplicate trailer HEADERS");
    }
    if (is_trailer && (flags & kHttp2FlagEndStream) == 0U) {
      return Error(ErrorCode::kFormat,
                   "HTTP/2: trailing HEADERS must carry END_STREAM");
    }
    if (is_trailer) {
      auto decoded = decode_response_block(
          decoder, state.header_block, nullptr, &state.response.trailers);
      if (!decoded) return decoded.error();
      state.got_trailers = true;
    } else {
      auto decoded = decode_response_block(
          decoder, state.header_block, &state.response.headers, nullptr);
      if (!decoded) return decoded.error();
      state.response.status = decoded.value();
      state.got_status = true;
    }
    state.header_block.clear();
    if ((flags & kHttp2FlagEndStream) != 0U) state.end_stream = true;
    return {};
  }

  Result<void> finish_push_headers(PushState& state, std::uint8_t flags) {
    if (!state.got_push_headers) {
      // PUSH_PROMISE carries the synthetic request headers (:method, :path...).
      auto decoded = decoder.decode(state.header_block);
      if (!decoded) return decoded.error();
      for (auto& h : decoded.value()) {
        if (h.name == ":status") {
          return Error(ErrorCode::kFormat,
                       "HTTP/2: :status in PUSH_PROMISE");
        }
        state.pushed.headers.push_back(std::move(h));
      }
      state.got_push_headers = true;
    } else if (!state.got_response_headers) {
      // The first HEADERS on the promised stream is the pushed response head.
      auto status = decode_response_block(
          decoder, state.header_block, &state.pushed.headers, nullptr);
      if (!status) return status.error();
      state.got_response_headers = true;
    } else {
      if (state.got_trailers) {
        return Error(ErrorCode::kFormat,
                     "HTTP/2: duplicate pushed trailers");
      }
      auto status = decode_response_block(
          decoder, state.header_block, nullptr, &state.pushed.trailers);
      if (!status) return status.error();
      state.got_trailers = true;
    }
    state.header_block.clear();
    if ((flags & kHttp2FlagEndStream) != 0U) state.end_stream = true;
    return {};
  }

  // Handles SETTINGS, PING, GOAWAY and connection/stream WINDOW_UPDATE.
  // Returns true if the frame was a control frame consumed here.
  Result<bool> handle_control(const Http2Frame& frame,
                              std::uint32_t* conn_window) {
    switch (frame.type) {
      case static_cast<std::uint8_t>(Http2FrameType::kSettings): {
        if ((frame.flags & kHttp2FlagAck) != 0U) {
          if (!frame.payload.empty()) {
            return Error(ErrorCode::kInvalidArgument,
                         "HTTP/2: SETTINGS ACK with payload");
          }
          return true;
        }
        auto applied = apply_peer_settings(frame.payload, encoder, peer);
        if (!applied) return applied.error();
        auto ack = send_frame(static_cast<std::uint8_t>(Http2FrameType::kSettings),
                              kHttp2FlagAck, 0U, {});
        if (!ack) return ack.error();
        return true;
      }
      case static_cast<std::uint8_t>(Http2FrameType::kPing): {
        if ((frame.flags & kHttp2FlagAck) != 0U) return true;
        if (frame.payload.size() != 8U) {
          return Error(ErrorCode::kInvalidArgument,
                       "HTTP/2: PING payload must be 8 bytes");
        }
        auto pong = send_frame(static_cast<std::uint8_t>(Http2FrameType::kPing),
                               kHttp2FlagAck, 0U, frame.payload);
        if (!pong) return pong.error();
        return true;
      }
      case static_cast<std::uint8_t>(Http2FrameType::kWindowUpdate): {
        if (frame.payload.size() != 4U) {
          return Error(ErrorCode::kInvalidArgument,
                       "HTTP/2: WINDOW_UPDATE must be 4 bytes");
        }
        const std::uint32_t increment =
            read_u32(frame.payload.data()) & 0x7FFFFFFFU;
        if (increment == 0U) {
          return Error(ErrorCode::kInvalidArgument,
                       "HTTP/2: WINDOW_UPDATE increment is zero");
        }
        if (frame.stream_id == 0U) {
          if (*conn_window > 0x7FFFFFFFU - increment) {
            return Error(ErrorCode::kInvalidArgument,
                         "HTTP/2: connection flow-control window overflow");
          }
          *conn_window += increment;
        } else {
          const auto it = streams.find(frame.stream_id);
          if (it != streams.end()) {
            if (it->second.send_window > 0x7FFFFFFFU - increment) {
              return Error(ErrorCode::kInvalidArgument,
                           "HTTP/2: stream flow-control window overflow");
            }
            it->second.send_window += increment;
          }
        }
        return true;
      }
      case static_cast<std::uint8_t>(Http2FrameType::kGoAway): {
        if (frame.payload.size() < 8U) {
          return Error(ErrorCode::kInvalidArgument,
                       "HTTP/2: GOAWAY payload too short");
        }
        return Error(ErrorCode::kIo, "HTTP/2: peer sent GOAWAY");
      }
      case static_cast<std::uint8_t>(Http2FrameType::kPriority): {
        if (frame.stream_id == 0U || frame.payload.size() != kHttp2PriorityFieldSize) {
          return Error(ErrorCode::kFormat, "HTTP/2: invalid PRIORITY frame");
        }
        auto parsed = http2_decode_priority(frame.payload);
        if (!parsed) return parsed.error();
        auto set = priorities.set(frame.stream_id, parsed.value());
        if (!set) return set.error();
        return true;
      }
      default:
        return false;
    }
  }

  Result<void> handle_push_promise(const Http2Frame& frame) {
    if (peer.enable_push == 0U) {
      return Error(ErrorCode::kFormat, "HTTP/2: PUSH_PROMISE when push disabled");
    }
    if (frame.stream_id == 0U || (frame.stream_id & 1U) == 0U) {
      return Error(ErrorCode::kFormat,
                   "HTTP/2: PUSH_PROMISE on non-client stream");
    }
    if (streams.count(frame.stream_id) == 0U) {
      return Error(ErrorCode::kFormat,
                   "HTTP/2: PUSH_PROMISE on unknown associated stream");
    }
    auto frag = strip_framing(frame.type, frame.flags, frame.payload);
    if (!frag) return frag.error();
    if (frag.value().size() < 4U) {
      return Error(ErrorCode::kFormat, "HTTP/2: PUSH_PROMISE missing stream id");
    }
    const std::uint32_t promised =
        read_u32(frag.value().data()) & 0x7FFFFFFFU;
    if (promised == 0U || (promised & 1U) != 0U ||
        promised <= highest_pushed_stream) {
      return Error(ErrorCode::kFormat, "HTTP/2: invalid promised stream id");
    }
    highest_pushed_stream = promised;
    PushState state;
    state.pushed.stream_id = promised;
    state.pushed.associated_stream_id = frame.stream_id;
    state.header_block.assign(frag.value().substr(4U));
    state.in_headers = (frame.flags & kHttp2FlagEndHeaders) == 0U;
    auto priority = Http2Priority{false, frame.stream_id, 16U};
    auto set = priorities.set(promised, priority);
    if (!set) return set.error();
    if (!state.in_headers) {
      auto done = finish_push_headers(state, frame.flags);
      if (!done) return done.error();
      if (state.end_stream) {
        pushed_ready.push_back(std::move(state.pushed));
      } else {
        pushes[promised] = std::move(state);
      }
    } else {
      pushes[promised] = std::move(state);
    }
    return {};
  }

  // Processes exactly one frame from the transport.
  Result<void> poll_one(int timeout_ms) {
    auto frame = http2_read_frame(*transport, timeout_ms, options.max_frame_size);
    if (!frame) return frame.error();
    const Http2Frame& f = frame.value();
    const auto kData =
        static_cast<std::uint8_t>(Http2FrameType::kData);
    const auto kHeaders =
        static_cast<std::uint8_t>(Http2FrameType::kHeaders);
    const auto kContinuation =
        static_cast<std::uint8_t>(Http2FrameType::kContinuation);
    const auto kPushPromise =
        static_cast<std::uint8_t>(Http2FrameType::kPushPromise);
    const auto kRstStream =
        static_cast<std::uint8_t>(Http2FrameType::kRstStream);

    if (f.type == kPushPromise) return handle_push_promise(f);

    if (f.type == kContinuation) {
      for (auto& entry : pushes) {
        if (entry.second.in_headers) {
          entry.second.header_block.append(f.payload);
          entry.second.in_headers = (f.flags & kHttp2FlagEndHeaders) == 0U;
          if (entry.second.in_headers) return {};
          const std::uint32_t id = entry.first;
          const std::uint8_t flags = f.flags;
          PushState state = std::move(entry.second);
          pushes.erase(id);
          auto done = finish_push_headers(state, flags);
          if (!done) return done.error();
          if (state.end_stream) {
            pushed_ready.push_back(std::move(state.pushed));
          } else {
            pushes[id] = std::move(state);
          }
          return {};
        }
      }
    }

    if (f.stream_id == 0U ||
        (f.type != kHeaders && f.type != kData && f.type != kContinuation &&
         f.type != kRstStream)) {
      auto handled = handle_control(f, &conn_send_window);
      if (!handled) return handled.error();
      if (!handled.value()) {
        return Error(ErrorCode::kFormat, "HTTP/2: unexpected control frame");
      }
      auto flushed = flush_pending_bodies();
      if (!flushed) return flushed.error();
      return {};
    }

    // Locate the target stream (client-initiated or server-pushed).
    StreamState* stream = nullptr;
    PushState* push = nullptr;
    const auto sit = streams.find(f.stream_id);
    if (sit != streams.end()) stream = &sit->second;
    const auto pit = pushes.find(f.stream_id);
    if (pit != pushes.end()) push = &pit->second;

    if (f.type == kRstStream) {
      if (stream != nullptr) {
        stream->end_stream = true;
        stream->failed = true;
      }
      pushes.erase(f.stream_id);
      return {};
    }

    if (f.type == kContinuation) {
      if (stream != nullptr && stream->in_headers) {
        stream->header_block.append(f.payload);
        stream->in_headers = (f.flags & kHttp2FlagEndHeaders) == 0U;
        if (!stream->in_headers) {
          return finish_stream_headers(*stream, f.flags);
        }
        return {};
      }
      return Error(ErrorCode::kFormat,
                   "HTTP/2: CONTINUATION without matching header block");
    }

    if (stream != nullptr && f.type == kHeaders) {
      if (stream->in_headers) {
        return Error(ErrorCode::kFormat,
                     "HTTP/2: HEADERS while awaiting CONTINUATION");
      }
      auto frag = strip_framing(f.type, f.flags, f.payload);
      if (!frag) return frag.error();
      stream->header_block.assign(frag.value());
      stream->in_headers = (f.flags & kHttp2FlagEndHeaders) == 0U;
      if (!stream->in_headers) return finish_stream_headers(*stream, f.flags);
      return {};
    }

    if (stream != nullptr && f.type == kData) {
      if (stream->in_headers || !stream->got_status) {
        return Error(ErrorCode::kFormat,
                     "HTTP/2: DATA before response HEADERS");
      }
      auto frag = strip_framing(f.type, f.flags, f.payload);
      if (!frag) return frag.error();
      if (frag.value().size() >
          options.max_body_bytes - stream->response.body.size()) {
        return Error(ErrorCode::kInvalidArgument,
                     "HTTP/2: response body exceeds max_body_bytes");
      }
      stream->response.body.append(frag.value());
      conn_recv_credit += static_cast<std::uint32_t>(frag.value().size());
      stream->recv_credit += static_cast<std::uint32_t>(frag.value().size());
      const bool stream_ending = (f.flags & kHttp2FlagEndStream) != 0U;
      if (stream_ending) stream->end_stream = true;
      if (stream_ending) {
        credit_window_best_effort(
            static_cast<std::uint32_t>(conn_recv_credit), 0U);
        conn_recv_credit = 0U;
        stream->recv_credit = 0U;
        return {};
      }
      if (conn_recv_credit >= 16384U) {
        const std::uint32_t conn_inc =
            static_cast<std::uint32_t>(conn_recv_credit);
        const std::uint32_t stream_inc =
            static_cast<std::uint32_t>(stream->recv_credit);
        conn_recv_credit = 0U;
        stream->recv_credit = 0U;
        return credit_window(conn_inc, stream_inc > 0U ? f.stream_id : 0U);
      }
      return {};
    }

    if (push != nullptr && f.type == kHeaders) {
      push->in_headers = (f.flags & kHttp2FlagEndHeaders) == 0U;
      auto frag = strip_framing(f.type, f.flags, f.payload);
      if (!frag) return frag.error();
      push->header_block.assign(frag.value());
      if (!push->in_headers) {
        auto done = finish_push_headers(*push, f.flags);
        if (!done) return done.error();
        if (push->end_stream) {
          pushed_ready.push_back(std::move(push->pushed));
          pushes.erase(f.stream_id);
        }
      }
      return {};
    }

    if (push != nullptr && f.type == kData) {
      auto frag = strip_framing(f.type, f.flags, f.payload);
      if (!frag) return frag.error();
      if (frag.value().size() >
          options.max_body_bytes - push->pushed.body.size()) {
        return Error(ErrorCode::kInvalidArgument,
                     "HTTP/2: pushed body exceeds max_body_bytes");
      }
      push->pushed.body.append(frag.value());
      conn_recv_credit += static_cast<std::uint32_t>(frag.value().size());
      push->recv_credit += static_cast<std::uint32_t>(frag.value().size());
      if ((f.flags & kHttp2FlagEndStream) != 0U) {
        push->end_stream = true;
        credit_window_best_effort(
            static_cast<std::uint32_t>(conn_recv_credit), 0U);
        conn_recv_credit = 0U;
        pushed_ready.push_back(std::move(push->pushed));
        pushes.erase(f.stream_id);
        return {};
      }
      if (push->recv_credit >= 16384U) {
        const std::uint32_t conn_inc =
            static_cast<std::uint32_t>(conn_recv_credit);
        conn_recv_credit = 0U;
        push->recv_credit = 0U;
        return credit_window(conn_inc, f.stream_id);
      }
      return {};
    }

    return Error(ErrorCode::kFormat, "HTTP/2: unexpected frame during session");
  }
};

Http2Session::Http2Session() = default;
Http2Session::~Http2Session() { close(); }
Http2Session::Http2Session(Http2Session&&) noexcept = default;
Http2Session& Http2Session::operator=(Http2Session&&) noexcept = default;

Result<Http2Session> Http2Session::create(
    std::unique_ptr<ByteChannel> transport, Http2Options options) {
  if (!transport) {
    return Error(ErrorCode::kInvalidArgument, "HTTP/2: no transport");
  }
  if (options.max_frame_size < kHttp2DefaultMaxFrameSize ||
      options.max_frame_size > 0x7FFFFFFFU ||
      options.initial_window_size > 0x7FFFFFFFU) {
    return Error(ErrorCode::kInvalidArgument, "HTTP/2: invalid options");
  }
  auto impl = std::make_unique<Impl>(std::move(transport), options);
  impl->deadline = steady_ms() + options.timeout_ms;
  const auto preface = impl->transport->send(
      kHttp2ClientPreface, kHttp2ClientPrefaceSize);
  if (!preface) return preface.error();
  const std::vector<std::pair<std::uint16_t, std::uint32_t>> settings = {
      {kHttp2SettingHeaderTableSize, options.header_table_size},
      {kHttp2SettingInitialWindowSize, options.initial_window_size},
      {kHttp2SettingMaxFrameSize, options.max_frame_size},
      {kHttp2SettingMaxConcurrentStreams, options.max_concurrent_streams},
      {kHttp2SettingEnablePush, options.enable_push ? 1U : 0U},
  };
  auto sent = impl->send_frame(
      static_cast<std::uint8_t>(Http2FrameType::kSettings), 0U, 0U,
      http2_encode_settings(settings));
  if (!sent) return sent.error();

  for (;;) {
    auto frame = http2_read_frame(*impl->transport, impl->remaining_ms(),
                                  options.max_frame_size);
    if (!frame) return frame.error();
    if (frame.value().type ==
            static_cast<std::uint8_t>(Http2FrameType::kSettings) &&
        (frame.value().flags & kHttp2FlagAck) == 0U) {
      auto applied = apply_peer_settings(frame.value().payload, impl->encoder,
                                         impl->peer);
      if (!applied) return applied.error();
      auto ack = impl->send_frame(
          static_cast<std::uint8_t>(Http2FrameType::kSettings),
          kHttp2FlagAck, 0U, {});
      if (!ack) return ack.error();
      break;
    }
    if (frame.value().type !=
            static_cast<std::uint8_t>(Http2FrameType::kSettings) &&
        frame.value().type != static_cast<std::uint8_t>(Http2FrameType::kPing)) {
      return Error(ErrorCode::kFormat,
                   "HTTP/2: unexpected frame before peer SETTINGS");
    }
  }
  Http2Session session;
  session.impl_ = std::move(impl);
  return session;
}

Result<std::uint32_t> Http2Session::submit(const Http2Request& request) {
  if (!impl_ || !impl_->transport || impl_->transport->closed()) {
    return Error(ErrorCode::kIo, "HTTP/2: session is closed");
  }
  if (request.method.empty() || request.path.empty()) {
    return Error(ErrorCode::kInvalidArgument,
                 "HTTP/2: method and path are required");
  }
  auto& s = *impl_;
  const std::uint32_t stream_id = s.next_stream_id;
  s.next_stream_id += 2U;
  const std::string block = s.encoder.encode(build_request_headers(request));
  Impl::StreamState state;
  state.id = stream_id;
  state.pending_body = request.body;
  state.send_window = s.peer.initial_window_size;
  auto head = s.send_header_block(
      stream_id, block, request.body.empty(), nullptr);
  if (!head) return head.error();
  auto iter = s.streams.emplace(stream_id, std::move(state)).first;
  if (!request.body.empty()) {
    auto body = s.flush_stream_body(iter->second);
    if (!body) return body.error();
  }
  return stream_id;
}

Result<std::size_t> Http2Session::poll(int timeout_ms) {
  if (!impl_ || !impl_->transport || impl_->transport->closed()) {
    return Error(ErrorCode::kIo, "HTTP/2: session is closed");
  }
  auto polled = impl_->poll_one(timeout_ms);
  if (!polled) return polled.error();
  return 1U;
}

Result<Http2Response> Http2Session::response(std::uint32_t stream_id) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/2: no session");
  const auto it = impl_->streams.find(stream_id);
  if (it == impl_->streams.end()) {
    return Error(ErrorCode::kNotFound, "HTTP/2: unknown stream");
  }
  if (it->second.failed) {
    return Error(ErrorCode::kIo, "HTTP/2: stream was reset");
  }
  if (!it->second.end_stream) {
    return Error(ErrorCode::kInvalidState, "HTTP/2: response not complete");
  }
  return it->second.response;
}

std::vector<Http2PushedResponse> Http2Session::take_pushed() {
  std::vector<Http2PushedResponse> out;
  if (impl_) out.swap(impl_->pushed_ready);
  return out;
}

Result<void> Http2Session::send_priority(std::uint32_t stream_id,
                                         const Http2Priority& priority) {
  if (!impl_ || !impl_->transport || impl_->transport->closed()) {
    return Error(ErrorCode::kIo, "HTTP/2: session is closed");
  }
  if (stream_id == 0U || priority.weight < 1U || priority.weight > 256U) {
    return Error(ErrorCode::kInvalidArgument, "HTTP/2: invalid PRIORITY");
  }
  auto set = impl_->priorities.set(stream_id, priority);
  if (!set) return set.error();
  return impl_->send_frame(
      static_cast<std::uint8_t>(Http2FrameType::kPriority), 0U, stream_id,
      http2_encode_priority(priority));
}

Result<void> Http2Session::set_enable_push(bool enabled) {
  if (!impl_ || !impl_->transport || impl_->transport->closed()) {
    return Error(ErrorCode::kIo, "HTTP/2: session is closed");
  }
  impl_->options.enable_push = enabled;
  return impl_->send_frame(
      static_cast<std::uint8_t>(Http2FrameType::kSettings), 0U, 0U,
      http2_encode_settings({{kHttp2SettingEnablePush, enabled ? 1U : 0U}}));
}

Result<Http2Response> Http2Session::request(const Http2Request& request) {
  auto submitted = submit(request);
  if (!submitted) return submitted.error();
  const std::uint32_t stream_id = submitted.value();
  auto& s = *impl_;
  s.deadline = steady_ms() + s.options.timeout_ms;
  for (;;) {
    const auto it = s.streams.find(stream_id);
    if (it != s.streams.end() && it->second.end_stream) {
      if (it->second.failed) {
        return Error(ErrorCode::kIo, "HTTP/2: stream was reset");
      }
      return it->second.response;
    }
    auto polled = s.poll_one(s.remaining_ms());
    if (!polled) return polled.error();
  }
}

void Http2Session::close() {
  if (impl_ && impl_->transport) {
    impl_->transport->close();
  }
}

const Http2Options& Http2Session::options() const noexcept {
  static const Http2Options kDefault{};
  return impl_ ? impl_->options : kDefault;
}
std::uint32_t Http2Session::peer_max_frame_size() const noexcept {
  return impl_ ? impl_->peer.max_frame_size : kHttp2DefaultMaxFrameSize;
}
std::uint32_t Http2Session::peer_initial_window_size() const noexcept {
  return impl_ ? impl_->peer.initial_window_size : kHttp2InitialWindowSize;
}

// --------------------------- h2c upgrade ---------------------------------

Result<std::string> http2_upgrade_headers(
    const std::vector<std::pair<std::uint16_t, std::uint32_t>>& settings) {
  const std::string payload = base64url_encode(http2_encode_settings(settings));
  return "Connection: Upgrade, HTTP2-Settings\r\n"
         "Upgrade: h2c\r\n"
         "HTTP2-Settings: " + payload + "\r\n";
}

Result<Http2Session> http2_upgrade(std::unique_ptr<ByteChannel> transport,
                                   const Http2Request& request,
                                   std::string* response_head,
                                   Http2Options options) {
  if (!transport) {
    return Error(ErrorCode::kInvalidArgument, "HTTP/2 upgrade: no transport");
  }
  if (!request.body.empty()) {
    return Error(ErrorCode::kInvalidArgument,
                 "HTTP/2 upgrade: request body is not supported");
  }
  const std::vector<std::pair<std::uint16_t, std::uint32_t>> settings = {
      {kHttp2SettingHeaderTableSize, options.header_table_size},
      {kHttp2SettingInitialWindowSize, options.initial_window_size},
      {kHttp2SettingMaxFrameSize, options.max_frame_size},
      {kHttp2SettingMaxConcurrentStreams, options.max_concurrent_streams},
      {kHttp2SettingEnablePush, 0U},  // RFC 7540 3.2: h2c upgrade disallows push
  };
  auto upgrade = http2_upgrade_headers(settings);
  if (!upgrade) return upgrade.error();

  std::string req = request.method + " " + request.path + " HTTP/1.1\r\n";
  req += "Host: " + (request.authority.empty() ? "localhost" : request.authority) +
         "\r\n";
  req += upgrade.value();
  for (const HpackHeader& h : request.headers) {
    if (!h.name.empty() && h.name[0] != ':' && !is_hop_by_hop(h.name)) {
      req += h.name + ": " + h.value + "\r\n";
    }
  }
  req += "\r\n";
  auto sent = transport->send(req.data(), req.size());
  if (!sent) return sent.error();

  const std::int64_t deadline =
      options.timeout_ms < 0 ? INT64_MAX : steady_ms() + options.timeout_ms;
  std::string head;
  char buffer[1024];
  std::size_t split = std::string::npos;
  while (split == std::string::npos) {
    int wait = -1;
    if (deadline != INT64_MAX) {
      wait = static_cast<int>(std::max<std::int64_t>(0, deadline - steady_ms()));
    }
    const IoResult r = transport->receive(buffer, sizeof(buffer), wait);
    if (r.status == IoStatus::kClosed || r.bytes == 0U) {
      return Error(ErrorCode::kIo, "HTTP/2 upgrade: transport closed");
    }
    if (r.status == IoStatus::kTimeout) {
      return Error(ErrorCode::kIo, "HTTP/2 upgrade: response timed out");
    }
    head.append(buffer, r.bytes);
    split = head.find("\r\n\r\n");
    if (split == std::string::npos && head.size() > 65536U) {
      return Error(ErrorCode::kFormat, "HTTP/2 upgrade: response head too large");
    }
  }
  const std::string response_head_str = head.substr(0U, split + 4U);
  if (response_head_str.find(" 101 ") == std::string::npos) {
    return Error(ErrorCode::kFormat, "HTTP/2 upgrade: server did not switch protocols");
  }
  if (response_head != nullptr) *response_head = response_head_str;

  auto wrapped = std::make_unique<PrefixedChannel>(
      std::move(transport), head.substr(split + 4U));
  Http2Options effective = options;
  effective.enable_push = false;  // h2c upgrade cannot receive server push
  auto session = Http2Session::create(std::move(wrapped), effective);
  if (!session) return session.error();
  return session;
}

// --------------------------- Server session ------------------------------

struct Http2ServerSession::Impl {
  struct StreamState {
    std::uint32_t id = 0U;
    std::string header_block;
    bool in_headers = false;
    bool got_head = false;
    bool got_trailers = false;
    bool request_complete = false;
    bool responded = false;
    std::uint32_t send_window = 0U;
    std::uint32_t recv_credit = 0U;
    Http2ServerRequest request;
  };

  std::unique_ptr<ByteChannel> transport;
  Http2ServerOptions options;
  HpackEncoder encoder;
  HpackDecoder decoder;
  PeerSettings peer;
  Http2PriorityTree priorities;
  std::int64_t deadline = INT64_MAX;
  std::uint32_t conn_send_window = kHttp2InitialWindowSize;
  std::uint32_t conn_recv_credit = 0U;
  std::uint32_t highest_client_stream = 0U;
  std::map<std::uint32_t, StreamState> streams;
  std::deque<Http2Frame> buffered;

  Impl(std::unique_ptr<ByteChannel> t, Http2ServerOptions o)
      : transport(std::move(t)),
        options(o),
        encoder(o.header_table_size),
        decoder(o.header_table_size) {}

  int remaining_ms() const {
    if (deadline == INT64_MAX) return -1;
    return static_cast<int>(std::max<std::int64_t>(0, deadline - steady_ms()));
  }

  Result<void> send_frame(std::uint8_t type, std::uint8_t flags,
                          std::uint32_t stream_id, std::string_view payload) {
    auto frame = http2_encode_frame(type, flags, stream_id, payload,
                                    peer.max_frame_size);
    if (!frame) return frame.error();
    const auto sent = transport->send(frame.value().data(), frame.value().size());
    if (!sent) return sent.error();
    return {};
  }

  Result<void> send_header_block(std::uint32_t stream_id,
                                 const std::string& block, bool end_stream) {
    std::size_t offset = 0U;
    std::size_t frames = 0U;
    const std::size_t limit = peer.max_frame_size;
    do {
      const std::size_t chunk = std::min(limit, block.size() - offset);
      const bool last = offset + chunk == block.size();
      const std::uint8_t type = frames == 0U
          ? static_cast<std::uint8_t>(Http2FrameType::kHeaders)
          : static_cast<std::uint8_t>(Http2FrameType::kContinuation);
      std::uint8_t flags = last ? kHttp2FlagEndHeaders : 0U;
      if (frames == 0U && end_stream && last) flags |= kHttp2FlagEndStream;
      auto sent = send_frame(type, flags, stream_id,
                             std::string_view(block).substr(offset, chunk));
      if (!sent) return sent.error();
      offset += chunk;
      ++frames;
    } while (offset < block.size());
    if (end_stream && frames > 1U) {
      return send_frame(static_cast<std::uint8_t>(Http2FrameType::kData),
                        kHttp2FlagEndStream, stream_id, {});
    }
    return {};
  }

  Result<void> credit_window(std::uint32_t amount, std::uint32_t stream_id) {
    if (amount == 0U) return {};
    std::string inc;
    write_u32(inc, amount);
    auto conn = send_frame(static_cast<std::uint8_t>(Http2FrameType::kWindowUpdate),
                           0U, 0U, inc);
    if (!conn) return conn.error();
    if (stream_id != 0U) {
      return send_frame(
          static_cast<std::uint8_t>(Http2FrameType::kWindowUpdate), 0U,
          stream_id, inc);
    }
    return {};
  }

  Result<void> finish_request_headers(StreamState& state, std::uint8_t flags) {
    const bool is_trailer = state.got_head;
    if (is_trailer && state.got_trailers) {
      return Error(ErrorCode::kFormat, "HTTP/2: duplicate request trailers");
    }
    if (is_trailer && (flags & kHttp2FlagEndStream) == 0U) {
      return Error(ErrorCode::kFormat,
                   "HTTP/2: trailing HEADERS must carry END_STREAM");
    }
    auto decoded = decoder.decode(state.header_block);
    if (!decoded) return decoded.error();
    for (auto& h : decoded.value()) {
      if (is_trailer) {
        if (!h.name.empty() && h.name[0] == ':') {
          return Error(ErrorCode::kFormat, "HTTP/2: pseudo-header in trailer");
        }
        state.request.trailers.push_back(std::move(h));
      } else {
        state.request.headers.push_back(std::move(h));
      }
    }
    state.header_block.clear();
    if (!is_trailer) state.got_head = true;
    else state.got_trailers = true;
    if ((flags & kHttp2FlagEndStream) != 0U) {
      state.request_complete = true;
      state.request.stream_id = state.id;
    }
    return {};
  }

  Result<void> handle_frame(const Http2Frame& f) {
    const auto kData =
        static_cast<std::uint8_t>(Http2FrameType::kData);
    const auto kHeaders =
        static_cast<std::uint8_t>(Http2FrameType::kHeaders);
    const auto kContinuation =
        static_cast<std::uint8_t>(Http2FrameType::kContinuation);
    const auto kSettings =
        static_cast<std::uint8_t>(Http2FrameType::kSettings);
    const auto kPing = static_cast<std::uint8_t>(Http2FrameType::kPing);
    const auto kWindowUpdate =
        static_cast<std::uint8_t>(Http2FrameType::kWindowUpdate);
    const auto kRstStream =
        static_cast<std::uint8_t>(Http2FrameType::kRstStream);
    const auto kPriority =
        static_cast<std::uint8_t>(Http2FrameType::kPriority);
    const auto kPushPromise =
        static_cast<std::uint8_t>(Http2FrameType::kPushPromise);
    const auto kGoAway = static_cast<std::uint8_t>(Http2FrameType::kGoAway);

    if (f.type == kSettings) {
      if ((f.flags & kHttp2FlagAck) != 0U) {
        if (!f.payload.empty()) {
          return Error(ErrorCode::kInvalidArgument,
                       "HTTP/2: SETTINGS ACK with payload");
        }
        return {};
      }
      auto applied = apply_peer_settings(f.payload, encoder, peer);
      if (!applied) return applied.error();
      return send_frame(kSettings, kHttp2FlagAck, 0U, {});
    }
    if (f.type == kPing) {
      if ((f.flags & kHttp2FlagAck) == 0U) {
        if (f.payload.size() != 8U) {
          return Error(ErrorCode::kInvalidArgument,
                       "HTTP/2: PING payload must be 8 bytes");
        }
        return send_frame(kPing, kHttp2FlagAck, 0U, f.payload);
      }
      return {};
    }
    if (f.type == kWindowUpdate) {
      if (f.payload.size() != 4U) {
        return Error(ErrorCode::kInvalidArgument,
                     "HTTP/2: WINDOW_UPDATE must be 4 bytes");
      }
      const std::uint32_t increment = read_u32(f.payload.data()) & 0x7FFFFFFFU;
      if (increment == 0U) {
        return Error(ErrorCode::kInvalidArgument,
                     "HTTP/2: WINDOW_UPDATE increment is zero");
      }
      if (f.stream_id == 0U) {
        if (conn_send_window > 0x7FFFFFFFU - increment) {
          return Error(ErrorCode::kInvalidArgument,
                       "HTTP/2: connection window overflow");
        }
        conn_send_window += increment;
      } else {
        const auto it = streams.find(f.stream_id);
        if (it != streams.end()) {
          if (it->second.send_window > 0x7FFFFFFFU - increment) {
            return Error(ErrorCode::kInvalidArgument,
                         "HTTP/2: stream window overflow");
          }
          it->second.send_window += increment;
        }
      }
      return {};
    }
    if (f.type == kPriority) {
      if (f.stream_id == 0U || f.payload.size() != kHttp2PriorityFieldSize) {
        return Error(ErrorCode::kFormat, "HTTP/2: invalid PRIORITY frame");
      }
      auto parsed = http2_decode_priority(f.payload);
      if (!parsed) return parsed.error();
      return priorities.set(f.stream_id, parsed.value());
    }
    if (f.type == kGoAway) {
      if (f.payload.size() < 8U) {
        return Error(ErrorCode::kFormat, "HTTP/2: GOAWAY payload too short");
      }
      return Error(ErrorCode::kIo, "HTTP/2: peer sent GOAWAY");
    }
    if (f.type == kRstStream) {
      streams.erase(f.stream_id);
      return {};
    }
    if (f.type == kPushPromise) {
      return Error(ErrorCode::kFormat,
                   "HTTP/2: client must not send PUSH_PROMISE");
    }

    if (f.stream_id == 0U || (f.stream_id & 1U) == 0U) {
      return Error(ErrorCode::kFormat, "HTTP/2: invalid stream id");
    }
    if (f.stream_id > highest_client_stream) {
      if (f.type != kHeaders) {
        return Error(ErrorCode::kFormat,
                     "HTTP/2: new stream must start with HEADERS");
      }
      highest_client_stream = f.stream_id;
    }
    StreamState& state = streams[f.stream_id];
    state.id = f.stream_id;
    if (state.send_window == 0U && !state.responded) {
      state.send_window = peer.initial_window_size;
    }

    if (f.type == kHeaders) {
      if (state.in_headers) {
        return Error(ErrorCode::kFormat,
                     "HTTP/2: HEADERS while awaiting CONTINUATION");
      }
      auto frag = strip_framing(f.type, f.flags, f.payload);
      if (!frag) return frag.error();
      state.header_block.assign(frag.value());
      state.in_headers = (f.flags & kHttp2FlagEndHeaders) == 0U;
      if (!state.in_headers) return finish_request_headers(state, f.flags);
      return {};
    }
    if (f.type == kContinuation) {
      if (!state.in_headers) {
        return Error(ErrorCode::kFormat,
                     "HTTP/2: CONTINUATION without HEADERS");
      }
      state.header_block.append(f.payload);
      state.in_headers = (f.flags & kHttp2FlagEndHeaders) == 0U;
      if (!state.in_headers) return finish_request_headers(state, f.flags);
      return {};
    }
    if (f.type == kData) {
      if (state.in_headers || !state.got_head) {
        return Error(ErrorCode::kFormat,
                     "HTTP/2: DATA before request HEADERS");
      }
      if (state.got_trailers) {
        return Error(ErrorCode::kFormat, "HTTP/2: DATA after trailers");
      }
      auto frag = strip_framing(f.type, f.flags, f.payload);
      if (!frag) return frag.error();
      if (frag.value().size() >
          options.max_body_bytes - state.request.body.size()) {
        return Error(ErrorCode::kInvalidArgument,
                     "HTTP/2: request body exceeds max_body_bytes");
      }
      state.request.body.append(frag.value());
      conn_recv_credit += static_cast<std::uint32_t>(frag.value().size());
      state.recv_credit += static_cast<std::uint32_t>(frag.value().size());
      if ((f.flags & kHttp2FlagEndStream) != 0U) {
        state.request_complete = true;
        state.request.stream_id = state.id;
      }
      if (conn_recv_credit >= 16384U || state.request_complete) {
        const std::uint32_t conn_inc =
            static_cast<std::uint32_t>(conn_recv_credit);
        const std::uint32_t stream_inc =
            static_cast<std::uint32_t>(state.recv_credit);
        conn_recv_credit = 0U;
        state.recv_credit = 0U;
        return credit_window(conn_inc, stream_inc > 0U ? f.stream_id : 0U);
      }
      return {};
    }
    return Error(ErrorCode::kFormat, "HTTP/2: unexpected frame");
  }

  Result<void> pump_until_window(std::uint32_t stream_id) {
    std::deque<Http2Frame> local;
    auto defer = [&local, this]() {
      while (!local.empty()) {
        buffered.push_back(std::move(local.front()));
        local.pop_front();
      }
    };
    const auto kWindowUpdate =
        static_cast<std::uint8_t>(Http2FrameType::kWindowUpdate);
    const auto kSettings =
        static_cast<std::uint8_t>(Http2FrameType::kSettings);
    const auto kPing = static_cast<std::uint8_t>(Http2FrameType::kPing);
    const auto kPriority =
        static_cast<std::uint8_t>(Http2FrameType::kPriority);
    while (conn_send_window == 0U ||
           (streams.count(stream_id) != 0U &&
            streams[stream_id].send_window == 0U)) {
      Http2Frame f;
      if (!buffered.empty()) {
        f = std::move(buffered.front());
        buffered.pop_front();
      } else {
        auto next = http2_read_frame(*transport, remaining_ms(),
                                     options.max_frame_size);
        if (!next) {
          defer();
          return next.error();
        }
        f = std::move(next.value());
      }
      if (f.type == kWindowUpdate || f.type == kSettings ||
          f.type == kPing || f.type == kPriority) {
        auto handled = handle_frame(f);
        if (!handled) {
          defer();
          return handled.error();
        }
        continue;
      }
      // Request frames are preserved for read_request(); they cannot advance
      // the send window, so keep reading until a WINDOW_UPDATE arrives.
      local.push_back(std::move(f));
    }
    defer();
    return {};
  }
};

Http2ServerSession::Http2ServerSession() = default;
Http2ServerSession::~Http2ServerSession() { close(); }
Http2ServerSession::Http2ServerSession(Http2ServerSession&&) noexcept = default;
Http2ServerSession& Http2ServerSession::operator=(Http2ServerSession&&) noexcept =
    default;

Result<Http2ServerSession> Http2ServerSession::accept(
    std::unique_ptr<ByteChannel> transport, Http2ServerOptions options) {
  if (!transport) {
    return Error(ErrorCode::kInvalidArgument, "HTTP/2 server: no transport");
  }
  if (options.max_frame_size < kHttp2DefaultMaxFrameSize ||
      options.max_frame_size > 0x7FFFFFFFU ||
      options.initial_window_size > 0x7FFFFFFFU) {
    return Error(ErrorCode::kInvalidArgument, "HTTP/2 server: invalid options");
  }
  auto impl = std::make_unique<Impl>(std::move(transport), options);
  impl->deadline = steady_ms() + options.timeout_ms;
  auto preface = read_exact(*impl->transport, kHttp2ClientPrefaceSize,
                            impl->remaining_ms());
  if (!preface) return preface.error();
  if (preface.value().compare(
          0U, kHttp2ClientPrefaceSize, kHttp2ClientPreface,
          kHttp2ClientPrefaceSize) != 0) {
    return Error(ErrorCode::kFormat, "HTTP/2 server: bad client preface");
  }
  const std::vector<std::pair<std::uint16_t, std::uint32_t>> settings = {
      {kHttp2SettingHeaderTableSize, options.header_table_size},
      {kHttp2SettingInitialWindowSize, options.initial_window_size},
      {kHttp2SettingMaxFrameSize, options.max_frame_size},
      {kHttp2SettingMaxConcurrentStreams, options.max_concurrent_streams},
      {kHttp2SettingEnablePush, options.enable_push},
  };
  auto sent = impl->send_frame(
      static_cast<std::uint8_t>(Http2FrameType::kSettings), 0U, 0U,
      http2_encode_settings(settings));
  if (!sent) return sent.error();
  for (;;) {
    auto frame = http2_read_frame(*impl->transport, impl->remaining_ms(),
                                  options.max_frame_size);
    if (!frame) return frame.error();
    const auto kSettings = static_cast<std::uint8_t>(Http2FrameType::kSettings);
    if (frame.value().type == kSettings &&
        (frame.value().flags & kHttp2FlagAck) == 0U) {
      auto applied = apply_peer_settings(frame.value().payload, impl->encoder,
                                         impl->peer);
      if (!applied) return applied.error();
      auto ack = impl->send_frame(kSettings, kHttp2FlagAck, 0U, {});
      if (!ack) return ack.error();
      break;
    }
    if (frame.value().type != kSettings &&
        frame.value().type != static_cast<std::uint8_t>(Http2FrameType::kPing)) {
      return Error(ErrorCode::kFormat,
                   "HTTP/2 server: unexpected frame before client SETTINGS");
    }
    auto handled = impl->handle_frame(frame.value());
    if (!handled) return handled.error();
  }
  Http2ServerSession session;
  session.impl_ = std::move(impl);
  return session;
}

Result<Http2ServerRequest> Http2ServerSession::read_request() {
  if (!impl_ || !impl_->transport || impl_->transport->closed()) {
    return Error(ErrorCode::kIo, "HTTP/2 server: session is closed");
  }
  auto& s = *impl_;
  s.deadline = steady_ms() + s.options.timeout_ms;
  for (;;) {
    for (auto& entry : s.streams) {
      if (entry.second.request_complete && !entry.second.responded) {
        Http2ServerRequest req = std::move(entry.second.request);
        entry.second.request = {};
        return req;
      }
    }
    Http2Frame f;
    if (!s.buffered.empty()) {
      f = std::move(s.buffered.front());
      s.buffered.pop_front();
    } else {
      auto next = http2_read_frame(*s.transport, s.remaining_ms(),
                                   s.options.max_frame_size);
      if (!next) return next.error();
      f = std::move(next.value());
    }
    auto handled = s.handle_frame(f);
    if (!handled) return handled.error();
  }
}

Result<void> Http2ServerSession::send_response(
    std::uint32_t stream_id, int status,
    const std::vector<HpackHeader>& headers, std::string_view body,
    const std::vector<HpackHeader>& trailers) {
  if (!impl_ || !impl_->transport || impl_->transport->closed()) {
    return Error(ErrorCode::kIo, "HTTP/2 server: session is closed");
  }
  if (status < 100 || status > 999) {
    return Error(ErrorCode::kInvalidArgument, "HTTP/2 server: invalid status");
  }
  auto& s = *impl_;
  s.deadline = steady_ms() + s.options.timeout_ms;
  const auto it = s.streams.find(stream_id);
  if (it == s.streams.end()) {
    return Error(ErrorCode::kNotFound, "HTTP/2 server: unknown stream");
  }
  Impl::StreamState& state = it->second;
  if (state.responded) {
    return Error(ErrorCode::kInvalidState, "HTTP/2 server: already responded");
  }

  std::vector<HpackHeader> head;
  head.push_back({":status", std::to_string(status)});
  for (const auto& h : headers) {
    if (!h.name.empty() && h.name[0] != ':') head.push_back(h);
  }
  const std::string block = s.encoder.encode(head);
  auto sent = s.send_header_block(stream_id, block, body.empty() && trailers.empty());
  if (!sent) return sent.error();

  std::size_t offset = 0U;
  while (offset < body.size()) {
    auto pumped = s.pump_until_window(stream_id);
    if (!pumped) return pumped.error();
    const std::size_t limit =
        std::min<std::size_t>(s.peer.max_frame_size, 0x7FFFFFFFU);
    const std::size_t chunk = std::min<std::size_t>(
        limit, std::min<std::size_t>(
                   s.conn_send_window,
                   std::min<std::size_t>(state.send_window,
                                         body.size() - offset)));
    const bool last = offset + chunk == body.size();
    const std::uint8_t flags =
        last && trailers.empty() ? kHttp2FlagEndStream : 0U;
    auto data = s.send_frame(
        static_cast<std::uint8_t>(Http2FrameType::kData), flags, stream_id,
        body.substr(offset, chunk));
    if (!data) return data.error();
    s.conn_send_window -= static_cast<std::uint32_t>(chunk);
    state.send_window -= static_cast<std::uint32_t>(chunk);
    offset += chunk;
  }

  if (!trailers.empty()) {
    std::vector<HpackHeader> tail;
    for (const auto& h : trailers) {
      if (!h.name.empty() && h.name[0] == ':') {
        return Error(ErrorCode::kInvalidArgument,
                     "HTTP/2 server: pseudo-header in trailers");
      }
      tail.push_back(h);
    }
    auto tail_sent = s.send_header_block(
        stream_id, s.encoder.encode(tail), true);
    if (!tail_sent) return tail_sent.error();
  }
  state.responded = true;
  s.streams.erase(stream_id);
  return {};
}

Result<void> Http2ServerSession::drain(int timeout_ms) {
  if (!impl_ || !impl_->transport || impl_->transport->closed()) return {};
  const std::int64_t deadline =
      timeout_ms < 0 ? INT64_MAX : steady_ms() + timeout_ms;
  auto& s = *impl_;
  s.deadline = deadline;
  while (deadline == INT64_MAX || steady_ms() < deadline) {
    auto frame = http2_read_frame(*s.transport, s.remaining_ms(),
                                  s.options.max_frame_size);
    if (!frame) break;  // timeout or closed: nothing more to drain
    auto handled = s.handle_frame(frame.value());
    if (!handled) break;
  }
  return {};
}

void Http2ServerSession::close() {
  if (impl_ && impl_->transport) impl_->transport->close();
}

std::uint32_t Http2ServerSession::peer_max_frame_size() const noexcept {
  return impl_ ? impl_->peer.max_frame_size : kHttp2DefaultMaxFrameSize;
}
std::uint32_t Http2ServerSession::peer_initial_window_size() const noexcept {
  return impl_ ? impl_->peer.initial_window_size : kHttp2InitialWindowSize;
}

}  // namespace apparch::platform
