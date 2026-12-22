#include "platform/http2.hpp"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <limits>
#include <utility>

#include "foundation/core/result.hpp"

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

// Strips PADDED and PRIORITY fields from HEADERS/CONTINUATION and PADDED from
// DATA. Returns the fragment (or DATA payload) with framing fields removed.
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
    if (end - start < 5U) {
      return Error(ErrorCode::kInvalidArgument,
                   "HTTP/2: HEADERS PRIORITY field truncated");
    }
    start += 5U;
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

struct Http2Session::Impl {
  std::unique_ptr<ByteChannel> transport;
  Http2Options options;
  HpackEncoder encoder;
  HpackDecoder decoder;
  std::uint32_t next_stream_id = 1U;
  std::uint32_t peer_max_frame_size = kHttp2DefaultMaxFrameSize;
  std::uint32_t peer_initial_window_size = kHttp2InitialWindowSize;
  std::uint32_t peer_header_table_size = 4096U;
  std::int64_t deadline = INT64_MAX;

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
                                    peer_max_frame_size);
    if (!frame) return frame.error();
    const auto sent = transport->send(frame.value().data(), frame.value().size());
    if (!sent) return sent.error();
    return {};
  }

  Result<void> apply_settings(std::string_view payload) {
    auto parsed = http2_decode_settings(payload);
    if (!parsed) return parsed.error();
    for (const auto& s : parsed.value()) {
      switch (s.first) {
        case kHttp2SettingHeaderTableSize:
          if (s.second > (1U << 20)) {
            return Error(ErrorCode::kInvalidArgument,
                         "HTTP/2: unreasonable peer header table size");
          }
          peer_header_table_size = s.second;
          encoder.set_max_table_size(s.second);
          break;
        case kHttp2SettingMaxFrameSize:
          if (s.second < kHttp2DefaultMaxFrameSize ||
              s.second > 0x7FFFFFFFU) {
            return Error(ErrorCode::kInvalidArgument,
                         "HTTP/2: invalid peer max_frame_size");
          }
          peer_max_frame_size = s.second;
          break;
        case kHttp2SettingInitialWindowSize:
          if (s.second > 0x7FFFFFFFU) {
            return Error(ErrorCode::kInvalidArgument,
                         "HTTP/2: invalid peer initial window size");
          }
          peer_initial_window_size = s.second;
          break;
        case kHttp2SettingEnablePush:
          if (s.second != 0U && s.second != 1U) {
            return Error(ErrorCode::kInvalidArgument,
                         "HTTP/2: invalid ENABLE_PUSH value");
          }
          break;
        default:
          break;
      }
    }
    return {};
  }

  // Processes one frame that is not part of the current response body/headers.
  // Returns true when the frame was consumed.
  Result<bool> handle_control(const Http2Frame& frame,
                              std::uint32_t* conn_window,
                              std::uint32_t* stream_window,
                              std::uint32_t target_stream) {
    switch (frame.type) {
      case static_cast<std::uint8_t>(Http2FrameType::kSettings): {
        if ((frame.flags & kHttp2FlagAck) != 0U) {
          if (!frame.payload.empty()) {
            return Error(ErrorCode::kInvalidArgument,
                         "HTTP/2: SETTINGS ACK with payload");
          }
          return true;
        }
        auto applied = apply_settings(frame.payload);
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
        } else if (frame.stream_id == target_stream && stream_window != nullptr) {
          if (*stream_window > 0x7FFFFFFFU - increment) {
            return Error(ErrorCode::kInvalidArgument,
                         "HTTP/2: stream flow-control window overflow");
          }
          *stream_window += increment;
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
      case static_cast<std::uint8_t>(Http2FrameType::kRstStream): {
        if (frame.stream_id == target_stream) {
          return Error(ErrorCode::kIo, "HTTP/2: peer reset the stream");
        }
        return true;
      }
      default:
        return false;
    }
  }

  Result<void> send_header_block(std::uint32_t stream_id,
                                 const std::string& block, bool end_stream) {
    std::size_t offset = 0U;
    std::size_t frames = 0U;
    const std::size_t limit = peer_max_frame_size;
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
    // END_STREAM can only ride on HEADERS, never on CONTINUATION. When the
    // header block spanned multiple frames and there is no body, emit an empty
    // DATA frame with END_STREAM to close the request stream.
    if (end_stream && frames > 1U) {
      return send_frame(static_cast<std::uint8_t>(Http2FrameType::kData),
                        kHttp2FlagEndStream, stream_id, {});
    }
    return {};
  }

  Result<void> send_data(std::uint32_t stream_id, std::string_view body,
                         std::uint32_t* conn_window,
                         std::uint32_t* stream_window) {
    std::size_t offset = 0U;
    while (offset < body.size()) {
      while (*conn_window == 0U || *stream_window == 0U) {
        auto frame = http2_read_frame(*transport, remaining_ms(),
                                      options.max_frame_size);
        if (!frame) return frame.error();
        auto handled = handle_control(frame.value(), conn_window,
                                      stream_window, stream_id);
        if (!handled) return handled.error();
        if (!handled.value()) {
          return Error(ErrorCode::kFormat,
                       "HTTP/2: expected WINDOW_UPDATE while flow controlled");
        }
      }
      const std::size_t limit = std::min<std::size_t>(peer_max_frame_size, 0x7FFFFFFFU);
      const std::size_t chunk = std::min<std::size_t>(
          {limit, static_cast<std::size_t>(*conn_window),
           static_cast<std::size_t>(*stream_window), body.size() - offset});
      const bool last = offset + chunk == body.size();
      const std::uint8_t flags = last ? kHttp2FlagEndStream : 0U;
      auto sent = send_frame(static_cast<std::uint8_t>(Http2FrameType::kData),
                             flags, stream_id,
                             body.substr(offset, chunk));
      if (!sent) return sent.error();
      *conn_window -= static_cast<std::uint32_t>(chunk);
      *stream_window -= static_cast<std::uint32_t>(chunk);
      offset += chunk;
    }
    return {};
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
  };
  auto sent = impl->send_frame(
      static_cast<std::uint8_t>(Http2FrameType::kSettings), 0U, 0U,
      http2_encode_settings(settings));
  if (!sent) return sent.error();

  // Wait for the peer's initial SETTINGS frame before sending requests.
  for (;;) {
    auto frame = http2_read_frame(*impl->transport, impl->remaining_ms(),
                                  options.max_frame_size);
    if (!frame) return frame.error();
    if (frame.value().type ==
            static_cast<std::uint8_t>(Http2FrameType::kSettings) &&
        (frame.value().flags & kHttp2FlagAck) == 0U) {
      auto applied = impl->apply_settings(frame.value().payload);
      if (!applied) return applied.error();
      auto ack = impl->send_frame(
          static_cast<std::uint8_t>(Http2FrameType::kSettings),
          kHttp2FlagAck, 0U, {});
      if (!ack) return ack.error();
      break;
    }
    // Ignore SETTINGS ACK and PING during handshake; anything else is a
    // protocol violation before our SETTINGS arrived.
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

Result<Http2Response> Http2Session::request(const Http2Request& request) {
  if (!impl_ || !impl_->transport || impl_->transport->closed()) {
    return Error(ErrorCode::kIo, "HTTP/2: session is closed");
  }
  auto& s = *impl_;
  s.deadline = steady_ms() + s.options.timeout_ms;
  const std::uint32_t stream_id = s.next_stream_id;
  s.next_stream_id += 2U;
  if (request.method.empty() || request.path.empty()) {
    return Error(ErrorCode::kInvalidArgument,
                 "HTTP/2: method and path are required");
  }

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
  const std::string block = s.encoder.encode(headers);
  auto head = s.send_header_block(stream_id, block, request.body.empty());
  if (!head) return head.error();
  std::uint32_t conn_window = kHttp2InitialWindowSize;
  std::uint32_t stream_window = s.peer_initial_window_size;
  if (!request.body.empty()) {
    auto body = s.send_data(stream_id, request.body, &conn_window,
                            &stream_window);
    if (!body) return body.error();
  }

  Http2Response response;
  std::string header_block;
  bool in_headers = false;
  bool got_status = false;
  bool end_stream = false;
  std::size_t recv_window = 0U;
  while (!end_stream) {
    auto frame = http2_read_frame(*s.transport, s.remaining_ms(),
                                  s.options.max_frame_size);
    if (!frame) return frame.error();
    const Http2Frame& f = frame.value();
    const auto kHeaders =
        static_cast<std::uint8_t>(Http2FrameType::kHeaders);
    const auto kContinuation =
        static_cast<std::uint8_t>(Http2FrameType::kContinuation);
    const auto kData = static_cast<std::uint8_t>(Http2FrameType::kData);

    if (f.type == kHeaders && f.stream_id == stream_id) {
      if (in_headers) {
        return Error(ErrorCode::kFormat,
                     "HTTP/2: HEADERS while awaiting CONTINUATION");
      }
      auto frag = strip_framing(f.type, f.flags, f.payload);
      if (!frag) return frag.error();
      header_block.assign(frag.value());
      in_headers = (f.flags & kHttp2FlagEndHeaders) == 0U;
    } else if (f.type == kContinuation &&
               f.stream_id == stream_id && in_headers) {
      header_block.append(f.payload);
      in_headers = (f.flags & kHttp2FlagEndHeaders) == 0U;
    } else if (f.type == kData && f.stream_id == stream_id) {
      if (in_headers) {
        return Error(ErrorCode::kFormat,
                     "HTTP/2: DATA while awaiting CONTINUATION");
      }
      if (!got_status) {
        return Error(ErrorCode::kFormat,
                     "HTTP/2: DATA before response HEADERS");
      }
      auto frag = strip_framing(f.type, f.flags, f.payload);
      if (!frag) return frag.error();
      if (frag.value().size() > s.options.max_body_bytes - response.body.size()) {
        return Error(ErrorCode::kInvalidArgument,
                     "HTTP/2: response body exceeds max_body_bytes");
      }
      response.body.append(frag.value());
      recv_window += frag.value().size();
      end_stream = (f.flags & kHttp2FlagEndStream) != 0U;
      if (recv_window >= 16384U) {
        std::string inc;
        write_u32(inc, static_cast<std::uint32_t>(recv_window));
        auto wu = s.send_frame(
            static_cast<std::uint8_t>(Http2FrameType::kWindowUpdate),
            0U, 0U, inc);
        if (!wu) return wu.error();
        wu = s.send_frame(
            static_cast<std::uint8_t>(Http2FrameType::kWindowUpdate),
            0U, stream_id, inc);
        if (!wu) return wu.error();
        recv_window = 0U;
      }
      continue;
    } else {
      auto handled = s.handle_control(f, &conn_window, &stream_window,
                                      stream_id);
      if (!handled) return handled.error();
      if (!handled.value()) {
        return Error(ErrorCode::kFormat,
                     "HTTP/2: unexpected frame during request");
      }
      continue;
    }

    // A HEADERS frame without END_HEADERS needs CONTINUATION frames first.
    if (in_headers) continue;

    // Header block complete: decode once.
    auto decoded = s.decoder.decode(header_block);
    if (!decoded) return decoded.error();
    for (auto& h : decoded.value()) {
      if (h.name == ":status") {
        if (got_status) {
          return Error(ErrorCode::kFormat,
                       "HTTP/2: duplicate :status pseudo-header");
        }
        if (h.value.size() != 3 ||
            h.value[0] < '1' || h.value[0] > '9') {
          return Error(ErrorCode::kFormat, "HTTP/2: invalid :status");
        }
        response.status = (h.value[0] - '0') * 100 +
                          (h.value[1] - '0') * 10 + (h.value[2] - '0');
        got_status = true;
      } else if (!h.name.empty() && h.name[0] != ':') {
        response.headers.push_back(std::move(h));
      }
    }
    header_block.clear();
    if (!got_status) {
      return Error(ErrorCode::kFormat,
                   "HTTP/2: response missing :status");
    }
    if (f.type == kHeaders && (f.flags & kHttp2FlagEndStream) != 0U) {
      end_stream = true;
    }
  }

  // Flush any remaining receive window credit on a best-effort basis: the
  // peer may close the stream right after END_STREAM, and a failed window
  // credit send must not discard a fully received response.
  if (recv_window > 0U) {
    std::string inc;
    write_u32(inc, static_cast<std::uint32_t>(recv_window));
    (void)s.send_frame(
        static_cast<std::uint8_t>(Http2FrameType::kWindowUpdate),
        0U, 0U, inc);
    (void)s.send_frame(
        static_cast<std::uint8_t>(Http2FrameType::kWindowUpdate),
        0U, stream_id, inc);
  }
  return response;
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
  return impl_ ? impl_->peer_max_frame_size : kHttp2DefaultMaxFrameSize;
}
std::uint32_t Http2Session::peer_initial_window_size() const noexcept {
  return impl_ ? impl_->peer_initial_window_size : kHttp2InitialWindowSize;
}

}  // namespace apparch::platform
