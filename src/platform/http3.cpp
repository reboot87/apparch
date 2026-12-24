#include "platform/http3.hpp"

#include <algorithm>
#include <cstdlib>
#include <limits>

#include "platform/qpack.hpp"

namespace apparch::platform {

namespace {

using foundation::Error;
using foundation::ErrorCode;
using foundation::Result;

enum class FrameParse { kOk, kIncomplete, kError };

Result<std::pair<std::uint64_t, std::size_t>> read_varint_at(
    std::string_view data, std::size_t pos) {
  if (pos >= data.size()) {
    return Error(ErrorCode::kFormat, "HTTP/3: truncated varint");
  }
  return quic_decode_varint(data.substr(pos));
}

FrameParse try_decode_frame(std::string_view data, Http3Frame* out,
                            std::size_t* consumed) {
  auto type = read_varint_at(data, 0U);
  if (!type) return FrameParse::kIncomplete;
  std::size_t pos = type.value().second;
  auto length = read_varint_at(data, pos);
  if (!length) return FrameParse::kIncomplete;
  pos += length.value().second;
  if (length.value().first > data.size() - pos) {
    return FrameParse::kIncomplete;
  }
  out->type = type.value().first;
  out->payload.assign(data.substr(pos, static_cast<std::size_t>(length.value().first)));
  *consumed = pos + static_cast<std::size_t>(length.value().first);
  return FrameParse::kOk;
}

std::string encode_frame_header(std::uint64_t type, std::size_t payload_len) {
  std::string out = quic_encode_varint(type).value();
  out.append(quic_encode_varint(payload_len).value());
  return out;
}

std::vector<HpackHeader> parse_header_fields(std::string_view qpack_section) {
  auto decoded = qpack_decode_field_section(qpack_section);
  if (!decoded) return {};
  return std::move(decoded.value());
}

bool is_control_stream(std::uint64_t stream_id) {
  // RFC 9000 section 2.1: bit 1 = 1 marks a unidirectional stream.
  return (stream_id & 0x02U) != 0U;
}

}  // namespace

Result<std::string> http3_encode_frame(const Http3Frame& frame) {
  std::string out = encode_frame_header(frame.type, frame.payload.size());
  out.append(frame.payload);
  return out;
}

Result<Http3Frame> http3_decode_frame(std::string_view data,
                                      std::size_t* consumed) {
  Http3Frame frame;
  std::size_t used = 0U;
  const FrameParse status = try_decode_frame(data, &frame, &used);
  if (status == FrameParse::kIncomplete) {
    return Error(ErrorCode::kFormat, "HTTP/3: incomplete frame");
  }
  if (status == FrameParse::kError) {
    return Error(ErrorCode::kFormat, "HTTP/3: malformed frame");
  }
  if (consumed != nullptr) *consumed = used;
  return frame;
}

Result<std::vector<Http3Frame>> http3_decode_frames(std::string_view data) {
  std::vector<Http3Frame> frames;
  std::size_t pos = 0U;
  while (pos < data.size()) {
    Http3Frame frame;
    std::size_t used = 0U;
    if (try_decode_frame(data.substr(pos), &frame, &used) != FrameParse::kOk) {
      return Error(ErrorCode::kFormat, "HTTP/3: trailing or malformed frame");
    }
    frames.push_back(std::move(frame));
    pos += used;
  }
  return frames;
}

Result<std::string> http3_encode_settings(
    const std::vector<std::pair<std::uint64_t, std::uint64_t>>& settings) {
  std::string out;
  for (const auto& entry : settings) {
    out.append(quic_encode_varint(entry.first).value());
    out.append(quic_encode_varint(entry.second).value());
  }
  return out;
}

Result<std::vector<std::pair<std::uint64_t, std::uint64_t>>>
http3_decode_settings(std::string_view payload) {
  std::vector<std::pair<std::uint64_t, std::uint64_t>> settings;
  std::size_t pos = 0U;
  while (pos < payload.size()) {
    auto id = read_varint_at(payload, pos);
    if (!id) return id.error();
    pos += id.value().second;
    auto value = read_varint_at(payload, pos);
    if (!value) return value.error();
    pos += value.value().second;
    // RFC 9114 7.2.4: duplicate identifiers are a connection error.
    for (const auto& existing : settings) {
      if (existing.first == id.value().first) {
        return Error(ErrorCode::kFormat, "HTTP/3: duplicate SETTINGS identifier");
      }
    }
    settings.emplace_back(id.value().first, value.value().first);
  }
  return settings;
}

Result<std::string> http3_encode_control_stream(
    const std::vector<Http3Frame>& frames) {
  std::string out = quic_encode_varint(kHttp3ControlStreamType).value();
  for (const auto& frame : frames) {
    out.append(http3_encode_frame(frame).value());
  }
  return out;
}

Result<std::vector<HpackHeader>> http3_encode_request_headers(
    std::string_view method, std::string_view scheme, std::string_view authority,
    std::string_view path, const std::vector<HpackHeader>& fields) {
  std::vector<HpackHeader> out;
  out.push_back({":method", std::string(method)});
  out.push_back({":scheme", std::string(scheme)});
  if (!authority.empty()) out.push_back({":authority", std::string(authority)});
  out.push_back({":path", std::string(path)});
  for (const auto& field : fields) out.push_back(field);
  return out;
}

Result<std::vector<HpackHeader>> http3_encode_response_headers(
    int status, const std::vector<HpackHeader>& fields) {
  std::vector<HpackHeader> out;
  out.push_back({":status", std::to_string(status)});
  for (const auto& field : fields) out.push_back(field);
  return out;
}

// --------------------------- Session -----------------------------------

struct Http3Session::Impl {
  QuicConnection connection;
  Http3SessionOptions options;
  std::uint64_t next_bidi = 0U;
  std::map<std::uint64_t, std::string> stream_buffers;
  std::map<std::uint64_t, bool> stream_fin;
  std::map<std::uint64_t, bool> stream_type_seen;
  std::map<std::uint64_t, bool> response_ready;
  std::map<std::uint64_t, Http3Response> responses;
  std::optional<std::vector<std::pair<std::uint64_t, std::uint64_t>>>
      peer_settings;
  std::vector<std::string> pending_out;

  Impl(QuicConnection c, Http3SessionOptions o)
      : connection(std::move(c)), options(std::move(o)) {}

  Result<void> consume_stream(std::uint64_t stream_id) {
    auto data = connection.read_stream(stream_id);
    if (!data) {
      return data.error().is(ErrorCode::kNotFound) ? Result<void>{}
                                                   : data.error();
    }
    auto& buf = stream_buffers[stream_id];
    buf.append(data.value().data);
    if (data.value().fin) stream_fin[stream_id] = true;

    // Unidirectional streams start with a stream-type varint.
    if (is_control_stream(stream_id) && !stream_type_seen[stream_id]) {
      if (buf.empty()) return {};
      auto type = quic_decode_varint(buf);
      if (!type) return type.error();
      if (type.value().first != kHttp3ControlStreamType) {
        // Unknown stream type: discard the stream without a connection error.
        stream_type_seen[stream_id] = true;
        stream_buffers.erase(stream_id);
        return {};
      }
      buf.erase(0U, type.value().second);
      stream_type_seen[stream_id] = true;
    }

    while (!buf.empty()) {
      Http3Frame frame;
      std::size_t used = 0U;
      const FrameParse status = try_decode_frame(buf, &frame, &used);
      if (status == FrameParse::kIncomplete) break;
      if (status == FrameParse::kError) {
        return Error(ErrorCode::kFormat, "HTTP/3: malformed frame");
      }
      buf.erase(0U, used);
      auto handled = handle_frame(stream_id, frame);
      if (!handled) return handled.error();
    }
    if (buf.empty() && stream_fin[stream_id]) {
      stream_buffers.erase(stream_id);
    }
    return {};
  }

  Result<void> handle_frame(std::uint64_t stream_id, const Http3Frame& frame) {
    if (is_control_stream(stream_id)) {
      if (frame.type == static_cast<std::uint64_t>(Http3FrameType::kSettings)) {
        if (peer_settings.has_value()) {
          return Error(ErrorCode::kFormat, "HTTP/3: duplicate SETTINGS");
        }
        auto settings = http3_decode_settings(frame.payload);
        if (!settings) return settings.error();
        peer_settings = std::move(settings.value());
      }
      // CANCEL_PUSH / GOAWAY / MAX_PUSH_ID are parsed but not acted upon.
      return {};
    }
    if (frame.type == static_cast<std::uint64_t>(Http3FrameType::kHeaders)) {
      if (frame.payload.size() > options.max_field_section_size) {
        return Error(ErrorCode::kFormat, "HTTP/3: field section too large");
      }
      Http3Response& response = responses[stream_id];
      auto fields = parse_header_fields(frame.payload);
      bool has_status = false;
      for (const auto& field : fields) {
        if (field.name == ":status") {
          response.status = std::atoi(field.value.c_str());
          if (response.status < 100 || response.status > 599) {
            return Error(ErrorCode::kFormat, "HTTP/3: invalid :status");
          }
          has_status = true;
        } else {
          response.fields.push_back(field);
        }
      }
      if (!has_status) {
        return Error(ErrorCode::kFormat, "HTTP/3: missing :status");
      }
      response_ready[stream_id] = true;
      return {};
    }
    if (frame.type == static_cast<std::uint64_t>(Http3FrameType::kData)) {
      Http3Response& response = responses[stream_id];
      if (response.body.size() + frame.payload.size() >
          options.max_response_body) {
        return Error(ErrorCode::kFormat, "HTTP/3: response body too large");
      }
      response.body.append(frame.payload);
      return {};
    }
    return Error(ErrorCode::kFormat, "HTTP/3: unexpected frame on request stream");
  }
};

Http3Session::Http3Session() = default;
Http3Session::~Http3Session() = default;
Http3Session::Http3Session(Http3Session&&) noexcept = default;
Http3Session& Http3Session::operator=(Http3Session&&) noexcept = default;

Result<Http3Session> Http3Session::create(QuicConnection connection,
                                          Http3SessionOptions options) {
  Http3Session session;
  session.impl_ = std::make_unique<Impl>(std::move(connection), std::move(options));
  auto control = client_control_stream(session.impl_->options);
  if (!control) return control.error();
  auto sent = session.impl_->connection.send_stream(2U, control.value(), true);
  if (!sent) return sent.error();
  session.impl_->pending_out = std::move(sent.value());
  return session;
}

Result<std::string> Http3Session::client_control_stream(
    const Http3SessionOptions& options) {
  Http3Frame settings;
  settings.type = static_cast<std::uint64_t>(Http3FrameType::kSettings);
  auto payload = http3_encode_settings(
      {{kHttp3SettingMaxFieldSectionSize, options.max_field_section_size}});
  if (!payload) return payload.error();
  settings.payload = std::move(payload.value());
  std::vector<Http3Frame> frames{std::move(settings)};
  return http3_encode_control_stream(frames);
}

Result<std::vector<std::string>> Http3Session::submit(
    const Http3Request& request) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3: no session");
  auto headers = http3_encode_request_headers(
      request.method, request.scheme, request.authority, request.path,
      request.fields);
  if (!headers) return headers.error();
  auto qpack = qpack_encode_field_section(headers.value());
  if (!qpack) return qpack.error();
  std::string payload = http3_encode_frame(
      {static_cast<std::uint64_t>(Http3FrameType::kHeaders),
       std::move(qpack.value())})
                            .value();
  if (!request.body.empty()) {
    payload.append(http3_encode_frame(
                       {static_cast<std::uint64_t>(Http3FrameType::kData),
                        request.body})
                       .value());
  }
  const std::uint64_t stream_id = impl_->next_bidi;
  auto sent = impl_->connection.send_stream(stream_id, payload, true);
  if (!sent) return sent.error();
  impl_->next_bidi += 4U;
  return sent.value();
}

Result<std::size_t> Http3Session::receive_packet(std::string_view packet) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3: no session");
  auto frames = impl_->connection.receive_packet(packet);
  if (!frames) return frames.error();
  auto ids = impl_->connection.inbound_streams();
  for (std::uint64_t stream_id : ids) {
    auto consumed = impl_->consume_stream(stream_id);
    if (!consumed) return consumed.error();
  }
  return frames.value();
}

Result<std::optional<Http3Response>> Http3Session::take_response(
    std::uint64_t stream_id) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3: no session");
  auto it = impl_->responses.find(stream_id);
  if (it == impl_->responses.end() || !impl_->response_ready[stream_id]) {
    return std::optional<Http3Response>{};
  }
  if (!impl_->stream_fin[stream_id]) {
    return std::optional<Http3Response>{};
  }
  Http3Response result = std::move(it->second);
  impl_->responses.erase(it);
  impl_->response_ready.erase(stream_id);
  return std::optional<Http3Response>(std::move(result));
}

Result<std::optional<std::vector<std::pair<std::uint64_t, std::uint64_t>>>>
Http3Session::take_peer_settings() {
  if (!impl_ || !impl_->peer_settings.has_value()) {
    return std::optional<std::vector<std::pair<std::uint64_t, std::uint64_t>>>{};
  }
  auto result = std::move(impl_->peer_settings.value());
  impl_->peer_settings.reset();
  return std::optional<std::vector<std::pair<std::uint64_t, std::uint64_t>>>(
      std::move(result));
}

Result<std::vector<std::string>> Http3Session::drain(std::int64_t now_ms) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3: no session");
  std::vector<std::string> out;
  out.insert(out.end(), impl_->pending_out.begin(), impl_->pending_out.end());
  impl_->pending_out.clear();
  auto ack = impl_->connection.take_ack();
  if (!ack) return ack.error();
  if (ack.value().has_value()) out.push_back(std::move(ack.value().value()));
  auto control = impl_->connection.take_control();
  if (!control) return control.error();
  if (control.value().has_value()) {
    out.push_back(std::move(control.value().value()));
  }
  auto retransmit = impl_->connection.retransmit(now_ms);
  if (!retransmit) return retransmit.error();
  out.insert(out.end(), retransmit.value().begin(), retransmit.value().end());
  return out;
}

std::uint64_t Http3Session::next_stream_id() const noexcept {
  return impl_ ? impl_->next_bidi : 0U;
}

}  // namespace apparch::platform
