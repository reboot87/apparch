#include "platform/http3.hpp"

#include <algorithm>
#include <cstdlib>
#include <limits>
#include <set>

#include "platform/qpack.hpp"

namespace apparch::platform {

namespace {

using foundation::Error;
using foundation::ErrorCode;
using foundation::Result;

// Defined in the shared helper block below; needed by both session Impls.
bool is_client_request_stream(std::uint64_t stream_id);
Result<void> apply_request_fields(const std::vector<HpackHeader>& fields,
                                  const Http3SessionOptions& options,
                                  Http3Request* request);

// RFC 9297 section 2: decode inbound QUIC DATAGRAM frame payloads into HTTP/3
// Datagrams. Datagrams on a closed receive-side stream are silently dropped.
// Malformed datagrams or non-negotiated requests return kFormat so the caller
// can terminate the request/connection with H3_DATAGRAM_ERROR (0x33).
Result<std::size_t> consume_http3_datagrams(
    const std::vector<std::string>& raw, const Http3SessionOptions& options,
    bool peer_datagram_enabled,
    const std::function<bool(std::uint64_t)>& recv_side_closed,
    std::vector<Http3Datagram>* out) {
  std::size_t accepted = 0U;
  for (const auto& data : raw) {
    auto decoded = http3_decode_datagram(data);
    if (!decoded) return decoded.error();
    if (!options.enable_datagram || !peer_datagram_enabled) {
      return Error(ErrorCode::kFormat,
                   "HTTP/3: datagram for request without datagram semantics");
    }
    const std::uint64_t stream_id = decoded.value().quarter_stream_id * 4U;
    if (recv_side_closed(stream_id)) continue;
    out->push_back(std::move(decoded.value()));
    ++accepted;
  }
  return accepted;
}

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

bool same_headers(const std::vector<HpackHeader>& a,
                  const std::vector<HpackHeader>& b) {
  if (a.size() != b.size()) return false;
  for (std::size_t i = 0U; i < a.size(); ++i) {
    if (a[i].name != b[i].name || a[i].value != b[i].value) return false;
  }
  return true;
}

Result<Http3Response> parse_response_headers(
    const std::vector<HpackHeader>& fields) {
  Http3Response response;
  bool has_status = false;
  for (const auto& field : fields) {
    if (!field.name.empty() && field.name[0] == ':') {
      if (field.name != ":status") {
        return Error(ErrorCode::kFormat,
                     "HTTP/3: unexpected response pseudo-header");
      }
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
  return response;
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

Result<std::string> http3_encode_datagram(const Http3Datagram& datagram) {
  if (datagram.quarter_stream_id > kHttp3MaxQuarterStreamId) {
    return Error(ErrorCode::kInvalidArgument,
                 "HTTP/3: Quarter Stream ID exceeds 2^60-1");
  }
  std::string out = quic_encode_varint(datagram.quarter_stream_id).value();
  out.append(datagram.payload);
  return out;
}

Result<Http3Datagram> http3_decode_datagram(std::string_view data,
                                            std::size_t* consumed) {
  auto qsid = read_varint_at(data, 0U);
  if (!qsid) {
    return Error(ErrorCode::kFormat, "HTTP/3: truncated Quarter Stream ID");
  }
  if (qsid.value().first > kHttp3MaxQuarterStreamId) {
    return Error(ErrorCode::kFormat, "HTTP/3: Quarter Stream ID exceeds 2^60-1");
  }
  Http3Datagram datagram;
  datagram.quarter_stream_id = qsid.value().first;
  datagram.payload.assign(data.substr(qsid.value().second));
  if (consumed != nullptr) *consumed = data.size();
  return datagram;
}

namespace {

std::string_view sf_trim(std::string_view s) {
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1U);
  while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.remove_suffix(1U);
  return s;
}

bool sf_valid_key(std::string_view key) {
  if (key.empty()) return false;
  const char first = key.front();
  if (!((first >= 'a' && first <= 'z') || first == '*')) return false;
  for (char c : key.substr(1U)) {
    if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' ||
          c == '-' || c == '*')) {
      return false;
    }
  }
  return true;
}

bool sf_valid_bare_value(std::string_view value) {
  if (value.empty()) return false;
  if (value == "?0" || value == "?1") return true;
  if (value.size() >= 2U && value.front() == '"' && value.back() == '"') {
    return true;
  }
  if (value.size() >= 2U && value.front() == ':' && value.back() == ':') {
    return true;
  }
  for (char c : value) {
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                    (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '*' ||
                    c == '/' || c == '_';
    if (!ok) return false;
  }
  return true;
}

bool sf_parse_integer(std::string_view value, std::int64_t* out) {
  if (value.empty()) return false;
  std::size_t pos = 0U;
  bool negative = false;
  if (value.front() == '-') {
    negative = true;
    pos = 1U;
  }
  if (pos >= value.size()) return false;
  std::uint64_t magnitude = 0U;
  for (; pos < value.size(); ++pos) {
    if (value[pos] < '0' || value[pos] > '9') return false;
    if (magnitude > (static_cast<std::uint64_t>(1) << 53)) return false;
    magnitude = magnitude * 10U +
                static_cast<std::uint64_t>(value[pos] - '0');
  }
  *out = negative ? -static_cast<std::int64_t>(magnitude)
                  : static_cast<std::int64_t>(magnitude);
  return true;
}

}  // namespace

Result<Http3Priority> http3_decode_priority_field(
    std::string_view field_value) {
  Http3Priority priority;
  bool seen_urgency = false;
  bool seen_incremental = false;
  std::string_view rest = sf_trim(field_value);
  if (rest.empty()) return priority;
  while (!rest.empty()) {
    std::size_t comma = rest.find(',');
    std::string_view member = sf_trim(rest.substr(0U, comma));
    rest = comma == std::string_view::npos
               ? std::string_view{}
               : sf_trim(rest.substr(comma + 1U));
    if (member.empty()) {
      return Error(ErrorCode::kFormat, "HTTP/3: empty Priority dictionary member");
    }
    const std::size_t eq = member.find('=');
    const std::string_view key = sf_trim(member.substr(0U, eq));
    const std::string_view value =
        eq == std::string_view::npos
            ? std::string_view{}
            : sf_trim(member.substr(eq + 1U));
    if (!sf_valid_key(key)) {
      return Error(ErrorCode::kFormat, "HTTP/3: invalid Priority dictionary key");
    }
    if (eq != std::string_view::npos && !sf_valid_bare_value(value)) {
      return Error(ErrorCode::kFormat, "HTTP/3: invalid Priority dictionary value");
    }
    if (key == "u") {
      if (seen_urgency) {
        return Error(ErrorCode::kFormat, "HTTP/3: duplicate Priority urgency");
      }
      seen_urgency = true;
      std::int64_t parsed = 0;
      if (eq != std::string_view::npos && sf_parse_integer(value, &parsed) &&
          parsed >= 0 && parsed <= 7) {
        priority.urgency = static_cast<std::uint8_t>(parsed);
      }
    } else if (key == "i") {
      if (seen_incremental) {
        return Error(ErrorCode::kFormat, "HTTP/3: duplicate Priority incremental");
      }
      seen_incremental = true;
      if (eq == std::string_view::npos) {
        priority.incremental = true;
      } else if (value == "?1") {
        priority.incremental = true;
      } else if (value == "?0") {
        priority.incremental = false;
      }
    }
  }
  return priority;
}

Result<std::string> http3_encode_priority_field(const Http3Priority& priority) {
  if (priority.urgency > 7U) {
    return Error(ErrorCode::kInvalidArgument, "HTTP/3: urgency out of range");
  }
  std::string out = "u=" + std::to_string(priority.urgency);
  out += priority.incremental ? ", i" : ", i=?0";
  return out;
}

Result<Http3Frame> http3_encode_priority_update(
    std::uint64_t frame_type, std::uint64_t element_id,
    std::string_view priority_field_value) {
  if (frame_type !=
          static_cast<std::uint64_t>(Http3FrameType::kPriorityUpdateRequest) &&
      frame_type != static_cast<std::uint64_t>(Http3FrameType::kPriorityUpdatePush)) {
    return Error(ErrorCode::kInvalidArgument,
                 "HTTP/3: invalid PRIORITY_UPDATE frame type");
  }
  auto parsed = http3_decode_priority_field(priority_field_value);
  if (!parsed) return parsed.error();
  auto encoded_id = quic_encode_varint(element_id);
  if (!encoded_id) return encoded_id.error();
  Http3Frame frame;
  frame.type = frame_type;
  frame.payload = std::move(encoded_id).value();
  frame.payload.append(priority_field_value);
  return frame;
}

Result<std::pair<std::uint64_t, std::string_view>>
http3_decode_priority_update(std::uint64_t frame_type,
                             std::string_view payload) {
  if (frame_type !=
          static_cast<std::uint64_t>(Http3FrameType::kPriorityUpdateRequest) &&
      frame_type != static_cast<std::uint64_t>(Http3FrameType::kPriorityUpdatePush)) {
    return Error(ErrorCode::kFormat, "HTTP/3: invalid PRIORITY_UPDATE frame type");
  }
  auto id = quic_decode_varint(payload);
  if (!id) return id.error();
  auto field = std::string_view(payload).substr(id.value().second);
  auto parsed = http3_decode_priority_field(field);
  if (!parsed) return parsed.error();
  return std::make_pair(id.value().first, field);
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
    // RFC 9297 2.1.1: SETTINGS_H3_DATAGRAM must be 0 or 1.
    if (id.value().first == kHttp3SettingH3Datagram &&
        value.value().first > 1U) {
      return Error(ErrorCode::kFormat,
                   "HTTP/3: SETTINGS_H3_DATAGRAM must be 0 or 1");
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

Result<Http3Frame> http3_encode_goaway(std::uint64_t id) {
  Http3Frame frame;
  frame.type = static_cast<std::uint64_t>(Http3FrameType::kGoaway);
  frame.payload = quic_encode_varint(id).value();
  return frame;
}

Result<std::uint64_t> http3_decode_goaway(std::string_view payload) {
  auto id = read_varint_at(payload, 0U);
  if (!id || id.value().second != payload.size()) {
    return Error(ErrorCode::kFormat, "HTTP/3: malformed GOAWAY payload");
  }
  return id.value().first;
}

Result<Http3Frame> http3_encode_push_promise(
    std::uint64_t push_id, std::string_view encoded_field_section) {
  Http3Frame frame;
  frame.type = static_cast<std::uint64_t>(Http3FrameType::kPushPromise);
  frame.payload = quic_encode_varint(push_id).value();
  frame.payload.append(encoded_field_section);
  return frame;
}

Result<std::pair<std::uint64_t, std::string_view>> http3_decode_push_promise(
    std::string_view payload) {
  auto id = read_varint_at(payload, 0U);
  if (!id) return id.error();
  return std::make_pair(id.value().first,
                        payload.substr(id.value().second));
}

Result<Http3Frame> http3_encode_cancel_push(std::uint64_t push_id) {
  Http3Frame frame;
  frame.type = static_cast<std::uint64_t>(Http3FrameType::kCancelPush);
  frame.payload = quic_encode_varint(push_id).value();
  return frame;
}

Result<std::uint64_t> http3_decode_cancel_push(std::string_view payload) {
  auto id = read_varint_at(payload, 0U);
  if (!id || id.value().second != payload.size()) {
    return Error(ErrorCode::kFormat, "HTTP/3: malformed CANCEL_PUSH payload");
  }
  return id.value().first;
}

Result<Http3Frame> http3_encode_max_push_id(std::uint64_t max_push_id) {
  Http3Frame frame;
  frame.type = static_cast<std::uint64_t>(Http3FrameType::kMaxPushId);
  frame.payload = quic_encode_varint(max_push_id).value();
  return frame;
}

Result<std::uint64_t> http3_decode_max_push_id(std::string_view payload) {
  auto id = read_varint_at(payload, 0U);
  if (!id || id.value().second != payload.size()) {
    return Error(ErrorCode::kFormat, "HTTP/3: malformed MAX_PUSH_ID payload");
  }
  return id.value().first;
}

Result<std::string> http3_encode_push_stream(
    std::uint64_t push_id, const std::vector<Http3Frame>& frames) {
  std::string out = quic_encode_varint(kHttp3PushStreamType).value();
  out.append(quic_encode_varint(push_id).value());
  for (const auto& frame : frames) {
    auto encoded = http3_encode_frame(frame);
    if (!encoded) return encoded.error();
    out.append(encoded.value());
  }
  return out;
}

Result<std::vector<HpackHeader>> http3_encode_request_headers(
    std::string_view method, std::string_view scheme, std::string_view authority,
    std::string_view path, const std::vector<HpackHeader>& fields,
    std::string_view protocol) {
  const bool is_connect = method == "CONNECT";
  if (is_connect) {
    // RFC 9114 section 4.4 / RFC 9220 section 4.
    if (!scheme.empty() || !path.empty()) {
      return Error(ErrorCode::kFormat,
                   "HTTP/3: CONNECT must not include :scheme or :path");
    }
    if (authority.empty()) {
      return Error(ErrorCode::kFormat, "HTTP/3: CONNECT requires :authority");
    }
  } else if (!protocol.empty()) {
    return Error(ErrorCode::kFormat, "HTTP/3: :protocol requires CONNECT");
  }
  std::vector<HpackHeader> out;
  out.push_back({":method", std::string(method)});
  if (is_connect) {
    out.push_back({":authority", std::string(authority)});
    if (!protocol.empty()) out.push_back({":protocol", std::string(protocol)});
  } else {
    out.push_back({":scheme", std::string(scheme)});
    if (!authority.empty()) out.push_back({":authority", std::string(authority)});
    out.push_back({":path", std::string(path)});
  }
  for (const auto& field : fields) out.push_back(field);
  return out;
}

Result<std::vector<HpackHeader>> http3_encode_connect_headers(
    std::string_view authority, std::string_view protocol,
    const std::vector<HpackHeader>& fields) {
  return http3_encode_request_headers("CONNECT", {}, authority, {}, fields,
                                      protocol);
}

Result<std::vector<HpackHeader>> http3_encode_response_headers(
    int status, const std::vector<HpackHeader>& fields) {
  std::vector<HpackHeader> out;
  out.push_back({":status", std::to_string(status)});
  for (const auto& field : fields) out.push_back(field);
  return out;
}

// Applies peer SETTINGS_QPACK_BLOCKED_STREAMS to the local encoder so it never
// emits a field section that would block more streams than the peer allows.
Result<void> apply_peer_qpack_settings(
    QpackEncoder& encoder,
    const std::vector<std::pair<std::uint64_t, std::uint64_t>>& settings) {
  for (const auto& setting : settings) {
    if (setting.first == kHttp3SettingQpackBlockedStreams) {
      auto applied = encoder.set_max_blocked_streams(setting.second);
      if (!applied) return applied;
    }
  }
  return {};
}

// --------------------------- Session -----------------------------------

struct Http3Session::Impl {
  static constexpr std::uint64_t kClientControlStreamId = 2U;
  static constexpr std::uint64_t kClientQpackEncoderStreamId = 6U;
  static constexpr std::uint64_t kClientQpackDecoderStreamId = 10U;

  QuicConnection connection;
  Http3StreamTransport transport;
  bool external_transport = false;
  Http3SessionOptions options;
  std::uint64_t next_bidi = 0U;
  std::map<std::uint64_t, std::string> stream_buffers;
  std::map<std::uint64_t, bool> stream_fin;
  std::map<std::uint64_t, bool> stream_type_seen;
  // Unidirectional stream type (0x00 control, 0x02 QPACK encoder, 0x03 decoder).
  std::map<std::uint64_t, std::uint64_t> stream_types;
  std::map<std::uint64_t, bool> response_ready;
  std::map<std::uint64_t, Http3Response> responses;
  // RFC 9114 section 4.4 / RFC 9220 CONNECT tunnel state.
  std::set<std::uint64_t> connect_streams;
  std::set<std::uint64_t> connect_established;
  std::set<std::uint64_t> local_fin_streams;
  std::map<std::uint64_t, std::string> connect_data;
  bool peer_enable_connect_protocol = false;
  // RFC 9297 HTTP Datagram state (client side).
  bool peer_enable_datagram = false;
  std::vector<Http3Datagram> rx_datagrams;
  bool datagram_enabled() const noexcept {
    return options.enable_datagram && peer_enable_datagram;
  }
  Result<std::vector<std::string>> write_datagram_raw(std::string_view data) {
    if (external_transport) {
      if (!transport.write_datagram) {
        return Error(ErrorCode::kInvalidState,
                     "HTTP/3: transport has no datagram writer");
      }
      return transport.write_datagram(data);
    }
    return connection.send_datagram(data);
  }
  Result<std::size_t> consume_datagrams() {
    std::vector<std::string> pending;
    if (external_transport) {
      if (transport.take_datagrams) pending = transport.take_datagrams();
    } else {
      auto raw = connection.take_datagrams();
      if (!raw) return raw.error();
      pending = std::move(raw.value());
    }
    return consume_http3_datagrams(
        pending, options, peer_enable_datagram,
        [this](std::uint64_t id) {
          auto it = stream_fin.find(id);
          return it != stream_fin.end() && it->second;
        },
        &rx_datagrams);
  }
  Result<std::vector<std::string>> send_control_frame(
      const Http3Frame& frame) {
    auto encoded = http3_encode_frame(frame);
    if (!encoded) return encoded.error();
    auto sent = send_on_stream(kClientControlStreamId, encoded.value(), false);
    if (!sent) return sent.error();
    std::vector<std::string> out;
    out.insert(out.end(), pending_out.begin(), pending_out.end());
    pending_out.clear();
    out.insert(out.end(), sent.value().begin(), sent.value().end());
    return out;
  }
  // RFC 9114 server push state (client side).
  std::optional<std::uint64_t> client_max_push_id;
  std::set<std::uint64_t> abandoned_push_streams;
  std::map<std::uint64_t, std::uint64_t> push_stream_to_id;
  std::map<std::uint64_t, std::uint64_t> push_id_to_stream;
  std::map<std::uint64_t, std::vector<HpackHeader>> push_promises;
  std::map<std::uint64_t, std::vector<std::uint64_t>> push_associated_requests;
  std::map<std::uint64_t, Http3PushResponse> pushes;
  std::map<std::uint64_t, bool> push_stream_fin;
  // Blocked QPACK sections: push_id -> (request_stream_id, section) for
  // PUSH_PROMISE, push_stream_id -> (push_id, section) for push HEADERS.
  std::map<std::uint64_t, std::pair<std::uint64_t, std::string>>
      blocked_push_promises;
  std::map<std::uint64_t, std::pair<std::uint64_t, std::string>>
      blocked_push_headers;
  std::optional<std::vector<std::pair<std::uint64_t, std::uint64_t>>>
      peer_settings;
  std::vector<std::string> pending_out;

  // QPACK dynamic-table contexts (only active when capacity > 0).
  QpackEncoder qpack_encoder;
  QpackDecoder qpack_decoder;
  std::string qpack_encoder_stream_out;  // bytes queued for stream 6
  std::string qpack_decoder_stream_out;  // bytes queued for stream 10
  bool encoder_stream_header_sent = false;
  bool decoder_stream_header_sent = false;
  // HEADERS sections blocked on Required Insert Count, keyed by request stream.
  std::map<std::uint64_t, std::string> blocked_headers;
  std::optional<std::uint64_t> peer_goaway_id;
  std::set<std::uint64_t> submitted_streams;
  // RFC 9218 priority state for PRIORITY_UPDATE signals sent by this client.
  std::map<std::uint64_t, Http3Priority> stream_priorities;
  std::map<std::uint64_t, Http3Priority> push_priorities;
  Http3ShutdownPhase shutdown_phase = Http3ShutdownPhase::kActive;
  std::optional<std::int64_t> shutdown_deadline_ms;
  bool shutdown_complete_flag = false;
  bool shutdown_timed_out_flag = false;
  std::uint64_t shutdown_close_error_code = kHttp3NoError;
  bool idle_timed_out_flag = false;
  std::int64_t current_now_ms = -1;

  std::size_t in_flight_requests() const noexcept {
    std::size_t count = 0U;
    for (std::uint64_t id : submitted_streams) {
      if (!peer_goaway_id.has_value() || id < peer_goaway_id.value()) ++count;
    }
    return count;
  }

  Impl(QuicConnection c, Http3SessionOptions o)
      : connection(std::move(c)),
        options(std::move(o)),
        qpack_encoder(o.qpack_max_table_capacity),
        qpack_decoder(o.qpack_max_table_capacity) {}

  Impl(Http3SessionOptions o, Http3StreamTransport t)
      : transport(std::move(t)),
        external_transport(true),
        options(std::move(o)),
        qpack_encoder(o.qpack_max_table_capacity),
        qpack_decoder(o.qpack_max_table_capacity) {}

  bool dynamic_qpack() const noexcept {
    return options.qpack_max_table_capacity > 0U;
  }

  bool is_closed() const noexcept {
    if (external_transport) {
      return transport.is_closed ? transport.is_closed() : false;
    }
    return connection.closed();
  }

  Result<QuicStreamData> read_on_stream(std::uint64_t stream_id) {
    if (external_transport) return transport.read_stream(stream_id);
    return connection.read_stream(stream_id);
  }

  std::vector<std::uint64_t> inbound_stream_ids() const {
    if (external_transport) return transport.inbound_streams();
    return connection.inbound_streams();
  }

  Result<std::size_t> poll_inbound_streams() {
    auto datagrams = consume_datagrams();
    if (!datagrams) return datagrams.error();
    auto ids = inbound_stream_ids();
    for (std::uint64_t stream_id : ids) {
      auto consumed = consume_stream(stream_id);
      if (!consumed) return consumed.error();
    }
    return ids.size() + datagrams.value();
  }

  Result<std::vector<std::string>> send_on_stream(std::uint64_t stream_id,
                                                  std::string_view data,
                                                  bool fin = false) {
    if (data.empty() && !fin) return std::vector<std::string>{};
    if (external_transport) {
      auto wrote = transport.write_stream(stream_id, data, fin);
      if (!wrote) return wrote.error();
      return std::vector<std::string>{};
    }
    return connection.send_stream(stream_id, data, fin, current_now_ms);
  }

  Result<std::vector<std::string>> flush_qpack_streams() {
    std::vector<std::string> out;
    if (!dynamic_qpack()) return out;
    if (!qpack_encoder_stream_out.empty()) {
      std::string chunk;
      chunk.swap(qpack_encoder_stream_out);
      if (!encoder_stream_header_sent) {
        chunk.insert(0U, quic_encode_varint(kQpackEncoderStreamType).value());
        encoder_stream_header_sent = true;
      }
      auto sent = send_on_stream(kClientQpackEncoderStreamId, chunk);
      if (!sent) return sent.error();
      out.insert(out.end(), sent.value().begin(), sent.value().end());
    }
    if (!qpack_decoder_stream_out.empty()) {
      std::string chunk;
      chunk.swap(qpack_decoder_stream_out);
      if (!decoder_stream_header_sent) {
        chunk.insert(0U, quic_encode_varint(kQpackDecoderStreamType).value());
        decoder_stream_header_sent = true;
      }
      auto sent = send_on_stream(kClientQpackDecoderStreamId, chunk);
      if (!sent) return sent.error();
      out.insert(out.end(), sent.value().begin(), sent.value().end());
    }
    return out;
  }

  Result<void> init_client_streams() {
    auto control = Http3Session::client_control_stream(options);
    if (!control) return control.error();
    // RFC 9114 section 6.2.1: the control stream stays open (no FIN).
    auto sent = send_on_stream(kClientControlStreamId, control.value(), false);
    if (!sent) return sent.error();
    pending_out = std::move(sent.value());
    client_max_push_id = options.max_push_id;
    if (dynamic_qpack()) {
      // Announce the dynamic table capacity on our encoder stream (RFC 9204
      // 4.3.1) and apply it to the local encoder table.
      auto encoded = qpack_encoder.set_capacity(options.qpack_max_table_capacity);
      if (!encoded) return encoded.error();
      qpack_encoder_stream_out.append(encoded.value());
      auto flushed = flush_qpack_streams();
      if (!flushed) return flushed.error();
      pending_out.insert(pending_out.end(), flushed.value().begin(),
                         flushed.value().end());
    }
    return {};
  }

  // Opens a CONNECT / Extended CONNECT stream without FIN.
  Result<std::pair<std::uint64_t, std::vector<std::string>>> open_connect(
      std::string_view authority, std::string_view protocol,
      const std::vector<HpackHeader>& fields) {
    if (peer_goaway_id.has_value() && next_bidi >= peer_goaway_id.value()) {
      return Error(ErrorCode::kInvalidState,
                   "HTTP/3: peer GOAWAY blocks new streams");
    }
    if (is_closed()) {
      return Error(ErrorCode::kInvalidState, "HTTP/3: connection is closed");
    }
    if (!protocol.empty() && !peer_enable_connect_protocol) {
      return Error(ErrorCode::kInvalidState,
                   "HTTP/3: peer has not enabled Extended CONNECT");
    }
    auto headers = http3_encode_connect_headers(authority, protocol, fields);
    if (!headers) return headers.error();
    const std::uint64_t stream_id = next_bidi;
    std::string qpack_section;
    std::vector<std::string> out;
    if (dynamic_qpack()) {
      auto encoded =
          qpack_encoder.encode_field_section(headers.value(), stream_id);
      if (!encoded) return encoded.error();
      qpack_encoder_stream_out.append(encoded.value().encoder_stream);
      qpack_section = std::move(encoded.value().field_section);
      auto flushed = flush_qpack_streams();
      if (!flushed) return flushed.error();
      out.insert(out.end(), flushed.value().begin(), flushed.value().end());
    } else {
      auto encoded = qpack_encode_field_section(headers.value());
      if (!encoded) return encoded.error();
      qpack_section = std::move(encoded.value());
    }
    std::string payload = http3_encode_frame(
                              {static_cast<std::uint64_t>(Http3FrameType::kHeaders),
                               std::move(qpack_section)})
                              .value();
    auto sent = send_on_stream(stream_id, payload, false);
    if (!sent) return sent.error();
    out.insert(out.end(), sent.value().begin(), sent.value().end());
    next_bidi += 4U;
    connect_streams.insert(stream_id);
    submitted_streams.insert(stream_id);
    return std::make_pair(stream_id, std::move(out));
  }

  // Applies decoded HEADERS fields to a response and signals completion.
  Result<void> apply_response_headers(std::uint64_t stream_id,
                                      const std::vector<HpackHeader>& fields) {
    auto parsed = parse_response_headers(fields);
    if (!parsed) return parsed.error();
    if (connect_streams.count(stream_id) != 0U) {
      // RFC 9114 section 4.4 / RFC 9220 section 4: a 2xx response turns the
      // stream into a bidirectional byte tunnel; no FIN is sent by the server.
      if (parsed.value().status >= 200 && parsed.value().status <= 299) {
        for (const auto& field : parsed.value().fields) {
          if (field.name == "transfer-encoding") {
            return Error(ErrorCode::kFormat,
                         "HTTP/3: 2xx CONNECT response must not use transfer-encoding");
          }
        }
        connect_established.insert(stream_id);
      }
    }
    responses[stream_id] = std::move(parsed.value());
    response_ready[stream_id] = true;
    return {};
  }

  // Retries previously blocked HEADERS sections now that insertions arrived.
  Result<void> retry_blocked_headers() {
    if (!dynamic_qpack()) return {};
    if (!blocked_headers.empty()) {
      std::map<std::uint64_t, std::string> remaining;
      for (auto& entry : blocked_headers) {
        auto decoded =
            qpack_decoder.decode_field_section(entry.second, entry.first);
        if (!decoded) return decoded.error();
        if (!decoded.value().has_value()) {
          remaining.emplace(entry.first, std::move(entry.second));
          continue;
        }
        auto applied =
            apply_response_headers(entry.first, decoded.value().value());
        if (!applied) return applied.error();
        auto flushed = drain_decoder_instructions();
        if (!flushed) return flushed.error();
      }
      blocked_headers = std::move(remaining);
    }
    // PUSH_PROMISE field sections are identified by the request stream ID
    // (RFC 9204 section 4.4.1) when emitting Section Acknowledgment.
    if (!blocked_push_promises.empty()) {
      std::map<std::uint64_t, std::pair<std::uint64_t, std::string>> remaining;
      for (auto& entry : blocked_push_promises) {
        auto decoded = qpack_decoder.decode_field_section(
            entry.second.second, entry.second.first);
        if (!decoded) return decoded.error();
        if (!decoded.value().has_value()) {
          remaining.emplace(entry.first, std::move(entry.second));
          continue;
        }
        auto applied = apply_push_promise_fields(entry.first,
                                                 entry.second.first,
                                                 decoded.value().value());
        if (!applied) return applied.error();
        auto flushed = drain_decoder_instructions();
        if (!flushed) return flushed.error();
      }
      blocked_push_promises = std::move(remaining);
    }
    // Push stream HEADERS are acknowledged by push stream ID.
    if (!blocked_push_headers.empty()) {
      std::map<std::uint64_t, std::pair<std::uint64_t, std::string>> remaining;
      for (auto& entry : blocked_push_headers) {
        auto decoded = qpack_decoder.decode_field_section(
            entry.second.second, entry.first);
        if (!decoded) return decoded.error();
        if (!decoded.value().has_value()) {
          remaining.emplace(entry.first, std::move(entry.second));
          continue;
        }
        auto applied = apply_pushed_response_headers(
            entry.second.first, entry.first, decoded.value().value());
        if (!applied) return applied.error();
        auto flushed = drain_decoder_instructions();
        if (!flushed) return flushed.error();
      }
      blocked_push_headers = std::move(remaining);
    }
    return {};
  }

  // Flushes Section Acknowledgment instructions queued by QpackDecoder onto
  // the QPACK decoder stream (stream 10) ahead of subsequent frames.
  Result<void> drain_decoder_instructions() {
    if (!dynamic_qpack()) return {};
    std::string queued = qpack_decoder.take_decoder_stream();
    if (queued.empty()) return {};
    qpack_decoder_stream_out.append(queued);
    auto flushed = flush_qpack_streams();
    if (!flushed) return flushed.error();
    pending_out.insert(pending_out.end(), flushed.value().begin(),
                       flushed.value().end());
    return {};
  }

  // RFC 9204 section 4.4.2: emit Stream Cancellation for a request stream that
  // will not be processed further, and drop its local state.
  Result<void> queue_cancel_stream(std::uint64_t stream_id) {
    if (!dynamic_qpack()) return {};
    auto cancelled = qpack_decoder.cancel_stream(stream_id);
    if (!cancelled) return cancelled.error();
    blocked_headers.erase(stream_id);
    responses.erase(stream_id);
    response_ready.erase(stream_id);
    connect_streams.erase(stream_id);
    connect_established.erase(stream_id);
    connect_data.erase(stream_id);
    local_fin_streams.erase(stream_id);
    return drain_decoder_instructions();
  }

  Result<void> consume_qpack_encoder_stream(std::uint64_t stream_id) {
    auto& buf = stream_buffers[stream_id];
    std::size_t consumed = 0U;
    auto instructions = qpack_decode_encoder_stream_prefix(buf, &consumed);
    if (!instructions) return instructions.error();
    if (consumed == 0U) return {};
    const std::string segment = buf.substr(0U, consumed);
    buf.erase(0U, consumed);
    auto insertions = qpack_decoder.receive_encoder_stream(segment);
    if (!insertions) return insertions.error();
    if (insertions.value() > 0U) {
      auto ack = qpack_encode_decoder_instruction(
          {QpackDecoderOpcode::kInsertCountIncrement, insertions.value()});
      if (!ack) return ack.error();
      qpack_decoder_stream_out.append(ack.value());
      auto flushed = flush_qpack_streams();
      if (!flushed) return flushed.error();
      pending_out.insert(pending_out.end(), flushed.value().begin(),
                         flushed.value().end());
      auto retried = retry_blocked_headers();
      if (!retried) return retried.error();
    }
    return {};
  }

  Result<void> consume_qpack_decoder_stream(std::uint64_t stream_id) {
    auto& buf = stream_buffers[stream_id];
    std::size_t consumed = 0U;
    auto instructions = qpack_decode_decoder_stream_prefix(buf, &consumed);
    if (!instructions) return instructions.error();
    if (consumed == 0U) return {};
    const std::string segment = buf.substr(0U, consumed);
    buf.erase(0U, consumed);
    return qpack_encoder.receive_decoder_stream(segment);
  }

  // RFC 9114 section 7.2.3 / RFC 9204 section 4.4.2: drops push state and
  // abandons reading the associated push stream (emitting Stream Cancellation
  // when dynamic QPACK is active).
  Result<void> drop_push(std::uint64_t push_id) {
    push_promises.erase(push_id);
    push_associated_requests.erase(push_id);
    pushes.erase(push_id);
    push_stream_fin.erase(push_id);
    blocked_push_promises.erase(push_id);
    auto it = push_id_to_stream.find(push_id);
    if (it == push_id_to_stream.end()) return {};
    const std::uint64_t stream_id = it->second;
    push_id_to_stream.erase(it);
    push_stream_to_id.erase(stream_id);
    blocked_push_headers.erase(stream_id);
    abandoned_push_streams.insert(stream_id);
    stream_buffers.erase(stream_id);
    if (!dynamic_qpack()) return {};
    auto cancelled = qpack_decoder.cancel_stream(stream_id);
    if (!cancelled) return cancelled.error();
    return drain_decoder_instructions();
  }

  Result<void> apply_push_promise_fields(
      std::uint64_t push_id, std::uint64_t request_stream_id,
      const std::vector<HpackHeader>& fields) {
    Http3Request parsed;
    auto ok = apply_request_fields(fields, options, &parsed);
    if (!ok) return ok;
    if (parsed.method == "CONNECT" || !parsed.protocol.empty()) {
      return Error(ErrorCode::kFormat,
                   "HTTP/3: CONNECT cannot be pushed");
    }
    auto existing = push_promises.find(push_id);
    if (existing != push_promises.end()) {
      // RFC 9114 section 7.2.5: repeated promises must carry identical fields.
      if (!same_headers(existing->second, fields)) {
        return Error(ErrorCode::kFormat,
                     "HTTP/3: mismatched repeated PUSH_PROMISE fields");
      }
    } else {
      push_promises[push_id] = fields;
    }
    auto& associated = push_associated_requests[push_id];
    if (std::find(associated.begin(), associated.end(), request_stream_id) ==
        associated.end()) {
      associated.push_back(request_stream_id);
    }
    for (const auto& field : fields) {
      if (field.name == "priority") {
        auto priority = http3_decode_priority_field(field.value);
        if (!priority) return priority.error();
        push_priorities[push_id] = std::move(priority).take();
        break;
      }
    }
    Http3PushResponse& push = pushes[push_id];
    push.push_id = push_id;
    push.request = std::move(parsed);
    push.associated_request_streams = associated;
    return {};
  }

  Result<void> handle_push_promise(std::uint64_t request_stream_id,
                                   const Http3Frame& frame) {
    auto decoded = http3_decode_push_promise(frame.payload);
    if (!decoded) return decoded.error();
    const std::uint64_t push_id = decoded.value().first;
    const std::string_view section = decoded.value().second;
    if (!client_max_push_id.has_value() ||
        push_id > client_max_push_id.value()) {
      return Error(ErrorCode::kFormat, "HTTP/3: PUSH_PROMISE exceeds MAX_PUSH_ID");
    }
    if (section.size() > options.max_field_section_size) {
      return Error(ErrorCode::kFormat, "HTTP/3: field section too large");
    }
    if (dynamic_qpack()) {
      auto fields = qpack_decoder.decode_field_section(section, request_stream_id);
      if (!fields) return fields.error();
      if (!fields.value().has_value()) {
        if (blocked_push_promises.count(push_id) == 0U &&
            blocked_headers.size() + blocked_push_promises.size() >=
                options.qpack_blocked_streams) {
          return Error(ErrorCode::kFormat,
                       "HTTP/3: QPACK blocked streams limit exceeded");
        }
        blocked_push_promises[push_id] =
            std::make_pair(request_stream_id, std::string(section));
        return {};
      }
      auto applied = apply_push_promise_fields(push_id, request_stream_id,
                                               fields.value().value());
      if (!applied) return applied.error();
      return drain_decoder_instructions();
    }
    auto fields = parse_header_fields(section);
    return apply_push_promise_fields(push_id, request_stream_id, fields);
  }

  Result<void> apply_pushed_response_headers(
      std::uint64_t push_id, std::uint64_t stream_id,
      const std::vector<HpackHeader>& fields) {
    (void)stream_id;
    auto parsed = parse_response_headers(fields);
    if (!parsed) return parsed.error();
    Http3PushResponse& push = pushes[push_id];
    push.response.status = parsed.value().status;
    push.response.fields = std::move(parsed.value().fields);
    return {};
  }

  Result<void> handle_push_frame(std::uint64_t push_id,
                                 std::uint64_t stream_id,
                                 const Http3Frame& frame) {
    if (frame.type == static_cast<std::uint64_t>(Http3FrameType::kHeaders)) {
      if (frame.payload.size() > options.max_field_section_size) {
        return Error(ErrorCode::kFormat, "HTTP/3: field section too large");
      }
      if (dynamic_qpack()) {
        auto fields =
            qpack_decoder.decode_field_section(frame.payload, stream_id);
        if (!fields) return fields.error();
        if (!fields.value().has_value()) {
          if (blocked_headers.size() + blocked_push_promises.size() +
                  blocked_push_headers.size() >=
              options.qpack_blocked_streams) {
            return Error(ErrorCode::kFormat,
                         "HTTP/3: QPACK blocked streams limit exceeded");
          }
          blocked_push_headers[stream_id] =
              std::make_pair(push_id, frame.payload);
          return {};
        }
        auto applied = apply_pushed_response_headers(
            push_id, stream_id, fields.value().value());
        if (!applied) return applied.error();
        return drain_decoder_instructions();
      }
      auto fields = parse_header_fields(frame.payload);
      return apply_pushed_response_headers(push_id, stream_id, fields);
    }
    if (frame.type == static_cast<std::uint64_t>(Http3FrameType::kData)) {
      std::string& body = pushes[push_id].response.body;
      if (body.size() + frame.payload.size() > options.max_response_body) {
        return Error(ErrorCode::kFormat, "HTTP/3: pushed response body too large");
      }
      body.append(frame.payload);
      return {};
    }
    return Error(ErrorCode::kFormat, "HTTP/3: unexpected frame on push stream");
  }

  Result<void> handle_control_frame(const Http3Frame& frame) {
    if (frame.type == static_cast<std::uint64_t>(Http3FrameType::kSettings)) {
      if (peer_settings.has_value()) {
        return Error(ErrorCode::kFormat, "HTTP/3: duplicate SETTINGS");
      }
      auto settings = http3_decode_settings(frame.payload);
      if (!settings) return settings.error();
      auto applied = apply_peer_qpack_settings(qpack_encoder, settings.value());
      if (!applied) return applied;
      for (const auto& entry : settings.value()) {
        if (entry.first == kHttp3SettingEnableConnectProtocol &&
            entry.second == 1U) {
          peer_enable_connect_protocol = true;
        } else if (entry.first == kHttp3SettingH3Datagram &&
                   entry.second == 1U) {
          peer_enable_datagram = true;
        }
      }
      peer_settings = std::move(settings.value());
      return {};
    }
    if (frame.type == static_cast<std::uint64_t>(Http3FrameType::kGoaway)) {
      auto id = http3_decode_goaway(frame.payload);
      if (!id) return id.error();
      if (peer_goaway_id.has_value() && id.value() > peer_goaway_id.value()) {
        return Error(ErrorCode::kFormat, "HTTP/3: GOAWAY ID must not increase");
      }
      peer_goaway_id = id.value();
      // RFC 9114 section 5.2: stop opening new requests and let in-flight
      // exchanges drain when configured for automatic graceful shutdown.
      if (options.shutdown_grace_ms > 0 &&
          shutdown_phase == Http3ShutdownPhase::kActive) {
        shutdown_phase = Http3ShutdownPhase::kDraining;
        if (current_now_ms >= 0) {
          shutdown_deadline_ms = current_now_ms + options.shutdown_grace_ms;
        }
      }
      return {};
    }
    if (frame.type == static_cast<std::uint64_t>(Http3FrameType::kCancelPush)) {
      auto id = http3_decode_cancel_push(frame.payload);
      if (!id) return id.error();
      if (!client_max_push_id.has_value() ||
          id.value() > client_max_push_id.value()) {
        return Error(ErrorCode::kFormat,
                     "HTTP/3: CANCEL_PUSH exceeds MAX_PUSH_ID");
      }
      return drop_push(id.value());
    }
    if (frame.type == static_cast<std::uint64_t>(Http3FrameType::kPushPromise) ||
        frame.type == static_cast<std::uint64_t>(Http3FrameType::kMaxPushId) ||
        frame.type == static_cast<std::uint64_t>(Http3FrameType::kData) ||
        frame.type == static_cast<std::uint64_t>(Http3FrameType::kHeaders)) {
      return Error(ErrorCode::kFormat,
                   "HTTP/3: frame unexpected on client control stream");
    }
    return {};
  }

  Result<void> consume_stream(std::uint64_t stream_id) {
    auto data = read_on_stream(stream_id);
    if (!data) {
      return data.error().is(ErrorCode::kNotFound) ? Result<void>{}
                                                   : data.error();
    }
    auto& buf = stream_buffers[stream_id];
    buf.append(data.value().data);
    if (data.value().fin) stream_fin[stream_id] = true;
    if (abandoned_push_streams.count(stream_id) != 0U) {
      buf.clear();
      return {};
    }

    // Unidirectional streams start with a stream-type varint.
    if (is_control_stream(stream_id) && !stream_type_seen[stream_id]) {
      if (buf.empty()) return {};
      auto type = quic_decode_varint(buf);
      if (!type) return type.error();
      const std::uint64_t stream_type = type.value().first;
      if (stream_type == kHttp3PushStreamType) {
        // RFC 9114 section 6.2.2: Stream Type 0x01 followed by Push ID (i).
        auto push_id = quic_decode_varint(
            std::string_view(buf).substr(type.value().second));
        if (!push_id) return {};
        stream_type_seen[stream_id] = true;
        stream_types[stream_id] = stream_type;
        buf.erase(0U, type.value().second + push_id.value().second);
        const std::uint64_t id = push_id.value().first;
        if (!client_max_push_id.has_value() ||
            id > client_max_push_id.value()) {
          return Error(ErrorCode::kFormat,
                       "HTTP/3: push stream exceeds MAX_PUSH_ID");
        }
        if (push_id_to_stream.count(id) != 0U) {
          return Error(ErrorCode::kFormat, "HTTP/3: duplicate push stream ID");
        }
        push_stream_to_id[stream_id] = id;
        push_id_to_stream[id] = stream_id;
        if (stream_fin[stream_id]) push_stream_fin[id] = true;
      } else {
        stream_type_seen[stream_id] = true;
        stream_types[stream_id] = stream_type;
        buf.erase(0U, type.value().second);
        if (stream_type != kHttp3ControlStreamType &&
            !(dynamic_qpack() &&
              (stream_type == kQpackEncoderStreamType ||
               stream_type == kQpackDecoderStreamType))) {
          // Unknown stream type: discard the stream without a connection error.
          stream_buffers.erase(stream_id);
          return {};
        }
      }
    }

    if (is_control_stream(stream_id)) {
      const std::uint64_t type =
          stream_types.count(stream_id) != 0U ? stream_types[stream_id]
                                              : kHttp3ControlStreamType;
      if (type == kQpackEncoderStreamType) {
        return consume_qpack_encoder_stream(stream_id);
      }
      if (type == kQpackDecoderStreamType) {
        return consume_qpack_decoder_stream(stream_id);
      }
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
      auto push_it = push_stream_to_id.find(stream_id);
      if (push_it != push_stream_to_id.end()) {
        push_stream_fin[push_it->second] = true;
      }
      stream_buffers.erase(stream_id);
    }
    return {};
  }

  Result<void> handle_frame(std::uint64_t stream_id, const Http3Frame& frame) {
    auto push_it = push_stream_to_id.find(stream_id);
    if (push_it != push_stream_to_id.end()) {
      return handle_push_frame(push_it->second, stream_id, frame);
    }
    // RFC 9218 section 4.1: servers MUST NOT send PRIORITY_UPDATE; clients
    // treat either variant as H3_FRAME_UNEXPECTED on any stream.
    if (frame.type ==
            static_cast<std::uint64_t>(Http3FrameType::kPriorityUpdateRequest) ||
        frame.type ==
            static_cast<std::uint64_t>(Http3FrameType::kPriorityUpdatePush)) {
      return Error(ErrorCode::kFormat,
                   "HTTP/3: PRIORITY_UPDATE received by client (H3_FRAME_UNEXPECTED)");
    }
    if (is_control_stream(stream_id)) return handle_control_frame(frame);
    if (frame.type == static_cast<std::uint64_t>(Http3FrameType::kPushPromise)) {
      return handle_push_promise(stream_id, frame);
    }
    if (frame.type == static_cast<std::uint64_t>(Http3FrameType::kMaxPushId) ||
        frame.type == static_cast<std::uint64_t>(Http3FrameType::kCancelPush)) {
      return Error(ErrorCode::kFormat,
                   "HTTP/3: push control frame on request stream");
    }
    if (frame.type == static_cast<std::uint64_t>(Http3FrameType::kHeaders)) {
      if (frame.payload.size() > options.max_field_section_size) {
        return Error(ErrorCode::kFormat, "HTTP/3: field section too large");
      }
      if (dynamic_qpack()) {
        auto decoded =
            qpack_decoder.decode_field_section(frame.payload, stream_id);
        if (!decoded) return decoded.error();
        if (!decoded.value().has_value()) {
          if (blocked_headers.count(stream_id) == 0U &&
              blocked_headers.size() >= options.qpack_blocked_streams) {
            return Error(ErrorCode::kFormat,
                         "HTTP/3: QPACK blocked streams limit exceeded");
          }
          blocked_headers[stream_id] = frame.payload;
          return {};
        }
        auto applied =
            apply_response_headers(stream_id, decoded.value().value());
        if (!applied) return applied;
        return drain_decoder_instructions();
      }
      auto fields = parse_header_fields(frame.payload);
      return apply_response_headers(stream_id, fields);
    }
    if (frame.type == static_cast<std::uint64_t>(Http3FrameType::kData)) {
      if (connect_established.count(stream_id) != 0U) {
        std::string& tunnel = connect_data[stream_id];
        if (tunnel.size() + frame.payload.size() > options.max_response_body) {
          return Error(ErrorCode::kFormat, "HTTP/3: CONNECT tunnel buffer too large");
        }
        tunnel.append(frame.payload);
        return {};
      }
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
  auto init = session.impl_->init_client_streams();
  if (!init) return init.error();
  return session;
}

Result<Http3Session> Http3Session::create_with_transport(
    Http3StreamTransport transport, Http3SessionOptions options) {
  if (!transport.write_stream || !transport.read_stream ||
      !transport.inbound_streams) {
    return Error(ErrorCode::kInvalidArgument,
                 "HTTP/3: incomplete external stream transport");
  }
  Http3Session session;
  session.impl_ =
      std::make_unique<Impl>(std::move(options), std::move(transport));
  auto init = session.impl_->init_client_streams();
  if (!init) return init.error();
  return session;
}

Result<std::string> Http3Session::client_control_stream(
    const Http3SessionOptions& options) {
  std::vector<std::pair<std::uint64_t, std::uint64_t>> settings_values{
      {kHttp3SettingMaxFieldSectionSize, options.max_field_section_size}};
  if (options.qpack_max_table_capacity > 0U) {
    settings_values.emplace_back(kHttp3SettingQpackMaxTableCapacity,
                                 options.qpack_max_table_capacity);
    settings_values.emplace_back(kHttp3SettingQpackBlockedStreams,
                                 options.qpack_blocked_streams);
  }
  if (options.enable_datagram) {
    settings_values.emplace_back(kHttp3SettingH3Datagram, 1U);
  }
  Http3Frame settings;
  settings.type = static_cast<std::uint64_t>(Http3FrameType::kSettings);
  auto payload = http3_encode_settings(settings_values);
  if (!payload) return payload.error();
  settings.payload = std::move(payload.value());
  std::vector<Http3Frame> frames;
  frames.push_back(std::move(settings));
  if (options.max_push_id.has_value()) {
    auto max_push = http3_encode_max_push_id(options.max_push_id.value());
    if (!max_push) return max_push.error();
    frames.push_back(std::move(max_push.value()));
  }
  return http3_encode_control_stream(frames);
}

Result<std::vector<std::string>> Http3Session::submit(
    const Http3Request& request) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3: no session");
  if (request.method == "CONNECT") {
    auto opened = impl_->open_connect(request.authority, request.protocol,
                                      request.fields);
    if (!opened) return opened.error();
    std::vector<std::string> out = std::move(opened.value().second);
    if (!request.body.empty()) {
      auto sent = send_connect_data(opened.value().first, request.body);
      if (!sent) return sent.error();
      out.insert(out.end(), sent.value().begin(), sent.value().end());
    }
    return out;
  }
  if (impl_->peer_goaway_id.has_value() &&
      impl_->next_bidi >= impl_->peer_goaway_id.value()) {
    return Error(ErrorCode::kInvalidState, "HTTP/3: peer GOAWAY blocks new streams");
  }
  if (impl_->shutdown_phase == Http3ShutdownPhase::kClosed) {
    return Error(ErrorCode::kInvalidState, "HTTP/3: connection is closed");
  }
  if (impl_->is_closed()) {
    return Error(ErrorCode::kInvalidState, "HTTP/3: connection is closed");
  }
  auto headers = http3_encode_request_headers(
      request.method, request.scheme, request.authority, request.path,
      request.fields, request.protocol);
  if (!headers) return headers.error();
  std::string qpack_section;
  std::vector<std::string> out;
  const std::uint64_t stream_id = impl_->next_bidi;
  if (impl_->dynamic_qpack()) {
    auto encoded =
        impl_->qpack_encoder.encode_field_section(headers.value(), stream_id);
    if (!encoded) return encoded.error();
    impl_->qpack_encoder_stream_out.append(encoded.value().encoder_stream);
    qpack_section = std::move(encoded.value().field_section);
    auto flushed = impl_->flush_qpack_streams();
    if (!flushed) return flushed.error();
    // QPACK encoder-stream instructions precede the HEADERS field section.
    out.insert(out.end(), flushed.value().begin(), flushed.value().end());
  } else {
    auto encoded = qpack_encode_field_section(headers.value());
    if (!encoded) return encoded.error();
    qpack_section = std::move(encoded.value());
  }
  std::string payload = http3_encode_frame(
      {static_cast<std::uint64_t>(Http3FrameType::kHeaders),
       std::move(qpack_section)})
                            .value();
  if (!request.body.empty()) {
    payload.append(http3_encode_frame(
                       {static_cast<std::uint64_t>(Http3FrameType::kData),
                        request.body})
                       .value());
  }
  auto sent = impl_->external_transport
                  ? impl_->send_on_stream(stream_id, payload, true)
                  : impl_->connection.send_stream(stream_id, payload, true);
  if (!sent) return sent.error();
  impl_->next_bidi += 4U;
  impl_->submitted_streams.insert(stream_id);
  out.insert(out.end(), sent.value().begin(), sent.value().end());
  return out;
}

Result<std::uint64_t> Http3Session::submit_connect(
    std::string_view authority, std::string_view protocol,
    const std::vector<HpackHeader>& fields) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3: no session");
  auto opened = impl_->open_connect(authority, protocol, fields);
  if (!opened) return opened.error();
  // Owned-QUIC mode returns datagrams from open_connect(); keep them in
  // pending_out so drain() delivers them to the caller.
  impl_->pending_out.insert(impl_->pending_out.end(),
                            opened.value().second.begin(),
                            opened.value().second.end());
  return opened.value().first;
}

Result<std::optional<Http3Response>> Http3Session::take_connect_response(
    std::uint64_t stream_id) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3: no session");
  if (impl_->connect_streams.count(stream_id) == 0U) {
    return Error(ErrorCode::kInvalidArgument, "HTTP/3: not a CONNECT stream");
  }
  if (!impl_->response_ready[stream_id]) {
    return std::optional<Http3Response>{};
  }
  const bool established = impl_->connect_established.count(stream_id) != 0U;
  if (!established && !impl_->stream_fin[stream_id]) {
    return std::optional<Http3Response>{};
  }
  Http3Response result = std::move(impl_->responses[stream_id]);
  impl_->responses.erase(stream_id);
  impl_->response_ready.erase(stream_id);
  return std::optional<Http3Response>(std::move(result));
}

Result<std::vector<std::string>> Http3Session::send_connect_data(
    std::uint64_t stream_id, std::string_view data, bool fin) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3: no session");
  if (impl_->connect_established.count(stream_id) == 0U) {
    return Error(ErrorCode::kInvalidState,
                 "HTTP/3: CONNECT tunnel is not established");
  }
  // FIN is directional in RFC 9000: receiving the peer's FIN must not prevent
  // sending our own FIN on the opposite half of the tunnel.
  if (impl_->local_fin_streams.count(stream_id) != 0U) {
    return Error(ErrorCode::kInvalidState, "HTTP/3: CONNECT stream is closed");
  }
  if (impl_->is_closed()) {
    return Error(ErrorCode::kInvalidState, "HTTP/3: connection is closed");
  }
  std::string payload;
  if (!data.empty()) {
    auto frame = http3_encode_frame(
        {static_cast<std::uint64_t>(Http3FrameType::kData), std::string(data)});
    if (!frame) return frame.error();
    payload = std::move(frame.value());
  }
  auto sent = impl_->send_on_stream(stream_id, payload, fin);
  if (!sent) return sent.error();
  if (fin) impl_->local_fin_streams.insert(stream_id);
  return sent;
}

std::string Http3Session::take_connect_data(std::uint64_t stream_id) {
  if (!impl_) return {};
  auto it = impl_->connect_data.find(stream_id);
  if (it == impl_->connect_data.end()) return {};
  std::string out = std::move(it->second);
  impl_->connect_data.erase(it);
  return out;
}

Result<std::vector<std::string>> Http3Session::finish_connect(
    std::uint64_t stream_id) {
  return send_connect_data(stream_id, {}, true);
}

bool Http3Session::connect_closed(std::uint64_t stream_id) const noexcept {
  if (!impl_) return false;
  auto it = impl_->stream_fin.find(stream_id);
  return it != impl_->stream_fin.end() && it->second;
}

Result<std::vector<std::string>> Http3Session::increase_max_push_id(
    std::uint64_t max_push_id) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3: no session");
  if (impl_->client_max_push_id.has_value() &&
      max_push_id < impl_->client_max_push_id.value()) {
    return Error(ErrorCode::kInvalidArgument,
                 "HTTP/3: MAX_PUSH_ID must not decrease");
  }
  if (impl_->is_closed()) {
    return Error(ErrorCode::kInvalidState, "HTTP/3: connection is closed");
  }
  auto frame = http3_encode_max_push_id(max_push_id);
  if (!frame) return frame.error();
  auto encoded = http3_encode_frame(frame.value());
  if (!encoded) return encoded.error();
  auto sent = impl_->send_on_stream(Impl::kClientControlStreamId,
                                    encoded.value(), false);
  if (!sent) return sent.error();
  impl_->client_max_push_id = max_push_id;
  std::vector<std::string> out;
  out.insert(out.end(), impl_->pending_out.begin(), impl_->pending_out.end());
  impl_->pending_out.clear();
  out.insert(out.end(), sent.value().begin(), sent.value().end());
  return out;
}

Result<std::vector<std::string>> Http3Session::cancel_push(
    std::uint64_t push_id) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3: no session");
  if (impl_->push_promises.count(push_id) == 0U) {
    return Error(ErrorCode::kInvalidArgument, "HTTP/3: unknown push ID");
  }
  if (impl_->is_closed()) {
    return Error(ErrorCode::kInvalidState, "HTTP/3: connection is closed");
  }
  auto frame = http3_encode_cancel_push(push_id);
  if (!frame) return frame.error();
  auto encoded = http3_encode_frame(frame.value());
  if (!encoded) return encoded.error();
  auto sent = impl_->send_on_stream(Impl::kClientControlStreamId,
                                    encoded.value(), false);
  if (!sent) return sent.error();
  auto dropped = impl_->drop_push(push_id);
  if (!dropped) return dropped.error();
  std::vector<std::string> out;
  out.insert(out.end(), impl_->pending_out.begin(), impl_->pending_out.end());
  impl_->pending_out.clear();
  out.insert(out.end(), sent.value().begin(), sent.value().end());
  return out;
}

Result<std::optional<Http3PushResponse>> Http3Session::take_push_response(
    std::uint64_t push_id) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3: no session");
  if (impl_->push_promises.count(push_id) == 0U ||
      !impl_->push_stream_fin[push_id]) {
    return std::optional<Http3PushResponse>{};
  }
  Http3PushResponse result = std::move(impl_->pushes[push_id]);
  impl_->pushes.erase(push_id);
  impl_->push_promises.erase(push_id);
  impl_->push_associated_requests.erase(push_id);
  impl_->push_stream_fin.erase(push_id);
  impl_->blocked_push_promises.erase(push_id);
  auto it = impl_->push_id_to_stream.find(push_id);
  if (it != impl_->push_id_to_stream.end()) {
    const std::uint64_t stream_id = it->second;
    impl_->push_id_to_stream.erase(it);
    impl_->push_stream_to_id.erase(stream_id);
    impl_->blocked_push_headers.erase(stream_id);
  }
  return std::optional<Http3PushResponse>(std::move(result));
}

std::vector<std::uint64_t> Http3Session::pending_push_ids() const noexcept {
  std::vector<std::uint64_t> out;
  if (!impl_) return out;
  for (const auto& entry : impl_->push_promises) {
    if (impl_->push_stream_fin[entry.first]) out.push_back(entry.first);
  }
  return out;
}

std::vector<std::uint64_t> Http3Session::promised_push_ids() const noexcept {
  std::vector<std::uint64_t> out;
  if (!impl_) return out;
  for (const auto& entry : impl_->push_promises) out.push_back(entry.first);
  return out;
}

bool Http3Session::datagram_enabled() const noexcept {
  return impl_ && impl_->datagram_enabled();
}

Result<std::vector<std::string>> Http3Session::send_datagram(
    std::uint64_t stream_id, std::string_view payload) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3: no session");
  if (!impl_->datagram_enabled()) {
    return Error(ErrorCode::kInvalidState,
                 "HTTP/3: HTTP Datagrams are not negotiated");
  }
  if (stream_id % 4U != 0U || stream_id / 4U > kHttp3MaxQuarterStreamId) {
    return Error(ErrorCode::kInvalidArgument,
                 "HTTP/3: datagram requires a client bidi stream");
  }
  // RFC 9297 section 2.1: do not send unless our send side is open.
  if (stream_id >= impl_->next_bidi ||
      impl_->local_fin_streams.count(stream_id) != 0U) {
    return Error(ErrorCode::kInvalidState,
                 "HTTP/3: datagram stream send side is closed");
  }
  Http3Datagram datagram;
  datagram.quarter_stream_id = stream_id / 4U;
  datagram.payload.assign(payload);
  auto encoded = http3_encode_datagram(datagram);
  if (!encoded) return encoded.error();
  return impl_->write_datagram_raw(encoded.value());
}

Result<std::size_t> Http3Session::receive_datagram(std::string_view data) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3: no session");
  std::vector<std::string> pending{std::string(data)};
  return consume_http3_datagrams(
      pending, impl_->options, impl_->peer_enable_datagram,
      [this](std::uint64_t id) { auto it = impl_->stream_fin.find(id); return it != impl_->stream_fin.end() && it->second; },
      &impl_->rx_datagrams);
}

Result<std::vector<Http3Datagram>> Http3Session::take_datagrams() {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3: no session");
  std::vector<Http3Datagram> out;
  out.swap(impl_->rx_datagrams);
  return out;
}

Result<std::vector<std::string>> Http3Session::set_priority(
    std::uint64_t stream_id, std::string_view priority_field_value) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3: no session");
  if (stream_id % 4U != 0U) {
    return Error(ErrorCode::kInvalidArgument,
                 "HTTP/3: PRIORITY_UPDATE requires a request stream ID");
  }
  auto parsed = http3_decode_priority_field(priority_field_value);
  if (!parsed) return parsed.error();
  auto frame = http3_encode_priority_update(
      static_cast<std::uint64_t>(Http3FrameType::kPriorityUpdateRequest),
      stream_id, priority_field_value);
  if (!frame) return frame.error();
  auto out = impl_->send_control_frame(frame.value());
  if (!out) return out.error();
  impl_->stream_priorities[stream_id] = std::move(parsed).take();
  return out;
}

Result<std::vector<std::string>> Http3Session::set_push_priority(
    std::uint64_t push_id, std::string_view priority_field_value) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3: no session");
  auto parsed = http3_decode_priority_field(priority_field_value);
  if (!parsed) return parsed.error();
  auto frame = http3_encode_priority_update(
      static_cast<std::uint64_t>(Http3FrameType::kPriorityUpdatePush), push_id,
      priority_field_value);
  if (!frame) return frame.error();
  auto out = impl_->send_control_frame(frame.value());
  if (!out) return out.error();
  impl_->push_priorities[push_id] = std::move(parsed).take();
  return out;
}

Http3Priority Http3Session::priority_for_stream(
    std::uint64_t stream_id) const noexcept {
  if (!impl_) return Http3Priority{};
  auto it = impl_->stream_priorities.find(stream_id);
  return it != impl_->stream_priorities.end() ? it->second : Http3Priority{};
}

Http3Priority Http3Session::priority_for_push(
    std::uint64_t push_id) const noexcept {
  if (!impl_) return Http3Priority{};
  auto it = impl_->push_priorities.find(push_id);
  return it != impl_->push_priorities.end() ? it->second : Http3Priority{};
}

Result<std::size_t> Http3Session::receive_packet(std::string_view packet,
                                                  std::int64_t now_ms) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3: no session");
  if (impl_->external_transport) return poll_streams();
  impl_->current_now_ms = now_ms;
  auto frames = impl_->connection.receive_packet(packet, now_ms);
  if (!frames) return frames.error();
  auto datagrams = impl_->consume_datagrams();
  if (!datagrams) return datagrams.error();
  auto ids = impl_->connection.inbound_streams();
  for (std::uint64_t stream_id : ids) {
    auto consumed = impl_->consume_stream(stream_id);
    if (!consumed) return consumed.error();
  }
  return frames.value() + datagrams.value();
}

Result<std::size_t> Http3Session::poll_streams() {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3: no session");
  return impl_->poll_inbound_streams();
}

void Http3Session::set_next_bidi_stream_id(std::uint64_t stream_id) noexcept {
  if (impl_ && stream_id % 4U == 0U) impl_->next_bidi = stream_id;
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
  impl_->submitted_streams.erase(stream_id);
  return std::optional<Http3Response>(std::move(result));
}

Result<std::vector<std::string>> Http3Session::cancel_stream(
    std::uint64_t stream_id) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3: no session");
  auto queued = impl_->queue_cancel_stream(stream_id);
  if (!queued) return queued.error();
  impl_->submitted_streams.erase(stream_id);
  std::vector<std::string> out;
  out.swap(impl_->pending_out);
  return out;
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
  if (impl_->shutdown_phase == Http3ShutdownPhase::kDraining) {
    const bool expired = impl_->shutdown_deadline_ms.has_value() &&
                         now_ms >= impl_->shutdown_deadline_ms.value();
    if (expired || impl_->in_flight_requests() == 0U) {
      impl_->shutdown_timed_out_flag = expired;
      impl_->shutdown_close_error_code =
          expired ? kHttp3RequestCancelled : kHttp3NoError;
      impl_->shutdown_phase = Http3ShutdownPhase::kClosed;
      if (impl_->external_transport) {
        impl_->shutdown_complete_flag = true;
        return out;
      }
      auto closed = impl_->connection.close(
          impl_->shutdown_close_error_code,
          expired ? "graceful shutdown timeout" : "graceful shutdown", true);
      if (!closed) return closed.error();
      out.insert(out.end(), closed.value().begin(), closed.value().end());
      return out;
    }
  }
  if (impl_->external_transport) return out;
  if (!impl_->idle_timed_out_flag && impl_->connection.idle_timed_out(now_ms)) {
    impl_->idle_timed_out_flag = true;
    auto closed = impl_->connection.close(0U, "idle timeout", false);
    if (!closed) return closed.error();
    out.insert(out.end(), closed.value().begin(), closed.value().end());
  }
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

std::uint64_t Http3Session::qpack_known_received_count() const noexcept {
  if (!impl_ || !impl_->dynamic_qpack()) return 0U;
  return impl_->qpack_encoder.known_received_count();
}

Result<std::vector<std::string>> Http3Session::close(std::uint64_t error_code,
                                                      std::string_view reason) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3: no session");
  if (impl_->shutdown_phase == Http3ShutdownPhase::kDraining) {
    impl_->shutdown_phase = Http3ShutdownPhase::kClosed;
  }
  if (impl_->external_transport) return std::vector<std::string>{};
  return impl_->connection.close(error_code, reason, true);
}

std::optional<std::uint64_t> Http3Session::peer_goaway() const noexcept {
  return impl_ ? impl_->peer_goaway_id : std::optional<std::uint64_t>{};
}

std::vector<std::uint64_t> Http3Session::retryable_streams() const noexcept {
  std::vector<std::uint64_t> out;
  if (!impl_ || !impl_->peer_goaway_id.has_value()) return out;
  for (std::uint64_t id : impl_->submitted_streams) {
    if (id >= impl_->peer_goaway_id.value()) out.push_back(id);
  }
  return out;
}

Http3ShutdownPhase Http3Session::shutdown_phase() const noexcept {
  if (!impl_) return Http3ShutdownPhase::kClosed;
  if (impl_->shutdown_phase == Http3ShutdownPhase::kClosed ||
      impl_->is_closed()) {
    return Http3ShutdownPhase::kClosed;
  }
  return impl_->shutdown_phase;
}

bool Http3Session::shutdown_complete() const noexcept {
  return impl_ && impl_->shutdown_complete_flag;
}

bool Http3Session::shutdown_timed_out() const noexcept {
  return impl_ && impl_->shutdown_timed_out_flag;
}

std::uint64_t Http3Session::shutdown_close_error_code() const noexcept {
  return impl_ ? impl_->shutdown_close_error_code : kHttp3NoError;
}

bool Http3Session::connection_closed() const noexcept {
  return !impl_ || impl_->is_closed();
}

bool Http3Session::idle_timed_out() const noexcept {
  return impl_ && impl_->idle_timed_out_flag;
}

std::uint64_t Http3Session::close_error_code() const noexcept {
  return (impl_ && !impl_->external_transport)
             ? impl_->connection.close_error_code()
             : 0U;
}

std::string Http3Session::close_reason() const noexcept {
  return (impl_ && !impl_->external_transport)
             ? impl_->connection.close_reason()
             : std::string{};
}

// --------------------------- HTTP/3 Server Session -----------------------

namespace {

bool is_client_request_stream(std::uint64_t stream_id) {
  return (stream_id & 0x03U) == 0U;
}

Result<void> apply_request_fields(const std::vector<HpackHeader>& fields,
                                  const Http3SessionOptions& options,
                                  Http3Request* request) {
  Http3Request tmp;
  bool pseudo_phase = true;
  bool has_method = false;
  bool has_scheme = false;
  bool has_path = false;
  bool has_authority = false;
  bool has_protocol = false;
  for (const auto& field : fields) {
    if (field.name.empty()) {
      return Error(ErrorCode::kFormat, "HTTP/3: empty header name");
    }
    if (field.name[0] == ':') {
      if (!pseudo_phase) {
        return Error(ErrorCode::kFormat,
                     "HTTP/3: pseudo-header after regular header");
      }
      if (field.name == ":method") {
        if (has_method) return Error(ErrorCode::kFormat, "HTTP/3: duplicate :method");
        has_method = true;
        tmp.method = field.value;
      } else if (field.name == ":scheme") {
        if (has_scheme) return Error(ErrorCode::kFormat, "HTTP/3: duplicate :scheme");
        has_scheme = true;
        tmp.scheme = field.value;
      } else if (field.name == ":path") {
        if (has_path || field.value.empty()) {
          return Error(ErrorCode::kFormat, "HTTP/3: invalid :path");
        }
        has_path = true;
        tmp.path = field.value;
      } else if (field.name == ":authority") {
        if (has_authority) {
          return Error(ErrorCode::kFormat, "HTTP/3: duplicate :authority");
        }
        has_authority = true;
        tmp.authority = field.value;
      } else if (field.name == ":protocol") {
        if (has_protocol || field.value.empty()) {
          return Error(ErrorCode::kFormat, "HTTP/3: invalid :protocol");
        }
        has_protocol = true;
        tmp.protocol = field.value;
      } else {
        return Error(ErrorCode::kFormat, "HTTP/3: unsupported request pseudo-header");
      }
    } else {
      pseudo_phase = false;
      tmp.fields.push_back(field);
    }
  }
  if (!has_method) {
    return Error(ErrorCode::kFormat, "HTTP/3: missing :method");
  }
  if (tmp.method == "CONNECT") {
    // RFC 9114 section 4.4 and RFC 9220 section 4.
    if (has_scheme || has_path) {
      return Error(ErrorCode::kFormat,
                   "HTTP/3: CONNECT must not include :scheme or :path");
    }
    if (!has_authority || tmp.authority.empty()) {
      return Error(ErrorCode::kFormat, "HTTP/3: CONNECT requires :authority");
    }
    if (has_protocol && !options.enable_connect_protocol) {
      return Error(ErrorCode::kFormat, "HTTP/3: Extended CONNECT not enabled");
    }
  } else {
    if (has_protocol) {
      return Error(ErrorCode::kFormat, "HTTP/3: :protocol requires CONNECT");
    }
    if (!has_scheme || !has_path) {
      return Error(ErrorCode::kFormat, "HTTP/3: missing request pseudo-header");
    }
  }
  *request = std::move(tmp);
  return {};
}

}  // namespace

struct Http3ServerSession::Impl {
  static constexpr std::uint64_t kServerControlStreamId = 3U;
  static constexpr std::uint64_t kServerQpackEncoderStreamId = 7U;
  static constexpr std::uint64_t kServerQpackDecoderStreamId = 11U;

  QuicConnection connection;
  Http3StreamTransport transport;
  bool external_transport = false;
  Http3SessionOptions options;
  std::map<std::uint64_t, std::string> stream_buffers;
  std::map<std::uint64_t, bool> stream_fin;
  std::map<std::uint64_t, bool> stream_type_seen;
  std::map<std::uint64_t, std::uint64_t> stream_types;
  std::set<std::uint64_t> discarded_streams;

  std::map<std::uint64_t, Http3Request> requests;
  std::map<std::uint64_t, bool> request_headers_ready;
  std::map<std::uint64_t, std::string> blocked_headers;
  std::set<std::uint64_t> received_requests;
  std::set<std::uint64_t> responded_streams;
  std::set<std::uint64_t> ignored_streams;
  // RFC 9114 section 4.4 / RFC 9220 CONNECT tunnel state.
  std::set<std::uint64_t> connect_streams;
  std::set<std::uint64_t> connect_accepted;
  std::set<std::uint64_t> local_fin_streams;
  std::map<std::uint64_t, std::string> connect_data;
  bool peer_enable_connect_protocol = false;
  // RFC 9297 HTTP Datagram state (server side).
  bool peer_enable_datagram = false;
  std::vector<Http3Datagram> rx_datagrams;
  bool datagram_enabled() const noexcept {
    return options.enable_datagram && peer_enable_datagram;
  }
  Result<std::vector<std::string>> write_datagram_raw(std::string_view data) {
    if (external_transport) {
      if (!transport.write_datagram) {
        return Error(ErrorCode::kInvalidState,
                     "HTTP/3: transport has no datagram writer");
      }
      return transport.write_datagram(data);
    }
    return connection.send_datagram(data);
  }
  Result<std::size_t> consume_datagrams() {
    std::vector<std::string> pending;
    if (external_transport) {
      if (transport.take_datagrams) pending = transport.take_datagrams();
    } else {
      auto raw = connection.take_datagrams();
      if (!raw) return raw.error();
      pending = std::move(raw.value());
    }
    return consume_http3_datagrams(
        pending, options, peer_enable_datagram,
        [this](std::uint64_t id) {
          auto it = stream_fin.find(id);
          return it != stream_fin.end() && it->second;
        },
        &rx_datagrams);
  }
  // RFC 9114 server push state (server side).
  struct PushState {
    std::vector<HpackHeader> request_fields;
    std::vector<std::uint64_t> associated_request_streams;
    bool cancelled = false;
    bool fulfilled = false;
    std::uint64_t stream_id = 0U;
  };
  std::optional<std::uint64_t> client_max_push_id;
  std::uint64_t next_push_id = 0U;
  std::uint64_t next_push_stream_id = 15U;
  std::map<std::uint64_t, PushState> pushes;

  std::optional<std::vector<std::pair<std::uint64_t, std::uint64_t>>> peer_settings;
  std::optional<std::uint64_t> client_goaway_id;
  std::optional<std::uint64_t> sent_goaway_id;
  std::uint64_t client_next_bidi_stream_id = 0U;
  Http3ShutdownPhase shutdown_phase = Http3ShutdownPhase::kActive;
  std::optional<std::int64_t> shutdown_deadline_ms;
  std::uint64_t shutdown_timeout_error_code = kHttp3NoError;
  bool shutdown_complete_flag = false;
  bool shutdown_timed_out_flag = false;
  std::uint64_t shutdown_close_error_code = kHttp3NoError;
  std::vector<std::string> pending_out;
  // RFC 9218 priority state: request header / PUSH_PROMISE values plus buffered
  // latest client PRIORITY_UPDATEs for streams/pushes not yet opened.
  std::map<std::uint64_t, Http3Priority> stream_priorities;
  std::map<std::uint64_t, Http3Priority> push_priorities;
  std::map<std::uint64_t, Http3Priority> pending_stream_priorities;
  std::map<std::uint64_t, Http3Priority> pending_push_priorities;
  mutable std::uint64_t incremental_round_robin_cursor = 0U;
  bool idle_timed_out_flag = false;
  std::int64_t current_now_ms = -1;

  std::size_t draining_request_count() const noexcept {
    std::set<std::uint64_t> active;
    for (const auto& entry : requests) active.insert(entry.first);
    for (const auto& entry : blocked_headers) active.insert(entry.first);
    for (std::uint64_t id : received_requests) active.insert(id);
    std::size_t count = 0U;
    for (std::uint64_t id : active) {
      if (ignored_streams.count(id) != 0U ||
          responded_streams.count(id) != 0U) {
        continue;
      }
      // An accepted 2xx CONNECT tunnel stays in flight until our FIN is sent.
      if (connect_accepted.count(id) != 0U &&
          local_fin_streams.count(id) != 0U) {
        continue;
      }
      ++count;
    }
    return count;
  }

  QpackEncoder qpack_encoder;
  QpackDecoder qpack_decoder;
  std::string qpack_encoder_stream_out;
  std::string qpack_decoder_stream_out;
  bool encoder_stream_header_sent = false;
  bool decoder_stream_header_sent = false;

  Impl(QuicConnection c, Http3SessionOptions o)
      : connection(std::move(c)),
        options(std::move(o)),
        qpack_encoder(o.qpack_max_table_capacity),
        qpack_decoder(o.qpack_max_table_capacity) {}

  Impl(Http3SessionOptions o, Http3StreamTransport t)
      : transport(std::move(t)),
        external_transport(true),
        options(std::move(o)),
        qpack_encoder(o.qpack_max_table_capacity),
        qpack_decoder(o.qpack_max_table_capacity) {}

  bool dynamic_qpack() const noexcept {
    return options.qpack_max_table_capacity > 0U;
  }

  bool is_closed() const noexcept {
    if (external_transport) {
      return transport.is_closed ? transport.is_closed() : false;
    }
    return connection.closed();
  }

  Result<QuicStreamData> read_on_stream(std::uint64_t stream_id) {
    if (external_transport) return transport.read_stream(stream_id);
    return connection.read_stream(stream_id);
  }

  std::vector<std::uint64_t> inbound_stream_ids() const {
    if (external_transport) return transport.inbound_streams();
    return connection.inbound_streams();
  }

  Result<std::size_t> poll_inbound_streams() {
    auto datagrams = consume_datagrams();
    if (!datagrams) return datagrams.error();
    auto ids = inbound_stream_ids();
    for (std::uint64_t stream_id : ids) {
      auto consumed = consume_stream(stream_id);
      if (!consumed) return consumed.error();
    }
    return ids.size() + datagrams.value();
  }

  Result<std::vector<std::string>> send_on_stream(std::uint64_t stream_id,
                                                  std::string_view data,
                                                  bool fin = false) {
    if (data.empty() && !fin) return std::vector<std::string>{};
    if (external_transport) {
      auto wrote = transport.write_stream(stream_id, data, fin);
      if (!wrote) return wrote.error();
      return std::vector<std::string>{};
    }
    return connection.send_stream(stream_id, data, fin, current_now_ms);
  }

  Result<std::vector<std::string>> flush_qpack_streams() {
    std::vector<std::string> out;
    if (!dynamic_qpack()) return out;
    if (!qpack_encoder_stream_out.empty()) {
      std::string chunk;
      chunk.swap(qpack_encoder_stream_out);
      if (!encoder_stream_header_sent) {
        chunk.insert(0U, quic_encode_varint(kQpackEncoderStreamType).value());
        encoder_stream_header_sent = true;
      }
      auto sent = send_on_stream(kServerQpackEncoderStreamId, chunk, false);
      if (!sent) return sent.error();
      out.insert(out.end(), sent.value().begin(), sent.value().end());
    }
    if (!qpack_decoder_stream_out.empty()) {
      std::string chunk;
      chunk.swap(qpack_decoder_stream_out);
      if (!decoder_stream_header_sent) {
        chunk.insert(0U, quic_encode_varint(kQpackDecoderStreamType).value());
        decoder_stream_header_sent = true;
      }
      auto sent = send_on_stream(kServerQpackDecoderStreamId, chunk, false);
      if (!sent) return sent.error();
      out.insert(out.end(), sent.value().begin(), sent.value().end());
    }
    return out;
  }

  Result<void> drain_decoder_instructions() {
    if (!dynamic_qpack()) return {};
    std::string queued = qpack_decoder.take_decoder_stream();
    if (queued.empty()) return {};
    qpack_decoder_stream_out.append(queued);
    auto flushed = flush_qpack_streams();
    if (!flushed) return flushed.error();
    pending_out.insert(pending_out.end(), flushed.value().begin(),
                       flushed.value().end());
    return {};
  }

  // RFC 9204 section 4.4.2: emit Stream Cancellation for a request stream that
  // is being dropped (e.g. ignored after GOAWAY) and clear its local state.
  Result<void> queue_cancel_stream(std::uint64_t stream_id) {
    if (!dynamic_qpack()) return {};
    auto cancelled = qpack_decoder.cancel_stream(stream_id);
    if (!cancelled) return cancelled.error();
    blocked_headers.erase(stream_id);
    requests.erase(stream_id);
    request_headers_ready.erase(stream_id);
    received_requests.erase(stream_id);
    connect_streams.erase(stream_id);
    connect_accepted.erase(stream_id);
    connect_data.erase(stream_id);
    local_fin_streams.erase(stream_id);
    return drain_decoder_instructions();
  }

  Result<void> apply_request_headers(std::uint64_t stream_id,
                                     const std::vector<HpackHeader>& fields) {
    Http3Request parsed;
    auto ok = apply_request_fields(fields, options, &parsed);
    if (!ok) return ok;
    if (requests.count(stream_id) != 0U) {
      parsed.body = std::move(requests[stream_id].body);
    }
    if (parsed.method == "CONNECT") connect_streams.insert(stream_id);
    // RFC 9218 section 4.1: the end-to-end Priority header supplies the
    // initial priority; a client PRIORITY_UPDATE (buffered above) overrides it.
    for (const auto& field : fields) {
      if (field.name == "priority") {
        auto priority = http3_decode_priority_field(field.value);
        if (!priority) return priority.error();
        stream_priorities[stream_id] = std::move(priority).take();
        break;
      }
    }
    requests[stream_id] = std::move(parsed);
    request_headers_ready[stream_id] = true;
    received_requests.insert(stream_id);
    return {};
  }

  Result<void> retry_blocked_headers() {
    if (!dynamic_qpack() || blocked_headers.empty()) return {};
    std::map<std::uint64_t, std::string> remaining;
    for (auto& entry : blocked_headers) {
      auto decoded =
          qpack_decoder.decode_field_section(entry.second, entry.first);
      if (!decoded) return decoded.error();
      if (!decoded.value().has_value()) {
        remaining.emplace(entry.first, std::move(entry.second));
        continue;
      }
      auto applied = apply_request_headers(entry.first, decoded.value().value());
      if (!applied) return applied.error();
      auto flushed = drain_decoder_instructions();
      if (!flushed) return flushed.error();
    }
    blocked_headers = std::move(remaining);
    return {};
  }

  Result<void> consume_qpack_encoder_stream(std::uint64_t stream_id) {
    auto& buf = stream_buffers[stream_id];
    std::size_t consumed = 0U;
    auto instructions = qpack_decode_encoder_stream_prefix(buf, &consumed);
    if (!instructions) return instructions.error();
    if (consumed == 0U) return {};
    const std::string segment = buf.substr(0U, consumed);
    buf.erase(0U, consumed);
    auto insertions = qpack_decoder.receive_encoder_stream(segment);
    if (!insertions) return insertions.error();
    if (insertions.value() > 0U) {
      auto ack = qpack_encode_decoder_instruction(
          {QpackDecoderOpcode::kInsertCountIncrement, insertions.value()});
      if (!ack) return ack.error();
      qpack_decoder_stream_out.append(ack.value());
      auto flushed = flush_qpack_streams();
      if (!flushed) return flushed.error();
      pending_out.insert(pending_out.end(), flushed.value().begin(),
                         flushed.value().end());
      auto retried = retry_blocked_headers();
      if (!retried) return retried.error();
    }
    return {};
  }

  Result<void> consume_qpack_decoder_stream(std::uint64_t stream_id) {
    auto& buf = stream_buffers[stream_id];
    std::size_t consumed = 0U;
    auto instructions = qpack_decode_decoder_stream_prefix(buf, &consumed);
    if (!instructions) return instructions.error();
    if (consumed == 0U) return {};
    const std::string segment = buf.substr(0U, consumed);
    buf.erase(0U, consumed);
    return qpack_encoder.receive_decoder_stream(segment);
  }

  Result<void> init_server_streams() {
    std::vector<std::pair<std::uint64_t, std::uint64_t>> settings_values{
        {kHttp3SettingMaxFieldSectionSize, options.max_field_section_size}};
    if (dynamic_qpack()) {
      settings_values.emplace_back(kHttp3SettingQpackMaxTableCapacity,
                                   options.qpack_max_table_capacity);
      settings_values.emplace_back(kHttp3SettingQpackBlockedStreams,
                                   options.qpack_blocked_streams);
    }
    if (options.enable_connect_protocol) {
      settings_values.emplace_back(kHttp3SettingEnableConnectProtocol, 1U);
    }
    if (options.enable_datagram) {
      settings_values.emplace_back(kHttp3SettingH3Datagram, 1U);
    }
    Http3Frame settings;
    settings.type = static_cast<std::uint64_t>(Http3FrameType::kSettings);
    auto payload = http3_encode_settings(settings_values);
    if (!payload) return payload.error();
    settings.payload = std::move(payload.value());
    // Named vector avoids a GCC 15/16 -Wfree-nonheap-object false positive on
    // the temporary std::vector<Http3Frame> initializer-list argument.
    std::vector<Http3Frame> control_frames;
    control_frames.push_back(std::move(settings));
    auto control = http3_encode_control_stream(control_frames);
    if (!control) return control.error();
    auto sent = send_on_stream(kServerControlStreamId, control.value(), false);
    if (!sent) return sent.error();
    pending_out = std::move(sent.value());
    if (dynamic_qpack()) {
      auto encoded = qpack_encoder.set_capacity(options.qpack_max_table_capacity);
      if (!encoded) return encoded.error();
      qpack_encoder_stream_out.append(encoded.value());
      auto flushed = flush_qpack_streams();
      if (!flushed) return flushed.error();
      pending_out.insert(pending_out.end(), flushed.value().begin(),
                         flushed.value().end());
    }
    return {};
  }

  Result<void> handle_control_frame(const Http3Frame& frame) {
    if (frame.type == static_cast<std::uint64_t>(Http3FrameType::kSettings)) {
      if (peer_settings.has_value()) {
        return Error(ErrorCode::kFormat, "HTTP/3: duplicate SETTINGS");
      }
      auto settings = http3_decode_settings(frame.payload);
      if (!settings) return settings.error();
      auto applied = apply_peer_qpack_settings(qpack_encoder, settings.value());
      if (!applied) return applied;
      for (const auto& entry : settings.value()) {
        if (entry.first == kHttp3SettingEnableConnectProtocol &&
            entry.second == 1U) {
          peer_enable_connect_protocol = true;
        } else if (entry.first == kHttp3SettingH3Datagram &&
                   entry.second == 1U) {
          peer_enable_datagram = true;
        }
      }
      peer_settings = std::move(settings.value());
      return {};
    }
    if (frame.type == static_cast<std::uint64_t>(Http3FrameType::kGoaway)) {
      auto id = http3_decode_goaway(frame.payload);
      if (!id) return id.error();
      if (client_goaway_id.has_value() && id.value() > client_goaway_id.value()) {
        return Error(ErrorCode::kFormat, "HTTP/3: GOAWAY ID must not increase");
      }
      client_goaway_id = id.value();
      return {};
    }
    if (frame.type == static_cast<std::uint64_t>(Http3FrameType::kMaxPushId)) {
      auto id = http3_decode_max_push_id(frame.payload);
      if (!id) return id.error();
      if (client_max_push_id.has_value() &&
          id.value() < client_max_push_id.value()) {
        return Error(ErrorCode::kFormat, "HTTP/3: MAX_PUSH_ID must not decrease");
      }
      client_max_push_id = id.value();
      return {};
    }
    if (frame.type == static_cast<std::uint64_t>(Http3FrameType::kCancelPush)) {
      auto id = http3_decode_cancel_push(frame.payload);
      if (!id) return id.error();
      if (!client_max_push_id.has_value() ||
          id.value() > client_max_push_id.value()) {
        return Error(ErrorCode::kFormat,
                     "HTTP/3: CANCEL_PUSH exceeds MAX_PUSH_ID");
      }
      auto it = pushes.find(id.value());
      if (it == pushes.end() || it->second.cancelled) {
        // RFC 9114 section 7.2.3: the server MUST treat CANCEL_PUSH for a
        // push ID never mentioned by PUSH_PROMISE as H3_ID_ERROR.
        return Error(ErrorCode::kFormat, "HTTP/3: CANCEL_PUSH for unknown push ID");
      }
      it->second.cancelled = true;
      return {};
    }
    if (frame.type ==
            static_cast<std::uint64_t>(Http3FrameType::kPriorityUpdateRequest) ||
        frame.type ==
            static_cast<std::uint64_t>(Http3FrameType::kPriorityUpdatePush)) {
      // RFC 9218 section 4.1: PRIORITY_UPDATE arrives on the client control
      // stream; malformed Priority Field Value MAY be treated as
      // H3_GENERAL_PROTOCOL_ERROR, invalid target IDs as H3_ID_ERROR.
      auto decoded = http3_decode_priority_update(frame.type, frame.payload);
      if (!decoded) return decoded.error();
      const std::uint64_t element_id = decoded.value().first;
      auto parsed = http3_decode_priority_field(decoded.value().second);
      if (!parsed) return parsed.error();
      if (frame.type ==
          static_cast<std::uint64_t>(Http3FrameType::kPriorityUpdateRequest)) {
        if (element_id % 4U != 0U) {
          return Error(ErrorCode::kFormat,
                       "HTTP/3: PRIORITY_UPDATE target is not a request stream");
        }
        // Buffer the latest signal; apply when the request stream is opened.
        pending_stream_priorities[element_id] = std::move(parsed).take();
      } else {
        if (!client_max_push_id.has_value() ||
            element_id > client_max_push_id.value() ||
            pushes.count(element_id) == 0U) {
          return Error(ErrorCode::kFormat,
                       "HTTP/3: PRIORITY_UPDATE for unknown push ID");
        }
        pending_push_priorities[element_id] = std::move(parsed).take();
      }
      return {};
    }
    if (frame.type == static_cast<std::uint64_t>(Http3FrameType::kPushPromise) ||
        frame.type == static_cast<std::uint64_t>(Http3FrameType::kData) ||
        frame.type == static_cast<std::uint64_t>(Http3FrameType::kHeaders)) {
      return Error(ErrorCode::kFormat, "HTTP/3: request frame on control stream");
    }
    return {};
  }

  Result<void> handle_request_frame(std::uint64_t stream_id,
                                    const Http3Frame& frame) {
    if (ignored_streams.count(stream_id) != 0U) return {};
    if (frame.type == static_cast<std::uint64_t>(Http3FrameType::kHeaders)) {
      if (request_headers_ready[stream_id] ||
          blocked_headers.count(stream_id) != 0U) {
        return Error(ErrorCode::kFormat, "HTTP/3: duplicate request HEADERS");
      }
      if (sent_goaway_id.has_value() && stream_id >= sent_goaway_id.value()) {
        ignored_streams.insert(stream_id);
        auto cancelled = queue_cancel_stream(stream_id);
        if (!cancelled) return cancelled;
        return {};
      }
      if (frame.payload.size() > options.max_field_section_size) {
        return Error(ErrorCode::kFormat, "HTTP/3: field section too large");
      }
      if (dynamic_qpack()) {
        auto decoded =
            qpack_decoder.decode_field_section(frame.payload, stream_id);
        if (!decoded) return decoded.error();
        if (!decoded.value().has_value()) {
          if (blocked_headers.size() >= options.qpack_blocked_streams) {
            return Error(ErrorCode::kFormat,
                         "HTTP/3: QPACK blocked streams limit exceeded");
          }
          blocked_headers[stream_id] = frame.payload;
          return {};
        }
        auto applied =
            apply_request_headers(stream_id, decoded.value().value());
        if (!applied) return applied;
        return drain_decoder_instructions();
      }
      auto fields = qpack_decode_field_section(frame.payload);
      if (!fields) return fields.error();
      return apply_request_headers(stream_id, fields.value());
    }
    if (frame.type == static_cast<std::uint64_t>(Http3FrameType::kData)) {
      if (connect_accepted.count(stream_id) != 0U) {
        std::string& tunnel = connect_data[stream_id];
        if (tunnel.size() + frame.payload.size() > options.max_request_body) {
          return Error(ErrorCode::kFormat, "HTTP/3: CONNECT tunnel buffer too large");
        }
        tunnel.append(frame.payload);
        return {};
      }
      auto& body = requests[stream_id].body;
      if (body.size() + frame.payload.size() > options.max_request_body) {
        return Error(ErrorCode::kFormat, "HTTP/3: request body too large");
      }
      body.append(frame.payload);
      return {};
    }
    return Error(ErrorCode::kFormat, "HTTP/3: unexpected frame on request stream");
  }

  Result<void> consume_stream(std::uint64_t stream_id) {
    if (discarded_streams.count(stream_id) != 0U) return {};
    auto data = read_on_stream(stream_id);
    if (!data) {
      return data.error().is(ErrorCode::kNotFound) ? Result<void>{}
                                                   : data.error();
    }
    auto& buf = stream_buffers[stream_id];
    buf.append(data.value().data);
    if (data.value().fin) stream_fin[stream_id] = true;
    // Remember the next client-initiated bidirectional stream ID so graceful
    // shutdown advertises a GOAWAY ID that covers every accepted request.
    if (is_client_request_stream(stream_id) &&
        client_next_bidi_stream_id < stream_id + 4U) {
      client_next_bidi_stream_id = stream_id + 4U;
    }

    if (is_control_stream(stream_id) && !stream_type_seen[stream_id]) {
      if (buf.empty()) return {};
      auto type = quic_decode_varint(buf);
      if (!type) return type.error();
      stream_type_seen[stream_id] = true;
      stream_types[stream_id] = type.value().first;
      buf.erase(0U, type.value().second);
      const std::uint64_t st = type.value().first;
      const bool known =
          st == kHttp3ControlStreamType ||
          (dynamic_qpack() &&
           (st == kQpackEncoderStreamType || st == kQpackDecoderStreamType));
      if (!known) {
        discarded_streams.insert(stream_id);
        stream_buffers.erase(stream_id);
        return {};
      }
    }

    if (is_control_stream(stream_id)) {
      const std::uint64_t type = stream_types[stream_id];
      if (type == kQpackEncoderStreamType) {
        return consume_qpack_encoder_stream(stream_id);
      }
      if (type == kQpackDecoderStreamType) {
        return consume_qpack_decoder_stream(stream_id);
      }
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
      Result<void> handled = is_control_stream(stream_id)
                                 ? handle_control_frame(frame)
                                 : (is_client_request_stream(stream_id)
                                        ? handle_request_frame(stream_id, frame)
                                        : Result<void>(Error(
                                              ErrorCode::kFormat,
                                              "HTTP/3: invalid request stream id")));
      if (!handled) return handled.error();
      if (!handled) return handled.error();
    }
    if (buf.empty() && stream_fin[stream_id]) {
      stream_buffers.erase(stream_id);
    }
    return {};
  }
};

Http3ServerSession::Http3ServerSession() = default;
Http3ServerSession::~Http3ServerSession() = default;
Http3ServerSession::Http3ServerSession(Http3ServerSession&&) noexcept = default;
Http3ServerSession& Http3ServerSession::operator=(Http3ServerSession&&) noexcept =
    default;

Result<Http3ServerSession> Http3ServerSession::create(
    QuicConnection connection, Http3SessionOptions options) {
  Http3ServerSession session;
  session.impl_ =
      std::make_unique<Impl>(std::move(connection), std::move(options));
  auto init = session.impl_->init_server_streams();
  if (!init) return init.error();
  return session;
}

Result<Http3ServerSession> Http3ServerSession::create_with_transport(
    Http3StreamTransport transport, Http3SessionOptions options) {
  if (!transport.write_stream || !transport.read_stream ||
      !transport.inbound_streams) {
    return Error(ErrorCode::kInvalidArgument,
                 "HTTP/3: incomplete external stream transport");
  }
  Http3ServerSession session;
  session.impl_ =
      std::make_unique<Impl>(std::move(options), std::move(transport));
  auto init = session.impl_->init_server_streams();
  if (!init) return init.error();
  return session;
}

Result<std::vector<std::string>> Http3ServerSession::submit_response(
    std::uint64_t stream_id, int status, std::string_view body,
    const std::vector<HpackHeader>& fields, std::int64_t now_ms) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3: no session");
  if (impl_->is_closed()) {
    return Error(ErrorCode::kInvalidState, "HTTP/3: connection is closed");
  }
  if (status < 100 || status > 599) {
    return Error(ErrorCode::kInvalidArgument, "HTTP/3: invalid status");
  }
  if (!is_client_request_stream(stream_id) ||
      impl_->received_requests.count(stream_id) == 0U) {
    return Error(ErrorCode::kInvalidArgument, "HTTP/3: unknown request stream");
  }
  if (impl_->responded_streams.count(stream_id) != 0U) {
    return Error(ErrorCode::kInvalidState, "HTTP/3: response already sent");
  }
  if (impl_->sent_goaway_id.has_value() &&
      stream_id >= impl_->sent_goaway_id.value()) {
    return Error(ErrorCode::kInvalidState, "HTTP/3: stream beyond GOAWAY ID");
  }
  if (body.size() > impl_->options.max_response_body) {
    return Error(ErrorCode::kInvalidArgument, "HTTP/3: response body too large");
  }
  const bool is_connect = impl_->connect_streams.count(stream_id) != 0U;
  const bool accepted_connect = is_connect && status >= 200 && status <= 299;
  if (accepted_connect) {
    for (const auto& field : fields) {
      if (field.name == "transfer-encoding") {
        return Error(ErrorCode::kInvalidArgument,
                     "HTTP/3: 2xx CONNECT response must not use transfer-encoding");
      }
    }
  }
  impl_->current_now_ms = now_ms;
  auto headers = http3_encode_response_headers(status, fields);
  if (!headers) return headers.error();

  std::string qpack_section;
  std::string encoder_stream_delta;
  if (impl_->dynamic_qpack()) {
    auto encoded =
        impl_->qpack_encoder.encode_field_section(headers.value(), stream_id);
    if (!encoded) return encoded.error();
    encoder_stream_delta = std::move(encoded.value().encoder_stream);
    qpack_section = std::move(encoded.value().field_section);
  } else {
    auto encoded = qpack_encode_field_section(headers.value());
    if (!encoded) return encoded.error();
    qpack_section = std::move(encoded.value());
  }
  std::vector<std::string> out;
  out.insert(out.end(), impl_->pending_out.begin(), impl_->pending_out.end());
  impl_->pending_out.clear();
  if (impl_->dynamic_qpack()) {
    impl_->qpack_encoder_stream_out.append(encoder_stream_delta);
    auto flushed = impl_->flush_qpack_streams();
    if (!flushed) return flushed.error();
    out.insert(out.end(), flushed.value().begin(), flushed.value().end());
  }
  std::string payload =
      http3_encode_frame({static_cast<std::uint64_t>(Http3FrameType::kHeaders),
                          std::move(qpack_section)})
          .value();
  if (!body.empty()) {
    payload.append(http3_encode_frame(
                       {static_cast<std::uint64_t>(Http3FrameType::kData),
                        std::string(body)})
                       .value());
  }
  auto sent = impl_->send_on_stream(stream_id, payload, !accepted_connect);
  if (!sent) return sent.error();
  impl_->responded_streams.insert(stream_id);
  if (accepted_connect) impl_->connect_accepted.insert(stream_id);
  out.insert(out.end(), sent.value().begin(), sent.value().end());
  return out;
}

Result<std::vector<std::string>> Http3ServerSession::send_connect_data(
    std::uint64_t stream_id, std::string_view data, bool fin) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3: no session");
  if (impl_->connect_accepted.count(stream_id) == 0U) {
    return Error(ErrorCode::kInvalidState,
                 "HTTP/3: CONNECT tunnel is not accepted");
  }
  // FIN is directional in RFC 9000: receiving the peer's FIN must not prevent
  // sending our own FIN on the opposite half of the tunnel.
  if (impl_->local_fin_streams.count(stream_id) != 0U) {
    return Error(ErrorCode::kInvalidState, "HTTP/3: CONNECT stream is closed");
  }
  if (impl_->is_closed()) {
    return Error(ErrorCode::kInvalidState, "HTTP/3: connection is closed");
  }
  std::string payload;
  if (!data.empty()) {
    auto frame = http3_encode_frame(
        {static_cast<std::uint64_t>(Http3FrameType::kData), std::string(data)});
    if (!frame) return frame.error();
    payload = std::move(frame.value());
  }
  auto sent = impl_->send_on_stream(stream_id, payload, fin);
  if (!sent) return sent.error();
  if (fin) impl_->local_fin_streams.insert(stream_id);
  return sent;
}

std::string Http3ServerSession::take_connect_data(std::uint64_t stream_id) {
  if (!impl_) return {};
  auto it = impl_->connect_data.find(stream_id);
  if (it == impl_->connect_data.end()) return {};
  std::string out = std::move(it->second);
  impl_->connect_data.erase(it);
  return out;
}

Result<std::vector<std::string>> Http3ServerSession::finish_connect(
    std::uint64_t stream_id) {
  return send_connect_data(stream_id, {}, true);
}

bool Http3ServerSession::connect_closed(std::uint64_t stream_id) const noexcept {
  if (!impl_) return false;
  auto it = impl_->stream_fin.find(stream_id);
  return it != impl_->stream_fin.end() && it->second;
}

Result<std::uint64_t> Http3ServerSession::promise_push(
    std::uint64_t request_stream_id, const Http3Request& pushed_request,
    const std::optional<std::uint64_t>& push_id) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3: no session");
  if (!impl_->client_max_push_id.has_value()) {
    return Error(ErrorCode::kInvalidState,
                 "HTTP/3: client has not sent MAX_PUSH_ID");
  }
  if (impl_->is_closed()) {
    return Error(ErrorCode::kInvalidState, "HTTP/3: connection is closed");
  }
  if (!is_client_request_stream(request_stream_id) ||
      impl_->received_requests.count(request_stream_id) == 0U ||
      impl_->ignored_streams.count(request_stream_id) != 0U) {
    return Error(ErrorCode::kInvalidArgument, "HTTP/3: unknown request stream");
  }
  if (impl_->sent_goaway_id.has_value() &&
      request_stream_id >= impl_->sent_goaway_id.value()) {
    return Error(ErrorCode::kInvalidState, "HTTP/3: stream beyond GOAWAY ID");
  }
  // RFC 9114 section 4.6: only cacheable, safe requests without request
  // content or trailers may be pushed.
  if (pushed_request.method != "GET" && pushed_request.method != "HEAD") {
    return Error(ErrorCode::kInvalidArgument, "HTTP/3: pushed request must be safe");
  }
  if (!pushed_request.body.empty() || !pushed_request.protocol.empty() ||
      pushed_request.authority.empty() || pushed_request.scheme.empty() ||
      pushed_request.path.empty()) {
    return Error(ErrorCode::kInvalidArgument, "HTTP/3: invalid pushed request");
  }
  for (const auto& field : pushed_request.fields) {
    if (field.name == "trailer" || field.name == "transfer-encoding") {
      return Error(ErrorCode::kInvalidArgument,
                   "HTTP/3: pushed request must not carry content or trailers");
    }
  }
  auto headers = http3_encode_request_headers(
      pushed_request.method, pushed_request.scheme, pushed_request.authority,
      pushed_request.path, pushed_request.fields);
  if (!headers) return headers.error();

  std::uint64_t allocated = 0U;
  if (push_id.has_value()) {
    allocated = push_id.value();
    auto it = impl_->pushes.find(allocated);
    if (it == impl_->pushes.end() || it->second.cancelled) {
      return Error(ErrorCode::kInvalidArgument, "HTTP/3: unknown push ID");
    }
    if (!same_headers(it->second.request_fields, headers.value())) {
      return Error(ErrorCode::kInvalidArgument,
                   "HTTP/3: mismatched repeated PUSH_PROMISE fields");
    }
  } else {
    while (impl_->pushes.count(impl_->next_push_id) != 0U) {
      ++impl_->next_push_id;
    }
    if (impl_->next_push_id > impl_->client_max_push_id.value()) {
      return Error(ErrorCode::kInvalidState, "HTTP/3: MAX_PUSH_ID exhausted");
    }
    allocated = impl_->next_push_id++;
  }
  std::string section;
  if (impl_->dynamic_qpack()) {
    auto encoded = impl_->qpack_encoder.encode_field_section(
        headers.value(), request_stream_id);
    if (!encoded) return encoded.error();
    impl_->qpack_encoder_stream_out.append(encoded.value().encoder_stream);
    section = std::move(encoded.value().field_section);
    auto flushed = impl_->flush_qpack_streams();
    if (!flushed) return flushed.error();
    impl_->pending_out.insert(impl_->pending_out.end(), flushed.value().begin(),
                              flushed.value().end());
  } else {
    auto encoded = qpack_encode_field_section(headers.value());
    if (!encoded) return encoded.error();
    section = std::move(encoded.value());
  }
  auto frame = http3_encode_push_promise(allocated, section);
  if (!frame) return frame.error();
  auto encoded = http3_encode_frame(frame.value());
  if (!encoded) return encoded.error();
  auto sent =
      impl_->send_on_stream(request_stream_id, encoded.value(), false);
  if (!sent) return sent.error();
  impl_->pending_out.insert(impl_->pending_out.end(), sent.value().begin(),
                            sent.value().end());
  auto& state = impl_->pushes[allocated];
  state.request_fields = std::move(headers.value());
  auto& associated = state.associated_request_streams;
  if (std::find(associated.begin(), associated.end(), request_stream_id) ==
      associated.end()) {
    associated.push_back(request_stream_id);
  }
  return allocated;
}

Result<std::vector<std::string>> Http3ServerSession::submit_push_response(
    std::uint64_t push_id, int status, std::string_view body,
    const std::vector<HpackHeader>& fields) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3: no session");
  auto it = impl_->pushes.find(push_id);
  if (it == impl_->pushes.end() || it->second.cancelled ||
      it->second.fulfilled) {
    return Error(ErrorCode::kInvalidState, "HTTP/3: push not pending");
  }
  if (!impl_->client_max_push_id.has_value() ||
      push_id > impl_->client_max_push_id.value()) {
    return Error(ErrorCode::kInvalidState, "HTTP/3: push ID exceeds MAX_PUSH_ID");
  }
  if (status < 100 || status > 599) {
    return Error(ErrorCode::kInvalidArgument, "HTTP/3: invalid status");
  }
  if (body.size() > impl_->options.max_response_body) {
    return Error(ErrorCode::kInvalidArgument, "HTTP/3: response body too large");
  }
  const std::uint64_t stream_id = impl_->next_push_stream_id;
  auto headers = http3_encode_response_headers(status, fields);
  if (!headers) return headers.error();
  std::string section;
  std::vector<std::string> out;
  out.insert(out.end(), impl_->pending_out.begin(), impl_->pending_out.end());
  impl_->pending_out.clear();
  if (impl_->dynamic_qpack()) {
    auto encoded =
        impl_->qpack_encoder.encode_field_section(headers.value(), stream_id);
    if (!encoded) return encoded.error();
    impl_->qpack_encoder_stream_out.append(encoded.value().encoder_stream);
    section = std::move(encoded.value().field_section);
    auto flushed = impl_->flush_qpack_streams();
    if (!flushed) return flushed.error();
    out.insert(out.end(), flushed.value().begin(), flushed.value().end());
  } else {
    auto encoded = qpack_encode_field_section(headers.value());
    if (!encoded) return encoded.error();
    section = std::move(encoded.value());
  }
  std::vector<Http3Frame> frames;
  frames.push_back(
      {static_cast<std::uint64_t>(Http3FrameType::kHeaders), std::move(section)});
  if (!body.empty()) {
    frames.push_back(
        {static_cast<std::uint64_t>(Http3FrameType::kData), std::string(body)});
  }
  auto payload = http3_encode_push_stream(push_id, frames);
  if (!payload) return payload.error();
  auto sent = impl_->send_on_stream(stream_id, payload.value(), true);
  if (!sent) return sent.error();
  out.insert(out.end(), sent.value().begin(), sent.value().end());
  it->second.fulfilled = true;
  it->second.stream_id = stream_id;
  impl_->next_push_stream_id += 4U;
  return out;
}

Result<std::vector<std::string>> Http3ServerSession::cancel_push(
    std::uint64_t push_id) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3: no session");
  auto it = impl_->pushes.find(push_id);
  if (it == impl_->pushes.end() || it->second.cancelled ||
      it->second.fulfilled) {
    return Error(ErrorCode::kInvalidState, "HTTP/3: push not pending");
  }
  auto frame = http3_encode_cancel_push(push_id);
  if (!frame) return frame.error();
  auto encoded = http3_encode_frame(frame.value());
  if (!encoded) return encoded.error();
  auto sent = impl_->send_on_stream(Impl::kServerControlStreamId,
                                    encoded.value(), false);
  if (!sent) return sent.error();
  it->second.cancelled = true;
  std::vector<std::string> out;
  out.insert(out.end(), impl_->pending_out.begin(), impl_->pending_out.end());
  impl_->pending_out.clear();
  out.insert(out.end(), sent.value().begin(), sent.value().end());
  return out;
}

std::optional<std::uint64_t> Http3ServerSession::client_max_push_id()
    const noexcept {
  return impl_ ? impl_->client_max_push_id : std::optional<std::uint64_t>{};
}

bool Http3ServerSession::datagram_enabled() const noexcept {
  return impl_ && impl_->datagram_enabled();
}

Result<std::vector<std::string>> Http3ServerSession::send_datagram(
    std::uint64_t stream_id, std::string_view payload) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3: no session");
  if (!impl_->datagram_enabled()) {
    return Error(ErrorCode::kInvalidState,
                 "HTTP/3: HTTP Datagrams are not negotiated");
  }
  if (stream_id % 4U != 0U || stream_id / 4U > kHttp3MaxQuarterStreamId) {
    return Error(ErrorCode::kInvalidArgument,
                 "HTTP/3: datagram requires a client bidi stream");
  }
  if (stream_id >= impl_->client_next_bidi_stream_id ||
      impl_->local_fin_streams.count(stream_id) != 0U) {
    return Error(ErrorCode::kInvalidState,
                 "HTTP/3: datagram stream send side is closed");
  }
  Http3Datagram datagram;
  datagram.quarter_stream_id = stream_id / 4U;
  datagram.payload.assign(payload);
  auto encoded = http3_encode_datagram(datagram);
  if (!encoded) return encoded.error();
  return impl_->write_datagram_raw(encoded.value());
}

Result<std::size_t> Http3ServerSession::receive_datagram(std::string_view data) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3: no session");
  std::vector<std::string> pending{std::string(data)};
  return consume_http3_datagrams(
      pending, impl_->options, impl_->peer_enable_datagram,
      [this](std::uint64_t id) { auto it = impl_->stream_fin.find(id); return it != impl_->stream_fin.end() && it->second; },
      &impl_->rx_datagrams);
}

Result<std::vector<Http3Datagram>> Http3ServerSession::take_datagrams() {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3: no session");
  std::vector<Http3Datagram> out;
  out.swap(impl_->rx_datagrams);
  return out;
}

Result<std::size_t> Http3ServerSession::receive_packet(std::string_view packet,
                                                       std::int64_t now_ms) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3: no session");
  if (impl_->external_transport) return poll_streams();
  impl_->current_now_ms = now_ms;
  auto frames = impl_->connection.receive_packet(packet, now_ms);
  if (!frames) return frames.error();
  auto datagrams = impl_->consume_datagrams();
  if (!datagrams) return datagrams.error();
  auto ids = impl_->connection.inbound_streams();
  for (std::uint64_t stream_id : ids) {
    auto consumed = impl_->consume_stream(stream_id);
    if (!consumed) return consumed.error();
  }
  return frames.value() + datagrams.value();
}

Result<std::size_t> Http3ServerSession::poll_streams() {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3: no session");
  return impl_->poll_inbound_streams();
}

Result<std::optional<Http3Request>> Http3ServerSession::take_request(
    std::uint64_t stream_id) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3: no session");
  auto it = impl_->requests.find(stream_id);
  if (it == impl_->requests.end() || !impl_->request_headers_ready[stream_id] ||
      (!impl_->stream_fin[stream_id] &&
       impl_->connect_streams.count(stream_id) == 0U) ||
      impl_->ignored_streams.count(stream_id) != 0U) {
    return std::optional<Http3Request>{};
  }
  Http3Request result = std::move(it->second);
  impl_->requests.erase(it);
  impl_->request_headers_ready.erase(stream_id);
  return std::optional<Http3Request>(std::move(result));
}

std::vector<std::uint64_t> Http3ServerSession::pending_request_streams()
    const noexcept {
  std::vector<std::uint64_t> out;
  if (!impl_) return out;
  for (const auto& entry : impl_->request_headers_ready) {
    if (entry.second &&
        (impl_->stream_fin[entry.first] ||
         impl_->connect_streams.count(entry.first) != 0U) &&
        impl_->requests.count(entry.first) != 0U &&
        impl_->ignored_streams.count(entry.first) == 0U) {
      out.push_back(entry.first);
    }
  }
  return out;
}

Http3Priority Http3ServerSession::priority_for_stream(
    std::uint64_t stream_id) const noexcept {
  if (!impl_) return Http3Priority{};
  auto it = impl_->pending_stream_priorities.find(stream_id);
  if (it != impl_->pending_stream_priorities.end()) return it->second;
  it = impl_->stream_priorities.find(stream_id);
  return it != impl_->stream_priorities.end() ? it->second : Http3Priority{};
}

Http3Priority Http3ServerSession::priority_for_push(
    std::uint64_t push_id) const noexcept {
  if (!impl_) return Http3Priority{};
  auto it = impl_->pending_push_priorities.find(push_id);
  if (it != impl_->pending_push_priorities.end()) return it->second;
  it = impl_->push_priorities.find(push_id);
  return it != impl_->push_priorities.end() ? it->second : Http3Priority{};
}

std::optional<std::uint64_t> Http3ServerSession::next_response_stream()
    const noexcept {
  if (!impl_) return {};
  std::vector<std::uint64_t> ready;
  for (std::uint64_t id : pending_request_streams()) {
    if (impl_->responded_streams.count(id) == 0U) ready.push_back(id);
  }
  if (ready.empty()) return {};
  std::uint8_t best_urgency = 8U;
  for (std::uint64_t id : ready) {
    best_urgency = std::min(best_urgency, priority_for_stream(id).urgency);
  }
  std::vector<std::uint64_t> non_incremental;
  std::vector<std::uint64_t> incremental;
  for (std::uint64_t id : ready) {
    const Http3Priority p = priority_for_stream(id);
    if (p.urgency != best_urgency) continue;
    if (p.incremental) {
      incremental.push_back(id);
    } else {
      non_incremental.push_back(id);
    }
  }
  std::sort(non_incremental.begin(), non_incremental.end());
  if (!non_incremental.empty()) return non_incremental.front();
  std::sort(incremental.begin(), incremental.end());
  const std::uint64_t pick =
      impl_->incremental_round_robin_cursor % incremental.size();
  ++impl_->incremental_round_robin_cursor;
  return incremental[static_cast<std::size_t>(pick)];
}

Result<std::vector<std::string>> Http3ServerSession::cancel_stream(
    std::uint64_t stream_id) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3: no session");
  auto queued = impl_->queue_cancel_stream(stream_id);
  if (!queued) return queued.error();
  std::vector<std::string> out;
  out.swap(impl_->pending_out);
  return out;
}

Result<std::optional<std::vector<std::pair<std::uint64_t, std::uint64_t>>>>
Http3ServerSession::take_peer_settings() {
  if (!impl_ || !impl_->peer_settings.has_value()) {
    return std::optional<std::vector<std::pair<std::uint64_t, std::uint64_t>>>{};
  }
  auto result = std::move(impl_->peer_settings.value());
  impl_->peer_settings.reset();
  return std::optional<std::vector<std::pair<std::uint64_t, std::uint64_t>>>(
      std::move(result));
}

Result<std::vector<std::string>> Http3ServerSession::goaway(
    std::uint64_t max_stream_id, std::int64_t now_ms) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3: no session");
  if (impl_->is_closed()) {
    return Error(ErrorCode::kInvalidState, "HTTP/3: connection is closed");
  }
  if (impl_->sent_goaway_id.has_value() &&
      max_stream_id > impl_->sent_goaway_id.value()) {
    return Error(ErrorCode::kInvalidArgument, "HTTP/3: GOAWAY ID cannot increase");
  }
  auto frame = http3_encode_goaway(max_stream_id);
  if (!frame) return frame.error();
  auto encoded = http3_encode_frame(frame.value());
  if (!encoded) return encoded.error();
  impl_->current_now_ms = now_ms;
  std::vector<std::string> out;
  out.insert(out.end(), impl_->pending_out.begin(), impl_->pending_out.end());
  impl_->pending_out.clear();
  auto sent = impl_->send_on_stream(Impl::kServerControlStreamId, encoded.value(),
                                    false);
  if (!sent) return sent.error();
  impl_->sent_goaway_id = max_stream_id;
  out.insert(out.end(), sent.value().begin(), sent.value().end());
  return out;
}

Result<std::vector<std::string>> Http3ServerSession::initiate_shutdown(
    std::int64_t now_ms, std::int64_t grace_ms,
    std::uint64_t timeout_error_code) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3: no session");
  if (impl_->is_closed() ||
      impl_->shutdown_phase == Http3ShutdownPhase::kClosed) {
    return Error(ErrorCode::kInvalidState, "HTTP/3: connection is closed");
  }
  std::vector<std::string> out;
  if (impl_->shutdown_phase == Http3ShutdownPhase::kActive) {
    // Do not re-send GOAWAY if the caller already sent one: its ID must not
    // increase (RFC 9114 section 7.2.6).
    if (!impl_->sent_goaway_id.has_value()) {
      auto sent = goaway(impl_->client_next_bidi_stream_id, now_ms);
      if (!sent) return sent.error();
      out = std::move(sent).take();
    }
    impl_->shutdown_phase = Http3ShutdownPhase::kDraining;
  }
  impl_->shutdown_timeout_error_code = timeout_error_code;
  if (grace_ms > 0 && now_ms >= 0) {
    const std::int64_t deadline = now_ms + grace_ms;
    if (!impl_->shutdown_deadline_ms.has_value() ||
        deadline < impl_->shutdown_deadline_ms.value()) {
      impl_->shutdown_deadline_ms = deadline;
    }
  }
  return out;
}

Result<std::vector<std::string>> Http3ServerSession::drain(std::int64_t now_ms) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3: no session");
  std::vector<std::string> out;
  out.insert(out.end(), impl_->pending_out.begin(), impl_->pending_out.end());
  impl_->pending_out.clear();
  if (impl_->shutdown_phase == Http3ShutdownPhase::kDraining) {
    const bool expired = impl_->shutdown_deadline_ms.has_value() &&
                         now_ms >= impl_->shutdown_deadline_ms.value();
    if (expired || impl_->draining_request_count() == 0U) {
      impl_->shutdown_timed_out_flag = expired;
      impl_->shutdown_close_error_code =
          expired ? impl_->shutdown_timeout_error_code : kHttp3NoError;
      impl_->shutdown_phase = Http3ShutdownPhase::kClosed;
      if (impl_->external_transport) {
        impl_->shutdown_complete_flag = true;
        return out;
      }
      auto closed = impl_->connection.close(
          impl_->shutdown_close_error_code,
          expired ? "graceful shutdown timeout" : "graceful shutdown", true);
      if (!closed) return closed.error();
      out.insert(out.end(), closed.value().begin(), closed.value().end());
      return out;
    }
  }
  if (impl_->external_transport) return out;
  if (!impl_->idle_timed_out_flag && impl_->connection.idle_timed_out(now_ms)) {
    impl_->idle_timed_out_flag = true;
    auto closed = impl_->connection.close(0U, "idle timeout", false);
    if (!closed) return closed.error();
    out.insert(out.end(), closed.value().begin(), closed.value().end());
  }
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

Result<std::vector<std::string>> Http3ServerSession::close(
    std::uint64_t error_code, std::string_view reason) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3: no session");
  if (impl_->shutdown_phase == Http3ShutdownPhase::kDraining) {
    impl_->shutdown_phase = Http3ShutdownPhase::kClosed;
  }
  if (impl_->external_transport) return std::vector<std::string>{};
  return impl_->connection.close(error_code, reason, true);
}

std::optional<std::uint64_t> Http3ServerSession::peer_goaway() const noexcept {
  return impl_ ? impl_->client_goaway_id : std::optional<std::uint64_t>{};
}

Http3ShutdownPhase Http3ServerSession::shutdown_phase() const noexcept {
  if (!impl_) return Http3ShutdownPhase::kClosed;
  if (impl_->shutdown_phase == Http3ShutdownPhase::kClosed ||
      impl_->is_closed()) {
    return Http3ShutdownPhase::kClosed;
  }
  return impl_->shutdown_phase;
}

std::size_t Http3ServerSession::draining_request_count() const noexcept {
  return impl_ ? impl_->draining_request_count() : 0U;
}

bool Http3ServerSession::shutdown_complete() const noexcept {
  return impl_ && impl_->shutdown_complete_flag;
}

bool Http3ServerSession::shutdown_timed_out() const noexcept {
  return impl_ && impl_->shutdown_timed_out_flag;
}

std::uint64_t Http3ServerSession::shutdown_close_error_code() const noexcept {
  return impl_ ? impl_->shutdown_close_error_code : kHttp3NoError;
}

std::uint64_t Http3ServerSession::qpack_known_received_count() const noexcept {
  if (!impl_ || !impl_->dynamic_qpack()) return 0U;
  return impl_->qpack_encoder.known_received_count();
}

bool Http3ServerSession::connection_closed() const noexcept {
  return !impl_ || impl_->is_closed();
}

bool Http3ServerSession::idle_timed_out() const noexcept {
  return impl_ && impl_->idle_timed_out_flag;
}

std::uint64_t Http3ServerSession::close_error_code() const noexcept {
  return (impl_ && !impl_->external_transport)
             ? impl_->connection.close_error_code()
             : 0U;
}

std::string Http3ServerSession::close_reason() const noexcept {
  return (impl_ && !impl_->external_transport)
             ? impl_->connection.close_reason()
             : std::string{};
}

}  // namespace apparch::platform
