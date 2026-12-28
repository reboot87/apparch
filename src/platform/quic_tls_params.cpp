#include "platform/quic_tls.hpp"

#include <set>
#include <utility>

namespace apparch::platform {

namespace {

using foundation::Error;
using foundation::ErrorCode;

void append_varint(std::string* out, std::uint64_t value) {
  auto encoded = quic_encode_varint(value);
  if (encoded.ok()) out->append(encoded.value());
}

void add_varint_param(std::string* out, std::uint64_t type,
                      std::uint64_t value) {
  auto value_bytes = quic_encode_varint(value);
  if (!value_bytes.ok()) return;
  append_varint(out, type);
  append_varint(out, static_cast<std::uint64_t>(value_bytes.value().size()));
  out->append(value_bytes.value());
}

void add_bytes_param(std::string* out, std::uint64_t type,
                     std::string_view value) {
  append_varint(out, type);
  append_varint(out, static_cast<std::uint64_t>(value.size()));
  out->append(value);
}

bool is_grease_id(std::uint64_t id) {
  return id >= 27U && (id - 27U) % 31U == 0U;
}

Error param_error(const char* text) {
  return Error(ErrorCode::kFormat, std::string("QUIC transport parameter: ") + text);
}

}  // namespace

foundation::Result<std::string> quic_encode_transport_parameters(
    const QuicTransportParameters& params) {
  if (params.max_udp_payload_size < 1200U) {
    return param_error("max_udp_payload_size must be >= 1200");
  }
  if (params.active_connection_id_limit < 2U) {
    return param_error("active_connection_id_limit must be >= 2");
  }
  if (params.ack_delay_exponent > 20U) {
    return param_error("ack_delay_exponent out of range");
  }
  if (params.max_ack_delay_ms >= 16384U) {
    return param_error("max_ack_delay out of range");
  }
  if (params.original_destination_connection_id.has_value() &&
      params.original_destination_connection_id->size() > 20U) {
    return param_error("original_destination_connection_id exceeds 20 bytes");
  }
  if (params.initial_source_connection_id.has_value() &&
      (params.initial_source_connection_id->size() > 20U ||
       params.initial_source_connection_id->empty())) {
    return param_error("initial_source_connection_id must be 1..20 bytes");
  }
  if (params.retry_source_connection_id.has_value() &&
      params.retry_source_connection_id->size() > 20U) {
    return param_error("retry_source_connection_id exceeds 20 bytes");
  }
  if (params.stateless_reset_token.has_value() &&
      params.stateless_reset_token->size() != 16U) {
    return param_error("stateless_reset_token must be 16 bytes");
  }

  std::string out;
  if (params.original_destination_connection_id.has_value()) {
    add_bytes_param(&out, 0x00U, *params.original_destination_connection_id);
  }
  add_varint_param(&out, 0x01U, params.max_idle_timeout_ms);
  if (params.stateless_reset_token.has_value()) {
    add_bytes_param(&out, 0x02U, *params.stateless_reset_token);
  }
  add_varint_param(&out, 0x03U, params.max_udp_payload_size);
  add_varint_param(&out, 0x04U, params.initial_max_data);
  add_varint_param(&out, 0x05U, params.initial_max_stream_data_bidi_local);
  add_varint_param(&out, 0x06U, params.initial_max_stream_data_bidi_remote);
  add_varint_param(&out, 0x07U, params.initial_max_stream_data_uni);
  add_varint_param(&out, 0x08U, params.initial_max_streams_bidi);
  add_varint_param(&out, 0x09U, params.initial_max_streams_uni);
  add_varint_param(&out, 0x0aU, params.ack_delay_exponent);
  add_varint_param(&out, 0x0bU, params.max_ack_delay_ms);
  add_varint_param(&out, 0x0eU, params.active_connection_id_limit);
  if (params.initial_source_connection_id.has_value()) {
    add_bytes_param(&out, 0x0fU, *params.initial_source_connection_id);
  }
  if (params.retry_source_connection_id.has_value()) {
    add_bytes_param(&out, 0x10U, *params.retry_source_connection_id);
  }
  if (params.max_datagram_frame_size != 0U) {
    add_varint_param(&out, 0x20U, params.max_datagram_frame_size);
  }
  return out;
}

foundation::Result<QuicTransportParameters> quic_decode_transport_parameters(
    std::string_view encoded) {
  QuicTransportParameters out;
  std::set<std::uint64_t> seen;
  std::size_t pos = 0U;
  auto read_val = [](std::string_view bytes, std::uint64_t* value) -> bool {
    auto decoded = quic_decode_varint(bytes);
    if (!decoded.ok()) return false;
    if (decoded.value().second != bytes.size()) return false;
    *value = decoded.value().first;
    return true;
  };

  while (pos < encoded.size()) {
    auto type_dec = quic_decode_varint(encoded.substr(pos));
    if (!type_dec.ok()) return param_error("invalid parameter type varint");
    const std::uint64_t type = type_dec.value().first;
    pos += type_dec.value().second;
    if (pos >= encoded.size()) return param_error("missing parameter length");
    auto len_dec = quic_decode_varint(encoded.substr(pos));
    if (!len_dec.ok()) return param_error("invalid parameter length varint");
    const std::uint64_t len64 = len_dec.value().first;
    pos += len_dec.value().second;
    if (len64 > encoded.size() - pos) return param_error("parameter truncated");
    const std::size_t len = static_cast<std::size_t>(len64);
    const std::string_view value = encoded.substr(pos, len);
    pos += len;

    if (!seen.insert(type).second) {
      return param_error("duplicate parameter ID");
    }
    std::uint64_t v = 0U;
    switch (type) {
      case 0x00U:
        if (len > 20U) return param_error("original DCID exceeds 20 bytes");
        out.original_destination_connection_id =
            std::string(value);
        break;
      case 0x01U:
        if (!read_val(value, &v)) return param_error("bad max_idle_timeout");
        out.max_idle_timeout_ms = v;
        break;
      case 0x02U:
        if (len != 16U) return param_error("stateless_reset_token must be 16B");
        out.stateless_reset_token = std::string(value);
        break;
      case 0x03U:
        if (!read_val(value, &v) || v < 1200U) {
          return param_error("max_udp_payload_size must be >= 1200");
        }
        out.max_udp_payload_size = v;
        break;
      case 0x04U:
        if (!read_val(value, &v)) return param_error("bad initial_max_data");
        out.initial_max_data = v;
        break;
      case 0x05U:
        if (!read_val(value, &v)) return param_error("bad bidi_local stream data");
        out.initial_max_stream_data_bidi_local = v;
        break;
      case 0x06U:
        if (!read_val(value, &v)) return param_error("bad bidi_remote stream data");
        out.initial_max_stream_data_bidi_remote = v;
        break;
      case 0x07U:
        if (!read_val(value, &v)) return param_error("bad uni stream data");
        out.initial_max_stream_data_uni = v;
        break;
      case 0x08U:
        if (!read_val(value, &v)) return param_error("bad initial_max_streams_bidi");
        out.initial_max_streams_bidi = v;
        break;
      case 0x09U:
        if (!read_val(value, &v)) return param_error("bad initial_max_streams_uni");
        out.initial_max_streams_uni = v;
        break;
      case 0x0aU:  // ack_delay_exponent (0..20)
        if (!read_val(value, &v) || v > 20U) {
          return param_error("ack_delay_exponent out of range");
        }
        out.ack_delay_exponent = v;
        break;
      case 0x0bU:  // max_ack_delay (< 2^14)
        if (!read_val(value, &v) || v >= 16384U) {
          return param_error("max_ack_delay out of range");
        }
        out.max_ack_delay_ms = v;
        break;
      case 0x0cU:  // disable_active_migration (zero length)
        if (len != 0U) return param_error("bad disable_active_migration");
        break;
      case 0x0eU:  // active_connection_id_limit (>= 2)
        if (!read_val(value, &v) || v < 2U) {
          return param_error("active_connection_id_limit must be >= 2");
        }
        out.active_connection_id_limit = v;
        break;
      case 0x0fU:
        if (len == 0U || len > 20U) {
          return param_error("initial_source_connection_id must be 1..20B");
        }
        out.initial_source_connection_id = std::string(value);
        break;
      case 0x10U:
        if (len > 20U) return param_error("retry_source_connection_id > 20B");
        out.retry_source_connection_id = std::string(value);
        break;
      case 0x0dU:  // preferred_address: parsed length-delimited, not applied
        if (len < 16U + 4U) return param_error("preferred_address too short");
        break;
      case 0x20U:  // max_datagram_frame_size
        if (!read_val(value, &v)) return param_error("bad max_datagram_frame_size");
        out.max_datagram_frame_size = v;
        break;
      default:
        if (!is_grease_id(type)) {
          return param_error("unknown non-GREASE parameter ID");
        }
        break;
    }
  }
  return out;
}

bool QuicEarlyDataReplayCache::check_and_record(std::string_view ticket_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (ticket_id.empty()) return true;
  std::string key(ticket_id);
  return !seen_.insert(std::move(key)).second;
}

void QuicEarlyDataReplayCache::clear() {
  std::lock_guard<std::mutex> lock(mutex_);
  seen_.clear();
}

std::size_t QuicEarlyDataReplayCache::size() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return seen_.size();
}

}  // namespace apparch::platform
