#include "platform/websocket.hpp"

// RFC 6455 WebSocket implementation. Zero third-party dependencies: SHA-1
// and base64 come from foundation, the frame codec below is hand-rolled and
// the connection runs on whatever ByteChannel the caller provides.

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cstring>

#include "foundation/system/random.hpp"
#include "foundation/text/base64.hpp"
#include "foundation/text/checksum.hpp"
#include "foundation/text/compress.hpp"
#include "foundation/text/deflate_stream.hpp"

namespace apparch::platform {

using foundation::Error;
using foundation::ErrorCode;
using foundation::Result;

namespace {

constexpr const char* kWebSocketGuid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

Error ws_format_error(const char* function, std::string text) {
  return Error{ErrorCode::kFormat,
               std::string(function) + ": " + std::move(text)};
}

bool is_control_opcode(WsOpcode opcode) noexcept {
  const auto value = static_cast<std::uint8_t>(opcode);
  return value >= 0x8U;
}

std::uint32_t read_be16(std::string_view bytes, std::size_t offset) {
  return (static_cast<std::uint32_t>(static_cast<unsigned char>(bytes[offset]))
          << 8U) |
         static_cast<std::uint32_t>(static_cast<unsigned char>(
             bytes[offset + 1U]));
}

std::uint64_t read_be64(std::string_view bytes, std::size_t offset) {
  std::uint64_t value = 0U;
  for (std::size_t i = 0U; i < 8U; ++i) {
    value = (value << 8U) |
            static_cast<std::uint64_t>(
                static_cast<unsigned char>(bytes[offset + i]));
  }
  return value;
}

void append_be16(std::string& out, std::uint32_t value) {
  out.push_back(static_cast<char>((value >> 8U) & 0xFFU));
  out.push_back(static_cast<char>(value & 0xFFU));
}

void append_be64(std::string& out, std::uint64_t value) {
  for (int shift = 56; shift >= 0; shift -= 8) {
    out.push_back(static_cast<char>((value >> shift) & 0xFFU));
  }
}

// XORs `payload` with the 4-byte little-endian view of `key`, in place.
void apply_mask(char* payload, std::size_t size, std::uint32_t key) {
  std::array<unsigned char, 4> key_bytes = {
      static_cast<unsigned char>(key & 0xFFU),
      static_cast<unsigned char>((key >> 8U) & 0xFFU),
      static_cast<unsigned char>((key >> 16U) & 0xFFU),
      static_cast<unsigned char>((key >> 24U) & 0xFFU)};
  for (std::size_t i = 0U; i < size; ++i) {
    payload[i] = static_cast<char>(
        static_cast<unsigned char>(payload[i]) ^ key_bytes[i % 4U]);
  }
}

std::string lower(std::string_view text) {
  std::string out(text);
  std::transform(out.begin(), out.end(), out.begin(), [](unsigned char c) {
    return static_cast<char>(std::tolower(c));
  });
  return out;
}

// Token-list membership, case-insensitive: "upgrade" in "Connection: keep-
// alive, Upgrade" (RFC 7230 section 3.2.3 style comma lists).
bool token_in_list(std::string_view value, std::string_view token) {
  const std::string lowered = lower(value);
  const std::string needle = lower(token);
  std::size_t start = 0U;
  while (start <= lowered.size()) {
    const std::size_t comma = lowered.find(',', start);
    const std::size_t end =
        comma == std::string::npos ? lowered.size() : comma;
    std::string_view item(lowered.data() + start, end - start);
    // Trim spaces around the token.
    while (!item.empty() && item.front() == ' ') item.remove_prefix(1U);
    while (!item.empty() && item.back() == ' ') item.remove_suffix(1U);
    if (item == needle) return true;
    if (comma == std::string::npos) break;
    start = comma + 1U;
  }
  return false;
}

const std::string* find_header(
    const std::vector<std::pair<std::string, std::string>>& headers,
    std::string_view name) {
  const std::string lowered = lower(name);
  for (const auto& header : headers) {
    if (lower(header.first) == lowered && !header.second.empty()) {
      return &header.second;
    }
  }
  return nullptr;
}

}  // namespace

std::string ws_encode_frame(const WsFrame& frame, bool client) {
  std::string out;
  const std::uint8_t rsv1 =
      (frame.rsv1 && !is_control_opcode(frame.opcode)) ? 0x40U : 0U;
  out.push_back(static_cast<char>(
      (frame.fin ? 0x80U : 0U) | rsv1 |
      static_cast<std::uint8_t>(frame.opcode)));

  const std::size_t size = frame.payload.size();
  std::uint8_t length_byte = 0U;
  if (size < 126U) {
    length_byte = static_cast<std::uint8_t>(size);
  } else if (size < 65536U) {
    length_byte = 126U;
  } else {
    length_byte = 127U;
  }
  out.push_back(static_cast<char>(client ? (length_byte | 0x80U)
                                          : length_byte));
  if (length_byte == 126U) append_be16(out, static_cast<std::uint32_t>(size));
  if (length_byte == 127U) append_be64(out, size);

  std::string payload(frame.payload);
  if (client) {
    // The mask only obfuscates proxies, so a backend-less random source can
    // fall back to a fixed key without affecting correctness.
    std::array<unsigned char, 4> key_bytes{};
    const auto key_result = foundation::secure_random_bytes(key_bytes.size());
    if (key_result.ok() && key_result.value().size() == key_bytes.size()) {
      std::copy(key_result.value().begin(), key_result.value().end(),
                key_bytes.begin());
    } else {
      key_bytes = {0x18U, 0x63U, 0x27U, 0xA4U};
    }
    const std::uint32_t key = static_cast<std::uint32_t>(key_bytes[0]) |
                              (static_cast<std::uint32_t>(key_bytes[1]) << 8U) |
                              (static_cast<std::uint32_t>(key_bytes[2]) << 16U) |
                              (static_cast<std::uint32_t>(key_bytes[3]) << 24U);
    out.push_back(static_cast<char>(key_bytes[0]));
    out.push_back(static_cast<char>(key_bytes[1]));
    out.push_back(static_cast<char>(key_bytes[2]));
    out.push_back(static_cast<char>(key_bytes[3]));
    apply_mask(payload.data(), payload.size(), key);
  }
  out += payload;
  return out;
}

Result<std::size_t> ws_decode_frame(std::string_view buffer, WsFrame& out,
                                    std::size_t max_payload_bytes,
                                    bool allow_rsv1) {
  if (buffer.size() < 2U) return std::size_t{0};

  const std::uint8_t b0 = static_cast<std::uint8_t>(buffer[0]);
  const std::uint8_t b1 = static_cast<std::uint8_t>(buffer[1]);
  const bool fin = (b0 & 0x80U) != 0U;
  const bool rsv1 = (b0 & 0x40U) != 0U;
  const std::uint8_t opcode_value = b0 & 0x0FU;
  const bool masked = (b1 & 0x80U) != 0U;
  const std::uint8_t length_byte = b1 & 0x7FU;

  if ((b0 & 0x30U) != 0U || (rsv1 && !allow_rsv1)) {
    return Result<std::size_t>(ws_format_error(
        __func__, "reserved RSV bits are set"));
  }
  if (opcode_value > 0xAU ||
      (opcode_value > 0x2U && opcode_value < 0x8U)) {
    return Result<std::size_t>(ws_format_error(
        __func__, "unknown opcode " + std::to_string(opcode_value)));
  }
  const WsOpcode opcode = static_cast<WsOpcode>(opcode_value);
  // Control frames must be short and unfragmented (section 5.5).
  if (is_control_opcode(opcode)) {
    if (rsv1) {
      return Result<std::size_t>(ws_format_error(
          __func__, "control frame must not set RSV1"));
    }
    if (!fin) {
      return Result<std::size_t>(ws_format_error(
          __func__, "control frame must not be fragmented"));
    }
    if (length_byte > 125U) {
      return Result<std::size_t>(ws_format_error(
          __func__, "control frame payload exceeds 125 bytes"));
    }
  }
  // Lengths MUST use the minimal encoding (section 5.2); enforced after the
  // extended length is decoded below.

  std::size_t header = 2U;
  std::uint64_t payload_size = length_byte;
  if (length_byte == 126U) {
    if (buffer.size() < header + 2U) return std::size_t{0};
    payload_size = read_be16(buffer, header);
    header += 2U;
    if (payload_size < 126U) {
      return Result<std::size_t>(ws_format_error(
          __func__, "length is not minimally encoded"));
    }
  } else if (length_byte == 127U) {
    if (buffer.size() < header + 8U) return std::size_t{0};
    payload_size = read_be64(buffer, header);
    header += 8U;
    if (payload_size < 65536U) {
      return Result<std::size_t>(ws_format_error(
          __func__, "length is not minimally encoded"));
    }
    if (payload_size > 0x7FFF'FFFFU) {
      return Result<std::size_t>(ws_format_error(
          __func__, "payload length is out of range"));
    }
  }
  if (payload_size > max_payload_bytes) {
    return Result<std::size_t>(ws_format_error(
        __func__, "payload exceeds " + std::to_string(max_payload_bytes) +
                      " bytes"));
  }

  std::uint32_t mask = 0U;
  if (masked) {
    if (buffer.size() < header + 4U) return std::size_t{0};
    // The 4 mask bytes apply in wire order (section 5.3), i.e. the first
    // byte XORs payload byte 0; decode them little-endian to match.
    const auto m0 =
        static_cast<std::uint32_t>(static_cast<unsigned char>(buffer[header]));
    const auto m1 = static_cast<std::uint32_t>(
        static_cast<unsigned char>(buffer[header + 1U]));
    const auto m2 = static_cast<std::uint32_t>(
        static_cast<unsigned char>(buffer[header + 2U]));
    const auto m3 = static_cast<std::uint32_t>(
        static_cast<unsigned char>(buffer[header + 3U]));
    mask = m0 | (m1 << 8U) | (m2 << 16U) | (m3 << 24U);
    header += 4U;
  }
  if (buffer.size() < header + payload_size) return std::size_t{0};

  out.fin = fin;
  out.rsv1 = rsv1;
  out.opcode = opcode;
  out.payload.assign(buffer.data() + header,
                     static_cast<std::size_t>(payload_size));
  if (masked) {
    apply_mask(out.payload.data(), out.payload.size(), mask);
  }
  return header + static_cast<std::size_t>(payload_size);
}

std::string websocket_accept_key(std::string_view client_key) {
  const std::string input = std::string(client_key) + kWebSocketGuid;
  const auto digest = foundation::sha1(input);
  return foundation::base64_encode(digest.bytes.data(), digest.bytes.size());
}

std::string websocket_client_request(std::string_view host,
                                     std::string_view path,
                                     std::string_view key,
                                     const std::vector<std::string>& extra) {
  std::string request;
  request += "GET ";
  // RFC 6455 section 4.1: an empty path means "/".
  request += path.empty() ? std::string("/") : std::string(path);
  request += " HTTP/1.1\r\nHost: ";
  request += host;
  request += "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n";
  request += "Sec-WebSocket-Key: ";
  request += key;
  request += "\r\nSec-WebSocket-Version: 13\r\n";
  for (const std::string& line : extra) {
    request += line;
    request += "\r\n";
  }
  request += "\r\n";
  return request;
}

Result<void> websocket_client_validate_response(
    int status, const std::vector<std::pair<std::string, std::string>>& headers,
    std::string_view key) {
  if (status != 101) {
    return Result<void>(ws_format_error(
        __func__, "expected 101 Switching Protocols, got " +
                      std::to_string(status)));
  }
  const std::string* upgrade = find_header(headers, "Upgrade");
  if (upgrade == nullptr || lower(*upgrade) != "websocket") {
    return Result<void>(ws_format_error(__func__, "missing Upgrade: websocket"));
  }
  const std::string* connection = find_header(headers, "Connection");
  if (connection == nullptr || !token_in_list(*connection, "upgrade")) {
    return Result<void>(
        ws_format_error(__func__, "Connection must include the upgrade token"));
  }
  const std::string* accept = find_header(headers, "Sec-WebSocket-Accept");
  if (accept == nullptr || *accept != websocket_accept_key(key)) {
    return Result<void>(ws_format_error(
        __func__, "Sec-WebSocket-Accept does not match the client key"));
  }
  return {};
}

Result<std::string> websocket_server_key(
    const std::vector<std::pair<std::string, std::string>>& headers) {
  const std::string* key = find_header(headers, "Sec-WebSocket-Key");
  if (key == nullptr || key->empty()) {
    return Result<std::string>(
        ws_format_error(__func__, "request has no Sec-WebSocket-Key"));
  }
  return *key;
}

std::string websocket_server_response(std::string_view client_key) {
  std::string response;
  response += "HTTP/1.1 101 Switching Protocols\r\n";
  response += "Upgrade: websocket\r\nConnection: Upgrade\r\n";
  response += "Sec-WebSocket-Accept: ";
  response += websocket_accept_key(client_key);
  response += "\r\n\r\n";
  return response;
}

namespace {

struct WsExtensionParam {
  std::string name;
  std::string value;
  bool has_value = false;
};

struct WsExtension {
  std::string name;
  std::vector<WsExtensionParam> params;
};

std::string trim(std::string_view text) {
  while (!text.empty() &&
         (text.front() == ' ' || text.front() == '\t')) {
    text.remove_prefix(1U);
  }
  while (!text.empty() &&
         (text.back() == ' ' || text.back() == '\t')) {
    text.remove_suffix(1U);
  }
  return std::string(text);
}

std::vector<WsExtension> parse_extension_headers(
    const std::vector<std::pair<std::string, std::string>>& headers) {
  std::vector<WsExtension> extensions;
  for (const auto& header : headers) {
    if (lower(header.first) != "sec-websocket-extensions") continue;
    std::size_t start = 0U;
    while (start <= header.second.size()) {
      const std::size_t comma = header.second.find(',', start);
      const std::size_t end =
          comma == std::string::npos ? header.second.size() : comma;
      const std::string item = trim(std::string_view(
          header.second.data() + start, end - start));
      if (!item.empty()) {
        WsExtension extension;
        std::size_t pos = 0U;
        while (pos <= item.size()) {
          const std::size_t semi = item.find(';', pos);
          const std::size_t part_end =
              semi == std::string::npos ? item.size() : semi;
          const std::string part = trim(std::string_view(
              item.data() + pos, part_end - pos));
          if (!part.empty()) {
            const std::size_t eq = part.find('=');
            if (eq == std::string::npos) {
              if (extension.name.empty()) {
                extension.name = lower(part);
              } else {
                extension.params.push_back({lower(part), {}, false});
              }
            } else {
              WsExtensionParam param;
              param.name = lower(trim(std::string_view(part.data(), eq)));
              std::string value = trim(std::string_view(
                  part.data() + eq + 1U, part.size() - eq - 1U));
              if (value.size() >= 2U && value.front() == '"' &&
                  value.back() == '"') {
                value = value.substr(1U, value.size() - 2U);
              }
              param.value = std::move(value);
              param.has_value = true;
              extension.params.push_back(std::move(param));
            }
          }
          if (semi == std::string::npos) break;
          pos = semi + 1U;
        }
        if (!extension.name.empty()) {
          extensions.push_back(std::move(extension));
        }
      }
      if (comma == std::string::npos) break;
      start = comma + 1U;
    }
  }
  return extensions;
}

const WsExtension* find_permessage_deflate(
    const std::vector<WsExtension>& extensions) {
  for (const auto& extension : extensions) {
    if (extension.name == "permessage-deflate") return &extension;
  }
  return nullptr;
}

bool parse_window_bits(const std::string& value, int& out) {
  if (value.empty() || value.size() > 2U) return false;
  int parsed = 0;
  for (char c : value) {
    if (c < '0' || c > '9') return false;
    parsed = parsed * 10 + (c - '0');
  }
  if (parsed < 8 || parsed > 15) return false;
  out = parsed;
  return true;
}

bool duplicate_param(bool& seen) {
  if (seen) return true;
  seen = true;
  return false;
}

}  // namespace

std::string websocket_permessage_deflate_offer(int window_bits,
                                               bool no_context_takeover) {
  if (window_bits < 8 || window_bits > 15 ||
      !foundation::format_available(foundation::CompressionFormat::kDeflate)) {
    return {};
  }
  std::string offer = "permessage-deflate; client_max_window_bits";
  if (window_bits < 15) {
    offer += "=" + std::to_string(window_bits);
  }
  if (no_context_takeover) {
    offer += "; client_no_context_takeover";
  }
  return offer;
}

Result<WsPerMessageDeflate> websocket_accept_permessage_deflate(
    const std::vector<std::pair<std::string, std::string>>& headers,
    int offered_window_bits, bool offered_no_context_takeover) {
  WsPerMessageDeflate config;
  if (!foundation::format_available(foundation::CompressionFormat::kDeflate)) {
    return config;
  }
  const WsExtension* pmd =
      find_permessage_deflate(parse_extension_headers(headers));
  if (pmd == nullptr) return config;

  config.enabled = true;
  bool seen_client_bits = false;
  bool seen_server_bits = false;
  bool seen_client_nct = false;
  bool seen_server_nct = false;
  for (const WsExtensionParam& param : pmd->params) {
    if (param.name == "server_max_window_bits") {
      if (duplicate_param(seen_server_bits) ||
          !param.has_value ||
          !parse_window_bits(param.value, config.server_max_window_bits)) {
        return Result<WsPerMessageDeflate>(ws_format_error(
            __func__, "invalid server_max_window_bits parameter"));
      }
    } else if (param.name == "client_max_window_bits") {
      int bits = 15;
      if (duplicate_param(seen_client_bits) ||
          !param.has_value || !parse_window_bits(param.value, bits) ||
          bits > offered_window_bits) {
        return Result<WsPerMessageDeflate>(ws_format_error(
            __func__, "invalid client_max_window_bits parameter"));
      }
      config.client_max_window_bits = bits;
    } else if (param.name == "client_no_context_takeover") {
      if (duplicate_param(seen_client_nct) ||
          param.has_value || !offered_no_context_takeover) {
        return Result<WsPerMessageDeflate>(ws_format_error(
            __func__, "unsolicited client_no_context_takeover parameter"));
      }
      config.client_no_context_takeover = true;
    } else if (param.name == "server_no_context_takeover") {
      if (duplicate_param(seen_server_nct) ||
          param.has_value) {
        return Result<WsPerMessageDeflate>(ws_format_error(
            __func__, "invalid server_no_context_takeover parameter"));
      }
      config.server_no_context_takeover = true;
    } else {
      return Result<WsPerMessageDeflate>(ws_format_error(
          __func__, "unknown permessage-deflate parameter '" + param.name +
                        "'"));
    }
  }
  return config;
}

Result<std::pair<WsPerMessageDeflate, std::string>>
websocket_negotiate_permessage_deflate(
    const std::vector<std::pair<std::string, std::string>>& headers,
    int server_window_bits, bool server_no_context_takeover) {
  std::pair<WsPerMessageDeflate, std::string> result;
  if (server_window_bits < 8 || server_window_bits > 15 ||
      !foundation::format_available(foundation::CompressionFormat::kDeflate)) {
    return result;
  }
  const WsExtension* pmd =
      find_permessage_deflate(parse_extension_headers(headers));
  if (pmd == nullptr) return result;

  int offered_client_bits = 15;
  int offered_server_bits = 15;
  bool client_bits_offered = false;
  bool server_bits_offered = false;
  bool client_nct = false;
  bool server_nct_requested = false;
  bool seen_client_bits = false;
  bool seen_server_bits = false;
  bool seen_client_nct = false;
  bool seen_server_nct = false;
  bool valid = true;
  for (const WsExtensionParam& param : pmd->params) {
    if (param.name == "client_max_window_bits") {
      if (duplicate_param(seen_client_bits)) {
        valid = false;
        break;
      }
      client_bits_offered = true;
      if (param.has_value) {
        if (!parse_window_bits(param.value, offered_client_bits)) {
          valid = false;
          break;
        }
      }
    } else if (param.name == "server_max_window_bits") {
      if (duplicate_param(seen_server_bits) ||
          !param.has_value ||
          !parse_window_bits(param.value, offered_server_bits)) {
        valid = false;
        break;
      }
      server_bits_offered = true;
    } else if (param.name == "client_no_context_takeover") {
      if (duplicate_param(seen_client_nct) ||
          param.has_value) {
        valid = false;
        break;
      }
      client_nct = true;
    } else if (param.name == "server_no_context_takeover") {
      if (duplicate_param(seen_server_nct) ||
          param.has_value) {
        valid = false;
        break;
      }
      server_nct_requested = true;
    } else {
      valid = false;
      break;
    }
  }
  // RFC 7692 section 7.1: a server simply declines an offer it does not
  // support rather than failing the opening handshake.
  if (!valid) return result;

  WsPerMessageDeflate& config = result.first;
  config.enabled = true;
  config.client_max_window_bits = offered_client_bits;
  config.server_max_window_bits =
      std::min(server_window_bits, offered_server_bits);
  config.client_no_context_takeover = client_nct;
  config.server_no_context_takeover =
      server_no_context_takeover || server_nct_requested;

  std::string response = "permessage-deflate";
  if (config.client_no_context_takeover) {
    response += "; client_no_context_takeover";
  }
  if (config.server_no_context_takeover) {
    response += "; server_no_context_takeover";
  }
  if (client_bits_offered) {
    response += "; client_max_window_bits=" +
                std::to_string(config.client_max_window_bits);
  }
  if (server_bits_offered || config.server_max_window_bits < 15) {
    response += "; server_max_window_bits=" +
                std::to_string(config.server_max_window_bits);
  }
  result.second = std::move(response);
  return result;
}

struct WebSocketConnection::Impl {
  std::unique_ptr<ByteChannel> channel;
  bool client = false;
  std::size_t max_message_bytes = 0U;
  WsPerMessageDeflate deflate;
  std::unique_ptr<foundation::DeflateStream> compressor;
  std::unique_ptr<foundation::DeflateStream> decompressor;

  std::string buffer;  // raw bytes not yet decoded into frames
  std::optional<WsOpcode> fragment_opcode;  // set while a message is open
  std::string fragment_payload;
  bool fragment_compressed = false;

  int out_window_bits() const noexcept {
    return client ? deflate.client_max_window_bits
                  : deflate.server_max_window_bits;
  }
  int in_window_bits() const noexcept {
    return client ? deflate.server_max_window_bits
                  : deflate.client_max_window_bits;
  }
  bool out_no_context_takeover() const noexcept {
    return client ? deflate.client_no_context_takeover
                  : deflate.server_no_context_takeover;
  }
  bool in_no_context_takeover() const noexcept {
    return client ? deflate.server_no_context_takeover
                  : deflate.client_no_context_takeover;
  }

  foundation::Result<std::string> inflate_message(std::string_view payload) {
    if (in_no_context_takeover()) decompressor->reset_context();
    auto decoded = decompressor->decompress(payload, max_message_bytes);
    if (!decoded) {
      failed = true;
      closed = true;
      close_code = kWsInvalidPayloadData;
      return Result<std::string>(ws_format_error(
          __func__, "invalid permessage-deflate payload: " +
                        decoded.error().message));
    }
    return decoded;
  }

  foundation::Result<void> send_message(WsOpcode opcode,
                                        std::string_view payload) {
    WsFrame frame;
    frame.opcode = opcode;
    frame.fin = true;
    if (deflate.enabled) {
      // RFC 7692 section 7.2.1: compress with Z_SYNC_FLUSH and strip the
      // trailing 00 00 ff ff. Every message goes through the compressor so
      // its LZ77 window stays in lockstep with the peer's decompressor; a
      // skipped oversized message would desynchronize both contexts.
      if (out_no_context_takeover()) compressor->reset_context();
      auto compressed = compressor->compress(payload);
      if (!compressed) return compressed.error();
      frame.rsv1 = true;
      frame.payload = std::move(compressed).take();
    } else {
      frame.payload.assign(payload);
    }
    return send_frame(frame);
  }

  bool peer_closed = false;   // close frame seen from the peer
  bool close_sent = false;    // we sent our close frame
  bool closed = false;        // connection is done either way
  std::uint16_t close_code = kWsNoStatusReceived;
  std::string close_reason;

  // Transport failure mode: after this the connection only reports closed.
  bool failed = false;

  Result<void> send_frame(const WsFrame& frame) {
    if (closed || failed) {
      return Result<void>(
          ws_format_error(__func__, "connection is closed"));
    }
    const std::string wire = ws_encode_frame(frame, client);
    const auto sent = channel->send(wire.data(), wire.size());
    if (!sent) {
      failed = true;
      closed = true;
      close_code = kWsProtocolError;
      return Result<void>(Error{ErrorCode::kIo,
                                "WebSocketConnection: send failed: " +
                                    sent.error().message});
    }
    return {};
  }

  // Reads from the channel until a complete frame is at the head of `buffer`.
  // Returns false-shaped Result on failure; "closed by peer" reports kIo with
  // the connection marked closed instead of looping forever.
  Result<void> pump(int timeout_ms) {
    if (closed) return {};
    const auto started = std::chrono::steady_clock::now();
    const std::chrono::milliseconds budget(
        timeout_ms < 0 ? 365LL * 24 * 3600 * 1000 : timeout_ms);
    for (;;) {
      WsFrame frame;
      auto decoded =
          ws_decode_frame(buffer, frame, max_message_bytes, deflate.enabled);
      if (!decoded.ok()) {
        failed = true;
        closed = true;
        close_code = kWsProtocolError;
        return Result<void>(decoded.error());
      }
      if (decoded.value() > 0U) {
        buffer.erase(0U, decoded.value());
        return handle_frame(frame);
      }
      const auto elapsed = std::chrono::steady_clock::now() - started;
      const auto remaining = budget - std::chrono::duration_cast<
                                     std::chrono::milliseconds>(elapsed);
      if (remaining <= std::chrono::milliseconds::zero()) {
        return Result<void>(Error{ErrorCode::kIo,
                                  "WebSocketConnection: read timed out"});
      }
      const int wait_ms = static_cast<int>(
          std::min<std::chrono::milliseconds::rep>(remaining.count(), 60000));
      std::array<char, 4096> chunk{};
      const IoResult received =
          channel->receive(chunk.data(), chunk.size(), wait_ms);
      if (received.status == IoStatus::kTimeout) {
        return Result<void>(Error{ErrorCode::kIo,
                                  "WebSocketConnection: read timed out"});
      }
      if (received.status != IoStatus::kOk || received.bytes == 0U) {
        // Peer went away without a close frame.
        failed = true;
        closed = true;
        close_code = kWsNoStatusReceived;
        return Result<void>(
            Error{ErrorCode::kIo, "WebSocketConnection: connection closed"});
      }
      buffer.append(chunk.data(), received.bytes);
    }
  }

  Result<void> handle_frame(const WsFrame& frame) {
    switch (frame.opcode) {
      case WsOpcode::kClose: {
        peer_closed = true;
        // Parse the close payload: [code hi][code lo][reason] (section 5.5.1).
        if (frame.payload.empty()) {
          close_code = kWsNoStatusReceived;
        } else if (frame.payload.size() == 1U) {
          close_code = kWsProtocolError;
        } else {
          close_code = static_cast<std::uint16_t>(
              static_cast<unsigned char>(frame.payload[0]) << 8U |
              static_cast<unsigned char>(frame.payload[1]));
          close_reason = frame.payload.substr(2U);
        }
        if (!close_sent) {
          // Echo the code back (empty payload when the peer sent none).
          WsFrame reply;
          reply.opcode = WsOpcode::kClose;
          if (frame.payload.size() >= 2U) {
            reply.payload = frame.payload;
          } else {
            append_be16(reply.payload, kWsNormalClosure);
          }
          auto sent = send_frame(reply);
          close_sent = true;
          if (!sent) return sent.error();
        }
        closed = true;
        return {};
      }
      case WsOpcode::kPing: {
        WsFrame pong;
        pong.opcode = WsOpcode::kPong;
        pong.payload = frame.payload;
        return send_frame(pong);
      }
      case WsOpcode::kPong:
        // The peer's pong is delivered so keep-alive bookkeeping can check
        // the echoed payload; our own auto-answers are not surfaced.
        return make_message(WsOpcode::kPong, frame.payload);
      case WsOpcode::kText:
      case WsOpcode::kBinary: {
        if (fragment_opcode.has_value()) {
          closed = true;
          failed = true;
          close_code = kWsProtocolError;
          return Result<void>(ws_format_error(
              __func__, "new data frame inside a fragmented message"));
        }
        if (frame.fin) {
          if (frame.rsv1) {
            auto decoded = inflate_message(frame.payload);
            if (!decoded) return decoded.error();
            return make_message(frame.opcode, std::move(decoded).take());
          }
          return make_message(frame.opcode, frame.payload);
        }
        fragment_opcode = frame.opcode;
        fragment_payload = frame.payload;
        fragment_compressed = frame.rsv1;
        return {};
      }
      case WsOpcode::kContinuation: {
        if (!fragment_opcode.has_value() || frame.rsv1) {
          closed = true;
          failed = true;
          close_code = kWsProtocolError;
          return Result<void>(ws_format_error(
              __func__, !fragment_opcode.has_value()
                            ? "continuation frame without a started message"
                            : "RSV1 set on a continuation frame"));
        }
        fragment_payload += frame.payload;
        if (fragment_payload.size() > max_message_bytes) {
          closed = true;
          failed = true;
          close_code = kWsInvalidPayloadData;
          return Result<void>(ws_format_error(
              __func__, "fragmented message exceeds the size limit"));
        }
        if (frame.fin) {
          const WsOpcode opcode = *fragment_opcode;
          const bool compressed = fragment_compressed;
          std::string payload = std::move(fragment_payload);
          fragment_opcode.reset();
          fragment_payload.clear();
          fragment_compressed = false;
          if (compressed) {
            auto decoded = inflate_message(payload);
            if (!decoded) return decoded.error();
            return make_message(opcode, std::move(decoded).take());
          }
          return make_message(opcode, std::move(payload));
        }
        return {};
      }
    }
    return {};
  }

  Result<void> make_message(WsOpcode opcode, std::string payload) {
    ready = WsMessage{opcode, std::move(payload)};
    has_ready = true;
    return {};
  }

  // One decoded message waiting for read() to hand out.
  bool has_ready = false;
  WsMessage ready;
};

WebSocketConnection::WebSocketConnection() = default;
WebSocketConnection::WebSocketConnection(WebSocketConnection&&) noexcept =
    default;
WebSocketConnection& WebSocketConnection::operator=(
    WebSocketConnection&&) noexcept = default;
WebSocketConnection::~WebSocketConnection() = default;

Result<WebSocketConnection> WebSocketConnection::adopt(
    std::unique_ptr<ByteChannel> channel, bool client,
    std::size_t max_message_bytes, WsPerMessageDeflate deflate) {
  if (channel == nullptr) {
    return Result<WebSocketConnection>(
        Error{ErrorCode::kInvalidArgument,
              "WebSocketConnection::adopt: channel is null"});
  }
  WebSocketConnection connection;
  connection.impl_ = std::make_unique<Impl>();
  connection.impl_->channel = std::move(channel);
  connection.impl_->client = client;
  connection.impl_->max_message_bytes = max_message_bytes;
  connection.impl_->deflate = deflate;
  if (deflate.enabled) {
    if (deflate.client_max_window_bits < 8 ||
        deflate.client_max_window_bits > 15 ||
        deflate.server_max_window_bits < 8 ||
        deflate.server_max_window_bits > 15) {
      return Result<WebSocketConnection>(ws_format_error(
          __func__, "invalid permessage-deflate window bits"));
    }
    auto compressor = foundation::DeflateStream::create(
        client ? deflate.client_max_window_bits
               : deflate.server_max_window_bits);
    if (!compressor) {
      return Result<WebSocketConnection>(compressor.error());
    }
    auto decompressor = foundation::DeflateStream::create(
        client ? deflate.server_max_window_bits
               : deflate.client_max_window_bits);
    if (!decompressor) {
      return Result<WebSocketConnection>(decompressor.error());
    }
    connection.impl_->compressor = std::move(compressor).take();
    connection.impl_->decompressor = std::move(decompressor).take();
  }
  return connection;
}

Result<void> WebSocketConnection::send_text(std::string_view text) {
  return impl_->send_message(WsOpcode::kText, text);
}

Result<void> WebSocketConnection::send_binary(std::string_view bytes) {
  return impl_->send_message(WsOpcode::kBinary, bytes);
}

Result<void> WebSocketConnection::send_fragment(WsOpcode opcode,
                                                std::string_view data,
                                                bool fin) {
  WsFrame frame;
  frame.opcode = opcode;
  frame.fin = fin;
  frame.payload.assign(data);
  return impl_->send_frame(frame);
}

Result<void> WebSocketConnection::send_ping(std::string_view data) {
  WsFrame frame;
  frame.opcode = WsOpcode::kPing;
  frame.payload.assign(data);
  return impl_->send_frame(frame);
}

Result<void> WebSocketConnection::send_pong(std::string_view data) {
  WsFrame frame;
  frame.opcode = WsOpcode::kPong;
  frame.payload.assign(data);
  return impl_->send_frame(frame);
}

Result<void> WebSocketConnection::close(std::uint16_t code,
                                        std::string_view reason) {
  if (impl_->close_sent) return {};
  WsFrame frame;
  frame.opcode = WsOpcode::kClose;
  append_be16(frame.payload, code);
  // Reason is limited so the close payload stays within the 125-byte cap.
  const std::size_t reason_size =
      std::min<std::size_t>(reason.size(), 123U);
  frame.payload.append(reason.substr(0U, reason_size));
  auto sent = impl_->send_frame(frame);
  impl_->close_sent = true;
  // A transport failure has already marked the connection closed; the close
  // intent still counts as expressed.
  if (!sent) return sent.error();
  return {};
}

Result<std::optional<WsMessage>> WebSocketConnection::read(int timeout_ms) {
  const std::optional<WsMessage> none;
  if (impl_->closed && !impl_->has_ready) return none;
  while (!impl_->has_ready) {
    if (impl_->closed) return none;
    auto pumped = impl_->pump(timeout_ms);
    if (!pumped) return pumped.error();
  }
  std::optional<WsMessage> message = std::move(impl_->ready);
  impl_->has_ready = false;
  return message;
}

bool WebSocketConnection::closed() const noexcept {
  return impl_ != nullptr && impl_->closed;
}

std::uint16_t WebSocketConnection::close_code() const noexcept {
  return impl_ != nullptr ? impl_->close_code : kWsNoStatusReceived;
}

const std::string& WebSocketConnection::close_reason() const noexcept {
  static const std::string empty;
  return impl_ != nullptr ? impl_->close_reason : empty;
}

}  // namespace apparch::platform
