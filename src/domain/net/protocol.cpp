#include "domain/net/protocol.hpp"

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace apparch::domain {
namespace {

constexpr char kVersionToken[] = "v1";

bool is_hex(char c) noexcept {
  return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

int hex_value(char c) noexcept {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

char hex_digit(int value) noexcept {
  return static_cast<char>(value < 10 ? '0' + value : 'A' + (value - 10));
}

// Header values must not contain the delimiters, so those few bytes are
// percent-encoded. Everything else, including multi-byte UTF-8, passes through
// so a Chinese channel name stays readable on the wire and in a packet dump.
bool needs_escape(char c) noexcept {
  return c == '%' || c == ' ' || c == '=' || c == '\r' || c == '\n' || c == '\t';
}

// Splits on single spaces, skipping runs of them. Empty tokens never appear.
std::vector<std::string_view> split_header(std::string_view header) {
  std::vector<std::string_view> tokens;
  std::size_t index = 0;
  while (index < header.size()) {
    while (index < header.size() && header[index] == ' ') ++index;
    if (index >= header.size()) break;
    const std::size_t begin = index;
    while (index < header.size() && header[index] != ' ') ++index;
    tokens.push_back(header.substr(begin, index - begin));
  }
  return tokens;
}

// Strict signed decimal parse. Rejects empty input, signs without digits and
// trailing garbage, so "12abc" cannot silently become 12.
bool parse_int64(std::string_view text, std::int64_t* out) noexcept {
  if (out == nullptr || text.empty()) return false;
  std::size_t index = 0;
  bool negative = false;
  if (text[index] == '+' || text[index] == '-') {
    negative = text[index] == '-';
    ++index;
  }
  if (index >= text.size()) return false;
  std::int64_t value = 0;
  for (; index < text.size(); ++index) {
    const char c = text[index];
    if (c < '0' || c > '9') return false;
    const int digit = c - '0';
    // Saturate instead of overflowing; a bogus timestamp is not worth a crash.
    if (value > (INT64_MAX - digit) / 10) {
      value = INT64_MAX;
      continue;
    }
    value = value * 10 + digit;
  }
  *out = negative ? -value : value;
  return true;
}

}  // namespace

const char* to_string(MessageKind kind) noexcept {
  switch (kind) {
    case MessageKind::kUnknown: return "unknown";
    case MessageKind::kHello:   return "hello";
    case MessageKind::kWelcome: return "welcome";
    case MessageKind::kPing:    return "ping";
    case MessageKind::kPong:    return "pong";
    case MessageKind::kChat:    return "chat";
    case MessageKind::kNotice:  return "notice";
    case MessageKind::kBye:     return "bye";
  }
  return "unknown";
}

MessageKind parse_message_kind(std::string_view token) noexcept {
  if (token == "hello")   return MessageKind::kHello;
  if (token == "welcome") return MessageKind::kWelcome;
  if (token == "ping")    return MessageKind::kPing;
  if (token == "pong")    return MessageKind::kPong;
  if (token == "chat")    return MessageKind::kChat;
  if (token == "notice")  return MessageKind::kNotice;
  if (token == "bye")     return MessageKind::kBye;
  return MessageKind::kUnknown;
}

std::string escape_header_value(std::string_view value) {
  std::string out;
  out.reserve(value.size());
  for (const char c : value) {
    if (!needs_escape(c)) {
      out.push_back(c);
      continue;
    }
    const auto byte = static_cast<unsigned char>(c);
    out.push_back('%');
    out.push_back(hex_digit((byte >> 4) & 0x0F));
    out.push_back(hex_digit(byte & 0x0F));
  }
  return out;
}

foundation::Result<std::string> unescape_header_value(std::string_view text) {
  std::string out;
  out.reserve(text.size());
  std::size_t index = 0;
  while (index < text.size()) {
    const char c = text[index];
    if (c != '%') {
      out.push_back(c);
      ++index;
      continue;
    }
    if (index + 2 >= text.size() || !is_hex(text[index + 1]) ||
        !is_hex(text[index + 2])) {
      return foundation::Error(
          foundation::ErrorCode::kFormat,
          "unescape_header_value: truncated or non-hex '%' escape at offset " +
              std::to_string(index));
    }
    const int high = hex_value(text[index + 1]);
    const int low = hex_value(text[index + 2]);
    out.push_back(static_cast<char>((high << 4) | low));
    index += 3;
  }
  return out;
}

std::string encode_message(const Message& message) {
  std::string out;
  out.reserve(64 + message.text.size());
  out += kVersionToken;
  out += " kind=";
  out += to_string(message.kind);

  if (!message.name.empty()) {
    out += " name=";
    out += escape_header_value(message.name);
  }
  if (!message.channel.empty()) {
    out += " channel=";
    out += escape_header_value(message.channel);
  }
  if (!message.token.empty()) {
    out += " token=";
    out += escape_header_value(message.token);
  }
  if (message.stamp_ms != 0) {
    out += " ts=";
    out += std::to_string(message.stamp_ms);
  }
  if (message.system) out += " sys=1";

  out.push_back('\n');
  out += message.text;
  return out;
}

foundation::Result<Message> decode_message(std::string_view wire) {
  const std::size_t newline = wire.find('\n');
  const std::string_view header =
      newline == std::string_view::npos ? wire : wire.substr(0, newline);
  const std::string_view body =
      newline == std::string_view::npos ? std::string_view{}
                                        : wire.substr(newline + 1);

  const std::vector<std::string_view> tokens = split_header(header);
  if (tokens.empty()) {
    return foundation::Error(foundation::ErrorCode::kFormat,
                             "decode_message: empty header");
  }
  if (tokens.front() != kVersionToken) {
    return foundation::Error(
        foundation::ErrorCode::kFormat,
        "decode_message: unsupported protocol version '" +
            std::string(tokens.front()) + "'");
  }

  Message message;
  message.text.assign(body.begin(), body.end());

  for (std::size_t i = 1; i < tokens.size(); ++i) {
    const std::string_view token = tokens[i];
    const std::size_t equals = token.find('=');
    if (equals == std::string_view::npos || equals == 0) {
      return foundation::Error(foundation::ErrorCode::kFormat,
                               "decode_message: malformed header token '" +
                                   std::string(token) + "'");
    }
    const std::string_view key = token.substr(0, equals);
    const std::string_view raw = token.substr(equals + 1);

    auto value = unescape_header_value(raw);
    if (!value) return value.error();
    const std::string& decoded = value.value();

    if (key == "kind") {
      message.kind = parse_message_kind(decoded);
    } else if (key == "name") {
      message.name = decoded;
    } else if (key == "channel") {
      message.channel = decoded;
    } else if (key == "token") {
      message.token = decoded;
    } else if (key == "sys") {
      message.system = decoded == "1" || decoded == "true";
    } else if (key == "ts") {
      if (!parse_int64(decoded, &message.stamp_ms)) {
        return foundation::Error(foundation::ErrorCode::kFormat,
                                 "decode_message: ts is not an integer: '" +
                                     decoded + "'");
      }
    }
    // Unknown keys are ignored on purpose: a newer peer may add fields and an
    // older build must still understand the message.
  }

  return message;
}

}  // namespace apparch::domain
