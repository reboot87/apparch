#include "foundation/text/json.hpp"

#include "foundation/text/detail/json_tree.hpp"

#include <charconv>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

namespace apparch::foundation {
namespace {

constexpr int kMaxDepth = 256;

void append_utf8(std::string& out, std::uint32_t code) {
  if (code <= 0x7FU) {
    out.push_back(static_cast<char>(code));
  } else if (code <= 0x7FFU) {
    out.push_back(static_cast<char>(0xC0U | (code >> 6U)));
    out.push_back(static_cast<char>(0x80U | (code & 0x3FU)));
  } else if (code <= 0xFFFFU) {
    out.push_back(static_cast<char>(0xE0U | (code >> 12U)));
    out.push_back(static_cast<char>(0x80U | ((code >> 6U) & 0x3FU)));
    out.push_back(static_cast<char>(0x80U | (code & 0x3FU)));
  } else {
    out.push_back(static_cast<char>(0xF0U | (code >> 18U)));
    out.push_back(static_cast<char>(0x80U | ((code >> 12U) & 0x3FU)));
    out.push_back(static_cast<char>(0x80U | ((code >> 6U) & 0x3FU)));
    out.push_back(static_cast<char>(0x80U | (code & 0x3FU)));
  }
}

class Parser {
 public:
  explicit Parser(std::string_view text) : text_(text) {}

  Result<JsonValue> parse() {
    JsonValue value;
    std::string error;
    skip_whitespace();
    if (!parse_value(value, error)) {
      return Error{foundation::ErrorCode::kFormat, std::string(__func__) + ": " + std::move(error)};
    }
    skip_whitespace();
    if (position_ != text_.size()) {
      return Error{foundation::ErrorCode::kFormat, std::string(__func__) + ": " + error_at("trailing characters")};
    }
    return value;
  }

 private:
  bool parse_value(JsonValue& out, std::string& error) {
    if (depth_ > kMaxDepth) {
      error = "maximum nesting depth exceeded";
      return false;
    }
    skip_whitespace();
    if (position_ >= text_.size()) {
      error = "unexpected end of input";
      return false;
    }
    switch (text_[position_]) {
      case '{': return parse_object(out, error);
      case '[': return parse_array(out, error);
      case '"': {
        std::string text;
        if (!parse_string(text, error)) return false;
        out = JsonValue(std::move(text));
        return true;
      }
      case 't':
        if (consume("true")) {
          out = JsonValue(true);
          return true;
        }
        break;
      case 'f':
        if (consume("false")) {
          out = JsonValue(false);
          return true;
        }
        break;
      case 'n':
        if (consume("null")) {
          out = JsonValue();
          return true;
        }
        break;
      default:
        if (text_[position_] == '-' ||
            (text_[position_] >= '0' && text_[position_] <= '9')) {
          return parse_number(out, error);
        }
        break;
    }
    error = error_at("unexpected character");
    return false;
  }

  bool parse_object(JsonValue& out, std::string& error) {
    ++position_;  // '{'
    ++depth_;
    JsonValue object = JsonValue::object();
    skip_whitespace();
    if (position_ < text_.size() && text_[position_] == '}') {
      ++position_;
      --depth_;
      out = std::move(object);
      return true;
    }
    while (true) {
      skip_whitespace();
      if (position_ >= text_.size() || text_[position_] != '"') {
        error = error_at("expected object key");
        return false;
      }
      std::string key;
      if (!parse_string(key, error)) return false;
      skip_whitespace();
      if (position_ >= text_.size() || text_[position_] != ':') {
        error = error_at("expected ':'");
        return false;
      }
      ++position_;
      JsonValue member;
      if (!parse_value(member, error)) return false;
      object.set(key, std::move(member));
      skip_whitespace();
      if (position_ < text_.size() && text_[position_] == ',') {
        ++position_;
        continue;
      }
      if (position_ < text_.size() && text_[position_] == '}') {
        ++position_;
        break;
      }
      error = error_at("expected ',' or '}'");
      return false;
    }
    --depth_;
    out = std::move(object);
    return true;
  }

  bool parse_array(JsonValue& out, std::string& error) {
    ++position_;  // '['
    ++depth_;
    JsonValue array = JsonValue::array();
    skip_whitespace();
    if (position_ < text_.size() && text_[position_] == ']') {
      ++position_;
      --depth_;
      out = std::move(array);
      return true;
    }
    while (true) {
      JsonValue element;
      if (!parse_value(element, error)) return false;
      array.push_back(std::move(element));
      skip_whitespace();
      if (position_ < text_.size() && text_[position_] == ',') {
        ++position_;
        continue;
      }
      if (position_ < text_.size() && text_[position_] == ']') {
        ++position_;
        break;
      }
      error = error_at("expected ',' or ']'");
      return false;
    }
    --depth_;
    out = std::move(array);
    return true;
  }

  bool parse_string(std::string& out, std::string& error) {
    if (position_ >= text_.size() || text_[position_] != '"') {
      error = error_at("expected string");
      return false;
    }
    ++position_;
    while (position_ < text_.size()) {
      const char c = text_[position_++];
      if (c == '"') return true;
      if (c == '\\') {
        if (position_ >= text_.size()) {
          error = "unterminated escape sequence";
          return false;
        }
        const char escape = text_[position_++];
        switch (escape) {
          case '"': out.push_back('"'); break;
          case '\\': out.push_back('\\'); break;
          case '/': out.push_back('/'); break;
          case 'b': out.push_back('\b'); break;
          case 'f': out.push_back('\f'); break;
          case 'n': out.push_back('\n'); break;
          case 'r': out.push_back('\r'); break;
          case 't': out.push_back('\t'); break;
          case 'u': {
            std::uint32_t code = 0;
            if (!parse_hex4(code, error)) return false;
            if (code >= 0xD800U && code <= 0xDBFFU) {
              if (position_ + 1U >= text_.size() || text_[position_] != '\\' ||
                  text_[position_ + 1U] != 'u') {
                error = "missing low surrogate";
                return false;
              }
              position_ += 2U;
              std::uint32_t low = 0;
              if (!parse_hex4(low, error)) return false;
              if (low < 0xDC00U || low > 0xDFFFU) {
                error = "invalid low surrogate";
                return false;
              }
              code = 0x10000U + ((code - 0xD800U) << 10U) + (low - 0xDC00U);
            } else if (code >= 0xDC00U && code <= 0xDFFFU) {
              error = "unexpected low surrogate";
              return false;
            }
            append_utf8(out, code);
            break;
          }
          default:
            error = error_at("invalid escape sequence");
            return false;
        }
      } else if (static_cast<unsigned char>(c) < 0x20U) {
        error = error_at("unescaped control character");
        return false;
      } else {
        out.push_back(c);
      }
    }
    error = "unterminated string";
    return false;
  }

  bool parse_hex4(std::uint32_t& out, std::string& error) {
    if (position_ + 4U > text_.size()) {
      error = "incomplete unicode escape";
      return false;
    }
    out = 0;
    for (int i = 0; i < 4; ++i) {
      const char c = text_[position_++];
      out <<= 4U;
      if (c >= '0' && c <= '9') out |= static_cast<std::uint32_t>(c - '0');
      else if (c >= 'a' && c <= 'f') out |= static_cast<std::uint32_t>(c - 'a' + 10);
      else if (c >= 'A' && c <= 'F') out |= static_cast<std::uint32_t>(c - 'A' + 10);
      else {
        error = error_at("invalid unicode escape");
        return false;
      }
    }
    return true;
  }

  bool parse_number(JsonValue& out, std::string& error) {
    const std::size_t start = position_;
    if (text_[position_] == '-') ++position_;
    if (position_ >= text_.size()) {
      error = error_at("incomplete number");
      return false;
    }
    if (text_[position_] == '0') {
      ++position_;
    } else if (text_[position_] >= '1' && text_[position_] <= '9') {
      while (position_ < text_.size() && text_[position_] >= '0' &&
             text_[position_] <= '9') {
        ++position_;
      }
    } else {
      error = error_at("invalid number");
      return false;
    }

    bool is_double = false;
    if (position_ < text_.size() && text_[position_] == '.') {
      is_double = true;
      ++position_;
      if (position_ >= text_.size() || text_[position_] < '0' ||
          text_[position_] > '9') {
        error = error_at("invalid fraction");
        return false;
      }
      while (position_ < text_.size() && text_[position_] >= '0' &&
             text_[position_] <= '9') {
        ++position_;
      }
    }
    if (position_ < text_.size() &&
        (text_[position_] == 'e' || text_[position_] == 'E')) {
      is_double = true;
      ++position_;
      if (position_ < text_.size() &&
          (text_[position_] == '+' || text_[position_] == '-')) {
        ++position_;
      }
      if (position_ >= text_.size() || text_[position_] < '0' ||
          text_[position_] > '9') {
        error = error_at("invalid exponent");
        return false;
      }
      while (position_ < text_.size() && text_[position_] >= '0' &&
             text_[position_] <= '9') {
        ++position_;
      }
    }

    const std::string token(text_.substr(start, position_ - start));
    if (!is_double) {
      std::int64_t integer = 0;
      const auto result =
          std::from_chars(token.data(), token.data() + token.size(), integer);
      if (result.ec == std::errc{} && result.ptr == token.data() + token.size()) {
        out = JsonValue(integer);
        return true;
      }
    }

    char* end = nullptr;
    const double number = std::strtod(token.c_str(), &end);
    if (end != token.c_str() + token.size() || !std::isfinite(number)) {
      error = error_at("invalid number");
      return false;
    }
    out = JsonValue(number);
    return true;
  }

  bool consume(std::string_view literal) {
    if (text_.substr(position_, literal.size()) != literal) return false;
    position_ += literal.size();
    return true;
  }

  void skip_whitespace() {
    while (position_ < text_.size()) {
      const char c = text_[position_];
      if (c != ' ' && c != '\t' && c != '\n' && c != '\r') return;
      ++position_;
    }
  }

  std::string error_at(std::string_view message) const {
    return std::string(message) + " at offset " + std::to_string(position_);
  }

  std::string_view text_;
  std::size_t position_ = 0;
  int depth_ = 0;
};

}  // namespace

std::string JsonValue::dump(int indent) const {
  std::string out;
  detail::dump_json_value(*this, indent, 0, out);
  return out;
}

Result<JsonValue> JsonValue::parse(std::string_view text) {
  return Parser(text).parse();
}

}  // namespace apparch::foundation
