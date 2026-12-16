#include "platform/proxy.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <limits>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "foundation/text/base64.hpp"
#include "foundation/text/string.hpp"
#include "platform/socket.hpp"

namespace apparch::platform {

using foundation::Error;
using foundation::ErrorCode;
using foundation::Result;

namespace {

Error invalid_error(const char* function, std::string text) {
  return Error(ErrorCode::kInvalidArgument,
               std::string(function) + ": " + std::move(text));
}

Error format_error(const char* function, std::string text) {
  return Error(ErrorCode::kFormat,
               std::string(function) + ": " + std::move(text));
}

Error io_error(const char* function, std::string text) {
  return Error(ErrorCode::kIo, std::string(function) + ": " + std::move(text));
}

std::string lower(std::string_view text) { return foundation::to_lower(text); }

bool iequals(std::string_view left, std::string_view right) {
  if (left.size() != right.size()) return false;
  for (std::size_t i = 0; i < left.size(); ++i) {
    const unsigned char a = static_cast<unsigned char>(left[i]);
    const unsigned char b = static_cast<unsigned char>(right[i]);
    if (std::tolower(a) != std::tolower(b)) return false;
  }
  return true;
}

std::int64_t now_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

bool parse_port_text(std::string_view text, std::uint16_t* out) {
  if (out == nullptr || text.empty()) return false;
  unsigned long value = 0;
  for (const char c : text) {
    if (c < '0' || c > '9') return false;
    value = value * 10UL + static_cast<unsigned long>(c - '0');
    if (value > 65535UL) return false;
  }
  if (value == 0UL) return false;
  *out = static_cast<std::uint16_t>(value);
  return true;
}

int hex_digit(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

std::string percent_decode(std::string_view text) {
  std::string result;
  result.reserve(text.size());
  for (std::size_t i = 0; i < text.size(); ++i) {
    if (text[i] != '%' || i + 2U >= text.size()) {
      result.push_back(text[i]);
      continue;
    }
    const int high = hex_digit(text[i + 1U]);
    const int low = hex_digit(text[i + 2U]);
    if (high < 0 || low < 0) {
      result.push_back(text[i]);
      continue;
    }
    result.push_back(static_cast<char>((high << 4) | low));
    i += 2U;
  }
  return result;
}

bool parse_ipv4(std::string_view text, std::array<std::uint8_t, 4>* out);

bool parse_hex_group(std::string_view piece, std::uint16_t* out) {
  if (out == nullptr || piece.empty() || piece.size() > 4U) return false;
  unsigned value = 0;
  for (const char c : piece) {
    const int digit = hex_digit(c);
    if (digit < 0) return false;
    value = value * 16U + static_cast<unsigned>(digit);
  }
  *out = static_cast<std::uint16_t>(value);
  return true;
}

bool parse_ipv6_groups(std::string_view text, bool allow_ipv4,
                       std::vector<std::uint16_t>* out) {
  if (out == nullptr) return false;
  if (text.empty()) return true;
  std::size_t start = 0;
  for (;;) {
    const std::size_t end = text.find(':', start);
    const std::string_view part =
        text.substr(start, end == std::string_view::npos ? std::string_view::npos
                                                         : end - start);
    if (part.find('.') != std::string_view::npos) {
      std::array<std::uint8_t, 4> ipv4{};
      if (!allow_ipv4 || end != std::string_view::npos ||
          !parse_ipv4(part, &ipv4)) {
        return false;
      }
      out->push_back(static_cast<std::uint16_t>((ipv4[0] << 8) | ipv4[1]));
      out->push_back(static_cast<std::uint16_t>((ipv4[2] << 8) | ipv4[3]));
      break;
    }
    std::uint16_t group = 0;
    if (!parse_hex_group(part, &group)) return false;
    out->push_back(group);
    if (end == std::string_view::npos) break;
    start = end + 1U;
  }
  return true;
}

bool parse_ipv6(std::string_view text, std::array<std::uint8_t, 16>* out) {
  if (out == nullptr || text.empty()) return false;
  const std::size_t compressed = text.find("::");
  std::vector<std::uint16_t> groups;
  if (compressed == std::string_view::npos) {
    if (!parse_ipv6_groups(text, true, &groups) || groups.size() != 8U) {
      return false;
    }
  } else {
    if (text.find("::", compressed + 2U) != std::string_view::npos) return false;
    std::vector<std::uint16_t> left;
    std::vector<std::uint16_t> right;
    const std::string_view left_text = text.substr(0U, compressed);
    const std::string_view right_text = text.substr(compressed + 2U);
    if (!left_text.empty() && !parse_ipv6_groups(left_text, true, &left)) {
      return false;
    }
    if (!right_text.empty() && !parse_ipv6_groups(right_text, true, &right)) {
      return false;
    }
    if (left.size() + right.size() >= 8U) return false;
    groups = left;
    groups.resize(8U - right.size(), 0U);
    groups.insert(groups.end(), right.begin(), right.end());
  }
  out->fill(0U);
  for (std::size_t i = 0; i < groups.size(); ++i) {
    (*out)[i * 2U] = static_cast<std::uint8_t>(groups[i] >> 8U);
    (*out)[i * 2U + 1U] = static_cast<std::uint8_t>(groups[i] & 0xFFU);
  }
  return true;
}

bool parse_ipv4(std::string_view text, std::array<std::uint8_t, 4>* out) {
  if (out == nullptr || text.empty()) return false;
  std::array<std::uint8_t, 4> bytes{};
  std::size_t start = 0;
  for (std::size_t part = 0; part < 4U; ++part) {
    const std::size_t dot =
        part == 3U ? text.size() : text.find('.', start);
    if (dot == std::string_view::npos || dot == start ||
        dot - start > 3U) {
      return false;
    }
    unsigned int value = 0;
    for (std::size_t i = start; i < dot; ++i) {
      if (text[i] < '0' || text[i] > '9') return false;
      value = value * 10U + static_cast<unsigned int>(text[i] - '0');
    }
    if (value > 255U) return false;
    bytes[part] = static_cast<std::uint8_t>(value);
    start = part == 3U ? dot : dot + 1U;
  }
  if (start != text.size()) return false;
  *out = bytes;
  return true;
}

bool send_all(ByteChannel& channel, const void* data, std::size_t size) {
  auto sent = channel.send(data, size);
  return sent.ok() && sent.value() == size;
}

Result<void> read_exact(ByteChannel& channel, void* data, std::size_t size,
                        int timeout_ms) {
  auto* bytes = static_cast<std::uint8_t*>(data);
  std::size_t done = 0;
  const std::int64_t deadline = now_ms() + std::max(1, timeout_ms);
  while (done < size) {
    const std::int64_t remaining = deadline - now_ms();
    if (remaining <= 0) return io_error(__func__, "timed out");
    const IoResult result = channel.receive(
        bytes + done, size - done,
        static_cast<int>(std::min<std::int64_t>(remaining, 60000)));
    if (result.status == IoStatus::kClosed) {
      return io_error(__func__, "connection closed during handshake");
    }
    if (result.status == IoStatus::kTimeout || result.bytes == 0U) {
      return io_error(__func__, "timed out");
    }
    done += result.bytes;
  }
  return {};
}

std::string strip_comments(std::string_view input) {
  std::string output;
  output.reserve(input.size());
  char quote = 0;
  bool escaped = false;
  for (std::size_t i = 0; i < input.size(); ++i) {
    const char c = input[i];
    if (quote != 0U) {
      output.push_back(c);
      if (escaped) {
        escaped = false;
      } else if (c == '\\') {
        escaped = true;
      } else if (c == quote) {
        quote = 0;
      }
      continue;
    }
    if (c == '"' || c == '\'') {
      quote = c;
      output.push_back(c);
      continue;
    }
    if (c == '/' && i + 1U < input.size() && input[i + 1U] == '/') {
      while (i < input.size() && input[i] != '\n') ++i;
      if (i < input.size()) output.push_back('\n');
      continue;
    }
    if (c == '/' && i + 1U < input.size() && input[i + 1U] == '*') {
      i += 2U;
      while (i + 1U < input.size() &&
             !(input[i] == '*' && input[i + 1U] == '/')) {
        ++i;
      }
      if (i + 1U < input.size()) ++i;
      continue;
    }
    output.push_back(c);
  }
  return output;
}

bool word_char(char c) {
  const unsigned char value = static_cast<unsigned char>(c);
  return std::isalnum(value) != 0 || c == '_';
}

std::size_t find_keyword(std::string_view text, std::string_view keyword,
                         std::size_t from) {
  char quote = 0;
  bool escaped = false;
  for (std::size_t i = from; i + keyword.size() <= text.size(); ++i) {
    const char c = text[i];
    if (quote != 0U) {
      if (escaped) {
        escaped = false;
      } else if (c == '\\') {
        escaped = true;
      } else if (c == quote) {
        quote = 0;
      }
      continue;
    }
    if (c == '"' || c == '\'') {
      quote = c;
      continue;
    }
    if (text.substr(i, keyword.size()) != keyword) continue;
    const bool left_ok = i == 0U || !word_char(text[i - 1U]);
    const std::size_t after = i + keyword.size();
    const bool right_ok = after == text.size() || !word_char(text[after]);
    if (left_ok && right_ok) return i;
  }
  return std::string_view::npos;
}

std::size_t find_matching_paren(std::string_view text, std::size_t open) {
  int depth = 0;
  char quote = 0;
  bool escaped = false;
  for (std::size_t i = open; i < text.size(); ++i) {
    const char c = text[i];
    if (quote != 0U) {
      if (escaped) {
        escaped = false;
      } else if (c == '\\') {
        escaped = true;
      } else if (c == quote) {
        quote = 0;
      }
      continue;
    }
    if (c == '"' || c == '\'') {
      quote = c;
    } else if (c == '(') {
      ++depth;
    } else if (c == ')') {
      --depth;
      if (depth == 0) return i;
    }
  }
  return std::string_view::npos;
}

Result<std::string> read_quoted(std::string_view text, std::size_t from) {
  std::size_t i = from;
  while (i < text.size() &&
         std::isspace(static_cast<unsigned char>(text[i])) != 0) {
    ++i;
  }
  if (i >= text.size() || (text[i] != '"' && text[i] != '\'')) {
    return format_error(__func__, "expected a quoted string");
  }
  const char quote = text[i++];
  std::string value;
  while (i < text.size()) {
    const char c = text[i++];
    if (c == '\\' && i < text.size()) {
      value.push_back(text[i++]);
      continue;
    }
    if (c == quote) return value;
    value.push_back(c);
  }
  return format_error(__func__, "unterminated quoted string");
}

enum class TokenType {
  kIdent,
  kString,
  kNumber,
  kLParen,
  kRParen,
  kComma,
  kAnd,
  kOr,
  kNot,
  kEq,
  kNe,
  kEnd,
};

struct Token {
  TokenType type = TokenType::kEnd;
  std::string text;
};

bool tokenize(std::string_view expression, std::vector<Token>* out) {
  if (out == nullptr) return false;
  out->clear();
  std::size_t i = 0;
  while (i < expression.size()) {
    const unsigned char c = static_cast<unsigned char>(expression[i]);
    if (std::isspace(c) != 0) {
      ++i;
      continue;
    }
    if (c == '"' || c == '\'') {
      const char quote = static_cast<char>(c);
      ++i;
      std::string value;
      bool closed = false;
      while (i < expression.size()) {
        const char current = expression[i++];
        if (current == '\\' && i < expression.size()) {
          value.push_back(expression[i++]);
          continue;
        }
        if (current == quote) {
          closed = true;
          break;
        }
        value.push_back(current);
      }
      if (!closed) return false;
      out->push_back({TokenType::kString, std::move(value)});
      continue;
    }
    if (std::isalpha(c) != 0 || c == '_') {
      const std::size_t start = i++;
      while (i < expression.size()) {
        const unsigned char next =
            static_cast<unsigned char>(expression[i]);
        if (std::isalnum(next) == 0 && next != '_') break;
        ++i;
      }
      out->push_back({TokenType::kIdent,
                      std::string(expression.substr(start, i - start))});
      continue;
    }
    if (std::isdigit(c) != 0) {
      const std::size_t start = i++;
      while (i < expression.size() &&
             std::isdigit(static_cast<unsigned char>(expression[i])) != 0) {
        ++i;
      }
      out->push_back({TokenType::kNumber,
                      std::string(expression.substr(start, i - start))});
      continue;
    }
    if (expression[i] == '&' && i + 1U < expression.size() &&
        expression[i + 1U] == '&') {
      out->push_back({TokenType::kAnd, "&&"});
      i += 2U;
      continue;
    }
    if (expression[i] == '|' && i + 1U < expression.size() &&
        expression[i + 1U] == '|') {
      out->push_back({TokenType::kOr, "||"});
      i += 2U;
      continue;
    }
    if (expression[i] == '=' && i + 1U < expression.size() &&
        expression[i + 1U] == '=') {
      out->push_back({TokenType::kEq, "=="});
      i += 2U;
      continue;
    }
    if (expression[i] == '!') {
      if (i + 1U < expression.size() && expression[i + 1U] == '=') {
        out->push_back({TokenType::kNe, "!="});
        i += 2U;
      } else {
        out->push_back({TokenType::kNot, "!"});
        ++i;
      }
      continue;
    }
    switch (expression[i]) {
      case '(':
        out->push_back({TokenType::kLParen, "("});
        ++i;
        continue;
      case ')':
        out->push_back({TokenType::kRParen, ")"});
        ++i;
        continue;
      case ',':
        out->push_back({TokenType::kComma, ","});
        ++i;
        continue;
      default:
        return false;
    }
  }
  out->push_back({TokenType::kEnd, {}});
  return true;
}

bool glob_match(std::string_view value, std::string_view pattern) {
  std::size_t v = 0;
  std::size_t p = 0;
  std::size_t star = std::string_view::npos;
  std::size_t matched = 0;
  while (v < value.size()) {
    if (p < pattern.size() &&
        (pattern[p] == '?' ||
         std::tolower(static_cast<unsigned char>(pattern[p])) ==
             std::tolower(static_cast<unsigned char>(value[v])))) {
      ++v;
      ++p;
    } else if (p < pattern.size() && pattern[p] == '*') {
      star = p++;
      matched = v;
    } else if (star != std::string_view::npos) {
      p = star + 1U;
      v = ++matched;
    } else {
      return false;
    }
  }
  while (p < pattern.size() && pattern[p] == '*') ++p;
  return p == pattern.size();
}

bool domain_matches(std::string_view host, std::string_view domain) {
  if (iequals(host, domain)) return true;
  if (!domain.empty() && domain.front() == '.') {
    return host.size() > domain.size() &&
           iequals(host.substr(host.size() - domain.size()), domain);
  }
  return host.size() > domain.size() && host[host.size() - domain.size() - 1U] == '.' &&
         iequals(host.substr(host.size() - domain.size()), domain);
}

bool evaluate_function(const std::string& name,
                       const std::vector<std::string>& args) {
  if (name == "shexpmatch" && args.size() == 2U) {
    return glob_match(args[0], args[1]);
  }
  if (name == "dnsdomainis" && args.size() == 2U) {
    return domain_matches(args[0], args[1]);
  }
  if (name == "isplainhostname" && args.size() == 1U) {
    return args[0].find('.') == std::string::npos;
  }
  if (name == "isresolvable" && args.size() == 1U) {
    return resolve_host(args[0]).ok();
  }
  if (name == "localhostordomainis" && args.size() == 2U) {
    if (iequals(args[0], args[1])) return true;
    const std::size_t dot = args[0].find('.');
    return dot != std::string::npos && iequals(args[0].substr(0U, dot), args[1]);
  }
  if (name == "isinnet" && args.size() == 3U) {
    std::array<std::uint8_t, 4> address{};
    if (!parse_ipv4(args[0], &address)) {
      auto resolved = resolve_host(args[0]);
      if (!resolved || !parse_ipv4(resolved.value(), &address)) return false;
    }
    std::array<std::uint8_t, 4> network{};
    std::array<std::uint8_t, 4> mask{};
    if (!parse_ipv4(args[1], &network) || !parse_ipv4(args[2], &mask)) {
      return false;
    }
    for (std::size_t i = 0; i < address.size(); ++i) {
      if ((address[i] & mask[i]) != (network[i] & mask[i])) return false;
    }
    return true;
  }
  return false;
}

class ExpressionParser {
 public:
  ExpressionParser(std::vector<Token> tokens, std::string_view url,
                   std::string_view host)
      : tokens_(std::move(tokens)), url_(url), host_(host) {}

  Result<bool> evaluate() {
    auto value = parse_or();
    if (!value) return value.error();
    if (current().type != TokenType::kEnd) return false;
    return value.value();
  }

 private:
  const Token& current() const { return tokens_[position_]; }

  bool match(TokenType type) {
    if (current().type != type) return false;
    ++position_;
    return true;
  }

  Result<bool> parse_or() {
    auto left = parse_and();
    if (!left) return left.error();
    bool value = left.value();
    while (match(TokenType::kOr)) {
      auto right = parse_and();
      if (!right) return right.error();
      value = value || right.value();
    }
    return value;
  }

  Result<bool> parse_and() {
    auto left = parse_unary();
    if (!left) return left.error();
    bool value = left.value();
    while (match(TokenType::kAnd)) {
      auto right = parse_unary();
      if (!right) return right.error();
      value = value && right.value();
    }
    return value;
  }

  Result<bool> parse_unary() {
    if (match(TokenType::kNot)) {
      auto value = parse_unary();
      if (!value) return value.error();
      return !value.value();
    }
    if (match(TokenType::kLParen)) {
      auto value = parse_or();
      if (!value) return value.error();
      if (!match(TokenType::kRParen)) return false;
      return value.value();
    }
    return parse_primary();
  }

  Result<std::string> parse_argument() {
    if (current().type == TokenType::kString) {
      std::string value = current().text;
      ++position_;
      return value;
    }
    if (current().type == TokenType::kIdent) {
      const std::string name = lower(current().text);
      ++position_;
      if (name == "url") return std::string(url_);
      if (name == "host") return std::string(host_);
      if (name == "true" || name == "false") return name;
    }
    return format_error(__func__, "unsupported PAC argument");
  }

  Result<bool> parse_primary() {
    if (current().type == TokenType::kString) {
      const bool non_empty = !current().text.empty();
      ++position_;
      return non_empty;
    }
    if (current().type != TokenType::kIdent) return false;
    const std::string name = lower(current().text);
    ++position_;
    if (name == "true") return true;
    if (name == "false") return false;
    if (name == "url" || name == "host") {
      const std::string value = name == "url" ? std::string(url_) : std::string(host_);
      if (current().type == TokenType::kEq ||
          current().type == TokenType::kNe) {
        const bool equal_requested = current().type == TokenType::kEq;
        ++position_;
        if (current().type != TokenType::kString) return false;
        const bool equal = iequals(value, current().text);
        ++position_;
        return equal_requested ? equal : !equal;
      }
      return !value.empty();
    }
    if (!match(TokenType::kLParen)) return false;
    std::vector<std::string> args;
    if (current().type != TokenType::kRParen) {
      for (;;) {
        auto argument = parse_argument();
        if (!argument) return argument.error();
        args.push_back(std::move(argument).take());
        if (!match(TokenType::kComma)) break;
      }
    }
    if (!match(TokenType::kRParen)) return false;
    return evaluate_function(name, args);
  }

  std::vector<Token> tokens_;
  std::string_view url_;
  std::string_view host_;
  std::size_t position_ = 0;
};

struct IfRule {
  std::string condition;
  std::size_t return_keyword = 0;
};

std::vector<IfRule> collect_if_rules(const std::string& script) {
  std::vector<IfRule> rules;
  std::size_t search = 0;
  for (;;) {
    const std::size_t keyword = find_keyword(script, "if", search);
    if (keyword == std::string_view::npos) break;
    const std::size_t open = script.find('(', keyword + 2U);
    if (open == std::string::npos) break;
    const std::size_t close = find_matching_paren(script, open);
    if (close == std::string::npos) break;
    const std::size_t ret = find_keyword(script, "return", close + 1U);
    if (ret != std::string::npos) {
      auto value = read_quoted(script, ret + 6U);
      if (value) {
        rules.push_back(
            {script.substr(open + 1U, close - open - 1U), ret});
      }
    }
    search = close + 1U;
  }
  return rules;
}

bool contains_position(const std::vector<std::size_t>& positions,
                       std::size_t value) {
  return std::find(positions.begin(), positions.end(), value) !=
         positions.end();
}

Result<bool> evaluate_condition(const IfRule& rule, std::string_view url,
                                std::string_view host) {
  std::vector<Token> tokens;
  if (!tokenize(rule.condition, &tokens)) return false;
  ExpressionParser parser(std::move(tokens), url, host);
  return parser.evaluate();
}

}  // namespace

Result<Endpoint> parse_proxy_endpoint(std::string_view url,
                                      ProxyCredentials* credentials) {
  if (credentials != nullptr) *credentials = ProxyCredentials{};
  const std::size_t separator = url.find("://");
  if (separator == std::string_view::npos) {
    return invalid_error(__func__, "missing scheme in '" + std::string(url) + "'");
  }
  const std::string scheme = lower(url.substr(0U, separator));
  if (scheme != "http" && scheme != "https" && scheme != "socks5" &&
      scheme != "socks5h") {
    return invalid_error(__func__, "unsupported proxy scheme '" + scheme + "'");
  }
  std::size_t begin = separator + 3U;
  std::size_t end = url.find_first_of("/?#", begin);
  std::string authority(url.substr(begin, end == std::string_view::npos
                                              ? std::string_view::npos
                                              : end - begin));
  if (end != std::string_view::npos) {
    const std::string_view suffix = url.substr(end);
    if (suffix != "/" && suffix != "//") {
      return invalid_error(__func__, "proxy URL must not carry a path");
    }
  }
  const std::size_t at = authority.find_last_of('@');
  if (at != std::string::npos) {
    const std::string userinfo = authority.substr(0U, at);
    authority.erase(0U, at + 1U);
    const std::size_t colon = userinfo.find(':');
    if (credentials != nullptr) {
      if (colon == std::string::npos) {
        credentials->username = percent_decode(userinfo);
      } else {
        credentials->username = percent_decode(userinfo.substr(0U, colon));
        credentials->password = percent_decode(userinfo.substr(colon + 1U));
      }
    }
  }
  if (authority.empty()) {
    return invalid_error(__func__, "proxy URL has no host");
  }
  std::string host;
  std::string port;
  if (authority.front() == '[') {
    const std::size_t bracket = authority.find(']');
    if (bracket == std::string::npos || bracket == 1U) {
      return invalid_error(__func__, "malformed bracketed proxy host");
    }
    host = authority.substr(1U, bracket - 1U);
    const std::string rest = authority.substr(bracket + 1U);
    if (!rest.empty()) {
      if (rest.front() != ':') {
        return invalid_error(__func__, "malformed proxy authority");
      }
      port = rest.substr(1U);
    }
  } else {
    const std::size_t colon = authority.find_last_of(':');
    if (colon == std::string::npos) {
      host = authority;
    } else {
      host = authority.substr(0U, colon);
      port = authority.substr(colon + 1U);
    }
  }
  if (port.empty()) {
    if (scheme == "http") port = "80";
    if (scheme == "https") port = "443";
    if (scheme == "socks5" || scheme == "socks5h") port = "1080";
  }
  if (host.empty()) return invalid_error(__func__, "proxy URL has no host");
  Endpoint endpoint;
  endpoint.host = host;
  if (!parse_port_text(port, &endpoint.port)) {
    return invalid_error(__func__, "invalid proxy port '" + port + "'");
  }
  return endpoint;
}

Result<std::string> proxy_scheme(std::string_view url) {
  const std::size_t separator = url.find("://");
  if (separator == std::string_view::npos) {
    return invalid_error(__func__, "missing scheme in '" + std::string(url) + "'");
  }
  return lower(url.substr(0U, separator));
}

Result<std::unique_ptr<TcpConnection>> socks5_connect(
    std::string_view proxy_url, std::string_view target_host,
    std::uint16_t target_port, int timeout_ms) {
  auto scheme = proxy_scheme(proxy_url);
  if (!scheme) return scheme.error();
  if (scheme.value() != "socks5" && scheme.value() != "socks5h") {
    return invalid_error(__func__, "expected a socks5:// proxy URL");
  }
  if (target_host.empty()) return invalid_error(__func__, "empty target host");
  if (target_port == 0U) return invalid_error(__func__, "invalid target port");

  ProxyCredentials credentials;
  auto proxy = parse_proxy_endpoint(proxy_url, &credentials);
  if (!proxy) return proxy.error();

  auto connected = tcp_connect(proxy.value(), timeout_ms);
  if (!connected) return connected.error();
  auto channel = std::move(connected).take();

  const bool use_auth = !credentials.username.empty() ||
                        !credentials.password.empty();
  // Build with push_back(): GCC 15/16 misreports an initializer-list followed
  // by push_back() as an out-of-bounds store under -Werror=array-bounds.
  std::vector<std::uint8_t> greeting;
  greeting.reserve(use_auth ? 4U : 3U);
  greeting.push_back(5U);
  greeting.push_back(static_cast<std::uint8_t>(use_auth ? 2U : 1U));
  greeting.push_back(0U);
  if (use_auth) greeting.push_back(2U);
  if (!send_all(*channel, greeting.data(), greeting.size())) {
    return io_error(__func__, "failed to send SOCKS5 greeting");
  }
  std::array<std::uint8_t, 2> method{};
  auto method_read = read_exact(*channel, method.data(), method.size(),
                                timeout_ms);
  if (!method_read) return method_read.error();
  if (method[0] != 5U || method[1] == 0xFFU) {
    return format_error(__func__, "SOCKS5 proxy rejected all auth methods");
  }
  if (method[1] == 2U) {
    if (!use_auth) {
      return format_error(__func__, "SOCKS5 proxy requested unexpected auth");
    }
    if (credentials.username.size() > 255U ||
        credentials.password.size() > 255U) {
      return invalid_error(__func__, "SOCKS5 credentials are too long");
    }
    std::vector<std::uint8_t> auth;
    auth.reserve(2U + credentials.username.size() +
                 credentials.password.size());
    auth.push_back(1U);
    auth.push_back(
        static_cast<std::uint8_t>(credentials.username.size()));
    auth.insert(auth.end(), credentials.username.begin(),
                credentials.username.end());
    auth.push_back(
        static_cast<std::uint8_t>(credentials.password.size()));
    auth.insert(auth.end(), credentials.password.begin(),
                credentials.password.end());
    if (!send_all(*channel, auth.data(), auth.size())) {
      return io_error(__func__, "failed to send SOCKS5 auth");
    }
    std::array<std::uint8_t, 2> auth_reply{};
    auto auth_read = read_exact(*channel, auth_reply.data(), auth_reply.size(),
                                timeout_ms);
    if (!auth_read) return auth_read.error();
    if (auth_reply[0] != 1U || auth_reply[1] != 0U) {
      return format_error(__func__, "SOCKS5 proxy rejected credentials");
    }
  } else if (method[1] != 0U) {
    return format_error(__func__, "SOCKS5 proxy selected an unsupported method");
  }

  std::vector<std::uint8_t> request;
  request.reserve(9U + target_host.size());
  request.push_back(5U);
  request.push_back(1U);
  request.push_back(0U);
  std::array<std::uint8_t, 4> ipv4{};
  std::array<std::uint8_t, 16> ipv6{};
  if (parse_ipv4(target_host, &ipv4)) {
    request.push_back(1U);
    request.insert(request.end(), ipv4.begin(), ipv4.end());
  } else if (parse_ipv6(target_host, &ipv6)) {
    request.push_back(4U);
    request.insert(request.end(), ipv6.begin(), ipv6.end());
  } else {
    if (target_host.size() > 255U) {
      return invalid_error(__func__, "SOCKS5 domain name is too long");
    }
    request.push_back(3U);
    request.push_back(static_cast<std::uint8_t>(target_host.size()));
    request.insert(request.end(), target_host.begin(), target_host.end());
  }
  request.push_back(static_cast<std::uint8_t>(target_port >> 8U));
  request.push_back(static_cast<std::uint8_t>(target_port & 0xFFU));
  if (!send_all(*channel, request.data(), request.size())) {
    return io_error(__func__, "failed to send SOCKS5 CONNECT");
  }

  std::array<std::uint8_t, 4> reply{};
  auto reply_read = read_exact(*channel, reply.data(), reply.size(), timeout_ms);
  if (!reply_read) return reply_read.error();
  if (reply[0] != 5U) {
    return format_error(__func__, "malformed SOCKS5 reply");
  }
  if (reply[1] != 0U) {
    return io_error(__func__, "SOCKS5 CONNECT failed with reply code " +
                                  std::to_string(reply[1]));
  }
  std::size_t address_size = 0;
  if (reply[3] == 1U) {
    address_size = 4U;
  } else if (reply[3] == 4U) {
    address_size = 16U;
  } else if (reply[3] == 3U) {
    std::array<std::uint8_t, 1> length{};
    auto length_read = read_exact(*channel, length.data(), length.size(),
                                  timeout_ms);
    if (!length_read) return length_read.error();
    address_size = length[0];
  } else {
    return format_error(__func__, "malformed SOCKS5 reply address type");
  }
  std::vector<std::uint8_t> bound_address(address_size);
  if (address_size > 0U) {
    auto address_read = read_exact(*channel, bound_address.data(),
                                   bound_address.size(), timeout_ms);
    if (!address_read) return address_read.error();
  }
  std::array<std::uint8_t, 2> bound_port{};
  auto port_read = read_exact(*channel, bound_port.data(), bound_port.size(),
                              timeout_ms);
  if (!port_read) return port_read.error();
  return channel;
}

// Reads bytes one at a time until the CRLFCRLF that ends the CONNECT response
// head. Reading byte-wise avoids swallowing tunnel bytes that a proxy may send
// immediately after the head (TLS servers normally wait for the client, but a
// proxy can coalesce data). Anything read past the delimiter is returned in
// `prefix` so the caller can hand it to the TLS layer.
Result<std::string> read_connect_head(ByteChannel& channel, int timeout_ms,
                                      std::string* prefix) {
  std::string head;
  head.reserve(512U);
  std::array<char, 1> byte{};
  const std::int64_t deadline = now_ms() + std::max(1, timeout_ms);
  for (;;) {
    const std::int64_t remaining = deadline - now_ms();
    if (remaining <= 0) return io_error(__func__, "timed out");
    auto read = read_exact(
        channel, byte.data(), byte.size(),
        static_cast<int>(std::min<std::int64_t>(remaining, 60000)));
    if (!read) return read.error();
    head.push_back(byte[0]);
    if (head.size() < 4U) continue;
    const std::size_t end = head.size() - 4U;
    if (head[end] != '\r' || head[end + 1U] != '\n' ||
        head[end + 2U] != '\r' || head[end + 3U] != '\n') {
      continue;
    }
    if (prefix != nullptr) prefix->clear();
    if (head.size() > end + 4U) {
      const std::string extra(head.data() + end + 4U, head.size() - end - 4U);
      if (prefix != nullptr) *prefix = extra;
      head.erase(end + 4U);
    }
    return head;
  }
}

int connect_status_code(std::string_view head) {
  const std::size_t space = head.find(' ');
  if (space == std::string_view::npos || space + 3U > head.size()) return 0;
  int code = 0;
  for (std::size_t i = 0; i < 3U; ++i) {
    const char c = head[space + 1U + i];
    if (c < '0' || c > '9') return 0;
    code = code * 10 + (c - '0');
  }
  return code;
}

Result<std::unique_ptr<TcpConnection>> http_connect(
    std::string_view proxy_url, std::string_view target_host,
    std::uint16_t target_port, int timeout_ms, std::string* prefix) {
  if (prefix != nullptr) prefix->clear();
  auto scheme = proxy_scheme(proxy_url);
  if (!scheme) return scheme.error();
  if (scheme.value() != "http") {
    return invalid_error(__func__, "expected an http:// proxy URL");
  }
  if (target_host.empty()) return invalid_error(__func__, "empty target host");
  if (target_port == 0U) return invalid_error(__func__, "invalid target port");

  ProxyCredentials credentials;
  auto proxy = parse_proxy_endpoint(proxy_url, &credentials);
  if (!proxy) return proxy.error();

  auto connected = tcp_connect(proxy.value(), timeout_ms);
  if (!connected) return connected.error();
  auto channel = std::move(connected).take();

  // CONNECT uses authority-form: host:port. Bracket IPv6 literals; the caller
  // passes the bare address without brackets, matching socks5_connect().
  std::string authority;
  std::array<std::uint8_t, 16> ipv6{};
  if (target_host.find(':') != std::string_view::npos &&
      parse_ipv6(target_host, &ipv6)) {
    authority = '[';
    authority += target_host;
    authority += ']';
  } else {
    authority = std::string(target_host);
  }
  authority += ':';
  authority += std::to_string(target_port);

  std::string request = "CONNECT " + authority + " HTTP/1.1\r\nHost: " +
                        authority + "\r\n";
  const bool use_auth = !credentials.username.empty() ||
                        !credentials.password.empty();
  if (use_auth) {
    const std::string token =
        credentials.username + ":" + credentials.password;
    request += "Proxy-Authorization: Basic " +
               foundation::base64_encode(token) + "\r\n";
  }
  request += "\r\n";
  if (!send_all(*channel, request.data(), request.size())) {
    return io_error(__func__, "failed to send HTTP CONNECT");
  }

  auto head = read_connect_head(*channel, timeout_ms, prefix);
  if (!head) return head.error();
  const int code = connect_status_code(head.value());
  if (code < 200 || code >= 300) {
    return format_error(__func__, "HTTP CONNECT failed with status " +
                                      std::to_string(code));
  }
  return channel;
}

Result<ProxyDecision> parse_proxy_return(std::string_view value) {
  std::size_t start = 0;
  while (start <= value.size()) {
    const std::size_t semicolon = value.find(';', start);
    // Keep trim's result alive: binding a string_view to that temporary would
    // leave `words` dangling once the full expression ends.
    const std::string part = foundation::trim(value.substr(
        start, semicolon == std::string_view::npos ? std::string_view::npos
                                                   : semicolon - start));
    std::vector<std::string> words;
    std::size_t word_start = 0;
    for (std::size_t i = 0; i <= part.size(); ++i) {
      if (i == part.size() ||
          std::isspace(static_cast<unsigned char>(part[i])) != 0) {
        if (i > word_start) words.push_back(part.substr(word_start, i - word_start));
        word_start = i + 1U;
      }
    }
    if (!words.empty()) {
      const std::string kind = lower(words[0]);
      if (kind == "direct") {
        return ProxyDecision{ProxyKind::kDirect, {}};
      }
      if (words.size() >= 2U && (kind == "proxy" || kind == "http")) {
        auto checked = parse_proxy_endpoint("http://" + std::string(words[1]));
        if (checked) {
          return ProxyDecision{ProxyKind::kHttp,
                               "http://" + std::string(words[1])};
        }
      }
      if (words.size() >= 2U && (kind == "socks" || kind == "socks5")) {
        auto checked = parse_proxy_endpoint("socks5://" + std::string(words[1]));
        if (checked) {
          return ProxyDecision{ProxyKind::kSocks5,
                               "socks5://" + std::string(words[1])};
        }
      }
    }
    if (semicolon == std::string_view::npos) break;
    start = semicolon + 1U;
  }
  return format_error(__func__, "PAC return value has no supported proxy entry");
}

Result<ProxyDecision> resolve_pac(std::string_view script, std::string_view url,
                                  std::string_view host) {
  const std::string cleaned = strip_comments(script);
  const std::vector<IfRule> rules = collect_if_rules(cleaned);
  std::vector<std::size_t> consumed;
  for (const IfRule& rule : rules) {
    consumed.push_back(rule.return_keyword);
    auto matched = evaluate_condition(rule, url, host);
    if (!matched) return matched.error();
    if (matched.value()) {
      auto value = read_quoted(cleaned, rule.return_keyword + 6U);
      if (!value) return value.error();
      return parse_proxy_return(value.value());
    }
  }
  std::size_t search = 0;
  for (;;) {
    const std::size_t keyword = find_keyword(cleaned, "return", search);
    if (keyword == std::string_view::npos) break;
    if (!contains_position(consumed, keyword)) {
      auto value = read_quoted(cleaned, keyword + 6U);
      if (!value) return value.error();
      return parse_proxy_return(value.value());
    }
    search = keyword + 6U;
  }
  return format_error(__func__, "PAC script has no reachable return statement");
}

Result<std::string> load_pac_file(std::string_view location) {
  std::string path(location);
  if (path.rfind("file://", 0U) == 0U) {
    path.erase(0U, 7U);
#if defined(_WIN32)
    if (path.size() > 2U && path[0] == '/' && path[2] == ':') {
      path.erase(0U, 1U);
    }
#endif
  }
  if (path.empty()) return invalid_error(__func__, "empty PAC file path");
  std::ifstream input(path, std::ios::binary);
  if (!input) return io_error(__func__, "cannot open PAC file '" + path + "'");
  std::string script((std::istreambuf_iterator<char>(input)),
                     std::istreambuf_iterator<char>());
  input.close();
  if (script.empty()) return format_error(__func__, "PAC file is empty");
  return script;
}

}  // namespace apparch::platform
