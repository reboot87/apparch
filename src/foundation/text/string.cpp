#include "foundation/text/string.hpp"

#include <cctype>

namespace apparch::foundation {

std::string trim(std::string_view input) {
  std::size_t first = 0;
  while (first < input.size() &&
         std::isspace(static_cast<unsigned char>(input[first])) != 0) {
    ++first;
  }
  std::size_t last = input.size();
  while (last > first &&
         std::isspace(static_cast<unsigned char>(input[last - 1])) != 0) {
    --last;
  }
  return std::string(input.substr(first, last - first));
}

std::string to_lower(std::string_view input) {
  std::string result(input);
  for (char& c : result) {
    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  }
  return result;
}

std::string to_upper(std::string_view input) {
  std::string result(input);
  for (char& c : result) {
    c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
  }
  return result;
}

std::string ltrim(std::string_view input) {
  std::size_t first = 0;
  while (first < input.size() &&
         std::isspace(static_cast<unsigned char>(input[first])) != 0) {
    ++first;
  }
  return std::string(input.substr(first));
}

std::string rtrim(std::string_view input) {
  std::size_t last = input.size();
  while (last > 0 &&
         std::isspace(static_cast<unsigned char>(input[last - 1])) != 0) {
    --last;
  }
  return std::string(input.substr(0, last));
}

std::size_t replace_all(std::string& input, std::string_view from,
                        std::string_view to) {
  if (from.empty()) return 0U;
  std::size_t count = 0;
  std::size_t at = 0;
  while ((at = input.find(from.data(), at, from.size())) != std::string::npos) {
    input.replace(at, from.size(), to.data(), to.size());
    at += to.size();
    ++count;
  }
  return count;
}

std::string pad_left(std::string_view input, std::size_t width, char fill) {
  std::string out;
  if (input.size() < width) {
    out.assign(width - input.size(), fill);
  }
  out.append(input.data(), input.size());
  return out;
}

std::string pad_right(std::string_view input, std::size_t width, char fill) {
  std::string out(input);
  if (input.size() < width) {
    out.append(width - input.size(), fill);
  }
  return out;
}

std::vector<std::string> split(std::string_view input, char delimiter) {
  std::vector<std::string> parts;
  std::size_t start = 0;
  for (std::size_t i = 0; i <= input.size(); ++i) {
    if (i == input.size() || input[i] == delimiter) {
      parts.emplace_back(input.substr(start, i - start));
      start = i + 1;
    }
  }
  return parts;
}

bool contains(std::string_view input, std::string_view needle) noexcept {
  return input.find(needle) != std::string_view::npos;
}

bool starts_with(std::string_view input, std::string_view prefix) noexcept {
  return input.size() >= prefix.size() &&
         input.compare(0U, prefix.size(), prefix) == 0;
}

bool ends_with(std::string_view input, std::string_view suffix) noexcept {
  return input.size() >= suffix.size() &&
         input.compare(input.size() - suffix.size(), suffix.size(), suffix) == 0;
}

std::string join(const std::vector<std::string>& parts,
                 std::string_view separator) {
  std::string out;
  for (std::size_t index = 0; index < parts.size(); ++index) {
    if (index != 0U) {
      out.append(separator.data(), separator.size());
    }
    out += parts[index];
  }
  return out;
}

std::string replace(std::string_view input, std::string_view from,
                    std::string_view to) {
  if (from.empty()) {
    return std::string(input);
  }

  std::string out;
  std::size_t cursor = 0U;
  while (cursor < input.size()) {
    const std::size_t found = input.find(from, cursor);
    if (found == std::string_view::npos) {
      out.append(input.substr(cursor));
      break;
    }
    out.append(input.substr(cursor, found - cursor));
    out.append(to.data(), to.size());
    cursor = found + from.size();
  }
  return out;
}

namespace {

bool is_utf8_continuation(unsigned char byte) noexcept {
  return (byte & 0xC0U) == 0x80U;
}

}  // namespace

bool utf8_valid(std::string_view input) noexcept {
  std::size_t index = 0U;
  while (index < input.size()) {
    const unsigned char first = static_cast<unsigned char>(input[index]);
    std::size_t extra = 0U;
    unsigned char second_min = 0x80U;
    unsigned char second_max = 0xBFU;

    if (first <= 0x7FU) {
      ++index;
      continue;
    }
    if (first >= 0xC2U && first <= 0xDFU) {
      extra = 1U;
    } else if (first >= 0xE0U && first <= 0xEFU) {
      extra = 2U;
      if (first == 0xE0U) {
        second_min = 0xA0U;
      } else if (first == 0xEDU) {
        second_max = 0x9FU;
      }
    } else if (first >= 0xF0U && first <= 0xF4U) {
      extra = 3U;
      if (first == 0xF0U) {
        second_min = 0x90U;
      } else if (first == 0xF4U) {
        second_max = 0x8FU;
      }
    } else {
      return false;
    }

    if (index + extra >= input.size()) {
      return false;
    }
    const unsigned char second = static_cast<unsigned char>(input[index + 1U]);
    if (second < second_min || second > second_max) {
      return false;
    }
    for (std::size_t offset = 2U; offset <= extra; ++offset) {
      if (!is_utf8_continuation(
              static_cast<unsigned char>(input[index + offset]))) {
        return false;
      }
    }
    index += extra + 1U;
  }
  return true;
}

std::size_t utf8_length(std::string_view input) noexcept {
  if (!utf8_valid(input)) {
    return 0U;
  }
  std::size_t count = 0U;
  for (const char ch : input) {
    if (!is_utf8_continuation(static_cast<unsigned char>(ch))) {
      ++count;
    }
  }
  return count;
}

namespace {

int hex_value(char ch) noexcept {
  if (ch >= '0' && ch <= '9') {
    return ch - '0';
  }
  if (ch >= 'a' && ch <= 'f') {
    return ch - 'a' + 10;
  }
  if (ch >= 'A' && ch <= 'F') {
    return ch - 'A' + 10;
  }
  return -1;
}

bool url_unreserved(char ch) noexcept {
  const unsigned char value = static_cast<unsigned char>(ch);
  return (value >= 'a' && value <= 'z') ||
         (value >= 'A' && value <= 'Z') ||
         (value >= '0' && value <= '9') ||
         ch == '-' || ch == '_' || ch == '.' || ch == '~';
}

}  // namespace

std::string url_encode(std::string_view input) {
  static constexpr char kDigits[] = "0123456789ABCDEF";
  std::string out;
  out.reserve(input.size());
  for (const char ch : input) {
    if (url_unreserved(ch)) {
      out.push_back(ch);
    } else {
      const unsigned char value = static_cast<unsigned char>(ch);
      out.push_back('%');
      out.push_back(kDigits[value >> 4]);
      out.push_back(kDigits[value & 0xFU]);
    }
  }
  return out;
}

std::string url_decode(std::string_view input) {
  std::string out;
  out.reserve(input.size());
  for (std::size_t index = 0; index < input.size(); ++index) {
    if (input[index] == '+') {
      out.push_back(' ');
      continue;
    }
    if (input[index] == '%' && index + 2U < input.size()) {
      const int high = hex_value(input[index + 1U]);
      const int low = hex_value(input[index + 2U]);
      if (high >= 0 && low >= 0) {
        out.push_back(static_cast<char>((high << 4) | low));
        index += 2U;
        continue;
      }
    }
    out.push_back(input[index]);
  }
  return out;
}

}  // namespace apparch::foundation
