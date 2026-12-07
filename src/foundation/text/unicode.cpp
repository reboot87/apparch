#include "foundation/text/unicode.hpp"

#include <string>

namespace apparch::foundation {
namespace {

bool is_continuation(unsigned char byte) noexcept {
  return (byte & 0xC0U) == 0x80U;
}

bool is_surrogate(char32_t code_point) noexcept {
  return code_point >= 0xD800U && code_point <= 0xDFFFU;
}

Error invalid_at(const char* function, std::size_t offset,
                 const char* what) {
  return Error{ErrorCode::kFormat,
               std::string(function) + ": " + what + " at byte offset " +
                   std::to_string(offset)};
}

}  // namespace

Result<char32_t> utf8_next(std::string_view input, std::size_t& offset) {
  if (offset >= input.size()) {
    return Error{ErrorCode::kInvalidArgument,
                 std::string(__func__) + ": offset " + std::to_string(offset) +
                     " is past the end of the input"};
  }

  const auto lead = static_cast<unsigned char>(input[offset]);
  std::size_t length = 0;
  char32_t code_point = 0;

  if (lead < 0x80U) {
    offset += 1U;
    return static_cast<char32_t>(lead);
  }
  if ((lead & 0xE0U) == 0xC0U) {
    length = 2U;
    code_point = lead & 0x1FU;
  } else if ((lead & 0xF0U) == 0xE0U) {
    length = 3U;
    code_point = lead & 0x0FU;
  } else if ((lead & 0xF8U) == 0xF0U) {
    length = 4U;
    code_point = lead & 0x07U;
  } else {
    // Continuation byte as a lead, or 0xF8..0xFF.
    return invalid_at(__func__, offset, "invalid lead byte");
  }

  if (offset + length > input.size()) {
    return invalid_at(__func__, offset, "truncated sequence");
  }
  for (std::size_t index = 1U; index < length; ++index) {
    const auto byte = static_cast<unsigned char>(input[offset + index]);
    if (!is_continuation(byte)) {
      return invalid_at(__func__, offset + index, "invalid continuation byte");
    }
    code_point = (code_point << 6U) | (byte & 0x3FU);
  }

  // Overlong encodings would let the same code point be written many ways,
  // which breaks byte-level comparison and is a classic filter bypass.
  static constexpr char32_t kMinimum[5] = {0, 0, 0x80U, 0x800U, 0x10000U};
  if (code_point < kMinimum[length]) {
    return invalid_at(__func__, offset, "overlong encoding");
  }
  if (is_surrogate(code_point)) {
    return invalid_at(__func__, offset, "surrogate code point");
  }
  if (code_point > 0x10FFFFU) {
    return invalid_at(__func__, offset, "code point above U+10FFFF");
  }

  offset += length;
  return code_point;
}

Result<void> utf8_append(std::string& out, char32_t code_point) {
  if (is_surrogate(code_point)) {
    return Error{ErrorCode::kInvalidArgument,
                 std::string(__func__) + ": U+" +
                     std::to_string(static_cast<std::uint32_t>(code_point)) +
                     " is a surrogate"};
  }
  if (code_point > 0x10FFFFU) {
    return Error{ErrorCode::kInvalidArgument,
                 std::string(__func__) + ": U+" +
                     std::to_string(static_cast<std::uint32_t>(code_point)) +
                     " is above U+10FFFF"};
  }

  const auto value = static_cast<std::uint32_t>(code_point);
  if (value < 0x80U) {
    out.push_back(static_cast<char>(value));
  } else if (value < 0x800U) {
    out.push_back(static_cast<char>(0xC0U | (value >> 6U)));
    out.push_back(static_cast<char>(0x80U | (value & 0x3FU)));
  } else if (value < 0x10000U) {
    out.push_back(static_cast<char>(0xE0U | (value >> 12U)));
    out.push_back(static_cast<char>(0x80U | ((value >> 6U) & 0x3FU)));
    out.push_back(static_cast<char>(0x80U | (value & 0x3FU)));
  } else {
    out.push_back(static_cast<char>(0xF0U | (value >> 18U)));
    out.push_back(static_cast<char>(0x80U | ((value >> 12U) & 0x3FU)));
    out.push_back(static_cast<char>(0x80U | ((value >> 6U) & 0x3FU)));
    out.push_back(static_cast<char>(0x80U | (value & 0x3FU)));
  }
  return Result<void>();
}

Result<std::u16string> utf8_to_utf16(std::string_view input) {
  std::u16string result;
  result.reserve(input.size());
  std::size_t offset = 0;
  while (offset < input.size()) {
    const Result<char32_t> decoded = utf8_next(input, offset);
    if (!decoded) {
      return Result<std::u16string>(decoded.error());
    }
    const auto code_point = static_cast<std::uint32_t>(decoded.value());
    if (code_point < 0x10000U) {
      result.push_back(static_cast<char16_t>(code_point));
    } else {
      const std::uint32_t adjusted = code_point - 0x10000U;
      result.push_back(static_cast<char16_t>(0xD800U + (adjusted >> 10U)));
      result.push_back(static_cast<char16_t>(0xDC00U + (adjusted & 0x3FFU)));
    }
  }
  return result;
}

Result<std::string> utf16_to_utf8(std::u16string_view input) {
  std::string result;
  result.reserve(input.size());
  for (std::size_t index = 0; index < input.size(); ++index) {
    const std::uint32_t unit = input[index];
    char32_t code_point = 0;
    if (unit >= 0xD800U && unit <= 0xDBFFU) {
      if (index + 1U >= input.size()) {
        return Result<std::string>(Error{
            ErrorCode::kFormat,
            std::string(__func__) + ": lone high surrogate at index " +
                std::to_string(index)});
      }
      const std::uint32_t low = input[index + 1U];
      if (low < 0xDC00U || low > 0xDFFFU) {
        return Result<std::string>(Error{
            ErrorCode::kFormat,
            std::string(__func__) + ": high surrogate not followed by a low "
                                    "surrogate at index " +
                std::to_string(index)});
      }
      code_point =
          static_cast<char32_t>(0x10000U + ((unit - 0xD800U) << 10U) +
                                (low - 0xDC00U));
      ++index;
    } else if (unit >= 0xDC00U && unit <= 0xDFFFU) {
      return Result<std::string>(Error{
          ErrorCode::kFormat,
          std::string(__func__) + ": lone low surrogate at index " +
              std::to_string(index)});
    } else {
      code_point = static_cast<char32_t>(unit);
    }

    const Result<void> appended = utf8_append(result, code_point);
    if (!appended) {
      return Result<std::string>(appended.error());
    }
  }
  return result;
}

Result<std::u32string> utf8_to_utf32(std::string_view input) {
  std::u32string result;
  result.reserve(input.size());
  std::size_t offset = 0;
  while (offset < input.size()) {
    const Result<char32_t> decoded = utf8_next(input, offset);
    if (!decoded) {
      return Result<std::u32string>(decoded.error());
    }
    result.push_back(decoded.value());
  }
  return result;
}

Result<std::string> utf32_to_utf8(std::u32string_view input) {
  std::string result;
  result.reserve(input.size());
  for (const char32_t code_point : input) {
    const Result<void> appended = utf8_append(result, code_point);
    if (!appended) {
      return Result<std::string>(appended.error());
    }
  }
  return result;
}

}  // namespace apparch::foundation
