#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include "foundation/core/result.hpp"

namespace apparch::foundation {

// Strict Unicode conversion. Decoders reject overlong forms, UTF-16 surrogate
// halves, truncated sequences and code points above U+10FFFF instead of
// substituting U+FFFD, so a bad byte never silently turns into valid text.
// Every failure is kFormat and names the byte offset in the message.

Result<std::u16string> utf8_to_utf16(std::string_view input);
Result<std::string> utf16_to_utf8(std::u16string_view input);
Result<std::u32string> utf8_to_utf32(std::string_view input);
Result<std::string> utf32_to_utf8(std::u32string_view input);

// Decodes the code point starting at `offset` and advances it past the
// sequence. Error(kFormat) when the bytes at `offset` are not valid UTF-8.
Result<char32_t> utf8_next(std::string_view input, std::size_t& offset);

// Appends one code point to a UTF-8 string. Error(kInvalidArgument) when the
// code point is a surrogate or above U+10FFFF.
Result<void> utf8_append(std::string& out, char32_t code_point);

}  // namespace apparch::foundation
