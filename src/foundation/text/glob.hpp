#pragma once

#include <cstddef>
#include <cstdint>
#include <string_view>
#include <vector>

namespace apparch::foundation {

// Shell-style glob matching over bytes. UTF-8 is treated as bytes: one '?'
// matches one byte, not one code point. Matching is case-sensitive; callers
// that target a case-insensitive filesystem should lower both sides first.
//
//   *      any run of characters except a path separator
//   ?      exactly one character except a path separator
//   **     any run of characters, path separators included
//   [abc]  one character from the set
//   [a-z]  one character from the range
//   [!a-z] one character NOT in the set (also accepts '^' as the negation)
//
// A leading "/**/" or "**/" can match nothing, so "src/**/test.cpp" matches
// both "src/test.cpp" and "src/a/b/test.cpp". An unterminated '[' is treated
// as a literal '['. Both '/' and '\\' count as path separators.
bool glob_match(std::string_view pattern, std::string_view text);

// True when `text` contains no glob metacharacters, i.e. glob_match() would
// only ever accept the literal string.
bool glob_is_literal(std::string_view pattern) noexcept;

}  // namespace apparch::foundation
