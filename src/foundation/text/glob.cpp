#include "foundation/text/glob.hpp"

#include <algorithm>

namespace apparch::foundation {
namespace {

constexpr bool is_separator(char ch) noexcept {
  return ch == '/' || ch == '\\';
}

// Returns the index of the ']' closing the class opened at `open`, or npos
// when the class is unterminated (callers then treat '[' as a literal).
std::size_t class_close(std::string_view pattern, std::size_t open) noexcept {
  std::size_t index = open + 1U;
  if (index < pattern.size() &&
      (pattern[index] == '!' || pattern[index] == '^')) {
    ++index;
  }
  // A ']' immediately after the (optional) negation is a literal member.
  if (index < pattern.size() && pattern[index] == ']') {
    ++index;
  }
  while (index < pattern.size()) {
    if (pattern[index] == ']') return index;
    ++index;
  }
  return std::string_view::npos;
}

bool class_accepts(std::string_view pattern, std::size_t open,
                   std::size_t close, char ch) noexcept {
  std::size_t index = open + 1U;
  bool negated = false;
  if (index < close && (pattern[index] == '!' || pattern[index] == '^')) {
    negated = true;
    ++index;
  }
  bool hit = false;
  while (index < close) {
    if (index + 2U < close && pattern[index + 1U] == '-') {
      const char first = pattern[index];
      const char last = pattern[index + 2U];
      if (first <= ch && ch <= last) hit = true;
      index += 3U;
    } else {
      if (pattern[index] == ch) hit = true;
      ++index;
    }
  }
  return negated ? !hit : hit;
}

// Recursive matcher with memoisation on (pattern offset, text offset). The
// table is O(|pattern| * |text|); glob patterns are normally short, and the
// memo turns what would be exponential backtracking on "**" into linear work.
class Matcher {
 public:
  Matcher(std::string_view pattern, std::string_view text)
      : pattern_(pattern),
        text_(text),
        width_(text.size() + 1U),
        memo_((pattern.size() + 1U) * width_, -1) {}

  bool run() { return match(0U, 0U); }

 private:
  bool match(std::size_t pi, std::size_t ti) {
    const std::size_t slot = pi * width_ + ti;
    if (memo_[slot] >= 0) return memo_[slot] != 0;
    const bool result = compute(pi, ti);
    memo_[slot] = result ? 1 : 0;
    return result;
  }

  bool compute(std::size_t pi, std::size_t ti) {
    if (pi == pattern_.size()) return ti == text_.size();

    const char pc = pattern_[pi];
    if (pc == '*') {
      const bool doubled =
          pi + 1U < pattern_.size() && pattern_[pi + 1U] == '*';
      const std::size_t next = pi + (doubled ? 2U : 1U);

      // "**/" starting a path segment may consume nothing, which is what makes
      // "src/**/x" match "src/x".
      if (doubled && (pi == 0U || is_separator(pattern_[pi - 1U])) &&
          next < pattern_.size() && pattern_[next] == '/') {
        if (match(next + 1U, ti)) return true;
      }

      for (std::size_t k = ti; k <= text_.size(); ++k) {
        if (!doubled && k > ti && is_separator(text_[k - 1U])) break;
        if (match(next, k)) return true;
      }
      return false;
    }

    if (ti == text_.size()) return false;

    if (pc == '?') {
      return !is_separator(text_[ti]) && match(pi + 1U, ti + 1U);
    }

    if (pc == '[') {
      const std::size_t close = class_close(pattern_, pi);
      if (close != std::string_view::npos) {
        return !is_separator(text_[ti]) &&
               class_accepts(pattern_, pi, close, text_[ti]) &&
               match(close + 1U, ti + 1U);
      }
      // Unterminated class: compare '[' literally below.
    }

    return pattern_[pi] == text_[ti] && match(pi + 1U, ti + 1U);
  }

  std::string_view pattern_;
  std::string_view text_;
  std::size_t width_;
  std::vector<std::int8_t> memo_;
};

}  // namespace

bool glob_match(std::string_view pattern, std::string_view text) {
  Matcher matcher(pattern, text);
  return matcher.run();
}

bool glob_is_literal(std::string_view pattern) noexcept {
  for (const char ch : pattern) {
    if (ch == '*' || ch == '?' || ch == '[') return false;
  }
  return true;
}

}  // namespace apparch::foundation
