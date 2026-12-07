#pragma once

#include <cstddef>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

#include "foundation/core/result.hpp"

namespace apparch::foundation {

// A compiled regular expression. The backend is hidden so it can be replaced
// without touching call sites.
//
// The default backend is std::regex with the ECMAScript grammar: adequate for
// validation and simple extraction, but slow and recursive. Do not run it over
// long or adversarial untrusted input. A build configured with
// APPARCH_REGEX_BACKEND=1 uses RE2 instead (linear time; no backreferences and
// no lookaround).
class Regex {
 public:
  Regex();
  ~Regex();
  Regex(Regex&&) noexcept;
  Regex& operator=(Regex&&) noexcept;
  Regex(const Regex&);
  Regex& operator=(const Regex&);

  // kFormat when the pattern does not compile; the message names the pattern
  // and the backend's reason.
  static Result<Regex> compile(std::string_view pattern,
                               bool case_insensitive = false);

  bool valid() const noexcept;

  // True when the whole string matches.
  bool matches(std::string_view text) const;

  // True when any substring matches.
  bool search(std::string_view text) const;

  // Text of capture group `index` (0 = whole match) of the first match, or
  // nullopt when there is no match or the group did not participate.
  std::optional<std::string> capture(std::string_view text,
                                     std::size_t index = 0) const;

  // Replaces every match. `replacement` refers to capture groups as $1..$9.
  std::string replace_all(std::string_view text,
                          std::string_view replacement) const;

 private:
  struct Impl;
  std::shared_ptr<Impl> impl_;
};

}  // namespace apparch::foundation
