#include "foundation/text/regex.hpp"

#include <regex>
#include <string>
#include <utility>

namespace apparch::foundation {

struct Regex::Impl {
  std::regex expression;
  bool valid = false;
};

Regex::Regex() : impl_(std::make_shared<Impl>()) {}
Regex::~Regex() = default;
Regex::Regex(Regex&&) noexcept = default;
Regex& Regex::operator=(Regex&&) noexcept = default;
Regex::Regex(const Regex&) = default;
Regex& Regex::operator=(const Regex&) = default;

Result<Regex> Regex::compile(std::string_view pattern, bool case_insensitive) {
  auto impl = std::make_shared<Impl>();
  try {
    std::regex::flag_type flags = std::regex::ECMAScript;
    if (case_insensitive) {
      flags |= std::regex::icase;
    }
    impl->expression = std::regex(std::string(pattern), flags);
    impl->valid = true;
  } catch (const std::regex_error& error) {
    return Result<Regex>(Error{ErrorCode::kFormat,
                               std::string(__func__) + ": cannot compile '" +
                                   std::string(pattern) + "': " +
                                   error.what()});
  }

  Regex result;
  result.impl_ = std::move(impl);
  return result;
}

bool Regex::valid() const noexcept {
  return impl_ != nullptr && impl_->valid;
}

bool Regex::matches(std::string_view text) const {
  if (!valid()) return false;
  // MSVC's std::regex does not accept string_view iterators. A copy keeps one
  // portable call shape for every standard library.
  const std::string value(text);
  return std::regex_match(value, impl_->expression);
}

bool Regex::search(std::string_view text) const {
  if (!valid()) return false;
  const std::string value(text);
  return std::regex_search(value, impl_->expression);
}

std::optional<std::string> Regex::capture(std::string_view text,
                                          std::size_t index) const {
  if (!valid()) return std::nullopt;
  const std::string value(text);
  std::smatch match;
  if (!std::regex_search(value, match, impl_->expression)) {
    return std::nullopt;
  }
  if (index >= match.size() || !match[index].matched) {
    return std::nullopt;
  }
  return std::string(match[index].first, match[index].second);
}

std::string Regex::replace_all(std::string_view text,
                               std::string_view replacement) const {
  if (!valid()) return std::string(text);
  return std::regex_replace(std::string(text), impl_->expression,
                            std::string(replacement));
}

}  // namespace apparch::foundation
