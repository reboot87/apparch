#pragma once

#include <iomanip>
#include <sstream>
#include <string>
#include <string_view>
#include <type_traits>

namespace apparch::foundation::detail {

template <typename T>
std::string render_value(std::string_view spec, const T& value) {
  using U = std::decay_t<T>;
  std::ostringstream out;
  const std::string_view options = spec.empty() ? spec : spec.substr(1U);

  if constexpr (std::is_floating_point_v<U>) {
    if (options.size() >= 2U && options.front() == '.' && options.back() == 'f') {
      int precision = 0;
      for (std::size_t i = 1U; i + 1U < options.size(); ++i) {
        if (options[i] >= '0' && options[i] <= '9') {
          precision = precision * 10 + (options[i] - '0');
        }
      }
      out << std::fixed << std::setprecision(precision) << value;
      return out.str();
    }
  } else {
    if (!options.empty() && options.back() == 'x') {
      int width = 0;
      for (char c : options) {
        if (c >= '0' && c <= '9') {
          width = width * 10 + (c - '0');
        }
      }
      out << std::hex << std::setw(width) << std::setfill('0') << value;
      return out.str();
    }
  }

  out << value;
  return out.str();
}

template <typename T>
void append_argument(std::ostringstream& out, std::string_view pattern,
                     std::size_t& cursor, const T& value) {
  const std::size_t open = pattern.find('{', cursor);
  if (open == std::string_view::npos) {
    return;
  }
  const std::size_t close = pattern.find('}', open + 1U);
  if (close == std::string_view::npos) {
    return;
  }
  out << pattern.substr(cursor, open - cursor);
  out << render_value(pattern.substr(open + 1U, close - open - 1U), value);
  cursor = close + 1U;
}

template <typename... Args>
std::string format_impl(std::string_view pattern, Args&&... args) {
  std::ostringstream out;
  std::size_t cursor = 0U;
  (append_argument(out, pattern, cursor, args), ...);
  out << pattern.substr(cursor);
  return out.str();
}

}  // namespace apparch::foundation::detail
