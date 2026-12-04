#pragma once

#include <fmt/format.h>

#include <string>
#include <string_view>

namespace apparch::foundation::detail {

template <typename... Args>
std::string format_impl(std::string_view pattern, Args&&... args) {
  return fmt::vformat(fmt::string_view(pattern.data(), pattern.size()),
                      fmt::make_format_args(args...));
}

}  // namespace apparch::foundation::detail
