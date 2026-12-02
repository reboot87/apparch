#pragma once

#include <string>
#include <string_view>
#include <utility>

// Public formatting API. No third-party header is included here.
// The backend is selected by APPARCH_FORMAT_BACKEND:
//   0 = builtin (C++17, zero dependency)
//   1 = fmt
// Swap libraries by editing only detail/format_fmt.hpp.

#if defined(APPARCH_FORMAT_BACKEND) && APPARCH_FORMAT_BACKEND == 1
#include "foundation/detail/format_fmt.hpp"
#else
#include "foundation/detail/format_builtin.hpp"
#endif

namespace apparch::foundation {

template <typename... Args>
std::string format(std::string_view pattern, Args&&... args) {
  return detail::format_impl(pattern, std::forward<Args>(args)...);
}

}  // namespace apparch::foundation
