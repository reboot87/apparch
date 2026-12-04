#pragma once

#include "foundation/text/format_arg.hpp"

#include <initializer_list>
#include <string>
#include <string_view>
#include <utility>

// Public formatting API. The selected backend is compiled into
// apparch_foundation, so this header and every consumer stay free of
// third-party headers.
//   0 = builtin (C++17, zero dependency)
//   1 = fmt

namespace apparch::foundation {

std::string format(std::string_view pattern,
                   std::initializer_list<FormatArg> arguments);

template <typename... Args>
std::string format(std::string_view pattern, Args&&... args) {
  return format(pattern,
                std::initializer_list<FormatArg>{
                    FormatArg{std::forward<Args>(args)}...});
}

}  // namespace apparch::foundation
