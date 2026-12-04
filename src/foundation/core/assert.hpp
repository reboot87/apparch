#pragma once

#include <cstdio>
#include <cstdlib>
#include <string_view>

namespace apparch::foundation {

inline void contract_failure(std::string_view expression,
                             std::string_view file, int line,
                             std::string_view message) {
  std::fprintf(stderr, "CONTRACT FAILED: %s:%d: %.*s (%.*s)\n", file.data(),
               line, static_cast<int>(file.size()), expression.data(),
               static_cast<int>(message.size()), message.data());
  std::abort();
}

}  // namespace apparch::foundation

#if defined(NDEBUG)
#define APPARCH_ASSERT(expr) ((void)0)
#define APPARCH_ASSERT_MSG(expr, message) ((void)0)
#else
#define APPARCH_ASSERT(expr)                                                 \
  do {                                                                       \
    if (!(expr)) {                                                           \
      ::apparch::foundation::contract_failure(#expr, __FILE__, __LINE__,     \
                                              "");                           \
    }                                                                        \
  } while (false)
#define APPARCH_ASSERT_MSG(expr, message)                                    \
  do {                                                                       \
    if (!(expr)) {                                                           \
      ::apparch::foundation::contract_failure(#expr, __FILE__, __LINE__,     \
                                              (message));                    \
    }                                                                        \
  } while (false)
#endif
