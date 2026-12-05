#pragma once

#include <cstdio>
#include <exception>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace apparch::foundation::test {

// Test-only state. It intentionally lives only in test binaries and is not part
// of production module state; production APIs use explicit ownership.
struct TestCase {
  std::string name;
  std::function<void()> body;
};

inline std::vector<TestCase>& registry() {
  static std::vector<TestCase> cases;
  return cases;
}

inline int& failures() {
  static int count = 0;
  return count;
}

inline std::string_view& current_case() {
  static std::string_view name;
  return name;
}

inline void report_failure(std::string_view file, int line,
                           std::string_view expression) {
  ++failures();
  std::fprintf(stderr, "FAILED [%.*s] %s:%d: %.*s\n",
               static_cast<int>(current_case().size()),
               current_case().data(), file.data(), line,
               static_cast<int>(expression.size()), expression.data());
}

class Registrar {
 public:
  Registrar(const char* name, std::function<void()> body) {
    registry().push_back({name, std::move(body)});
  }
};

inline int run_all() {
  for (const TestCase& test : registry()) {
    current_case() = test.name;
    try {
      test.body();
    } catch (const std::exception& error) {
      ++failures();
      std::fprintf(stderr, "FAILED [%s] exception: %s\n", test.name.c_str(),
                   error.what());
    } catch (...) {
      ++failures();
      std::fprintf(stderr, "FAILED [%s] unknown exception\n", test.name.c_str());
    }
  }
  current_case() = {};
  std::printf("%zu test case(s), %d failure(s)\n", registry().size(),
              failures());
  return failures() == 0 ? 0 : 1;
}

}  // namespace apparch::foundation::test

#define APPARCH_TEST_JOIN_INNER(a, b) a##b
#define APPARCH_TEST_JOIN(a, b) APPARCH_TEST_JOIN_INNER(a, b)

#define APPARCH_TEST_CASE(name)                                             \
  static void APPARCH_TEST_JOIN(test_case_, __LINE__)();                     \
  static ::apparch::foundation::test::Registrar APPARCH_TEST_JOIN(           \
      test_registrar_, __LINE__)(name,                                      \
                                 &APPARCH_TEST_JOIN(test_case_, __LINE__));  \
  static void APPARCH_TEST_JOIN(test_case_, __LINE__)()

#define APPARCH_CHECK(expr)                                                  \
  do {                                                                       \
    if (!(expr)) {                                                           \
      ::apparch::foundation::test::report_failure(__FILE__, __LINE__,         \
                                                  #expr);                     \
    }                                                                        \
  } while (false)

#define APPARCH_CHECK_EQ(actual, expected)                                   \
  do {                                                                       \
    const auto& APPARCH_TEST_JOIN(actual_, __LINE__) = (actual);              \
    const auto& APPARCH_TEST_JOIN(expected_, __LINE__) = (expected);          \
    if (!(APPARCH_TEST_JOIN(actual_, __LINE__) ==                             \
          APPARCH_TEST_JOIN(expected_, __LINE__))) {                          \
      ::apparch::foundation::test::report_failure(__FILE__, __LINE__,         \
                                                  #actual " == " #expected);  \
    }                                                                        \
  } while (false)
