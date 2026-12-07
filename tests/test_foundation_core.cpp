// Split from the former monolithic test_core.cpp. Every file registers its own
// cases through APPARCH_TEST_CASE; the binary has a single main().
#include "support/test_helpers.hpp"
#include "support/media_fakes.hpp"

#include "application/file_browser.hpp"
#include "application/media_player.hpp"
#include "application/kv_note_repository.hpp"
#include "application/workspace.hpp"
#include "foundation/core/bit_flags.hpp"
#include "foundation/core/bytes.hpp"
#include "foundation/core/noncopyable.hpp"
#include "foundation/system/config.hpp"
#include "foundation/diagnostics/event.hpp"
#include "foundation/diagnostics/metrics.hpp"
#include "foundation/diagnostics/stopwatch.hpp"
#include "foundation/system/file.hpp"
#include "foundation/system/file_watch.hpp"
#include "foundation/system/error_text.hpp"
#include "foundation/system/env.hpp"
#include "foundation/system/mmap.hpp"
#include "foundation/text/format.hpp"
#include "foundation/text/base64.hpp"
#include "foundation/text/hex.hpp"
#include "foundation/text/humanize.hpp"
#include "foundation/system/id.hpp"
#include "foundation/system/path.hpp"
#include "foundation/system/plugin.hpp"
#include "foundation/system/shared_library.hpp"
#include "foundation/text/json.hpp"
#include "foundation/diagnostics/log.hpp"
#include "foundation/diagnostics/log_format.hpp"
#include "foundation/system/process.hpp"
#include "foundation/core/result.hpp"
#include "foundation/core/scope.hpp"
#include "foundation/text/string.hpp"
#include "foundation/text/checksum.hpp"
#include "foundation/text/compress.hpp"
#include "foundation/text/glob.hpp"
#include "foundation/text/regex.hpp"
#include "foundation/text/unicode.hpp"
#include "foundation/diagnostics/test.hpp"
#include "foundation/system/thread.hpp"
#include "foundation/system/time.hpp"
#include "platform/http.hpp"
#include "platform/store_factory.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

#include <mutex>

using namespace apparch;
using namespace apparch::platform;
using namespace apparch::test_support;

// File-scope enum so APPARCH_BIT_FLAGS' free operators are found by ADL.
enum class TestPerm : unsigned { kRead = 1U, kWrite = 2U, kExec = 4U };
APPARCH_BIT_FLAGS(TestPerm)

APPARCH_TEST_CASE("result and format") {
  foundation::Result<int> ok(42);
  APPARCH_CHECK(ok.ok() && ok.value() == 42);
  foundation::Result<int> bad(
      foundation::Error{foundation::ErrorCode::kInvalidArgument, "nope"});
  APPARCH_CHECK(!bad.ok() && bad.error().message == "nope");
  APPARCH_CHECK(bad.error().is(foundation::ErrorCode::kInvalidArgument));
  APPARCH_CHECK_EQ(foundation::format("{} {:.2f}", std::string("x"), 3.14159),
                   std::string("x 3.14"));
}

APPARCH_TEST_CASE("core noncopyable and bit flags") {
  static_assert(!std::is_copy_constructible_v<foundation::Noncopyable>);
  static_assert(!std::is_copy_assignable_v<foundation::Noncopyable>);

  foundation::Flags<TestPerm> p = TestPerm::kRead | TestPerm::kWrite;
  APPARCH_CHECK(p.contains(TestPerm::kRead));
  APPARCH_CHECK(p.contains(TestPerm::kWrite));
  APPARCH_CHECK(!p.contains(TestPerm::kExec));
  // Flags|Enum and Flags&Enum used to resolve back to themselves; clang flags
  // that as -Winfinite-recursion, so keep a runtime assertion on them.
  const foundation::Flags<TestPerm> with_exec = p | TestPerm::kExec;
  APPARCH_CHECK(with_exec.contains(TestPerm::kExec));
  APPARCH_CHECK(with_exec.contains(TestPerm::kRead));
  const foundation::Flags<TestPerm> only_read = p & TestPerm::kRead;
  APPARCH_CHECK(only_read.contains(TestPerm::kRead));
  APPARCH_CHECK((p & TestPerm::kExec).empty());
  p |= TestPerm::kExec;
  APPARCH_CHECK(p.contains(TestPerm::kExec));
  p &= ~(TestPerm::kWrite | TestPerm::kExec);
  APPARCH_CHECK(p.contains(TestPerm::kRead));
  APPARCH_CHECK(!p.contains(TestPerm::kWrite));
}

APPARCH_TEST_CASE("result combinators") {
  foundation::Result<int> good(42);
  foundation::Result<int> bad(
      foundation::Error{foundation::ErrorCode::kInvalidArgument, "nope"});
  APPARCH_CHECK(good.ok());
  APPARCH_CHECK_EQ(good.value_or(0), 42);
  APPARCH_CHECK_EQ(bad.value_or(7), 7);

  auto doubled = good.and_then([](int v) -> foundation::Result<int> {
    return foundation::Result<int>(v * 2);
  });
  APPARCH_CHECK(doubled.ok());
  APPARCH_CHECK_EQ(doubled.value(), 84);
  auto still_bad = bad.and_then([](int v) -> foundation::Result<int> {
    return foundation::Result<int>(v * 2);
  });
  APPARCH_CHECK(!still_bad.ok());

  auto recovered = bad.or_else([](const foundation::Error&) {
    return foundation::Result<int>(99);
  });
  APPARCH_CHECK(recovered.ok());
  APPARCH_CHECK_EQ(recovered.value(), 99);

  foundation::Result<void> void_ok;
  APPARCH_CHECK(void_ok.ok());
  foundation::Result<void> void_err(
      foundation::Error{foundation::ErrorCode::kIo, "e"});
  APPARCH_CHECK(!void_err.ok());
}
