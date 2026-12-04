#include "foundation/system/time.hpp"

#include <chrono>
#include <ctime>
#include <string>

namespace apparch::foundation {
namespace {

// snprintf with %d makes GCC 15's -Wformat-truncation assume each field can be
// an 11-character int, so it "proves" the result can overflow a 32-byte buffer.
// Building the string from bounded fields avoids the diagnostic entirely and
// works the same on every standard library.
std::string zero_padded(int value, int width) {
  std::string text = std::to_string(value);
  if (text.size() < static_cast<std::size_t>(width)) {
    text.insert(text.begin(), static_cast<std::size_t>(width) - text.size(),
                '0');
  }
  return text;
}

}  // namespace

std::int64_t unix_millis() {
  const auto now = std::chrono::system_clock::now().time_since_epoch();
  return std::chrono::duration_cast<std::chrono::milliseconds>(now).count();
}

std::string iso8601(std::int64_t millis) {
  const std::time_t seconds = static_cast<std::time_t>(millis / 1000);
  std::tm utc{};
#if defined(_WIN32)
  gmtime_s(&utc, &seconds);
#else
  gmtime_r(&seconds, &utc);
#endif
  return zero_padded(utc.tm_year + 1900, 4) + '-' +
         zero_padded(utc.tm_mon + 1, 2) + '-' +
         zero_padded(utc.tm_mday, 2) + 'T' +
         zero_padded(utc.tm_hour, 2) + ':' +
         zero_padded(utc.tm_min, 2) + ':' +
         zero_padded(utc.tm_sec, 2) + 'Z';
}

}  // namespace apparch::foundation
