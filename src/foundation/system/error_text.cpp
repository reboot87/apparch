#include "foundation/system/error_text.hpp"

#include <utility>

#if defined(_WIN32)
#include <windows.h>
#else
#include <cerrno>
#endif

namespace apparch::foundation {

std::string system_error_text(const std::error_code& code) {
  if (!code) {
    return {};
  }

#if defined(_WIN32)
  // Only system_category() carries a Win32 code; anything else (including a
  // future third-party category) already produces its own text.
  if (code.category() != std::system_category()) {
    return code.message();
  }

  wchar_t* buffer = nullptr;
  const DWORD length = ::FormatMessageW(
      FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
          FORMAT_MESSAGE_IGNORE_INSERTS,
      nullptr, static_cast<DWORD>(code.value()),
      MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
      reinterpret_cast<wchar_t*>(&buffer), 0, nullptr);
  if (length == 0U || buffer == nullptr) {
    // FormatMessage fails for codes it does not know (some driver errors), so
    // fall back to the number rather than returning an empty string.
    return "win32 error " + std::to_string(code.value());
  }

  const int size = ::WideCharToMultiByte(
      CP_UTF8, 0, buffer, static_cast<int>(length), nullptr, 0, nullptr,
      nullptr);
  std::string text(static_cast<std::size_t>(size > 0 ? size : 0), '\0');
  if (size > 0) {
    ::WideCharToMultiByte(CP_UTF8, 0, buffer, static_cast<int>(length),
                          text.data(), size, nullptr, nullptr);
  }
  ::LocalFree(buffer);

  // FormatMessage appends CRLF to most system messages.
  while (!text.empty() && (text.back() == '\n' || text.back() == '\r' ||
                           text.back() == ' ')) {
    text.pop_back();
  }
  return text;
#else
  return code.message();
#endif
}

std::error_code last_system_error() noexcept {
#if defined(_WIN32)
  return std::error_code(static_cast<int>(::GetLastError()),
                         std::system_category());
#else
  return std::error_code(errno, std::generic_category());
#endif
}

Error platform_error(ErrorCode code, std::string context,
                     const std::error_code& native) {
  if (native) {
    if (!context.empty()) {
      context += ": ";
    }
    context += system_error_text(native);
    // Keep the platform's numeric code in the text too: Error::code is our
    // unified internal code and must not be overloaded with a Win32/errno one.
    context += " (code=" + std::to_string(native.value()) + ")";
  }
  return Error{code, std::move(context)};
}

}  // namespace apparch::foundation
