#include "foundation/system/command_line.hpp"

#include <string>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <shellapi.h>  // CommandLineToArgvW; needs windows.h first
#endif

namespace apparch::foundation {

namespace {

#if defined(_WIN32)

std::string to_utf8(const std::wstring& text) {
  if (text.empty()) return std::string();
  const int length = ::WideCharToMultiByte(CP_UTF8, 0, text.data(),
                                           static_cast<int>(text.size()),
                                           nullptr, 0, nullptr, nullptr);
  if (length <= 0) return std::string();
  std::string result(static_cast<std::size_t>(length), '\0');
  ::WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()),
                        result.data(), length, nullptr, nullptr);
  return result;
}

// Fallback only: the CRT encoded argv in the active code page.
std::wstring from_ansi(const char* text) {
  if (text == nullptr || *text == '\0') return std::wstring();
  // -1 lets the API count the terminator, which is then dropped again.
  const int length = ::MultiByteToWideChar(CP_ACP, 0, text, -1, nullptr, 0);
  if (length <= 0) return std::wstring();
  std::wstring result(static_cast<std::size_t>(length), L'\0');
  ::MultiByteToWideChar(CP_ACP, 0, text, -1, result.data(), length);
  result.pop_back();
  return result;
}

CommandLine from_narrow_argv(int argc, char** argv) {
  CommandLine line;
  for (int index = 0; index < argc; ++index) {
    const std::wstring wide = from_ansi(argv[index]);
    line.text.push_back(to_utf8(wide));
    line.paths.emplace_back(wide);
  }
  return line;
}

CommandLine read_command_line(int argc, char** argv) {
  int count = 0;
  LPWSTR* wide_argv = ::CommandLineToArgvW(::GetCommandLineW(), &count);
  if (wide_argv == nullptr || count <= 0) {
    if (wide_argv != nullptr) ::LocalFree(wide_argv);
    return from_narrow_argv(argc, argv);
  }
  CommandLine line;
  line.text.reserve(static_cast<std::size_t>(count));
  line.paths.reserve(static_cast<std::size_t>(count));
  for (int index = 0; index < count; ++index) {
    const std::wstring wide = wide_argv[index] == nullptr
                                  ? std::wstring()
                                  : std::wstring(wide_argv[index]);
    line.text.push_back(to_utf8(wide));
    line.paths.emplace_back(wide);
  }
  ::LocalFree(wide_argv);
  return line;
}

#else

CommandLine read_command_line(int argc, char** argv) {
  CommandLine line;
  for (int index = 0; index < argc; ++index) {
    const std::string text = argv[index] == nullptr ? std::string()
                                                    : std::string(argv[index]);
    line.text.push_back(text);
    // POSIX paths are bytes; no conversion is involved or wanted.
    line.paths.emplace_back(text);
  }
  return line;
}

#endif

}  // namespace

CommandLine command_line(int argc, char** argv) {
  if (argc <= 0 || argv == nullptr) return CommandLine{};
  return read_command_line(argc, argv);
}

}  // namespace apparch::foundation
