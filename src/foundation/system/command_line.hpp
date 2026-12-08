#pragma once

#include <filesystem>
#include <string>
#include <vector>

namespace apparch::foundation {

// The process command line, decoded once at start-up.
//
// main()'s argv on Windows is byte text in the *active code page*, and
// std::filesystem::path converts narrow text through the global locale's
// codecvt facet — the "C" locale by default, which rejects every byte above
// 0x7F. A path built straight from argv therefore throws filesystem_error for
// any non-ASCII name, so `apparch_player 视频.mp4` would crash before reaching
// the decoder. The only lossless source is the wide command line, so this reads
// it there and keeps both views of every argument.
struct CommandLine {
  // Index 0 is the program name, exactly as in argv. UTF-8 on every platform,
  // so it is safe to print and to compare against option spellings.
  std::vector<std::string> text;
  // The same arguments as paths, built on Windows from the wide command line
  // so no code-page conversion takes place. Index-aligned with `text`.
  std::vector<std::filesystem::path> paths;

  // Number of arguments; equal to argc when the platform reported them.
  std::size_t size() const noexcept { return text.size(); }
  bool empty() const noexcept { return text.empty(); }
};

// Reads the command line. `argc`/`argv` are used on POSIX, where they are
// already byte-exact; on Windows they are only a fallback for the unlikely case
// where GetCommandLineW or CommandLineToArgvW fails.
CommandLine command_line(int argc, char** argv);

}  // namespace apparch::foundation
