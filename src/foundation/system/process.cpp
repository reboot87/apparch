#include "foundation/system/process.hpp"

#include <atomic>
#include <cerrno>
#include <cstring>
#include <functional>
#include <string>
#include <system_error>
#include <thread>
#include <vector>

#include "foundation/system/error_text.hpp"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#elif defined(__APPLE__)
#include <mach-o/dyld.h>
#include <sys/wait.h>
#include <unistd.h>
#elif defined(__linux__)
#include <limits.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace apparch::foundation {

std::optional<std::uint64_t> process_id() noexcept {
#if defined(_WIN32)
  return static_cast<std::uint64_t>(::GetCurrentProcessId());
#elif defined(__linux__) || defined(__APPLE__)
  return static_cast<std::uint64_t>(::getpid());
#else
  return std::nullopt;
#endif
}

Result<std::filesystem::path> executable_path() {
#if defined(_WIN32)
  // The buffer grows until GetModuleFileNameW reports a non-truncated result.
  std::wstring buffer(MAX_PATH, L'\0');
  for (;;) {
    const DWORD length =
        ::GetModuleFileNameW(nullptr, buffer.data(),
                             static_cast<DWORD>(buffer.size()));
    if (length == 0U) {
      return Result<std::filesystem::path>(platform_error(
          ErrorCode::kIo, std::string(__func__) + ": GetModuleFileNameW failed",
          last_system_error()));
    }
    if (static_cast<std::size_t>(length) < buffer.size()) {
      buffer.resize(static_cast<std::size_t>(length));
      return Result<std::filesystem::path>(std::filesystem::path(buffer));
    }
    buffer.resize(buffer.size() * 2U);
  }
#elif defined(__linux__)
  std::string buffer(PATH_MAX, '\0');
  for (;;) {
    const ssize_t length =
        ::readlink("/proc/self/exe", buffer.data(), buffer.size());
    if (length <= 0) {
      return Result<std::filesystem::path>(platform_error(
          ErrorCode::kIo, std::string(__func__) + ": readlink failed",
          last_system_error()));
    }
    if (static_cast<std::size_t>(length) < buffer.size()) {
      buffer.resize(static_cast<std::size_t>(length));
      return Result<std::filesystem::path>(std::filesystem::path(buffer));
    }
    buffer.resize(buffer.size() * 2U);
  }
#elif defined(__APPLE__)
  // _NSGetExecutablePath reports the required size when the buffer is too small.
  std::string buffer(1024, '\0');
  std::uint32_t size = static_cast<std::uint32_t>(buffer.size());
  while (::_NSGetExecutablePath(buffer.data(), &size) != 0) {
    buffer.resize(size, '\0');
  }
  buffer.resize(std::strlen(buffer.c_str()));
  // The value may be relative or contain symlinks; resolve it when possible.
  std::error_code ec;
  const std::filesystem::path resolved =
      std::filesystem::weakly_canonical(std::filesystem::path(buffer), ec);
  return Result<std::filesystem::path>(ec ? std::filesystem::path(buffer)
                                          : resolved);
#else
  return Result<std::filesystem::path>(
      Error{ErrorCode::kUnsupported,
            std::string(__func__) + ": no executable path source on this platform"});
#endif
}

Result<std::string> process_name() {
  const Result<std::filesystem::path> path = executable_path();
  if (!path) {
    return Result<std::string>(path.error());
  }
  return Result<std::string>(path.value().filename().u8string());
}

std::optional<unsigned> hardware_concurrency() noexcept {
  const unsigned count = std::thread::hardware_concurrency();
  return count == 0U ? std::nullopt : std::optional<unsigned>(count);
}

namespace {

#if defined(_WIN32)

std::wstring widen_utf8(const std::string& text) {
  if (text.empty()) return std::wstring();
  const int length = ::MultiByteToWideChar(
      CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
  if (length <= 0) return std::wstring();
  std::wstring result(static_cast<std::size_t>(length), L'\0');
  ::MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()),
                        result.data(), length);
  return result;
}

// Quotes one argument for CreateProcessW using the CommandLineToArgvW rules:
// a run of backslashes is doubled when it precedes a quote, and a quote is
// escaped with a backslash.
std::wstring quote_argument(const std::wstring& argument) {
  if (!argument.empty() &&
      argument.find_first_of(L" \t\n\v\"") == std::wstring::npos) {
    return argument;
  }
  std::wstring result;
  result.push_back(L'"');
  std::size_t backslashes = 0;
  for (const wchar_t ch : argument) {
    if (ch == L'\\') {
      ++backslashes;
      continue;
    }
    if (ch == L'"') {
      result.append(backslashes * 2U + 1U, L'\\');
      result.push_back(L'"');
      backslashes = 0;
      continue;
    }
    result.append(backslashes, L'\\');
    backslashes = 0;
    result.push_back(ch);
  }
  result.append(backslashes * 2U, L'\\');
  result.push_back(L'"');
  return result;
}

void read_pipe(HANDLE pipe, std::string& out, std::size_t cap,
               std::atomic<bool>& truncated) {
  char buffer[4096];
  DWORD read = 0;
  while (::ReadFile(pipe, buffer, sizeof(buffer), &read, nullptr) != FALSE &&
         read > 0U) {
    const std::size_t available = read;
    if (out.size() < cap) {
      const std::size_t room = cap - out.size();
      out.append(buffer, available < room ? available : room);
      if (available > room) truncated = true;
    } else {
      truncated = true;
    }
  }
}

#else

void read_pipe(int descriptor, std::string& out, std::size_t cap,
               std::atomic<bool>& truncated) {
  char buffer[4096];
  for (;;) {
    const ssize_t read = ::read(descriptor, buffer, sizeof(buffer));
    if (read < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (read == 0) break;
    const std::size_t available = static_cast<std::size_t>(read);
    if (out.size() < cap) {
      const std::size_t room = cap - out.size();
      out.append(buffer, available < room ? available : room);
      if (available > room) truncated = true;
    } else {
      truncated = true;
    }
  }
}

#endif

}  // namespace

Result<ProcessResult> run_process(const std::filesystem::path& executable,
                                  const std::vector<std::string>& arguments,
                                  const ProcessOptions& options) {
  if (executable.empty()) {
    return Result<ProcessResult>(
        Error{ErrorCode::kInvalidArgument,
              std::string(__func__) + ": executable path is empty"});
  }

#if defined(_WIN32)
  // native() is already UTF-16 here; going through a narrow string would
  // decode with the ANSI code page on MSVC and corrupt non-ASCII directories.
  std::wstring command_line = quote_argument(executable.native());
  for (const std::string& argument : arguments) {
    command_line.push_back(L' ');
    command_line += quote_argument(widen_utf8(argument));
  }

  SECURITY_ATTRIBUTES attributes{};
  attributes.nLength = sizeof(attributes);
  attributes.bInheritHandle = TRUE;

  HANDLE out_read = nullptr;
  HANDLE out_write = nullptr;
  HANDLE err_read = nullptr;
  HANDLE err_write = nullptr;
  if (::CreatePipe(&out_read, &out_write, &attributes, 0) == FALSE ||
      ::CreatePipe(&err_read, &err_write, &attributes, 0) == FALSE) {
    const DWORD error = ::GetLastError();
    if (out_read != nullptr) ::CloseHandle(out_read);
    if (out_write != nullptr) ::CloseHandle(out_write);
    if (err_read != nullptr) ::CloseHandle(err_read);
    if (err_write != nullptr) ::CloseHandle(err_write);
    return Result<ProcessResult>(platform_error(
        ErrorCode::kIo, std::string(__func__) + ": CreatePipe failed",
        std::error_code(static_cast<int>(error), std::system_category())));
  }
  // Only the child may hold the write ends; otherwise ReadFile never sees EOF.
  ::SetHandleInformation(out_read, HANDLE_FLAG_INHERIT, 0);
  ::SetHandleInformation(err_read, HANDLE_FLAG_INHERIT, 0);

  STARTUPINFOW startup{};
  startup.cb = sizeof(startup);
  startup.dwFlags = STARTF_USESTDHANDLES;
  startup.hStdInput = ::GetStdHandle(STD_INPUT_HANDLE);
  startup.hStdOutput = out_write;
  startup.hStdError = err_write;

  const std::wstring working_directory =
      options.working_directory.empty() ? std::wstring()
                                        : options.working_directory.native();

  PROCESS_INFORMATION process{};
  const BOOL started = ::CreateProcessW(
      nullptr, command_line.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW,
      nullptr, working_directory.empty() ? nullptr : working_directory.c_str(),
      &startup, &process);
  const DWORD start_error = ::GetLastError();

  ::CloseHandle(out_write);
  ::CloseHandle(err_write);

  if (started == FALSE) {
    ::CloseHandle(out_read);
    ::CloseHandle(err_read);
    if (start_error == ERROR_FILE_NOT_FOUND ||
        start_error == ERROR_PATH_NOT_FOUND) {
      return Result<ProcessResult>(
          Error{ErrorCode::kNotFound,
                std::string(__func__) + ": '" + executable.u8string() +
                    "' does not exist"});
    }
    return Result<ProcessResult>(platform_error(
        ErrorCode::kIo,
        std::string(__func__) + ": cannot start '" + executable.u8string() + "'",
        std::error_code(static_cast<int>(start_error),
                        std::system_category())));
  }

  ProcessResult result;
  std::atomic<bool> truncated{false};
  std::thread out_reader(read_pipe, out_read, std::ref(result.stdout_text),
                         options.max_output_bytes, std::ref(truncated));
  std::thread err_reader(read_pipe, err_read, std::ref(result.stderr_text),
                         options.max_output_bytes, std::ref(truncated));

  ::WaitForSingleObject(process.hProcess, INFINITE);
  DWORD exit_code = 0;
  ::GetExitCodeProcess(process.hProcess, &exit_code);

  out_reader.join();
  err_reader.join();

  ::CloseHandle(out_read);
  ::CloseHandle(err_read);
  ::CloseHandle(process.hThread);
  ::CloseHandle(process.hProcess);

  result.exit_code = static_cast<int>(exit_code);
  result.truncated = truncated.load();
  return result;
#else
  int out_pipe[2] = {-1, -1};
  int err_pipe[2] = {-1, -1};
  if (::pipe(out_pipe) != 0 || ::pipe(err_pipe) != 0) {
    const int error = errno;
    if (out_pipe[0] >= 0) ::close(out_pipe[0]);
    if (out_pipe[1] >= 0) ::close(out_pipe[1]);
    if (err_pipe[0] >= 0) ::close(err_pipe[0]);
    if (err_pipe[1] >= 0) ::close(err_pipe[1]);
    return Result<ProcessResult>(platform_error(
        ErrorCode::kIo, std::string(__func__) + ": pipe failed",
        std::error_code(error, std::system_category())));
  }

  const pid_t child = ::fork();
  if (child < 0) {
    const int error = errno;
    ::close(out_pipe[0]);
    ::close(out_pipe[1]);
    ::close(err_pipe[0]);
    ::close(err_pipe[1]);
    return Result<ProcessResult>(platform_error(
        ErrorCode::kIo, std::string(__func__) + ": fork failed",
        std::error_code(error, std::system_category())));
  }

  if (child == 0) {
    ::close(out_pipe[0]);
    ::close(err_pipe[0]);
    ::dup2(out_pipe[1], STDOUT_FILENO);
    ::dup2(err_pipe[1], STDERR_FILENO);
    ::close(out_pipe[1]);
    ::close(err_pipe[1]);
    if (!options.working_directory.empty()) {
      if (::chdir(options.working_directory.c_str()) != 0) {
        ::_exit(126);  // convention: 126 = could not change directory
      }
    }
    // execv needs char*; the strings outlive the call because it only returns
    // on failure.
    std::vector<std::string> storage;
    storage.reserve(arguments.size() + 1U);
    storage.push_back(executable.string());
    storage.insert(storage.end(), arguments.begin(), arguments.end());
    std::vector<char*> argv;
    argv.reserve(storage.size() + 1U);
    for (std::string& value : storage) {
      argv.push_back(const_cast<char*>(value.c_str()));
    }
    argv.push_back(nullptr);
    ::execv(storage.front().c_str(), argv.data());
    ::_exit(127);  // the parent cannot see the child's errno
  }

  ::close(out_pipe[1]);
  ::close(err_pipe[1]);

  ProcessResult result;
  std::atomic<bool> truncated{false};
  std::thread out_reader(read_pipe, out_pipe[0], std::ref(result.stdout_text),
                         options.max_output_bytes, std::ref(truncated));
  std::thread err_reader(read_pipe, err_pipe[0], std::ref(result.stderr_text),
                         options.max_output_bytes, std::ref(truncated));

  int status = 0;
  ::waitpid(child, &status, 0);

  out_reader.join();
  err_reader.join();
  ::close(out_pipe[0]);
  ::close(err_pipe[0]);

  if (WIFEXITED(status)) {
    result.exit_code = WEXITSTATUS(status);
  } else if (WIFSIGNALED(status)) {
    result.exit_code = 128 + WTERMSIG(status);
  }
  result.truncated = truncated.load();
  return result;
#endif
}

}  // namespace apparch::foundation
