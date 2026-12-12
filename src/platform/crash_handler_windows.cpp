#include "crash_handler.hpp"

#include "detail/crash_state.hpp"

#include "foundation/diagnostics/log_format.hpp"
#include "foundation/system/path.hpp"

#include "foundation/system/error_text.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <dbghelp.h>

#if defined(_MSC_VER)
#include <intrin.h>
#endif

#include <atomic>
#include <csignal>
#include <cstdlib>
#include <exception>
#include <system_error>

// Builtin backend: writes a standard minidump with MiniDumpWriteDump.
// No third-party dependency, works with MinGW and MSVC, and the output is the
// same format Crashpad produces, so the analyzer is backend agnostic.

namespace apparch::platform {
namespace {

// 0 = idle, 1 = writing a dump, 2 = a fatal dump was already written.
std::atomic<int> g_state{0};

LPTOP_LEVEL_EXCEPTION_FILTER g_previous_filter = nullptr;
void (*g_previous_terminate)() = nullptr;
void (*g_previous_purecall)() = nullptr;
void (*g_previous_abort)(int) = nullptr;
_invalid_parameter_handler g_previous_invalid_parameter = nullptr;

// Address of the statement that asked for a dump, so an on-demand dump still
// points at real application code instead of at the dump writer.
void* caller_address() {
#if defined(_MSC_VER)
  return _ReturnAddress();
#elif defined(__GNUC__) || defined(__clang__)
  return __builtin_return_address(0);
#else
  return nullptr;
#endif
}

std::filesystem::path unique_dump_path(std::string_view reason) {
  const detail::CrashState& current = detail::state();
  if (current.dump_dir.empty()) {
    return {};
  }
  std::error_code error;
  const foundation::Result<void> prepared =
      foundation::ensure_dir(current.dump_dir);
  if (!prepared) {
    return {};
  }

  const std::string stem =
      detail::make_dump_name(current.app_name, GetCurrentProcessId(), reason);
  std::filesystem::path path = current.dump_dir / stem;
  for (int suffix = 2; suffix < 100 && std::filesystem::exists(path, error);
       ++suffix) {
    std::filesystem::path candidate = current.dump_dir / stem;
    candidate.replace_extension();
    candidate += "_" + std::to_string(suffix) + ".dmp";
    path = candidate;
  }
  return path;
}

// Returns the written dump path, or an empty path on failure.
std::filesystem::path write_dump(EXCEPTION_POINTERS* info,
                                 std::string_view reason, bool fatal) {
  // Re-entry happens when the dump writer itself crashes or when a handler
  // forwards to another handler; never recurse into a second dump.
  if (g_state.exchange(1) != 0) {
    return {};
  }

  bool ok = false;
  const std::filesystem::path path = unique_dump_path(reason);
  if (!path.empty()) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                              CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file != INVALID_HANDLE_VALUE) {
      MINIDUMP_EXCEPTION_INFORMATION dump_exception_info{};
      dump_exception_info.ThreadId = GetCurrentThreadId();
      dump_exception_info.ExceptionPointers = info;
      dump_exception_info.ClientPointers = FALSE;

      DWORD flags = MiniDumpNormal | MiniDumpWithThreadInfo |
                    MiniDumpWithUnloadedModules | MiniDumpWithProcessThreadData;
      if (detail::state().full_memory) {
        flags |= MiniDumpWithFullMemory;
      }

      ok = MiniDumpWriteDump(GetCurrentProcess(), GetCurrentProcessId(), file,
                             static_cast<MINIDUMP_TYPE>(flags),
                             info != nullptr ? &dump_exception_info : nullptr,
                             nullptr, nullptr) != FALSE;
      if (!ok && info != nullptr) {
        // Some dbghelp versions reject a hand-built EXCEPTION_POINTERS. The
        // dump is still useful; the synthetic fault info is kept in the
        // sidecar and merged back by the analyzer.
        detail::state().last_write_error = GetLastError();
        ok = MiniDumpWriteDump(GetCurrentProcess(), GetCurrentProcessId(), file,
                               static_cast<MINIDUMP_TYPE>(flags), nullptr,
                               nullptr, nullptr) != FALSE;
      }
      CloseHandle(file);

      if (ok) {
        detail::write_sidecar(path, reason);
        detail::prune_dumps(detail::state().dump_dir,
                            detail::state().max_dumps);
      } else {
        std::error_code error;
        std::filesystem::remove(path, error);
      }
    }
  }

  g_state.store(fatal ? 2 : 0);
  return ok ? path : std::filesystem::path{};
}

LONG WINAPI on_unhandled_exception(EXCEPTION_POINTERS* info) {
  write_dump(info, "unhandled-exception", true);
  if (g_previous_filter != nullptr) {
    return g_previous_filter(info);
  }
  return EXCEPTION_EXECUTE_HANDLER;
}

[[noreturn]] void on_terminate() {
  write_dump(nullptr, "terminate", true);
  if (g_previous_terminate != nullptr) {
    g_previous_terminate();
  }
  TerminateProcess(GetCurrentProcess(), 3);
  std::abort();  // unreachable, keeps the compiler happy
}

void on_abort(int signal_number) {
  write_dump(nullptr, "abort", true);
  std::signal(SIGABRT, SIG_DFL);
  (void)std::raise(signal_number);
}

void on_purecall() { write_dump(nullptr, "purecall", false); }

void on_invalid_parameter(const wchar_t* expression,
                          const wchar_t* function_name,
                          const wchar_t* file_name, unsigned int line,
                          std::uintptr_t reserved) {
  (void)expression;
  (void)function_name;
  (void)file_name;
  (void)line;
  (void)reserved;
  write_dump(nullptr, "invalid-parameter", false);
}

}  // namespace

std::string_view crash_backend_name() noexcept { return "minidump"; }

bool install_crash_handler(const CrashOptions& options,
                           foundation::LoggerPtr logger) {
  detail::CrashState& current = detail::state();
  if (current.installed) {
    return true;
  }
  if (options.dump_dir.empty()) {
    if (logger) {
      logger->error("crash handler needs a dump directory");
    }
    return false;
  }

  const foundation::Result<void> prepared =
      foundation::ensure_dir(options.dump_dir);
  if (!prepared) {
    if (logger) {
      logger->error("cannot create crash dump directory {}: {}",
                    options.dump_dir.u8string(), prepared.error().message.c_str());
    }
    return false;
  }

  detail::apply_options(options);

  // Keep Windows Error Reporting from showing a modal dialog and blocking an
  // unattended run; the dump is our report.
  SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX |
               SEM_NOOPENFILEERRORBOX);

  g_previous_filter = SetUnhandledExceptionFilter(on_unhandled_exception);
  g_previous_terminate = std::set_terminate(on_terminate);
  g_previous_purecall = _set_purecall_handler(on_purecall);
  g_previous_invalid_parameter = _set_invalid_parameter_handler(on_invalid_parameter);
  g_previous_abort = std::signal(SIGABRT, on_abort);

  current.installed = true;
  current.synthetic_code = 0;
  current.synthetic_address = 0;
  current.last_write_error = 0;
  g_state.store(0);

  if (logger) {
    logger->info("crash handler installed: backend={} dir={}",
                 std::string(crash_backend_name()), options.dump_dir.u8string());
  }
  return true;
}

void uninstall_crash_handler() {
  detail::CrashState& current = detail::state();
  if (!current.installed) {
    return;
  }
  SetUnhandledExceptionFilter(g_previous_filter);
  if (g_previous_terminate != nullptr) {
    std::set_terminate(g_previous_terminate);
  }
  if (g_previous_purecall != nullptr) {
    _set_purecall_handler(g_previous_purecall);
  }
  if (g_previous_invalid_parameter != nullptr) {
    _set_invalid_parameter_handler(g_previous_invalid_parameter);
  }
  if (g_previous_abort != nullptr) {
    std::signal(SIGABRT, g_previous_abort);
  }
  g_previous_filter = nullptr;
  g_previous_terminate = nullptr;
  g_previous_purecall = nullptr;
  g_previous_invalid_parameter = nullptr;
  g_previous_abort = nullptr;
  current.installed = false;
  g_state.store(0);
}

bool crash_handler_installed() noexcept { return detail::state().installed; }

foundation::Result<std::filesystem::path> write_crash_dump(
    std::string_view reason) {
  if (!detail::state().installed) {
    return foundation::Error{foundation::ErrorCode::kNotConfigured, std::string(__func__) + ": " + "crash handler is not installed"};
  }
  // Synthesize an exception record pointing at the caller so the report shows
  // a real location. The captured context keeps the calling stack walkable.
  EXCEPTION_RECORD record{};
  record.ExceptionCode = 0xE0000001U;  // APPARCH_SOFT_DUMP
  record.ExceptionAddress = caller_address();
  record.NumberParameters = 0;

  detail::state().synthetic_code = record.ExceptionCode;
  detail::state().synthetic_address =
      reinterpret_cast<std::uint64_t>(record.ExceptionAddress);

  CONTEXT context{};
  RtlCaptureContext(&context);

  EXCEPTION_POINTERS pointers{&record, &context};
  std::filesystem::path path = write_dump(&pointers, reason, false);
  if (path.empty()) {
    const unsigned long error = detail::state().last_write_error;
    // dbghelp leaves a Win32 code behind. Keep it so callers can tell a
    // permission failure from a full disk without parsing the message.
    // Named detail_text, not context: the CONTEXT capture above is still in
    // scope and MSVC /W4 rejects the shadowing (C4456).
    std::string detail_text = "failed to write crash dump";
    if (error != 0) {
      detail_text += " (dbghelp error " + std::to_string(error) + ")";
    }
    const std::error_code native(static_cast<int>(error),
                                 std::system_category());
    return foundation::platform_error(foundation::ErrorCode::kIo,
                                      std::string(__func__) + ": " + std::move(detail_text), native);
  }
  return path;
}

}  // namespace apparch::platform
