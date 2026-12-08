#include "crash_handler.hpp"

#include "detail/crash_state.hpp"
#include "detail/minidump_format.hpp"

#include "foundation/text/format.hpp"
#include "foundation/diagnostics/log_format.hpp"
#include "foundation/system/path.hpp"

#include <atomic>
#include <csignal>
#include <cstdio>
#include <ctime>
#include <time.h>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>
#include <utility>
#include <ucontext.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/types.h>

// Linux crash backend: sigaction + a compact minidump. The write path is kept
// allocation-free because it runs inside the signal handler; module data is
// collected once at install time and reused.

namespace apparch::platform {
namespace {

using namespace detail;

std::atomic<int> g_state{0};  // 0 idle, 1 writing, 2 fatal dump written
std::uint8_t g_buffer[kDumpBufferSize];
MappedModule g_modules[kModuleCountMax];
std::size_t g_module_count = 0;
struct sigaction g_previous[8] = {};
int g_signals[8] = {SIGSEGV, SIGABRT, SIGFPE, SIGILL, SIGBUS, SIGSYS, SIGTRAP, 0};
char g_last_dump[512] = {};

// clock_gettime is async-signal-safe; std::time is not on every POSIX target.
std::uint64_t signal_safe_seconds() noexcept {
  timespec now = {};
  if (clock_gettime(CLOCK_REALTIME, &now) != 0) {
    return 0U;
  }
  return static_cast<std::uint64_t>(now.tv_sec);
}

// All helpers below are deliberately free of allocation and locks.
void append_text(char* target, std::size_t capacity, std::size_t& used,
                 const char* text) {
  for (const char* p = text; *p != '\0' && used + 1 < capacity; ++p) {
    target[used++] = *p;
  }
  target[used] = '\0';
}

void append_number(char* target, std::size_t capacity, std::size_t& used,
                   unsigned long long value) {
  char digits[32];
  int count = 0;
  do {
    digits[count++] = static_cast<char>('0' + value % 10);
    value /= 10;
  } while (value != 0 && count < 31);
  while (count > 0 && used + 1 < capacity) {
    target[used++] = digits[--count];
  }
  target[used] = '\0';
}


void append_json_string(char* target, std::size_t capacity, std::size_t& used,
                        const char* value) {
  append_text(target, capacity, used, "\"");
  for (const char* p = value; p != nullptr && *p != '\0'; ++p) {
    const char ch = *p;
    if (used + 6 >= capacity) {
      break;
    }
    switch (ch) {
      case '"': append_text(target, capacity, used, "\\\""); break;
      case '\\': append_text(target, capacity, used, "\\\\"); break;
      case '\n': append_text(target, capacity, used, "\\n"); break;
      default: target[used++] = ch; target[used] = '\0'; break;
    }
  }
  append_text(target, capacity, used, "\"");
}

void collect_modules() {
  g_module_count = 0;
  std::ifstream maps("/proc/self/maps");
  std::string line;
  while (std::getline(maps, line) && g_module_count < kModuleCountMax) {
    const auto space = line.find(' ');
    if (space == std::string::npos || line.size() < space + 5) {
      continue;
    }
    const auto dash = line.find('-');
    if (dash == std::string::npos || dash >= space) {
      continue;
    }
    const auto path_start = line.find_first_of('/', space + 5);
    if (path_start == std::string::npos) {
      continue;
    }
    std::string path = line.substr(path_start);
    const auto deleted = path.find(" (deleted)");
    if (deleted != std::string::npos) {
      path.erase(deleted);
    }
    const std::uint64_t base = std::strtoull(line.substr(0, dash).c_str(), nullptr, 16);
    const std::uint64_t end = std::strtoull(line.substr(dash + 1, space).c_str(), nullptr, 16);
    if (base == 0 || end <= base) {
      continue;
    }

    bool found = false;
    for (std::size_t index = 0; index < g_module_count; ++index) {
      if (g_modules[index].path == path) {
        g_modules[index].base = base < g_modules[index].base
                                    ? base : g_modules[index].base;
        g_modules[index].size = end > g_modules[index].base + g_modules[index].size
                                    ? end - g_modules[index].base
                                    : g_modules[index].size;
        found = true;
        break;
      }
    }
    if (!found) {
      g_modules[g_module_count].base = base;
      g_modules[g_module_count].size = end - base;
      g_modules[g_module_count].path = std::move(path);
      ++g_module_count;
    }
  }
}

void write_sidecar_signal_safe(const char* dump_path, std::uint32_t code,
                               std::uint64_t address, const char* reason) {
  char path[600];
  std::size_t used = 0;
  append_text(path, sizeof(path), used, dump_path);
  append_text(path, sizeof(path), used, ".json");

  char json[4096];
  used = 0;
  append_text(json, sizeof(json), used, "{\n  \"app_name\": ");
  append_json_string(json, sizeof(json), used,
                     detail::state().app_name.empty()
                         ? "apparch" : detail::state().app_name.c_str());
  append_text(json, sizeof(json), used, ",\n  \"app_version\": ");
  append_json_string(json, sizeof(json), used, detail::state().app_version.c_str());
  append_text(json, sizeof(json), used, ",\n  \"process_role\": ");
  append_json_string(json, sizeof(json), used, detail::state().process_role.c_str());
  append_text(json, sizeof(json), used, ",\n  \"build_id\": ");
  append_json_string(json, sizeof(json), used, detail::state().build_id.c_str());
  append_text(json, sizeof(json), used, ",\n  \"reason\": ");
  append_json_string(json, sizeof(json), used, reason);
  append_text(json, sizeof(json), used, ",\n  \"dump\": ");
  const char* filename = std::strrchr(dump_path, '/');
  append_json_string(json, sizeof(json), used,
                     filename != nullptr ? filename + 1 : dump_path);
  append_text(json, sizeof(json), used, ",\n  \"created_at\": \"\",\n  \"backend\": \"linux-signal\"");
  append_text(json, sizeof(json), used, ",\n  \"synthetic_code\": ");
  append_number(json, sizeof(json), used, code);
  append_text(json, sizeof(json), used, ",\n  \"synthetic_address\": ");
  append_number(json, sizeof(json), used,
                static_cast<unsigned long long>(address));
  append_text(json, sizeof(json), used, ",\n  \"annotations\": {");
  char annotations_json[detail::kAnnotationSnapshotSize];
  std::size_t annotation_used = 0U;
  if (detail::read_annotation_snapshot(annotations_json,
                                       sizeof(annotations_json),
                                       annotation_used)) {
    append_text(json, sizeof(json), used, annotations_json);
  }
  append_text(json, sizeof(json), used, "}\n}");

  const int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fd >= 0) {
    if (write(fd, json, used) < 0) {
      // Best effort: the dump itself is already on disk.
    }
    close(fd);
  }
}

// Builds a minidump in g_buffer and writes it. No heap allocation.
bool write_minidump(std::uint32_t code, std::uint64_t address,
                    std::uint64_t instruction, std::uint64_t stack_pointer,
                    std::uint64_t frame_pointer, std::uint64_t fault_address,
                    const char* reason, bool fatal) {
  DumpBuffer out(g_buffer, sizeof(g_buffer));
  out.seek(32 + 5 * 12);  // header + directory

  // SystemInfo stream (60 bytes; only architecture matters here).
  const std::size_t system_rva = out.position();
  {
    const std::uint16_t arch =
#if defined(__aarch64__)
        kProcessorArchitectureArm64;
#else
        kProcessorArchitectureAmd64;
#endif
    out.u32(arch);
    out.u32(0);  // level | revision
    out.u32(1);  // number of processors | product type
    out.u32(0); out.u32(0); out.u32(0); out.u32(3);  // versions / platform
    out.u32(0); out.u32(0); out.u32(0);             // csd / suite / reserved
    out.zeros(24);
  }
  const std::size_t system_size = out.position() - system_rva;

  // ModuleList stream: count, fixed records, then UTF-16 names.
  const std::size_t module_rva = out.position();
  out.u32(static_cast<std::uint32_t>(g_module_count));
  for (std::size_t index = 0; index < g_module_count; ++index) {
    const MappedModule& module = g_modules[index];
    out.u64(module.base);
    out.u32(static_cast<std::uint32_t>(module.size));
    out.u32(0); out.u32(0);
    const std::size_t name_rva_slot = out.position();
    (void)name_rva_slot;
    out.u32(0);             // ModuleNameRva, patched after names are appended
    out.zeros(52);          // version info
    out.u32(0); out.u32(0); // CV record
    out.u32(0); out.u32(0); // misc record
    out.u64(0); out.u64(0); // reserved
  }
  // Append names in the same order and patch their RVAs.
  std::size_t cursor = module_rva + 4;
  for (std::size_t index = 0; index < g_module_count; ++index) {
    const std::uint32_t name_rva = static_cast<std::uint32_t>(out.position());
    out.u32_at(cursor + 20, name_rva);
    out.string_u16(g_modules[index].path);
    cursor += 108;
  }
  const std::size_t module_size = out.position() - module_rva;

  // Exception stream (168 bytes).
  const std::size_t exception_rva = out.position();
  {
    out.u32(static_cast<std::uint32_t>(getpid()));
    out.u32(0);
    out.u32(code);       // ExceptionCode
    out.u32(0);          // flags
    out.u64(0);          // nested exception record
    out.u64(instruction);
    out.u32(2);          // number of parameters
    out.u32(0);
    out.u64(fault_address);
    out.u64(address == 0 ? 1 : 0);  // 0 = read, 1 = write
    out.zeros(13 * 8);
    const std::size_t context_rva = out.position() + 8;
    out.u32(kContextSize);
    out.u32(static_cast<std::uint32_t>(context_rva));
  }
  const std::size_t exception_size = out.position() - exception_rva;

  // ThreadList stream: one thread, context stored inline.
  const std::size_t thread_rva = out.position();
  out.u32(1);
  {
    const std::size_t context_rva = out.position() + 48;
    out.u32(static_cast<std::uint32_t>(getpid()));
    out.u32(0); out.u32(0); out.u32(0);
    out.u64(0);
    out.u64(stack_pointer);
    out.u32(static_cast<std::uint32_t>(kStackBytesMax));
    out.u32(0);  // stack RVA filled with the Memory64 range instead
    out.u32(kContextSize);
    out.u32(static_cast<std::uint32_t>(context_rva));

    const std::uint64_t registers[kContextSize / 8] = {
        instruction, stack_pointer, frame_pointer, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0};
    for (std::uint64_t value : registers) {
      out.u64(value);
    }
  }
  const std::size_t thread_size = out.position() - thread_rva;

  // Memory64List stream: the crashing thread's stack.
  const std::size_t memory_rva = out.position();
  out.u64(1);
  const std::size_t base_rva_slot = out.position();
  out.u64(0);
  out.u64(stack_pointer);
  out.u64(kStackBytesMax);
  const std::size_t stack_rva = out.position();
  out.u32_at(base_rva_slot, static_cast<std::uint32_t>(stack_rva));
  out.zeros(kStackBytesMax);
  if (stack_pointer != 0) {
    // Read through /proc/self/mem instead of memcpy: a failed read returns a
    // short count rather than faulting inside the signal handler, and ASan's
    // instrumented memcpy does not mistake the stack for an out-of-bounds write.
    const int memory_fd = open("/proc/self/mem", O_RDONLY);
    if (memory_fd >= 0) {
      if (pread(memory_fd, g_buffer + stack_rva, kStackBytesMax,
                static_cast<off_t>(stack_pointer)) < 0) {
        // Leave the zero-filled region as is.
      }
      close(memory_fd);
    }
  }
  const std::size_t memory_size = out.position() - memory_rva;

  // Directory and header.
  struct Stream {
    std::uint32_t type;
    std::size_t rva;
    std::size_t size;
  };
  const Stream streams[5] = {
      {kStreamSystemInfo, system_rva, system_size},
      {kStreamModuleList, module_rva, module_size},
      {kStreamException, exception_rva, exception_size},
      {kStreamThreadList, thread_rva, thread_size},
      {kStreamMemory64List, memory_rva, memory_size},
  };
  std::size_t directory = kDirectoryRva;
  for (const Stream& stream : streams) {
    out.u32_at(directory, stream.type);
    out.u32_at(directory + 4, static_cast<std::uint32_t>(stream.size));
    out.u32_at(directory + 8, static_cast<std::uint32_t>(stream.rva));
    directory += 12;
  }
  out.u32_at(0, kDumpSignature);
  out.u32_at(4, kDumpVersion);
  out.u32_at(8, 5);
  out.u32_at(12, kDirectoryRva);
  out.u32_at(16, 0);
  out.u32_at(20, static_cast<std::uint32_t>(signal_safe_seconds()));
  out.u64_at(24, 0);

  if (!out.ok()) {
    return false;
  }

  char path[512];
  std::size_t used = 0;
  append_text(path, sizeof(path), used, detail::state().dump_dir.c_str());
  append_text(path, sizeof(path), used, "/crash_");
  append_text(path, sizeof(path), used, detail::state().app_name.c_str());
  append_text(path, sizeof(path), used, "_");
  append_number(path, sizeof(path), used, static_cast<unsigned long long>(getpid()));
  if (code == kSoftDumpCode) {
    append_text(path, sizeof(path), used, "_watchdog");
  } else {
    append_text(path, sizeof(path), used, "_");
    append_number(path, sizeof(path), used, static_cast<unsigned long long>(signal_safe_seconds()));
  }
  append_text(path, sizeof(path), used, ".dmp");
  std::size_t copy_index = 0;
  while (path[copy_index] != '\0' && copy_index + 1 < sizeof(g_last_dump)) {
    g_last_dump[copy_index] = path[copy_index];
    ++copy_index;
  }
  g_last_dump[copy_index] = '\0';

  const int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fd < 0) {
    return false;
  }
  const ssize_t written = write(fd, g_buffer, out.position());
  close(fd);
  if (written != static_cast<ssize_t>(out.position())) {
    return false;
  }

  write_sidecar_signal_safe(path, code, address, reason);
  if (fatal) {
    g_state.store(2);
  }
  return true;
}

void on_signal(int signal_number, siginfo_t* info, void* raw_context) {
  if (g_state.exchange(1) != 0) {
    return;
  }
  ucontext_t* context = static_cast<ucontext_t*>(raw_context);
#if defined(__x86_64__)
  const std::uint64_t ip = static_cast<std::uint64_t>(context->uc_mcontext.gregs[REG_RIP]);
  const std::uint64_t sp = static_cast<std::uint64_t>(context->uc_mcontext.gregs[REG_RSP]);
  const std::uint64_t bp = static_cast<std::uint64_t>(context->uc_mcontext.gregs[REG_RBP]);
#elif defined(__aarch64__)
  const std::uint64_t ip = static_cast<std::uint64_t>(context->uc_mcontext.pc);
  const std::uint64_t sp = static_cast<std::uint64_t>(context->uc_mcontext.sp);
  const std::uint64_t bp = 0;
#else
  const std::uint64_t ip = 0;
  const std::uint64_t sp = 0;
  const std::uint64_t bp = 0;
#endif
  const std::uint32_t code = signal_number == SIGSEGV || signal_number == SIGBUS
                                 ? kAccessViolationCode
                                 : static_cast<std::uint32_t>(signal_number);
  const std::uint64_t fault = info != nullptr
                                  ? reinterpret_cast<std::uint64_t>(info->si_addr)
                                  : 0;
  (void)write_minidump(code, fault, ip, sp, bp, fault, "signal", true);

  // Restore the default action and re-raise so the process still dies with
  // the original signal.
  struct sigaction action = {};
  action.sa_handler = SIG_DFL;
  sigemptyset(&action.sa_mask);
  sigaction(signal_number, &action, nullptr);
  kill(getpid(), signal_number);
}

}  // namespace

std::string_view crash_backend_name() noexcept { return "linux-signal"; }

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
  collect_modules();

  struct sigaction action = {};
  action.sa_sigaction = on_signal;
  sigemptyset(&action.sa_mask);
  action.sa_flags = SA_SIGINFO;
  for (int index = 0; g_signals[index] != 0; ++index) {
    sigaction(g_signals[index], &action, &g_previous[index]);
  }
  current.installed = true;
  g_state.store(0);
  if (logger) {
    logger->info("crash handler installed: backend={} dir={} modules={}",
                 std::string(crash_backend_name()), options.dump_dir.u8string(),
                 g_module_count);
  }
  return true;
}

void uninstall_crash_handler() {
  detail::CrashState& current = detail::state();
  if (!current.installed) {
    return;
  }
  for (int index = 0; g_signals[index] != 0; ++index) {
    sigaction(g_signals[index], &g_previous[index], nullptr);
  }
  current.installed = false;
  g_state.store(0);
}

bool crash_handler_installed() noexcept { return detail::state().installed; }

foundation::Result<std::filesystem::path> write_crash_dump(
    std::string_view reason) {
  if (!detail::state().installed) {
    return foundation::Error{foundation::ErrorCode::kNotConfigured, std::string(__func__) + ": " + "crash handler is not installed"};
  }
  g_state.store(0);
  ucontext_t context = {};
  getcontext(&context);
  std::uint64_t sp = 0;
  std::uint64_t bp = 0;
#if defined(__x86_64__)
  sp = static_cast<std::uint64_t>(context.uc_mcontext.gregs[REG_RSP]);
  bp = static_cast<std::uint64_t>(context.uc_mcontext.gregs[REG_RBP]);
#elif defined(__aarch64__)
  sp = static_cast<std::uint64_t>(context.uc_mcontext.sp);
#endif
  const std::uint64_t caller =
      reinterpret_cast<std::uint64_t>(__builtin_return_address(0));
  detail::state().synthetic_code = kSoftDumpCode;
  detail::state().synthetic_address = caller;
  const std::string text(reason);
  if (!write_minidump(kSoftDumpCode, caller, caller, sp, bp, 0,
                      text.c_str(), false)) {
    return foundation::Error{foundation::ErrorCode::kIo, std::string(__func__) + ": " + "failed to write crash dump"};
  }
  return std::filesystem::path(g_last_dump);
}

}  // namespace apparch::platform
