#include "crash_analyzer.hpp"

#include "detail/crash_state.hpp"

#include "foundation/system/env.hpp"
#include "foundation/text/format.hpp"
#include "foundation/text/hex.hpp"
#include "foundation/text/json.hpp"
#include "foundation/system/time.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <dbghelp.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <map>
#include <string>
#include <system_error>
#include <vector>

namespace apparch::platform {
namespace {

constexpr std::size_t kMaxFrames = 64;

using foundation::hex;

// ---------------------------------------------------------------------------
// Dump buffer and stream access
// ---------------------------------------------------------------------------

struct DumpImage {
  std::vector<std::uint8_t> bytes;
  const MINIDUMP_HEADER* header = nullptr;

  template <typename T>
  const T* stream(ULONG type, ULONG* size_out = nullptr) const {
    if (bytes.empty()) {
      return nullptr;
    }
    PMINIDUMP_DIRECTORY directory = nullptr;
    PVOID data = nullptr;
    ULONG size = 0;
    if (MiniDumpReadDumpStream(const_cast<std::uint8_t*>(bytes.data()), type,
                               &directory, &data, &size) == FALSE) {
      return nullptr;
    }
    if (data == nullptr || size < sizeof(T)) {
      return nullptr;
    }
    if (size_out != nullptr) {
      *size_out = size;
    }
    return static_cast<const T*>(data);
  }

  bool contains(std::uint64_t offset, std::uint64_t length) const {
    return offset <= bytes.size() && length <= bytes.size() - offset;
  }

  const std::uint8_t* at(std::uint64_t offset) const {
    return bytes.data() + offset;
  }
};

std::string to_utf8(const wchar_t* text, std::size_t length) {
  if (text == nullptr || length == 0) {
    return {};
  }
  const int count = static_cast<int>(length);
  const int needed = WideCharToMultiByte(CP_UTF8, 0, text, count, nullptr, 0,
                                         nullptr, nullptr);
  if (needed <= 0) {
    return {};
  }
  std::string out(static_cast<std::size_t>(needed), '\0');
  WideCharToMultiByte(CP_UTF8, 0, text, count, out.data(), needed, nullptr,
                      nullptr);
  return out;
}

// MINIDUMP_STRING is a length-prefixed UTF-16 string stored at an RVA.
std::string read_minidump_string(const DumpImage& dump, RVA rva) {
  if (!dump.contains(rva, sizeof(ULONG32))) {
    return {};
  }
  std::uint32_t length = 0;
  std::memcpy(&length, dump.at(rva), sizeof(length));
  const std::uint64_t text_offset = rva + sizeof(ULONG32);
  if (!dump.contains(text_offset, length)) {
    return {};
  }
  const auto* text = reinterpret_cast<const wchar_t*>(dump.at(text_offset));
  return to_utf8(text, length / sizeof(wchar_t));
}

// ---------------------------------------------------------------------------
// Memory map: lets StackWalk64 read the crashed process's stack from the dump
// ---------------------------------------------------------------------------

struct MemoryRange {
  std::uint64_t start = 0;
  std::uint64_t size = 0;
  const std::uint8_t* data = nullptr;
};

thread_local const std::vector<MemoryRange>* t_active_ranges = nullptr;

BOOL CALLBACK read_dump_memory(HANDLE /*process*/, DWORD64 address,
                               PVOID buffer, DWORD size,
                               LPDWORD bytes_read) {
  if (t_active_ranges == nullptr || buffer == nullptr) {
    return FALSE;
  }
  for (const MemoryRange& range : *t_active_ranges) {
    if (address < range.start || address >= range.start + range.size) {
      continue;
    }
    const std::uint64_t offset = address - range.start;
    const std::uint64_t available = range.size - offset;
    const auto take = static_cast<std::size_t>(
        std::min<std::uint64_t>(available, size));
    std::memcpy(buffer, range.data + offset, take);
    if (bytes_read != nullptr) {
      *bytes_read = static_cast<DWORD>(take);
    }
    return TRUE;
  }
  return FALSE;
}

std::vector<MemoryRange> collect_memory(const DumpImage& dump) {
  std::vector<MemoryRange> ranges;

  ULONG size = 0;
  if (const auto* list =
          dump.stream<MINIDUMP_MEMORY_LIST>(MemoryListStream, &size)) {
    const std::size_t capacity =
        (size - offsetof(MINIDUMP_MEMORY_LIST, MemoryRanges)) /
        sizeof(MINIDUMP_MEMORY_DESCRIPTOR);
    const std::size_t count =
        std::min<std::size_t>(list->NumberOfMemoryRanges, capacity);
    for (std::size_t index = 0; index < count; ++index) {
      const MINIDUMP_MEMORY_DESCRIPTOR& item = list->MemoryRanges[index];
      if (!dump.contains(item.Memory.Rva, item.Memory.DataSize)) {
        continue;
      }
      ranges.push_back({item.StartOfMemoryRange, item.Memory.DataSize,
                        dump.at(item.Memory.Rva)});
    }
  }

  if (const auto* list64 =
          dump.stream<MINIDUMP_MEMORY64_LIST>(Memory64ListStream, &size)) {
    const std::size_t capacity =
        (size - offsetof(MINIDUMP_MEMORY64_LIST, MemoryRanges)) /
        sizeof(MINIDUMP_MEMORY_DESCRIPTOR64);
    const std::size_t count = std::min<std::size_t>(
        static_cast<std::size_t>(list64->NumberOfMemoryRanges), capacity);
    std::uint64_t offset = list64->BaseRva;
    for (std::size_t index = 0; index < count; ++index) {
      const MINIDUMP_MEMORY_DESCRIPTOR64& item = list64->MemoryRanges[index];
      if (!dump.contains(offset, item.DataSize)) {
        break;
      }
      ranges.push_back(
          {item.StartOfMemoryRange, item.DataSize, dump.at(offset)});
      offset += item.DataSize;
    }
  }

  return ranges;
}

// ---------------------------------------------------------------------------
// Thread contexts and stack walking
// ---------------------------------------------------------------------------

#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4324)  // CONTEXT is over-aligned on ARM64
#endif
struct ThreadContext {
  std::uint16_t arch = 0;
  bool valid = false;
  std::uint64_t instruction_pointer = 0;
  std::uint64_t stack_pointer = 0;
  CONTEXT native{};
  WOW64_CONTEXT wow64{};
};
#if defined(_MSC_VER)
#pragma warning(pop)
#endif

template <typename T>
bool load_context(const DumpImage& dump,
                  const MINIDUMP_LOCATION_DESCRIPTOR& location, T& out) {
  if (location.Rva == 0 || location.DataSize < sizeof(T)) {
    return false;
  }
  if (!dump.contains(location.Rva, location.DataSize)) {
    return false;
  }
  std::memcpy(&out, dump.at(location.Rva), sizeof(T));
  return true;
}

ThreadContext extract_context(const DumpImage& dump,
                              const MINIDUMP_LOCATION_DESCRIPTOR& location,
                              std::uint16_t arch) {
  ThreadContext out;
  out.arch = arch;
#if defined(_M_X64) || defined(__x86_64__)
  if (arch == PROCESSOR_ARCHITECTURE_AMD64) {
    if (load_context(dump, location, out.native)) {
      out.valid = true;
      out.instruction_pointer = out.native.Rip;
      out.stack_pointer = out.native.Rsp;
    }
  } else
#endif
#if defined(_M_ARM64)
      if (arch == PROCESSOR_ARCHITECTURE_ARM64) {
    if (load_context(dump, location, out.native)) {
      out.valid = true;
      out.instruction_pointer = out.native.Pc;
      out.stack_pointer = out.native.Sp;
    }
  } else
#endif
      if (arch == PROCESSOR_ARCHITECTURE_INTEL) {
    if (load_context(dump, location, out.wow64)) {
      out.valid = true;
      out.instruction_pointer = out.wow64.Eip;
      out.stack_pointer = out.wow64.Esp;
    }
  }
  return out;
}

std::vector<std::uint64_t> walk_stack(ThreadContext& context,
                                      HANDLE symbol_handle) {
  std::vector<std::uint64_t> addresses;
  if (!context.valid) {
    return addresses;
  }

  STACKFRAME64 frame{};
  DWORD machine = 0;
  void* record = nullptr;

#if defined(_M_X64) || defined(__x86_64__)
  if (context.arch == PROCESSOR_ARCHITECTURE_AMD64) {
    machine = IMAGE_FILE_MACHINE_AMD64;
    frame.AddrPC.Offset = context.native.Rip;
    frame.AddrFrame.Offset = context.native.Rbp;
    frame.AddrStack.Offset = context.native.Rsp;
    record = &context.native;
  } else
#endif
#if defined(_M_ARM64)
  if (context.arch == PROCESSOR_ARCHITECTURE_ARM64) {
    // StackWalk64 has no ARM64 unwind support here; the instruction pointer
    // and stack pointer are still useful to the report.
    machine = IMAGE_FILE_MACHINE_ARM64;
    frame.AddrPC.Offset = context.instruction_pointer;
    frame.AddrFrame.Offset = context.native.Fp;
    frame.AddrStack.Offset = context.stack_pointer;
    record = &context.native;
  } else
#endif
  if (context.arch == PROCESSOR_ARCHITECTURE_INTEL) {
    machine = IMAGE_FILE_MACHINE_I386;
    frame.AddrPC.Offset = context.wow64.Eip;
    frame.AddrFrame.Offset = context.wow64.Ebp;
    frame.AddrStack.Offset = context.wow64.Esp;
    record = &context.wow64;
  } else {
    return addresses;
  }

  frame.AddrPC.Mode = AddrModeFlat;
  frame.AddrFrame.Mode = AddrModeFlat;
  frame.AddrStack.Mode = AddrModeFlat;

  for (std::size_t index = 0; index < kMaxFrames; ++index) {
    if (StackWalk64(machine, symbol_handle, nullptr, &frame, record,
                    read_dump_memory, nullptr, nullptr, nullptr) == FALSE) {
      break;
    }
    if (frame.AddrPC.Offset == 0) {
      break;
    }
    addresses.push_back(frame.AddrPC.Offset);
    if (frame.AddrPC.Offset == frame.AddrReturn.Offset) {
      break;
    }
  }
  return addresses;
}

// Fallback for architectures dbghelp cannot unwind in this process: scan the
// stack for values that point inside a loaded module. These are return
// addresses with high probability, not a guaranteed call chain.
std::vector<std::uint64_t> scan_stack(const std::uint8_t* stack,
                                      std::size_t size,
                                      std::size_t pointer_size,
                                      const std::vector<CrashModule>& modules,
                                      std::uint64_t skip) {
  std::vector<std::uint64_t> addresses;
  if (stack == nullptr || pointer_size == 0 || modules.empty()) {
    return addresses;
  }

  const auto in_module = [&modules](std::uint64_t value) {
    for (const CrashModule& module : modules) {
      if (module.size != 0 && value >= module.base &&
          value < module.base + module.size) {
        return true;
      }
    }
    return false;
  };

  for (std::size_t offset = 0; offset + pointer_size <= size; offset += pointer_size) {
    std::uint64_t value = 0;
    if (pointer_size == 8) {
      std::memcpy(&value, stack + offset, sizeof(value));
    } else {
      std::uint32_t narrow = 0;
      std::memcpy(&narrow, stack + offset, sizeof(narrow));
      value = narrow;
    }
    if (value == 0 || value == skip || !in_module(value)) {
      continue;
    }
    if (!addresses.empty() && addresses.back() == value) {
      continue;
    }
    addresses.push_back(value);
    if (addresses.size() >= kMaxFrames) {
      break;
    }
  }
  return addresses;
}

// ---------------------------------------------------------------------------
// Symbolization
// ---------------------------------------------------------------------------

struct PeImage {
  std::uint64_t image_base = 0;
  bool valid = false;
};

PeImage read_pe_image(const std::filesystem::path& path) {
  PeImage info;
  std::ifstream stream(path, std::ios::binary);
  if (!stream) {
    return info;
  }

  std::uint8_t dos[64] = {};
  stream.read(reinterpret_cast<char*>(dos), sizeof(dos));
  if (stream.gcount() != static_cast<std::streamsize>(sizeof(dos))) {
    return info;
  }
  if (dos[0] != 'M' || dos[1] != 'Z') {
    return info;
  }

  std::uint32_t pe_offset = 0;
  std::memcpy(&pe_offset, dos + 0x3C, sizeof(pe_offset));

  stream.seekg(pe_offset, std::ios::beg);
  std::uint32_t signature = 0;
  stream.read(reinterpret_cast<char*>(&signature), 4);
  if (signature != 0x00004550U) {  // "PE\0\0"
    return info;
  }

  // Skip the COFF header to reach the optional header.
  stream.seekg(20, std::ios::cur);
  const std::streampos optional_offset = stream.tellg();
  std::uint16_t magic = 0;
  stream.read(reinterpret_cast<char*>(&magic), 2);
  if (magic == 0x20B) {  // PE32+
    stream.seekg(optional_offset + static_cast<std::streamoff>(24),
                 std::ios::beg);
    std::uint64_t base = 0;
    stream.read(reinterpret_cast<char*>(&base), 8);
    info.image_base = base;
  } else if (magic == 0x10B) {  // PE32
    stream.seekg(optional_offset + static_cast<std::streamoff>(28),
                 std::ios::beg);
    std::uint32_t base = 0;
    stream.read(reinterpret_cast<char*>(&base), 4);
    info.image_base = base;
  } else {
    return info;
  }
  info.valid = stream.good();
  return info;
}

std::string run_and_capture(const std::string& command) {
  std::FILE* pipe = _popen(command.c_str(), "r");
  if (pipe == nullptr) {
    return {};
  }
  std::string output;
  char buffer[512];
  while (std::fgets(buffer, sizeof(buffer), pipe) != nullptr) {
    output += buffer;
  }
  _pclose(pipe);
  return output;
}

// MinGW builds carry DWARF instead of PDB, which dbghelp cannot read. In that
// case fall back to addr2line from the same toolchain (override with
// APPARCH_ADDR2LINE).
class Addr2Line {
 public:
  Addr2Line() {
    const std::string configured = foundation::get_env("APPARCH_ADDR2LINE");
    if (!configured.empty()) {
      tools_.push_back(configured);
      return;
    }
    // MSYS2 and many MinGW distributions only install the triplet-prefixed
    // name, so try the common spellings before giving up. llvm-symbolizer
    // accepts the same -f -C -e arguments.
    tools_ = {"addr2line", "x86_64-w64-mingw32-addr2line",
              "i686-w64-mingw32-addr2line", "llvm-symbolizer"};
  }

  bool resolve(const CrashModule& module, std::uint64_t address,
               CrashFrame& frame) {
    if (disabled_) {
      return false;
    }
    const PeImage image = image_for(module);
    if (!image.valid) {
      return false;
    }
    const std::uint64_t rva = address - module.base;
    // bfd addresses PE images by preferred base + RVA; some builds accept the
    // raw RVA. Try both and keep the first answer that names a real line.
    const std::uint64_t candidates[2] = {image.image_base + rva, rva};
    for (const std::uint64_t candidate : candidates) {
      if (lookup(module, candidate, frame)) {
        return true;
      }
    }
    return false;
  }

 private:
  const PeImage& image_for(const CrashModule& module) {
    auto it = images_.find(module.path);
    if (it == images_.end()) {
      it = images_.emplace(module.path, read_pe_image(module.path)).first;
    }
    return it->second;
  }

  bool lookup(const CrashModule& module, std::uint64_t address,
              CrashFrame& frame) {
    if (disabled_) {
      return false;
    }
    // Walk the candidate list once: a tool that is not installed produces no
    // output, and we only lock in the first one that answers.
    for (std::size_t i = tool_index_; i < tools_.size(); ++i) {
      const std::string output = run_tool(tools_[i], module, address);
      if (output.empty()) {
        continue;
      }
      tool_index_ = i;
      return parse_output(output, frame);
    }
    disabled_ = true;  // no symbolizer available at all
    return false;
  }

  std::string run_tool(const std::string& name, const CrashModule& module,
                       std::uint64_t address) {
    // cmd.exe mangles a quoted program name, so only quote the tool when the
    // path actually contains a space.
    const std::string tool =
        name.find(' ') == std::string::npos ? name : "\"" + name + "\"";
    const std::string command =
        tool + " -f -C -e \"" + module.path + "\" " + hex(address) + " 2>NUL";
    return run_and_capture(command);
  }

  bool parse_output(const std::string& output, CrashFrame& frame) {
    std::string function;
    std::string location;
    std::size_t start = 0;
    while (start <= output.size()) {
      std::size_t end = output.find('\n', start);
      if (end == std::string::npos) {
        end = output.size();
      }
      std::string line = output.substr(start, end - start);
      while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) {
        line.pop_back();
      }
      if (!line.empty()) {
        if (function.empty()) {
          function = line;
        } else {
          location = line;
          break;
        }
      }
      start = end + 1;
    }

    // addr2line answers "??" for what it cannot name; a known file with an
    // unknown line still narrows the crash down, so accept partial results.
    std::string file = location;
    int line_number = 0;
    const std::size_t colon = location.rfind(':');
    if (colon != std::string::npos) {
      file = location.substr(0, colon);
      line_number = std::atoi(location.c_str() + colon + 1);
    }

    const bool have_function = !function.empty() && function != "??";
    const bool have_file = !file.empty() && file != "??";
    if (!have_function && !have_file) {
      return false;
    }

    if (have_function) {
      frame.function = function;
    }
    if (have_file) {
      frame.file = file;
      frame.line = line_number;
    }
    frame.resolved = true;
    return true;
  }

  std::vector<std::string> tools_;
  std::size_t tool_index_ = 0;
  bool disabled_ = false;
  std::map<std::string, PeImage> images_;
};

class Symbolizer {
 public:
  ~Symbolizer() { shutdown(); }

  bool start(const std::vector<CrashModule>& modules) {
    handle_ = reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(0x41524D50));
    SymSetOptions(SYMOPT_UNDNAME | SYMOPT_DEFERRED_LOADS | SYMOPT_LOAD_LINES |
                  SYMOPT_FAIL_CRITICAL_ERRORS);

    std::string search_path = foundation::get_env("_NT_SYMBOL_PATH");
    for (const CrashModule& module : modules) {
      if (!module.image_found) {
        continue;
      }
      const std::filesystem::path directory =
          std::filesystem::path(module.path).parent_path();
      if (directory.empty()) {
        continue;
      }
      if (!search_path.empty()) {
        search_path += ';';
      }
      // SymInitialize here is the ANSI entry point: its search path is an OS
      // path argument, not UTF-8 report text, so keep path::string().
      search_path += directory.string();
    }

    if (SymInitialize(handle_, search_path.empty() ? nullptr : search_path.c_str(),
                      FALSE) == FALSE) {
      handle_ = nullptr;
      return false;
    }
    ready_ = true;

    loaded_ = 0;
    for (const CrashModule& module : modules) {
      if (!module.image_found) {
        continue;
      }
      if (SymLoadModuleEx(handle_, nullptr, module.path.c_str(),
                          module.name.c_str(), module.base,
                          static_cast<DWORD>(module.size), nullptr, 0) != 0) {
        ++loaded_;
      }
    }
    return true;
  }

  bool ready() const { return ready_; }
  std::size_t loaded() const { return loaded_; }

  bool resolve(CrashFrame& frame) {
    if (!ready_ || !frame.in_module) {
      return false;
    }

    bool any = false;
    alignas(SYMBOL_INFO) char storage[sizeof(SYMBOL_INFO) + MAX_SYM_NAME] = {};
    auto* symbol = reinterpret_cast<SYMBOL_INFO*>(storage);
    symbol->SizeOfStruct = sizeof(SYMBOL_INFO);
    symbol->MaxNameLen = MAX_SYM_NAME;

    DWORD64 displacement = 0;
    if (SymFromAddr(handle_, frame.address, &displacement, symbol) != FALSE &&
        symbol->Name[0] != '\0') {
      frame.function = symbol->Name;
      if (displacement != 0) {
        frame.function += "+" + hex(displacement);
      }
      any = true;
    }

    IMAGEHLP_LINE64 line{};
    line.SizeOfStruct = sizeof(IMAGEHLP_LINE64);
    DWORD line_displacement = 0;
    if (SymGetLineFromAddr64(handle_, frame.address, &line_displacement, &line) !=
            FALSE &&
        line.FileName != nullptr) {
      frame.file = line.FileName;
      frame.line = static_cast<int>(line.LineNumber);
      any = true;
    }

    frame.resolved = any;
    return any;
  }

  void shutdown() {
    if (ready_) {
      SymCleanup(handle_);
      ready_ = false;
    }
    handle_ = nullptr;
  }

 private:
  HANDLE handle_ = nullptr;
  bool ready_ = false;
  std::size_t loaded_ = 0;
};

// ---------------------------------------------------------------------------
// Names
// ---------------------------------------------------------------------------

std::string exception_name(std::uint32_t code) {
  switch (code) {
    case 0xC0000005U: return "EXCEPTION_ACCESS_VIOLATION";
    case 0xC000001DU: return "EXCEPTION_ILLEGAL_INSTRUCTION";
    case 0xC0000022U: return "EXCEPTION_ACCESS_DENIED";
    case 0xC000008CU: return "EXCEPTION_ARRAY_BOUNDS_EXCEEDED";
    case 0xC000008DU: return "EXCEPTION_FLT_DIVIDE_BY_ZERO";
    case 0xC0000090U: return "EXCEPTION_FLT_INVALID_OPERATION";
    case 0xC0000094U: return "EXCEPTION_INT_DIVIDE_BY_ZERO";
    case 0xC0000095U: return "EXCEPTION_INT_OVERFLOW";
    case 0xC0000096U: return "EXCEPTION_PRIV_INSTRUCTION";
    case 0xC00000FDU: return "EXCEPTION_STACK_OVERFLOW";
    case 0xC0000135U: return "EXCEPTION_DLL_NOT_FOUND";
    case 0xC0000139U: return "EXCEPTION_ENTRYPOINT_NOT_FOUND";
    case 0xC0000374U: return "HEAP_CORRUPTION";
    case 0xC0000409U: return "STACK_BUFFER_OVERRUN / FAST_FAIL";
    case 0x80000003U: return "EXCEPTION_BREAKPOINT";
    case 0x80000002U: return "EXCEPTION_DATATYPE_MISALIGNMENT";
    case 0xE06D7363U: return "C++ EXCEPTION (MSVC)";
    case 0xE0434352U: return "C++ EXCEPTION (.NET)";
    case 0xE0434F4DU: return "C++ EXCEPTION (.NET)";
    case 0xE0000001U: return "SOFT DUMP (written on demand)";
    default: return "UNKNOWN";
  }
}

std::string arch_name(std::uint16_t arch) {
  switch (arch) {
    case PROCESSOR_ARCHITECTURE_INTEL: return "x86";
    case PROCESSOR_ARCHITECTURE_AMD64: return "x64";
    case PROCESSOR_ARCHITECTURE_ARM: return "arm";
#ifndef PROCESSOR_ARCHITECTURE_ARM64
#define PROCESSOR_ARCHITECTURE_ARM64 12
#endif
    case PROCESSOR_ARCHITECTURE_ARM64: return "arm64";
    default: return "unknown";
  }
}

std::size_t pointer_size_of(std::uint16_t arch) {
  switch (arch) {
    case PROCESSOR_ARCHITECTURE_INTEL:
    case PROCESSOR_ARCHITECTURE_ARM: return 4;
    default: return 8;
  }
}

std::string describe_os(const MINIDUMP_SYSTEM_INFO* info) {
  if (info == nullptr) {
    return "unknown";
  }
  const auto major = static_cast<unsigned>(info->MajorVersion);
  const auto minor = static_cast<unsigned>(info->MinorVersion);
  const auto build = static_cast<unsigned>(info->BuildNumber);
  return foundation::format("Windows {}.{}.{} {}", major, minor, build,
                            arch_name(info->ProcessorArchitecture));
}

// ---------------------------------------------------------------------------
// Frames
// ---------------------------------------------------------------------------

CrashFrame make_frame(std::uint64_t address,
                      const std::vector<CrashModule>& modules) {
  CrashFrame frame;
  frame.address = address;
  for (const CrashModule& module : modules) {
    if (module.size == 0 || address < module.base ||
        address >= module.base + module.size) {
      continue;
    }
    frame.in_module = true;
    frame.module = module.name;
    frame.module_offset = address - module.base;
    break;
  }
  return frame;
}

const CrashModule* find_module(std::uint64_t address,
                               const std::vector<CrashModule>& modules) {
  for (const CrashModule& module : modules) {
    if (module.size != 0 && address >= module.base &&
        address < module.base + module.size) {
      return &module;
    }
  }
  return nullptr;
}

void symbolize_frames(std::vector<CrashThread>& threads,
                      const std::vector<CrashModule>& modules,
                      CrashReport& report) {
  Symbolizer symbolizer;
  const bool dbghelp = symbolizer.start(modules);
  if (dbghelp) {
    report.notes.push_back(foundation::format(
        "dbghelp 已为符号查找加载 {}/{} 个模块",
        symbolizer.loaded(), modules.size()));
    if (symbolizer.loaded() == 0) {
      report.notes.push_back(
          "本地未找到模块映像，只能显示模块名+偏移");
    }
  } else {
    report.notes.push_back(
        "dbghelp 符号处理器不可用，改用 addr2line");
  }

  Addr2Line addr2line;
  std::size_t unresolved = 0;

  for (CrashThread& thread : threads) {
    for (CrashFrame& frame : thread.frames) {
      if (dbghelp) {
        symbolizer.resolve(frame);
      }
      if (!frame.resolved && frame.in_module) {
        const CrashModule* module = find_module(frame.address, modules);
        if (module != nullptr) {
          addr2line.resolve(*module, frame.address, frame);
        }
      }
      if (!frame.resolved && frame.in_module) {
        ++unresolved;
      }
    }
  }

  if (unresolved != 0) {
    report.notes.push_back(foundation::format(
        "{} 个栈帧只解析到模块+偏移"
        "（请带调试信息编译，或设置 APPARCH_ADDR2LINE / _NT_SYMBOL_PATH）",
        unresolved));
  }
}

// ---------------------------------------------------------------------------
// Sidecar metadata
// ---------------------------------------------------------------------------

void merge_sidecar(const std::filesystem::path& dump_path, CrashReport& report) {
  std::filesystem::path sidecar = dump_path;
  sidecar += ".json";
  const foundation::Result<std::string> text = detail::read_file(sidecar);
  if (!text || text.value().empty()) {
    return;
  }
  auto parsed = foundation::JsonValue::parse(text.value());
  if (!parsed.ok() || !parsed.value().is_object()) {
    report.notes.push_back("旁路元数据不是合法的 JSON");
    return;
  }
  const foundation::JsonValue& root = parsed.value();
  report.app_name = root["app_name"].as_string();
  report.app_version = root["app_version"].as_string();
  report.process_role = root["process_role"].as_string();
  report.build_id = root["build_id"].as_string();
  report.reason = root["reason"].as_string();

  // On-demand dumps may have been written without an exception stream. The
  // writer stores the synthesized fault in the sidecar so the report still
  // shows where the dump was requested from.
  if (report.code == 0 && root.contains("synthetic_code")) {
    report.code = static_cast<std::uint32_t>(root["synthetic_code"].as_int());
    report.exception_name = exception_name(report.code);
    report.exception_address = static_cast<std::uint64_t>(
        root["synthetic_address"].as_int());
  }

  const foundation::JsonValue& extra = root["annotations"];
  if (extra.is_object()) {
    for (const std::string& key : extra.keys()) {
      report.annotations.emplace_back(key, extra[key].as_string());
    }
  }
}

std::string file_time(const std::filesystem::path& path) {
  std::error_code error;
  const auto stamp = std::filesystem::last_write_time(path, error);
  if (error) {
    return {};
  }
  const auto system_time =
      std::chrono::time_point_cast<std::chrono::milliseconds>(
          stamp - std::filesystem::file_time_type::clock::now() +
          std::chrono::system_clock::now());
  return foundation::iso8601(
      std::chrono::duration_cast<std::chrono::milliseconds>(
          system_time.time_since_epoch())
          .count());
}

}  // namespace

foundation::Result<CrashReport> analyze_minidump(
    const std::filesystem::path& dump_path) {
  std::error_code error;
  if (!std::filesystem::exists(dump_path, error)) {
    return foundation::Error{foundation::ErrorCode::kNotFound, std::string(__func__) + ": " + "dump not found: " + dump_path.u8string()};
  }

  DumpImage dump;
  {
    std::ifstream stream(dump_path, std::ios::binary);
    if (!stream) {
      return foundation::Error{foundation::ErrorCode::kIo, std::string(__func__) + ": " + "cannot open dump: " + dump_path.u8string()};
    }
    dump.bytes.assign(std::istreambuf_iterator<char>(stream),
                      std::istreambuf_iterator<char>());
  }
  if (dump.bytes.size() < sizeof(MINIDUMP_HEADER)) {
    return foundation::Error{foundation::ErrorCode::kFormat, std::string(__func__) + ": " + "file is too small to be a minidump"};
  }

  dump.header = reinterpret_cast<const MINIDUMP_HEADER*>(dump.bytes.data());
  // 'PMDM'; the SDK constant is a multi-character literal, which -Wpedantic
  // rejects, so compare the numeric value instead.
  if (dump.header->Signature != 0x504D444DU) {
    return foundation::Error{foundation::ErrorCode::kFormat, std::string(__func__) + ": " + "not a minidump: bad signature"};
  }

  CrashReport report;
  report.dump_path = dump_path.u8string();
  report.dump_time = file_time(dump_path);
  report.generated_at = foundation::iso8601(foundation::unix_millis());
  merge_sidecar(dump_path, report);

  const MINIDUMP_SYSTEM_INFO* system =
      dump.stream<MINIDUMP_SYSTEM_INFO>(SystemInfoStream);
  const std::uint16_t arch =
      system != nullptr ? system->ProcessorArchitecture : 0;
  report.os = describe_os(system);

  // Modules.
  ULONG module_size = 0;
  if (const auto* list =
          dump.stream<MINIDUMP_MODULE_LIST>(ModuleListStream, &module_size)) {
    const std::size_t capacity =
        (module_size - offsetof(MINIDUMP_MODULE_LIST, Modules)) /
        sizeof(MINIDUMP_MODULE);
    const std::size_t count =
        std::min<std::size_t>(list->NumberOfModules, capacity);
    for (std::size_t index = 0; index < count; ++index) {
      const MINIDUMP_MODULE& item = list->Modules[index];
      CrashModule module;
      module.base = item.BaseOfImage;
      module.size = item.SizeOfImage;
      module.timestamp = item.TimeDateStamp;
      module.path = read_minidump_string(dump, item.ModuleNameRva);
      // The dump string is UTF-8; say so explicitly instead of letting MSVC
      // re-read it as ANSI, and reuse the same path for the existence check.
      const std::filesystem::path module_path =
          std::filesystem::u8path(module.path);
      module.name = module_path.filename().u8string();
      module.image_found = std::filesystem::exists(module_path, error);
      report.modules.push_back(std::move(module));
    }
  }
  if (report.modules.empty()) {
    report.notes.push_back("转储文件不含模块列表，地址保持原始值");
  } else {
    report.process = report.modules.front().name;
  }

  // Exception record.
  const MINIDUMP_EXCEPTION_STREAM* exception =
      dump.stream<MINIDUMP_EXCEPTION_STREAM>(ExceptionStream);
  std::uint32_t crashed_thread_id = 0;
  if (exception != nullptr) {
    report.code = exception->ExceptionRecord.ExceptionCode;
    report.exception_address = exception->ExceptionRecord.ExceptionAddress;
    report.exception_name = exception_name(report.code);
    crashed_thread_id = exception->ThreadId;

    if (report.code == 0xC0000005U &&
        exception->ExceptionRecord.NumberParameters >= 2) {
      const auto operation =
          static_cast<ULONG_PTR>(exception->ExceptionRecord
                                     .ExceptionInformation[0]);
      const auto target =
          static_cast<std::uint64_t>(exception->ExceptionRecord
                                         .ExceptionInformation[1]);
      report.access_address = target;
      report.access_kind =
          operation == 0 ? "read" : (operation == 1 ? "write" : "execute");
    }
  } else {
    report.notes.push_back(
        "转储中没有异常流：这是按需转储，崩溃地址取自请求转储线程的指令指针");
  }

  // Threads.
  std::size_t scanned_threads = 0;
  ULONG thread_size = 0;
  const auto* thread_list =
      dump.stream<MINIDUMP_THREAD_LIST>(ThreadListStream, &thread_size);
  const std::size_t thread_count = thread_list == nullptr
                                       ? 0
                                       : std::min<std::size_t>(
                                             thread_list->NumberOfThreads,
                                             (thread_size -
                                              offsetof(MINIDUMP_THREAD_LIST,
                                                       Threads)) /
                                                 sizeof(MINIDUMP_THREAD));

  if (thread_count == 0) {
    // No thread list: still report the exception site as a single frame.
    CrashThread thread;
    thread.thread_id = crashed_thread_id;
    thread.crashed = true;
    thread.instruction_pointer = report.exception_address;
    if (report.exception_address != 0) {
      thread.frames.push_back(make_frame(report.exception_address,
                                        report.modules));
    }
    report.threads.push_back(std::move(thread));
    report.notes.push_back("转储中没有线程列表，只报告异常发生位置");
  } else {
    const std::vector<MemoryRange> ranges = collect_memory(dump);
    t_active_ranges = &ranges;

    Symbolizer walk_symbols;
    const bool walk_ready = walk_symbols.start(report.modules);
    const HANDLE walk_handle =
        walk_ready ? reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(0x574C4B21))
                   : nullptr;

    for (std::size_t index = 0; index < thread_count; ++index) {
      const MINIDUMP_THREAD& item = thread_list->Threads[index];

      CrashThread thread;
      thread.thread_id = item.ThreadId;
      thread.crashed =
          crashed_thread_id != 0 && item.ThreadId == crashed_thread_id;

      // The exception stream carries the authoritative context of the faulting
      // thread; the thread stream is used for everything else.
      MINIDUMP_LOCATION_DESCRIPTOR context_location = item.ThreadContext;
      if (thread.crashed && exception != nullptr &&
          exception->ThreadContext.DataSize != 0) {
        context_location = exception->ThreadContext;
      }
      ThreadContext context = extract_context(dump, context_location, arch);
      thread.instruction_pointer = context.instruction_pointer;
      thread.stack_pointer = context.stack_pointer;

      // StackWalk64 starts at the exact faulting context and is the accurate
      // source. It needs unwind information for every frame it crosses, so
      // stripped or MinGW builds can stall after one or two frames; only then
      // fall back to scanning the stack for module-resident addresses.
      std::vector<std::uint64_t> addresses;
      if (walk_handle != nullptr && context.valid) {
        addresses = walk_stack(context, walk_handle);
      }
      if (addresses.size() < 2 && item.Stack.Memory.DataSize != 0 &&
          dump.contains(item.Stack.Memory.Rva, item.Stack.Memory.DataSize)) {
        const auto scanned = scan_stack(
            dump.at(item.Stack.Memory.Rva), item.Stack.Memory.DataSize,
            pointer_size_of(arch), report.modules, context.instruction_pointer);
        if (scanned.size() > addresses.size()) {
          addresses = scanned;
          ++scanned_threads;
        }
      }

      if (thread.crashed && exception != nullptr &&
          report.exception_address != 0 &&
          (addresses.empty() || addresses.front() != report.exception_address)) {
        addresses.insert(addresses.begin(), report.exception_address);
      }
      if (addresses.empty() && context.instruction_pointer != 0) {
        addresses.push_back(context.instruction_pointer);
      }

      thread.frames.reserve(addresses.size());
      for (const std::uint64_t address : addresses) {
        CrashFrame frame = make_frame(address, report.modules);
        // Neither unwinding nor scanning yields only code addresses. Values
        // outside every module are noise, so drop them unless the dump has no
        // module list at all (then the raw addresses are all we have).
        if (!frame.in_module && !report.modules.empty()) {
          continue;
        }
        thread.frames.push_back(std::move(frame));
      }
      report.threads.push_back(std::move(thread));
    }

    walk_symbols.shutdown();
    t_active_ranges = nullptr;

    for (std::size_t index = 0; index < report.threads.size(); ++index) {
      if (report.threads[index].crashed) {
        report.crashed_thread = index;
        break;
      }
    }
    if (report.exception_address == 0 && !report.threads.empty()) {
      report.crashed_thread = 0;
      report.threads[0].crashed = true;
    }
  }

  if (scanned_threads != 0) {
    report.notes.push_back(foundation::format(
        "{} 个线程因缺少展开信息而改用栈扫描",
        scanned_threads));
  }

  if (report.crashed_thread < report.threads.size() &&
      !report.threads[report.crashed_thread].frames.empty()) {
    const CrashFrame& frame = report.threads[report.crashed_thread].frames.front();
    report.exception_module = frame.module;
    report.exception_module_offset = frame.module_offset;
  }

  symbolize_frames(report.threads, report.modules, report);
  return report;
}

}  // namespace apparch::platform
