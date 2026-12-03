#include "crash_analyzer.hpp"

#include "detail/crash_state.hpp"
#include "detail/minidump_format.hpp"

#include "foundation/format.hpp"
#include "foundation/json.hpp"
#include "foundation/time.hpp"

#include <algorithm>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <map>
#include <string>
#include <sys/stat.h>
#include <vector>

// Reads the compact minidump written by crash_handler_linux.cpp. Uses only
// the C++ standard library: dbghelp does not exist on Linux.

namespace apparch::platform {
namespace {

using namespace detail;

std::uint32_t read_u32(const std::vector<std::uint8_t>& bytes, std::size_t at) {
  std::uint32_t value = 0;
  if (at + 4 <= bytes.size()) {
    std::memcpy(&value, bytes.data() + at, 4);
  }
  return value;
}

std::uint64_t read_u64(const std::vector<std::uint8_t>& bytes, std::size_t at) {
  std::uint64_t value = 0;
  if (at + 8 <= bytes.size()) {
    std::memcpy(&value, bytes.data() + at, 8);
  }
  return value;
}

struct Stream {
  std::uint32_t type = 0;
  std::size_t rva = 0;
  std::size_t size = 0;
};

std::vector<Stream> read_directory(const std::vector<std::uint8_t>& bytes) {
  std::vector<Stream> streams;
  const std::uint32_t count = read_u32(bytes, 8);
  const std::uint32_t directory = read_u32(bytes, 12);
  for (std::uint32_t index = 0; index < count; ++index) {
    const std::size_t at = directory + index * 12;
    if (at + 12 > bytes.size()) {
      break;
    }
    streams.push_back({read_u32(bytes, at), read_u32(bytes, at + 8),
                       read_u32(bytes, at + 4)});
  }
  return streams;
}

const Stream* find_stream(const std::vector<Stream>& streams,
                          std::uint32_t type) {
  for (const Stream& stream : streams) {
    if (stream.type == type) {
      return &stream;
    }
  }
  return nullptr;
}

std::string exception_name(std::uint32_t code) {
  switch (code) {
    case kAccessViolationCode: return "EXCEPTION_ACCESS_VIOLATION";
    case kSoftDumpCode: return "SOFT DUMP (written on demand)";
    case SIGABRT: return "SIGABRT (abort)";
    case SIGFPE: return "SIGFPE (arithmetic exception)";
    case SIGILL: return "SIGILL (illegal instruction)";
    case SIGBUS: return "SIGBUS (bus error)";
    default: return foundation::format("SIGNAL {}", code);
  }
}

void merge_sidecar(const std::filesystem::path& dump_path, CrashReport& report) {
  std::filesystem::path path = dump_path;
  path += ".json";
  const std::string text = detail::read_file(path);
  if (text.empty()) {
    return;
  }
  auto parsed = foundation::JsonValue::parse(text);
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
  const foundation::JsonValue& extra = root["annotations"];
  if (extra.is_object()) {
    for (const std::string& key : extra.keys()) {
      report.annotations.emplace_back(key, extra[key].as_string());
    }
  }
  if (report.code == kSoftDumpCode) {
    report.exception_address = static_cast<std::uint64_t>(
        root["synthetic_address"].as_int());
  }
}

std::string run_command(const std::string& command) {
  std::string output;
  FILE* pipe = popen(command.c_str(), "r");
  if (pipe == nullptr) {
    return output;
  }
  char buffer[512];
  while (std::fgets(buffer, sizeof(buffer), pipe) != nullptr) {
    output += buffer;
  }
  pclose(pipe);
  return output;
}

class Symbolizer {
 public:
  bool resolve(const std::vector<CrashModule>& modules, std::uint64_t address,
               CrashFrame& frame) {
    const CrashModule* owner = find_module(address, modules);
    if (owner == nullptr || !owner->image_found) {
      return false;
    }
    const std::uint64_t candidates[2] = {address - owner->base, address};
    for (const std::uint64_t candidate : candidates) {
      std::string command = "addr2line -f -C -e \"" + owner->path + "\" 0x" +
                            foundation::format("{:x}", candidate) +
                            " 2>/dev/null";
      const std::string output = run_command(command);
      if (output.empty()) {
        continue;
      }
      std::string function;
      std::string location;
      std::size_t start = 0;
      while (start <= output.size()) {
        const std::size_t end = output.find('\n', start);
        const std::string line = output.substr(
            start, end == std::string::npos ? std::string::npos : end - start);
        if (!line.empty() && line != "??") {
          if (function.empty()) {
            function = line;
          } else {
            location = line;
            break;
          }
        }
        if (end == std::string::npos) {
          break;
        }
        start = end + 1;
      }
      if (function.empty()) {
        continue;
      }
      frame.function = function;
      const std::size_t colon = location.rfind(':');
      if (colon != std::string::npos && location.substr(0, colon) != "??") {
        frame.file = location.substr(0, colon);
        frame.line = std::atoi(location.c_str() + colon + 1);
      }
      frame.resolved = true;
      return true;
    }
    return false;
  }

 private:
  static const CrashModule* find_module(std::uint64_t address,
                                        const std::vector<CrashModule>& modules) {
    for (const CrashModule& module : modules) {
      if (address >= module.base && address < module.base + module.size) {
        return &module;
      }
    }
    return nullptr;
  }
};

CrashFrame make_frame(std::uint64_t address,
                      const std::vector<CrashModule>& modules,
                      Symbolizer& symbolizer) {
  CrashFrame frame;
  frame.address = address;
  for (const CrashModule& module : modules) {
    if (address >= module.base && address < module.base + module.size) {
      frame.in_module = true;
      frame.module = module.name;
      frame.module_offset = address - module.base;
      break;
    }
  }
  if (frame.in_module) {
    symbolizer.resolve(modules, address, frame);
  }
  return frame;
}

std::string file_time(const std::filesystem::path& path) {
  // file_clock's epoch is not Unix time on all standard libraries, so use
  // stat() directly for a stable, human-readable timestamp.
  struct stat info = {};
  if (stat(path.c_str(), &info) != 0) {
    return {};
  }
  const std::int64_t millis =
      static_cast<std::int64_t>(info.st_mtim.tv_sec) * 1000 +
      info.st_mtim.tv_nsec / 1000000;
  return foundation::iso8601(millis);
}

}  // namespace

foundation::Result<CrashReport> analyze_minidump(
    const std::filesystem::path& dump_path) {
  std::ifstream input(dump_path, std::ios::binary);
  if (!input) {
    return foundation::Error{"无法打开转储文件: " + dump_path.string()};
  }
  std::vector<std::uint8_t> bytes;
  bytes.assign(std::istreambuf_iterator<char>(input),
               std::istreambuf_iterator<char>());
  if (bytes.size() < 32 || read_u32(bytes, 0) != kDumpSignature) {
    return foundation::Error{"不是有效的 minidump: 签名错误"};
  }

  CrashReport report;
  report.dump_path = dump_path.string();
  report.dump_time = file_time(dump_path);
  report.generated_at = foundation::iso8601(foundation::unix_millis());
  report.os = "Linux";
  const std::vector<Stream> streams = read_directory(bytes);

  if (const Stream* system = find_stream(streams, kStreamSystemInfo)) {
    const std::uint32_t arch = read_u32(bytes, system->rva);
    report.os += arch == kProcessorArchitectureArm64 ? " arm64" : " x86_64";
  }

  if (const Stream* modules = find_stream(streams, kStreamModuleList)) {
    const std::uint32_t count = read_u32(bytes, modules->rva);
    for (std::uint32_t index = 0; index < count; ++index) {
      const std::size_t at = modules->rva + 4 + index * 108;
      if (at + 108 > bytes.size()) {
        break;
      }
      const std::uint32_t name_rva = read_u32(bytes, at + 20);
      std::string path;
      if (name_rva + 4 <= bytes.size()) {
        const std::uint32_t length = read_u32(bytes, name_rva);
        path = dump_string_to_utf8(bytes.data() + name_rva + 4, length);
      }
      CrashModule module;
      module.base = read_u64(bytes, at);
      module.size = read_u32(bytes, at + 8);
      module.path = path;
      const std::size_t slash = path.rfind('/');
      module.name = slash == std::string::npos ? path : path.substr(slash + 1);
      module.image_found = std::filesystem::exists(path);
      report.modules.push_back(std::move(module));
    }
  }
  if (report.modules.empty()) {
    report.notes.push_back("转储中没有模块列表，地址保持原始值");
  } else {
    report.process = report.modules.front().name;
  }

  std::uint64_t instruction = 0;
  std::uint64_t stack_pointer = 0;
  std::vector<std::uint8_t> stack;
  if (const Stream* exception = find_stream(streams, kStreamException)) {
    report.code = read_u32(bytes, exception->rva + 8);
    report.exception_name = exception_name(report.code);
    report.exception_address = read_u64(bytes, exception->rva + 24);
    if (report.code != kSoftDumpCode) {
      report.access_address = read_u64(bytes, exception->rva + 40);
      const std::uint64_t operation = read_u64(bytes, exception->rva + 48);
      report.access_kind = operation == 0 ? "read" : "write";
    }
    for (const CrashModule& module : report.modules) {
      if (report.exception_address >= module.base &&
          report.exception_address < module.base + module.size) {
        report.exception_module = module.name;
        report.exception_module_offset = report.exception_address - module.base;
        break;
      }
    }
    if (exception->rva + 160 <= bytes.size()) {
      const std::size_t context_rva = read_u32(bytes, exception->rva + 160);
      instruction = read_u64(bytes, context_rva + kCtxRip);
      stack_pointer = read_u64(bytes, context_rva + kCtxRsp);
    }
  }

  if (const Stream* memory = find_stream(streams, kStreamMemory64List)) {
    const std::uint64_t count = read_u64(bytes, memory->rva);
    const std::uint64_t base_rva = read_u64(bytes, memory->rva + 8);
    if (count > 0 && base_rva + 16 <= bytes.size()) {
      stack_pointer = read_u64(bytes, memory->rva + 16);
      const std::uint64_t size = read_u64(bytes, memory->rva + 24);
      if (base_rva + size <= bytes.size()) {
        stack.assign(bytes.begin() + base_rva,
                     bytes.begin() + base_rva + size);
      }
    }
  }

  merge_sidecar(dump_path, report);

  Symbolizer symbolizer;
  CrashThread thread;
  thread.crashed = true;
  thread.instruction_pointer = instruction != 0 ? instruction
                                                : report.exception_address;
  thread.stack_pointer = stack_pointer;

  std::vector<std::uint64_t> addresses;
  if (report.exception_address != 0) {
    addresses.push_back(report.exception_address);
  }
  const std::size_t words = stack.size() / sizeof(std::uint64_t);
  for (std::size_t index = 0; index < words && addresses.size() < 64; ++index) {
    std::uint64_t value = 0;
    std::memcpy(&value, stack.data() + index * sizeof(std::uint64_t), 8);
    bool in_module = false;
    for (const CrashModule& module : report.modules) {
      if (value >= module.base && value < module.base + module.size) {
        in_module = true;
        break;
      }
    }
    if (in_module && value != report.exception_address) {
      addresses.push_back(value);
    }
  }

  for (std::uint64_t address : addresses) {
    CrashFrame frame = make_frame(address, report.modules, symbolizer);
    frame.from_stack_walk = true;
    thread.frames.push_back(std::move(frame));
  }
  std::size_t unresolved = 0;
  for (const CrashFrame& frame : thread.frames) {
    if (frame.in_module && !frame.resolved) {
      ++unresolved;
    }
  }
  if (unresolved != 0) {
    report.notes.push_back(foundation::format(
        "{} 个栈帧只解析到模块+偏移（请带 -g 编译，或设置 APPARCH_ADDR2LINE）",
        unresolved));
  }
  report.threads.push_back(std::move(thread));
  return report;
}

}  // namespace apparch::platform
