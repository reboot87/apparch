#pragma once

#include "foundation/core/result.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <utility>
#include <vector>

namespace apparch::platform {

// One loaded module recorded in the dump.
struct CrashModule {
  std::string name;   // file name, e.g. apparch_cli.exe
  std::string path;   // full path at crash time
  std::uint64_t base = 0;
  std::uint64_t size = 0;
  std::uint32_t timestamp = 0;
  bool image_found = false;  // the local file still exists at that path
};

// One stack frame. Symbol fields stay empty when nothing could resolve them;
// module + offset is always available for addresses inside a module.
struct CrashFrame {
  std::uint64_t address = 0;
  std::uint64_t module_offset = 0;
  std::string module;
  std::string function;
  std::string file;
  int line = 0;
  bool in_module = false;
  bool resolved = false;      // function or file/line known
  bool from_stack_walk = false;
};

struct CrashThread {
  std::uint32_t thread_id = 0;
  std::uint64_t stack_pointer = 0;
  std::uint64_t instruction_pointer = 0;
  bool crashed = false;
  std::vector<CrashFrame> frames;
};

struct CrashReport {
  std::string dump_path;
  std::string dump_format = "minidump";
  std::string dump_time;
  std::string generated_at;

  std::string os;
  std::string process;
  std::string app_name;
  std::string app_version;
  std::string process_role;
  std::string build_id;
  std::string reason;

  // Named `code` on purpose: <excpt.h>, pulled in by <windows.h>, defines
  // `exception_code` as a macro, so that name would break every consumer.
  std::uint32_t code = 0;
  std::string exception_name;
  std::uint64_t exception_address = 0;
  std::string exception_module;
  std::uint64_t exception_module_offset = 0;
  std::uint64_t access_address = 0;
  std::string access_kind;  // "read" / "write" / "execute"

  std::size_t crashed_thread = 0;
  std::vector<CrashThread> threads;
  std::vector<CrashModule> modules;
  std::vector<std::pair<std::string, std::string>> annotations;

  // Diagnostics: which symbolizer ran, what failed, why a frame is unresolved.
  std::vector<std::string> notes;
};

// Reads a Windows minidump (.dmp) and resolves what it can.
// Never throws; failures come back as Error.
foundation::Result<CrashReport> analyze_minidump(
    const std::filesystem::path& dump_path);

// Plain text for a terminal / log file.
std::string render_text_report(const CrashReport& report);

// Machine readable report for CI and tooling.
std::string render_json_report(const CrashReport& report);

// Self-contained HTML (no external CSS/JS), adapts to light and dark themes.
std::string render_html_report(const CrashReport& report);
foundation::Result<void> write_html_report(
    const CrashReport& report, const std::filesystem::path& output);

// Convenience: analyze a dump and write report.html next to it.
foundation::Result<std::filesystem::path> analyze_to_html(
    const std::filesystem::path& dump_path,
    const std::filesystem::path& output = {});

}  // namespace apparch::platform
