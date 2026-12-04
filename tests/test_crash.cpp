#include "foundation/core/scope.hpp"
#include "foundation/diagnostics/test.hpp"
#include "platform/crash_analyzer.hpp"
#include "platform/crash_handler.hpp"

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>

#if defined(_WIN32)
#include <process.h>
#include <windows.h>
#else
#include <sys/wait.h>
#include <unistd.h>
#endif

using namespace apparch;

#if defined(_WIN32) || defined(__linux__)

namespace {

std::filesystem::path make_workspace(const char* name) {
  const auto dir = std::filesystem::temp_directory_path() / name;
  std::error_code error;
  std::filesystem::remove_all(dir, error);
  std::filesystem::create_directories(dir, error);
  return dir;
}

std::string read_text(const std::filesystem::path& path) {
  std::ifstream stream(path, std::ios::binary);
  if (!stream) {
    return {};
  }
  return std::string(std::istreambuf_iterator<char>(stream),
                     std::istreambuf_iterator<char>());
}

bool stack_names_crash_function(const platform::CrashThread& thread) {
  for (const platform::CrashFrame& frame : thread.frames) {
    if (frame.function.find("crash_") != std::string::npos) {
      return true;
    }
  }
  return false;
}

std::filesystem::path executable_dir() {
#if defined(_WIN32)
  wchar_t buffer[MAX_PATH] = {};
  const DWORD length = GetModuleFileNameW(nullptr, buffer, MAX_PATH);
  return std::filesystem::path(std::wstring(buffer, length)).parent_path();
#else
  char buffer[4096] = {};
  const ssize_t length = readlink("/proc/self/exe", buffer, sizeof(buffer) - 1);
  if (length <= 0) {
    return {};
  }
  return std::filesystem::path(
             std::string(buffer, static_cast<std::size_t>(length)))
      .parent_path();
#endif
}

// Runs the fixture as a child process and waits for it. Returns the exit code.
int run_fixture(const std::filesystem::path& dump_dir, bool on_demand) {
#if defined(_WIN32)
  const std::filesystem::path exe =
      executable_dir() / "apparch_crash_fixture.exe";
  const std::wstring program = exe.wstring();
  const std::wstring directory = dump_dir.wstring();
  const std::wstring extra = on_demand ? L"--soft" : L"";

  const intptr_t result =
      on_demand ? _wspawnl(_P_WAIT, program.c_str(), program.c_str(),
                           directory.c_str(), extra.c_str(), nullptr)
                : _wspawnl(_P_WAIT, program.c_str(), program.c_str(),
                           directory.c_str(), nullptr);
  return static_cast<int>(result);
#else
  const std::string exe =
      (executable_dir() / "apparch_crash_fixture").string();
  const std::string directory = dump_dir.string();
  const std::string extra = on_demand ? "--soft" : "";
  const pid_t pid = fork();
  if (pid == 0) {
    char* argv[4] = {
        const_cast<char*>(exe.c_str()), const_cast<char*>(directory.c_str()),
        on_demand ? const_cast<char*>(extra.c_str()) : nullptr, nullptr};
    execv(exe.c_str(), argv);
    _exit(127);
  }
  int status = 0;
  waitpid(pid, &status, 0);
  if (WIFEXITED(status)) {
    return WEXITSTATUS(status);
  }
  if (WIFSIGNALED(status)) {
    return 128 + WTERMSIG(status);
  }
  return -1;
#endif
}

APPARCH_TEST_CASE("crash dump is captured and analyzed") {
  const auto dir = make_workspace("apparch-crash-hard");
  auto cleanup = foundation::make_scope_guard(
      [&dir]() { std::filesystem::remove_all(dir); });

  APPARCH_CHECK(run_fixture(dir, false) != 0);

  const auto dumps = platform::list_crash_dumps(dir);
  APPARCH_CHECK_EQ(dumps.size(), 1U);
  if (dumps.empty()) {
    return;
  }
  APPARCH_CHECK(dumps.front().extension() == ".dmp");
  APPARCH_CHECK(std::filesystem::exists(dumps.front().string() + ".json"));

  auto report = platform::analyze_minidump(dumps.front());
  APPARCH_CHECK(report.ok());
  if (!report.ok()) {
    std::fprintf(stderr, "  analysis error: %s\n",
                 report.error().message.c_str());
    return;
  }

  const platform::CrashReport& value = report.value();
  APPARCH_CHECK_EQ(value.code, 0xC0000005U);
  APPARCH_CHECK_EQ(value.exception_name, std::string("EXCEPTION_ACCESS_VIOLATION"));
  APPARCH_CHECK(value.exception_address != 0);
  APPARCH_CHECK_EQ(value.access_kind, std::string("write"));
  APPARCH_CHECK_EQ(value.access_address, 0U);
  APPARCH_CHECK_EQ(value.app_name, std::string("crash_fixture"));
  APPARCH_CHECK_EQ(value.app_version, std::string("1.2.3"));
  APPARCH_CHECK_EQ(value.process_role, std::string("crash-fixture"));
  APPARCH_CHECK(!value.build_id.empty());
  APPARCH_CHECK(!value.modules.empty());
  APPARCH_CHECK(!value.threads.empty());

  const platform::CrashThread& crashed = value.threads[value.crashed_thread];
  APPARCH_CHECK(crashed.crashed);
  APPARCH_CHECK(!crashed.frames.empty());
  if (!crashed.frames.empty()) {
    // The faulting instruction must live in the fixture itself.
    APPARCH_CHECK(crashed.frames.front().in_module);
    APPARCH_CHECK(crashed.frames.front().module.find("apparch_crash_fixture") !=
                  std::string::npos);
    APPARCH_CHECK(value.exception_module.find("apparch_crash_fixture") !=
                  std::string::npos);
  }
  APPARCH_CHECK(stack_names_crash_function(crashed));

  // Annotations travel through the sidecar into the report.
  bool annotation_seen = false;
  for (const auto& item : value.annotations) {
    if (item.first == "scenario" && item.second == "null-write") {
      annotation_seen = true;
    }
  }
  APPARCH_CHECK(annotation_seen);

  const std::string html_path = (dir / "report.html").string();
  APPARCH_CHECK(platform::write_html_report(value, html_path));
  const std::string html = read_text(html_path);
  APPARCH_CHECK(html.size() > 1024U);
  APPARCH_CHECK(html.find("EXCEPTION_ACCESS_VIOLATION") != std::string::npos);
  APPARCH_CHECK(html.find("apparch_crash_fixture") != std::string::npos);
  APPARCH_CHECK(html.find("进程角色") != std::string::npos);
  APPARCH_CHECK(html.find("构建 ID") != std::string::npos);
  APPARCH_CHECK(html.find("</html>") != std::string::npos);

  const std::string json = platform::render_json_report(value);
  APPARCH_CHECK(json.find("\"exception\"") != std::string::npos);
  APPARCH_CHECK(json.find("\"build_id\"") != std::string::npos);
  APPARCH_CHECK(json.find("0xc0000005") != std::string::npos);
}

APPARCH_TEST_CASE("on demand dump keeps a stack and no exception code") {
  const auto dir = make_workspace("apparch-crash-soft");
  auto cleanup = foundation::make_scope_guard(
      [&dir]() { std::filesystem::remove_all(dir); });

  APPARCH_CHECK_EQ(run_fixture(dir, true), 0);

  const auto dumps = platform::list_crash_dumps(dir);
  APPARCH_CHECK_EQ(dumps.size(), 1U);
  if (dumps.empty()) {
    return;
  }

  auto report = platform::analyze_minidump(dumps.front());
  APPARCH_CHECK(report.ok());
  if (!report.ok()) {
    return;
  }
  const platform::CrashReport& value = report.value();
  APPARCH_CHECK_EQ(value.code, 0xE0000001U);
  APPARCH_CHECK_EQ(value.reason, std::string("watchdog"));
  APPARCH_CHECK(value.exception_address != 0);
  APPARCH_CHECK(!value.threads.empty());
  APPARCH_CHECK(!value.threads[value.crashed_thread].frames.empty());

  const std::string text = platform::render_text_report(value);
  APPARCH_CHECK(text.find("SOFT DUMP") != std::string::npos);
}

APPARCH_TEST_CASE("analyzer rejects files that are not dumps") {
  const auto dir = make_workspace("apparch-crash-bad");
  auto cleanup = foundation::make_scope_guard(
      [&dir]() { std::filesystem::remove_all(dir); });

  const auto path = dir / "not-a-dump.dmp";
  {
    std::ofstream stream(path, std::ios::binary);
    stream << "this is not a minidump";
  }
  auto report = platform::analyze_minidump(path);
  APPARCH_CHECK(!report.ok());

  auto missing = platform::analyze_minidump(dir / "missing.dmp");
  APPARCH_CHECK(!missing.ok());
}

}  // namespace

#else

APPARCH_TEST_CASE("crash capture is unavailable on this platform") {
  APPARCH_CHECK(std::string(platform::crash_backend_name()) == "none");
}

#endif

int main() { return foundation::test::run_all(); }
