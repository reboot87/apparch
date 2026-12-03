#include "crash_analyzer.hpp"

#include "foundation/file.hpp"
#include "foundation/format.hpp"
#include "foundation/json.hpp"

#include <algorithm>
#include <cstdio>
#include <fstream>
#include <string>
#include <string_view>

// Report rendering: plain text for logs and terminals, HTML for humans.
// Both are pure functions over CrashReport, so a new backend only has to fill
// the model.

namespace apparch::platform {
namespace {

std::string hex(std::uint64_t value) {
  return foundation::format("0x{:x}", value);
}

std::string hex_padded(std::uint64_t value) {
  return foundation::format("0x{:016x}", value);
}

// The builtin formatter supports width only for hex, so pad by hand.
std::string pad_right(std::string text, std::size_t width) {
  while (text.size() < width) {
    text.push_back(' ');
  }
  return text;
}

std::string pad_left(std::string text, std::size_t width) {
  while (text.size() < width) {
    text.insert(text.begin(), ' ');
  }
  return text;
}

std::string escape_html(std::string_view input) {
  std::string out;
  out.reserve(input.size() + 16);
  for (const char ch : input) {
    switch (ch) {
      case '&': out += "&amp;"; break;
      case '<': out += "&lt;"; break;
      case '>': out += "&gt;"; break;
      case '"': out += "&quot;"; break;
      case '\'': out += "&#39;"; break;
      default: out.push_back(ch); break;
    }
  }
  return out;
}

std::string location_text(const CrashFrame& frame) {
  if (frame.file.empty()) {
    return {};
  }
  return frame.line > 0 ? frame.file + ":" + std::to_string(frame.line)
                        : frame.file;
}

std::string module_text(const CrashFrame& frame) {
  if (!frame.in_module) {
    return "未知模块";
  }
  return frame.module + "+" + hex(frame.module_offset);
}

// Keep the Windows exception identifier (tests and tools key on it) and add
// a Chinese explanation for the reader.
std::string exception_label(const CrashReport& report) {
  const char* meaning = nullptr;
  switch (report.code) {
    case 0xC0000005U: meaning = "内存访问违例"; break;
    case 0xC0000007U: meaning = "断点异常"; break;
    case 0xC0000008U: meaning = "无效句柄"; break;
    case 0xC00000FDU: meaning = "栈溢出"; break;
    case 0xC0000094U: meaning = "除零错误"; break;
    case 0xC0000374U: meaning = "堆损坏"; break;
    case 0xE0000001U: meaning = "按需转储（程序未崩溃）"; break;
    default: break;
  }
  if (meaning == nullptr || report.exception_name.empty()) {
    return report.exception_name;
  }
  return report.exception_name + "（" + meaning + "）";
}

std::string access_label(const CrashReport& report) {
  if (report.access_kind == "read") return "读取";
  if (report.access_kind == "write") return "写入";
  if (report.access_kind == "execute") return "执行";
  return report.access_kind;
}

std::string reason_label(std::string_view reason) {
  if (reason == "unhandled-exception") return "未处理异常";
  if (reason == "watchdog") return "看门狗按需转储";
  if (reason == "terminate") return "std::terminate 终止";
  if (reason == "abort") return "abort 中止";
  if (reason == "purecall") return "纯虚函数调用";
  if (reason == "invalid-parameter") return "非法参数";
  return std::string(reason);
}

std::string function_text(const CrashFrame& frame) {
  return frame.function.empty() ? std::string("??") : frame.function;
}

const CrashThread* crashed_thread(const CrashReport& report) {
  if (report.crashed_thread < report.threads.size()) {
    return &report.threads[report.crashed_thread];
  }
  return report.threads.empty() ? nullptr : &report.threads.front();
}

std::string summary_line(const CrashReport& report) {
  const CrashThread* thread = crashed_thread(report);
  if (thread == nullptr || thread->frames.empty()) {
    return "未能恢复任何栈帧";
  }
  const CrashFrame& frame = thread->frames.front();
  std::string text = module_text(frame);
  if (!frame.function.empty()) {
    text += "  " + frame.function;
  }
  const std::string location = location_text(frame);
  if (!location.empty()) {
    text += "  (" + location + ")";
  }
  return text;
}

}  // namespace

std::string render_text_report(const CrashReport& report) {
  std::string out;
  const auto line = [&out](const std::string& label, const std::string& value) {
    if (value.empty()) {
      return;
    }
    out += pad_right(label, 14) + value + "\n";
  };

  out += "apparch 崩溃报告\n";
  out += "==================\n";
  line("转储文件", report.dump_path);
  line("时间", report.dump_time);
  line("系统", report.os);
  line("进程", report.process);
  if (!report.app_name.empty()) {
    line("应用", report.app_version.empty()
                     ? report.app_name
                     : report.app_name + " " + report.app_version);
  }
  line("进程角色", report.process_role);
  line("构建 ID", report.build_id);
  line("原因", reason_label(report.reason));
  line("异常", exception_label(report) + " (" + hex(report.code) + ")");
  line("故障地址", hex_padded(report.exception_address));
  if (!report.access_kind.empty()) {
    line("访问", access_label(report) + " " + hex(report.access_address));
  }
  if (!report.exception_module.empty()) {
    line("崩溃模块", report.exception_module + "+" +
                         hex(report.exception_module_offset));
  }
  line("崩溃点", summary_line(report));

  for (std::size_t index = 0; index < report.threads.size(); ++index) {
    const CrashThread& thread = report.threads[index];
    out += "\n";
    out += foundation::format("线程 {}（ID {}）{}\n", index, thread.thread_id,
                              thread.crashed ? "  ← 崩溃线程" : "");
    if (thread.frames.empty()) {
      out += "  （无栈帧）\n";
      continue;
    }
    for (std::size_t frame_index = 0; frame_index < thread.frames.size();
         ++frame_index) {
      const CrashFrame& frame = thread.frames[frame_index];
      const std::string location = location_text(frame);
      out += "  #" + pad_left(std::to_string(frame_index), 2) + " " +
             hex_padded(frame.address) + "  " + module_text(frame) + "\n";
      if (!frame.function.empty() || !location.empty()) {
        out += "        ";
        if (!frame.function.empty()) {
          out += frame.function;
        }
        if (!location.empty()) {
          out += frame.function.empty() ? location : "  " + location;
        }
        out += "\n";
      }
    }
  }

  if (!report.annotations.empty()) {
    out += "\n应用状态\n";
    for (const auto& item : report.annotations) {
      out += foundation::format("  {} = {}\n", item.first, item.second);
    }
  }

  if (!report.notes.empty()) {
    out += "\n诊断说明\n";
    for (const std::string& note : report.notes) {
      out += "  - " + note + "\n";
    }
  }
  return out;
}

std::string render_html_report(const CrashReport& report) {
  std::string out;
  out.reserve(16384);

  const std::string title = escape_html(
      report.process.empty() ? std::string("崩溃报告") : report.process);

  out += R"(<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>)";
  out += title;
  out += R"( - 崩溃报告</title>
<style>
:root {
  --bg: #f6f7f9;
  --panel: #ffffff;
  --panel-2: #f0f2f5;
  --border: #dfe3e8;
  --text: #16181d;
  --muted: #6b7280;
  --accent: #2563eb;
  --crash: #dc2626;
  --crash-soft: #fee2e2;
  --ok: #059669;
  --mono: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0d1117;
    --panel: #161b22;
    --panel-2: #1c2128;
    --border: #2d333b;
    --text: #e6edf3;
    --muted: #8b949e;
    --accent: #58a6ff;
    --crash: #f85149;
    --crash-soft: #3d1418;
    --ok: #3fb950;
  }
}
* { box-sizing: border-box; }
body {
  margin: 0; padding: 32px 20px 64px;
  background: var(--bg); color: var(--text);
  font: 15px/1.6 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, "PingFang SC", "Microsoft YaHei", sans-serif;
}
.wrap { max-width: 1080px; margin: 0 auto; }
header { display: flex; align-items: flex-start; gap: 16px; flex-wrap: wrap; margin-bottom: 24px; }
h1 { font-size: 22px; margin: 0 0 4px; font-weight: 650; letter-spacing: -.01em; }
.sub { color: var(--muted); font-size: 13px; }
.badge {
  display: inline-flex; align-items: center; gap: 8px;
  padding: 6px 12px; border-radius: 999px; font-size: 13px; font-weight: 600;
  background: var(--crash-soft); color: var(--crash);
  border: 1px solid color-mix(in srgb, var(--crash) 35%, transparent);
  font-family: var(--mono);
}
.card {
  background: var(--panel); border: 1px solid var(--border); border-radius: 12px;
  padding: 20px; margin-bottom: 18px;
}
.card h2 {
  font-size: 12px; text-transform: uppercase; letter-spacing: .08em;
  color: var(--muted); margin: 0 0 14px; font-weight: 600;
}
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 14px 24px; }
.field .k { font-size: 11px; text-transform: uppercase; letter-spacing: .07em; color: var(--muted); }
.field .v { font-family: var(--mono); font-size: 13.5px; word-break: break-all; margin-top: 2px; }
.hit { background: var(--crash-soft); border-radius: 4px; padding: 1px 6px; color: var(--crash); font-weight: 600; }
.where { font-family: var(--mono); font-size: 15px; line-height: 1.9; }
.where .file { color: var(--accent); font-weight: 600; }
.where .fn { color: var(--text); }
.where .mod { color: var(--muted); font-size: 13px; }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th {
  text-align: left; font-size: 11px; text-transform: uppercase; letter-spacing: .07em;
  color: var(--muted); font-weight: 600; padding: 0 12px 8px; border-bottom: 1px solid var(--border);
}
td { padding: 9px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }
tr:last-child td { border-bottom: none; }
tr.top td { background: var(--crash-soft); }
tr.top td:first-child { border-radius: 6px 0 0 6px; }
tr.top td:last-child { border-radius: 0 6px 6px 0; }
td.idx { color: var(--muted); font-family: var(--mono); width: 54px; white-space: nowrap; }
td.addr, td.mod { font-family: var(--mono); white-space: nowrap; }
td.fn { font-family: var(--mono); word-break: break-word; }
td.loc { font-family: var(--mono); color: var(--accent); word-break: break-all; }
.muted { color: var(--muted); }
details summary { cursor: pointer; color: var(--muted); font-size: 13px; }
details[open] summary { margin-bottom: 12px; }
ul.notes { margin: 0; padding-left: 18px; color: var(--muted); font-size: 13px; }
ul.notes li { margin-bottom: 4px; }
footer { color: var(--muted); font-size: 12px; text-align: center; margin-top: 32px; }
</style>
</head>
<body>
<div class="wrap">
)";

  // Header.
  out += "<header><div style=\"flex:1 1 auto\">\n<h1>崩溃报告";
  if (!report.process.empty()) {
    out += " &middot; " + escape_html(report.process);
  }
  out += "</h1>\n<div class=\"sub\">";
  out += escape_html(report.dump_time.empty() ? report.generated_at
                                              : report.dump_time);
  if (!report.os.empty()) {
    out += " &middot; " + escape_html(report.os);
  }
  out += "</div>\n</div>\n<div class=\"badge\">";
  out += escape_html(exception_label(report));
  out += " &middot; " + escape_html(hex(report.code));
  out += "</div>\n</header>\n";

  // 崩溃位置：直接回答“死在哪里”。
  out += "<section class=\"card\">\n<h2>崩溃位置</h2>\n<div class=\"where\">";
  {
    const CrashThread* thread = crashed_thread(report);
    if (thread != nullptr && !thread->frames.empty()) {
      const CrashFrame& frame = thread->frames.front();
      const std::string location = location_text(frame);
      if (!location.empty()) {
        out += "<span class=\"file\">" + escape_html(location) + "</span><br>";
      }
      if (!frame.function.empty()) {
        out += "<span class=\"fn\">" + escape_html(frame.function) + "</span><br>";
      }
      out += "<span class=\"mod\">" + escape_html(module_text(frame)) +
             " &nbsp;" + escape_html(hex_padded(frame.address)) + "</span>";
    } else {
      out += "<span class=\"muted\">未能恢复任何栈帧</span>";
    }
  }
  out += "</div>\n</section>\n";

  // 摘要字段。
  out += "<section class=\"card\">\n<h2>摘要</h2>\n<div class=\"grid\">\n";
  const auto field = [&out](const char* key, const std::string& value,
                            bool highlight = false) {
    if (value.empty()) {
      return;
    }
    out += "<div class=\"field\"><div class=\"k\">";
    out += key;
    out += "</div><div class=\"v\">";
    out += highlight ? "<span class=\"hit\">" + escape_html(value) + "</span>"
                     : escape_html(value);
    out += "</div></div>\n";
  };

  field("异常", exception_label(report) + " (" + hex(report.code) + ")",
        true);
  field("故障地址", hex_padded(report.exception_address), true);
  if (!report.access_kind.empty()) {
    field("访问", access_label(report) + " " + hex(report.access_address), true);
  }
  field("崩溃模块", report.exception_module.empty()
                      ? std::string()
                      : report.exception_module + "+" +
                            hex(report.exception_module_offset));
  field("进程", report.process);
  field("应用", report.app_version.empty() ? report.app_name
                                          : report.app_name + " " +
                                                report.app_version);
  field("进程角色", report.process_role);
  field("构建 ID", report.build_id);
  field("原因", reason_label(report.reason));
  field("转储文件", report.dump_path);
  field("生成时间", report.generated_at);
  out += "</div>\n</section>\n";

  // 调用栈。
  out += "<section class=\"card\">\n<h2>调用栈</h2>\n";
  for (std::size_t index = 0; index < report.threads.size(); ++index) {
    const CrashThread& thread = report.threads[index];
    const bool primary = index == report.crashed_thread;
    if (!primary) {
      out += "<details><summary>线程 " + std::to_string(index) + "（ID " +
             std::to_string(thread.thread_id) + "，" +
             std::to_string(thread.frames.size()) + " 帧）</summary>\n";
    } else {
      out += "<div style=\"margin-bottom:6px\" class=\"sub\">线程 " +
             std::to_string(index) + "（ID " + std::to_string(thread.thread_id) +
             "） &middot; 崩溃线程</div>\n";
    }

    out += "<table>\n<thead><tr><th></th><th>地址</th><th>模块 + 偏移</th>"
           "<th>函数</th><th>源码</th></tr></thead>\n<tbody>\n";
    for (std::size_t frame_index = 0; frame_index < thread.frames.size();
         ++frame_index) {
      const CrashFrame& frame = thread.frames[frame_index];
      out += (frame_index == 0 && primary) ? "<tr class=\"top\">" : "<tr>";
      out += "<td class=\"idx\">#" + pad_left(std::to_string(frame_index), 2) +
             "</td>";
      out += "<td class=\"addr\">" + escape_html(hex_padded(frame.address)) +
             "</td>";
      out += "<td class=\"mod\">" + escape_html(module_text(frame)) + "</td>";
      out += "<td class=\"fn\">" + escape_html(function_text(frame)) + "</td>";
      const std::string location = location_text(frame);
      out += "<td class=\"loc\">" +
             (location.empty() ? std::string("<span class=\"muted\">-</span>")
                               : escape_html(location)) +
             "</td>";
      out += "</tr>\n";
    }
    if (thread.frames.empty()) {
      out += "<tr><td colspan=\"5\" class=\"muted\">无栈帧</td></tr>\n";
    }
    out += "</tbody>\n</table>\n";
    if (!primary) {
      out += "</details>\n";
    }
  }
  out += "</section>\n";

  // Annotations.
  if (!report.annotations.empty()) {
    out += "<section class=\"card\">\n<h2>应用状态</h2>\n<div class=\"grid\">\n";
    for (const auto& item : report.annotations) {
      field(item.first.c_str(), item.second);
    }
    out += "</div>\n</section>\n";
  }

  // Modules.
  if (!report.modules.empty()) {
    out += "<section class=\"card\">\n<h2>模块（" +
           std::to_string(report.modules.size()) + "）</h2>\n<details><summary>展开</summary>\n";
    out += "<table>\n<thead><tr><th>模块</th><th>基址</th><th>大小</th>"
           "<th>符号</th></tr></thead>\n<tbody>\n";
    for (const CrashModule& module : report.modules) {
      out += "<tr><td class=\"fn\">" + escape_html(module.name) + "</td>";
      out += "<td class=\"addr\">" + escape_html(hex_padded(module.base)) + "</td>";
      out += "<td class=\"addr\">" + escape_html(hex(module.size)) + "</td>";
      out += "<td>";
      out += module.image_found ? "<span style=\"color:var(--ok)\">已找到映像</span>"
                                : "<span class=\"muted\">映像缺失</span>";
      out += "</td></tr>\n";
    }
    out += "</tbody>\n</table>\n</details>\n</section>\n";
  }

  // 诊断说明。
  if (!report.notes.empty()) {
    out += "<section class=\"card\">\n<h2>诊断说明</h2>\n<ul class=\"notes\">\n";
    for (const std::string& note : report.notes) {
      out += "<li>" + escape_html(note) + "</li>\n";
    }
    out += "</ul>\n</section>\n";
  }

  out += "<footer>由 apparch 崩溃分析器生成 &middot; ";
  out += escape_html(report.generated_at);
  out += "</footer>\n</div>\n</body>\n</html>\n";
  return out;
}

std::string render_json_report(const CrashReport& report) {
  foundation::JsonValue root = foundation::JsonValue::object();
  root.set("dump", foundation::JsonValue(report.dump_path));
  root.set("format", foundation::JsonValue(report.dump_format));
  root.set("dump_time", foundation::JsonValue(report.dump_time));
  root.set("generated_at", foundation::JsonValue(report.generated_at));
  root.set("os", foundation::JsonValue(report.os));
  root.set("process", foundation::JsonValue(report.process));
  root.set("app_name", foundation::JsonValue(report.app_name));
  root.set("app_version", foundation::JsonValue(report.app_version));
  root.set("process_role", foundation::JsonValue(report.process_role));
  root.set("build_id", foundation::JsonValue(report.build_id));
  root.set("reason", foundation::JsonValue(report.reason));

  foundation::JsonValue exception = foundation::JsonValue::object();
  exception.set("name", foundation::JsonValue(report.exception_name));
  exception.set("code", foundation::JsonValue(hex(report.code)));
  exception.set("address", foundation::JsonValue(hex(report.exception_address)));
  exception.set("module", foundation::JsonValue(report.exception_module));
  exception.set("module_offset",
                foundation::JsonValue(hex(report.exception_module_offset)));
  exception.set("access_kind", foundation::JsonValue(report.access_kind));
  exception.set("access_address",
                foundation::JsonValue(hex(report.access_address)));
  root.set("exception", std::move(exception));

  root.set("crashed_thread",
           foundation::JsonValue(static_cast<std::int64_t>(report.crashed_thread)));

  foundation::JsonValue threads = foundation::JsonValue::array();
  for (const CrashThread& thread : report.threads) {
    foundation::JsonValue item = foundation::JsonValue::object();
    item.set("id", foundation::JsonValue(static_cast<std::int64_t>(thread.thread_id)));
    item.set("crashed", foundation::JsonValue(thread.crashed));
    item.set("instruction_pointer",
             foundation::JsonValue(hex(thread.instruction_pointer)));
    item.set("stack_pointer",
             foundation::JsonValue(hex(thread.stack_pointer)));

    foundation::JsonValue frames = foundation::JsonValue::array();
    for (const CrashFrame& frame : thread.frames) {
      foundation::JsonValue entry = foundation::JsonValue::object();
      entry.set("address", foundation::JsonValue(hex(frame.address)));
      entry.set("module", foundation::JsonValue(frame.module));
      entry.set("module_offset",
                foundation::JsonValue(hex(frame.module_offset)));
      entry.set("function", foundation::JsonValue(frame.function));
      entry.set("file", foundation::JsonValue(frame.file));
      entry.set("line", foundation::JsonValue(static_cast<std::int64_t>(frame.line)));
      entry.set("resolved", foundation::JsonValue(frame.resolved));
      entry.set("in_module", foundation::JsonValue(frame.in_module));
      frames.push_back(std::move(entry));
    }
    item.set("frames", std::move(frames));
    threads.push_back(std::move(item));
  }
  root.set("threads", std::move(threads));

  foundation::JsonValue modules = foundation::JsonValue::array();
  for (const CrashModule& module : report.modules) {
    foundation::JsonValue item = foundation::JsonValue::object();
    item.set("name", foundation::JsonValue(module.name));
    item.set("path", foundation::JsonValue(module.path));
    item.set("base", foundation::JsonValue(hex(module.base)));
    item.set("size", foundation::JsonValue(hex(module.size)));
    item.set("image_found", foundation::JsonValue(module.image_found));
    modules.push_back(std::move(item));
  }
  root.set("modules", std::move(modules));

  foundation::JsonValue annotations = foundation::JsonValue::object();
  for (const auto& item : report.annotations) {
    annotations.set(item.first, foundation::JsonValue(item.second));
  }
  root.set("annotations", std::move(annotations));

  foundation::JsonValue notes = foundation::JsonValue::array();
  for (const std::string& note : report.notes) {
    notes.push_back(foundation::JsonValue(note));
  }
  root.set("notes", std::move(notes));

  return root.dump(2);
}

bool write_html_report(const CrashReport& report,
                       const std::filesystem::path& output) {
  return foundation::atomic_write(output, render_html_report(report));
}

foundation::Result<std::filesystem::path> analyze_to_html(
    const std::filesystem::path& dump_path,
    const std::filesystem::path& output) {
  auto report = analyze_minidump(dump_path);
  if (!report.ok()) {
    return report.error();
  }

  std::filesystem::path target = output;
  if (target.empty()) {
    target = dump_path;
    target.replace_extension(".html");
  }
  if (!write_html_report(report.value(), target)) {
    return foundation::Error{"cannot write report: " + target.string()};
  }
  return target;
}

}  // namespace apparch::platform
