// Tool windows for the file manager. Each one is a thin Win32 shell over an
// existing foundation capability: properties (file queries), path tool (path
// helpers) and editor (read_file / write_file / atomic_write). No file logic
// lives here.

#include "ui/win32/tools.hpp"

#include <commctrl.h>

#include <cstdio>
#include <memory>
#include <string>

#include "foundation/system/file.hpp"
#include "foundation/system/path.hpp"
#include "foundation/system/time.hpp"
#include "foundation/text/humanize.hpp"
#include "ui/win32/win32_utf8.hpp"

namespace apparch::ui::win32 {
namespace {

constexpr int kPropertiesText = 100;
constexpr int kPathInput = 100;
constexpr int kPathOutput = 101;
constexpr int kEditorText = 100;
constexpr int kEditorStatus = 101;

void register_class(const wchar_t* name, WNDPROC proc) {
  const HINSTANCE instance = GetModuleHandleW(nullptr);
  WNDCLASSEXW existing{};
  if (GetClassInfoExW(instance, name, &existing) != 0) {
    return;  // one registration per window class, not one for all three
  }
  WNDCLASSEXW window_class{};
  window_class.cbSize = sizeof(window_class);
  window_class.lpfnWndProc = proc;
  window_class.hInstance = instance;
  window_class.lpszClassName = name;
  window_class.hCursor = LoadCursorW(nullptr, IDC_ARROW);
  window_class.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
  RegisterClassExW(&window_class);
}

// ---------------------------------------------------------------------------
// Properties
// ---------------------------------------------------------------------------

struct PropertiesState {
  std::wstring text;
  HWND label = nullptr;
};

LRESULT CALLBACK properties_proc(HWND window, UINT message, WPARAM wparam,
                                 LPARAM lparam) {
  auto* state = reinterpret_cast<PropertiesState*>(
      GetWindowLongPtrW(window, GWLP_USERDATA));
  switch (message) {
    case WM_CREATE: {
      auto* create = reinterpret_cast<CREATESTRUCTW*>(lparam);
      state = static_cast<PropertiesState*>(create->lpCreateParams);
      SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(state));
      state->label = CreateWindowExW(
          0, L"Static", L"", WS_CHILD | WS_VISIBLE | SS_LEFT, 8, 8, 460, 260,
          window, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kPropertiesText)),
          GetModuleHandleW(nullptr), nullptr);
      SendMessageW(state->label, WM_SETTEXT, 0,
                   reinterpret_cast<LPARAM>(state->text.c_str()));
      CreateWindowExW(0, L"Button", L"关闭", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                      400, 280, 70, 25, window, reinterpret_cast<HMENU>(2),
                      GetModuleHandleW(nullptr), nullptr);
      SendMessageW(state->label, WM_SETFONT,
                   reinterpret_cast<WPARAM>(GetStockObject(DEFAULT_GUI_FONT)),
                   TRUE);
      return 0;
    }
    case WM_COMMAND:
      if (LOWORD(wparam) == 2) {
        DestroyWindow(window);
      }
      return 0;
    case WM_DESTROY:
      delete state;
      return 0;
    default:
      break;
  }
  return DefWindowProcW(window, message, wparam, lparam);
}

// ---------------------------------------------------------------------------
// Path tool
// ---------------------------------------------------------------------------

struct PathToolState {
  HWND input = nullptr;
  HWND output = nullptr;
};

std::wstring path_tool_answer(int command, const std::wstring& raw) {
  const std::filesystem::path path = std::filesystem::u8path(narrow(raw));
  std::filesystem::path result;
  std::string text;

  switch (command) {
    case 200:
      result = foundation::expand_home(path);
      text = "expand_home: " + result.u8string();
      break;
    case 201: {
      const foundation::Result<std::filesystem::path> absolute =
          foundation::absolute_lexical(path);
      text = absolute ? "absolute_lexical: " + absolute.value().u8string()
                      : "absolute_lexical: error: " + absolute.error().message;
      break;
    }
    case 202:
      result = path.parent_path();
      text = "parent_path: " + result.u8string();
      break;
    case 203:
      result = path.filename();
      text = "filename: " + result.u8string();
      break;
    case 204:
      result = path.extension();
      text = "extension: " + result.u8string();
      break;
    case 205: {
      const std::optional<std::filesystem::path> home = foundation::home_dir();
      text = home ? "home_dir: " + home.value().u8string()
                  : "home_dir: <unset>";
      break;
    }
    case 206: {
      const foundation::Result<std::filesystem::path> directory =
          foundation::executable_dir();
      text = directory ? "executable_dir: " + directory.value().u8string()
                       : "executable_dir: error: " + directory.error().message;
      break;
    }
    case 207:
      result = foundation::data_dir("apparch");
      text = "data_dir(\"apparch\"): " + result.u8string();
      break;
    case 208: {
      const foundation::Result<bool> exists = foundation::file_exists(path);
      text = "file_exists: " +
             (exists ? (exists.value() ? std::string("true") : std::string("false"))
                     : "error: " + exists.error().message);
      break;
    }
    case 209: {
      const foundation::Result<std::uintmax_t> size = foundation::file_size(path);
      if (!size) {
        text = "file_size: error: " + size.error().message;
      } else {
        text = "file_size: " + std::to_string(size.value()) + " B (" +
               foundation::format_size(size.value()) + ")";
      }
      break;
    }
    case 210:
      text.clear();
      break;
    default:
      text = "unknown tool";
      break;
  }
  return widen(text);
}

LRESULT CALLBACK path_tool_proc(HWND window, UINT message, WPARAM wparam,
                                LPARAM lparam) {
  auto* state = reinterpret_cast<PathToolState*>(
      GetWindowLongPtrW(window, GWLP_USERDATA));
  switch (message) {
    case WM_CREATE: {
      state = new PathToolState();
      SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(state));
      auto* create = reinterpret_cast<CREATESTRUCTW*>(lparam);
      HINSTANCE instance = GetModuleHandleW(nullptr);
      CreateWindowExW(0, L"Static", L"输入路径", WS_CHILD | WS_VISIBLE, 8, 10,
                      70, 20, window, reinterpret_cast<HMENU>(1), instance,
                      nullptr);
      state->input = CreateWindowExW(
          WS_EX_CLIENTEDGE, L"Edit",
          static_cast<const wchar_t*>(create->lpCreateParams),
          WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL, 8, 32, 460, 22, window,
          reinterpret_cast<HMENU>(static_cast<INT_PTR>(kPathInput)), instance,
          nullptr);
      CreateWindowExW(0, L"Static", L"结果", WS_CHILD | WS_VISIBLE, 8, 66, 70,
                      20, window, reinterpret_cast<HMENU>(2), instance, nullptr);
      state->output = CreateWindowExW(
          WS_EX_CLIENTEDGE, L"Edit", L"",
          WS_CHILD | WS_VISIBLE | ES_MULTILINE | ES_READONLY | WS_VSCROLL |
              ES_AUTOVSCROLL,
          8, 88, 460, 110, window,
          reinterpret_cast<HMENU>(static_cast<INT_PTR>(kPathOutput)), instance,
          nullptr);

      struct Button {
        int id;
        const wchar_t* label;
        int x;
        int y;
      };
      const Button buttons[] = {
          {200, L"展开 ~", 8, 210},      {201, L"绝对路径", 88, 210},
          {202, L"父目录", 168, 210},    {203, L"文件名", 248, 210},
          {204, L"扩展名", 328, 210},    {205, L"主目录", 408, 210},
          {206, L"程序目录", 8, 242},    {207, L"数据目录", 88, 242},
          {208, L"存在?", 168, 242},     {209, L"大小", 248, 242},
          {210, L"清空", 328, 242},
      };
      for (const Button& button : buttons) {
        CreateWindowExW(0, L"Button", button.label,
                        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, button.x,
                        button.y, 72, 24, window,
                        reinterpret_cast<HMENU>(static_cast<INT_PTR>(button.id)),
                        instance, nullptr);
      }
      const HFONT font =
          static_cast<HFONT>(GetStockObject(DEFAULT_GUI_FONT));
      SendMessageW(state->input, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
      SendMessageW(state->output, WM_SETFONT, reinterpret_cast<WPARAM>(font),
                   TRUE);
      return 0;
    }
    case WM_COMMAND: {
      const int command = LOWORD(wparam);
      if (command == 4) {
        DestroyWindow(window);
        return 0;
      }
      if (state == nullptr || command < 200 || command > 210) {
        break;
      }
      wchar_t buffer[1024] = {};
      GetWindowTextW(state->input, buffer, 1024);
      const std::wstring answer = path_tool_answer(command, buffer);
      if (command == 210) {
        SetWindowTextW(state->output, L"");
      } else {
        SetWindowTextW(state->output, answer.c_str());
      }
      return 0;
    }
    case WM_DESTROY:
      delete state;
      return 0;
    default:
      break;
  }
  return DefWindowProcW(window, message, wparam, lparam);
}

// ---------------------------------------------------------------------------
// Editor
// ---------------------------------------------------------------------------

struct EditorState {
  std::filesystem::path path;
  HWND text = nullptr;
  HWND status = nullptr;
};

foundation::Result<std::wstring> read_utf8_file(
    const std::filesystem::path& path) {
  const foundation::Result<std::string> content = foundation::read_file(path);
  if (!content) {
    return foundation::Result<std::wstring>(content.error());
  }
  return foundation::Result<std::wstring>(widen(content.value()));
}

void set_editor_status(EditorState* state, const wchar_t* text) {
  if (state != nullptr && state->status != nullptr) {
    SetWindowTextW(state->status, text);
  }
}

LRESULT CALLBACK editor_proc(HWND window, UINT message, WPARAM wparam,
                             LPARAM lparam) {
  auto* state = reinterpret_cast<EditorState*>(
      GetWindowLongPtrW(window, GWLP_USERDATA));
  switch (message) {
    case WM_CREATE: {
      auto* create = reinterpret_cast<CREATESTRUCTW*>(lparam);
      state = static_cast<EditorState*>(create->lpCreateParams);
      SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(state));
      HINSTANCE instance = GetModuleHandleW(nullptr);
      state->text = CreateWindowExW(
          WS_EX_CLIENTEDGE, L"Edit", L"",
          WS_CHILD | WS_VISIBLE | ES_MULTILINE | ES_AUTOVSCROLL |
              ES_AUTOHSCROLL | WS_VSCROLL | WS_HSCROLL,
          8, 8, 540, 330, window,
          reinterpret_cast<HMENU>(static_cast<INT_PTR>(kEditorText)), instance,
          nullptr);
      state->status = CreateWindowExW(
          0, L"Static", L"", WS_CHILD | WS_VISIBLE, 8, 346, 400, 20, window,
          reinterpret_cast<HMENU>(static_cast<INT_PTR>(kEditorStatus)), instance,
          nullptr);
      const HFONT font =
          static_cast<HFONT>(GetStockObject(DEFAULT_GUI_FONT));
      SendMessageW(state->text, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
      const foundation::Result<std::wstring> content =
          read_utf8_file(state->path);
      SetWindowTextW(state->text, content ? content.value().c_str() : L"");
      if (content) {
        set_editor_status(state, L"已读取");
      } else {
        // Named error_text, not message: the WndProc parameter is `message`
        // and MSVC /W4 rejects the shadowing (C4457).
        const std::wstring error_text =
            L"读取失败，按保存会覆盖为新内容: " + widen(content.error().message);
        set_editor_status(state, error_text.c_str());
      }
      return 0;
    }
    case WM_COMMAND: {
      const int command = LOWORD(wparam);
      if (command == 4) {
        DestroyWindow(window);
        return 0;
      }
      if (state == nullptr) {
        break;
      }
      if (command == 200) {
        const foundation::Result<std::wstring> content =
            read_utf8_file(state->path);
        SetWindowTextW(state->text, content ? content.value().c_str() : L"");
        if (content) {
          set_editor_status(state, L"已重新读取");
        } else {
          const std::wstring error_text =
              L"读取失败: " + widen(content.error().message);
          set_editor_status(state, error_text.c_str());
        }
        return 0;
      }
      if (command == 201 || command == 202) {
        const int length = GetWindowTextLengthW(state->text);
        std::wstring buffer(static_cast<std::size_t>(length), L'\0');
        GetWindowTextW(state->text, buffer.data(), length + 1);
        const foundation::Result<void> saved =
            command == 201
                ? foundation::write_file(state->path, narrow(buffer))
                : foundation::atomic_write(state->path, narrow(buffer));
        if (saved) {
          set_editor_status(state,
                            command == 201 ? L"已保存" : L"已原子保存");
        } else {
          const std::wstring error_text =
              L"保存失败: " + widen(saved.error().message);
          set_editor_status(state, error_text.c_str());
        }
        return 0;
      }
      break;
    }
    case WM_DESTROY:
      delete state;
      return 0;
    default:
      break;
  }
  return DefWindowProcW(window, message, wparam, lparam);
}

}  // namespace

void show_properties(HWND owner, const std::filesystem::path& path,
                     bool is_directory) {
  register_class(L"AppArchProperties", &properties_proc);
  std::wstring text = L"路径: " + path.wstring() + L"\n";
  text += L"名称: " + path.filename().wstring() + L"\n";
  text += std::wstring(L"类型: ") + (is_directory ? L"目录" : L"文件") + L"\n";
  const foundation::Result<bool> exists = foundation::file_exists(path);
  text += std::wstring(L"存在: ") +
          (exists ? (exists.value() ? L"是" : L"否") : L"无法检查") + L"\n";
  const foundation::Result<std::uintmax_t> size = foundation::file_size(path);
  text += L"大小: " +
          (size ? widen(std::to_string(size.value()) + " B (" +
                        foundation::format_size(size.value()) + ")")
                : L"<不可读>") +
          L"\n";
  text += L"父目录: " + path.parent_path().wstring() + L"\n";
  text += L"扩展名: " + path.extension().wstring() + L"\n";
  std::error_code ec;
  const auto modified = std::filesystem::last_write_time(path, ec);
  const std::optional<std::string> formatted =
      ec ? std::nullopt : foundation::format_local_time(modified);
  text += formatted ? L"修改时间: " + widen(formatted.value())
                    : std::wstring(L"修改时间: <不可读>");

  auto* state = new PropertiesState{text};
  CreateWindowExW(0, L"AppArchProperties", L"属性",
                  WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_VISIBLE, CW_USEDEFAULT,
                  CW_USEDEFAULT, 500, 350, owner, nullptr,
                  GetModuleHandleW(nullptr), state);
}

void show_path_tool(HWND owner, const std::filesystem::path& current) {
  register_class(L"AppArchPathTool", &path_tool_proc);
  std::wstring initial = current.wstring();
  CreateWindowExW(0, L"AppArchPathTool", L"路径工具",
                  WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_VISIBLE, CW_USEDEFAULT,
                  CW_USEDEFAULT, 500, 320, owner, nullptr,
                  GetModuleHandleW(nullptr), initial.data());
}

void show_editor(HWND owner, const std::filesystem::path& path) {
  register_class(L"AppArchEditor", &editor_proc);
  auto* state = new EditorState();
  state->path = path;
  CreateWindowExW(0, L"AppArchEditor", L"文本查看/编辑",
                  WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_VISIBLE, CW_USEDEFAULT,
                  CW_USEDEFAULT, 570, 420, owner, nullptr,
                  GetModuleHandleW(nullptr), state);
}

}  // namespace apparch::ui::win32
