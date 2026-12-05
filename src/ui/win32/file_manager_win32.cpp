// Win32 implementation of the file manager view.
//
// The window owns no browsing state: it renders application::FileBrowser and
// forwards navigation and write operations back to it, so the same logic runs
// in --list mode and in the unit tests.

#include "ui/app.hpp"

#include <windows.h>

#include <commctrl.h>
#include <shellapi.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "ui/win32/tools.hpp"
#include "ui/win32/win32_utf8.hpp"

namespace apparch::ui {
namespace {

using win32::narrow;
using win32::widen;

constexpr int kMenuCreateFolder = 1001;
constexpr int kMenuRename = 1002;
constexpr int kMenuDelete = 1003;
constexpr int kMenuCopy = 1004;
constexpr int kMenuPaste = 1005;
constexpr int kMenuRefresh = 1006;
constexpr int kMenuUp = 1007;
constexpr int kMenuExit = 1008;
constexpr int kMenuOpen = 1009;
constexpr int kMenuProperties = 1010;
constexpr int kMenuEdit = 1011;
constexpr int kMenuPathTool = 1012;
constexpr int kMenuCut = 1013;
constexpr int kMenuRemoveEmpty = 1014;
constexpr int kMenuSortName = 1015;
constexpr int kMenuSortSize = 1016;
constexpr int kMenuSortModified = 1017;
constexpr int kMenuCreateFile = 1018;
constexpr int kListId = 2001;
constexpr int kStatusId = 2002;
constexpr int kNameEditId = 3001;
constexpr int kPathEditId = 3002;
constexpr int kSearchEditId = 3003;
constexpr int kButtonGo = 4001;
constexpr int kButtonUp = 4002;
constexpr int kButtonRefresh = 4003;

constexpr wchar_t kWindowClass[] = L"AppArchFileManager";

struct ViewState {
  application::FileBrowser* browser = nullptr;
  std::wstring title;
  HWND window = nullptr;
  HWND list = nullptr;
  HWND status = nullptr;
  HWND path_edit = nullptr;
  HWND search_edit = nullptr;
  HWND go_button = nullptr;
  HWND up_button = nullptr;
  HWND refresh_button = nullptr;
  HMENU context_menu = nullptr;
  // Copy/cut is in-process: the clipboard holds a path, not a row, so the
  // source keeps working after the listing is refreshed.
  std::filesystem::path clipboard;
  bool clipboard_cut = false;
  // Transient one-line note ("已复制 ..."), cleared by the next reload.
  std::wstring hint;
};

const application::FileEntry* selected_entry(ViewState& state) {
  const int index = ListView_GetNextItem(state.list, -1, LVNI_SELECTED);
  if (index < 0) {
    return nullptr;
  }
  const auto& entries = state.browser->entries();
  if (static_cast<std::size_t>(index) >= entries.size()) {
    return nullptr;
  }
  return &entries[static_cast<std::size_t>(index)];
}

void update_title(ViewState& state) {
  const std::wstring path = state.browser->current().wstring();
  const std::wstring text = state.title + L" — " + path;
  SetWindowTextW(state.window, text.c_str());
}

void update_status(ViewState& state) {
  std::wstring text = state.browser->current().wstring();
  text += L"    ";
  text += widen(state.browser->status_text());
  if (!state.hint.empty()) {
    text += L"    ";
    text += state.hint;
  }
  if (!state.browser->last_error().empty()) {
    text += L"    ";
    text += widen(state.browser->last_error());
  }
  SendMessageW(state.status, SB_SETTEXTW, 0,
               reinterpret_cast<LPARAM>(text.c_str()));
}

void populate(ViewState& state) {
  ListView_DeleteAllItems(state.list);
  const auto& entries = state.browser->entries();
  for (int index = 0; index < static_cast<int>(entries.size()); ++index) {
    const application::FileEntry& entry =
        entries[static_cast<std::size_t>(index)];
    std::wstring name = entry.path.filename().wstring();
    if (entry.is_directory) {
      name += L'\\';
    }

    LVITEMW item{};
    item.mask = LVIF_TEXT;
    item.iItem = index;
    item.pszText = name.data();
    ListView_InsertItem(state.list, &item);

    const std::wstring size = widen(entry.size_text);
    ListView_SetItemText(state.list, index, 1, const_cast<wchar_t*>(size.c_str()));
    const std::wstring modified = widen(entry.modified_text);
    ListView_SetItemText(state.list, index, 2,
                         const_cast<wchar_t*>(modified.c_str()));
  }
}

// Keeps the row the user just created or renamed under the selection, so a
// follow-up action (rename again, delete) does not need a fresh click.
void select_name(ViewState& state, const std::wstring& name) {
  const auto& entries = state.browser->entries();
  for (int index = 0; index < static_cast<int>(entries.size()); ++index) {
    if (entries[static_cast<std::size_t>(index)].path.filename().wstring() ==
        name) {
      ListView_SetItemState(state.list, index, LVIS_SELECTED | LVIS_FOCUSED,
                            LVIS_SELECTED | LVIS_FOCUSED);
      ListView_EnsureVisible(state.list, index, FALSE);
      return;
    }
  }
}

void reload_view(ViewState& state) {
  state.hint.clear();
  populate(state);
  update_status(state);
  update_title(state);
  if (state.path_edit != nullptr) {
    const std::wstring path = state.browser->current().wstring();
    SetWindowTextW(state.path_edit, path.c_str());
  }
}

void report_error(ViewState& state) {
  const std::string& message = state.browser->last_error();
  const std::wstring text =
      message.empty() ? std::wstring(L"操作失败") : widen(message);
  MessageBoxW(state.window, text.c_str(), L"操作失败", MB_OK | MB_ICONWARNING);
}

// ---------------------------------------------------------------------------
// Text prompt dialog
//
// Win32 has no built-in input box, and adding a .rc file would drag a resource
// compiler into every platform's build. DialogBoxIndirectParamW takes the
// template from memory instead, so the dialog stays in this one file.
// ---------------------------------------------------------------------------

class DialogTemplate {
 public:
  explicit DialogTemplate(const wchar_t* title) {
    // The header is written field by field: sizeof(DLGTEMPLATE) is padded to 20
    // bytes, while the on-disk format the dialog manager parses is 18.
    append_dword(DS_MODALFRAME | DS_SETFONT | DS_CENTER | WS_POPUP |
                 WS_CAPTION | WS_SYSMENU);
    append_dword(0);   // extended style
    append_word(0);    // item count, patched in data()
    append_word(0);    // x
    append_word(0);    // y
    append_word(220);  // cx, dialog units
    append_word(62);   // cy
    append_word(0);    // no menu
    append_word(0);    // default window class
    append_string(title);
    append_word(9);    // font point size
    append_string(L"MS Shell Dlg");
  }

  void add_edit(int id, int x, int y, int cx, int cy,
                const wchar_t* text = L"") {
    add_item(WS_CHILD | WS_VISIBLE | WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL, x,
             y, cx, cy, id, 0x0081, text);
  }

  void add_button(int id, int x, int y, int cx, int cy, const wchar_t* text,
                  bool is_default = false) {
    DWORD style = WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON;
    if (is_default) {
      style |= BS_DEFPUSHBUTTON;
    }
    add_item(style, x, y, cx, cy, id, 0x0080, text);
  }

  // Item count lives at byte 8; patching it here keeps add_item() simple.
  const DLGTEMPLATE* data() {
    const WORD count = static_cast<WORD>(items_);
    bytes_[8] = static_cast<BYTE>(count & 0xFF);
    bytes_[9] = static_cast<BYTE>((count >> 8) & 0xFF);
    return reinterpret_cast<const DLGTEMPLATE*>(bytes_.data());
  }

 private:
  void add_item(DWORD style, int x, int y, int cx, int cy, int id,
                WORD class_atom, const wchar_t* text) {
    align_dword();
    append_dword(style);
    append_dword(0);  // extended style
    append_word(static_cast<WORD>(x));
    append_word(static_cast<WORD>(y));
    append_word(static_cast<WORD>(cx));
    append_word(static_cast<WORD>(cy));
    append_word(static_cast<WORD>(id));
    append_word(0xFFFF);  // next word is a predefined class atom
    append_word(class_atom);
    append_string(text);
    append_word(0);  // no creation data
    ++items_;
  }

  void align_dword() {
    while (bytes_.size() % 4 != 0) {
      bytes_.push_back(0);
    }
  }

  void append_dword(DWORD value) {
    for (int shift = 0; shift < 32; shift += 8) {
      bytes_.push_back(static_cast<BYTE>((value >> shift) & 0xFF));
    }
  }

  void append_word(WORD value) {
    bytes_.push_back(static_cast<BYTE>(value & 0xFF));
    bytes_.push_back(static_cast<BYTE>((value >> 8) & 0xFF));
  }

  void append_string(const wchar_t* text) {
    for (const wchar_t* cursor = text; *cursor != L'\0'; ++cursor) {
      append_word(static_cast<WORD>(*cursor));
    }
    append_word(0);
  }

  std::vector<BYTE> bytes_;
  int items_ = 0;
};

INT_PTR CALLBACK text_dialog_proc(HWND dialog, UINT message, WPARAM wparam,
                                 LPARAM lparam) {
  auto* value = reinterpret_cast<std::wstring*>(
      GetWindowLongPtrW(dialog, DWLP_USER));

  switch (message) {
    case WM_INITDIALOG: {
      value = reinterpret_cast<std::wstring*>(lparam);
      SetWindowLongPtrW(dialog, DWLP_USER, reinterpret_cast<LONG_PTR>(value));
      HWND edit = GetDlgItem(dialog, kNameEditId);
      SetWindowTextW(edit, value->c_str());
      // Select the whole name so typing replaces it, as in Explorer's rename.
      SendMessageW(edit, EM_SETSEL, 0, static_cast<LPARAM>(-1));
      SetFocus(edit);
      return FALSE;  // focus already placed
    }
    case WM_COMMAND:
      if (LOWORD(wparam) == IDOK && value != nullptr) {
        wchar_t buffer[512] = {};
        GetDlgItemTextW(dialog, kNameEditId, buffer, 512);
        *value = buffer;
        EndDialog(dialog, 1);
        return TRUE;
      }
      if (LOWORD(wparam) == IDCANCEL) {
        EndDialog(dialog, 0);
        return TRUE;
      }
      break;
    default:
      break;
  }
  return FALSE;
}

// Returns false when the user cancels; `value` keeps the entered text otherwise.
bool prompt_text(HWND owner, const wchar_t* title, std::wstring& value) {
  DialogTemplate dialog(title);
  dialog.add_edit(kNameEditId, 7, 10, 206, 14);
  dialog.add_button(IDOK, 104, 38, 50, 15, L"确定", true);
  dialog.add_button(IDCANCEL, 163, 38, 50, 15, L"取消");
  const INT_PTR result = DialogBoxIndirectParamW(
      GetModuleHandleW(nullptr), dialog.data(), owner, &text_dialog_proc,
      reinterpret_cast<LPARAM>(&value));
  return result > 0;
}

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

// Files are handed to the shell (their registered handler) rather than read
// here: the shell association is the user's choice of program, and duplicating
// that decision in the file manager would only fight it.
void open_in_shell(ViewState& state, const std::filesystem::path& path) {
  const HINSTANCE result = ShellExecuteW(state.window, L"open", path.c_str(),
                                         nullptr, nullptr, SW_SHOWNORMAL);
  // ShellExecuteW returns a value <= 32 as an error code, not a handle.
  if (reinterpret_cast<INT_PTR>(result) <= 32) {
    MessageBoxW(state.window, L"没有程序可以打开这个文件。", L"打开失败",
                MB_OK | MB_ICONWARNING);
  }
}

void open_selected(ViewState& state) {
  const application::FileEntry* entry = selected_entry(state);
  if (entry == nullptr) {
    return;
  }
  const std::filesystem::path path = entry->path;
  if (!entry->is_directory) {
    open_in_shell(state, path);
    return;
  }
  if (state.browser->navigate(path)) {
    reload_view(state);
  } else {
    update_status(state);
    report_error(state);
  }
}

void go_up(ViewState& state) {
  if (state.browser->go_up()) {
    reload_view(state);
  } else {
    update_status(state);
  }
}

void refresh(ViewState& state) {
  state.browser->refresh();
  reload_view(state);
}

void create_folder(ViewState& state) {
  std::wstring name;
  if (!prompt_text(state.window, L"新建文件夹", name)) {
    return;
  }
  const foundation::Result<void> created =
      state.browser->create_folder(narrow(name));
  reload_view(state);
  if (created) {
    select_name(state, name);
  } else {
    report_error(state);
  }
}

void create_file(ViewState& state) {
  std::wstring name;
  if (!prompt_text(state.window, L"新建文件", name)) {
    return;
  }
  const foundation::Result<void> created =
      state.browser->create_file(narrow(name));
  reload_view(state);
  if (created) {
    select_name(state, name);
  } else {
    report_error(state);
  }
}

void rename_selected(ViewState& state) {
  const application::FileEntry* entry = selected_entry(state);
  if (entry == nullptr) {
    return;
  }
  // Copied out of the vector: the refresh inside rename_entry() invalidates it.
  const std::filesystem::path path = entry->path;
  std::wstring name = path.filename().wstring();
  if (!prompt_text(state.window, L"重命名", name)) {
    return;
  }
  const foundation::Result<void> renamed =
      state.browser->rename_entry(path, narrow(name));
  reload_view(state);
  if (renamed) {
    select_name(state, name);
  } else {
    report_error(state);
  }
}

void remove_selected(ViewState& state) {
  const application::FileEntry* entry = selected_entry(state);
  if (entry == nullptr) {
    return;
  }
  const std::filesystem::path path = entry->path;
  const bool is_directory = entry->is_directory;
  const std::wstring name = path.filename().wstring();

  std::wstring prompt = L"确定要删除 \"" + name + L"\" 吗？";
  if (is_directory) {
    prompt += L"\n文件夹内的所有内容会一起删除。";
  }
  prompt += L"\n此操作不可恢复。";
  if (MessageBoxW(state.window, prompt.c_str(), L"删除",
                  MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES) {
    return;
  }

  const foundation::Result<void> removed = state.browser->remove_entry(path);
  reload_view(state);
  if (!removed) {
    report_error(state);
  }
}

void copy_selected(ViewState& state, bool cut = false) {
  const application::FileEntry* entry = selected_entry(state);
  if (entry == nullptr) {
    return;
  }
  state.clipboard = entry->path;
  state.clipboard_cut = cut;
  state.hint = std::wstring(cut ? L"已剪切 " : L"已复制 ") +
               state.clipboard.filename().wstring();
  update_status(state);
}

void paste_into_current(ViewState& state) {
  if (state.clipboard.empty()) {
    return;
  }
  const std::wstring name = state.clipboard.filename().wstring();
  const foundation::Result<void> applied =
      state.clipboard_cut
          ? state.browser->move_into(state.clipboard, state.browser->current())
          : state.browser->copy_into(state.clipboard, state.browser->current());
  if (applied && state.clipboard_cut) {
    // A move consumes the clipboard; a copy can be pasted repeatedly.
    state.clipboard.clear();
    state.clipboard_cut = false;
  }
  reload_view(state);
  if (applied) {
    select_name(state, name);
  } else {
    report_error(state);
  }
}

void remove_empty_selected(ViewState& state) {
  const application::FileEntry* entry = selected_entry(state);
  if (entry == nullptr || !entry->is_directory) {
    return;
  }
  const std::filesystem::path path = entry->path;
  std::wstring prompt = L"只删除空目录 \"";
  prompt += path.filename().wstring();
  prompt += L"\"。如果里面有内容，操作会失败。确定继续？";
  if (MessageBoxW(state.window, prompt.c_str(), L"删除空目录",
                  MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) != IDYES) {
    return;
  }
  const foundation::Result<void> removed =
      state.browser->remove_empty_directory(path);
  reload_view(state);
  if (!removed) {
    report_error(state);
  }
}

void go_to_path(ViewState& state) {
  wchar_t buffer[2048] = {};
  GetWindowTextW(state.path_edit, buffer, 2048);
  const std::filesystem::path target = std::filesystem::u8path(narrow(buffer));
  if (state.browser->navigate(target)) {
    reload_view(state);
  } else {
    update_status(state);
    report_error(state);
  }
}

void apply_search(ViewState& state) {
  wchar_t buffer[512] = {};
  GetWindowTextW(state.search_edit, buffer, 512);
  state.browser->set_filter(narrow(buffer));
  reload_view(state);
}

void sort_column(ViewState& state, int column) {
  application::SortKey key = application::SortKey::kName;
  if (column == 1) {
    key = application::SortKey::kSize;
  } else if (column == 2) {
    key = application::SortKey::kModified;
  }
  // Clicking the active column flips direction; a new column starts ascending.
  const bool ascending =
      state.browser->sort_key() != key ? true : !state.browser->ascending();
  state.browser->sort_by(key, ascending);
  reload_view(state);
}

void show_properties_selected(ViewState& state) {
  const application::FileEntry* entry = selected_entry(state);
  if (entry != nullptr) {
    win32::show_properties(state.window, entry->path, entry->is_directory);
  }
}

void show_editor_selected(ViewState& state) {
  const application::FileEntry* entry = selected_entry(state);
  if (entry != nullptr && !entry->is_directory) {
    win32::show_editor(state.window, entry->path);
  }
}

void show_sort_menu(ViewState& state, HMENU menu) {
  CheckMenuItem(menu, kMenuSortName,
                state.browser->sort_key() == application::SortKey::kName
                    ? MF_CHECKED
                    : MF_UNCHECKED);
  CheckMenuItem(menu, kMenuSortSize,
                state.browser->sort_key() == application::SortKey::kSize
                    ? MF_CHECKED
                    : MF_UNCHECKED);
  CheckMenuItem(menu, kMenuSortModified,
                state.browser->sort_key() == application::SortKey::kModified
                    ? MF_CHECKED
                    : MF_UNCHECKED);
}

void update_menu_state(ViewState& state, HMENU menu) {
  if (menu == nullptr) {
    return;
  }
  const UINT item = selected_entry(state) != nullptr ? MF_ENABLED : MF_GRAYED;
  const UINT directory =
      selected_entry(state) != nullptr && selected_entry(state)->is_directory
          ? MF_ENABLED
          : MF_GRAYED;
  const UINT file =
      selected_entry(state) != nullptr && !selected_entry(state)->is_directory
          ? MF_ENABLED
          : MF_GRAYED;
  EnableMenuItem(menu, kMenuOpen, item);
  EnableMenuItem(menu, kMenuRename, item);
  EnableMenuItem(menu, kMenuDelete, item);
  EnableMenuItem(menu, kMenuCopy, item);
  EnableMenuItem(menu, kMenuCut, item);
  EnableMenuItem(menu, kMenuProperties, item);
  EnableMenuItem(menu, kMenuEdit, file);
  EnableMenuItem(menu, kMenuRemoveEmpty, directory);
  EnableMenuItem(menu, kMenuPaste,
                 state.clipboard.empty() ? MF_GRAYED : MF_ENABLED);
}

void show_context_menu(ViewState& state, POINT point) {
  update_menu_state(state, state.context_menu);
  TrackPopupMenu(state.context_menu, TPM_RIGHTBUTTON, point.x, point.y, 0,
                 state.window, nullptr);
}

constexpr int kToolbarHeight = 62;

void layout(ViewState& state, int width, int height) {
  int status_height = 0;
  if (state.status != nullptr) {
    SendMessageW(state.status, WM_SIZE, 0, 0);
    RECT rect{};
    GetWindowRect(state.status, &rect);
    status_height = rect.bottom - rect.top;
  }
  const int list_height = height - status_height - kToolbarHeight;
  if (state.list != nullptr) {
    MoveWindow(state.list, 0, kToolbarHeight, width,
               list_height > 0 ? list_height : 0, TRUE);
  }
  if (state.path_edit != nullptr) {
    MoveWindow(state.path_edit, 80, 8, width - 270, 22, TRUE);
  }
  if (state.search_edit != nullptr) {
    MoveWindow(state.search_edit, 80, 36, width - 110, 22, TRUE);
  }
  if (state.go_button != nullptr) {
    MoveWindow(state.go_button, width - 150, 7, 60, 24, TRUE);
  }
  if (state.up_button != nullptr) {
    MoveWindow(state.up_button, width - 90, 7, 60, 24, TRUE);
  }
  if (state.refresh_button != nullptr) {
    MoveWindow(state.refresh_button, width - 90, 35, 60, 24, TRUE);
  }
}

void create_children(ViewState& state) {
  HINSTANCE instance = GetModuleHandleW(nullptr);

  // Path bar: typing a path and pressing 前往 calls navigate(), which runs it
  // through absolute_lexical() — the same code the tests exercise.
  CreateWindowExW(0, L"Static", L"路径", WS_CHILD | WS_VISIBLE, 12, 11, 60,
                  20, state.window, reinterpret_cast<HMENU>(1), instance,
                  nullptr);
  state.path_edit = CreateWindowExW(
      WS_EX_CLIENTEDGE, L"Edit", L"",
      WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL, 80, 8, 400, 22, state.window,
      reinterpret_cast<HMENU>(static_cast<INT_PTR>(kPathEditId)), instance,
      nullptr);
  state.go_button = CreateWindowExW(
      0, L"Button", L"前往", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
      590, 7, 60, 24, state.window,
                  reinterpret_cast<HMENU>(static_cast<INT_PTR>(kButtonGo)),
                  instance, nullptr);
  state.up_button = CreateWindowExW(
      0, L"Button", L"上级", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
      650, 7, 60, 24, state.window,
                  reinterpret_cast<HMENU>(static_cast<INT_PTR>(kButtonUp)),
                  instance, nullptr);

  CreateWindowExW(0, L"Static", L"过滤", WS_CHILD | WS_VISIBLE, 12, 39, 60,
                  20, state.window, reinterpret_cast<HMENU>(2), instance,
                  nullptr);
  state.search_edit = CreateWindowExW(
      WS_EX_CLIENTEDGE, L"Edit", L"",
      WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL, 80, 36, 400, 22, state.window,
      reinterpret_cast<HMENU>(static_cast<INT_PTR>(kSearchEditId)), instance,
      nullptr);
  state.refresh_button = CreateWindowExW(
      0, L"Button", L"刷新", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
      650, 35, 60, 24, state.window,
                  reinterpret_cast<HMENU>(static_cast<INT_PTR>(kButtonRefresh)),
                  instance, nullptr);

  state.list = CreateWindowExW(
      WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
      WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
      0, kToolbarHeight, 0, 0, state.window,
      reinterpret_cast<HMENU>(static_cast<INT_PTR>(kListId)), instance, nullptr);
  ListView_SetExtendedListViewStyle(
      state.list, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);

  struct Column {
    const wchar_t* title;
    int width;
  };
  const Column columns[] = {{L"名称", 340}, {L"大小", 110}, {L"修改时间", 160}};
  for (int index = 0; index < 3; ++index) {
    LVCOLUMNW column{};
    column.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;
    column.pszText = const_cast<wchar_t*>(columns[index].title);
    column.cx = columns[index].width;
    column.iSubItem = index;
    ListView_InsertColumn(state.list, index, &column);
  }

  state.status = CreateWindowExW(
      0, STATUSCLASSNAMEW, L"", WS_CHILD | WS_VISIBLE | SBARS_SIZEGRIP, 0, 0, 0,
      0, state.window, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kStatusId)),
      instance, nullptr);

  const HFONT font = static_cast<HFONT>(GetStockObject(DEFAULT_GUI_FONT));
  SendMessageW(state.path_edit, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
  SendMessageW(state.search_edit, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
  SendMessageW(state.go_button, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
  SendMessageW(state.up_button, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
  SendMessageW(state.refresh_button, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
  SendMessageW(state.list, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
  SendMessageW(state.status, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
}

void handle_command(ViewState& state, int command, WORD notification) {
  // EN_CHANGE on the filter box fires on every keystroke; all other commands
  // here are BN_CLICKED (0) or menu items.
  if (command == kSearchEditId && notification == EN_CHANGE) {
    apply_search(state);
    return;
  }
  switch (command) {
    case kButtonGo:
      go_to_path(state);
      break;
    case kButtonUp:
      go_up(state);
      break;
    case kButtonRefresh:
      refresh(state);
      break;
    case kMenuCut:
      copy_selected(state, true);
      break;
    case kMenuProperties:
      show_properties_selected(state);
      break;
    case kMenuEdit:
      show_editor_selected(state);
      break;
    case kMenuPathTool:
      win32::show_path_tool(state.window, state.browser->current());
      break;
    case kMenuRemoveEmpty:
      remove_empty_selected(state);
      break;
    case kMenuSortName:
      sort_column(state, 0);
      break;
    case kMenuSortSize:
      sort_column(state, 1);
      break;
    case kMenuSortModified:
      sort_column(state, 2);
      break;
    case kMenuOpen:
      open_selected(state);
      break;
    case kMenuCreateFolder:
      create_folder(state);
      break;
    case kMenuCreateFile:
      create_file(state);
      break;
    case kMenuRename:
      rename_selected(state);
      break;
    case kMenuDelete:
      remove_selected(state);
      break;
    case kMenuCopy:
      copy_selected(state);
      break;
    case kMenuPaste:
      paste_into_current(state);
      break;
    case kMenuRefresh:
      refresh(state);
      break;
    case kMenuUp:
      go_up(state);
      break;
    case kMenuExit:
      PostMessageW(state.window, WM_CLOSE, 0, 0);
      break;
    default:
      break;
  }
}

void handle_key(ViewState& state, WPARAM key) {
  const bool control = (GetKeyState(VK_CONTROL) & 0x8000) != 0;
  const bool shift = (GetKeyState(VK_SHIFT) & 0x8000) != 0;

  switch (key) {
    case VK_BACK:
      go_up(state);
      return;
    case VK_F5:
      refresh(state);
      return;
    case VK_F2:
      rename_selected(state);
      return;
    case VK_DELETE:
      remove_selected(state);
      return;
    case VK_RETURN:
      open_selected(state);
      return;
    default:
      break;
  }

  if (!control) {
    return;
  }
  switch (key) {
    case 'C':
      copy_selected(state, false);
      break;
    case 'X':
      copy_selected(state, true);
      break;
    case 'V':
      paste_into_current(state);
      break;
    case 'N':
      if (shift) {
        create_folder(state);
      } else {
        create_file(state);
      }
      break;
    case 'P':
      win32::show_path_tool(state.window, state.browser->current());
      break;
    default:
      break;
  }
}

void handle_notify(ViewState& state, const NMHDR& header) {
  if (header.idFrom != kListId) {
    return;
  }
  if (header.code == NM_DBLCLK) {
    open_selected(state);
    return;
  }
  if (header.code == NM_RCLICK) {
    POINT point{};
    GetCursorPos(&point);
    show_context_menu(state, point);
    return;
  }
  if (header.code == LVN_KEYDOWN) {
    handle_key(state, reinterpret_cast<const NMLVKEYDOWN&>(header).wVKey);
    return;
  }
  if (header.code == LVN_COLUMNCLICK) {
    sort_column(state, reinterpret_cast<const NMLISTVIEW&>(header).iSubItem);
  }
}

LRESULT CALLBACK window_proc(HWND window, UINT message, WPARAM wparam,
                             LPARAM lparam) {
  auto* state = reinterpret_cast<ViewState*>(
      GetWindowLongPtrW(window, GWLP_USERDATA));

  switch (message) {
    case WM_CREATE: {
      auto* create = reinterpret_cast<CREATESTRUCTW*>(lparam);
      state = static_cast<ViewState*>(create->lpCreateParams);
      SetWindowLongPtrW(window, GWLP_USERDATA,
                        reinterpret_cast<LONG_PTR>(state));
      state->window = window;
      create_children(*state);
      reload_view(*state);
      return 0;
    }
    case WM_SIZE:
      if (state != nullptr) {
        layout(*state, LOWORD(lparam), HIWORD(lparam));
      }
      return 0;
    case WM_COMMAND:
      if (state != nullptr) {
        handle_command(*state, LOWORD(wparam), HIWORD(wparam));
      }
      return 0;
    case WM_NOTIFY:
      if (state != nullptr) {
        handle_notify(*state, *reinterpret_cast<NMHDR*>(lparam));
      }
      return 0;
    case WM_INITMENUPOPUP:
      if (state != nullptr) {
        HMENU popup = reinterpret_cast<HMENU>(lparam);
        update_menu_state(*state, popup);
        show_sort_menu(*state, popup);
      }
      return 0;
    case WM_DESTROY:
      PostQuitMessage(0);
      return 0;
    default:
      break;
  }
  return DefWindowProcW(window, message, wparam, lparam);
}

}  // namespace

int run_file_manager(application::FileBrowser& browser,
                     const FileManagerOptions& options) {
  HINSTANCE instance = GetModuleHandleW(nullptr);

  INITCOMMONCONTROLSEX controls{};
  controls.dwSize = sizeof(controls);
  controls.dwICC = ICC_LISTVIEW_CLASSES | ICC_BAR_CLASSES;
  InitCommonControlsEx(&controls);

  WNDCLASSEXW window_class{};
  window_class.cbSize = sizeof(window_class);
  window_class.lpfnWndProc = &window_proc;
  window_class.hInstance = instance;
  window_class.lpszClassName = kWindowClass;
  window_class.hCursor = LoadCursorW(nullptr, IDC_ARROW);
  window_class.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
  if (RegisterClassExW(&window_class) == 0) {
    return 1;
  }

  ViewState state;
  state.browser = &browser;
  state.title = widen(options.title);

  HMENU menu = CreateMenu();
  HMENU file_menu = CreatePopupMenu();
  AppendMenuW(file_menu, MF_STRING, kMenuOpen, L"打开\tEnter");
  AppendMenuW(file_menu, MF_SEPARATOR, 0, nullptr);
  AppendMenuW(file_menu, MF_STRING, kMenuCreateFile, L"新建文件\tCtrl+N");
  AppendMenuW(file_menu, MF_STRING, kMenuCreateFolder, L"新建文件夹\tCtrl+Shift+N");
  AppendMenuW(file_menu, MF_STRING, kMenuRename, L"重命名\tF2");
  AppendMenuW(file_menu, MF_STRING, kMenuDelete, L"删除\tDelete");
  AppendMenuW(file_menu, MF_STRING, kMenuRemoveEmpty, L"只删除空目录");
  AppendMenuW(file_menu, MF_SEPARATOR, 0, nullptr);
  AppendMenuW(file_menu, MF_STRING, kMenuCut, L"剪切\tCtrl+X");
  AppendMenuW(file_menu, MF_STRING, kMenuCopy, L"复制\tCtrl+C");
  AppendMenuW(file_menu, MF_STRING, kMenuPaste, L"粘贴\tCtrl+V");
  AppendMenuW(file_menu, MF_SEPARATOR, 0, nullptr);
  AppendMenuW(file_menu, MF_STRING, kMenuProperties, L"属性");
  AppendMenuW(file_menu, MF_STRING, kMenuEdit, L"查看/编辑文本");
  AppendMenuW(file_menu, MF_SEPARATOR, 0, nullptr);
  AppendMenuW(file_menu, MF_STRING, kMenuRefresh, L"刷新\tF5");
  AppendMenuW(file_menu, MF_STRING, kMenuUp, L"上级\tBackspace");
  AppendMenuW(file_menu, MF_SEPARATOR, 0, nullptr);
  AppendMenuW(file_menu, MF_STRING, kMenuExit, L"退出");
  AppendMenuW(menu, MF_POPUP, reinterpret_cast<UINT_PTR>(file_menu), L"文件");

  HMENU view_menu = CreatePopupMenu();
  AppendMenuW(view_menu, MF_STRING, kMenuSortName, L"按名称排序");
  AppendMenuW(view_menu, MF_STRING, kMenuSortSize, L"按大小排序");
  AppendMenuW(view_menu, MF_STRING, kMenuSortModified, L"按修改时间排序");
  AppendMenuW(view_menu, MF_SEPARATOR, 0, nullptr);
  AppendMenuW(view_menu, MF_STRING, kMenuRefresh, L"刷新\tF5");
  AppendMenuW(menu, MF_POPUP, reinterpret_cast<UINT_PTR>(view_menu), L"查看");

  HMENU tools_menu = CreatePopupMenu();
  AppendMenuW(tools_menu, MF_STRING, kMenuPathTool, L"路径工具\tCtrl+P");
  AppendMenuW(menu, MF_POPUP, reinterpret_cast<UINT_PTR>(tools_menu), L"工具");

  state.context_menu = CreatePopupMenu();
  AppendMenuW(state.context_menu, MF_STRING, kMenuOpen, L"打开");
  AppendMenuW(state.context_menu, MF_SEPARATOR, 0, nullptr);
  AppendMenuW(state.context_menu, MF_STRING, kMenuCreateFile, L"新建文件");
  AppendMenuW(state.context_menu, MF_STRING, kMenuCreateFolder, L"新建文件夹");
  AppendMenuW(state.context_menu, MF_SEPARATOR, 0, nullptr);
  AppendMenuW(state.context_menu, MF_STRING, kMenuRename, L"重命名");
  AppendMenuW(state.context_menu, MF_STRING, kMenuDelete, L"删除");
  AppendMenuW(state.context_menu, MF_STRING, kMenuRemoveEmpty, L"只删除空目录");
  AppendMenuW(state.context_menu, MF_SEPARATOR, 0, nullptr);
  AppendMenuW(state.context_menu, MF_STRING, kMenuCut, L"剪切");
  AppendMenuW(state.context_menu, MF_STRING, kMenuCopy, L"复制");
  AppendMenuW(state.context_menu, MF_STRING, kMenuPaste, L"粘贴");
  AppendMenuW(state.context_menu, MF_SEPARATOR, 0, nullptr);
  AppendMenuW(state.context_menu, MF_STRING, kMenuProperties, L"属性");
  AppendMenuW(state.context_menu, MF_STRING, kMenuEdit, L"查看/编辑文本");

  HWND window = CreateWindowExW(
      0, kWindowClass, L"apparch 文件管理",
      WS_OVERLAPPEDWINDOW | WS_VISIBLE, CW_USEDEFAULT, CW_USEDEFAULT, 760, 520,
      nullptr, menu, instance, &state);
  if (window == nullptr) {
    DestroyMenu(state.context_menu);
    return 1;
  }

  MSG message{};
  while (GetMessageW(&message, nullptr, 0, 0) > 0) {
    TranslateMessage(&message);
    DispatchMessageW(&message);
  }
  DestroyMenu(state.context_menu);
  return static_cast<int>(message.wParam);
}

}  // namespace apparch::ui
