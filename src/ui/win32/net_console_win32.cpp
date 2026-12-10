// Win32 view for application::NetConsole.
//
// The window owns no communication logic: it reads the transport choice and
// the text fields, forwards one command to the console, and paints the NetView
// it receives. The view handler runs on the console's I/O thread, so it only
// posts a message; every widget update happens on the UI thread.

#include "ui/app.hpp"

#include <windows.h>

#include <commctrl.h>
#include <commdlg.h>

#include <algorithm>
#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "foundation/text/humanize.hpp"
#include "ui/win32/win32_utf8.hpp"

namespace apparch::ui {
namespace {

using win32::narrow;
using win32::widen;

constexpr UINT kViewMessage = WM_APP + 1;

enum : int {
  kTransportCombo = 1001,
  kHostEdit = 1002,
  kPortEdit = 1003,
  kNameEdit = 1004,
  kChannelEdit = 1005,
  kStartButton = 1006,
  kStopButton = 1007,
  kDropButton = 1008,
  kLogList = 1009,
  kSendEdit = 1010,
  kSendButton = 1011,
  kHttpMethodCombo = 1012,
  kHttpUrlEdit = 1013,
  kHttpButton = 1014,
  kStatusLabel = 1015,
  kHttpStatusLabel = 1016,
  kTransportLabel = 1017,
  kHostLabel = 1018,
  kPortLabel = 1019,
  kNameLabel = 1020,
  kChannelLabel = 1021,
  kSendLabel = 1022,
  kTokenEdit = 1023,
  kTokenLabel = 1024,
  kFileButton = 1025,
};

enum : int {
  kMenuExit = 2001,
  kMenuStart = 2002,
  kMenuStop = 2003,
  kMenuClearLog = 2004,
  kMenuAbout = 2005,
  kMenuSendFile = 2006,
};

constexpr wchar_t kWindowClass[] = L"AppArchNetConsole";

// Combo order. The index is the only thing stored, so the table is the single
// source of truth for the mapping.
struct TransportChoice {
  const wchar_t* label;
  application::TransportKind kind;
};

const TransportChoice kTransports[] = {
    {L"TCP 服务端", application::TransportKind::kTcpServer},
    {L"TCP 客户端", application::TransportKind::kTcpClient},
    {L"UDP", application::TransportKind::kUdp},
    {L"命名管道服务端", application::TransportKind::kPipeServer},
    {L"命名管道客户端", application::TransportKind::kPipeClient},
};

constexpr int kTransportCount =
    static_cast<int>(sizeof(kTransports) / sizeof(kTransports[0]));

const wchar_t* const kHttpMethods[] = {L"GET", L"POST", L"HEAD"};
constexpr int kHttpMethodCount =
    static_cast<int>(sizeof(kHttpMethods) / sizeof(kHttpMethods[0]));

struct ViewState {
  application::NetConsole* console = nullptr;
  HWND window = nullptr;
  HWND transport = nullptr;
  HWND host = nullptr;
  HWND port = nullptr;
  HWND name = nullptr;
  HWND channel = nullptr;
  HWND token = nullptr;
  HWND token_label = nullptr;
  HWND start = nullptr;
  HWND stop = nullptr;
  HWND drop = nullptr;
  HWND file_button = nullptr;
  HWND log = nullptr;
  HWND send = nullptr;
  HWND send_button = nullptr;
  HWND http_method = nullptr;
  HWND http_url = nullptr;
  HWND http_button = nullptr;
  HWND status = nullptr;
  HWND http_status = nullptr;
  HWND transport_label = nullptr;
  HWND host_label = nullptr;
  HWND port_label = nullptr;
  HWND name_label = nullptr;
  HWND channel_label = nullptr;
  HWND send_label = nullptr;
  // Highest log id already shown, so the list only ever grows.
  std::uint64_t last_log_seq = 0;
};

// ---- small helpers --------------------------------------------------------

std::wstring get_text(HWND control) {
  if (control == nullptr) return {};
  const int length = GetWindowTextLengthW(control);
  std::wstring text(static_cast<std::size_t>(length) + 1, L'\0');
  const int copied = GetWindowTextW(control, text.data(), length + 1);
  text.resize(static_cast<std::size_t>(copied < 0 ? 0 : copied));
  return text;
}

void set_text(HWND control, const std::wstring& text) {
  if (control != nullptr) SetWindowTextW(control, text.c_str());
}

std::uint16_t parse_port(const std::string& text) {
  int value = 0;
  for (const char c : text) {
    if (c < '0' || c > '9') return 0;
    value = value * 10 + (c - '0');
    if (value > 65535) return 0;
  }
  return static_cast<std::uint16_t>(value);
}

application::TransportKind selected_transport(const ViewState& state) {
  const int index =
      static_cast<int>(SendMessageW(state.transport, CB_GETCURSEL, 0, 0));
  if (index < 0 || index >= kTransportCount) {
    return application::TransportKind::kTcpServer;
  }
  return kTransports[index].kind;
}

bool is_pipe(application::TransportKind kind) {
  return kind == application::TransportKind::kPipeServer ||
         kind == application::TransportKind::kPipeClient;
}

// The address field means different things per transport, so its label says so.
void refresh_field_labels(ViewState& state) {
  const application::TransportKind kind = selected_transport(state);
  if (is_pipe(kind)) {
    set_text(state.host_label, L"管道名");
    set_text(state.port_label, L"（忽略）");
    return;
  }
  const bool listening = kind == application::TransportKind::kTcpServer ||
                         kind == application::TransportKind::kUdp;
  set_text(state.host_label, listening ? L"监听" : L"主机");
  set_text(state.port_label, L"端口");
  // Keep the default address appropriate for the role; a user-typed address
  // is left alone.
  const std::wstring host = get_text(state.host);
  if (listening && host == L"127.0.0.1") {
    set_text(state.host, L"0.0.0.0");
  } else if (!listening && host == L"0.0.0.0") {
    set_text(state.host, L"127.0.0.1");
  }
}

const wchar_t* direction_text(application::LogKind kind) {
  switch (kind) {
    case application::LogKind::kInbound:  return L"收";
    case application::LogKind::kOutbound: return L"发";
    case application::LogKind::kError:    return L"错误";
    case application::LogKind::kInfo:     break;
  }
  return L"信息";
}

void set_sub_item(HWND list, int item, int column, const std::wstring& text) {
  ListView_SetItemText(list, item, column,
                       const_cast<wchar_t*>(text.c_str()));
}

// ---- log list -------------------------------------------------------------

void append_log(ViewState& state, const std::vector<application::NetLogLine>& lines) {
  if (state.log == nullptr) return;
  for (const auto& line : lines) {
    if (line.seq <= state.last_log_seq) continue;
    state.last_log_seq = line.seq;

    const int index = ListView_GetItemCount(state.log);
    LVITEMW item{};
    item.mask = LVIF_TEXT | LVIF_PARAM;
    item.iItem = index;
    const std::wstring time = widen(line.time_text);
    item.pszText = const_cast<wchar_t*>(time.c_str());
    item.lParam = static_cast<LPARAM>(line.kind);
    ListView_InsertItem(state.log, &item);
    set_sub_item(state.log, index, 1, direction_text(line.kind));
    set_sub_item(state.log, index, 2, widen(line.text));
    ListView_EnsureVisible(state.log, index, FALSE);
  }

  // The console keeps 300 lines; the list keeps a bit more so scrolling back
  // still shows history after a burst.
  constexpr int kMaxRows = 600;
  while (ListView_GetItemCount(state.log) > kMaxRows) {
    ListView_DeleteItem(state.log, 0);
  }
}

// ---- applying a view ------------------------------------------------------

std::wstring counter_text(const application::NetView& view) {
  std::wstring text;
  text += L"  对端 ";
  text += std::to_wstring(view.peers.size());
  text += L"  RTT ";
  text += widen(view.rtt_text);
  text += L"  ↓";
  text += widen(foundation::format_size(view.bytes_in));
  text += L" ↑";
  text += widen(foundation::format_size(view.bytes_out));
  text += L"  帧 ";
  text += std::to_wstring(view.frames_in);
  text += L"/";
  text += std::to_wstring(view.frames_out);
  if (!view.transfers.empty()) {
    const auto& transfer = view.transfers.front();
    text += L"  文件 ";
    text += widen(transfer.name);
    text += L" ";
    text += std::to_wstring(transfer.done * 100 / std::max<std::uint64_t>(1, transfer.size));
    text += L"% ";
    text += widen(transfer.state);
    if (view.transfers.size() > 1) {
      text += L" (+" + std::to_wstring(view.transfers.size() - 1) + L")";
    }
  }
  return text;
}

void apply_view(ViewState& state, const application::NetView& view) {
  std::wstring status = widen(view.status_text);
  status += counter_text(view);
  if (!view.name.empty()) {
    status += L"  身份 ";
    status += widen(view.name);
    if (!view.channel.empty()) {
      status += L"@";
      status += widen(view.channel);
    }
  }
  if (!view.error.empty()) {
    status += L"  最近错误：";
    status += widen(view.error);
  }
  set_text(state.status, status);

  std::wstring http = L"HTTP ";
  if (view.http_status_text.empty()) {
    http += L"（空闲）";
  } else {
    http += widen(view.http_status_text);
  }
  set_text(state.http_status, http);

  append_log(state, view.log);

  // A client that gave up needs a visible cue beyond the log.
  EnableWindow(state.stop, view.transport != application::TransportKind::kNone
                               ? TRUE
                               : FALSE);
  EnableWindow(state.drop, view.connected ? TRUE : FALSE);
  EnableWindow(state.file_button, view.connected ? TRUE : FALSE);
  EnableWindow(state.send_button, view.transport != application::TransportKind::kNone
                                      ? TRUE
                                      : FALSE);
}

// ---- layout ---------------------------------------------------------------

constexpr int kMargin = 10;
constexpr int kLogTop = 96;
// Height reserved below the log. Starting at send_y (log bottom + 8), the
// three rows occupy 74 px; add the leading gap and an 8 px bottom margin gives
// 90 px. Overshooting leaves a dead band under the status line that looks like
// a missing control.
constexpr int kBottomRows = 90;

void layout(ViewState& state, int width, int height) {
  const int content = std::max(width - 2 * kMargin, 240);

  // Row 0: transport, address, port, actions.
  MoveWindow(state.transport_label, kMargin, 12, 44, 18, TRUE);
  MoveWindow(state.transport, kMargin + 44, 8, 128, 220, TRUE);
  MoveWindow(state.host_label, kMargin + 184, 12, 48, 18, TRUE);
  MoveWindow(state.host, kMargin + 234, 8, 150, 22, TRUE);
  MoveWindow(state.port_label, kMargin + 394, 12, 48, 18, TRUE);
  MoveWindow(state.port, kMargin + 442, 8, 64, 22, TRUE);
  const int actions = kMargin + 518;
  MoveWindow(state.start, actions, 7, 62, 24, TRUE);
  MoveWindow(state.stop, actions + 68, 7, 62, 24, TRUE);
  MoveWindow(state.drop, actions + 136, 7, 62, 24, TRUE);
  MoveWindow(state.file_button, actions + 204, 7, 62, 24, TRUE);

  // Row 1: identity.
  MoveWindow(state.name_label, kMargin, 42, 44, 18, TRUE);
  MoveWindow(state.name, kMargin + 44, 38, 150, 22, TRUE);
  MoveWindow(state.channel_label, kMargin + 194, 42, 44, 18, TRUE);
  MoveWindow(state.channel, kMargin + 238, 38, 150, 22, TRUE);
  MoveWindow(state.token_label, kMargin + 398, 42, 44, 18, TRUE);
  MoveWindow(state.token, kMargin + 442, 38, 200, 22, TRUE);

  // Row 2: status line.
  MoveWindow(state.status, kMargin, 68, content, 20, TRUE);

  // Log list fills the middle.
  const int log_height = std::max(height - kLogTop - kBottomRows, 60);
  MoveWindow(state.log, kMargin, kLogTop, content, log_height, TRUE);

  // Send row.
  const int send_y = kLogTop + log_height + 8;
  MoveWindow(state.send_label, kMargin, send_y + 4, 40, 18, TRUE);
  MoveWindow(state.send, kMargin + 44, send_y, content - 44 - 80, 24, TRUE);
  MoveWindow(state.send_button, kMargin + content - 74, send_y, 74, 24, TRUE);

  // HTTP row.
  const int http_y = send_y + 30;
  MoveWindow(state.http_method, kMargin, http_y, 78, 200, TRUE);
  MoveWindow(state.http_url, kMargin + 86, http_y, content - 86 - 80, 24, TRUE);
  MoveWindow(state.http_button, kMargin + content - 74, http_y, 74, 24, TRUE);
  MoveWindow(state.http_status, kMargin, http_y + 26, content, 18, TRUE);
}

// ---- child controls -------------------------------------------------------

HWND make_label(ViewState& state, const wchar_t* text, int id) {
  return CreateWindowExW(0, L"Static", text, WS_CHILD | WS_VISIBLE, 0, 0, 40,
                         18, state.window,
                         reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)),
                         GetModuleHandleW(nullptr), nullptr);
}

HWND make_edit(ViewState& state, const wchar_t* text, int id) {
  return CreateWindowExW(WS_EX_CLIENTEDGE, L"Edit", text,
                         WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL, 0, 0, 100, 22,
                         state.window,
                         reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)),
                         GetModuleHandleW(nullptr), nullptr);
}

HWND make_button(ViewState& state, const wchar_t* text, int id) {
  return CreateWindowExW(0, L"Button", text,
                         WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 0, 0, 62, 24,
                         state.window,
                         reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)),
                         GetModuleHandleW(nullptr), nullptr);
}

void create_children(ViewState& state) {
  HINSTANCE instance = GetModuleHandleW(nullptr);

  state.transport_label = make_label(state, L"传输", kTransportLabel);
  state.transport = CreateWindowExW(
      0, WC_COMBOBOXW, L"", WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST |
                                WS_VSCROLL,
      0, 0, 128, 220, state.window,
      reinterpret_cast<HMENU>(static_cast<INT_PTR>(kTransportCombo)), instance,
      nullptr);
  for (int index = 0; index < kTransportCount; ++index) {
    SendMessageW(state.transport, CB_ADDSTRING, 0,
                 reinterpret_cast<LPARAM>(kTransports[index].label));
  }
  SendMessageW(state.transport, CB_SETCURSEL, 0, 0);

  state.host_label = make_label(state, L"主机", kHostLabel);
  state.host = make_edit(state, L"127.0.0.1", kHostEdit);
  state.port_label = make_label(state, L"端口", kPortLabel);
  state.port = make_edit(state, L"9000", kPortEdit);

  state.start = make_button(state, L"启动", kStartButton);
  state.stop = make_button(state, L"停止", kStopButton);
  state.drop = make_button(state, L"断开", kDropButton);
  state.file_button = make_button(state, L"文件", kFileButton);

  state.name_label = make_label(state, L"名称", kNameLabel);
  state.name = make_edit(state, L"console", kNameEdit);
  state.channel_label = make_label(state, L"频道", kChannelLabel);
  state.channel = make_edit(state, L"lobby", kChannelEdit);
  state.token_label = make_label(state, L"令牌", kTokenLabel);
  state.token = make_edit(state, L"", kTokenEdit);

  state.status = make_label(state, L"未连接", kStatusLabel);

  state.log = CreateWindowExW(
      WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
      WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
      0, 0, 100, 100, state.window,
      reinterpret_cast<HMENU>(static_cast<INT_PTR>(kLogList)), instance,
      nullptr);
  ListView_SetExtendedListViewStyle(state.log,
                                    LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);

  struct Column {
    const wchar_t* title;
    int width;
  };
  const Column columns[] = {{L"时间", 96}, {L"方向", 56}, {L"内容", 620}};
  for (int index = 0; index < 3; ++index) {
    LVCOLUMNW column{};
    column.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;
    column.pszText = const_cast<wchar_t*>(columns[index].title);
    column.cx = columns[index].width;
    column.iSubItem = index;
    ListView_InsertColumn(state.log, index, &column);
  }

  state.send_label = make_label(state, L"发送", kSendLabel);
  state.send = make_edit(state, L"", kSendEdit);
  state.send_button = make_button(state, L"发送", kSendButton);

  state.http_method = CreateWindowExW(
      0, WC_COMBOBOXW, L"",
      WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST | WS_VSCROLL, 0, 0, 78, 200,
      state.window,
      reinterpret_cast<HMENU>(static_cast<INT_PTR>(kHttpMethodCombo)), instance,
      nullptr);
  for (int index = 0; index < kHttpMethodCount; ++index) {
    SendMessageW(state.http_method, CB_ADDSTRING, 0,
                 reinterpret_cast<LPARAM>(kHttpMethods[index]));
  }
  SendMessageW(state.http_method, CB_SETCURSEL, 0, 0);

  state.http_url = make_edit(state, L"http://example.com/", kHttpUrlEdit);
  state.http_button = make_button(state, L"请求", kHttpButton);
  state.http_status = make_label(state, L"HTTP （空闲）", kHttpStatusLabel);

  const HFONT font = static_cast<HFONT>(GetStockObject(DEFAULT_GUI_FONT));
  for (HWND control : {state.transport, state.host, state.port, state.name,
                       state.channel, state.start, state.stop, state.drop,
                       state.file_button, state.log, state.send,
                       state.send_button, state.token,
                       state.token_label, state.http_method, state.http_url,
                       state.http_button,
                       state.status, state.http_status, state.transport_label,
                       state.host_label, state.port_label, state.name_label,
                       state.channel_label, state.send_label}) {
    SendMessageW(control, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
  }

  refresh_field_labels(state);
  EnableWindow(state.stop, FALSE);
  EnableWindow(state.drop, FALSE);
  EnableWindow(state.file_button, FALSE);
  EnableWindow(state.send_button, FALSE);
}

// ---- commands -------------------------------------------------------------

void report(ViewState& state, const foundation::Result<void>& result,
            const wchar_t* action) {
  if (result.ok()) return;
  std::wstring message = action;
  message += L" 失败：";
  message += widen(result.error().message);
  MessageBoxW(state.window, message.c_str(), L"网络控制台",
              MB_OK | MB_ICONWARNING);
}

void do_start(ViewState& state) {
  if (state.console == nullptr) return;

  const application::TransportKind kind = selected_transport(state);
  const std::string address = narrow(get_text(state.host));
  const std::uint16_t port = parse_port(narrow(get_text(state.port)));

  state.console->set_name(narrow(get_text(state.name)));
  state.console->set_channel(narrow(get_text(state.channel)));
  state.console->set_token(narrow(get_text(state.token)));

  foundation::Result<void> started = foundation::Error(
      foundation::ErrorCode::kUnsupported, "未知传输类型");

  switch (kind) {
    case application::TransportKind::kTcpServer:
      started = state.console->listen_tcp(address, port);
      break;
    case application::TransportKind::kTcpClient:
      started = state.console->connect_tcp(address, port);
      break;
    case application::TransportKind::kUdp:
      started = state.console->bind_udp(address, port);
      break;
    case application::TransportKind::kPipeServer:
      started = state.console->listen_pipe(address);
      break;
    case application::TransportKind::kPipeClient:
      started = state.console->connect_pipe(address);
      break;
    case application::TransportKind::kNone:
      break;
  }
  report(state, started, L"启动");
}

void do_send(ViewState& state) {
  if (state.console == nullptr) return;
  const std::string text = narrow(get_text(state.send));
  if (text.empty()) return;

  const application::TransportKind kind = selected_transport(state);
  foundation::Result<void> sent = foundation::Error(
      foundation::ErrorCode::kUnsupported, "未知传输类型");

  if (kind == application::TransportKind::kUdp) {
    // A UDP console both binds and talks to a peer, so the address field is the
    // destination when it is filled in; otherwise reply to the last sender.
    const std::string host = narrow(get_text(state.host));
    const std::uint16_t port = parse_port(narrow(get_text(state.port)));
    if (!host.empty() && port != 0) {
      sent = state.console->send_datagram(host, port, text);
    } else {
      sent = state.console->send_text(text);
    }
  } else {
    sent = state.console->send_text(text);
  }

  if (sent.ok()) {
    SetWindowTextW(state.send, L"");
  } else {
    report(state, sent, L"发送");
  }
}

void do_http(ViewState& state) {
  if (state.console == nullptr) return;
  const int index = static_cast<int>(
      SendMessageW(state.http_method, CB_GETCURSEL, 0, 0));
  const std::string method =
      (index >= 0 && index < kHttpMethodCount) ? narrow(kHttpMethods[index])
                                               : std::string("GET");
  const std::string url = narrow(get_text(state.http_url));
  if (url.empty()) return;
  // A POST reuses the send box as the request body: one text area, two uses,
  // and the body is visible before it goes out.
  const std::string body = method == "POST" ? narrow(get_text(state.send)) : "";
  state.console->request_http(method, url, body);
}

void do_send_file(ViewState& state) {
  if (state.console == nullptr) return;
  wchar_t buffer[MAX_PATH] = L"";
  OPENFILENAMEW dialog{};
  dialog.lStructSize = sizeof(dialog);
  dialog.hwndOwner = state.window;
  dialog.lpstrFilter = L"所有文件\0*.*\0";
  dialog.lpstrFile = buffer;
  dialog.nMaxFile = MAX_PATH;
  dialog.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
  if (GetOpenFileNameW(&dialog) == 0) return;
  report(state, state.console->send_file(narrow(buffer)), L"发送文件");
}

void handle_command(ViewState& state, int command, WORD notification) {
  if (command == kTransportCombo && notification == CBN_SELCHANGE) {
    refresh_field_labels(state);
    return;
  }
  switch (command) {
    case kStartButton:
    case kMenuStart:
      do_start(state);
      break;
    case kStopButton:
    case kMenuStop:
      if (state.console != nullptr) state.console->stop();
      break;
    case kDropButton:
      if (state.console != nullptr) state.console->drop_peer(0);
      break;
    case kSendButton:
      do_send(state);
      break;
    case kHttpButton:
      do_http(state);
      break;
    case kFileButton:
    case kMenuSendFile:
      do_send_file(state);
      break;
    case kMenuClearLog:
      if (state.log != nullptr) ListView_DeleteAllItems(state.log);
      break;
    case kMenuExit:
      PostMessageW(state.window, WM_CLOSE, 0, 0);
      break;
    case kMenuAbout:
      MessageBoxW(state.window,
                  L"apparch 网络控制台\n\n"
                  L"TCP / UDP / 命名管道 / HTTP 全部走同一套端口：\n"
                  L"长度前缀分帧 + 心跳 + 指数退避重连。\n"
                  L"发送框在 POST 时同时作为请求体。",
                  L"关于", MB_OK | MB_ICONINFORMATION);
      break;
    default:
      break;
  }
}

// ---- window procedure -----------------------------------------------------

void handle_notify(NMHDR& header, LRESULT* result) {
  if (header.idFrom != kLogList || header.code != NM_CUSTOMDRAW) return;
  auto& draw = reinterpret_cast<NMLVCUSTOMDRAW&>(header);
  switch (draw.nmcd.dwDrawStage) {
    case CDDS_PREPAINT:
      *result = CDRF_NOTIFYITEMDRAW;
      break;
    case CDDS_ITEMPREPAINT: {
      const auto kind = static_cast<application::LogKind>(draw.nmcd.lItemlParam);
      switch (kind) {
        case application::LogKind::kInbound:
          draw.clrText = RGB(0, 92, 160);
          break;
        case application::LogKind::kOutbound:
          draw.clrText = RGB(0, 118, 62);
          break;
        case application::LogKind::kError:
          draw.clrText = RGB(184, 36, 36);
          break;
        case application::LogKind::kInfo:
          break;
      }
      *result = CDRF_NEWFONT;
      break;
    }
    default:
      *result = CDRF_DODEFAULT;
      break;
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
      RECT client{};
      GetClientRect(window, &client);
      layout(*state, client.right - client.left, client.bottom - client.top);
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
        LRESULT result = 0;
        handle_notify(*reinterpret_cast<NMHDR*>(lparam), &result);
        return result;
      }
      return 0;
    case kViewMessage: {
      // The console posts a heap copy; this thread owns it now.
      std::unique_ptr<application::NetView> view(
          reinterpret_cast<application::NetView*>(lparam));
      if (state != nullptr && view) apply_view(*state, *view);
      return 0;
    }
    case WM_DESTROY: {
      // Drain any view copies still queued so nothing leaks on close.
      MSG pending{};
      while (PeekMessageW(&pending, window, kViewMessage, kViewMessage,
                          PM_REMOVE) != FALSE) {
        delete reinterpret_cast<application::NetView*>(pending.lParam);
      }
      PostQuitMessage(0);
      return 0;
    }
    default:
      break;
  }
  return DefWindowProcW(window, message, wparam, lparam);
}

}  // namespace

int run_net_console(application::NetConsole& console,
                    const NetConsoleOptions& options) {
  HINSTANCE instance = GetModuleHandleW(nullptr);

  INITCOMMONCONTROLSEX controls{};
  controls.dwSize = sizeof(controls);
  controls.dwICC = ICC_LISTVIEW_CLASSES | ICC_STANDARD_CLASSES;
  InitCommonControlsEx(&controls);

  WNDCLASSEXW window_class{};
  window_class.cbSize = sizeof(window_class);
  window_class.lpfnWndProc = &window_proc;
  window_class.hInstance = instance;
  window_class.lpszClassName = kWindowClass;
  window_class.hCursor = LoadCursorW(nullptr, IDC_ARROW);
  window_class.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
  if (RegisterClassExW(&window_class) == 0) {
    return 1;
  }

  HMENU menu = CreateMenu();
  HMENU file_menu = CreatePopupMenu();
  AppendMenuW(file_menu, MF_STRING, kMenuSendFile, L"发送文件...");
  AppendMenuW(file_menu, MF_STRING, kMenuClearLog, L"清空日志");
  AppendMenuW(file_menu, MF_SEPARATOR, 0, nullptr);
  AppendMenuW(file_menu, MF_STRING, kMenuExit, L"退出");
  AppendMenuW(menu, MF_POPUP, reinterpret_cast<UINT_PTR>(file_menu), L"文件");

  HMENU link_menu = CreatePopupMenu();
  AppendMenuW(link_menu, MF_STRING, kMenuStart, L"启动");
  AppendMenuW(link_menu, MF_STRING, kMenuStop, L"停止");
  AppendMenuW(menu, MF_POPUP, reinterpret_cast<UINT_PTR>(link_menu), L"传输");

  HMENU help_menu = CreatePopupMenu();
  AppendMenuW(help_menu, MF_STRING, kMenuAbout, L"关于");
  AppendMenuW(menu, MF_POPUP, reinterpret_cast<UINT_PTR>(help_menu), L"帮助");

  ViewState state;
  state.console = &console;

  HWND window = CreateWindowExW(
      0, kWindowClass, widen(options.title).c_str(),
      WS_OVERLAPPEDWINDOW | WS_VISIBLE, CW_USEDEFAULT, CW_USEDEFAULT, 960, 720,
      nullptr, menu, instance, &state);
  if (window == nullptr) {
    DestroyMenu(menu);
    return 1;
  }

  // Installed after the window exists: the handler runs on the console's I/O
  // thread and must only post, never touch a control.
  console.set_view_handler([window](const application::NetView& view) {
    auto* copy = new application::NetView(view);
    if (PostMessageW(window, kViewMessage, 0,
                     reinterpret_cast<LPARAM>(copy)) == 0) {
      delete copy;
    }
  });
  apply_view(state, console.view());

  MSG message{};
  while (GetMessageW(&message, nullptr, 0, 0) > 0) {
    TranslateMessage(&message);
    DispatchMessageW(&message);
  }

  // Stop the callback before `state` goes out of scope; the console outlives
  // this function, so a late post would otherwise reach a dead stack frame.
  console.set_view_handler(nullptr);
  DestroyMenu(menu);
  return static_cast<int>(message.wParam);
}

}  // namespace apparch::ui
