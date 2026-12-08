// Win32 view for application::MediaPlayer.
//
// The window owns no playback logic and no playback state: it forwards
// commands to MediaPlayer, applies the PlayerView it receives to its widgets,
// and draws the frames it is handed. Callbacks only queue data and post a
// message; all window updates happen on the UI thread.

#include "ui/app.hpp"

#include <windows.h>

#include <commctrl.h>
#include <commdlg.h>
#include <d3d11.h>
#include <d3dcompiler.h>
#include <dxgi.h>
#include <wrl/client.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <utility>

#include "ui/win32/win32_utf8.hpp"

namespace apparch::ui {
namespace {

using win32::widen;
using Microsoft::WRL::ComPtr;

constexpr UINT kFrameMessage = WM_APP + 1;
constexpr UINT kViewMessage = WM_APP + 2;

constexpr int kOpenButton = 1001;
constexpr int kPlayButton = 1002;
constexpr int kStopButton = 1003;
constexpr int kTimeline = 1004;
constexpr int kVolume = 1005;
constexpr int kTimeLabel = 1006;
constexpr int kVideoView = 1007;
constexpr int kMenuExit = 2001;
constexpr int kMenuOpen = 2002;

constexpr wchar_t kWindowClass[] = L"AppArchMediaPlayer";
constexpr wchar_t kVideoClass[] = L"AppArchMediaPlayerVideo";
constexpr wchar_t kFilter[] =
    L"视频文件\0*.mp4;*.mkv;*.avi;*.wmv;*.mov;*.m4v\0"
    L"音频文件\0*.mp3;*.wav;*.m4a;*.aac;*.wma\0"
    L"所有文件\0*.*\0\0";

// GPU-backed video view. GDI StretchDIBits on a 1080p frame costs enough CPU
// to make playback judder, and drawing in place flickers. D3D11 keeps the
// scaling on the GPU and presents once per UI paint with vsync.
class VideoRenderer final {
 public:
  explicit VideoRenderer(HWND hwnd) : hwnd_(hwnd) { valid_ = initialize(); }

  bool valid() const noexcept { return valid_; }

  void resize(int width, int height) {
    if (!valid_ || width <= 0 || height <= 0) return;
    // ResizeBuffers fails if any back-buffer reference is still alive.
    render_target_.Reset();
    back_buffer_.Reset();
    if (FAILED(swap_->ResizeBuffers(0, static_cast<UINT>(width),
                                    static_cast<UINT>(height),
                                    DXGI_FORMAT_UNKNOWN, 0))) {
      valid_ = false;
      return;
    }
    valid_ = create_render_target();
  }

  void update(const platform::MediaFrame& frame) {
    if (!valid_ || frame.width <= 0 || frame.height <= 0) return;
    if (!ensure_texture(frame.width, frame.height)) return;

    D3D11_MAPPED_SUBRESOURCE mapped{};
    if (FAILED(context_->Map(texture_.Get(), 0, D3D11_MAP_WRITE_DISCARD, 0,
                             &mapped))) {
      return;
    }
    const std::size_t row_bytes =
        static_cast<std::size_t>(frame.width) * 4U;
    auto* destination = static_cast<std::uint8_t*>(mapped.pData);
    for (int row = 0; row < frame.height; ++row) {
      std::memcpy(destination + static_cast<std::size_t>(row) * mapped.RowPitch,
                  frame.pixels.data() + static_cast<std::size_t>(row) * row_bytes,
                  row_bytes);
    }
    context_->Unmap(texture_.Get(), 0);
  }

  void render() {
    if (!valid_ || render_target_ == nullptr || shader_resource_ == nullptr ||
        texture_width_ == 0 || texture_height_ == 0) {
      return;
    }
    RECT area{};
    GetClientRect(hwnd_, &area);
    const double width = static_cast<double>(area.right);
    const double height = static_cast<double>(area.bottom);
    if (width <= 0.0 || height <= 0.0) return;
    const float black[4] = {0.0F, 0.0F, 0.0F, 1.0F};
    context_->OMSetRenderTargets(1, render_target_.GetAddressOf(), nullptr);
    context_->ClearRenderTargetView(render_target_.Get(), black);

    D3D11_VIEWPORT viewport{};
    viewport.Width = width;
    viewport.Height = height;
    viewport.MinDepth = 0.0F;
    viewport.MaxDepth = 1.0F;
    const double source_ratio =
        static_cast<double>(texture_width_) / texture_height_;
    const double target_ratio = width / height;
    if (source_ratio > target_ratio) {
      viewport.Height = width / source_ratio;
      viewport.TopLeftY = static_cast<FLOAT>((height - viewport.Height) / 2.0);
    } else {
      viewport.Width = height * source_ratio;
      viewport.TopLeftX = static_cast<FLOAT>((width - viewport.Width) / 2.0);
    }
    context_->RSSetViewports(1, &viewport);

    context_->IASetPrimitiveTopology(D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
    context_->IASetInputLayout(layout_.Get());
    ID3D11Buffer* buffers[] = {vertex_buffer_.Get()};
    const UINT strides[] = {sizeof(Vertex)};
    const UINT offsets[] = {0};
    context_->IASetVertexBuffers(0, 1, buffers, strides, offsets);
    context_->VSSetShader(vertex_shader_.Get(), nullptr, 0);
    context_->PSSetShader(pixel_shader_.Get(), nullptr, 0);
    context_->PSSetShaderResources(0, 1, shader_resource_.GetAddressOf());
    context_->PSSetSamplers(0, 1, sampler_.GetAddressOf());
    context_->Draw(6, 0);
    // The player already paces frames; waiting for vsync here can stall when
    // the window is occluded, so present without an explicit sync interval.
    swap_->Present(0, 0);
  }

 private:
  struct Vertex {
    float x;
    float y;
    float u;
    float v;
  };

  bool initialize() {
    RECT area{};
    GetClientRect(hwnd_, &area);
    const UINT width = static_cast<UINT>(std::max(1L, area.right));
    const UINT height = static_cast<UINT>(std::max(1L, area.bottom));

    DXGI_SWAP_CHAIN_DESC swap_description{};
    swap_description.BufferDesc.Width = width;
    swap_description.BufferDesc.Height = height;
    swap_description.BufferDesc.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
    swap_description.BufferDesc.RefreshRate.Numerator = 0;
    swap_description.BufferDesc.RefreshRate.Denominator = 1;
    swap_description.SampleDesc.Count = 1;
    swap_description.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    swap_description.BufferCount = 2;
    swap_description.OutputWindow = hwnd_;
    swap_description.Windowed = TRUE;
    swap_description.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;

    const D3D_FEATURE_LEVEL levels[] = {
        D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_1, D3D_FEATURE_LEVEL_10_0};
    D3D_FEATURE_LEVEL selected = D3D_FEATURE_LEVEL_11_0;
    HRESULT status = D3D11CreateDeviceAndSwapChain(
        nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr,
        D3D11_CREATE_DEVICE_BGRA_SUPPORT, levels, 3, D3D11_SDK_VERSION,
        &swap_description, &swap_, &device_, &selected, &context_);
    if (FAILED(status)) {
      // WARP is slower than a real GPU but still offloads scaling from GDI.
      status = D3D11CreateDeviceAndSwapChain(
          nullptr, D3D_DRIVER_TYPE_WARP, nullptr,
          D3D11_CREATE_DEVICE_BGRA_SUPPORT, levels, 3, D3D11_SDK_VERSION,
          &swap_description, &swap_, &device_, &selected, &context_);
    }
    if (FAILED(status) || !create_render_target() || !create_pipeline()) {
      return false;
    }
    return true;
  }

  bool create_render_target() {
    ComPtr<ID3D11Texture2D> back_buffer;
    if (FAILED(swap_->GetBuffer(0, IID_PPV_ARGS(&back_buffer_)))) return false;
    return SUCCEEDED(device_->CreateRenderTargetView(back_buffer_.Get(), nullptr,
                                                     &render_target_));
  }

  bool create_pipeline() {
    static constexpr char kVertexSource[] =
        "struct VS_IN { float4 pos : POSITION; float2 uv : TEXCOORD; };\n"
        "struct VS_OUT { float4 pos : SV_POSITION; float2 uv : TEXCOORD; };\n"
        "VS_OUT VS(VS_IN input) { VS_OUT o; o.pos = input.pos; o.uv = "
        "input.uv; return o; }\n";
    static constexpr char kPixelSource[] =
        "Texture2D tex : register(t0);\n"
        "SamplerState samp : register(s0);\n"
        "struct PS_IN { float4 pos : SV_POSITION; float2 uv : TEXCOORD; };\n"
        "float4 PS(PS_IN input) : SV_Target { return tex.Sample(samp, "
        "input.uv); }\n";

    ComPtr<ID3DBlob> vertex_code;
    ComPtr<ID3DBlob> pixel_code;
    ComPtr<ID3DBlob> errors;
    if (FAILED(D3DCompile(kVertexSource, std::strlen(kVertexSource), nullptr,
                          nullptr, nullptr, "VS", "vs_4_0", 0, 0, &vertex_code,
                          &errors)) ||
        FAILED(D3DCompile(kPixelSource, std::strlen(kPixelSource), nullptr,
                          nullptr, nullptr, "PS", "ps_4_0", 0, 0, &pixel_code,
                          &errors))) {
      return false;
    }
    if (FAILED(device_->CreateVertexShader(vertex_code->GetBufferPointer(),
                                           vertex_code->GetBufferSize(),
                                           nullptr, &vertex_shader_)) ||
        FAILED(device_->CreatePixelShader(pixel_code->GetBufferPointer(),
                                          pixel_code->GetBufferSize(), nullptr,
                                          &pixel_shader_))) {
      return false;
    }

    const D3D11_INPUT_ELEMENT_DESC elements[] = {
        {"POSITION", 0, DXGI_FORMAT_R32G32_FLOAT, 0, 0,
         D3D11_INPUT_PER_VERTEX_DATA, 0},
        {"TEXCOORD", 0, DXGI_FORMAT_R32G32_FLOAT, 0, 8,
         D3D11_INPUT_PER_VERTEX_DATA, 0},
    };
    if (FAILED(device_->CreateInputLayout(
            elements, 2, vertex_code->GetBufferPointer(),
            vertex_code->GetBufferSize(), &layout_))) {
      return false;
    }

    const Vertex vertices[] = {
        {-1.0F, -1.0F, 0.0F, 1.0F}, {-1.0F, 1.0F, 0.0F, 0.0F},
        {1.0F, -1.0F, 1.0F, 1.0F},  {1.0F, -1.0F, 1.0F, 1.0F},
        {-1.0F, 1.0F, 0.0F, 0.0F},  {1.0F, 1.0F, 1.0F, 0.0F},
    };
    D3D11_BUFFER_DESC buffer_description{};
    buffer_description.Usage = D3D11_USAGE_DEFAULT;
    buffer_description.ByteWidth = sizeof(vertices);
    buffer_description.BindFlags = D3D11_BIND_VERTEX_BUFFER;
    D3D11_SUBRESOURCE_DATA initial{};
    initial.pSysMem = vertices;
    if (FAILED(device_->CreateBuffer(&buffer_description, &initial,
                                     &vertex_buffer_))) {
      return false;
    }

    D3D11_SAMPLER_DESC sampler_description{};
    sampler_description.Filter = D3D11_FILTER_MIN_MAG_MIP_LINEAR;
    sampler_description.AddressU = D3D11_TEXTURE_ADDRESS_CLAMP;
    sampler_description.AddressV = D3D11_TEXTURE_ADDRESS_CLAMP;
    sampler_description.AddressW = D3D11_TEXTURE_ADDRESS_CLAMP;
    sampler_description.ComparisonFunc = D3D11_COMPARISON_NEVER;
    sampler_description.MaxLOD = D3D11_FLOAT32_MAX;
    return SUCCEEDED(device_->CreateSamplerState(&sampler_description,
                                                 &sampler_));
  }

  bool ensure_texture(int width, int height) {
    if (texture_ != nullptr && texture_width_ == width &&
        texture_height_ == height) {
      return true;
    }
    texture_.Reset();
    shader_resource_.Reset();
    D3D11_TEXTURE2D_DESC description{};
    description.Width = static_cast<UINT>(width);
    description.Height = static_cast<UINT>(height);
    description.MipLevels = 1;
    description.ArraySize = 1;
    description.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
    description.SampleDesc.Count = 1;
    description.Usage = D3D11_USAGE_DYNAMIC;
    description.BindFlags = D3D11_BIND_SHADER_RESOURCE;
    description.CPUAccessFlags = D3D11_CPU_ACCESS_WRITE;
    if (FAILED(device_->CreateTexture2D(&description, nullptr, &texture_)) ||
        FAILED(device_->CreateShaderResourceView(texture_.Get(), nullptr,
                                                 &shader_resource_))) {
      return false;
    }
    texture_width_ = width;
    texture_height_ = height;
    return true;
  }

  HWND hwnd_ = nullptr;
  bool valid_ = false;
  int texture_width_ = 0;
  int texture_height_ = 0;
  ComPtr<ID3D11Device> device_;
  ComPtr<ID3D11DeviceContext> context_;
  ComPtr<IDXGISwapChain> swap_;
  ComPtr<ID3D11Texture2D> back_buffer_;
  ComPtr<ID3D11RenderTargetView> render_target_;
  ComPtr<ID3D11Texture2D> texture_;
  ComPtr<ID3D11ShaderResourceView> shader_resource_;
  ComPtr<ID3D11SamplerState> sampler_;
  ComPtr<ID3D11VertexShader> vertex_shader_;
  ComPtr<ID3D11PixelShader> pixel_shader_;
  ComPtr<ID3D11InputLayout> layout_;
  ComPtr<ID3D11Buffer> vertex_buffer_;
};

struct ViewState {
  application::MediaPlayer* player = nullptr;
  std::wstring title;
  std::filesystem::path path;
  HWND window = nullptr;
  HWND video = nullptr;
  HWND open_button = nullptr;
  HWND play_button = nullptr;
  HWND stop_button = nullptr;
  HWND timeline = nullptr;
  HWND volume = nullptr;
  HWND time_label = nullptr;
  std::unique_ptr<VideoRenderer> renderer;

  std::mutex frame_mutex;
  std::deque<platform::MediaFrame> pending_frames;
  platform::MediaFrame current_frame;
  // Session token the window currently accepts frames for. Read from the player
  // right after open/seek; frames from any other session are dropped.
  std::uint64_t expected_session = 0;

  std::mutex view_mutex;
  application::PlayerView pending_view;
  bool has_pending_view = false;
  // Latest view applied to the widgets. This is the only playback state the
  // window reads; it never queries the player for status.
  application::PlayerView view;
  std::wstring shown_media_name;

  bool slider_dragging = false;
};

ViewState* view_from_window(HWND window) {
  return reinterpret_cast<ViewState*>(
      GetWindowLongPtrW(window, GWLP_USERDATA));
}

// Drops frames already queued for painting. Rejecting frames produced before a
// seek is the session token's job; this only clears the local buffer.
void clear_frames(ViewState& view) {
  {
    std::lock_guard<std::mutex> lock(view.frame_mutex);
    view.pending_frames.clear();
  }
  view.current_frame = platform::MediaFrame{};
  if (view.video != nullptr) {
    InvalidateRect(view.video, nullptr, TRUE);
  }
}

bool pick_file(HWND owner, std::filesystem::path& selected) {
  wchar_t buffer[MAX_PATH] = L"";
  OPENFILENAMEW dialog{};
  dialog.lStructSize = sizeof(dialog);
  dialog.hwndOwner = owner;
  dialog.lpstrFilter = kFilter;
  dialog.lpstrFile = buffer;
  dialog.nMaxFile = MAX_PATH;
  dialog.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
  if (GetOpenFileNameW(&dialog) == 0) {
    return false;
  }
  selected = buffer;
  return true;
}

void show_error(HWND owner, const std::string& text) {
  MessageBoxW(owner, widen(text).c_str(), L"播放器", MB_ICONERROR | MB_OK);
}

void open_file(ViewState& view, const std::filesystem::path& path) {
  const foundation::Result<void> opened = view.player->open(path);
  if (!opened.ok()) {
    show_error(view.window, opened.error().message);
    return;
  }
  view.path = path;
  // open() bumped the session; accept only frames from the new one. The
  // widgets are refreshed by the view push that install() triggers, not here.
  view.expected_session = view.player->session();
  clear_frames(view);
}

void request_seek(ViewState& view, std::int64_t target) {
  const foundation::Result<void> moved = view.player->seek(target);
  if (!moved.ok()) {
    show_error(view.window, moved.error().message);
    return;
  }
  // Read the new token on this thread, before the decoder can post anything
  // for it, so frames queued for the old position are rejected on arrival.
  view.expected_session = view.player->session();
  clear_frames(view);
}

void seek_to_slider(ViewState& view) {
  if (!view.view.duration_known) {
    return;
  }
  const int tick = static_cast<int>(
      SendMessageW(view.timeline, TBM_GETPOS, 0, 0));
  request_seek(view, view.view.duration_ms * tick / 1000);
}

void layout(ViewState& view, int width, int height) {
  const int controls_y = std::max(80, height - 92);
  MoveWindow(view.video, 12, 12, std::max(100, width - 24),
             std::max(60, controls_y - 20), TRUE);
  MoveWindow(view.open_button, 12, controls_y, 80, 28, TRUE);
  MoveWindow(view.play_button, 100, controls_y, 80, 28, TRUE);
  MoveWindow(view.stop_button, 188, controls_y, 80, 28, TRUE);
  MoveWindow(view.timeline, 280, controls_y, std::max(120, width - 500), 28,
             TRUE);
  MoveWindow(view.time_label, std::max(410, width - 210), controls_y, 108, 28,
             TRUE);
  MoveWindow(view.volume, 12, controls_y + 36, std::max(120, width - 24), 22,
             TRUE);
}

// Fallback for machines without D3D11: still letterbox, but GDI scaling is
// noticeably softer and more expensive than the GPU path.
void paint_frame_gdi(HDC device, HWND window,
                     const platform::MediaFrame& frame) {
  RECT area{};
  GetClientRect(window, &area);
  const HBRUSH black = reinterpret_cast<HBRUSH>(GetStockObject(BLACK_BRUSH));
  FillRect(device, &area, black);

  const double source_ratio =
      static_cast<double>(frame.width) / static_cast<double>(frame.height);
  const double target_ratio =
      static_cast<double>(area.right) / static_cast<double>(area.bottom);
  int width = area.right;
  int height = area.bottom;
  if (source_ratio > target_ratio) {
    height = static_cast<int>(area.right / source_ratio);
  } else {
    width = static_cast<int>(area.bottom * source_ratio);
  }
  const int left = (area.right - width) / 2;
  const int top = (area.bottom - height) / 2;

  BITMAPINFO bitmap{};
  bitmap.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
  bitmap.bmiHeader.biWidth = frame.width;
  bitmap.bmiHeader.biHeight = -frame.height;
  bitmap.bmiHeader.biPlanes = 1;
  bitmap.bmiHeader.biBitCount = 32;
  bitmap.bmiHeader.biCompression = BI_RGB;
  SetStretchBltMode(device, HALFTONE);
  SetBrushOrgEx(device, 0, 0, nullptr);
  StretchDIBits(device, left, top, width, height, 0, 0, frame.width,
                frame.height, frame.pixels.data(), &bitmap, DIB_RGB_COLORS,
                SRCCOPY);
}

LRESULT CALLBACK VideoWndProc(HWND window, UINT message, WPARAM wparam,
                              LPARAM lparam) {
  if (message == WM_CREATE) {
    const auto* create = reinterpret_cast<const CREATESTRUCTW*>(lparam);
    SetWindowLongPtrW(window, GWLP_USERDATA,
                      reinterpret_cast<LONG_PTR>(create->lpCreateParams));
    return 0;
  }
  if (message == WM_ERASEBKGND) {
    return 1;
  }
  if (message == WM_PAINT) {
    ViewState* view = view_from_window(window);
    PAINTSTRUCT paint{};
    HDC device = BeginPaint(window, &paint);
    if (view != nullptr && view->renderer != nullptr && view->renderer->valid()) {
      view->renderer->render();
    } else {
      RECT area{};
      GetClientRect(window, &area);
      const HBRUSH black =
          reinterpret_cast<HBRUSH>(GetStockObject(BLACK_BRUSH));
      FillRect(device, &area, black);
      if (view != nullptr && !view->current_frame.pixels.empty()) {
        paint_frame_gdi(device, window, view->current_frame);
      }
    }
    EndPaint(window, &paint);
    return 0;
  }
  return DefWindowProcW(window, message, wparam, lparam);
}

// Pure assignment: every value comes from the view the player pushed. Nothing
// here queries the player or decides what state it is in.
void update_controls(ViewState& view) {
  const application::PlayerView& state = view.view;
  SetWindowTextW(view.play_button,
                 state.state == application::PlaybackState::kPlaying ? L"暂停"
                                                                    : L"播放");
  if (!view.slider_dragging && state.duration_known && state.duration_ms > 0) {
    const int tick = static_cast<int>(
        std::min<std::int64_t>(1000,
                               state.position_ms * 1000 / state.duration_ms));
    SendMessageW(view.timeline, TBM_SETPOS, TRUE, tick);
  }
  const std::wstring label =
      widen(state.position_text) + L" / " + widen(state.duration_text);
  SetWindowTextW(view.time_label, label.c_str());

  const std::wstring media = widen(state.media_name);
  if (media != view.shown_media_name) {
    view.shown_media_name = media;
    const std::wstring caption =
        media.empty() ? view.title : view.title + L" — " + media;
    SetWindowTextW(view.window, caption.c_str());
  }
}

LRESULT CALLBACK PlayerWndProc(HWND window, UINT message, WPARAM wparam,
                               LPARAM lparam) {
  if (message == WM_CREATE) {
    const auto* create = reinterpret_cast<const CREATESTRUCTW*>(lparam);
    auto* view = reinterpret_cast<ViewState*>(create->lpCreateParams);
    SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(view));
    view->window = window;

    view->video = CreateWindowExW(
        0, kVideoClass, nullptr, WS_CHILD | WS_VISIBLE | WS_BORDER, 12, 12, 100,
        100, window, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kVideoView)),
        GetModuleHandleW(nullptr), view);
    view->renderer = std::make_unique<VideoRenderer>(view->video);
    view->open_button = CreateWindowExW(
        0, L"BUTTON", L"打开", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 12, 80,
        80, 28, window, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kOpenButton)),
        GetModuleHandleW(nullptr), nullptr);
    view->play_button = CreateWindowExW(
        0, L"BUTTON", L"播放", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 100, 80,
        80, 28, window, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kPlayButton)),
        GetModuleHandleW(nullptr), nullptr);
    view->stop_button = CreateWindowExW(
        0, L"BUTTON", L"停止", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 188, 80,
        80, 28, window, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kStopButton)),
        GetModuleHandleW(nullptr), nullptr);
    view->timeline = CreateWindowExW(
        0, TRACKBAR_CLASSW, nullptr,
        WS_CHILD | WS_VISIBLE | TBS_HORZ | TBS_AUTOTICKS, 280, 80, 200, 28,
        window, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kTimeline)),
        GetModuleHandleW(nullptr), nullptr);
    SendMessageW(view->timeline, TBM_SETRANGE, TRUE, MAKELONG(0, 1000));
    SendMessageW(view->timeline, TBM_SETPOS, TRUE, 0);
    view->time_label = CreateWindowExW(
        0, L"STATIC", L"00:00 / 00:00", WS_CHILD | WS_VISIBLE | SS_CENTER,
        410, 80, 108, 28, window,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(kTimeLabel)),
        GetModuleHandleW(nullptr), nullptr);
    view->volume = CreateWindowExW(
        0, TRACKBAR_CLASSW, nullptr,
        WS_CHILD | WS_VISIBLE | TBS_HORZ | TBS_AUTOTICKS, 12, 116, 500, 22,
        window, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kVolume)),
        GetModuleHandleW(nullptr), nullptr);
    SendMessageW(view->volume, TBM_SETRANGE, TRUE, MAKELONG(0, 100));
    SendMessageW(view->volume, TBM_SETPOS, TRUE, 100);
    return 0;
  }

  ViewState* view = view_from_window(window);

  if (message == kFrameMessage && view != nullptr) {
    // Frames from an older session were produced before the last seek/open.
    if (static_cast<std::uint64_t>(wparam) != view->expected_session) {
      return 0;
    }
    platform::MediaFrame latest;
    {
      std::lock_guard<std::mutex> lock(view->frame_mutex);
      if (view->pending_frames.empty()) {
        return 0;
      }
      latest = std::move(view->pending_frames.back());
      view->pending_frames.clear();
    }
    if (view->renderer != nullptr && view->renderer->valid()) {
      view->renderer->update(latest);
    } else {
      view->current_frame = std::move(latest);
    }
    InvalidateRect(view->video, nullptr, FALSE);
    return 0;
  }

  if (message == kViewMessage) {
    if (view != nullptr) {
      {
        std::lock_guard<std::mutex> lock(view->view_mutex);
        if (!view->has_pending_view) {
          return 0;
        }
        view->view = std::move(view->pending_view);
        view->has_pending_view = false;
      }
      // Keep the frame filter in sync even for changes the window did not
      // initiate itself (end of stream, error, stop from a menu).
      view->expected_session = view->view.session;
      update_controls(*view);
    }
    return 0;
  }

  if (message == WM_SIZE && view != nullptr) {
    layout(*view, LOWORD(lparam), HIWORD(lparam));
    if (view->renderer != nullptr && view->renderer->valid()) {
      RECT video_area{};
      GetClientRect(view->video, &video_area);
      view->renderer->resize(video_area.right, video_area.bottom);
    }
    return 0;
  }

  if (message == WM_HSCROLL && view != nullptr) {
    const HWND track = reinterpret_cast<HWND>(lparam);
    if (track == view->timeline) {
      const UINT event = LOWORD(wparam);
      if (event == TB_THUMBTRACK) {
        view->slider_dragging = true;
      } else if (event == TB_ENDTRACK || event == TB_LINEUP ||
                 event == TB_LINEDOWN ||
                 event == TB_PAGEUP || event == TB_PAGEDOWN) {
        view->slider_dragging = false;
        seek_to_slider(*view);
      }
    } else if (track == view->volume) {
      const int level = static_cast<int>(
          SendMessageW(view->volume, TBM_GETPOS, 0, 0));
      view->player->set_volume(static_cast<double>(level) / 100.0);
    }
    return 0;
  }

  if (message == WM_COMMAND && view != nullptr) {
    const int command = LOWORD(wparam);
    if (command == kOpenButton || command == kMenuOpen) {
      std::filesystem::path chosen;
      if (pick_file(window, chosen)) {
        open_file(*view, chosen);
      }
    } else if (command == kPlayButton) {
      if (view->view.state == application::PlaybackState::kPlaying) {
        view->player->pause();
      } else {
        const foundation::Result<void> started = view->player->play();
        if (!started.ok()) {
          show_error(window, started.error().message);
        }
      }
      // Controls follow the view push; no manual refresh here.
    } else if (command == kStopButton) {
      view->player->stop();
      view->expected_session = view->player->session();
      clear_frames(*view);
    } else if (command == kMenuExit) {
      PostQuitMessage(0);
    }
    return 0;
  }

  if (message == WM_KEYDOWN && view != nullptr) {
    const bool control = (GetKeyState(VK_CONTROL) & 0x8000) != 0;
    if (wparam == VK_SPACE) {
      if (view->view.state == application::PlaybackState::kPlaying) {
        view->player->pause();
      } else {
        view->player->play();
      }
      return 0;
    }
    if (control && wparam == 'O') {
      std::filesystem::path chosen;
      if (pick_file(window, chosen)) {
        open_file(*view, chosen);
      }
      return 0;
    }
    if (wparam == VK_LEFT || wparam == VK_RIGHT) {
      const std::int64_t step = wparam == VK_LEFT ? -5000 : 5000;
      request_seek(*view, view->view.position_ms + step);
      return 0;
    }
  }

  if (message == WM_DESTROY) {
    if (view != nullptr) {
      view->renderer.reset();
    }
    PostQuitMessage(0);
    return 0;
  }

  return DefWindowProcW(window, message, wparam, lparam);
}

}  // namespace

int run_media_player(application::MediaPlayer& player,
                     const MediaPlayerOptions& options) {
  INITCOMMONCONTROLSEX controls{};
  controls.dwSize = sizeof(controls);
  controls.dwICC = ICC_BAR_CLASSES;
  InitCommonControlsEx(&controls);

  const HINSTANCE instance = GetModuleHandleW(nullptr);

  WNDCLASSW window_class{};
  window_class.lpfnWndProc = PlayerWndProc;
  window_class.hInstance = instance;
  window_class.lpszClassName = kWindowClass;
  window_class.hCursor = LoadCursorW(nullptr, IDC_ARROW);
  window_class.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
  if (RegisterClassW(&window_class) == 0 &&
      GetLastError() != ERROR_CLASS_ALREADY_EXISTS) {
    return 1;
  }

  WNDCLASSW video_class{};
  video_class.lpfnWndProc = VideoWndProc;
  video_class.hInstance = instance;
  video_class.lpszClassName = kVideoClass;
  video_class.hCursor = LoadCursorW(nullptr, IDC_ARROW);
  video_class.hbrBackground = reinterpret_cast<HBRUSH>(GetStockObject(BLACK_BRUSH));
  if (RegisterClassW(&video_class) == 0 &&
      GetLastError() != ERROR_CLASS_ALREADY_EXISTS) {
    return 1;
  }

  ViewState view;
  view.player = &player;
  view.title = widen(options.title);
  view.path = options.initial_path;

  HMENU menu = CreateMenu();
  HMENU file_menu = CreatePopupMenu();
  AppendMenuW(file_menu, MF_STRING, kMenuOpen, L"打开文件\tCtrl+O");
  AppendMenuW(file_menu, MF_SEPARATOR, 0, nullptr);
  AppendMenuW(file_menu, MF_STRING, kMenuExit, L"退出");
  AppendMenuW(menu, MF_POPUP, reinterpret_cast<UINT_PTR>(file_menu), L"文件");

  HWND window = CreateWindowExW(
      0, kWindowClass, view.title.c_str(), WS_OVERLAPPEDWINDOW | WS_VISIBLE,
      CW_USEDEFAULT, CW_USEDEFAULT, 800, 520, nullptr, menu, instance, &view);
  if (window == nullptr) {
    DestroyMenu(menu);
    return 1;
  }

  player.set_video_frame_handler(
      [window](platform::MediaFrame frame, std::uint64_t session) {
        auto* target = view_from_window(window);
        if (target == nullptr) {
          return;
        }
        {
          std::lock_guard<std::mutex> lock(target->frame_mutex);
          // Only the newest frame matters: older ones would only be overwritten
          // before the UI thread can paint them.
          target->pending_frames.clear();
          target->pending_frames.push_back(std::move(frame));
        }
        PostMessageW(window, kFrameMessage, static_cast<WPARAM>(session), 0);
      });
  player.set_view_handler([window](const application::PlayerView& state) {
    auto* target = view_from_window(window);
    if (target == nullptr) {
      return;
    }
    {
      std::lock_guard<std::mutex> lock(target->view_mutex);
      target->pending_view = state;
      target->has_pending_view = true;
    }
    PostMessageW(window, kViewMessage, 0, 0);
  });

  if (!view.path.empty()) {
    open_file(view, view.path);
  }

  MSG message{};
  while (GetMessageW(&message, nullptr, 0, 0) > 0) {
    TranslateMessage(&message);
    DispatchMessageW(&message);
  }

  player.set_video_frame_handler(nullptr);
  player.set_view_handler(nullptr);
  DestroyMenu(menu);
  return static_cast<int>(message.wParam);
}

}  // namespace apparch::ui
