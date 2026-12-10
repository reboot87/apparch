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
#include <dwmapi.h>
#include <d3d11.h>
#include <d3dcompiler.h>
#include <dxgi.h>
#include <wrl/client.h>

#include <algorithm>
#include <chrono>
#include <cstdarg>
#include <cstdint>
#include <cstring>
#include <deque>
#include <iterator>
#include <memory>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

#include "ui/win32/win32_utf8.hpp"
#include "ui/win32/window_frame_cache.hpp"

namespace apparch::ui {
namespace {

using win32::widen;
using Microsoft::WRL::ComPtr;

constexpr UINT kFrameMessage = WM_APP + 1;
constexpr UINT kViewMessage = WM_APP + 2;

// Diagnostics for the DWM iconic bitmaps. Set APPARCH_DWM_LOG to a writable
// file path to see the exact sizes and HRESULTs exchanged with DWM; no log is
// written when the variable is absent.
void dwm_trace(const wchar_t* format, ...) {
  wchar_t path[MAX_PATH]{};
  if (::GetEnvironmentVariableW(L"APPARCH_DWM_LOG", path, MAX_PATH) == 0) {
    return;
  }
  wchar_t line[1024]{};
  va_list args;
  va_start(args, format);
  const int length = vswprintf(line, 1024, format, args);
  va_end(args);
  if (length <= 0) {
    return;
  }
  HANDLE file = ::CreateFileW(path, GENERIC_WRITE,
                              FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                              OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (file == INVALID_HANDLE_VALUE) {
    return;
  }
  ::SetFilePointer(file, 0, nullptr, FILE_END);
  char utf8[2048];
  const int bytes = ::WideCharToMultiByte(CP_UTF8, 0, line, length, utf8,
                                          sizeof(utf8), nullptr, nullptr);
  DWORD written = 0;
  if (bytes > 0) {
    ::WriteFile(file, utf8, static_cast<DWORD>(bytes), &written, nullptr);
  }
  ::WriteFile(file, "\n", 1, &written, nullptr);
  ::CloseHandle(file);
}

#ifndef WM_DWMSENDICONICTHUMBNAIL
#define WM_DWMSENDICONICTHUMBNAIL 0x0323
#endif
#ifndef WM_DWMSENDICONICLIVEPREVIEWBITMAP
#define WM_DWMSENDICONICLIVEPREVIEWBITMAP 0x0326
#endif
// Visible window frame without the invisible resize border that GetWindowRect
// includes on Windows 10/11.
#ifndef DWMWA_EXTENDED_FRAME_BOUNDS
#define DWMWA_EXTENDED_FRAME_BOUNDS 9
#endif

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
    // ResizeBuffers fails if any back-buffer reference is still alive. The
    // device context keeps its own reference to a bound render target, so
    // unbind it before dropping our pointers.
    ID3D11RenderTargetView* none = nullptr;
    context_->OMSetRenderTargets(1, &none, nullptr);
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

  // Presents the current texture. Frame arrival calls this directly instead of
  // waiting for WM_PAINT: a minimized window never receives paint messages, so
  // deferring to WM_PAINT freezes the taskbar thumbnail and the restored view.
  void render() {
    if (!valid_ || render_target_ == nullptr || shader_resource_ == nullptr ||
        texture_width_ == 0 || texture_height_ == 0) {
      return;
    }
    RECT area{};
    GetClientRect(hwnd_, &area);
    const float width = static_cast<float>(area.right);
    const float height = static_cast<float>(area.bottom);
    if (width <= 0.0F || height <= 0.0F) return;
    const float black[4] = {0.0F, 0.0F, 0.0F, 1.0F};
    context_->OMSetRenderTargets(1, render_target_.GetAddressOf(), nullptr);
    context_->ClearRenderTargetView(render_target_.Get(), black);

    D3D11_VIEWPORT viewport{};
    viewport.Width = width;
    viewport.Height = height;
    viewport.MinDepth = 0.0F;
    viewport.MaxDepth = 1.0F;
    const float source_ratio =
        static_cast<float>(texture_width_) / static_cast<float>(texture_height_);
    const float target_ratio = width / height;
    if (source_ratio > target_ratio) {
      viewport.Height = width / source_ratio;
      viewport.TopLeftY = (height - viewport.Height) / 2.0F;
    } else {
      viewport.Width = height * source_ratio;
      viewport.TopLeftX = (width - viewport.Width) / 2.0F;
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

  // DWM iconic live preview is a static bitmap. To make Peek track the video
  // smoothly we push fresh bitmaps on a timer instead of waiting for DWM to
  // re-request one via invalidation. Thumbnails still use invalidation.
  std::chrono::steady_clock::time_point last_live_preview_push{};
  std::chrono::steady_clock::time_point last_thumbnail_invalidate{};
  // Mature players only take over DWM's preview while they must: mpv leaves
  // DWM alone, Telegram toggles iconic bitmaps only while its privacy lock is
  // active. We do the same: default DWM compositing while restored, custom
  // bitmaps only while minimized.
  bool iconic_representation = false;
  // GetClientRect returns 0x0 for a minimized window, but DWM still needs the
  // restored geometry to build the Peek bitmap.
  int restored_client_width = 0;
  int restored_client_height = 0;
  // GetWindowRect size: what PrintWindow fills.
  int restored_window_width = 0;
  int restored_window_height = 0;
  // Visible frame size (DWMWA_EXTENDED_FRAME_BOUNDS): what DWM actually shows,
  // and therefore the size of the bitmap we must hand it. Submitting a
  // window-sized bitmap leaves the invisible resize border unpainted, which is
  // what produced a black band on all four edges.
  int restored_frame_width = 0;
  int restored_frame_height = 0;
  // Client origin inside the visible frame, and the frame origin inside the
  // window rect.
  int restored_client_offset_x = 0;
  int restored_client_offset_y = 0;
  int restored_capture_offset_x = 0;
  int restored_capture_offset_y = 0;
  // The single source of truth for what the window looks like. Both DWM
  // consumers (taskbar thumbnail and Peek) read from it; nothing else builds
  // an iconic bitmap.
  WindowFrameCache frame_cache;
  std::chrono::steady_clock::time_point last_chrome_retry{};

  bool slider_dragging = false;
};

// Collects the geometry the cache needs from the values WM_SIZE recorded.
WindowGeometry frame_geometry(const ViewState& view) {
  WindowGeometry geometry;
  geometry.frame_width = view.restored_frame_width;
  geometry.frame_height = view.restored_frame_height;
  geometry.client_width = view.restored_client_width;
  geometry.client_height = view.restored_client_height;
  geometry.client_offset_x = view.restored_client_offset_x;
  geometry.client_offset_y = view.restored_client_offset_y;
  geometry.capture_width = view.restored_window_width;
  geometry.capture_height = view.restored_window_height;
  geometry.capture_offset_x = view.restored_capture_offset_x;
  geometry.capture_offset_y = view.restored_capture_offset_y;
  return geometry;
}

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
  const WidgetLayout geometry = compute_widget_layout(width, height);
  const RECT* boxes[] = {&geometry.video,      &geometry.open_button,
                         &geometry.play_button, &geometry.stop_button,
                         &geometry.timeline,    &geometry.time_label,
                         &geometry.volume};
  HWND widgets[] = {view.video,        view.open_button, view.play_button,
                    view.stop_button,  view.timeline,    view.time_label,
                    view.volume};
  for (std::size_t index = 0; index < std::size(boxes); ++index) {
    const RECT& box = *boxes[index];
    MoveWindow(widgets[index], box.left, box.top, box.right - box.left,
               box.bottom - box.top, TRUE);
  }
}

void save_bitmap_bmp(HBITMAP bitmap, const wchar_t* path);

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

// GDI drawing never writes the alpha byte of a 32bpp DIB, and DWM composites
// iconic bitmaps with alpha, so a zeroed alpha channel would show the desktop
// through the preview. Every bitmap handed to DWM goes through this first.
void set_alpha_opaque(void* bits, int width, int height) {
  if (bits == nullptr || width <= 0 || height <= 0) {
    return;
  }
  auto* bytes = static_cast<unsigned char*>(bits);
  const std::size_t count = static_cast<std::size_t>(width) *
                            static_cast<std::size_t>(height) * 4U;
  for (std::size_t index = 3; index < count; index += 4) {
    bytes[index] = 255;
  }
}

// Builds a 32-bit DIB for DWM's taskbar thumbnail / Peek preview from the
// newest decoded frame. DWM owns a copy once DwmSetIconic* returns, so the
// caller frees this bitmap right after the call.
HBITMAP make_thumbnail_bitmap(const platform::MediaFrame& frame, int max_width,
                              int max_height, bool cap_size, bool exact_size) {
  if (max_width <= 0 || max_height <= 0) {
    return nullptr;
  }
  // The small taskbar thumbnail is cached by DWM, which rejects bitmaps above
  // its cache limit with E_INVALIDARG (192x108 works even on Windows 8 DWM).
  // Peek uses a separate, uncached path and must be handed the window's exact
  // client size, so cap_size and exact_size are mutually exclusive.
  if (cap_size) {
    constexpr int kMaxIconWidth = 192;
    constexpr int kMaxIconHeight = 108;
    max_width = std::min(max_width, kMaxIconWidth);
    max_height = std::min(max_height, kMaxIconHeight);
  }

  const bool has_frame = !frame.pixels.empty() && frame.width > 0 &&
                         frame.height > 0;
  int width = max_width;
  int height = max_height;
  if (has_frame && !exact_size) {
    const double scale =
        std::min(static_cast<double>(max_width) / frame.width,
                 static_cast<double>(max_height) / frame.height);
    width = std::max(1, static_cast<int>(frame.width * scale));
    height = std::max(1, static_cast<int>(frame.height * scale));
  }

  BITMAPINFO info{};
  info.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
  info.bmiHeader.biWidth = width;
  info.bmiHeader.biHeight = -height;  // top-down, matches MediaFrame
  info.bmiHeader.biPlanes = 1;
  info.bmiHeader.biBitCount = 32;
  info.bmiHeader.biCompression = BI_RGB;

  void* bits = nullptr;
  HBITMAP bitmap =
      CreateDIBSection(nullptr, &info, DIB_RGB_COLORS, &bits, nullptr, 0);
  if (bitmap == nullptr || bits == nullptr) {
    if (bitmap != nullptr) DeleteObject(bitmap);
    return nullptr;
  }
  // Always start from black. With no frame, keeping the requested dimensions
  // gives DWM a valid bitmap so Peek does not hang on its grey placeholder.
  std::memset(bits, 0, static_cast<std::size_t>(width) * 4U * height);
  if (!has_frame) {
    set_alpha_opaque(bits, width, height);
    return bitmap;
  }

  // Letterbox the frame inside the bitmap. For Peek the bitmap is exactly the
  // client size; for the taskbar thumbnail it is already aspect-correct.
  int draw_width = width;
  int draw_height = height;
  const double source_ratio =
      static_cast<double>(frame.width) / static_cast<double>(frame.height);
  const double target_ratio = static_cast<double>(width) /
                              static_cast<double>(height);
  if (source_ratio > target_ratio) {
    draw_height = std::max(1, static_cast<int>(width / source_ratio));
  } else {
    draw_width = std::max(1, static_cast<int>(height * source_ratio));
  }
  const int left = (width - draw_width) / 2;
  const int top = (height - draw_height) / 2;

  HDC memory = CreateCompatibleDC(nullptr);
  HGDIOBJ previous = SelectObject(memory, bitmap);
  BITMAPINFO source{};
  source.bmiHeader = info.bmiHeader;
  source.bmiHeader.biWidth = frame.width;
  source.bmiHeader.biHeight = -frame.height;
  SetStretchBltMode(memory, HALFTONE);
  SetBrushOrgEx(memory, 0, 0, nullptr);
  const int drawn =
      StretchDIBits(memory, left, top, draw_width, draw_height, 0, 0,
                    frame.width, frame.height, frame.pixels.data(), &source,
                    DIB_RGB_COLORS, SRCCOPY);
  SelectObject(memory, previous);
  DeleteDC(memory);
  if (drawn == static_cast<int>(GDI_ERROR)) {
    DeleteObject(bitmap);
    return nullptr;
  }
  set_alpha_opaque(bits, width, height);
  return bitmap;
}

// Copies the newest frame while holding the lock, so the DWM messages can
// build a bitmap without racing the decoder thread.
platform::MediaFrame newest_frame(ViewState& view) {
  std::lock_guard<std::mutex> lock(view.frame_mutex);
  if (!view.pending_frames.empty()) {
    return view.pending_frames.back();
  }
  return view.current_frame;
}

// Diagnostic dump of the composed Peek bitmap. Set APPARCH_PEEK_BMP to a file
// path to capture the first preview built after minimization.
void save_bitmap_bmp(HBITMAP bitmap, const wchar_t* path) {
  BITMAP drawn{};
  if (::GetObjectW(bitmap, sizeof(drawn), &drawn) == 0) {
    return;
  }
  const std::size_t stride =
      (static_cast<std::size_t>(drawn.bmWidth) * 4U + 3U) & ~3U;
  std::vector<unsigned char> pixels(stride *
                                    static_cast<std::size_t>(drawn.bmHeight));
  BITMAPINFO info{};
  info.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
  info.bmiHeader.biWidth = drawn.bmWidth;
  info.bmiHeader.biHeight = -drawn.bmHeight;
  info.bmiHeader.biPlanes = 1;
  info.bmiHeader.biBitCount = 32;
  info.bmiHeader.biCompression = BI_RGB;
  HDC device = CreateCompatibleDC(nullptr);
  const int read = ::GetDIBits(device, bitmap, 0, drawn.bmHeight, pixels.data(),
                               &info, DIB_RGB_COLORS);
  DeleteDC(device);
  if (read == 0) {
    return;
  }
  BITMAPFILEHEADER header{};
  header.bfType = 0x4D42;
  header.bfSize = static_cast<DWORD>(sizeof(header) + sizeof(info.bmiHeader) +
                                     pixels.size());
  header.bfOffBits = sizeof(header) + sizeof(info.bmiHeader);
  HANDLE file = ::CreateFileW(path, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
  if (file == INVALID_HANDLE_VALUE) {
    return;
  }
  DWORD written = 0;
  ::WriteFile(file, &header, sizeof(header), &written, nullptr);
  ::WriteFile(file, &info.bmiHeader, sizeof(info.bmiHeader), &written, nullptr);
  ::WriteFile(file, pixels.data(), static_cast<DWORD>(pixels.size()), &written,
              nullptr);
  ::CloseHandle(file);
}

void save_preview_bmp(HBITMAP bitmap) {
  wchar_t path[MAX_PATH]{};
  if (::GetEnvironmentVariableW(L"APPARCH_PEEK_BMP", path, MAX_PATH) == 0) {
    return;
  }
  if (::GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES) {
    return;
  }
  save_bitmap_bmp(bitmap, path);
}

struct IconicPreviewResult {
  HRESULT hr = E_FAIL;
  int width = 0;
  int height = 0;
};

// Reads the live widgets back so the cached frame shows exactly what the window
// shows: same button labels, same clock text, same slider positions. Reading the
// controls avoids duplicating the formatting rules update_controls() applies.
FrameComposeInput compose_input(ViewState& view,
                                const platform::MediaFrame& frame) {
  FrameComposeInput input;
  input.frame = &frame;
  wchar_t text[128]{};
  if (view.open_button != nullptr) {
    GetWindowTextW(view.open_button, text, 128);
    input.open_text = text;
  }
  if (view.play_button != nullptr) {
    GetWindowTextW(view.play_button, text, 128);
    input.play_text = text;
  }
  if (view.stop_button != nullptr) {
    GetWindowTextW(view.stop_button, text, 128);
    input.stop_text = text;
  }
  if (view.time_label != nullptr) {
    GetWindowTextW(view.time_label, text, 128);
    input.time_text = text;
  }
  if (view.timeline != nullptr) {
    input.timeline_tick =
        static_cast<int>(SendMessageW(view.timeline, TBM_GETPOS, 0, 0));
  }
  if (view.volume != nullptr) {
    input.volume_level =
        static_cast<int>(SendMessageW(view.volume, TBM_GETPOS, 0, 0));
  }
  return input;
}

// Sizes the cache to the window the DWM request is about. While minimized
// GetWindowRect and GetClientRect return nothing useful, so the metrics cached
// in WM_SIZE are the only source; without them the bitmap would be 0x0 and Peek
// would sit on its grey placeholder forever.
void sync_cache_size(ViewState& view, HWND window) {
  if (view.frame_cache.width() == view.restored_frame_width &&
      view.frame_cache.height() == view.restored_frame_height) {
    return;
  }
  view.frame_cache.configure(window, frame_geometry(view));
}

// Taking over DWM's iconic representation changes the entire preview pipeline:
// from then on the OS stops compositing the real window and only draws the
// bitmaps we supply. Keep that mode strictly scoped to the minimized window so
// normal thumbnails/Peek keep the native look and the GDI composition is only
// used where the DirectX swap chain cannot be seen by DWM.
void set_iconic_representation(ViewState& view, HWND window, bool enabled) {
  if (view.iconic_representation == enabled) return;
  const BOOL value = enabled ? TRUE : FALSE;
  const HRESULT force_result = DwmSetWindowAttribute(
      window, DWMWA_FORCE_ICONIC_REPRESENTATION, &value, sizeof(value));
  const HRESULT icon_result = DwmSetWindowAttribute(
      window, DWMWA_HAS_ICONIC_BITMAP, &value, sizeof(value));
  view.iconic_representation = enabled;
  if (!enabled) {
    view.last_live_preview_push = {};
  }
  dwm_trace(L"iconic enable=%d force=0x%08lX has=0x%08lX", enabled ? 1 : 0,
            static_cast<unsigned long>(force_result),
            static_cast<unsigned long>(icon_result));
  if (enabled) {
    DwmInvalidateIconicBitmaps(window);
  }
}

// DWM keeps only a copy of the live preview bitmap while Peek is visible.
// Pushing a fresh bitmap ourselves (rather than waiting for DWM to re-request
// one) is what makes the preview follow the video at a usable frame rate.
IconicPreviewResult submit_live_preview_bitmap(ViewState& view, HWND window,
                                               bool trace) {
  // The bitmap must be the visible frame size: DWM shows exactly that region,
  // and anything larger would be an unpainted band. WM_SIZE keeps these in sync
  // for both the normal and the minimized case.
  int width = view.restored_frame_width;
  int height = view.restored_frame_height;
  if (width <= 0 || height <= 0) {
    RECT rect{};
    GetWindowRect(window, &rect);
    width = static_cast<int>(rect.right - rect.left);
    height = static_cast<int>(rect.bottom - rect.top);
    if (width <= 0 || height <= 0) {
      WINDOWPLACEMENT placement{};
      placement.length = sizeof(placement);
      if (GetWindowPlacement(window, &placement) != FALSE) {
        width = static_cast<int>(placement.rcNormalPosition.right -
                                 placement.rcNormalPosition.left);
        height = static_cast<int>(placement.rcNormalPosition.bottom -
                                  placement.rcNormalPosition.top);
      }
    }
  }
  sync_cache_size(view, window);

  const platform::MediaFrame frame = newest_frame(view);
  IconicPreviewResult result;
  HBITMAP bitmap = nullptr;
  bool borrowed = false;
  if (view.frame_cache.ready()) {
    if (view.frame_cache.compose(compose_input(view, frame))) {
      // DWM copies the pixels inside DwmSetIconic*, so the cache keeps
      // ownership and no per-frame DIB has to be allocated.
      bitmap = view.frame_cache.bitmap();
      borrowed = true;
    }
  }
  if (bitmap == nullptr) {
    // Without a usable cache the frame alone is still better than nothing.
    bitmap = make_thumbnail_bitmap(frame, width, height, /*cap_size=*/false,
                                   /*exact_size=*/true);
  }
  if (bitmap == nullptr) {
    if (trace) {
      dwm_trace(L"peek frame=%dx%d video=%dx%d bmp=null", width, height,
                frame.width, frame.height);
    }
    return result;
  }
  // The composed bitmap already contains the real chrome, so DWM must not draw
  // a second frame around it.
  result.hr = DwmSetIconicLivePreviewBitmap(window, bitmap, nullptr, 0);
  if (FAILED(result.hr)) {
    result.hr = DwmSetIconicLivePreviewBitmap(window, bitmap, nullptr,
                                              DWM_SIT_DISPLAYFRAME);
  }
  BITMAP drawn{};
  ::GetObjectW(bitmap, sizeof(drawn), &drawn);
  result.width = static_cast<int>(drawn.bmWidth);
  result.height = static_cast<int>(drawn.bmHeight);
  if (trace) {
    dwm_trace(L"peek frame=%dx%d video=%dx%d bmp=%dx%d hr=0x%08lX", width,
              height, frame.width, frame.height, result.width, result.height,
              static_cast<unsigned long>(result.hr));
  }
  save_preview_bmp(bitmap);
  if (!borrowed) {
    DeleteObject(bitmap);
  }
  return result;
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
  // Both strings arrive ready to display; the view only concatenates them.
  const std::wstring label =
      (state.decoder_text.empty() ? std::wstring()
                                  : widen(state.decoder_text) + L" · ") +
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

    // Do not force iconic representation here. While the window is restored
    // DWM must keep compositing the real window; we only take over the preview
    // in WM_SIZE/SIZE_MINIMIZED where the DirectX swap chain is invisible.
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
    // Keep a CPU copy for the DWM iconic bitmaps: minimized windows no longer
    // composite their swap chain into the taskbar preview, so the frame cache
    // is the only thing that can still show the video.
    view->current_frame = latest;
    if (view->renderer != nullptr && view->renderer->valid()) {
      view->renderer->update(latest);
      // Presenting a minimized window is pointless: DWM ignores the swap chain
      // for the preview, and the window gets no WM_PAINT until it is restored,
      // at which point the invalidated video child presents again.
      if (IsIconic(view->window) == FALSE) {
        view->renderer->render();
      }
    }
    InvalidateRect(view->video, nullptr, FALSE);
    // DWM caches the iconic thumbnail and only asks for a new one after being
    // told the old one is stale. Invalidating only while minimized froze the
    // taskbar preview of a window that is still on screen, so this runs in both
    // states. It costs nothing when no thumbnail is being displayed: DWM simply
    // marks the cache dirty and re-requests on its next draw.
    const auto now = std::chrono::steady_clock::now();
    if (now - view->last_thumbnail_invalidate >=
        std::chrono::milliseconds(66)) {
      view->last_thumbnail_invalidate = now;
      DwmInvalidateIconicBitmaps(view->window);
    }
    // Push the live preview bitmap directly only while we own the iconic
    // representation. A restored window keeps DWM's native compositing and
    // needs none of these GDI bitmaps.
    const bool peeking = view->iconic_representation;
    if (peeking) {
      if (now - view->last_live_preview_push >= std::chrono::milliseconds(33)) {
        view->last_live_preview_push = now;
        submit_live_preview_bitmap(*view, view->window, /*trace=*/true);
      }
    } else if (view->frame_cache.chrome_dirty() &&
               now - view->last_chrome_retry >= std::chrono::milliseconds(500)) {
      // A capture can only happen while the window is on screen. Retry at a
      // slow rate instead of on every frame.
      view->last_chrome_retry = now;
      view->frame_cache.capture_chrome(view->window);
    }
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
      // The cache reads the widgets when it composes, so nothing has to be
      // refreshed here: the next DWM request already sees the new state.
    }
    return 0;
  }

  // DWM asks the window for its own thumbnail/Peek bitmap instead of using a
  // static snapshot of a minimized window. Both requests are served from the
  // same composed cache, so the taskbar thumbnail and Peek never disagree.
  if (message == WM_DWMSENDICONICTHUMBNAIL && view != nullptr) {
    // The message passes width in LOWORD and height in HIWORD (reversed from
    // the usual convention).
    const int max_width = static_cast<int>(LOWORD(lparam));
    const int max_height = static_cast<int>(HIWORD(lparam));
    const platform::MediaFrame frame = newest_frame(*view);
    HBITMAP bitmap = nullptr;
    if (view->frame_cache.ready()) {
      view->frame_cache.compose(compose_input(*view, frame));
      bitmap = view->frame_cache.scaled_copy(max_width, max_height);
    }
    if (bitmap == nullptr) {
      bitmap = make_thumbnail_bitmap(frame, max_width, max_height,
                                     /*cap_size=*/true,
                                     /*exact_size=*/false);
    }
    HRESULT result = E_FAIL;
    if (bitmap != nullptr) {
      result = DwmSetIconicThumbnail(window, bitmap, 0);
      BITMAP drawn{};
      ::GetObjectW(bitmap, sizeof(drawn), &drawn);
      dwm_trace(L"thumb req=%dx%d frame=%dx%d ts=%lld bmp=%ldx%ld hr=0x%08lX",
                max_width, max_height, frame.width, frame.height,
                static_cast<long long>(frame.timestamp_ms),
                static_cast<long>(drawn.bmWidth),
                static_cast<long>(drawn.bmHeight),
                static_cast<unsigned long>(result));
      DeleteObject(bitmap);
    } else {
      dwm_trace(L"thumb req=%dx%d frame=%dx%d ts=%lld bmp=null", max_width,
                max_height, frame.width, frame.height,
                static_cast<long long>(frame.timestamp_ms));
    }
    return 0;
  }
  if (message == WM_DWMSENDICONICLIVEPREVIEWBITMAP && view != nullptr) {
    submit_live_preview_bitmap(*view, window, /*trace=*/true);
    return 0;
  }

  if (message == WM_SIZE && view != nullptr) {
    // ResizeBuffers fails while the window is minimized (DXGI_ERROR_INVALID_CALL).
    // Calling layout()/resize() here would leave the renderer permanently
    // invalid and the thumbnail frozen. Leave the last good size in place; the
    // restore message below re-syncs it.
    if (wparam == SIZE_MINIMIZED) {
      set_iconic_representation(*view, window, true);
      return 0;
    }
    // Restored/maximized: give the preview back to DWM. The composed GDI
    // bitmap exists only for the minimized state and must not replace the
    // native thumbnail of a live window.
    set_iconic_representation(*view, window, false);
    view->restored_client_width = static_cast<int>(LOWORD(lparam));
    view->restored_client_height = static_cast<int>(HIWORD(lparam));
    RECT window_rect{};
    GetWindowRect(window, &window_rect);
    POINT client_origin{0, 0};
    ClientToScreen(window, &client_origin);
    // GetWindowRect includes the invisible resize border, which PrintWindow
    // never paints. The visible frame is what DWM shows, so that is both the
    // bitmap size and the origin every other rect is measured from.
    RECT frame_rect = window_rect;
    const HRESULT frame_result = DwmGetWindowAttribute(
        window, DWMWA_EXTENDED_FRAME_BOUNDS, &frame_rect, sizeof(frame_rect));
    if (FAILED(frame_result) || frame_rect.right <= frame_rect.left ||
        frame_rect.bottom <= frame_rect.top) {
      frame_rect = window_rect;
    }
    view->restored_window_width =
        static_cast<int>(window_rect.right - window_rect.left);
    view->restored_window_height =
        static_cast<int>(window_rect.bottom - window_rect.top);
    view->restored_frame_width =
        static_cast<int>(frame_rect.right - frame_rect.left);
    view->restored_frame_height =
        static_cast<int>(frame_rect.bottom - frame_rect.top);
    view->restored_capture_offset_x =
        static_cast<int>(frame_rect.left - window_rect.left);
    view->restored_capture_offset_y =
        static_cast<int>(frame_rect.top - window_rect.top);
    view->restored_client_offset_x =
        static_cast<int>(client_origin.x - frame_rect.left);
    view->restored_client_offset_y =
        static_cast<int>(client_origin.y - frame_rect.top);
    dwm_trace(
        L"size client=%dx%d window=%dx%d frame=%dx%d capture_offset=%d,%d "
        L"client_offset=%d,%d",
        view->restored_client_width, view->restored_client_height,
        view->restored_window_width, view->restored_window_height,
        view->restored_frame_width, view->restored_frame_height,
        view->restored_capture_offset_x, view->restored_capture_offset_y,
        view->restored_client_offset_x, view->restored_client_offset_y);
    layout(*view, LOWORD(lparam), HIWORD(lparam));
    if (view->renderer != nullptr && view->renderer->valid()) {
      RECT video_area{};
      GetClientRect(view->video, &video_area);
      view->renderer->resize(video_area.right, video_area.bottom);
    }
    // Restore can follow a minimize during which no WM_PAINT was delivered;
    // schedule one explicitly so the window does not come back showing the
    // last pre-minimize surface.
    InvalidateRect(view->video, nullptr, FALSE);
    // The cache resizes here and recaptures the chrome while the window is
    // still on screen, which is the only moment the non-client area can be
    // captured at all.
    view->frame_cache.configure(window, frame_geometry(*view));
    return 0;
  }

  if (message == WM_SETTEXT && view != nullptr) {
    // The caption lives in the captured chrome, so it has to be refreshed.
    view->frame_cache.invalidate_chrome();
    return DefWindowProcW(window, message, wparam, lparam);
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
