#pragma once

// Final frame cache for the player window.
//
// DWM never composites our window for the taskbar thumbnail or Peek: setting
// DWMWA_FORCE_ICONIC_REPRESENTATION + DWMWA_HAS_ICONIC_BITMAP makes the
// application responsible for the whole image. That image has three kinds of
// content which no single capture can produce correctly:
//
//   * the non-client area (title bar, menu bar), drawn by DWM and therefore
//     only obtainable from a window capture;
//   * the client widgets (buttons, timeline, clock, volume), which must follow
//     the live view rather than a frozen snapshot;
//   * the video, which comes from the decoder as a CPU frame.
//
// This cache composes all three into one DIB and owns it. Both DWM consumers
// (thumbnail and live preview) read from it, so the two can never disagree and
// neither has to wait for the GPU.

#include <windows.h>

#include <string>

#include "platform/media_types.hpp"

namespace apparch::ui {

// Client-area geometry for the player window, in client coordinates. The real
// controls (MoveWindow) and the compositor (GDI) both read this, so the two
// cannot drift apart the way hand-copied rects did.
struct WidgetLayout {
  RECT video{};
  RECT open_button{};
  RECT play_button{};
  RECT stop_button{};
  RECT timeline{};
  RECT time_label{};
  RECT volume{};
};

WidgetLayout compute_widget_layout(int client_width, int client_height);

// Where the composited bitmap sits relative to the window. DWM shows the
// visible frame, which on Windows 10/11 is smaller than GetWindowRect by the
// invisible resize border; PrintWindow never paints that border, so submitting
// a window-sized bitmap leaves a black band on every edge. The cache therefore
// composes at frame size and shifts the content by the capture offset.
struct WindowGeometry {
  int frame_width = 0;   // bitmap size == visible frame size
  int frame_height = 0;
  int client_width = 0;
  int client_height = 0;
  int client_offset_x = 0;  // client origin inside the bitmap
  int client_offset_y = 0;
  int capture_width = 0;    // GetWindowRect size, what PrintWindow fills
  int capture_height = 0;
  int capture_offset_x = 0;  // visible frame origin inside the capture
  int capture_offset_y = 0;
};

// Everything the compositor needs for one full-window image. The strings are
// read back from the live controls by the caller, so the cached frame shows
// exactly what the window shows. Carrying plain values instead of the
// application::PlayerView keeps this module free of playback state.
struct FrameComposeInput {
  const platform::MediaFrame* frame = nullptr;
  std::wstring open_text;
  std::wstring play_text;
  std::wstring stop_text;
  std::wstring time_text;
  int timeline_tick = 0;    // 0..1000, same range as the trackbar
  int volume_level = 100;   // 0..100, same range as the trackbar
};

class WindowFrameCache final {
 public:
  WindowFrameCache() = default;
  ~WindowFrameCache();

  WindowFrameCache(const WindowFrameCache&) = delete;
  WindowFrameCache& operator=(const WindowFrameCache&) = delete;

  // Sizes the cache to the visible frame and records where the client area sits
  // inside it. Captures the chrome when the geometry actually changed.
  bool configure(HWND window, const WindowGeometry& geometry);

  // Prints the non-client area while the window is visible. Only called on a
  // size change, on a caption change, or as a retry after a failed capture --
  // never per frame.
  void capture_chrome(HWND window);

  // Marks the cached chrome as stale so the next visible frame recaptures it.
  void invalidate_chrome() { chrome_dirty_ = true; }
  bool chrome_dirty() const noexcept { return chrome_dirty_; }

  bool ready() const noexcept { return bitmap_ != nullptr; }
  int width() const noexcept { return geometry_.frame_width; }
  int height() const noexcept { return geometry_.frame_height; }

  // Draws the whole window into the cache. Pure GDI on our own DIB, so it is
  // safe while minimized and never touches the GPU.
  bool compose(const FrameComposeInput& input);

  // DWM copies the bitmap inside DwmSetIconic*, so callers must not free it.
  HBITMAP bitmap() const noexcept { return bitmap_; }

  // Aspect-preserving copy for the taskbar thumbnail, which DWM caps at
  // 192x108. The caller owns the returned bitmap.
  HBITMAP scaled_copy(int max_width, int max_height) const;

 private:
  bool ensure_surface(int width, int height);
  void draw_client(const FrameComposeInput& input);

  HBITMAP bitmap_ = nullptr;
  HDC dc_ = nullptr;
  void* bits_ = nullptr;
  HFONT font_ = nullptr;
  HGDIOBJ previous_font_ = nullptr;
  WindowGeometry geometry_{};
  WidgetLayout layout_{};
  bool chrome_dirty_ = true;
};

}  // namespace apparch::ui
