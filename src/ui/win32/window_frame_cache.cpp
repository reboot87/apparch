#include "ui/win32/window_frame_cache.hpp"

#include <algorithm>
#include <cstddef>
#include <cstring>

#ifndef PW_RENDERFULLCONTENT
#define PW_RENDERFULLCONTENT 0x00000002
#endif

namespace apparch::ui {
namespace {

RECT offset_rect(const RECT& rect, int dx, int dy) {
  RECT moved{rect.left + dx, rect.top + dy, rect.right + dx, rect.bottom + dy};
  return moved;
}

HBITMAP create_section(int width, int height, void** bits) {
  BITMAPINFO info{};
  info.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
  info.bmiHeader.biWidth = width;
  info.bmiHeader.biHeight = -height;  // top-down, matches MediaFrame
  info.bmiHeader.biPlanes = 1;
  info.bmiHeader.biBitCount = 32;
  info.bmiHeader.biCompression = BI_RGB;
  return CreateDIBSection(nullptr, &info, DIB_RGB_COLORS, bits, nullptr, 0);
}

// GDI leaves the alpha byte of a 32bpp DIB undefined, and DWM composites iconic
// bitmaps with alpha. Every frame must be opaque before it leaves this module,
// otherwise the desktop shows through the preview.
void make_opaque(void* bits, int width, int height) {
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

// Letterboxes a decoded frame inside `box`. Cover-filling would hide part of the
// picture, and the video rectangle is wider than 16:9, so the side bars are the
// correct result here rather than a defect.
void draw_video(HDC dc, const RECT& box, const platform::MediaFrame& frame) {
  RECT frame_box = box;
  FillRect(dc, &frame_box, static_cast<HBRUSH>(GetStockObject(BLACK_BRUSH)));
  // The real video child uses WS_BORDER; match it so the preview looks alike.
  DrawEdge(dc, &frame_box, EDGE_SUNKEN, BF_RECT);
  RECT inner = box;
  InflateRect(&inner, -1, -1);
  const int box_width = inner.right - inner.left;
  const int box_height = inner.bottom - inner.top;
  if (frame.pixels.empty() || frame.width <= 0 || frame.height <= 0 ||
      box_width <= 0 || box_height <= 0) {
    return;
  }
  const double source_ratio =
      static_cast<double>(frame.width) / static_cast<double>(frame.height);
  const double target_ratio =
      static_cast<double>(box_width) / static_cast<double>(box_height);
  int width = box_width;
  int height = box_height;
  if (source_ratio > target_ratio) {
    height = std::max(1, static_cast<int>(box_width / source_ratio));
  } else {
    width = std::max(1, static_cast<int>(box_height * source_ratio));
  }
  const int left = inner.left + (box_width - width) / 2;
  const int top = inner.top + (box_height - height) / 2;

  BITMAPINFO source{};
  source.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
  source.bmiHeader.biWidth = frame.width;
  source.bmiHeader.biHeight = -frame.height;
  source.bmiHeader.biPlanes = 1;
  source.bmiHeader.biBitCount = 32;
  source.bmiHeader.biCompression = BI_RGB;
  SetStretchBltMode(dc, HALFTONE);
  SetBrushOrgEx(dc, 0, 0, nullptr);
  StretchDIBits(dc, left, top, width, height, 0, 0, frame.width, frame.height,
                frame.pixels.data(), &source, DIB_RGB_COLORS, SRCCOPY);
}

void draw_button(HDC dc, const RECT& box, const std::wstring& text) {
  RECT frame = box;
  DrawFrameControl(dc, &frame, DFC_BUTTON, DFCS_BUTTONPUSH);
  if (text.empty()) {
    return;
  }
  SetBkMode(dc, TRANSPARENT);
  SetTextColor(dc, GetSysColor(COLOR_BTNTEXT));
  RECT label = box;
  DrawTextW(dc, text.c_str(), -1, &label,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
}

// The trackbars are redrawn instead of captured, so the clock and the slider
// follow playback in the preview. The shapes are deliberately plain: at
// thumbnail size only the groove and the thumb position are readable.
void draw_slider(HDC dc, const RECT& box, int value, int range) {
  const int height = box.bottom - box.top;
  const int width = box.right - box.left;
  if (height <= 0 || width <= 0) {
    return;
  }
  const int middle = box.top + height / 2;
  RECT groove{box.left + 2, middle - 2, box.right - 2, middle + 2};
  if (groove.right > groove.left) {
    FillRect(dc, &groove, GetSysColorBrush(COLOR_BTNSHADOW));
  }
  const int span = std::max(1, width - 12);
  const int limit = std::max(1, range);
  const int clamped = std::min(std::max(value, 0), limit);
  const int thumb_x = box.left + 6 + span * clamped / limit;
  RECT thumb{thumb_x - 5, middle - 10, thumb_x + 5, middle + 10};
  FillRect(dc, &thumb, GetSysColorBrush(COLOR_BTNFACE));
  DrawEdge(dc, &thumb, EDGE_RAISED, BF_RECT);
}

}  // namespace

WidgetLayout compute_widget_layout(int client_width, int client_height) {
  WidgetLayout layout;
  const int controls_y = std::max(80, client_height - 92);
  layout.video = {12, 12, 12 + std::max(100, client_width - 24),
                  12 + std::max(60, controls_y - 20)};
  layout.open_button = {12, controls_y, 92, controls_y + 28};
  layout.play_button = {100, controls_y, 180, controls_y + 28};
  layout.stop_button = {188, controls_y, 268, controls_y + 28};
  layout.timeline = {280, controls_y, 280 + std::max(120, client_width - 500),
                     controls_y + 28};
  const int label_left = std::max(410, client_width - 210);
  // The clock shares the row with the timeline and owns everything to the right
  // of it: a fixed 108px box clipped "软件解码 · 00:01 / 00:30".
  layout.time_label = {label_left, controls_y,
                       std::max(label_left + 108, client_width - 12),
                       controls_y + 28};
  layout.volume = {12, controls_y + 36, 12 + std::max(120, client_width - 24),
                   controls_y + 36 + 22};
  return layout;
}

WindowFrameCache::~WindowFrameCache() {
  if (dc_ != nullptr) {
    if (previous_font_ != nullptr) {
      SelectObject(dc_, previous_font_);
    }
    if (bitmap_ != nullptr) {
      DeleteObject(bitmap_);
    }
    DeleteDC(dc_);
  }
}

bool WindowFrameCache::ensure_surface(int width, int height) {
  if (dc_ != nullptr) {
    if (previous_font_ != nullptr) {
      SelectObject(dc_, previous_font_);
      previous_font_ = nullptr;
    }
    if (bitmap_ != nullptr) {
      SelectObject(dc_, nullptr);
      DeleteObject(bitmap_);
      bitmap_ = nullptr;
    }
    DeleteDC(dc_);
    dc_ = nullptr;
  }
  bits_ = nullptr;
  bitmap_ = create_section(width, height, &bits_);
  if (bitmap_ == nullptr || bits_ == nullptr) {
    if (bitmap_ != nullptr) {
      DeleteObject(bitmap_);
      bitmap_ = nullptr;
    }
    return false;
  }
  dc_ = CreateCompatibleDC(nullptr);
  if (dc_ == nullptr) {
    DeleteObject(bitmap_);
    bitmap_ = nullptr;
    return false;
  }
  SelectObject(dc_, bitmap_);
  font_ = static_cast<HFONT>(GetStockObject(DEFAULT_GUI_FONT));
  previous_font_ = SelectObject(dc_, font_);
  SetBkMode(dc_, TRANSPARENT);
  geometry_.frame_width = width;
  geometry_.frame_height = height;
  return true;
}

bool WindowFrameCache::configure(HWND window, const WindowGeometry& geometry) {
  if (geometry.frame_width <= 0 || geometry.frame_height <= 0 ||
      geometry.client_width <= 0 || geometry.client_height <= 0) {
    return false;
  }
  const bool unchanged =
      bitmap_ != nullptr && geometry.frame_width == geometry_.frame_width &&
      geometry.frame_height == geometry_.frame_height &&
      geometry.client_width == geometry_.client_width &&
      geometry.client_height == geometry_.client_height &&
      geometry.client_offset_x == geometry_.client_offset_x &&
      geometry.client_offset_y == geometry_.client_offset_y &&
      geometry.capture_width == geometry_.capture_width &&
      geometry.capture_height == geometry_.capture_height &&
      geometry.capture_offset_x == geometry_.capture_offset_x &&
      geometry.capture_offset_y == geometry_.capture_offset_y;
  if (unchanged) {
    return true;
  }
  if (!ensure_surface(geometry.frame_width, geometry.frame_height)) {
    return false;
  }
  geometry_ = geometry;
  layout_ = compute_widget_layout(geometry.client_width, geometry.client_height);
  // A new surface holds nothing, so the chrome has to be captured again.
  chrome_dirty_ = true;
  capture_chrome(window);
  return true;
}

void WindowFrameCache::capture_chrome(HWND window) {
  if (bitmap_ == nullptr || dc_ == nullptr) {
    return;
  }
  if (window == nullptr || IsIconic(window) != FALSE) {
    // Nothing to capture while minimized; stay dirty so a visible frame retries.
    chrome_dirty_ = true;
    return;
  }
  // PrintWindow paints the whole window rect at the DC origin and never touches
  // the invisible resize border. Capture at that size, then copy out only the
  // visible frame so no unpainted band survives into the composited bitmap.
  const int capture_width =
      std::max(geometry_.capture_width, geometry_.frame_width);
  const int capture_height =
      std::max(geometry_.capture_height, geometry_.frame_height);
  void* capture_bits = nullptr;
  HBITMAP capture = create_section(capture_width, capture_height, &capture_bits);
  HDC capture_dc = capture != nullptr ? CreateCompatibleDC(nullptr) : nullptr;
  if (capture == nullptr || capture_bits == nullptr || capture_dc == nullptr) {
    if (capture_dc != nullptr) {
      DeleteDC(capture_dc);
    }
    if (capture != nullptr) {
      DeleteObject(capture);
    }
    chrome_dirty_ = true;
    return;
  }
  HGDIOBJ previous = SelectObject(capture_dc, capture);
  BOOL printed = PrintWindow(window, capture_dc, PW_RENDERFULLCONTENT);
  if (printed == FALSE) {
    printed = PrintWindow(window, capture_dc, 0);
  }
  if (printed != FALSE) {
    // Clamp the source rect: a frame larger than the window rect would read
    // outside the capture and come back black.
    const int source_x = std::min(
        std::max(geometry_.capture_offset_x, 0),
        std::max(0, capture_width - geometry_.frame_width));
    const int source_y = std::min(
        std::max(geometry_.capture_offset_y, 0),
        std::max(0, capture_height - geometry_.frame_height));
    BitBlt(dc_, 0, 0, geometry_.frame_width, geometry_.frame_height, capture_dc,
           source_x, source_y, SRCCOPY);
  }
  SelectObject(capture_dc, previous);
  DeleteDC(capture_dc);
  DeleteObject(capture);
  if (printed == FALSE) {
    // Degrade to an empty title bar instead of uninitialised pixels.
    RECT all{0, 0, geometry_.frame_width, geometry_.frame_height};
    FillRect(dc_, &all, GetSysColorBrush(COLOR_ACTIVECAPTION));
  }
  chrome_dirty_ = printed == FALSE;
}

void WindowFrameCache::draw_client(const FrameComposeInput& input) {
  const int dx = geometry_.client_offset_x;
  const int dy = geometry_.client_offset_y;
  RECT client{dx, dy, dx + geometry_.client_width, dy + geometry_.client_height};
  FillRect(dc_, &client, GetSysColorBrush(COLOR_WINDOW));

  const platform::MediaFrame empty;
  const platform::MediaFrame& frame =
      input.frame != nullptr ? *input.frame : empty;
  draw_video(dc_, offset_rect(layout_.video, dx, dy), frame);

  draw_button(dc_, offset_rect(layout_.open_button, dx, dy), input.open_text);
  draw_button(dc_, offset_rect(layout_.play_button, dx, dy), input.play_text);
  draw_button(dc_, offset_rect(layout_.stop_button, dx, dy), input.stop_text);
  draw_slider(dc_, offset_rect(layout_.timeline, dx, dy), input.timeline_tick,
              1000);
  draw_slider(dc_, offset_rect(layout_.volume, dx, dy), input.volume_level, 100);

  if (!input.time_text.empty()) {
    RECT label = offset_rect(layout_.time_label, dx, dy);
    SetBkMode(dc_, TRANSPARENT);
    SetTextColor(dc_, GetSysColor(COLOR_WINDOWTEXT));
    DrawTextW(dc_, input.time_text.c_str(), -1, &label,
              DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
  }
}

bool WindowFrameCache::compose(const FrameComposeInput& input) {
  if (bitmap_ == nullptr || dc_ == nullptr) {
    return false;
  }
  // The client area is fully repainted, which also erases whatever the window
  // capture left there. Only the chrome region keeps the captured pixels.
  draw_client(input);
  make_opaque(bits_, geometry_.frame_width, geometry_.frame_height);
  return true;
}

HBITMAP WindowFrameCache::scaled_copy(int max_width, int max_height) const {
  if (bitmap_ == nullptr || dc_ == nullptr || max_width <= 0 ||
      max_height <= 0 || geometry_.frame_width <= 0 ||
      geometry_.frame_height <= 0) {
    return nullptr;
  }
  const double scale =
      std::min(static_cast<double>(max_width) / geometry_.frame_width,
               static_cast<double>(max_height) / geometry_.frame_height);
  const int width = std::max(1, static_cast<int>(geometry_.frame_width * scale));
  const int height =
      std::max(1, static_cast<int>(geometry_.frame_height * scale));
  void* bits = nullptr;
  HBITMAP scaled = create_section(width, height, &bits);
  if (scaled == nullptr || bits == nullptr) {
    if (scaled != nullptr) {
      DeleteObject(scaled);
    }
    return nullptr;
  }
  HDC target = CreateCompatibleDC(nullptr);
  if (target == nullptr) {
    DeleteObject(scaled);
    return nullptr;
  }
  HGDIOBJ previous = SelectObject(target, scaled);
  SetStretchBltMode(target, HALFTONE);
  SetBrushOrgEx(target, 0, 0, nullptr);
  StretchBlt(target, 0, 0, width, height, dc_, 0, 0, geometry_.frame_width,
             geometry_.frame_height, SRCCOPY);
  SelectObject(target, previous);
  DeleteDC(target);
  make_opaque(bits, width, height);
  return scaled;
}

}  // namespace apparch::ui
