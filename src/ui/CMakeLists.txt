# The view layer has one source file per toolkit, picked at configure time.
# Only the Win32 view exists today; everything else falls back to a stub so the
# whole project still builds on Linux, macOS and Android.
if(WIN32)
  set(APPARCH_UI_SOURCE
    win32/file_manager_win32.cpp
    win32/tools.cpp
    win32/media_player_win32.cpp
    win32/window_frame_cache.cpp
    win32/net_console_win32.cpp
  )
else()
  set(APPARCH_UI_SOURCE null/file_manager_null.cpp)
endif()

# The browser front end is toolkit-independent and available on every platform;
# Win32 additionally keeps the native views for the existing executables.
set(APPARCH_UI_SOURCE
  ${APPARCH_UI_SOURCE}
  web/web_console.cpp
)

add_library(apparch_ui STATIC ${APPARCH_UI_SOURCE})

target_include_directories(apparch_ui PUBLIC "${CMAKE_SOURCE_DIR}/src")
target_link_libraries(apparch_ui PUBLIC apparch_application)

if(WIN32)
  # The Win32 view talks to the common controls and user32 directly, so those
  # import libraries stay a private implementation detail of this layer.
  target_compile_definitions(apparch_ui PRIVATE UNICODE _UNICODE WIN32_LEAN_AND_MEAN)
  target_link_libraries(apparch_ui PRIVATE
    comctl32 comdlg32 gdi32 user32
    d3d11 dxgi d3dcompiler dwmapi
  )
endif()
