add_library(apparch_application STATIC
  workspace.cpp
  kv_note_repository.cpp
  file_browser.cpp
  media_player.cpp
  net_console.cpp
  net_console_config.cpp
  auth.cpp
)

target_include_directories(apparch_application PUBLIC "${CMAKE_SOURCE_DIR}/src")
target_link_libraries(apparch_application
  PUBLIC apparch_domain
  PUBLIC apparch_platform
  PUBLIC apparch_foundation
)
