# TLS is optional and selected like the other foundation backends. "auto"
# enables OpenSSL when CMake can find it and otherwise compiles the explicit
# failure adapter; "0"/"none" force the adapter even when OpenSSL is present.
set(APPARCH_TLS_BACKEND "auto" CACHE STRING
    "TLS backend: auto, none/0, or openssl/1")
set_property(CACHE APPARCH_TLS_BACKEND PROPERTY STRINGS "auto" "none" "openssl" "0" "1")

if(APPARCH_TLS_BACKEND STREQUAL "auto")
  find_package(OpenSSL QUIET)
  if(OpenSSL_FOUND)
    set(APPARCH_TLS_ENABLED 1)
  else()
    set(APPARCH_TLS_ENABLED 0)
  endif()
elseif(APPARCH_TLS_BACKEND STREQUAL "openssl" OR APPARCH_TLS_BACKEND STREQUAL "1")
  find_package(OpenSSL REQUIRED)
  set(APPARCH_TLS_ENABLED 1)
else()
  set(APPARCH_TLS_ENABLED 0)
endif()

if(APPARCH_TLS_ENABLED)
  set(APPARCH_TLS_SOURCE detail/tls_openssl.cpp)
else()
  set(APPARCH_TLS_SOURCE detail/tls_null.cpp)
endif()

add_library(apparch_platform STATIC
  file_kv_store.cpp
  store_factory.cpp
  http.cpp
  socket.cpp
  ${APPARCH_TLS_SOURCE}
  media_source.cpp
  audio_output.cpp
)

target_include_directories(apparch_platform PUBLIC "${CMAKE_SOURCE_DIR}/src")
target_link_libraries(apparch_platform PUBLIC apparch_foundation)
target_compile_definitions(apparch_platform PUBLIC
  APPARCH_TLS_BACKEND=${APPARCH_TLS_ENABLED})

if(APPARCH_TLS_ENABLED)
  # PRIVATE: OpenSSL types never appear in a public header or ABI.
  target_link_libraries(apparch_platform PRIVATE OpenSSL::SSL OpenSSL::Crypto)
endif()

# Winsock lives in ws2_32 on Windows; POSIX sockets are in libc.
if(WIN32)
  target_link_libraries(apparch_platform PRIVATE
    advapi32
    ws2_32
    mf mfplat mfreadwrite mfuuid
    d3d11 dxgi
    mmdevapi ole32
  )
endif()

option(APPARCH_WITH_SQLITE "Build the SQLite adapter in the platform layer" OFF)
if(APPARCH_WITH_SQLITE)
  find_package(SQLite3 REQUIRED)
  target_sources(apparch_platform PRIVATE sqlite_kv_store.cpp)
  target_link_libraries(apparch_platform PUBLIC SQLite::SQLite3)
  target_compile_definitions(apparch_platform PUBLIC APPARCH_HAS_SQLITE=1)
endif()

# Crash capture/analysis is a separate opt-in library. Ordinary programs that
# link apparch_platform for storage must not inherit dbghelp, Crashpad or the
# signal handlers.
if(APPARCH_ENABLE_CRASH)
  set(APPARCH_CRASH_BACKEND "0" CACHE STRING
      "Crash backend: 0=builtin (Windows minidump), 1=crashpad")
  set_property(CACHE APPARCH_CRASH_BACKEND PROPERTY STRINGS "0" "1")

  if(APPARCH_CRASH_BACKEND STREQUAL "1")
    set(APPARCH_CRASH_HANDLER_SOURCE crash_handler_crashpad.cpp)
  elseif(WIN32)
    set(APPARCH_CRASH_HANDLER_SOURCE crash_handler_windows.cpp)
  elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    set(APPARCH_CRASH_HANDLER_SOURCE crash_handler_linux.cpp)
  else()
    set(APPARCH_CRASH_HANDLER_SOURCE crash_handler_null.cpp)
  endif()

  if(WIN32)
    set(APPARCH_CRASH_ANALYZER_SOURCE crash_analyzer_windows.cpp)
  elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    set(APPARCH_CRASH_ANALYZER_SOURCE crash_analyzer_linux.cpp)
  else()
    set(APPARCH_CRASH_ANALYZER_SOURCE crash_analyzer_null.cpp)
  endif()

  add_library(apparch_crash STATIC
    crash_files.cpp
    crash_report.cpp
    ${APPARCH_CRASH_HANDLER_SOURCE}
    ${APPARCH_CRASH_ANALYZER_SOURCE}
  )

  target_include_directories(apparch_crash PUBLIC "${CMAKE_SOURCE_DIR}/src")
  target_link_libraries(apparch_crash PUBLIC apparch_foundation)
  target_compile_definitions(apparch_crash PUBLIC
    APPARCH_CRASH_BACKEND=${APPARCH_CRASH_BACKEND})

  if(WIN32)
    # MiniDumpWriteDump / MiniDumpReadDumpStream / StackWalk64 / symbol handler.
    target_link_libraries(apparch_crash PRIVATE dbghelp)
  endif()

  if(APPARCH_CRASH_BACKEND STREQUAL "1")
    find_package(crashpad CONFIG REQUIRED)
    # Conan's CMakeDeps names the target after the recipe component
    # (crashpad::client); upstream exports crashpad::crashpad_client.
    if(TARGET crashpad::client)
      set(APPARCH_CRASHPAD_TARGET crashpad::client)
    elseif(TARGET crashpad::crashpad_client)
      set(APPARCH_CRASHPAD_TARGET crashpad::crashpad_client)
    else()
      message(FATAL_ERROR
        "crashpad was found but exposes neither crashpad::client nor "
        "crashpad::crashpad_client")
    endif()
    target_link_libraries(apparch_crash PRIVATE ${APPARCH_CRASHPAD_TARGET})
  endif()
endif()
