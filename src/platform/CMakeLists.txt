# TLS is optional and selected like the other foundation backends. "auto"
# uses the OS-native SChannel on Windows (no external library, works for every
# MSVC target architecture) and OpenSSL elsewhere when CMake can find it.
# "0"/"none" force the explicit failure adapter; "1" is the historical alias
# for OpenSSL.
set(APPARCH_TLS_BACKEND "auto" CACHE STRING
    "TLS backend: auto, none/0, openssl/1, or schannel")
set_property(CACHE APPARCH_TLS_BACKEND PROPERTY STRINGS
             "auto" "none" "openssl" "schannel" "0" "1")

set(APPARCH_TLS_ENABLED 0)
set(APPARCH_TLS_OPENSSL 0)
set(APPARCH_TLS_SCHANNEL 0)

if(APPARCH_TLS_BACKEND STREQUAL "auto")
  if(WIN32)
    set(APPARCH_TLS_SCHANNEL 1)
  else()
    find_package(OpenSSL QUIET)
    if(OpenSSL_FOUND)
      set(APPARCH_TLS_OPENSSL 1)
    endif()
  endif()
elseif(APPARCH_TLS_BACKEND STREQUAL "openssl" OR APPARCH_TLS_BACKEND STREQUAL "1")
  find_package(OpenSSL REQUIRED)
  set(APPARCH_TLS_OPENSSL 1)
elseif(APPARCH_TLS_BACKEND STREQUAL "schannel")
  if(NOT WIN32)
    message(FATAL_ERROR "APPARCH_TLS_BACKEND=schannel requires Windows")
  endif()
  set(APPARCH_TLS_SCHANNEL 1)
endif()

if(APPARCH_TLS_SCHANNEL)
  set(APPARCH_TLS_ENABLED 1)
  set(APPARCH_TLS_SOURCE detail/tls_schannel.cpp)
elseif(APPARCH_TLS_OPENSSL)
  set(APPARCH_TLS_ENABLED 1)
  set(APPARCH_TLS_SOURCE detail/tls_openssl.cpp)
else()
  set(APPARCH_TLS_SOURCE detail/tls_null.cpp)
endif()
# Expose the resolved backend to the root CMakeLists so OpenSSL-only test
# translation units can be compiled/linked conditionally.
set(APPARCH_TLS_OPENSSL ${APPARCH_TLS_OPENSSL} PARENT_SCOPE)

# DTLS needs OpenSSL's DTLS state machine. SChannel and no-TLS builds link the
# explicit-failure adapter so callers get kNotConfigured instead of plaintext.
if(APPARCH_TLS_OPENSSL)
  set(APPARCH_DTLS_SOURCE dtls_openssl.cpp)
  set(APPARCH_QUIC_TLS_SOURCE quic_tls_openssl.cpp)
else()
  set(APPARCH_DTLS_SOURCE dtls_null.cpp)
  set(APPARCH_QUIC_TLS_SOURCE quic_tls_null.cpp)
endif()

add_library(apparch_platform STATIC
  file_kv_store.cpp
  store_factory.cpp
  discovery.cpp
  ice.cpp
  mdns.cpp
  http.cpp
  http2_hpack.cpp
  http2.cpp
  http_transfer.cpp
  websocket.cpp
  quic_crypto.cpp
  quic.cpp
  quic_tls_params.cpp
  ${APPARCH_QUIC_TLS_SOURCE}
  qpack.cpp
  http3.cpp
  http3_tls.cpp
  network_watch.cpp
  net_media.cpp
  rtp.cpp
  rtp_codec.cpp
  srtp.cpp
  sdp.cpp
  dtls_srtp.cpp
  webrtc.cpp
  jitter_buffer.cpp
  net_player.cpp
  proxy.cpp
  remote_store.cpp
  remote_store_server.cpp
  socket.cpp
  secret_store.cpp
  ${APPARCH_TLS_SOURCE}
  ${APPARCH_DTLS_SOURCE}
  media_source.cpp
  audio_output.cpp
)

target_include_directories(apparch_platform PUBLIC "${CMAKE_SOURCE_DIR}/src")
target_link_libraries(apparch_platform PUBLIC apparch_foundation)
target_compile_definitions(apparch_platform PUBLIC
  APPARCH_TLS_BACKEND=${APPARCH_TLS_ENABLED})

if(APPARCH_TLS_OPENSSL)
  # PRIVATE: OpenSSL types never appear in a public header or ABI.
  target_link_libraries(apparch_platform PRIVATE OpenSSL::SSL OpenSSL::Crypto)
elseif(APPARCH_TLS_SCHANNEL)
  # SSPI handshake/record APIs; crypt32 is linked for every Windows build
  # below because the secret store uses DPAPI too.
  target_link_libraries(apparch_platform PRIVATE secur32)
endif()

# Winsock lives in ws2_32 on Windows; POSIX sockets are in libc.
if(WIN32)
  target_link_libraries(apparch_platform PRIVATE
    advapi32
    crypt32
    iphlpapi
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
