cmake_minimum_required(VERSION 3.16)

project(apparch VERSION 0.2.0 LANGUAGES C CXX)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/lib")
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/lib")
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")

# Production builds symbolicate crash dumps by build id, so every build needs
# a stable identifier even when no debug info is installed on the user machine.
execute_process(
  COMMAND git rev-parse --short HEAD
  WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
  OUTPUT_VARIABLE APPARCH_BUILD_ID
  OUTPUT_STRIP_TRAILING_WHITESPACE
  ERROR_QUIET)
if(NOT APPARCH_BUILD_ID)
  set(APPARCH_BUILD_ID "unknown")
endif()
add_compile_definitions(APPARCH_BUILD_ID="${APPARCH_BUILD_ID}")

# windows.h defines min/max as macros unless NOMINMAX is set, which breaks
# every std::min/std::max in the Win32 UI and platform adapters under MSVC.
if(WIN32)
  add_compile_definitions(NOMINMAX)
endif()

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE RelWithDebInfo CACHE STRING "Build type" FORCE)
endif()

if(MSVC)
  # Chinese report strings are UTF-8 source literals; /utf-8 keeps MSVC from
  # interpreting them in the active code page. /Zi + /DEBUG keep PDBs so a
  # stripped release binary can still be symbolicated offline.
  add_compile_options(/W4 /WX /permissive- /EHsc /utf-8 /Zi)
  add_link_options(/DEBUG /INCREMENTAL:NO)
else()
  add_compile_options(-Wall -Wextra -Wpedantic -Werror)
  # Frame pointers make optimized stack walks reliable; the prefix map keeps
  # source paths stable across machines.
  add_compile_options(-fno-omit-frame-pointer)
  if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    add_compile_options("-fdebug-prefix-map=${CMAKE_SOURCE_DIR}=.")
  endif()
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_link_options(-Wl,--build-id=sha1)
  endif()
endif()

option(APPARCH_ENABLE_SANITIZERS "Enable ASan and UBSan for non-MSVC builds" OFF)
if(APPARCH_ENABLE_SANITIZERS AND NOT MSVC)
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
  add_link_options(-fsanitize=address,undefined)
endif()

# Crash capture/analysis is opt-in. Programs that do not need dumps should not
# pull in dbghelp, Crashpad or signal handlers through apparch_platform.
# The macro is normalized to 0/1 because `#if APPARCH_ENABLE_CRASH` treats a raw
# ON/OFF as an undefined identifier and therefore always evaluates to false.
option(APPARCH_ENABLE_CRASH "Build the crash capture/analysis library and tools" ON)
if(APPARCH_ENABLE_CRASH)
  add_compile_definitions(APPARCH_ENABLE_CRASH=1)
else()
  add_compile_definitions(APPARCH_ENABLE_CRASH=0)
endif()

# Hardware video decoding. 0 compiles the media source in software-only mode;
# the default tries DXVA and falls back. The runtime MediaSourceOptions can
# narrow this further, but cannot enable hardware when it is compiled out.
set(APPARCH_ENABLE_HW_DECODE "1" CACHE STRING
    "Enable DXVA hardware video decoding on Windows (0/1)")
set_property(CACHE APPARCH_ENABLE_HW_DECODE PROPERTY STRINGS "0" "1")
if(APPARCH_ENABLE_HW_DECODE)
  add_compile_definitions(APPARCH_ENABLE_HW_DECODE=1)
else()
  add_compile_definitions(APPARCH_ENABLE_HW_DECODE=0)
endif()

# Alternate backend switches (fmt/spdlog/nlohmann/zlib) are declared in
# src/foundation/CMakeLists.txt. Do not add option() calls for them here: that
# would create a BOOL cache entry which the subdirectory's
# `set(... CACHE STRING)` can no longer override, silently turning
# -DAPPARCH_FORMAT_BACKEND=ON into a no-op. Use =0 / =1 on the command line.

# std::thread needs pthread on POSIX; Threads::Threads is a no-op on Windows.
set(THREADS_PREFER_PTHREAD_FLAG ON)
find_package(Threads REQUIRED)

# Layers: foundation <- platform/domain <- application <- ui
add_subdirectory(src/foundation)
add_subdirectory(src/platform)
add_subdirectory(src/domain)
add_subdirectory(src/application)
add_subdirectory(src/ui)

add_executable(apparch_cli src/main.cpp)
target_link_libraries(apparch_cli PRIVATE apparch_ui apparch_foundation)
if(APPARCH_ENABLE_CRASH)
  target_link_libraries(apparch_cli PRIVATE apparch_crash)
endif()

# Lists the plugins dropped next to the executable, and doubles as a smoke test
# for the plugin ABI on a deployed machine.
add_executable(apparch_plugin_info tools/plugin_info_main.cpp)
target_link_libraries(apparch_plugin_info PRIVATE apparch_foundation)

# Desktop file manager. GUI on Windows, --list everywhere, so the file and path
# foundation APIs get exercised by a real program rather than only by tests.
# apparch_application is named explicitly because main.cpp uses FileBrowser
# directly instead of relying on it arriving through apparch_ui.
add_executable(apparch_files tools/file_manager_main.cpp)
target_link_libraries(apparch_files PRIVATE
  apparch_ui apparch_application apparch_foundation)

# Network console: GUI on Windows, --selftest everywhere. The self test drives
# TCP, UDP and named pipes in one process, so the communication stack is
# verified by a real program and not only by unit tests.
add_executable(apparch_net tools/net_main.cpp)
target_link_libraries(apparch_net PRIVATE
  apparch_ui apparch_application apparch_foundation)

# Desktop media player: GUI on Windows, --info everywhere for the decode path.
add_executable(apparch_player tools/media_player_main.cpp)
target_link_libraries(apparch_player PRIVATE
  apparch_ui apparch_application apparch_foundation)

# Browser front end: a small loopback HTTP server that renders NetView and
# forwards commands. Built on every platform, independent of the native GUI.
add_executable(apparch_web tools/web_main.cpp)
target_link_libraries(apparch_web PRIVATE
  apparch_ui apparch_application apparch_foundation)

enable_testing()
# One binary, one case registry, several translation units: a change to the
# player no longer recompiles every foundation test, and failures report the
# module they came from.
add_executable(apparch_tests
  tests/test_main.cpp
  tests/test_domain.cpp
  tests/test_foundation_core.cpp
  tests/test_foundation_text.cpp
  tests/test_foundation_system.cpp
  tests/test_foundation_diagnostics.cpp
  tests/test_application.cpp
  tests/test_platform.cpp
  tests/test_media_player.cpp
  tests/test_net.cpp
  tests/test_net_multi.cpp
  tests/test_http_stream.cpp
  tests/test_http2.cpp
  tests/test_websocket.cpp
  tests/test_proxy.cpp
  tests/test_discovery.cpp
  tests/test_turn.cpp
  tests/test_ice.cpp
  tests/test_quic.cpp
  tests/test_quic_tls.cpp
  tests/test_http3.cpp
  tests/test_http3_tls.cpp
  tests/test_mdns.cpp
  tests/test_http_transfer.cpp
  tests/test_network_watch.cpp
  tests/test_rtp.cpp
  tests/test_rtp_codec.cpp
  tests/test_srtp.cpp
  tests/test_jitter_buffer.cpp
  tests/test_net_player.cpp
  tests/test_net_media.cpp
  tests/test_remote_store.cpp
  tests/test_remote_store_server.cpp
  tests/test_dtls.cpp
  tests/test_dtls_srtp.cpp
  tests/test_sdp.cpp
  tests/test_webrtc.cpp
  tests/test_fuzz_stress.cpp
  tests/test_metrics_export.cpp
  tests/test_auth.cpp
  tests/test_web_auth.cpp
  tests/test_web_ui.cpp)
target_include_directories(apparch_tests PRIVATE "${CMAKE_SOURCE_DIR}/tests")
target_link_libraries(apparch_tests PRIVATE apparch_ui apparch_application apparch_foundation)
if(APPARCH_TLS_OPENSSL)
  # OpenSSL-only revocation tests generate CRLs at runtime; keep OpenSSL headers
  # out of the backend-agnostic suites and out of SChannel builds.
  find_package(OpenSSL QUIET)
  if(OpenSSL_FOUND)
    target_sources(apparch_tests PRIVATE tests/test_quic_tls_revocation.cpp)
    target_compile_definitions(apparch_tests PRIVATE APPARCH_TEST_TLS_OPENSSL=1)
    target_link_libraries(apparch_tests PRIVATE OpenSSL::SSL OpenSSL::Crypto)
  endif()
endif()
add_test(NAME apparch_unit_tests COMMAND apparch_tests)

# Plugins are MODULE libraries collected in one directory: dropping a library
# there is all a deployment needs to add a feature. The boundary they cross is
# the C ABI in plugin_abi.h; the fixtures below also link nothing, which proves
# the load path works without any host symbols.
set(APPARCH_PLUGIN_OUTPUT_DIR "${CMAKE_BINARY_DIR}/plugins")

# Fixtures for the plugin tests: one valid plugin, one with a mismatched ABI.
add_library(apparch_test_plugin MODULE tests/test_plugin.cpp)
add_library(apparch_test_bad_abi_plugin MODULE tests/test_plugin.cpp)
target_compile_definitions(apparch_test_bad_abi_plugin PRIVATE
  APPARCH_TEST_PLUGIN_BAD_ABI=1)

foreach(plugin_target
    apparch_test_plugin
    apparch_test_bad_abi_plugin)
  target_include_directories(${plugin_target} PRIVATE "${CMAKE_SOURCE_DIR}/src")
  # DLLs land in RUNTIME_OUTPUT_DIRECTORY on Windows while .so/.dylib use
  # LIBRARY_OUTPUT_DIRECTORY; point both at one directory so a single scan of
  # that folder sees every plugin.
  set_target_properties(${plugin_target} PROPERTIES
    LIBRARY_OUTPUT_DIRECTORY "${APPARCH_PLUGIN_OUTPUT_DIR}"
    RUNTIME_OUTPUT_DIRECTORY "${APPARCH_PLUGIN_OUTPUT_DIR}")
endforeach()

add_dependencies(apparch_tests
  apparch_test_plugin apparch_test_bad_abi_plugin)
target_compile_definitions(apparch_tests PRIVATE
  APPARCH_TEST_PLUGIN_PATH="$<TARGET_FILE:apparch_test_plugin>"
  APPARCH_TEST_BAD_PLUGIN_PATH="$<TARGET_FILE:apparch_test_bad_abi_plugin>")

if(APPARCH_ENABLE_CRASH)
  # Dump analyzer: apparch_crash_report <dump.dmp> writes text + HTML.
  add_executable(apparch_crash_report tools/crash_report_main.cpp)
  target_link_libraries(apparch_crash_report PRIVATE apparch_crash apparch_foundation)

  if(WIN32 OR CMAKE_SYSTEM_NAME STREQUAL "Linux")
    # The fixture crashes on purpose; the test analyzes the dump it produces.
    add_executable(apparch_crash_fixture tests/crash_fixture.cpp)
    target_link_libraries(apparch_crash_fixture PRIVATE apparch_crash apparch_foundation)

    add_executable(apparch_crash_tests tests/test_crash.cpp)
    target_link_libraries(apparch_crash_tests PRIVATE apparch_crash apparch_foundation)
    add_dependencies(apparch_crash_tests apparch_crash_fixture)
    add_test(NAME apparch_crash_tests COMMAND apparch_crash_tests)
  endif()
endif()

# Symbol archive for crash analysis. CI uploads this directory next to the
# binaries; local developers can run `cmake --build <dir> --target
# apparch_symbols` to reproduce the same manifest.
add_custom_target(apparch_symbols
  COMMAND "${CMAKE_COMMAND}"
          "-DAPPARCH_BUILD_DIR=${CMAKE_BINARY_DIR}"
          "-DAPPARCH_BUILD_ID=${APPARCH_BUILD_ID}"
          -P "${CMAKE_SOURCE_DIR}/scripts/collect-symbols.cmake"
  WORKING_DIRECTORY "${CMAKE_BINARY_DIR}"
  COMMENT "Collecting debug symbols and writing symbols/manifest.json"
  VERBATIM)

set(APPARCH_SYMBOL_DEPENDENCIES apparch_cli apparch_files apparch_player apparch_net
    apparch_tests)
if(TARGET apparch_crash_report)
  list(APPEND APPARCH_SYMBOL_DEPENDENCIES apparch_crash_report)
endif()
if(TARGET apparch_crash_fixture)
  list(APPEND APPARCH_SYMBOL_DEPENDENCIES apparch_crash_fixture)
endif()
if(TARGET apparch_crash_tests)
  list(APPEND APPARCH_SYMBOL_DEPENDENCIES apparch_crash_tests)
endif()
add_dependencies(apparch_symbols ${APPARCH_SYMBOL_DEPENDENCIES})
