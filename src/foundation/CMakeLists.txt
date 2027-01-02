# Backend switches. Declared here and nowhere else: the root CMakeLists must not
# also call option() on these names, because option() creates a BOOL cache entry
# and a later `set(... CACHE STRING)` silently keeps it, which made
# `-DAPPARCH_LOG_BACKEND=ON` a no-op. Values are normalized to 0/1 so both
# `if(...)` below and `#if X == 1` in the C++ sources agree.
set(APPARCH_LOG_BACKEND "0" CACHE STRING
    "Logging backend: 0=builtin (fprintf), 1=spdlog")
set(APPARCH_JSON_BACKEND "0" CACHE STRING
    "JSON backend: 0=builtin (C++17), 1=nlohmann/json")
set(APPARCH_COMPRESS_BACKEND "0" CACHE STRING
    "Compression backend: 0=none (kNotConfigured), 1=zlib")
set(APPARCH_BROTLI_BACKEND "0" CACHE STRING
    "Brotli backend: 0=none (kNotConfigured), 1=libbrotli (enc+dec)")
set(APPARCH_FORMAT_BACKEND "0" CACHE STRING
    "Formatting backend: 0=builtin (C++17), 1=fmt")

foreach(_backend
    APPARCH_LOG_BACKEND
    APPARCH_JSON_BACKEND
    APPARCH_COMPRESS_BACKEND
    APPARCH_BROTLI_BACKEND
    APPARCH_FORMAT_BACKEND)
  set_property(CACHE ${_backend} PROPERTY STRINGS "0" "1")
  # Accepts 0/1, ON/OFF and TRUE/FALSE alike.
  if(${_backend})
    set(${_backend}_VALUE 1)
  else()
    set(${_backend}_VALUE 0)
  endif()
endforeach()

if(APPARCH_LOG_BACKEND_VALUE)
  set(APPARCH_LOG_SOURCE diagnostics/log_spdlog.cpp)
else()
  set(APPARCH_LOG_SOURCE diagnostics/log_builtin.cpp)
endif()

if(APPARCH_JSON_BACKEND_VALUE)
  set(APPARCH_JSON_SOURCE text/json_nlohmann.cpp)
else()
  set(APPARCH_JSON_SOURCE text/json.cpp)
endif()

if(APPARCH_COMPRESS_BACKEND_VALUE)
  find_package(ZLIB REQUIRED)
  set(APPARCH_COMPRESS_SOURCE text/compress_zlib.cpp)
else()
  set(APPARCH_COMPRESS_SOURCE text/compress.cpp)
endif()

# The brotli backend is independent of the zlib one: it only adds the brotli
# format and never changes how the zlib formats behave.
if(APPARCH_BROTLI_BACKEND_VALUE)
  find_path(BROTLI_INCLUDE_DIR brotli/decode.h)
  find_library(BROTLI_COMMON_LIBRARY NAMES brotlicommon brotlicommon-static)
  find_library(BROTLI_DEC_LIBRARY NAMES brotlidec brotlidec-static)
  find_library(BROTLI_ENC_LIBRARY NAMES brotlienc brotlienc-static)
  if(NOT BROTLI_INCLUDE_DIR OR NOT BROTLI_COMMON_LIBRARY OR
     NOT BROTLI_DEC_LIBRARY OR NOT BROTLI_ENC_LIBRARY)
    message(FATAL_ERROR "APPARCH_BROTLI_BACKEND=1 requires libbrotlienc, "
        "libbrotlidec and libbrotlicommon (set BROTLI_INCLUDE_DIR, "
        "BROTLI_ENC_LIBRARY, BROTLI_DEC_LIBRARY, BROTLI_COMMON_LIBRARY)")
  endif()
  set(APPARCH_BROTLI_SOURCE text/compress_brotli.cpp)
else()
  set(APPARCH_BROTLI_SOURCE text/compress_brotli_stub.cpp)
endif()

# Sources are grouped by the category directories defined in FOUNDATION.md.
add_library(apparch_foundation STATIC
  ${APPARCH_LOG_SOURCE}
  diagnostics/log_registry.cpp
  diagnostics/metrics.cpp
  diagnostics/metrics_export.cpp
  text/format.cpp
  text/json_common.cpp
  text/glob.cpp
  text/checksum.cpp
  text/aes.cpp
  text/unicode.cpp
  text/regex.cpp
  ${APPARCH_COMPRESS_SOURCE}
  ${APPARCH_BROTLI_SOURCE}
  text/decompress_stream.cpp
  text/deflate_stream.cpp
  ${APPARCH_JSON_SOURCE}
  text/string.cpp
  system/path.cpp
  system/process.cpp
  system/command_line.cpp
  system/thread.cpp
  system/config.cpp
  system/id.cpp
  system/time.cpp
  system/file.cpp
  system/file_watch.cpp
  system/mmap.cpp
  system/random.cpp
  system/error_text.cpp
  system/shared_library.cpp
  system/plugin.cpp
)

target_include_directories(apparch_foundation PUBLIC "${CMAKE_SOURCE_DIR}/src")

# Plugins may link this library statically (see FOUNDATION.md), and a MODULE
# must be built from position-independent objects on Linux/MinGW. Without this
# the failure only shows up later, as "recompile with -fPIC" at plugin link
# time. MSVC has no equivalent flag and ignores the property.
set_target_properties(apparch_foundation PROPERTIES POSITION_INDEPENDENT_CODE ON)

# std::thread in thread.cpp needs pthread on POSIX. PUBLIC so consumers that
# use Event/std::thread through our headers pick up the link flag too.
target_link_libraries(apparch_foundation PUBLIC Threads::Threads)

# dlopen/dlsym live in libdl on glibc older than 2.34; CMAKE_DL_LIBS is empty
# on Windows, where the loader is part of kernel32.
if(CMAKE_DL_LIBS)
  target_link_libraries(apparch_foundation PUBLIC ${CMAKE_DL_LIBS})
endif()

# RtlGenRandom in system/random.cpp lives in advapi32. PUBLIC because plugins
# link this static library into their own module and need the same symbols.
if(WIN32)
  target_link_libraries(apparch_foundation PUBLIC advapi32)
endif()

if(APPARCH_LOG_BACKEND_VALUE)
  find_package(spdlog CONFIG REQUIRED)
  target_link_libraries(apparch_foundation PRIVATE spdlog::spdlog)
endif()

if(APPARCH_FORMAT_BACKEND_VALUE)
  # Try CONFIG first, then fall back to basic find_package
  find_package(fmt CONFIG QUIET)
  if(NOT fmt_FOUND)
    find_package(fmt REQUIRED)
  endif()
  target_link_libraries(apparch_foundation PRIVATE fmt::fmt)
endif()

if(APPARCH_JSON_BACKEND_VALUE)
  find_package(nlohmann_json CONFIG REQUIRED)
  target_link_libraries(apparch_foundation PRIVATE nlohmann_json::nlohmann_json)
endif()

if(APPARCH_COMPRESS_BACKEND_VALUE)
  target_link_libraries(apparch_foundation PRIVATE ZLIB::ZLIB)
endif()

if(APPARCH_BROTLI_BACKEND_VALUE)
  target_include_directories(apparch_foundation PRIVATE ${BROTLI_INCLUDE_DIR})
  # Link order matters for static archives: enc/dec reference symbols in
  # common, so common must come last.
  target_link_libraries(apparch_foundation PRIVATE
    ${BROTLI_ENC_LIBRARY} ${BROTLI_DEC_LIBRARY} ${BROTLI_COMMON_LIBRARY})
endif()

# Numeric values only: format.cpp tests `APPARCH_FORMAT_BACKEND == 1` in a
# preprocessor expression, where a leftover ON/OFF would be an undefined
# identifier (evaluates to 0) and quietly select the builtin implementation.
target_compile_definitions(apparch_foundation PRIVATE
  APPARCH_FORMAT_BACKEND=${APPARCH_FORMAT_BACKEND_VALUE}
  APPARCH_JSON_BACKEND=${APPARCH_JSON_BACKEND_VALUE}
  APPARCH_COMPRESS_BACKEND=${APPARCH_COMPRESS_BACKEND_VALUE}
  APPARCH_BROTLI_BACKEND=${APPARCH_BROTLI_BACKEND_VALUE})
