set(APPARCH_LOG_BACKEND "0" CACHE STRING
    "Logging backend: 0=builtin (fprintf), 1=spdlog")
set_property(CACHE APPARCH_LOG_BACKEND PROPERTY STRINGS "0" "1")

if(APPARCH_LOG_BACKEND STREQUAL "1")
  set(APPARCH_LOG_SOURCE log_spdlog.cpp)
else()
  set(APPARCH_LOG_SOURCE log_builtin.cpp)
endif()

set(APPARCH_JSON_BACKEND "0" CACHE STRING
    "JSON backend: 0=builtin (C++17), 1=nlohmann/json")
set_property(CACHE APPARCH_JSON_BACKEND PROPERTY STRINGS "0" "1")

if(APPARCH_JSON_BACKEND STREQUAL "1")
  set(APPARCH_JSON_SOURCE json_nlohmann.cpp)
else()
  set(APPARCH_JSON_SOURCE json.cpp)
endif()

add_library(apparch_foundation STATIC
  ${APPARCH_LOG_SOURCE}
  format.cpp
  json_common.cpp
  ${APPARCH_JSON_SOURCE}
  string.cpp
  path.cpp
  process.cpp
  thread.cpp
  config.cpp
  id.cpp
  time.cpp
  file.cpp
)

target_include_directories(apparch_foundation PUBLIC "${CMAKE_SOURCE_DIR}/src")
# std::thread in thread.cpp needs pthread on POSIX. PUBLIC so consumers that
# use Event/std::thread through our headers pick up the link flag too.
target_link_libraries(apparch_foundation PUBLIC Threads::Threads)

if(APPARCH_LOG_BACKEND STREQUAL "1")
  find_package(spdlog CONFIG REQUIRED)
  target_link_libraries(apparch_foundation PRIVATE spdlog::spdlog)
endif()

set(APPARCH_FORMAT_BACKEND "0" CACHE STRING
    "Formatting backend: 0=builtin (C++17), 1=fmt")
set_property(CACHE APPARCH_FORMAT_BACKEND PROPERTY STRINGS "0" "1")

if(APPARCH_FORMAT_BACKEND STREQUAL "1")
  # Try CONFIG first, then fall back to basic find_package
  find_package(fmt CONFIG QUIET)
  if(NOT fmt_FOUND)
    find_package(fmt REQUIRED)
  endif()
  target_link_libraries(apparch_foundation PRIVATE fmt::fmt)
endif()

if(APPARCH_JSON_BACKEND STREQUAL "1")
  find_package(nlohmann_json CONFIG REQUIRED)
  target_link_libraries(apparch_foundation PRIVATE nlohmann_json::nlohmann_json)
endif()

target_compile_definitions(apparch_foundation PRIVATE
  APPARCH_FORMAT_BACKEND=${APPARCH_FORMAT_BACKEND}
  APPARCH_JSON_BACKEND=${APPARCH_JSON_BACKEND})
