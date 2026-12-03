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

if(MSVC)
  # Chinese report strings are UTF-8 source literals; /utf-8 keeps MSVC from
  # interpreting them in the active code page.
  add_compile_options(/W4 /WX /permissive- /EHsc /utf-8)
else()
  add_compile_options(-Wall -Wextra -Wpedantic -Werror)
endif()

option(APPARCH_ENABLE_SANITIZERS "Enable ASan and UBSan for non-MSVC builds" OFF)
if(APPARCH_ENABLE_SANITIZERS AND NOT MSVC)
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
  add_link_options(-fsanitize=address,undefined)
endif()

# Layers: foundation <- platform/domain <- application <- ui
add_subdirectory(src/foundation)
add_subdirectory(src/platform)
add_subdirectory(src/domain)
add_subdirectory(src/application)
add_subdirectory(src/ui)

add_executable(apparch_cli src/main.cpp)
target_link_libraries(apparch_cli PRIVATE apparch_ui apparch_foundation)

# Dump analyzer: apparch_crash_report <dump.dmp> writes text + HTML.
add_executable(apparch_crash_report tools/crash_report_main.cpp)
target_link_libraries(apparch_crash_report PRIVATE apparch_platform apparch_foundation)

enable_testing()
add_executable(apparch_tests tests/test_core.cpp)
target_link_libraries(apparch_tests PRIVATE apparch_application apparch_foundation)
add_test(NAME apparch_unit_tests COMMAND apparch_tests)

if(WIN32 OR CMAKE_SYSTEM_NAME STREQUAL "Linux")
  # The fixture crashes on purpose; the test analyzes the dump it produces.
  add_executable(apparch_crash_fixture tests/crash_fixture.cpp)
  target_link_libraries(apparch_crash_fixture PRIVATE apparch_platform apparch_foundation)
  if(MSVC)
    target_compile_options(apparch_crash_fixture PRIVATE /Zi)
    target_link_options(apparch_crash_fixture PRIVATE /DEBUG)
  else()
    target_compile_options(apparch_crash_fixture PRIVATE -g)
  endif()

  add_executable(apparch_crash_tests tests/test_crash.cpp)
  target_link_libraries(apparch_crash_tests PRIVATE apparch_platform apparch_foundation)
  add_dependencies(apparch_crash_tests apparch_crash_fixture)
  add_test(NAME apparch_crash_tests COMMAND apparch_crash_tests)
endif()
