add_library(apparch_platform STATIC
  file_kv_store.cpp
  store_factory.cpp
)

target_include_directories(apparch_platform PUBLIC "${CMAKE_SOURCE_DIR}/src")
target_link_libraries(apparch_platform PUBLIC apparch_foundation)

option(APPARCH_WITH_SQLITE "Build the SQLite adapter in the platform layer" OFF)
if(APPARCH_WITH_SQLITE)
  find_package(SQLite3 REQUIRED)
  target_sources(apparch_platform PRIVATE sqlite_kv_store.cpp)
  target_link_libraries(apparch_platform PUBLIC SQLite::SQLite3)
  target_compile_definitions(apparch_platform PUBLIC APPARCH_HAS_SQLITE=1)
endif()
