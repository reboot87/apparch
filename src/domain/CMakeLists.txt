add_library(apparch_domain STATIC
  net/protocol.cpp
  net/fragment.cpp
)

target_include_directories(apparch_domain PUBLIC "${CMAKE_SOURCE_DIR}/src")
target_link_libraries(apparch_domain PUBLIC apparch_foundation)
