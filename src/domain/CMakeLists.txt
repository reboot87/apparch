add_library(apparch_domain INTERFACE)

target_include_directories(apparch_domain INTERFACE "${CMAKE_SOURCE_DIR}/src")
target_link_libraries(apparch_domain INTERFACE apparch_foundation)
