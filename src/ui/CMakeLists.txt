add_library(apparch_ui INTERFACE)

target_include_directories(apparch_ui INTERFACE "${CMAKE_SOURCE_DIR}/src")
target_link_libraries(apparch_ui INTERFACE apparch_application)
