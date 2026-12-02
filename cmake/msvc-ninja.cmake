set(CMAKE_SYSTEM_NAME Windows)

set(CMAKE_C_COMPILER cl)
set(CMAKE_CXX_COMPILER cl)

# vcvarsall.bat sets these; pass them explicitly so CMake does not need to
# discover the Windows SDK tools through the registry.
if(DEFINED ENV{WindowsSdkDir} AND NOT "$ENV{WindowsSdkDir}" STREQUAL "")
  file(TO_CMAKE_PATH "$ENV{WindowsSdkDir}" _sdk_dir)
  file(TO_CMAKE_PATH "$ENV{WindowsSDKVersion}" _sdk_ver)
  string(REGEX REPLACE "[/\\\\]+$" "" _sdk_ver "${_sdk_ver}")
  if(NOT "$ENV{WindowsSDKVersion}" STREQUAL "")
    set(CMAKE_MT "${_sdk_dir}/bin/${_sdk_ver}/mt.exe")
    set(CMAKE_RC_COMPILER "${_sdk_dir}/bin/${_sdk_ver}/rc.exe")
  endif()
endif()
