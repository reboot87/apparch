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
    # SDK tools live under bin/<version>/<arch>/, not bin/<version>/.
    # Presets pass APPARCH_MSVC_TARGET_ARCH; a real vcvars environment
    # provides VSCMD_ARG_TGT_ARCH instead.
    if(DEFINED APPARCH_MSVC_TARGET_ARCH AND NOT "${APPARCH_MSVC_TARGET_ARCH}" STREQUAL "")
      set(_sdk_arch "${APPARCH_MSVC_TARGET_ARCH}")
    elseif(DEFINED ENV{VSCMD_ARG_TGT_ARCH} AND NOT "$ENV{VSCMD_ARG_TGT_ARCH}" STREQUAL "")
      set(_sdk_arch "$ENV{VSCMD_ARG_TGT_ARCH}")
    endif()
    if(DEFINED _sdk_arch AND NOT "${_sdk_arch}" STREQUAL "")
      set(CMAKE_MT "${_sdk_dir}/bin/${_sdk_ver}/${_sdk_arch}/mt.exe")
      set(CMAKE_RC_COMPILER "${_sdk_dir}/bin/${_sdk_ver}/${_sdk_arch}/rc.exe")
    else()
      set(CMAKE_MT "${_sdk_dir}/bin/${_sdk_ver}/mt.exe")
      set(CMAKE_RC_COMPILER "${_sdk_dir}/bin/${_sdk_ver}/rc.exe")
    endif()
  endif()
endif()
