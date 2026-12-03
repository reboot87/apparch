cmake_minimum_required(VERSION 3.16)

# Collect debug symbols from a build tree. ELF debug info is copied into
# <build>/symbols/<name>.debug; MSVC PDBs are copied as-is. manifest.json maps
# each artifact to its SHA-256 and ELF build id so a dump can be symbolized
# with the exact symbols that matched the crashing binary.

if(NOT APPARCH_BUILD_DIR)
  message(FATAL_ERROR "APPARCH_BUILD_DIR is required")
endif()

get_filename_component(APPARCH_BUILD_DIR "${APPARCH_BUILD_DIR}" ABSOLUTE)
if(NOT APPARCH_SYMBOL_DIR)
  set(APPARCH_SYMBOL_DIR "${APPARCH_BUILD_DIR}/symbols")
endif()
get_filename_component(APPARCH_SYMBOL_DIR "${APPARCH_SYMBOL_DIR}" ABSOLUTE)
if(NOT APPARCH_BUILD_ID)
  set(APPARCH_BUILD_ID "unknown")
endif()

file(MAKE_DIRECTORY "${APPARCH_SYMBOL_DIR}")

find_program(APPARCH_OBJCOPY NAMES objcopy llvm-objcopy)
find_program(APPARCH_READELF NAMES readelf llvm-readelf)

function(escape_json output value)
  string(REPLACE "\\" "\\\\" value "${value}")
  string(REPLACE "\"" "\\\"" value "${value}")
  string(REPLACE "\n" "\\n" value "${value}")
  string(REPLACE "\r" "\\r" value "${value}")
  set(${output} "${value}" PARENT_SCOPE)
endfunction()

function(file_sha256 output path)
  execute_process(
    COMMAND "${CMAKE_COMMAND}" -E sha256sum "${path}"
    OUTPUT_VARIABLE digest
    OUTPUT_STRIP_TRAILING_WHITESPACE
    ERROR_QUIET)
  string(REGEX REPLACE "^([0-9a-fA-F]+).*" "\\1" digest "${digest}")
  set(${output} "${digest}" PARENT_SCOPE)
endfunction()

function(elf_build_id output path)
  set(${output} "" PARENT_SCOPE)
  if(NOT APPARCH_READELF)
    return()
  endif()
  execute_process(
    COMMAND "${APPARCH_READELF}" -n "${path}"
    OUTPUT_VARIABLE notes
    ERROR_QUIET)
  string(REGEX MATCH "Build ID: ([0-9a-fA-F]+)" unused "${notes}")
  if(CMAKE_MATCH_1)
    set(${output} "${CMAKE_MATCH_1}" PARENT_SCOPE)
  endif()
endfunction()

file(GLOB_RECURSE candidates
  "${APPARCH_BUILD_DIR}/bin/*"
  "${APPARCH_BUILD_DIR}/lib/*"
  "${APPARCH_BUILD_DIR}/*.pdb")
list(REMOVE_DUPLICATES candidates)

set(entries "")
set(file_count 0)
foreach(candidate IN LISTS candidates)
  if(IS_DIRECTORY "${candidate}")
    continue()
  endif()

  get_filename_component(name "${candidate}" NAME)
  # MSVC writes one vc140.pdb per CMakeFiles directory; it is an incremental
  # build artifact, not a symbol file needed by the analyzer.
  if(name STREQUAL "vc140.pdb")
    continue()
  endif()
  get_filename_component(extension "${candidate}" EXT)
  string(TOLOWER "${extension}" extension)
  if(NOT extension STREQUAL "" AND
     NOT extension STREQUAL ".exe" AND
     NOT extension STREQUAL ".dll" AND
     NOT extension STREQUAL ".so" AND
     NOT extension STREQUAL ".a" AND
     NOT extension STREQUAL ".lib" AND
     NOT extension STREQUAL ".pdb")
    continue()
  endif()

  set(kind "binary")
  if(extension STREQUAL ".pdb")
    set(kind "pdb")
  elseif(extension STREQUAL ".a" OR extension STREQUAL ".lib")
    set(kind "library")
  endif()

  file_sha256(hash "${candidate}")
  set(build_id "")
  if(kind STREQUAL "binary")
    elf_build_id(build_id "${candidate}")
  endif()

  set(debug_rel "")
  set(debug_hash "")
  if(APPARCH_OBJCOPY AND APPARCH_READELF AND kind STREQUAL "binary")
    execute_process(
      COMMAND "${APPARCH_READELF}" -h "${candidate}"
      OUTPUT_QUIET
      ERROR_QUIET
      RESULT_VARIABLE elf_result)
    if(elf_result EQUAL 0)
      set(debug_file "${APPARCH_SYMBOL_DIR}/${name}.debug")
      execute_process(
        COMMAND "${APPARCH_OBJCOPY}" --only-keep-debug "${candidate}" "${debug_file}"
        OUTPUT_QUIET
        ERROR_QUIET
        RESULT_VARIABLE copy_result)
      if(copy_result EQUAL 0)
        set(debug_rel "${name}.debug")
        file_sha256(debug_hash "${debug_file}")
      endif()
    endif()
  endif()

  if(kind STREQUAL "pdb")
    # PDB names repeat across targets, so prefix with a hash of the source
    # path to keep every symbol file in the archive.
    file_sha256(path_hash "${candidate}")
    string(SUBSTRING "${path_hash}" 0 12 hash_prefix)
    set(pdb_dest "${hash_prefix}-${name}")
    execute_process(
      COMMAND "${CMAKE_COMMAND}" -E copy_if_different "${candidate}" "${APPARCH_SYMBOL_DIR}/${pdb_dest}"
      OUTPUT_QUIET
      ERROR_QUIET)
    set(debug_rel "${pdb_dest}")
    file_sha256(debug_hash "${APPARCH_SYMBOL_DIR}/${pdb_dest}")
  endif()

  escape_json(j_name "${name}")
  escape_json(j_path "${candidate}")
  escape_json(j_hash "${hash}")
  escape_json(j_build_id "${build_id}")
  escape_json(j_debug "${debug_rel}")
  escape_json(j_debug_hash "${debug_hash}")
  string(APPEND entries
    "    {\"name\": \"${j_name}\", \"kind\": \"${kind}\", \"path\": \"${j_path}\", \"sha256\": \"${j_hash}\", \"build_id\": \"${j_build_id}\", \"debug\": \"${j_debug}\", \"debug_sha256\": \"${j_debug_hash}\"},\n")
  math(EXPR file_count "${file_count} + 1")
endforeach()

string(REGEX REPLACE ",\n$" "" entries "${entries}")
escape_json(j_build_id "${APPARCH_BUILD_ID}")
file(WRITE "${APPARCH_SYMBOL_DIR}/manifest.json"
  "{\n  \"build_id\": \"${j_build_id}\",\n  \"file_count\": ${file_count},\n  \"files\": [\n${entries}\n  ]\n}\n")
file(WRITE "${APPARCH_SYMBOL_DIR}/build-id.txt" "${APPARCH_BUILD_ID}\n")

message(STATUS "Collected ${file_count} symbol artifacts into ${APPARCH_SYMBOL_DIR}")
