# CMakeLists.txt - build for the antistrefo static analyzer and MCP server.
# Module: build (CMake).
# Owns: targets, the utility static lib, the exe, tests, and the format gate.
# Depends: CMake 3.25 or newer, a C11 and C++17 compiler. Rules in .rules/rules.md.
cmake_minimum_required(VERSION 3.25)

# The product version is the RE_VERSION line in src/re_version.h. Do not write it here.
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/src/re_version.h" RE_VERSION_H)
string(REGEX MATCH "#define RE_VERSION \"([0-9]+\\.[0-9]+\\.[0-9]+)\"" _re_ver "${RE_VERSION_H}")
if(NOT CMAKE_MATCH_1)
    message(FATAL_ERROR "src/re_version.h must define RE_VERSION as a dotted triple")
endif()

project(antistrefo
    VERSION ${CMAKE_MATCH_1}
    DESCRIPTION "AI driven static analyzer for reverse engineering applications, libraries, or whatever you want"
    LANGUAGES C CXX)

# Third party CMake lists below 3.5 are rejected by CMake 4, so keep an escape
# hatch for vendored dependencies.
set(CMAKE_POLICY_VERSION_MINIMUM 3.5 CACHE STRING "Oldest policy version allowed")

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(RE_ENABLE_DISASM "Build the native x86 and Capstone gap backends" ON)
option(RE_ENABLE_CAPSTONE "Fetch Capstone for ARM-64 (and other gap arches)" ON)
option(RE_WERROR "Treat warnings as errors" ON)
if(NOT RE_ENABLE_DISASM)
    set(RE_ENABLE_CAPSTONE OFF CACHE BOOL "Capstone requires RE_ENABLE_DISASM" FORCE)
endif()

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "" FORCE)
endif()

# Clang LTO needs an LTO-aware archiver. On Linux that is llvm-ar. On Windows,
# clang.exe still targets the MSVC ABI (MSVC is false), and lld-link only
# LTO-scans bitcode inside MSVC-style libraries from llvm-lib; GNU archives
# from llvm-ar leave every static-lib symbol "undefined" at link time.
if(CMAKE_C_COMPILER_ID MATCHES "Clang")
    if(WIN32 AND NOT MINGW)
        find_program(RE_LLVM_LIB NAMES llvm-lib)
        if(RE_LLVM_LIB)
            set(CMAKE_AR "${RE_LLVM_LIB}" CACHE FILEPATH "" FORCE)
            set(CMAKE_C_COMPILER_AR "${RE_LLVM_LIB}" CACHE FILEPATH "" FORCE)
            set(CMAKE_CXX_COMPILER_AR "${RE_LLVM_LIB}" CACHE FILEPATH "" FORCE)
        endif()
    elseif(NOT MSVC)
        find_program(RE_LLVM_AR NAMES llvm-ar llvm-ar-20 llvm-ar-19 llvm-ar-18
            llvm-ar-17)
        find_program(RE_LLVM_RANLIB NAMES llvm-ranlib llvm-ranlib-20
            llvm-ranlib-19 llvm-ranlib-18 llvm-ranlib-17)
        if(RE_LLVM_AR)
            set(CMAKE_AR "${RE_LLVM_AR}" CACHE FILEPATH "" FORCE)
            set(CMAKE_C_COMPILER_AR "${RE_LLVM_AR}" CACHE FILEPATH "" FORCE)
            set(CMAKE_CXX_COMPILER_AR "${RE_LLVM_AR}" CACHE FILEPATH "" FORCE)
        endif()
        if(RE_LLVM_RANLIB)
            set(CMAKE_RANLIB "${RE_LLVM_RANLIB}" CACHE FILEPATH "" FORCE)
            set(CMAKE_C_COMPILER_RANLIB "${RE_LLVM_RANLIB}" CACHE FILEPATH "" FORCE)
            set(CMAKE_CXX_COMPILER_RANLIB "${RE_LLVM_RANLIB}" CACHE FILEPATH "" FORCE)
        endif()
    endif()
endif()

set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# The include root is src/, so utilities are reached as utils/re_arena.h and
# features as features/pe/re_pe.h.
add_library(re_flags INTERFACE)
target_compile_features(re_flags INTERFACE c_std_11)
if(MSVC)
    target_compile_options(re_flags INTERFACE
        /W4
        /permissive- /Zc:__cplusplus
        $<$<BOOL:${RE_WERROR}>:/WX>
        # MSVC would otherwise guess the codepage of each source file.
        /utf-8)
else()
    target_compile_options(re_flags INTERFACE
        -Wall -Wextra -Wshadow -Wpointer-arith -Wcast-qual
        $<$<BOOL:${RE_WERROR}>:-Werror>)
endif()
# clang.exe targets the MSVC CRT without setting MSVC, and that CRT deprecates
# getenv and fopen unless this macro is set. One definition covers every target.
if(WIN32)
    target_compile_definitions(re_flags INTERFACE _CRT_SECURE_NO_WARNINGS)
endif()

# ---- re_utils: the shared utility layer, C11, no exceptions and no globals ----
file(GLOB_RECURSE RE_UTIL_SOURCES CONFIGURE_DEPENDS ${CMAKE_SOURCE_DIR}/src/utils/*.c)
file(GLOB_RECURSE RE_UTIL_HEADERS CONFIGURE_DEPENDS ${CMAKE_SOURCE_DIR}/src/utils/*.h)

add_library(re_utils STATIC ${RE_UTIL_SOURCES} ${RE_UTIL_HEADERS})
target_include_directories(re_utils PUBLIC ${CMAKE_SOURCE_DIR}/src)
target_link_libraries(re_utils PRIVATE re_flags)

if(MSVC)
    # Static CRT keeps antistrefo.exe dependency free, which is the whole point.
    set_property(TARGET re_utils PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_utils PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
# Shannon entropy uses log2; libm is separate on UNIX and already in the CRT on
# Windows, so only UNIX needs an explicit link.
if(UNIX)
    target_link_libraries(re_utils PUBLIC m)
endif()

# ---- re_core: the feature layer, C11, parses untrusted bytes ----
# Recursive so a feature can own a directory, which is what src/features/disasm
# does to keep the architecture backends together and separately gated.
file(GLOB_RECURSE RE_FEATURE_SOURCES CONFIGURE_DEPENDS ${CMAKE_SOURCE_DIR}/src/features/*.c)
file(GLOB_RECURSE RE_FEATURE_HEADERS CONFIGURE_DEPENDS ${CMAKE_SOURCE_DIR}/src/features/*.h)

# The signature files become part of the program, so naming a library needs no file
# beside it. One set per architecture, because code of one can never match code of the
# other. One string per line, comments left out; re_flirt_data.h declares the result.
file(GLOB RE_SIG_FILES CONFIGURE_DEPENDS ${CMAKE_SOURCE_DIR}/scripts/flirt/*-x64.sig
     ${CMAKE_SOURCE_DIR}/scripts/flirt/*-x86.sig)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${RE_SIG_FILES})
set(RE_SIG_TEXT "")
foreach(RE_SIG_ARCH x64 x86)
    set(RE_SIG_SET "")
    foreach(RE_SIG_FILE IN LISTS RE_SIG_FILES)
        if(RE_SIG_FILE MATCHES "-${RE_SIG_ARCH}[.]sig$")
            file(READ "${RE_SIG_FILE}" RE_SIG_ONE)
            string(APPEND RE_SIG_SET "${RE_SIG_ONE}")
        endif()
    endforeach()
    string(REGEX REPLACE "#[^\n]*\n" "" RE_SIG_SET "${RE_SIG_SET}")
    string(REPLACE "\"" "\\\"" RE_SIG_SET "${RE_SIG_SET}") # operator "" _l
    string(REGEX REPLACE "([^\n]+)\n" "    \"\\1\",\n" RE_SIG_SET "${RE_SIG_SET}")
    string(APPEND RE_SIG_TEXT "\nstatic const char *const k_${RE_SIG_ARCH}[] = {\n${RE_SIG_SET}};\n")
endforeach()
string(SHA256 RE_SIG_HASH "${RE_SIG_TEXT}")
string(SUBSTRING "${RE_SIG_HASH}" 0 8 RE_SIG_HASH)
set(RE_SIG_C ${CMAKE_BINARY_DIR}/generated/re_flirt_data.c)
string(CONCAT RE_SIG_TEXT "// Written by CMakeLists.txt from scripts/flirt. Do not edit.\n"
    "#include \"features/lib/re_flirt_data.h\"\n${RE_SIG_TEXT}\n"
    "const re_flirt_set_t re_flirt_shipped[RE_FLIRT_SETS] = {\n"
    "    {RE_FLIRT_X64, k_x64, sizeof(k_x64) / sizeof(k_x64[0])},\n"
    "    {RE_FLIRT_X86, k_x86, sizeof(k_x86) / sizeof(k_x86[0])},\n};\n"
    "const uint32_t re_flirt_shipped_id = 0x${RE_SIG_HASH}u;\n")
file(WRITE ${RE_SIG_C}.new "${RE_SIG_TEXT}")
configure_file(${RE_SIG_C}.new ${RE_SIG_C} COPYONLY) # leaves an unchanged file's time alone

add_library(re_core STATIC ${RE_FEATURE_SOURCES} ${RE_FEATURE_HEADERS} ${RE_SIG_C})
target_include_directories(re_core PUBLIC ${CMAKE_SOURCE_DIR}/src)
target_link_libraries(re_core PUBLIC re_utils PRIVATE re_flags)
if(MSVC)
    set_property(TARGET re_core PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_core PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
if(RE_ENABLE_DISASM)
    target_compile_definitions(re_core PUBLIC RE_ENABLE_DISASM=1)
endif()

# Capstone sits behind re_disasm for arches the native decoder does not cover.
# Feature code never includes Capstone headers; only src/features/disasm/cs/ does.
if(RE_ENABLE_CAPSTONE)
    include(FetchContent)
    set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
    set(CAPSTONE_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    set(CAPSTONE_BUILD_CSTOOL OFF CACHE BOOL "" FORCE)
    set(CAPSTONE_BUILD_CSTEST OFF CACHE BOOL "" FORCE)
    set(CAPSTONE_INSTALL OFF CACHE BOOL "" FORCE)
    set(CAPSTONE_ARCHITECTURE_DEFAULT OFF CACHE BOOL "" FORCE)
    set(CAPSTONE_ARM64_SUPPORT ON CACHE BOOL "" FORCE)
    if(MSVC)
        set(CAPSTONE_BUILD_STATIC_RUNTIME ON CACHE BOOL "" FORCE)
    endif()
    FetchContent_Declare(
        capstone
        GIT_REPOSITORY https://github.com/capstone-engine/capstone.git
        GIT_TAG 5.0.3
        GIT_SHALLOW TRUE)
    FetchContent_MakeAvailable(capstone)
    target_compile_definitions(re_core PUBLIC RE_ENABLE_CAPSTONE=1)
    target_link_libraries(re_core PRIVATE capstone)
    # Capstone is third-party C; do not push our /WX onto its objects.
    if(TARGET capstone)
        target_compile_options(capstone PRIVATE
            $<$<C_COMPILER_ID:MSVC>:/W1>
            $<$<NOT:$<C_COMPILER_ID:MSVC>>:-w>)
    endif()
endif()

# ---- antistrefo: one binary, two modes ----
add_executable(antistrefo
src/cli/app/main.cpp
    src/cli/app/re_table.c
    src/cli/app/re_shell.c
    src/cli/cmds/re_cmds.c
    src/cli/cmds/re_cmds2.c
    src/cli/cmds/re_cmds3.c
    src/cli/cmds/re_cmds4.c
    src/cli/cmds/re_cmds5.c
    src/cli/cmds/re_prep.c
    src/cli/cmds/re_analyze_cmd.c
    src/cli/render/re_report.c
    src/cli/render/re_render.c
    src/cli/render/re_render2.c
    src/cli/render/re_render3.c
    src/cli/screen/re_input.c
    src/cli/screen/re_focus.c
    src/cli/screen/re_draw.c
    src/cli/screen/re_term.c
    src/cli/screen/re_gui_model.c
    src/cli/screen/re_gui.c
    src/cli/screen/bg/re_gui_deep.c
    src/cli/screen/bg/re_gui_load.c
    src/cli/screen/re_gui_menu.c
    src/cli/screen/graph/re_gbox.c
    src/cli/screen/graph/re_gchan.c
    src/cli/screen/graph/re_glayer.c
    src/cli/screen/graph/re_glayout.c
    src/cli/screen/graph/re_gpaint.c
    src/cli/screen/graph/re_gplace.c
    src/cli/screen/graph/re_groute.c
    src/cli/screen/graph/re_gview.c
    src/cli/screen/nav/re_hist.c
    src/cli/screen/nav/re_itext.c
    src/cli/screen/nav/re_links.c
    src/cli/screen/nav/re_ptext.c
    src/cli/screen/nav/re_rline.c
    src/cli/screen/nav/re_rpaint.c
    src/cli/screen/nav/re_target.c
    src/cli/screen/view/re_foot.c
    src/cli/screen/view/re_frame.c
    src/cli/screen/view/re_nav.c
    src/cli/screen/view/re_keys.c
    src/cli/screen/view/re_page_draw.c
    src/cli/screen/view/re_pages.c
    src/cli/screen/view/re_pointer.c
    src/cli/screen/view/re_rows.c
    src/cli/cmds/re_context_cmd.c
    src/cli/cmds/re_ida_cmds.c
    src/cli/cmds/re_alt_cmd.c
    src/cli/cmds/edit/re_user_cmd.c
    src/cli/cmds/edit/re_config_cmd.c
    src/cli/cmds/edit/re_tc_cmd.c
    src/cli/cmds/edit/re_engine_cmd.c
    src/cli/cmds/find/re_algo_cmd.c
    src/mcp/re_mcp.cpp
    src/mcp/re_mcp_tools.cpp
    src/mcp/re_mcp_live.c
    src/mcp/re_mcp_side.cpp
    src/mcp/re_mcp_db.c
    src/mcp/re_mcp_query.c
    src/mcp/re_mcp_ida_read.cpp
    src/mcp/re_mcp_ida_write.cpp
    src/mcp/session/re_mcp_session.cpp)
target_link_libraries(antistrefo PRIVATE re_core re_flags)
find_package(Threads REQUIRED)
target_link_libraries(antistrefo PRIVATE Threads::Threads)
if(WIN32)
    target_link_libraries(antistrefo PRIVATE comdlg32 ws2_32)
endif()
if(MSVC)
    set_property(TARGET antistrefo PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(antistrefo PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()

# ---- tools the gate depends on ----
find_program(RE_CLANG_FORMAT
    NAMES clang-format
    HINTS "C:/Program Files/Microsoft Visual Studio/18/Community/VC/Tools/Llvm/x64/bin")
find_program(RE_PYTHON NAMES python3 python)

file(GLOB_RECURSE RE_SOURCES CONFIGURE_DEPENDS
    ${CMAKE_SOURCE_DIR}/src/*.c
    ${CMAKE_SOURCE_DIR}/src/*.cpp
    ${CMAKE_SOURCE_DIR}/src/*.h)

if(RE_CLANG_FORMAT)
    add_custom_target(re_format
        COMMAND ${RE_CLANG_FORMAT} -i --style=file ${RE_SOURCES}
        WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
        COMMENT "Formatting all sources with clang-format")
    add_test(NAME format
        COMMAND ${RE_CLANG_FORMAT} -n --Werror --style=file ${RE_SOURCES}
        WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
else()
    message(WARNING "clang-format not found, the format gate is disabled")
endif()

if(RE_PYTHON)
    add_custom_target(re_check
        COMMAND ${RE_PYTHON} ${CMAKE_SOURCE_DIR}/scripts/check.py ${CMAKE_SOURCE_DIR}
        WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
        COMMENT "Running the project rule gate")
    add_test(NAME style
        COMMAND ${RE_PYTHON} ${CMAKE_SOURCE_DIR}/scripts/check.py ${CMAKE_SOURCE_DIR}
        WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
else()
    message(WARNING "python not found, the style gate is disabled")
endif()

# ---- tests ----
enable_testing()
add_subdirectory(tests)
