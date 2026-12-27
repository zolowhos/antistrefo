# tests/CMakeLists.txt - CTest targets, one per suite, each printing only on failure.
# Module: test (CMake).
# Owns: the utility correctness suite and its runtime library setting.
# Depends: re_utils. The style and format gates are registered in the root file.
add_executable(re_test_utils test_utils.c test_features.c)
target_link_libraries(re_test_utils PRIVATE re_core re_utils re_flags)
if(MSVC)
    set_property(TARGET re_test_utils
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_utils PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME utils COMMAND re_test_utils)

# The decoder suite is a separate binary so a length regression names itself in
# the CTest output instead of hiding inside the utility suite.
add_executable(re_test_disasm test_disasm.c test_disasm_vec.c test_disasm_arm64.c)
target_link_libraries(re_test_disasm PRIVATE re_core re_utils re_flags)
if(MSVC)
    set_property(TARGET re_test_disasm
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_disasm PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME disasm COMMAND re_test_disasm)

# The layout suite is separate for the same reason: a box that is one column short
# should name itself in the CTest output rather than hiding in the utility counts.
add_executable(re_test_tui test_tui.c)
target_link_libraries(re_test_tui PRIVATE re_core re_utils re_flags)
if(MSVC)
    set_property(TARGET re_test_tui
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_tui PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME tui COMMAND re_test_tui)

# The screen grid and the reference arrangement. Named separately because a layout
# that has silently stopped composing looks exactly like a layout that never ran.
add_executable(re_test_screen test_screen.c)
target_link_libraries(re_test_screen PRIVATE re_core re_utils re_flags)
if(MSVC)
    set_property(TARGET re_test_screen
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_screen PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME screen COMMAND re_test_screen)

# Console band, ring scrollback, and hover-wheel hit targets for the GUI layout.
add_executable(re_test_console test_console.c)
target_link_libraries(re_test_console PRIVATE re_core re_utils re_flags)
if(MSVC)
    set_property(TARGET re_test_console
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_console PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME console COMMAND re_test_console)

# Top-bar menu hover open and leave-dismiss (dropdown stays while over its items).
add_executable(re_test_gui_menu test_gui_menu.c
    ${CMAKE_SOURCE_DIR}/src/cli/screen/re_gui_menu.c)
target_link_libraries(re_test_gui_menu PRIVATE re_core re_utils re_flags)
if(MSVC)
    set_property(TARGET re_test_gui_menu
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_gui_menu PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME gui_menu COMMAND re_test_gui_menu)

# The interactive view without its terminal: the graph layout on its own, then every page
# and link of the view over a small image, read off the cell grid.
set(RE_VIEW_DIR ${CMAKE_SOURCE_DIR}/src/cli/screen)
file(GLOB RE_VIEW_SRC CONFIGURE_DEPENDS ${RE_VIEW_DIR}/graph/*.c ${RE_VIEW_DIR}/nav/*.c
    ${RE_VIEW_DIR}/view/*.c)
add_executable(re_test_glayout test_glayout.c ${RE_VIEW_DIR}/graph/re_glayout.c
    ${RE_VIEW_DIR}/graph/re_glayer.c ${RE_VIEW_DIR}/graph/re_gchan.c
    ${RE_VIEW_DIR}/graph/re_gplace.c ${RE_VIEW_DIR}/graph/re_groute.c)
add_executable(re_test_view test_view.c ${RE_VIEW_SRC} ${RE_VIEW_DIR}/re_gui_model.c
    ${RE_VIEW_DIR}/re_gui_menu.c ${RE_VIEW_DIR}/re_focus.c ${RE_VIEW_DIR}/re_input.c)
add_executable(re_test_nav test_nav.c ${RE_VIEW_DIR}/nav/re_hist.c ${RE_VIEW_DIR}/nav/re_itext.c
    ${RE_VIEW_DIR}/nav/re_links.c ${RE_VIEW_DIR}/nav/re_ptext.c ${RE_VIEW_DIR}/nav/re_rline.c
    ${RE_VIEW_DIR}/nav/re_target.c)
foreach(t glayout nav view)
    target_link_libraries(re_test_${t} PRIVATE re_core re_utils re_flags)
    if(MSVC)
        set_property(TARGET re_test_${t}
            PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
        target_compile_definitions(re_test_${t} PRIVATE _CRT_SECURE_NO_WARNINGS)
    endif()
    add_test(NAME ${t} COMMAND re_test_${t})
endforeach()

if(RE_PYTHON)
    add_test(NAME sigfiles COMMAND ${RE_PYTHON} ${CMAKE_CURRENT_SOURCE_DIR}/sigfiles.py
        ${CMAKE_SOURCE_DIR})
endif()

# The whole program in a pseudo console. Windows only: that is where the console is.
if(WIN32 AND RE_PYTHON)
    add_test(NAME gui_e2e COMMAND ${RE_PYTHON} ${CMAKE_CURRENT_SOURCE_DIR}/gui_e2e.py
        $<TARGET_FILE:antistrefo> $<TARGET_FILE:re_test_view>)
    set_tests_properties(gui_e2e PROPERTIES TIMEOUT 180)
endif()

# The interactive front end's pure half: the event decoder, the focus order, and the
# frame diff. The platform file is deliberately absent, because a test that needs a
# terminal is a test that only runs on somebody's machine.
add_executable(re_test_input test_input.c ${CMAKE_SOURCE_DIR}/src/cli/screen/re_input.c
    ${CMAKE_SOURCE_DIR}/src/cli/screen/re_focus.c ${CMAKE_SOURCE_DIR}/src/cli/screen/re_draw.c)
target_link_libraries(re_test_input PRIVATE re_core re_utils re_flags)
if(MSVC)
    set_property(TARGET re_test_input
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_input PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME input COMMAND re_test_input)

# The command layer lives in the executable, so testing it means running it. This is
# the only automated coverage a command gets, and without it a command that silently
# answers "nothing references this" passes every other suite.
add_test(NAME xrefs_data
    COMMAND ${CMAKE_COMMAND}
        -DANTISTREFO=$<TARGET_FILE:antistrefo>
        -DEMITTER=$<TARGET_FILE:re_test_cfg>
        -DWORK=${CMAKE_CURRENT_BINARY_DIR}/re_xrefs_fixture.sys
        -P ${CMAKE_CURRENT_SOURCE_DIR}/run_xrefs_data.cmake)

add_test(NAME agent_feedback
    COMMAND ${CMAKE_COMMAND}
        -DANTISTREFO=$<TARGET_FILE:antistrefo>
        -DEMITTER=$<TARGET_FILE:re_test_cfg>
        -DWORK=${CMAKE_CURRENT_BINARY_DIR}/re_agent_feedback.sys
        -P ${CMAKE_CURRENT_SOURCE_DIR}/run_agent_feedback.cmake)

# Imm search must report truncated:true when --limit caps a page with more hits.
add_executable(re_emit_imm_page emit_imm_page.c)
if(MSVC)
    set_property(TARGET re_emit_imm_page
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_emit_imm_page PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME imm_truncated
    COMMAND ${CMAKE_COMMAND}
        -DANTISTREFO=$<TARGET_FILE:antistrefo>
        -DEMITTER=$<TARGET_FILE:re_emit_imm_page>
        -DWORK=${CMAKE_CURRENT_BINARY_DIR}/re_imm_page.sys
        -P ${CMAKE_CURRENT_SOURCE_DIR}/run_imm_truncated.cmake)

# The control flow suite is separate because a graph that collapses to one block is
# the kind of regression that every other suite happily passes, so it gets its own
# binary and a hand assembled fixture whose every edge is known in advance.
add_executable(re_test_cfg test_cfg.c)
target_link_libraries(re_test_cfg PRIVATE re_core re_utils re_flags)
if(MSVC)
    set_property(TARGET re_test_cfg
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_cfg PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME cfg COMMAND re_test_cfg)
add_test(NAME cfg_edges
    COMMAND ${CMAKE_COMMAND}
        -DANTISTREFO=$<TARGET_FILE:antistrefo>
        -DEMITTER=$<TARGET_FILE:re_test_cfg>
        -DWORK=${CMAKE_CURRENT_BINARY_DIR}/re_cfg_edges
        -P ${CMAKE_CURRENT_SOURCE_DIR}/run_cfg_edges.cmake)

# The stack suite is separate because the argument inference is the one pass whose
# failure is invisible: a wrong argument count still compiles to plausible output.
add_executable(re_test_stack test_stack.c)
target_link_libraries(re_test_stack PRIVATE re_core re_utils re_flags)
if(MSVC)
    set_property(TARGET re_test_stack
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_stack PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME stack COMMAND re_test_stack)

# Universal decompile/agent contracts on synthetic PE only (no titled binaries).
add_executable(re_test_qa_contracts test_qa_contracts.c)
target_link_libraries(re_test_qa_contracts PRIVATE re_core re_utils re_flags)
if(MSVC)
    set_property(TARGET re_test_qa_contracts
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_qa_contracts PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME qa_contracts COMMAND re_test_qa_contracts)

# Field-offset agent gaps: imm snap, decompile reg+disp, imm filter (synthetic PE).
add_executable(re_test_field_offset test_field_offset.c)
target_link_libraries(re_test_field_offset PRIVATE re_core re_utils re_flags)
if(MSVC)
    set_property(TARGET re_test_field_offset
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_field_offset PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME field_offset COMMAND re_test_field_offset)

# The JSON reader suite is separate because a reader that is lenient about a malformed
# frame is a protocol bug that shows up as a mysterious client disconnect.
add_executable(re_test_jr test_jr.c)
target_link_libraries(re_test_jr PRIVATE re_core re_utils re_flags)
if(MSVC)
    set_property(TARGET re_test_jr
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_jr PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME jr COMMAND re_test_jr)

# The MCP command table is the source for tools/list, and every advertised input
# schema must be valid JSON for path-based tools as well as commands without a path.
add_test(NAME mcp_tools_list
    COMMAND ${CMAKE_COMMAND}
        -DANTISTREFO=$<TARGET_FILE:antistrefo>
        -DINPUT=${CMAKE_CURRENT_SOURCE_DIR}/mcp_tools_list.jsonl
        -P ${CMAKE_CURRENT_SOURCE_DIR}/run_mcp_tools_list.cmake)

# Every reply carries its request's own id: strings and large integers echoed exactly,
# null on a parse error, nothing for a notification, one error per oversized frame.
add_test(NAME mcp_framing
    COMMAND ${CMAKE_COMMAND}
        -DANTISTREFO=$<TARGET_FILE:antistrefo>
        -DWORK=${CMAKE_CURRENT_BINARY_DIR}
        -P ${CMAKE_CURRENT_SOURCE_DIR}/run_mcp_framing.cmake)

# ida-mcp tool result shapes (open/list/execute_query/reference/save/close).
add_test(NAME mcp_ida_shapes
    COMMAND ${CMAKE_COMMAND}
        -DANTISTREFO=$<TARGET_FILE:antistrefo>
        -DINPUT=${CMAKE_CURRENT_SOURCE_DIR}/mcp_ida_shapes.jsonl
        -DFIXTURE=${CMAKE_CURRENT_BINARY_DIR}/mcp_ida_fixture.sys
        -DEMITTER=$<TARGET_FILE:re_test_cfg>
        -P ${CMAKE_CURRENT_SOURCE_DIR}/run_mcp_ida_shapes.cmake)

# Discrete ida-pro-mcp Tier A content + Tier B unsupported stub.
add_test(NAME mcp_ida_discrete
    COMMAND ${CMAKE_COMMAND}
        -DANTISTREFO=$<TARGET_FILE:antistrefo>
        -DINPUT=${CMAKE_CURRENT_SOURCE_DIR}/mcp_ida_discrete.jsonl
        -DFIXTURE=${CMAKE_CURRENT_BINARY_DIR}/mcp_ida_discrete_fixture.sys
        -DEMITTER=$<TARGET_FILE:re_test_cfg>
        -P ${CMAKE_CURRENT_SOURCE_DIR}/run_mcp_ida_discrete.cmake)

# One server process answering twice about a file: the second answer comes from the
# analysis the first one built, and a rename in between shows up in it.
add_test(NAME mcp_reuse
    COMMAND ${CMAKE_COMMAND}
        -DANTISTREFO=$<TARGET_FILE:antistrefo>
        -DINPUT=${CMAKE_CURRENT_SOURCE_DIR}/mcp_reuse.jsonl
        -DFIXTURE=${CMAKE_CURRENT_BINARY_DIR}/mcp_reuse_fixture.sys
        -DEMITTER=$<TARGET_FILE:re_test_cfg>
        -P ${CMAKE_CURRENT_SOURCE_DIR}/run_mcp_reuse.cmake)

# The analyses MCP calls share: reuse, staleness, renames, the .asdb, and threads.
add_executable(re_test_mcp_session test_mcp_session.c
    ${CMAKE_SOURCE_DIR}/src/mcp/session/re_mcp_session.cpp
    ${CMAKE_SOURCE_DIR}/src/mcp/re_mcp_live.c)
target_link_libraries(re_test_mcp_session PRIVATE re_core re_utils re_flags Threads::Threads)
if(MSVC)
    set_property(TARGET re_test_mcp_session
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_mcp_session PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME mcp_session COMMAND re_test_mcp_session)

# GUI load console line and the live context snapshot MCP agents read.
add_executable(re_test_mcp_live test_mcp_live.c
    ${CMAKE_SOURCE_DIR}/src/mcp/re_mcp_live.c)
target_link_libraries(re_test_mcp_live PRIVATE re_core re_utils re_flags)
if(MSVC)
    set_property(TARGET re_test_mcp_live
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_mcp_live PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME mcp_live COMMAND re_test_mcp_live)

# The lowering suite is separate because a wrong IR shape still prints plausible
# C, and only assertions on the ops themselves can tell a signed widening from
# an unsigned one or a carried add from a dropped carry.
add_executable(re_test_lower test_lower.c)
target_link_libraries(re_test_lower PRIVATE re_core re_utils re_flags)
if(MSVC)
    set_property(TARGET re_test_lower
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_lower PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME lower COMMAND re_test_lower)

# The scoreboard suite is separate because a quality figure that silently stopped
# measuring reads exactly like a good one, and only assertions on the axes with
# known fixture answers can tell the difference.
add_executable(re_test_score test_score.c)
target_link_libraries(re_test_score PRIVATE re_core re_utils re_flags)
if(MSVC)
    set_property(TARGET re_test_score
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_score PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME score COMMAND re_test_score)

# The decompiler corpus score. A missing fixture skips, so the suite is green
# before the ten files are mounted, and a present one prints hits over records.
add_executable(re_test_dc_score test_dc_score.c)
target_link_libraries(re_test_dc_score PRIVATE re_core re_utils re_flags)
if(MSVC)
    set_property(TARGET re_test_dc_score
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_dc_score PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME dc_score COMMAND re_test_dc_score)

# The expression folder. A prologue that is only saves and copies must print as
# two calls and a return, and a folded displacement must stay a load.
add_executable(re_test_dc_fold test_dc_fold.c)
target_link_libraries(re_test_dc_fold PRIVATE re_core re_utils re_flags)
if(MSVC)
    set_property(TARGET re_test_dc_fold
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_dc_fold PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME dc_fold COMMAND re_test_dc_fold)

add_executable(re_test_dc_text test_dc_text.c)
target_link_libraries(re_test_dc_text PRIVATE re_core re_utils re_flags)
if(MSVC)
    set_property(TARGET re_test_dc_text
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_dc_text PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME dc_text COMMAND re_test_dc_text)

# The Microsoft x64 force. A kernel import must not be reported as SysV, and a
# saved rbx must not become a parameter.
add_executable(re_test_dc_abi test_dc_abi.c)
target_link_libraries(re_test_dc_abi PRIVATE re_core re_utils re_flags)
if(MSVC)
    set_property(TARGET re_test_dc_abi
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_dc_abi PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME dc_abi COMMAND re_test_dc_abi)

# Import prototypes. A known name prints with its argument count; an unknown
# call is left alone.
add_executable(re_test_dc_proto test_dc_proto.c)
target_link_libraries(re_test_dc_proto PRIVATE re_core re_utils re_flags)
if(MSVC)
    set_property(TARGET re_test_dc_proto
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_dc_proto PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME dc_proto COMMAND re_test_dc_proto)

# Indirect calls. One reaching lea prints the function; a slot with no table
# stays slot_0x.
add_executable(re_test_dc_indirect test_dc_indirect.c)
target_link_libraries(re_test_dc_indirect PRIVATE re_core re_utils re_flags)
if(MSVC)
    set_property(TARGET re_test_dc_indirect
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_dc_indirect PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME dc_indirect COMMAND re_test_dc_indirect)

# A noreturn arm joins its sibling as a one-armed if (Joern edges the call in).
add_executable(re_test_dc_noret test_dc_noret.c)
target_link_libraries(re_test_dc_noret PRIVATE re_core re_utils re_flags)
if(MSVC)
    set_property(TARGET re_test_dc_noret
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_dc_noret PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME dc_noret COMMAND re_test_dc_noret)

# Callers that ignore rax turn an own-rax body into void (no trailing return).
add_executable(re_test_dc_voidret test_dc_voidret.c)
target_link_libraries(re_test_dc_voidret PRIVATE re_core re_utils re_flags)
if(MSVC)
    set_property(TARGET re_test_dc_voidret
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_dc_voidret PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME dc_voidret COMMAND re_test_dc_voidret)

# A pure shared epilogue prints one return per predecessor arm.
add_executable(re_test_dc_epilogue test_dc_epilogue.c)
target_link_libraries(re_test_dc_epilogue PRIVATE re_core re_utils re_flags)
if(MSVC)
    set_property(TARGET re_test_dc_epilogue
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_dc_epilogue PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME dc_epilogue COMMAND re_test_dc_epilogue)

# Jump-threaded duplicate trailing calls hoist out of if/else.
add_executable(re_test_dc_hoist test_dc_hoist.c)
target_link_libraries(re_test_dc_hoist PRIVATE re_core re_utils re_flags)
if(MSVC)
    set_property(TARGET re_test_dc_hoist
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_dc_hoist PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME dc_hoist COMMAND re_test_dc_hoist)

# Inlined putc_unlocked diamond collapses when the cold call is named __overflow.
add_executable(re_test_dc_stream test_dc_stream.c)
target_link_libraries(re_test_dc_stream PRIVATE re_core re_utils re_flags)
if(MSVC)
    set_property(TARGET re_test_dc_stream
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_dc_stream PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME dc_stream COMMAND re_test_dc_stream)

# Real parameters only; pointer evidence from a load through an argument register.
add_executable(re_test_dc_types test_dc_types.c)
target_link_libraries(re_test_dc_types PRIVATE re_core re_utils re_flags)
if(MSVC)
    set_property(TARGET re_test_dc_types
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_dc_types PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME dc_types COMMAND re_test_dc_types)

# Bodies past the old fixed caps (64-block return queue, insn/stop/depth limits).
add_executable(re_test_dc_caps test_dc_caps.c)
target_link_libraries(re_test_dc_caps PRIVATE re_core re_utils re_flags)
if(MSVC)
    set_property(TARGET re_test_dc_caps
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_dc_caps PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME dc_caps COMMAND re_test_dc_caps)

# lock xadd and lock cmpxchg as the interlocked intrinsics, xorps x,x as a zero.
add_executable(re_test_dc_atomic test_dc_atomic.c)
target_link_libraries(re_test_dc_atomic PRIVATE re_core re_utils re_flags)
if(MSVC)
    set_property(TARGET re_test_dc_atomic
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_dc_atomic PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME dc_atomic COMMAND re_test_dc_atomic)

# Fences, cpuid, xgetbv, rdtsc, pextrw, streaming stores and absolute movs, not __asm.
add_executable(re_test_dc_intrin test_dc_intrin.c)
target_link_libraries(re_test_dc_intrin PRIVATE re_core re_utils re_flags)
if(MSVC)
    set_property(TARGET re_test_dc_intrin
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_dc_intrin PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME dc_intrin COMMAND re_test_dc_intrin)

# 64-bit arithmetic on 32-bit values: the cast that makes C compute all 64 bits.
add_executable(re_test_dc_wide test_dc_wide.c)
target_link_libraries(re_test_dc_wide PRIVATE re_core re_utils re_flags)
if(MSVC)
    set_property(TARGET re_test_dc_wide
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_dc_wide PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME dc_wide COMMAND re_test_dc_wide)

# A value read twice: repeated while short, a variable once repeating it would explode.
add_executable(re_test_dc_repeat test_dc_repeat.c)
target_link_libraries(re_test_dc_repeat PRIVATE re_core re_utils re_flags)
if(MSVC)
    set_property(TARGET re_test_dc_repeat
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_dc_repeat PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME dc_repeat COMMAND re_test_dc_repeat)

# The flow suite is separate because a transform that silently changed control
# flow, or folded a value the machine never held, still prints plausible C.
# Only assertions on hand built IR with known answers can tell a recovery pass
# from a corruption pass.
add_executable(re_test_flow test_flow.c)
target_link_libraries(re_test_flow PRIVATE re_core re_utils re_flags)
if(MSVC)
    set_property(TARGET re_test_flow
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_flow PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME flow COMMAND re_test_flow)

# The naming suite is separate because a class name that quietly stopped landing
# on functions reads exactly like an image with no RTTI, and only assertions on a
# fixture whose slots and functions are known in advance can tell the difference.
add_executable(re_test_names test_names.c)
target_link_libraries(re_test_names PRIVATE re_core re_utils re_flags)
if(MSVC)
    set_property(TARGET re_test_names
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_names PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME names COMMAND re_test_names)

# Ordered loads of an exact name list. The sequence, a shared export address, and
# a hole that is not one contiguous gap are each pinned on a synthetic image.
add_executable(re_test_nameref test_nameref.c)
target_link_libraries(re_test_nameref PRIVATE re_core re_utils re_flags)
if(MSVC)
    set_property(TARGET re_test_nameref
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_nameref PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME nameref COMMAND re_test_nameref)

# User renames in a .alt sidecar: round-trip the file format and prove the name
# lands on the function table the GUI and decompiler read.
add_executable(re_test_alt test_alt.c)
target_link_libraries(re_test_alt PRIVATE re_core re_utils re_flags)
if(MSVC)
    set_property(TARGET re_test_alt
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_alt PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME alt COMMAND re_test_alt)

add_executable(re_test_db test_db.c)
target_link_libraries(re_test_db PRIVATE re_core re_utils re_flags)
if(MSVC)
    set_property(TARGET re_test_db
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_db PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME db COMMAND re_test_db)

# rename command writes .alt and funcs must echo the new display name.
add_test(NAME alt_rename
    COMMAND ${CMAKE_COMMAND}
        -DANTISTREFO=$<TARGET_FILE:antistrefo>
        -DEMITTER=$<TARGET_FILE:re_test_cfg>
        -DWORK=${CMAKE_CURRENT_BINARY_DIR}/re_alt_rename_fixture.sys
        -P ${CMAKE_CURRENT_SOURCE_DIR}/run_alt_rename.cmake)

# The signature suite is separate because a matcher that has stopped matching, or an
# index that has stopped finding, reads exactly like a database that holds nothing.
add_executable(re_test_flirt test_flirt.c)
target_link_libraries(re_test_flirt PRIVATE re_core re_utils re_flags)
if(MSVC)
    set_property(TARGET re_test_flirt
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_flirt PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME flirt COMMAND re_test_flirt)

# The naming chain end to end: a signature file in, a name in the report out. Both
# halves have unit coverage, and only a run proves the halves are connected.
add_test(NAME flirt_names
    COMMAND ${CMAKE_COMMAND}
        -DANTISTREFO=$<TARGET_FILE:antistrefo>
        -DEMITTER=$<TARGET_FILE:re_test_cfg>
        -DWORK=${CMAKE_CURRENT_BINARY_DIR}/re_flirt_fixture.sys
        -DSIGS=${CMAKE_CURRENT_BINARY_DIR}/re_flirt_names.sig
        -P ${CMAKE_CURRENT_SOURCE_DIR}/run_flirt_names.cmake)

# The recovery cases reach the report or they do not: bytes the walk could not
# decode, an overlapping body, a body past the instruction ceiling and a tail that
# cannot return. Each is a field in the funcs output, and only a run proves it.
add_test(NAME walk_quality
    COMMAND ${CMAKE_COMMAND}
        -DANTISTREFO=$<TARGET_FILE:antistrefo>
        -DEMITTER=$<TARGET_FILE:re_test_cfg>
        -DWORK=${CMAKE_CURRENT_BINARY_DIR}/re_walk_fixture.sys
        -P ${CMAKE_CURRENT_SOURCE_DIR}/run_walk_quality.cmake)

# The PE suite is separate because "is this address code or data" is the question a
# wrong answer to makes every later pass quietly wrong, and the fixture it shares with
# the cfg suite lives in a header so the two cannot disagree about the bytes.
add_executable(re_test_pe test_pe.c ${CMAKE_SOURCE_DIR}/src/cli/screen/re_gui_model.c)
target_link_libraries(re_test_pe PRIVATE re_core re_utils re_flags)
if(MSVC)
    set_property(TARGET re_test_pe
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_pe PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME pe COMMAND re_test_pe)

add_executable(re_test_image test_image.c)
target_link_libraries(re_test_image PRIVATE re_core re_utils re_flags)
if(MSVC)
    set_property(TARGET re_test_image
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_image PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME image COMMAND re_test_image)
set_tests_properties(image PROPERTIES
    ENVIRONMENT "RE_FIXTURES=${CMAKE_CURRENT_SOURCE_DIR}/fixtures")

add_executable(re_test_config test_config.c)
target_link_libraries(re_test_config PRIVATE re_utils re_flags)
if(MSVC)
    set_property(TARGET re_test_config
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_config PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME config COMMAND re_test_config)

add_executable(re_test_tc test_tc.c)
target_link_libraries(re_test_tc PRIVATE re_core re_utils re_flags)
if(MSVC)
    set_property(TARGET re_test_tc
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_tc PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME toolchain COMMAND re_test_tc)

# Large sparse PE: map+idle open must not retain a second full-file arena copy.
add_executable(re_test_pdb test_pdb.c)
target_link_libraries(re_test_pdb PRIVATE re_core re_utils re_flags)
if(MSVC)
    set_property(TARGET re_test_pdb
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_pdb PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME pdb COMMAND re_test_pdb)
set_tests_properties(pdb PROPERTIES
    ENVIRONMENT "RE_FIXTURES=${CMAKE_CURRENT_SOURCE_DIR}/fixtures")

add_executable(re_test_unwind test_unwind.c)
target_link_libraries(re_test_unwind PRIVATE re_core re_utils re_flags)
if(MSVC)
    set_property(TARGET re_test_unwind
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_unwind PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME unwind COMMAND re_test_unwind)
set_tests_properties(unwind PROPERTIES
    ENVIRONMENT "RE_FIXTURES=${CMAKE_CURRENT_SOURCE_DIR}/fixtures;RE_UW_CORPUS=${CMAKE_SOURCE_DIR}/scripts/corpus/out/cpp/tiny_c_gcc_O0_plain_unstripped.exe")

function(re_test name)
    add_executable(re_test_${name} test_${name}.c)
    target_link_libraries(re_test_${name} PRIVATE re_core re_utils re_flags)
    if(MSVC)
        set_property(TARGET re_test_${name}
            PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
        target_compile_definitions(re_test_${name} PRIVATE _CRT_SECURE_NO_WARNINGS)
    endif()
    add_test(NAME ${name} COMMAND re_test_${name})
endfunction()
re_test(x86)
re_test(jtable)
re_test(callers)
re_test(dc_byte)
re_test(algo)
re_test(rules)
re_test(stub)
set_tests_properties(stub PROPERTIES
    ENVIRONMENT "RE_FIXTURES=${CMAKE_CURRENT_SOURCE_DIR}/fixtures")
re_test(ireval)
re_test(hl)
re_test(sum)
re_test(var)
re_test(ty)
re_test(shape)
re_test(print)
re_test(eh)
re_test(cxx)
re_test(drv)
re_test(flirtcrt)
re_test(user)
re_test(go)
re_test(rust)
re_test(ptrcall)
re_test(symname)
set_tests_properties(flirtcrt PROPERTIES
    ENVIRONMENT "RE_FLIRT=${CMAKE_SOURCE_DIR}/scripts/flirt/crt.sig")
set_tests_properties(eh cxx names PROPERTIES
    ENVIRONMENT "RE_FIXTURES=${CMAKE_CURRENT_SOURCE_DIR}/fixtures")
set_tests_properties(rust PROPERTIES
    ENVIRONMENT "RE_FIXTURES=${CMAKE_CURRENT_SOURCE_DIR}/fixtures;RE_RUST_SIG=${CMAKE_SOURCE_DIR}/scripts/rust/1.99.1.sig")
add_test(NAME engine_elf
    COMMAND antistrefo decompile ${CMAKE_CURRENT_SOURCE_DIR}/fixtures/elf_syms.bin)
set_tests_properties(engine_elf PROPERTIES
    PASS_REGULAR_EXPRESSION "\"schema\":\"antistrefo/1\".*\"engine\":\"new\"")
# A command that cannot read a file says so instead of printing nothing.
add_test(NAME rules_elf
    COMMAND antistrefo rules ${CMAKE_CURRENT_SOURCE_DIR}/fixtures/elf_syms.bin)
set_tests_properties(rules_elf PROPERTIES
    PASS_REGULAR_EXPRESSION "\"error\":{\"code\":\"not a recognized binary\",\"message\":\"cannot parse ")
add_executable(re_test_large_mem test_large_mem.c)
target_link_libraries(re_test_large_mem PRIVATE re_core re_utils re_flags)
if(MSVC)
    set_property(TARGET re_test_large_mem
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_definitions(re_test_large_mem PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME large_mem COMMAND re_test_large_mem)

# Checked-in packed / obfuscated PE fixtures: info and triage must not crash.
# Exit 0 with schema, or a clean documented nonzero with schema, both pass.
add_test(NAME robustness_fixtures
    COMMAND ${CMAKE_COMMAND}
        -DANTISTREFO=$<TARGET_FILE:antistrefo>
        -DFIXTURES=${CMAKE_CURRENT_SOURCE_DIR}/fixtures
        -P ${CMAKE_CURRENT_SOURCE_DIR}/run_robustness_fixtures.cmake)
