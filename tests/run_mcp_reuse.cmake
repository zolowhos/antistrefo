# run_mcp_reuse.cmake - calls in one MCP session share an analysis that stays correct.
# Module: test (CMake).
# Owns: the wiring of the shared analysis into both ways the server runs a command.
# Depends: antistrefo, PE fixture emitter, mcp_reuse.jsonl. Leaves no files behind.
file(REMOVE "${FIXTURE}.alt" "${FIXTURE}.asdb")
execute_process(COMMAND "${EMITTER}" --emit "${FIXTURE}" RESULT_VARIABLE wrote)
if(NOT wrote EQUAL 0)
    message(FATAL_ERROR "could not write the fixture: ${wrote}")
endif()

set(run_input "${CMAKE_CURRENT_BINARY_DIR}/mcp_reuse.run.jsonl")
file(READ "${INPUT}" script)
string(REPLACE "__FIXTURE__" "${FIXTURE}" script "${script}")
file(WRITE "${run_input}" "${script}")

# The deep pass has its own test. Here it would only make the timing of the answers vary.
set(ENV{RE_MCP_DEEP} 0)
execute_process(COMMAND "${ANTISTREFO}" mcp INPUT_FILE "${run_input}"
    OUTPUT_VARIABLE output ERROR_VARIABLE error_output RESULT_VARIABLE status)
if(NOT status STREQUAL "0")
    message(FATAL_ERROR "MCP exited with status ${status}: ${error_output}")
endif()
string(REPLACE "\r\n" "\n" output "${output}")
# C text is full of characters a CMake list splits or groups on.
string(REPLACE ";" "," output "${output}")
string(REPLACE "[" "(" output "${output}")
string(REPLACE "]" ")" output "${output}")
string(REGEX MATCHALL "[^\n]+" frames "${output}")
list(LENGTH frames frame_count)
if(NOT frame_count EQUAL 10)
    message(FATAL_ERROR "expected 10 MCP frames, got ${frame_count}")
endif()

function(want index what pattern)
    list(GET frames ${index} frame)
    if(NOT frame MATCHES "${pattern}")
        message(FATAL_ERROR "${what}: ${frame}")
    endif()
endfunction()

list(GET frames 2 before)
if(before MATCHES "named_by_agent")
    message(FATAL_ERROR "the new name is there before the rename: ${before}")
endif()
want(3 "analyze did not reuse the analysis funcs had built" "\"cached\":true")
want(4 "rename failed" "named_by_agent")
want(5 "execute_query did not see the rename" "named_by_agent")
want(6 "a direct tool did not see the rename" "\"rva\":4096")
want(7 "decompile did not see the rename" "named_by_agent")
want(8 "close_database failed" "\"closed\":true")
list(GET frames 9 after)
if(NOT after MATCHES "no file: give path")
    message(FATAL_ERROR "a closed database still answers: ${after}")
endif()
if(EXISTS "${FIXTURE}.asdb")
    message(FATAL_ERROR "RE_MCP_DEEP=0 still wrote a database")
endif()
file(REMOVE "${FIXTURE}" "${FIXTURE}.alt" "${run_input}")
