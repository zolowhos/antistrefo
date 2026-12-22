# run_mcp_framing.cmake - the reply to each MCP frame carries the request's own id
# Module: test (CMake).
# Owns: string and large ids echoed, null ids on parse errors, silent notifications.
# Depends: antistrefo executable. One error per oversized frame, never two.
if(NOT DEFINED ANTISTREFO OR NOT DEFINED WORK)
    message(FATAL_ERROR "ANTISTREFO and WORK are required")
endif()

function(run_mcp input out_var)
    execute_process(
        COMMAND "${ANTISTREFO}" mcp
        INPUT_FILE "${input}"
        OUTPUT_VARIABLE output
        ERROR_VARIABLE error_output
        RESULT_VARIABLE status)
    if(NOT status STREQUAL "0")
        message(FATAL_ERROR "MCP exited with status ${status}: ${error_output}")
    endif()
    string(REPLACE "\r\n" "\n" output "${output}")
    string(REGEX MATCHALL "[^\n]+" frames "${output}")
    set(${out_var} "${frames}" PARENT_SCOPE)
endfunction()

function(expect_id frame want)
    string(JSON got ERROR_VARIABLE err GET "${frame}" id)
    if(NOT err STREQUAL "NOTFOUND")
        message(FATAL_ERROR "reply is not valid JSON-RPC (${err}): ${frame}")
    endif()
    if(NOT got STREQUAL "${want}")
        message(FATAL_ERROR "expected id ${want}, got ${got}: ${frame}")
    endif()
endfunction()

# A string id comes back as the same string, a notification gets no reply at all,
# an unparsable frame is answered with a null id, and an integer past 2^53 is echoed
# digit for digit rather than rounded through a double.
set(input "${WORK}/mcp_framing_ids.jsonl")
file(WRITE "${input}"
    "{\"jsonrpc\":\"2.0\",\"id\":\"init-abc\",\"method\":\"initialize\",\"params\":{}}\n"
    "{\"jsonrpc\":\"2.0\",\"method\":\"ping\"}\n"
    "{\"jsonrpc\":\"2.0\",\"method\":\"tools/list\"}\n"
    "not json\n"
    "{\"jsonrpc\":\"2.0\",\"id\":9007199254740993,\"method\":\"ping\"}\n"
    "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"no/such\"}\n")
run_mcp("${input}" frames)
list(LENGTH frames count)
if(NOT count EQUAL 4)
    message(FATAL_ERROR "expected 4 replies (notifications unanswered), got ${count}")
endif()
list(GET frames 0 f0)
list(GET frames 1 f1)
list(GET frames 2 f2)
list(GET frames 3 f3)
expect_id("${f0}" "init-abc")
string(JSON kind TYPE "${f0}" id)
if(NOT kind STREQUAL "STRING")
    message(FATAL_ERROR "a string id must come back as a string: ${f0}")
endif()
string(JSON kind TYPE "${f1}" id)
if(NOT kind STREQUAL "NULL")
    message(FATAL_ERROR "a parse error must carry a null id: ${f1}")
endif()
string(FIND "${f2}" "\"id\":9007199254740993," at)
if(at EQUAL -1)
    message(FATAL_ERROR "a large integer id must be echoed exactly: ${f2}")
endif()
expect_id("${f3}" "5")

# An oversized frame is refused once, and the rest of that line is dropped rather
# than parsed as a second request. The next frame is served normally.
set(input "${WORK}/mcp_framing_big.jsonl")
string(REPEAT "A" 1049000 filler)
file(WRITE "${input}"
    "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"ping\",\"params\":{\"x\":\"${filler}\"}}\n"
    "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"ping\"}\n")
run_mcp("${input}" frames)
list(LENGTH frames count)
if(NOT count EQUAL 2)
    message(FATAL_ERROR "expected one error and one pong, got ${count} replies")
endif()
list(GET frames 0 f0)
list(GET frames 1 f1)
string(JSON kind TYPE "${f0}" id)
string(JSON code GET "${f0}" error code)
if(NOT kind STREQUAL "NULL" OR NOT code STREQUAL "-32600")
    message(FATAL_ERROR "an oversized frame must get one -32600 with a null id: ${f0}")
endif()
expect_id("${f1}" "9")
