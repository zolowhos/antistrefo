# run_cfg_edges.cmake - the graph fixtures' edges, through the command a reader runs.
# Module: test (CMake).
# Owns: writing the fixtures, running cfg over them, and pinning every successor.
# Depends: the antistrefo executable and the fixture emitter. The unit test proves the
#       graph; this proves that the command hands it the tables, functions and imports
#       it needs, and that no field a reader already parses changed its name.

# Before version 4, CMake drops empty list elements unless a script asks for newer rules.
cmake_minimum_required(VERSION 3.25)

# Write the fixture that emit names, and leave its report in out: JSON, then text.
function(report emit out_json out_text)
    execute_process(COMMAND "${EMITTER}" --emit-${emit} "${WORK}_${emit}.sys" RESULT_VARIABLE rc)
    if(NOT rc EQUAL 0)
        message(FATAL_ERROR "could not write the ${emit} fixture: ${rc}")
    endif()
    foreach(format json text)
        execute_process(
            COMMAND "${ANTISTREFO}" cfg "${WORK}_${emit}.sys" 0x140001000
                --format ${format} --no-color
            OUTPUT_VARIABLE out RESULT_VARIABLE rc)
        if(NOT rc EQUAL 0)
            message(FATAL_ERROR "cfg ${emit} as ${format} failed with ${rc}: ${out}")
        endif()
        set(${format} "${out}")
    endforeach()
    set(${out_json} "${json}" PARENT_SCOPE)
    set(${out_text} "${text}" PARENT_SCOPE)
endfunction()

function(need out)
    foreach(part ${ARGN})
        string(FIND "${out}" "${part}" at)
        if(at EQUAL -1)
            message(FATAL_ERROR "missing ${part}\ngot ${out}")
        endif()
    endforeach()
endfunction()

report(switch out text)
set(want "\"succ\":[")
string(APPEND want "{\"from\":0,\"to\":[{\"kind\":\"taken\",\"to\":5},{\"kind\":\"fall\",\"to\":1}]},")
string(APPEND want "{\"from\":1,\"to\":[{\"kind\":\"case\",\"to\":2},{\"kind\":\"case\",\"to\":3},")
string(APPEND want "{\"kind\":\"case\",\"to\":4}]},")
string(APPEND want "{\"from\":2,\"to\":[]},")
string(APPEND want "{\"from\":3,\"to\":[{\"kind\":\"fall\",\"to\":4}]},")
string(APPEND want "{\"from\":4,\"to\":[]},{\"from\":5,\"to\":[]}]")
need("${out}" "${want}" "\"blocks\":6" "\"edges\":6" "\"unknown_terminators\":0"
     "\"unresolved_edges\":0" "\"truncated\":false" "\"term\":\"indirect\"" "\"term\":\"fall\"")
# The framed report marks a case with its own letter rather than as a fall through.
if(NOT text MATCHES "indirect +C2 C3 C4")
    message(FATAL_ERROR "the text report does not show the cases: ${text}")
endif()

# Blocks 1 and 7 call what never returns, one by its body and one by its import name.
report(noret out text)
set(want "\"succ\":[")
string(APPEND want "{\"from\":0,\"to\":[{\"kind\":\"taken\",\"to\":2},{\"kind\":\"fall\",\"to\":1}]},")
string(APPEND want "{\"from\":1,\"to\":[]},")
string(APPEND want "{\"from\":2,\"to\":[{\"kind\":\"taken\",\"to\":4},{\"kind\":\"fall\",\"to\":3}]},")
string(APPEND want "{\"from\":3,\"to\":[{\"kind\":\"fall\",\"to\":4}]},")
string(APPEND want "{\"from\":4,\"to\":[{\"kind\":\"taken\",\"to\":6},{\"kind\":\"fall\",\"to\":5}]},")
string(APPEND want "{\"from\":5,\"to\":[{\"kind\":\"fall\",\"to\":6}]},")
string(APPEND want "{\"from\":6,\"to\":[{\"kind\":\"taken\",\"to\":8},{\"kind\":\"fall\",\"to\":7}]},")
string(APPEND want "{\"from\":7,\"to\":[]},{\"from\":8,\"to\":[]}]")
need("${out}" "${want}" "\"unknown_terminators\":0" "\"unresolved_edges\":0")
if(NOT text MATCHES "0x140001004 [^\n]*call +-" OR NOT text MATCHES "0x14000100d [^\n]*call +F4"
   OR NOT text MATCHES "0x140001021 [^\n]*call +-")
    message(FATAL_ERROR "the text report disagrees about which calls return: ${text}")
endif()

# A page is the same rows under the same numbers, and says what it left out. Without a
# limit there is no page: the default that caps every other list must not cap this one.
function(page name want)
    execute_process(COMMAND "${ANTISTREFO}" ${ARGN} OUTPUT_VARIABLE out RESULT_VARIABLE rc)
    if(NOT rc EQUAL 0)
        message(FATAL_ERROR "${name} failed with ${rc}: ${out}")
    endif()
    string(REGEX MATCHALL "\"index\":[0-9]+" blocks "${out}")
    string(REGEX MATCHALL "\"from\":[0-9]+" froms "${out}")
    string(REGEX MATCHALL "\"(shown|more)\":[a-z0-9]+" said "${out}")
    set(got "${blocks}|${froms}|${said}")
    string(REGEX REPLACE "\"(index|from|shown|more)\":" "" got "${got}")
    string(REPLACE ";" " " got "${got}")
    if(NOT got STREQUAL want)
        message(FATAL_ERROR "${name}: want ${want}\ngot ${got}\nin ${out}")
    endif()
    set(page_out "${out}" PARENT_SCOPE)
endfunction()

set(noret cfg "${WORK}_noret.sys" 0x140001000)
page("no limit" "0 1 2 3 4 5 6 7 8|0 1 2 3 4 5 6 7 8|" ${noret})
page("first page" "0 1|0 1|2 true" ${noret} --limit 2)
need("${page_out}" "\"blocks\":9" "\"edges\":10" "\"truncated\":false")
page("middle page" "3 4|3 4|2 true" ${noret} --limit 2 --offset 3)
need("${page_out}" "{\"from\":4,\"to\":[{\"kind\":\"taken\",\"to\":6},{\"kind\":\"fall\",\"to\":5}]}")
page("last page" "7 8|7 8|2 false" ${noret} --limit 5 --offset 7)
page("exact end" "7 8|7 8|2 false" ${noret} --limit 2 --offset 7)
page("offset alone" "6 7 8|6 7 8|3 false" ${noret} --offset 6)
page("past the end" "||0 false" ${noret} --limit 2 --offset 50)
page("totals only" "||0 true" ${noret} --limit 0)

execute_process(COMMAND "${ANTISTREFO}" ${noret} --limit 2 --offset 3 --format text --no-color
                OUTPUT_VARIABLE text RESULT_VARIABLE rc)
if(NOT rc EQUAL 0 OR NOT text MATCHES "2 of 9 blocks shown, from block 3" OR
   NOT text MATCHES "0x140001012" OR text MATCHES "0x140001000 +[0-9]+ +[0-9]+ ")
    message(FATAL_ERROR "the text report does not page: ${rc} ${text}")
endif()

# An agent asks through execute_query, which parses the same flags a second time: the
# default limit it holds must not reach cfg as though the agent had asked for it. Only a
# function of more than 200 blocks can tell the two apart.
execute_process(COMMAND "${EMITTER}" --emit-many "${WORK}_many.sys" RESULT_VARIABLE rc)
if(NOT rc EQUAL 0)
    message(FATAL_ERROR "could not write the many fixture: ${rc}")
endif()
set(call "{\"jsonrpc\":\"2.0\",\"id\":ID,\"method\":\"tools/call\",\"params\":{\"name\":")
string(REPLACE "ID" "1" frames "${call}")
string(APPEND frames "\"open_database\",\"arguments\":{\"path\":\"${WORK}_many.sys\"}}}\n")
foreach(ask "2|" "3|,\"limit\":2,\"offset\":300")
    string(REPLACE "|" ";" ask "${ask}")
    list(GET ask 0 id)
    list(GET ask 1 extra)
    string(REPLACE "ID" "${id}" frame "${call}")
    string(APPEND frames "${frame}\"execute_query\",\"arguments\":"
                         "{\"op\":\"cfg\",\"addr\":\"0x140001000\"${extra}}}}\n")
endforeach()
file(WRITE "${WORK}_ask.jsonl" "${frames}")
execute_process(COMMAND "${ANTISTREFO}" mcp INPUT_FILE "${WORK}_ask.jsonl"
                OUTPUT_FILE "${WORK}_said.jsonl" RESULT_VARIABLE rc)
if(NOT rc EQUAL 0)
    message(FATAL_ERROR "the MCP server failed with ${rc}")
endif()
foreach(reply "2|0|1000|1001" "3|300|301|2")
    string(REPLACE "|" ";" reply "${reply}")
    list(GET reply 0 id)
    list(GET reply 1 first)
    list(GET reply 2 last)
    list(GET reply 3 count)
    file(STRINGS "${WORK}_said.jsonl" said REGEX "\"id\":${id}[,}]")
    string(JSON graph GET "${said}" result structuredContent result)
    string(JSON n LENGTH "${graph}" block_list)
    math(EXPR end "${n} - 1")
    string(JSON lo GET "${graph}" block_list 0 index)
    string(JSON hi GET "${graph}" block_list ${end} index)
    if(NOT "${n} ${lo} ${hi}" STREQUAL "${count} ${first} ${last}")
        message(FATAL_ERROR "MCP call ${id}: got ${n} blocks, ${lo} to ${hi}")
    endif()
endforeach()
