# Regression test (PR #1 review), run with cmake -P by CTest.
# Generates the build-info header with compiler flags containing double quotes
# and backslashes and checks that AEGIS_CXX_FLAGS is a correctly escaped C++
# string literal (before the fix the raw flags were pasted between quotes,
# producing a broken literal). Inputs (-D): SRC_DIR, OUT_DIR.
set(_flags [=[-DAEGIS_QUOTED="a b" -IC:\dir\sub -O2]=])
set(_expected [=[#define AEGIS_CXX_FLAGS "-DAEGIS_QUOTED=\"a b\" -IC:\\dir\\sub -O2"]=])
set(_out "${OUT_DIR}/build_info_escaping_test.h")
execute_process(COMMAND ${CMAKE_COMMAND}
                        -DSRC_DIR=${SRC_DIR}
                        -DIN_FILE=${SRC_DIR}/tests/build_info.h.in
                        -DOUT_FILE=${_out}
                        "-DAEGIS_EFFECTIVE_FLAGS=${_flags}"
                        -P ${SRC_DIR}/cmake/aegis_build_info.cmake
                RESULT_VARIABLE _rc)
if(NOT _rc EQUAL 0)
    message(FATAL_ERROR "aegis_build_info.cmake failed: ${_rc}")
endif()
file(STRINGS "${_out}" _line REGEX "^#define AEGIS_CXX_FLAGS ")
if(NOT _line STREQUAL _expected)
    message(FATAL_ERROR "AEGIS_CXX_FLAGS is not an escaped literal:\n  got:      ${_line}\n  expected: ${_expected}")
endif()
message(STATUS "AEGIS_CXX_FLAGS escaped correctly: ${_line}")
