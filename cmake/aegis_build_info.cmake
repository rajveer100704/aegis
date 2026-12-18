# Script mode (cmake -P): regenerates the build-info header at build time so
# the git SHA / dirty flag reported by the benchmark always describe the
# sources actually compiled, not the state at the last configure.
# Inputs (-D): SRC_DIR, IN_FILE, OUT_FILE, GIT_EXECUTABLE, plus the static
# values substituted into the template.
set(AEGIS_GIT_SHA "unknown")
set(AEGIS_GIT_DIRTY "unknown")
if(GIT_EXECUTABLE)
    execute_process(COMMAND "${GIT_EXECUTABLE}" rev-parse HEAD
                    WORKING_DIRECTORY "${SRC_DIR}"
                    OUTPUT_VARIABLE _sha OUTPUT_STRIP_TRAILING_WHITESPACE
                    RESULT_VARIABLE _sha_rc ERROR_QUIET)
    if(_sha_rc EQUAL 0)
        set(AEGIS_GIT_SHA "${_sha}")
        execute_process(COMMAND "${GIT_EXECUTABLE}" status --porcelain --untracked-files=no
                        WORKING_DIRECTORY "${SRC_DIR}"
                        OUTPUT_VARIABLE _dirty OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET)
        if(_dirty STREQUAL "")
            set(AEGIS_GIT_DIRTY "false")
        else()
            set(AEGIS_GIT_DIRTY "true")
        endif()
    endif()
endif()
# The flags are pasted into a C++ string literal: escape backslashes first,
# then double quotes, so e.g. -DNAME="a b" or a Windows include path survive.
string(REPLACE "\\" "\\\\" AEGIS_EFFECTIVE_FLAGS "${AEGIS_EFFECTIVE_FLAGS}")
string(REPLACE "\"" "\\\"" AEGIS_EFFECTIVE_FLAGS "${AEGIS_EFFECTIVE_FLAGS}")
# configure_file only rewrites OUT_FILE when its content changes, so an
# unchanged commit does not trigger recompilation.
configure_file("${IN_FILE}" "${OUT_FILE}" @ONLY)
