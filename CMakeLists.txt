cmake_minimum_required(VERSION 3.16)
project(AegisPacketEngine VERSION 1.1 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

# ----------------------------------------------------------------------------
# Options
# ----------------------------------------------------------------------------
option(AEGIS_WERROR "Treat warnings as errors" ON)
option(AEGIS_NATIVE "Optimise for the build machine (-march=native)" ON)
option(AEGIS_ALLOC_COUNTER "Replace global operator new in tests/benchmarks to count heap allocations" ON)
option(AEGIS_QUEUE_CONTRACT_CHECKS "Report SPSC close() calls that overlap an in-progress push (forced ON in sanitizer builds)" OFF)
set(AEGIS_SANITIZER "none" CACHE STRING "Sanitizer build: none | asan-ubsan | tsan")
set_property(CACHE AEGIS_SANITIZER PROPERTY STRINGS none asan-ubsan tsan)

find_package(Threads REQUIRED)

# Common compile settings, applied to every Aegis target through an
# INTERFACE library (keeps flags off third-party code and out of the global
# CMAKE_CXX_FLAGS).
add_library(aegis_options INTERFACE)
target_include_directories(aegis_options INTERFACE ${CMAKE_SOURCE_DIR}/include)
target_link_libraries(aegis_options INTERFACE Threads::Threads)

if(MSVC)
    target_compile_options(aegis_options INTERFACE /W4 /EHsc /permissive- /wd4324)
    if(AEGIS_WERROR)
        target_compile_options(aegis_options INTERFACE /WX)
    endif()
    # Release builds use CMake's default /O2.
else()
    target_compile_options(aegis_options INTERFACE -Wall -Wextra -Wpedantic -Wshadow)
    if(AEGIS_WERROR)
        target_compile_options(aegis_options INTERFACE -Werror)
    endif()
    if(AEGIS_NATIVE AND AEGIS_SANITIZER STREQUAL "none")
        target_compile_options(aegis_options INTERFACE -march=native)
    endif()
    # Optimisation level comes from CMAKE_CXX_FLAGS_<CONFIG> (Release: -O3 -DNDEBUG).
endif()

set(AEGIS_SANITIZER_FLAGS "")
if(NOT AEGIS_SANITIZER STREQUAL "none")
    if(MSVC)
        message(FATAL_ERROR "AEGIS_SANITIZER is only supported with GCC/Clang")
    endif()
    if(AEGIS_SANITIZER STREQUAL "asan-ubsan")
        set(AEGIS_SANITIZER_FLAGS -fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer)
    elseif(AEGIS_SANITIZER STREQUAL "tsan")
        set(AEGIS_SANITIZER_FLAGS -fsanitize=thread -fno-omit-frame-pointer)
    else()
        message(FATAL_ERROR "Unknown AEGIS_SANITIZER='${AEGIS_SANITIZER}'")
    endif()
    target_compile_options(aegis_options INTERFACE ${AEGIS_SANITIZER_FLAGS} -g)
    target_link_options(aegis_options INTERFACE ${AEGIS_SANITIZER_FLAGS})
    # Sanitizers interpose the allocator themselves; scale stress tests down.
    set(AEGIS_ALLOC_COUNTER OFF)
    target_compile_definitions(aegis_options INTERFACE AEGIS_SANITIZER_BUILD=1)
endif()
if(AEGIS_QUEUE_CONTRACT_CHECKS OR NOT AEGIS_SANITIZER STREQUAL "none")
    target_compile_definitions(aegis_options INTERFACE AEGIS_QUEUE_CONTRACT_CHECKS=1)
    message(STATUS "Aegis: SPSC queue contract checks enabled")
endif()

# ----------------------------------------------------------------------------
# Build metadata for benchmark reports (git state refreshed on every build)
# ----------------------------------------------------------------------------
find_package(Git QUIET)
string(TOUPPER "${CMAKE_BUILD_TYPE}" _bt_upper)
set(AEGIS_EFFECTIVE_FLAGS "${CMAKE_CXX_FLAGS} ${CMAKE_CXX_FLAGS_${_bt_upper}}")
if(NOT MSVC AND AEGIS_NATIVE AND AEGIS_SANITIZER STREQUAL "none")
    string(APPEND AEGIS_EFFECTIVE_FLAGS " -march=native")
endif()
if(NOT AEGIS_SANITIZER STREQUAL "none")
    list(JOIN AEGIS_SANITIZER_FLAGS " " _san_str)
    string(APPEND AEGIS_EFFECTIVE_FLAGS " ${_san_str}")
endif()
string(STRIP "${AEGIS_EFFECTIVE_FLAGS}" AEGIS_EFFECTIVE_FLAGS)
set(AEGIS_BUILD_INFO_H ${CMAKE_BINARY_DIR}/generated/aegis_build_info.h)
set(_aegis_build_info_args
    -DSRC_DIR=${CMAKE_SOURCE_DIR}
    -DIN_FILE=${CMAKE_SOURCE_DIR}/tests/build_info.h.in
    -DOUT_FILE=${AEGIS_BUILD_INFO_H}
    -DGIT_EXECUTABLE=${GIT_EXECUTABLE}
    -DCMAKE_BUILD_TYPE=${CMAKE_BUILD_TYPE}
    -DAEGIS_EFFECTIVE_FLAGS=${AEGIS_EFFECTIVE_FLAGS}
    -DAEGIS_SANITIZER=${AEGIS_SANITIZER}
    -DCMAKE_CXX_COMPILER_ID=${CMAKE_CXX_COMPILER_ID}
    -DCMAKE_CXX_COMPILER_VERSION=${CMAKE_CXX_COMPILER_VERSION}
    -DCMAKE_SYSTEM_PROCESSOR=${CMAKE_SYSTEM_PROCESSOR})
# Generate once now (so the header exists) and again on every build.
execute_process(COMMAND ${CMAKE_COMMAND} ${_aegis_build_info_args} -P ${CMAKE_SOURCE_DIR}/cmake/aegis_build_info.cmake)
add_custom_target(aegis_build_info
    COMMAND ${CMAKE_COMMAND} ${_aegis_build_info_args} -P ${CMAKE_SOURCE_DIR}/cmake/aegis_build_info.cmake
    BYPRODUCTS ${AEGIS_BUILD_INFO_H}
    COMMENT "Refreshing build metadata (git SHA)"
    VERBATIM)

# ----------------------------------------------------------------------------
# Core library
# ----------------------------------------------------------------------------
add_library(aegis_core STATIC
    src/pcap_reader.cpp
    src/packet_parser.cpp
    src/packet_pool.cpp
    src/connection_tracker.cpp
    src/types.cpp
    src/fast_path.cpp
    src/load_balancer.cpp
    src/sni_extractor.cpp
    src/rule_manager.cpp
    src/dpi_engine.cpp
)
target_link_libraries(aegis_core PUBLIC aegis_options)

# Test/benchmark support: fixtures and the optional counting allocator.
add_library(aegis_test_support STATIC tests/alloc_counter.cpp)
target_link_libraries(aegis_test_support PUBLIC aegis_core)
target_include_directories(aegis_test_support PUBLIC ${CMAKE_SOURCE_DIR}/tests ${CMAKE_BINARY_DIR}/generated)
if(AEGIS_ALLOC_COUNTER)
    target_compile_definitions(aegis_test_support PUBLIC AEGIS_ALLOC_COUNTER=1)
    if(MINGW)
        # With a shared libstdc++-6.dll, allocations made inside the DLL (e.g.
        # std::string's out-of-line members) bypass a replaced operator new on
        # Windows. Linking the C++ runtime statically makes the replacement
        # global, so the allocation counter sees them.
        target_link_options(aegis_test_support PUBLIC -static-libstdc++ -static-libgcc)
    endif()
endif()

add_executable(aegis_tests tests/aegis_tests.cpp)
target_link_libraries(aegis_tests PRIVATE aegis_test_support)

add_executable(aegis_benchmark tests/aegis_benchmark.cpp tests/bench_env.cpp)
target_link_libraries(aegis_benchmark PRIVATE aegis_test_support)
add_dependencies(aegis_benchmark aegis_build_info)

# Copy sample PCAP file to build directory for test execution
configure_file(
    ${CMAKE_SOURCE_DIR}/samples/sample_capture.pcap
    ${CMAKE_BINARY_DIR}/samples/sample_capture.pcap
    COPYONLY
)

# ----------------------------------------------------------------------------
# Tests (ctest)
# ----------------------------------------------------------------------------
enable_testing()
foreach(_group queue pool parser tracker rules dispatch worker engine alloc)
    add_test(NAME aegis.${_group} COMMAND aegis_tests ${_group})
    set_tests_properties(aegis.${_group} PROPERTIES
        WORKING_DIRECTORY ${CMAKE_BINARY_DIR}
        TIMEOUT 900
        # Stall diagnostics: dumps pipeline state if nothing completes for
        # 300 s (well before the 900 s timeout); aborts only if no progress.
        ENVIRONMENT "AEGIS_TEST_WATCHDOG_SEC=300"
        LABELS ${_group})
endforeach()
# Benchmark smoke test: validates that the benchmark runs and emits JSON/CSV,
# not performance thresholds.
add_test(NAME aegis.benchmark_smoke
         COMMAND aegis_benchmark --quick --json ${CMAKE_BINARY_DIR}/bench_smoke.json
                                 --csv ${CMAKE_BINARY_DIR}/bench_smoke.csv)
set_tests_properties(aegis.benchmark_smoke PROPERTIES
    WORKING_DIRECTORY ${CMAKE_BINARY_DIR} TIMEOUT 900 LABELS benchmark)
# Regression (PR #1 review): CPU 4000 cannot be pinned anywhere (beyond the
# Windows 64-bit mask and glibc's CPU_SETSIZE), so the producer and consumer
# threads both take the pin-failure path concurrently. Under TSan any race in
# that path fails this test.
add_test(NAME aegis.benchmark_pin_failure
         COMMAND aegis_benchmark --quick --only spsc_throughput --pin 4000,4000
                                 --json ${CMAKE_BINARY_DIR}/bench_pin_failure.json)
set_tests_properties(aegis.benchmark_pin_failure PROPERTIES
    WORKING_DIRECTORY ${CMAKE_BINARY_DIR} TIMEOUT 900 LABELS benchmark)
# Regression (PR #1 review): with --pin the main thread is pinned for the
# single-threaded benchmarks; the pipeline benchmark must restore its original
# affinity first (Linux threads inherit it). The benchmark fails its pipeline
# result if the engine's threads would start with a narrower CPU set.
add_test(NAME aegis.benchmark_pipeline_after_pin
         COMMAND aegis_benchmark --quick --only pipeline --pin 0,0
                                 --json ${CMAKE_BINARY_DIR}/bench_pipeline_after_pin.json)
set_tests_properties(aegis.benchmark_pipeline_after_pin PROPERTIES
    WORKING_DIRECTORY ${CMAKE_BINARY_DIR} TIMEOUT 900 LABELS benchmark)
# Regression (PR #1 review): compiler flags with quotes or backslashes must be
# escaped in the generated build-info header.
add_test(NAME aegis.build_info_escaping
         COMMAND ${CMAKE_COMMAND} -DSRC_DIR=${CMAKE_SOURCE_DIR} -DOUT_DIR=${CMAKE_BINARY_DIR}
                 -P ${CMAKE_SOURCE_DIR}/cmake/test_build_info_escaping.cmake)
