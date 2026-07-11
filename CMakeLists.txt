cmake_minimum_required(VERSION 3.16)
project(AegisPacketEngine VERSION 1.0)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Configure strict warning and optimization flags
if(MSVC)
    add_compile_options(/std:c++17 /W4 /WX /EHsc /O2 /permissive- /wd4324)
else()
    add_compile_options(-std=c++17 -Wall -Wextra -Werror -Wpedantic -Wshadow -O3 -march=native)
endif()

# Include directories
include_directories(${CMAKE_SOURCE_DIR}/include)

# Core framework sources
set(SOURCES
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

# Unit test binary
add_executable(aegis_tests
    tests/aegis_tests.cpp
    ${SOURCES}
)

# Benchmark binary
add_executable(aegis_benchmark
    tests/aegis_benchmark.cpp
    ${SOURCES}
)

# Copy sample PCAP file to build directory for test execution
configure_file(
    ${CMAKE_SOURCE_DIR}/samples/sample_capture.pcap
    ${CMAKE_BINARY_DIR}/samples/sample_capture.pcap
    COPYONLY
)
