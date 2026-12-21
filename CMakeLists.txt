cmake_minimum_required(VERSION 3.24)
project(netguard VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(NETGUARD_SANITIZE "Build with AddressSanitizer + UndefinedBehaviorSanitizer" OFF)
option(NETGUARD_FUZZ "Build libFuzzer targets (clang only)" OFF)
option(NETGUARD_TESTS "Build unit tests" ON)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

add_compile_options(-Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion -Werror)
if(NETGUARD_SANITIZE)
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all)
  add_link_options(-fsanitize=address,undefined)
endif()
# Hardening flags for the release binary
add_compile_options(-D_FORTIFY_SOURCE=3 -fstack-protector-strong)

add_library(netguard_core
  src/pcap_reader.cpp
  src/decoder.cpp
  src/flow_table.cpp
  src/aho_corasick.cpp
  src/rules.cpp
  src/engine.cpp
  src/detectors.cpp
  src/json.cpp
  src/ip.cpp
)
target_include_directories(netguard_core PUBLIC include)

add_executable(netguard src/main.cpp)
target_link_libraries(netguard PRIVATE netguard_core)

add_executable(make_pcap tools/make_pcap.cpp)
target_link_libraries(make_pcap PRIVATE netguard_core)

add_executable(netguard_bench bench/bench.cpp)
target_link_libraries(netguard_bench PRIVATE netguard_core)

if(NETGUARD_TESTS)
  # Prefer a system GoogleTest (apt: libgtest-dev, brew: googletest);
  # fall back to fetching a pinned release so CI needs no extra packages.
  find_package(GTest 1.14 QUIET)
  if(NOT GTest_FOUND)
    include(FetchContent)
    FetchContent_Declare(googletest
      URL https://github.com/google/googletest/archive/refs/tags/v1.15.2.tar.gz
      DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
    set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
    FetchContent_MakeAvailable(googletest)
  endif()
  enable_testing()
  add_executable(netguard_tests
    tests/test_bytes.cpp tests/test_decoder.cpp tests/test_rules.cpp
    tests/test_aho_corasick.cpp tests/test_flow.cpp tests/test_detectors.cpp
    tests/test_end_to_end.cpp tests/test_ip.cpp)
  target_link_libraries(netguard_tests PRIVATE netguard_core GTest::gtest_main)
  # googletest itself does not compile cleanly with every warning we enable
  target_compile_options(netguard_tests PRIVATE -Wno-sign-conversion -Wno-conversion)
  # The end-to-end test generates its pcap with the make_pcap tool of the SAME build tree
  # (build/, build-asan/, ...), so the absolute path is compiled in.
  add_dependencies(netguard_tests make_pcap)
  target_compile_definitions(netguard_tests PRIVATE NETGUARD_MAKE_PCAP="$<TARGET_FILE:make_pcap>")
  include(GoogleTest)
  gtest_discover_tests(netguard_tests WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
endif()

if(NETGUARD_FUZZ)
  foreach(t decoder rules)
    add_executable(fuzz_${t} fuzz/fuzz_${t}.cpp)
    target_link_libraries(fuzz_${t} PRIVATE netguard_core)
    target_compile_options(fuzz_${t} PRIVATE -fsanitize=fuzzer,address,undefined)
    target_link_options(fuzz_${t} PRIVATE -fsanitize=fuzzer,address,undefined)
  endforeach()
endif()
