cmake_minimum_required(VERSION 3.16)
project(gitvault LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(GITVAULT_MAIN ${CMAKE_CURRENT_SOURCE_DIR}/src/main.cpp)
set(GITVAULT_BENCH_MAIN ${CMAKE_CURRENT_SOURCE_DIR}/src/perf_benchmark.cpp)
set(GITVAULT_CLI_BENCH_MAIN ${CMAKE_CURRENT_SOURCE_DIR}/src/cli_perf_benchmark.cpp)

file(GLOB_RECURSE GITVAULT_CORE_SOURCES ${CMAKE_CURRENT_SOURCE_DIR}/src/*.cpp)
list(REMOVE_ITEM GITVAULT_CORE_SOURCES
  ${GITVAULT_MAIN}
  ${GITVAULT_BENCH_MAIN}
  ${GITVAULT_CLI_BENCH_MAIN})

add_library(gitvault_core ${GITVAULT_CORE_SOURCES})
target_include_directories(gitvault_core PUBLIC src)

find_package(OpenSSL REQUIRED COMPONENTS SSL Crypto)
target_compile_definitions(gitvault_core PUBLIC CPPHTTPLIB_OPENSSL_SUPPORT)
target_link_libraries(gitvault_core PUBLIC OpenSSL::SSL OpenSSL::Crypto)

add_executable(gitvault ${GITVAULT_MAIN})
target_link_libraries(gitvault PRIVATE gitvault_core)

add_executable(gitvault-bench ${GITVAULT_BENCH_MAIN})
target_link_libraries(gitvault-bench PRIVATE gitvault_core)

add_executable(gitvault-cli-bench ${GITVAULT_CLI_BENCH_MAIN})
target_link_libraries(gitvault-cli-bench PRIVATE gitvault_core)
