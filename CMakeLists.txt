cmake_minimum_required(VERSION 3.16)
project(qnx-bpf VERSION 1.0.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(QNXBPF_BUILD_TESTS "Build unit and benchmark tests" ON)
option(QNXBPF_ENABLE_JIT  "Enable uBPF JIT backend when supported" ON)

add_compile_options(-Wall -Wextra)

include_directories(${CMAKE_SOURCE_DIR}/include)

if(EXISTS "${CMAKE_SOURCE_DIR}/src/vm/CMakeLists.txt")
    add_subdirectory(src/vm)
endif()

if(EXISTS "${CMAKE_SOURCE_DIR}/src/bpfd/CMakeLists.txt")
    add_subdirectory(src/bpfd)
endif()

if(EXISTS "${CMAKE_SOURCE_DIR}/src/demo_targets/CMakeLists.txt")
    add_subdirectory(src/demo_targets)
endif()

if(QNXBPF_BUILD_TESTS)
    enable_testing()
    if(EXISTS "${CMAKE_SOURCE_DIR}/tests/vm/CMakeLists.txt")
        add_subdirectory(tests/vm)
    endif()
endif()
