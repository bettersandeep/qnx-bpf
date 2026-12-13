add_library(qnxbpf_vm STATIC
    qnxbpf_vm.c
    qnxbpf_verifier.c
    qnxbpf_elf.c
)

target_include_directories(qnxbpf_vm PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${PROJECT_SOURCE_DIR}/include
)

if(QNXBPF_ENABLE_JIT)
    target_compile_definitions(qnxbpf_vm PRIVATE QNXBPF_ENABLE_JIT)
endif()
