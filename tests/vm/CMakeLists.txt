add_executable(test_qnxbpf_vm test_qnxbpf_vm.c)
target_link_libraries(test_qnxbpf_vm PRIVATE qnxbpf_vm)
add_test(NAME qnxbpf_vm COMMAND test_qnxbpf_vm)
