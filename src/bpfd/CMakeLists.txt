find_package(Threads REQUIRED)

# Telemetry page and device access. The demo targets link this too.
add_library(bpfd_shm STATIC bpfd_shm.c)
target_include_directories(bpfd_shm PUBLIC ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_SOURCE_DIR}/include)
target_link_libraries(bpfd_shm PUBLIC Threads::Threads)

add_executable(qnxbpf-bridge qnxbpf_bridge.c)
target_link_libraries(qnxbpf-bridge PRIVATE bpfd_shm)
if(CMAKE_SYSTEM_NAME STREQUAL "QNX")
    target_link_libraries(qnxbpf-bridge PRIVATE socket)
endif()

# src/vm makes the qnxbpf_vm target (libqnxbpf_vm.a) and qnxbpf_vm.h.
if(TARGET qnxbpf_vm)
    target_link_libraries(qnxbpf-bridge PRIVATE qnxbpf_vm)

    add_executable(qnx-bpfd bpfd_main.c)
    target_include_directories(qnx-bpfd PRIVATE ${CMAKE_SOURCE_DIR}/src/vm)
    target_link_libraries(qnx-bpfd PRIVATE bpfd_shm qnxbpf_vm)
    install(TARGETS qnx-bpfd RUNTIME DESTINATION bin)

    add_executable(qnx-bpf-trace trace_consumer.c)
    target_include_directories(qnx-bpf-trace PRIVATE ${CMAKE_SOURCE_DIR}/src/vm)
    target_link_libraries(qnx-bpf-trace PRIVATE bpfd_shm qnxbpf_vm)
    install(TARGETS qnx-bpf-trace RUNTIME DESTINATION bin)
else()
    message(WARNING "Target qnxbpf_vm not found (src/vm is missing). qnx-bpfd is NOT built.")
endif()

install(TARGETS qnxbpf-bridge RUNTIME DESTINATION bin)
