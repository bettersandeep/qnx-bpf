add_executable(sensor_backend sensor_backend.c)
target_link_libraries(sensor_backend PRIVATE bpfd_shm)

add_executable(rt_control_loop rt_control_loop.c)
target_link_libraries(rt_control_loop PRIVATE bpfd_shm)

install(TARGETS sensor_backend rt_control_loop RUNTIME DESTINATION bin)
