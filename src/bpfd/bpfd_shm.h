/*
 * Shared telemetry page and device access used by qnx-bpfd, qnxbpf-bridge and
 * the demo targets.
 *
 * Telemetry: one qnxbpf_shm_state_t at QNXBPF_SHM_PATH. Several processes write
 * to it (the daemon, the control loop, the bridge), so writers take seq_lock
 * with a compare-and-swap. Readers never take a lock.
 *
 * Device access: bpfd_dev_*() is open/read/write/devctl on QNX. On a POSIX host
 * there are no resource managers, so each device path becomes a Unix socket
 * below $QNXBPF_SIM_DIR (default /tmp/qnxbpf-sim).
 */
#ifndef BPFD_SHM_H
#define BPFD_SHM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "qnxbpf_abi.h"

#define BPFD_EVENT_SECPOL_EPERM 99U

/* Time. ClockCycles() on QNX, CLOCK_MONOTONIC nanoseconds on a host. */
uint64_t bpfd_cycles(void);
uint64_t bpfd_cycles_per_sec(void);
uint64_t bpfd_cycles_to_ns(uint64_t cycles);

/* Create the page if needed, clear it and mark it valid. NULL + errno on failure. */
qnxbpf_shm_state_t *bpfd_shm_create(void);
/* Map a page that already exists. NULL + errno on failure. */
qnxbpf_shm_state_t *bpfd_shm_open(bool writable);

/*
 * Writer side. The returned value is odd and must be passed to unlock.
 * The try variant never waits, so a real-time thread can use it.
 */
uint64_t bpfd_shm_write_lock(qnxbpf_shm_state_t *state);
bool bpfd_shm_try_write_lock(qnxbpf_shm_state_t *state, uint64_t *held);
void bpfd_shm_write_unlock(qnxbpf_shm_state_t *state, uint64_t held);

/* Reader side: copy a consistent page. False if writers never left a gap. */
bool bpfd_shm_snapshot(const qnxbpf_shm_state_t *state, qnxbpf_shm_state_t *copy);

/* Append to the event ring. The caller must hold the write lock. */
void bpfd_shm_append_event(qnxbpf_shm_state_t *state, uint32_t client_pid, uint32_t action,
                           uint32_t prog_id, int32_t err_code, const char *summary);
/* Same, but takes and releases the write lock. */
void bpfd_shm_log_event(qnxbpf_shm_state_t *state, uint32_t client_pid, uint32_t action,
                        uint32_t prog_id, int32_t err_code, const char *summary);

/* log2 microsecond bins: bin 0 is <1 us, bin 1 is <2 us, bin 2 is <4 us ... */
unsigned bpfd_hist_bucket(uint64_t nanoseconds);

/* Open a device for read and write. Returns a descriptor, or -1 and errno. */
int bpfd_dev_open(const char *path);
/* These return 0 or an errno value. */
int bpfd_dev_read(int fd, void *buffer, size_t capacity, size_t *received);
int bpfd_dev_write(int fd, const void *data, size_t length);
/*
 * Sends exactly send_len bytes and accepts up to recv_len bytes, whatever the
 * direction bits in dcmd say. DCMD_QNXBPF_LOAD needs this on QNX: its 33 KB
 * argument overflows the 14-bit size field, which corrupts the direction bits,
 * so plain devctl() would not send the program.
 * received and ret_val can be NULL.
 */
int bpfd_dev_devctl(int fd, uint32_t dcmd, const void *send, size_t send_len,
                    void *recv, size_t recv_len, size_t *received, int32_t *ret_val);

#ifndef __QNX__
/* One simulated resource manager message. data holds the request, then the reply. */
typedef struct bpfd_sim_msg {
    uint32_t op;          /* QNXBPF_OP_READ, QNXBPF_OP_WRITE or QNXBPF_OP_DEVCTL */
    uint32_t client_pid;
    uint32_t client_tid;
    uint32_t dcmd;
    uint8_t *data;
    uint32_t data_len;
    uint32_t reply_capacity;
    uint32_t reply_len;
    int32_t  ret_val;
} bpfd_sim_msg_t;

/* Returns 0 or an errno value for the client. */
typedef int (*bpfd_sim_handler_t)(bpfd_sim_msg_t *message);

/* Serve one device path forever. Returns an errno value only if setup fails. */
int bpfd_sim_serve(const char *path, bpfd_sim_handler_t handler);
#endif

#endif /* BPFD_SHM_H */
