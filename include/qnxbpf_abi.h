/*
 * qnx-bpf Shared ABI Contract (Frozen across VM, bpfd, CLI, BPF progs, Studio)
 *
 * Targets: QNX OS 8.0 (aarch64le Raspberry Pi 5, x86_64 QEMU) and POSIX host tests.
 */
#ifndef QNXBPF_ABI_H
#define QNXBPF_ABI_H

#include <stdint.h>
#include <stddef.h>

#ifdef __QNX__
#include <devctl.h>
#else
/* Host-side fallback devctl encoding matching QNX _DCMD_MISC semantics */
#ifndef _DCMD_MISC
#define _DCMD_MISC 0x0500
#endif
#ifndef __DIOT
#define __DIOT(cls, num, type)  ((uint32_t)(((cls) << 16) | ((num) & 0xFF) | (1U << 30)))
#define __DIOF(cls, num, type)  ((uint32_t)(((cls) << 16) | ((num) & 0xFF) | (2U << 30)))
#define __DIOTF(cls, num, type) ((uint32_t)(((cls) << 16) | ((num) & 0xFF) | (3U << 30)))
#define __DION(cls, num)        ((uint32_t)(((cls) << 16) | ((num) & 0xFF)))
#endif
#endif

#define QNXBPF_ABI_VERSION        1U
#define QNXBPF_MAGIC              0x51425046U /* "QBPF" */

#define QNXBPF_DEV_PATH           "/dev/qnx-bpf"
#define QNXBPF_SHM_PATH           "/qnxbpf_maps"
#define QNXBPF_PRIV_SENSOR_PATH   "/dev/priv/sensor0"
#define QNXBPF_PUB_SENSOR_PATH    "/dev/sensor0"

#define QNXBPF_MAX_PROGS          16U
#define QNXBPF_MAX_PROG_BYTES     8192U  /* Fits QNX 14-bit devctl() max size (16383 B) */
#define QNXBPF_MAX_INSNS          1024U
#define QNXBPF_MAX_PAYLOAD        256U
#define QNXBPF_MAX_NAME           64U
#define QNXBPF_MAX_PATH           128U
#define QNXBPF_MAP_ENTRIES        64U
#define QNXBPF_HIST_BUCKETS       16U
#define QNXBPF_EVENT_RING_SIZE    128U

/* eBPF program return actions */
#define QNXBPF_ACTION_PASS        0U
#define QNXBPF_ACTION_DROP        1U
#define QNXBPF_ACTION_MODIFY      2U
#define QNXBPF_ACTION_INJECT_ERR  3U
#define QNXBPF_ACTION_SECPOL_EPERM 99U

/* Execution modes */
#define QNXBPF_MODE_INTERPRETER   0U /* W^X safe, no PROT_WRITE|PROT_EXEC */
#define QNXBPF_MODE_JIT           1U /* Requires PROCMGR_AID_PROT_EXEC + I-cache flush */

/* Intercepted operation types */
#define QNXBPF_OP_READ            1U
#define QNXBPF_OP_WRITE           2U
#define QNXBPF_OP_DEVCTL          3U
#define QNXBPF_OP_DEVCTL_REPLY    4U

/* Canonical 8-byte sensor/actuator write frame shared by sensor_backend and BPF filters */
typedef struct qnxbpf_sensor_frame {
    uint32_t msg_id;
    int32_t  value;
} qnxbpf_sensor_frame_t;

/* Allowlisted O(1) QNX eBPF helper function IDs */
#define QNXBPF_HELPER_CLOCK_CYCLES  1U
#define QNXBPF_HELPER_MAP_INC       2U
#define QNXBPF_HELPER_MAP_UPDATE    3U
#define QNXBPF_HELPER_MAP_LOOKUP    4U
#define QNXBPF_HELPER_LOG_EVENT     5U
#define QNXBPF_HELPER_GET_PID       6U

/* Internal QNX 8.0 trace classes (_NTO_TRACE_GETEVENT_C(h) >> 10) for qnx-bpf-trace. */
#define QNXBPF_TRACE_CLASS_KERCALL  2U
#define QNXBPF_TRACE_CLASS_THREAD   4U
#define QNXBPF_TRACE_CLASS_COMM     7U

/* Context passed in R1 to every eBPF program */
typedef struct qnxbpf_ctx {
    uint32_t magic;
    uint32_t version;
    uint32_t op;
    uint32_t client_pid;
    uint32_t client_tid;
    uint32_t dcmd;
    uint64_t timestamp_cycles;
    uint32_t payload_len;
    int32_t  inject_errno;
    uint8_t  payload[QNXBPF_MAX_PAYLOAD];
} qnxbpf_ctx_t;

/* Verification result returned on program load */
typedef struct qnxbpf_verify_report {
    uint32_t passed;
    uint32_t insn_count;
    uint32_t max_insn_limit;
    uint32_t helper_mask;
    uint32_t uses_backward_jump;
    uint32_t reserved;
    char     error_msg[128];
} qnxbpf_verify_report_t;

/* devctl request: load an eBPF ELF or raw bytecode program */
typedef struct qnxbpf_load_req {
    uint32_t prog_id;
    uint32_t exec_mode;       /* QNXBPF_MODE_INTERPRETER or QNXBPF_MODE_JIT */
    uint32_t is_elf;          /* 1 = ELF (.bpf.o), 0 = raw BPF instructions */
    uint32_t code_len;
    char     name[QNXBPF_MAX_NAME];
    char     target_path[QNXBPF_MAX_PATH];
    uint8_t  code[QNXBPF_MAX_PROG_BYTES];
    qnxbpf_verify_report_t report;
} qnxbpf_load_req_t;

/* devctl request: attach or detach a loaded program to a mediated path */
typedef struct qnxbpf_attach_req {
    uint32_t prog_id;
    uint32_t attach;          /* 1 = attach, 0 = detach */
    char     target_path[QNXBPF_MAX_PATH];
} qnxbpf_attach_req_t;

/* devctl request: toggle SCHED_SPORADIC isolation or execution mode */
typedef struct qnxbpf_config_req {
    uint32_t sporadic_enabled;
    uint32_t budget_ms;
    uint32_t period_ms;
    uint32_t low_prio;
    uint32_t high_prio;
    uint32_t probe_core_mask;
} qnxbpf_config_req_t;

/* Per-program telemetry in /dev/shmem/qnxbpf_maps */
typedef struct qnxbpf_prog_stats {
    uint32_t active;
    uint32_t prog_id;
    uint32_t exec_mode;
    uint32_t insn_count;
    char     name[QNXBPF_MAX_NAME];
    char     target_path[QNXBPF_MAX_PATH];
    uint64_t invocations;
    uint64_t passes;
    uint64_t drops;
    uint64_t modifications;
    uint64_t injected_errors;
    uint64_t total_cycles;
    uint64_t max_cycles;
    uint64_t last_exec_ns;
} qnxbpf_prog_stats_t;

/* Critical control loop jitter metrics (proving SCHED_SPORADIC + RUNMASK isolation) */
typedef struct qnxbpf_rt_metrics {
    uint32_t sporadic_enabled;
    uint32_t stress_probe_active;
    uint32_t control_core;
    uint32_t probe_core;
    uint64_t ticks_total;
    uint64_t deadline_misses;
    uint64_t p50_jitter_ns;
    uint64_t p99_jitter_ns;
    uint64_t max_jitter_ns;
    uint64_t hist_buckets[QNXBPF_HIST_BUCKETS]; /* log2 microseconds: <1, <2, <4 ... */
} qnxbpf_rt_metrics_t;

/* Audit / secpol / BPF event entry */
typedef struct qnxbpf_event {
    uint64_t seq;
    uint64_t timestamp_cycles;
    uint32_t client_pid;
    uint32_t action;          /* QNXBPF_ACTION_* or 99 = SECPOL_EPERM */
    uint32_t prog_id;
    int32_t  err_code;
    char     summary[96];
} qnxbpf_event_t;

/* Shared-memory telemetry layout mapped at /dev/shmem/qnxbpf_maps */
typedef struct qnxbpf_shm_state {
    uint32_t magic;
    uint32_t version;
    uint64_t cycles_per_sec;
    uint64_t seq_lock;        /* even = stable, odd = writer updating */
    uint32_t active_prog_count;
    uint32_t secpol_eperm_count;
    uint64_t map_values[QNXBPF_MAP_ENTRIES];
    qnxbpf_prog_stats_t progs[QNXBPF_MAX_PROGS];
    qnxbpf_rt_metrics_t rt;
    uint32_t event_head;
    uint32_t reserved;
    qnxbpf_event_t events[QNXBPF_EVENT_RING_SIZE];
} qnxbpf_shm_state_t;

/* devctl command codes for /dev/qnx-bpf */
#define DCMD_QNXBPF_LOAD       __DIOTF(_DCMD_MISC, 1, qnxbpf_load_req_t)
#define DCMD_QNXBPF_UNLOAD     __DIOT(_DCMD_MISC,  2, uint32_t)
#define DCMD_QNXBPF_ATTACH     __DIOT(_DCMD_MISC,  3, qnxbpf_attach_req_t)
#define DCMD_QNXBPF_CONFIG     __DIOT(_DCMD_MISC,  4, qnxbpf_config_req_t)
#define DCMD_QNXBPF_PING       __DION(_DCMD_MISC,  5)

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(qnxbpf_load_req_t) < 16384U,
               "qnxbpf_load_req_t must fit QNX 14-bit devctl size limit");
#endif

#endif /* QNXBPF_ABI_H */
