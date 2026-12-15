/*
 * eBPF-side view of include/qnxbpf_abi.h.
 *
 * This header has no includes on purpose. The ABI header pulls in <stdint.h>,
 * and "clang -target bpf" cannot parse the macOS or glibc system headers.
 * The constants and struct qnxbpf_ctx must stay identical to the ABI header.
 * cli/test_cli.py compares the constants. The static asserts pin the layout.
 *
 * Rules for a program that the loader accepts:
 *   - one function for each file, in the default .text section
 *   - no global variables and no string literals (they need ELF relocations)
 *   - no loops and no calls to other eBPF functions
 */
#ifndef QNXBPF_HELPERS_H
#define QNXBPF_HELPERS_H

typedef __UINT8_TYPE__  uint8_t;
typedef __UINT32_TYPE__ uint32_t;
typedef __INT32_TYPE__  int32_t;
typedef __UINT64_TYPE__ uint64_t;

#define QNXBPF_MAX_PAYLOAD        256U
#define QNXBPF_MAP_ENTRIES        64U
#define QNXBPF_HIST_BUCKETS       16U

#define QNXBPF_ACTION_PASS        0U
#define QNXBPF_ACTION_DROP        1U
#define QNXBPF_ACTION_MODIFY      2U
#define QNXBPF_ACTION_INJECT_ERR  3U

#define QNXBPF_OP_READ            1U
#define QNXBPF_OP_WRITE           2U
#define QNXBPF_OP_DEVCTL          3U
#define QNXBPF_OP_DEVCTL_REPLY    4U

#define QNXBPF_HELPER_CLOCK_CYCLES  1U
#define QNXBPF_HELPER_MAP_INC       2U
#define QNXBPF_HELPER_MAP_UPDATE    3U
#define QNXBPF_HELPER_MAP_LOOKUP    4U
#define QNXBPF_HELPER_LOG_EVENT     5U
#define QNXBPF_HELPER_GET_PID       6U

/* Map slots that the programs in this directory use. */
#define QNXBPF_MAP_PASSED         0U
#define QNXBPF_MAP_DROPPED        1U
#define QNXBPF_MAP_FAULT_COUNT    2U
#define QNXBPF_MAP_STRESS_HASH    3U
#define QNXBPF_MAP_LATENCY_BASE   16U
#define QNXBPF_MAP_TRACE_TOTAL    40U
#define QNXBPF_MAP_TRACE_COMM     41U
#define QNXBPF_MAP_TRACE_THREAD   42U
#define QNXBPF_MAP_TRACE_KERCALL  43U
#define QNXBPF_MAP_TRACE_CPU0     44U
#define QNXBPF_MAP_TRACE_CPU1     45U
#define QNXBPF_MAP_TRACE_TRIGGERS 46U

/* Internal QNX trace classes (_NTO_TRACE_GETEVENT_C(h) >> 10). */
#define QNXBPF_TRACE_CLASS_KERCALL 2U
#define QNXBPF_TRACE_CLASS_THREAD  4U
#define QNXBPF_TRACE_CLASS_COMM    7U

struct qnxbpf_ctx {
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
};

_Static_assert(__builtin_offsetof(struct qnxbpf_ctx, op) == 8, "ctx.op offset");
_Static_assert(__builtin_offsetof(struct qnxbpf_ctx, timestamp_cycles) == 24, "ctx.timestamp_cycles offset");
_Static_assert(__builtin_offsetof(struct qnxbpf_ctx, payload_len) == 32, "ctx.payload_len offset");
_Static_assert(__builtin_offsetof(struct qnxbpf_ctx, inject_errno) == 36, "ctx.inject_errno offset");
_Static_assert(__builtin_offsetof(struct qnxbpf_ctx, payload) == 40, "ctx.payload offset");
_Static_assert(sizeof(struct qnxbpf_ctx) == 296, "ctx size");

/* One frame on /dev/sensor0. */
struct qnxbpf_sensor_frame {
    uint32_t msg_id;
    int32_t  value;
};

_Static_assert(sizeof(struct qnxbpf_sensor_frame) == 8, "sensor frame size");

/* One QNX 8.0 kernel traceevent_t unpacked into ctx->payload for qnx-bpf-trace. */
struct qnxbpf_trace_rec {
    uint32_t header;
    uint32_t ev_class;
    uint32_t ev_id;
    uint32_t cpu;
    uint32_t data0;
    uint32_t data1;
    uint32_t data2;
};

_Static_assert(sizeof(struct qnxbpf_trace_rec) == 28, "trace record size");

/*
 * Helper calls. Clang turns each constant pointer into "call <id>".
 * All arguments and results are plain integers. No helper takes a pointer.
 * qnxbpf_map_lookup returns the map value, not an address.
 */
static uint64_t (*const qnxbpf_clock_cycles)(void) =
    (void *)QNXBPF_HELPER_CLOCK_CYCLES;
static uint64_t (*const qnxbpf_map_inc)(uint64_t index, uint64_t delta) =
    (void *)QNXBPF_HELPER_MAP_INC;
static uint64_t (*const qnxbpf_map_update)(uint64_t index, uint64_t value) =
    (void *)QNXBPF_HELPER_MAP_UPDATE;
static uint64_t (*const qnxbpf_map_lookup)(uint64_t index) =
    (void *)QNXBPF_HELPER_MAP_LOOKUP;
static uint64_t (*const qnxbpf_log_event)(uint64_t action, uint64_t code, uint64_t value) =
    (void *)QNXBPF_HELPER_LOG_EVENT;
static uint64_t (*const qnxbpf_get_pid)(void) =
    (void *)QNXBPF_HELPER_GET_PID;

#endif /* QNXBPF_HELPERS_H */
