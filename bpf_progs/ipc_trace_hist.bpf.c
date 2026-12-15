/*
 * ipc_trace_hist: live QNX 8.0 kernel trace aggregator (bpftrace-style).
 *
 * Counts live kernel trace events (IPC/COMM, thread switches, kernel calls,
 * and CPU 0 vs CPU 1 distribution) directly into /dev/shmem/qnxbpf_maps
 * slots 40..45 without modifying the QNX microkernel.
 */
#include "qnxbpf_helpers.h"

uint64_t ipc_trace_hist(struct qnxbpf_ctx *ctx)
{
    struct qnxbpf_trace_rec rec;

    if (ctx->payload_len < sizeof(rec)) {
        return QNXBPF_ACTION_PASS;
    }

    __builtin_memcpy(&rec, ctx->payload, sizeof(rec));
    qnxbpf_map_inc(QNXBPF_MAP_TRACE_TOTAL, 1);

    if (rec.ev_class == QNXBPF_TRACE_CLASS_COMM) {
        qnxbpf_map_inc(QNXBPF_MAP_TRACE_COMM, 1);
    } else if (rec.ev_class == QNXBPF_TRACE_CLASS_THREAD) {
        qnxbpf_map_inc(QNXBPF_MAP_TRACE_THREAD, 1);
    } else if (rec.ev_class == QNXBPF_TRACE_CLASS_KERCALL) {
        qnxbpf_map_inc(QNXBPF_MAP_TRACE_KERCALL, 1);
    }

    if (rec.cpu == 0U) {
        qnxbpf_map_inc(QNXBPF_MAP_TRACE_CPU0, 1);
    } else {
        qnxbpf_map_inc(QNXBPF_MAP_TRACE_CPU1, 1);
    }

    return QNXBPF_ACTION_PASS;
}
