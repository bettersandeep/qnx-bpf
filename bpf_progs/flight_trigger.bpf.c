/*
 * flight_trigger: live QNX 8.0 kernel trace flight-recorder trigger.
 *
 * Counts live kernel IPC (COMM) events in map[41] and returns QNXBPF_ACTION_DROP
 * when the IPC burst threshold (20 events) fires, telling qnx-bpf-trace to dump
 * its in-memory circular trace buffer ring to disk for post-mortem analysis.
 */
#include "qnxbpf_helpers.h"

#define TRIGGER_IPC_THRESHOLD 20U

uint64_t flight_trigger(struct qnxbpf_ctx *ctx)
{
    struct qnxbpf_trace_rec rec;

    if (ctx->payload_len < sizeof(rec)) {
        return QNXBPF_ACTION_PASS;
    }

    __builtin_memcpy(&rec, ctx->payload, sizeof(rec));
    qnxbpf_map_inc(QNXBPF_MAP_TRACE_TOTAL, 1);

    if (rec.ev_class == QNXBPF_TRACE_CLASS_COMM) {
        uint64_t comm_count = qnxbpf_map_inc(QNXBPF_MAP_TRACE_COMM, 1);
        if (comm_count >= TRIGGER_IPC_THRESHOLD &&
            qnxbpf_map_lookup(QNXBPF_MAP_TRACE_TRIGGERS) == 0) {
            qnxbpf_map_inc(QNXBPF_MAP_TRACE_TRIGGERS, 1);
            qnxbpf_log_event(QNXBPF_ACTION_DROP, rec.ev_id, comm_count);
            return QNXBPF_ACTION_DROP;
        }
    }

    return QNXBPF_ACTION_PASS;
}
