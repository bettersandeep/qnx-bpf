/*
 * ipc_reply_hist: live QNX 8.0 kernel trace timing histogram (bpftrace-style).
 *
 * Computes inter-event timestamp deltas from live QNX kernel trace events and
 * buckets them into a 16-bin log2 histogram in /dev/shmem/qnxbpf_maps slots
 * 16..31 (QNXBPF_MAP_LATENCY_BASE + bucket), while storing the previous
 * timestamp in map slot 47 and total events in map slot 40.
 */
#include "qnxbpf_helpers.h"

#define QNXBPF_MAP_TRACE_LAST_TS 47U

uint64_t ipc_reply_hist(struct qnxbpf_ctx *ctx)
{
    struct qnxbpf_trace_rec rec;
    uint64_t now_ts;
    uint64_t prev_ts;
    uint64_t delta;
    uint32_t bucket = 0;

    if (ctx->payload_len < sizeof(rec)) {
        return QNXBPF_ACTION_PASS;
    }

    __builtin_memcpy(&rec, ctx->payload, sizeof(rec));
    if ((rec.header & 0x80000000U) != 0U) {
        return QNXBPF_ACTION_PASS;
    }
    qnxbpf_map_inc(QNXBPF_MAP_TRACE_TOTAL, 1);

    now_ts = (uint64_t)rec.data0;
    prev_ts = qnxbpf_map_lookup(QNXBPF_MAP_TRACE_LAST_TS);
    qnxbpf_map_update(QNXBPF_MAP_TRACE_LAST_TS, now_ts);

    if (prev_ts == 0U || now_ts <= prev_ts) {
        return QNXBPF_ACTION_PASS;
    }

    delta = now_ts - prev_ts;
    if (delta > 0xFFFFU) {
        delta = 0xFFFFU;
    }
    if (delta >= 256U) { bucket += 8U; delta >>= 8; }
    if (delta >= 16U)  { bucket += 4U; delta >>= 4; }
    if (delta >= 4U)   { bucket += 2U; delta >>= 2; }
    if (delta >= 2U)   { bucket += 1U; }

    qnxbpf_map_inc(QNXBPF_MAP_LATENCY_BASE + bucket, 1);
    return QNXBPF_ACTION_PASS;
}
