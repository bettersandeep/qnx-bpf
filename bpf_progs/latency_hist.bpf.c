/*
 * latency_hist: log2 histogram of the cycles between intercept and probe.
 *
 * map[16] counts deltas of 0 or 1 unit. map[16 + n] counts deltas in
 * [2^n, 2^(n+1)). map[31] also counts every larger delta.
 *
 * One unit is 2^LATENCY_SHIFT cycles. The cycle counter rate differs between
 * boards, so raise the shift on a fast x86_64 counter if map[31] fills up.
 */
#include "qnxbpf_helpers.h"

#ifndef LATENCY_SHIFT
#define LATENCY_SHIFT 0
#endif

uint64_t latency_hist(struct qnxbpf_ctx *ctx)
{
    uint64_t now = qnxbpf_clock_cycles();
    uint64_t start = ctx->timestamp_cycles;
    uint64_t delta = 0;
    uint64_t bucket = 0;

    /* Counters on two cores can differ a little. Treat "before start" as 0. */
    if (now > start) {
        delta = (now - start) >> LATENCY_SHIFT;
    }

    if (delta >= (1ULL << (QNXBPF_HIST_BUCKETS - 1))) {
        bucket = QNXBPF_HIST_BUCKETS - 1;
    } else {
        if (delta >= (1ULL << 8)) {
            delta >>= 8;
            bucket += 8;
        }
        if (delta >= (1ULL << 4)) {
            delta >>= 4;
            bucket += 4;
        }
        if (delta >= (1ULL << 2)) {
            delta >>= 2;
            bucket += 2;
        }
        if (delta >= (1ULL << 1)) {
            bucket += 1;
        }
    }

    qnxbpf_map_inc(QNXBPF_MAP_LATENCY_BASE + bucket, 1);
    return QNXBPF_ACTION_PASS;
}
