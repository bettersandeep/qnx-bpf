/*
 * chaos_fault: fail every 5th write or devctl with EIO.
 *
 * The client and the driver need no code change. map[2] counts the writes and
 * devctls that this program saw.
 */
#include "qnxbpf_helpers.h"

#define FAULT_INTERVAL  5U
#define FAULT_ERRNO     5 /* EIO */

uint64_t chaos_fault(struct qnxbpf_ctx *ctx)
{
    uint64_t count;

    if (ctx->op != QNXBPF_OP_WRITE && ctx->op != QNXBPF_OP_DEVCTL) {
        return QNXBPF_ACTION_PASS;
    }

    /*
     * The increment and the lookup are two steps. If two threads run this
     * program at the same time, one fault can move to a neighbour request.
     */
    qnxbpf_map_inc(QNXBPF_MAP_FAULT_COUNT, 1);
    count = qnxbpf_map_lookup(QNXBPF_MAP_FAULT_COUNT);
    if (count % FAULT_INTERVAL != 0) {
        return QNXBPF_ACTION_PASS;
    }

    ctx->inject_errno = FAULT_ERRNO;
    qnxbpf_log_event(QNXBPF_ACTION_INJECT_ERR, FAULT_ERRNO, count);
    return QNXBPF_ACTION_INJECT_ERR;
}
