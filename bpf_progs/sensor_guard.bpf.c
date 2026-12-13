/*
 * sensor_guard: drop unsafe frames before they reach /dev/sensor0.
 *
 * map[0] counts passed frames. map[1] counts dropped frames.
 */
#include "qnxbpf_helpers.h"

#define MAX_MSG_ID  0x700U
#define MAX_VALUE   1500
#define MIN_VALUE   (-1500)

uint64_t sensor_guard(struct qnxbpf_ctx *ctx)
{
    struct qnxbpf_sensor_frame frame;

    if (ctx->payload_len != sizeof(frame)) {
        /* A read or devctl without a frame is normal traffic. */
        if (ctx->op != QNXBPF_OP_WRITE) {
            return QNXBPF_ACTION_PASS;
        }
        /* A write of another size could hide a second, unchecked frame. */
        qnxbpf_map_inc(QNXBPF_MAP_DROPPED, 1);
        qnxbpf_log_event(QNXBPF_ACTION_DROP, 0, ctx->payload_len);
        return QNXBPF_ACTION_DROP;
    }

    __builtin_memcpy(&frame, ctx->payload, sizeof(frame));

    if (frame.msg_id > MAX_MSG_ID || frame.value > MAX_VALUE || frame.value < MIN_VALUE) {
        qnxbpf_map_inc(QNXBPF_MAP_DROPPED, 1);
        qnxbpf_log_event(QNXBPF_ACTION_DROP, frame.msg_id, (uint64_t)frame.value);
        return QNXBPF_ACTION_DROP;
    }

    qnxbpf_map_inc(QNXBPF_MAP_PASSED, 1);
    qnxbpf_log_event(QNXBPF_ACTION_PASS, frame.msg_id, (uint64_t)frame.value);
    return QNXBPF_ACTION_PASS;
}
