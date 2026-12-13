/*
 * stress_probe: fixed CPU load of 256 hash rounds for each invocation.
 *
 * Attach this probe to show that SCHED_SPORADIC and RUNMASK on QNX 8.0 keep
 * probe load away from the real-time control loop. Every run executes the same
 * instructions: there is no loop and no branch. map[3] chains the hash from
 * run to run, so the compiler cannot remove the work.
 */
#include "qnxbpf_helpers.h"

#define HASH_SEED        0x9E3779B97F4A7C15ULL
#define HASH_MULTIPLIER  0x5BD1E995ULL

#define HASH_ROUND(hash)           \
    do {                           \
        (hash) ^= (hash) << 13;    \
        (hash) ^= (hash) >> 7;     \
        (hash) ^= (hash) << 17;    \
        (hash) *= HASH_MULTIPLIER; \
    } while (0)

#define HASH_4_ROUNDS(hash) \
    HASH_ROUND(hash); HASH_ROUND(hash); HASH_ROUND(hash); HASH_ROUND(hash)
#define HASH_16_ROUNDS(hash) \
    HASH_4_ROUNDS(hash); HASH_4_ROUNDS(hash); HASH_4_ROUNDS(hash); HASH_4_ROUNDS(hash)
#define HASH_64_ROUNDS(hash) \
    HASH_16_ROUNDS(hash); HASH_16_ROUNDS(hash); HASH_16_ROUNDS(hash); HASH_16_ROUNDS(hash)
#define HASH_256_ROUNDS(hash) \
    HASH_64_ROUNDS(hash); HASH_64_ROUNDS(hash); HASH_64_ROUNDS(hash); HASH_64_ROUNDS(hash)

uint64_t stress_probe(struct qnxbpf_ctx *ctx)
{
    uint64_t hash = qnxbpf_map_lookup(QNXBPF_MAP_STRESS_HASH) + HASH_SEED;

    (void)ctx;
    HASH_256_ROUNDS(hash);

    qnxbpf_map_update(QNXBPF_MAP_STRESS_HASH, hash);
    return QNXBPF_ACTION_PASS;
}
