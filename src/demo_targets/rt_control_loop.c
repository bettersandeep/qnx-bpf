/*
 * 1 kHz control loop that measures its own wake-up jitter.
 *
 *   rt_control_loop [-t seconds] [-p priority] [-m deadline-us] [-s]
 *       Run the loop with SCHED_FIFO on core 0. -s starts with the stress
 *       probes on. The bridge can turn them on and off while the loop runs.
 *
 *   rt_control_loop -b
 *       secpol bypass test. Try to open /dev/priv/sensor0 directly. Start it as
 *       the untrusted type: on -T untrusted_client_t rt_control_loop -b
 *       Exit status: 0 = secpol denied it (EPERM), 1 = the bypass worked,
 *       2 = no result.
 */
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#ifdef __QNX__
#include <sys/mman.h>
#include <sys/neutrino.h>
#endif

#include "bpfd_shm.h"
#include "qnxbpf_abi.h"

#define CONTROL_CORE          0U
#define PERIOD_NS             1000000ULL
#define TICKS_PER_SECOND      1000ULL
#define PUBLISH_EVERY_TICKS   100U
#define STRESS_THREAD_COUNT   2U

/* Fine histogram for percentiles: 16 steps per power of two, about 6 % error. */
#define FINE_STEPS            16U
#define FINE_BUCKETS          (61U * FINE_STEPS)

typedef struct loop_config {
    uint64_t duration_ticks; /* 0 = run until killed */
    int priority;
    uint64_t deadline_ns;    /* a wake-up later than this is a miss */
    bool stress_on;
    bool bypass_test;
} loop_config_t;

typedef struct jitter_stats {
    uint64_t ticks;
    uint64_t misses;
    uint64_t max_ns;
    uint64_t coarse[QNXBPF_HIST_BUCKETS];
    uint64_t fine[FINE_BUCKETS];
} jitter_stats_t;

static unsigned fine_bucket(uint64_t value)
{
    if (value < FINE_STEPS) {
        return (unsigned)value;
    }
    unsigned top_bit = 63U - (unsigned)__builtin_clzll(value);
    unsigned step = (unsigned)(value >> (top_bit - 4U)) & (FINE_STEPS - 1U);
    return (top_bit - 3U) * FINE_STEPS + step;
}

static uint64_t fine_bucket_upper_limit(unsigned bucket)
{
    if (bucket < FINE_STEPS) {
        return bucket;
    }
    unsigned top_bit = bucket / FINE_STEPS + 3U;
    uint64_t step = bucket % FINE_STEPS;
    return ((FINE_STEPS + step + 1U) << (top_bit - 4U)) - 1U;
}

static uint64_t percentile(const jitter_stats_t *stats, unsigned percent)
{
    uint64_t wanted = (stats->ticks * percent + 99U) / 100U;
    uint64_t seen = 0;
    for (unsigned bucket = 0; bucket < FINE_BUCKETS; bucket++) {
        seen += stats->fine[bucket];
        if (seen >= wanted) {
            uint64_t limit = fine_bucket_upper_limit(bucket);
            return limit < stats->max_ns ? limit : stats->max_ns;
        }
    }
    return stats->max_ns;
}

static void record_jitter(jitter_stats_t *stats, uint64_t jitter_ns, uint64_t deadline_ns)
{
    stats->ticks++;
    stats->coarse[bpfd_hist_bucket(jitter_ns)]++;
    stats->fine[fine_bucket(jitter_ns)]++;
    if (jitter_ns > stats->max_ns) {
        stats->max_ns = jitter_ns;
    }
    if (jitter_ns > deadline_ns) {
        stats->misses++;
    }
}

/*
 * Writes only the fields that this process owns. The daemon owns the sporadic
 * fields and the bridge owns the stress flag. Returns false if another writer
 * has the lock: the loop must not wait for it, so the caller tries again later.
 */
static bool try_publish(qnxbpf_shm_state_t *state, jitter_stats_t *stats,
                        uint32_t *last_sporadic, uint32_t *last_stress)
{
    uint64_t held;
    if (!bpfd_shm_try_write_lock(state, &held)) {
        return false;
    }
    qnxbpf_rt_metrics_t *rt = &state->rt;
    if (rt->sporadic_enabled != *last_sporadic || rt->stress_probe_active != *last_stress) {
        *last_sporadic = rt->sporadic_enabled;
        *last_stress = rt->stress_probe_active;
        memset(stats, 0, sizeof(*stats));
    }
    uint64_t p50_ns = stats->ticks > 0 ? percentile(stats, 50) : 0;
    uint64_t p99_ns = stats->ticks > 0 ? percentile(stats, 99) : 0;

    rt->control_core = CONTROL_CORE;
    rt->ticks_total = stats->ticks;
    rt->deadline_misses = stats->misses;
    rt->p50_jitter_ns = p50_ns;
    rt->p99_jitter_ns = p99_ns;
    rt->max_jitter_ns = stats->max_ns;
    memcpy(rt->hist_buckets, stats->coarse, sizeof(rt->hist_buckets));
    bpfd_shm_write_unlock(state, held);
    return true;
}

static uint64_t monotonic_ns(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (uint64_t)now.tv_sec * 1000000000ULL + (uint64_t)now.tv_nsec;
}

static void sleep_until(uint64_t wake_ns)
{
#ifdef __APPLE__
    /* macOS has no clock_nanosleep(). */
    uint64_t now_ns = monotonic_ns();
    if (now_ns >= wake_ns) {
        return;
    }
    uint64_t remaining_ns = wake_ns - now_ns;
    struct timespec delay = {
        .tv_sec = (time_t)(remaining_ns / 1000000000ULL),
        .tv_nsec = (long)(remaining_ns % 1000000000ULL),
    };
    nanosleep(&delay, NULL);
#else
    struct timespec wake = {
        .tv_sec = (time_t)(wake_ns / 1000000000ULL),
        .tv_nsec = (long)(wake_ns % 1000000000ULL),
    };
    while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &wake, NULL) == EINTR) {
    }
#endif
}

/*
 * Sleeps until wake_ns and returns how late the thread woke up.
 * The wake time is converted to cycles again for each tick. With one
 * conversion at the start, the rounding error would grow for hours.
 */
static uint64_t sleep_and_measure_jitter(uint64_t wake_ns)
{
    uint64_t now_ns = monotonic_ns();
    uint64_t now_cycles = bpfd_cycles();
    if (now_ns >= wake_ns) {
        return now_ns - wake_ns;
    }
    uint64_t wake_cycles = now_cycles +
                           (wake_ns - now_ns) * bpfd_cycles_per_sec() / 1000000000ULL;

    sleep_until(wake_ns);

    uint64_t woke_cycles = bpfd_cycles();
    return woke_cycles > wake_cycles ? bpfd_cycles_to_ns(woke_cycles - wake_cycles) : 0;
}

static void become_real_time(int priority)
{
#ifdef __QNX__
    if (ThreadCtl(_NTO_TCTL_RUNMASK, (void *)(uintptr_t)(1U << CONTROL_CORE)) == -1) {
        fprintf(stderr, "rt_control_loop: cannot pin to core %u: %s\n", CONTROL_CORE,
                strerror(errno));
        exit(EXIT_FAILURE);
    }
    if (mlockall(MCL_CURRENT | MCL_FUTURE) == -1) {
        fprintf(stderr, "rt_control_loop: cannot lock memory: %s\n", strerror(errno));
    }
#else
    fprintf(stderr, "rt_control_loop: HOST SIMULATION, not pinned. "
                    "The jitter values do not show QNX behavior.\n");
#endif
    struct sched_param param;
    memset(&param, 0, sizeof(param));
    param.sched_priority = priority;
    int error = pthread_setschedparam(pthread_self(), SCHED_FIFO, &param);
    if (error != 0) {
        fprintf(stderr, "rt_control_loop: cannot use SCHED_FIFO priority %d: %s\n", priority,
                strerror(error));
#ifdef __QNX__
        exit(EXIT_FAILURE);
#endif
    }
}

/* Reads the mediated sensor as fast as possible. Each read runs the probes. */
static void *run_stress_probe(void *argument)
{
    const qnxbpf_shm_state_t *state = argument;
    const struct timespec pause = { .tv_sec = 0, .tv_nsec = 50000000L };
    int fd = -1;
    for (;;) {
        if (__atomic_load_n(&state->rt.stress_probe_active, __ATOMIC_RELAXED) == 0) {
            nanosleep(&pause, NULL);
            continue;
        }
        if (fd == -1) {
            fd = bpfd_dev_open(QNXBPF_PUB_SENSOR_PATH);
        }
        if (fd == -1) {
            nanosleep(&pause, NULL);
            continue;
        }

        uint8_t buffer[QNXBPF_MAX_PAYLOAD];
        size_t received = 0;
        int error = bpfd_dev_read(fd, buffer, sizeof(buffer), &received);
        /* A probe that denies the read is normal here. A lost server is not. */
        if (error == EPIPE || error == EBADF || error == ESRCH || error == ENXIO) {
            close(fd);
            fd = -1;
        }
    }
    return NULL;
}

static void set_stress_flag(qnxbpf_shm_state_t *state, uint32_t value)
{
    uint64_t held = bpfd_shm_write_lock(state);
    state->rt.stress_probe_active = value;
    bpfd_shm_write_unlock(state, held);
}

static int run_control_loop(const loop_config_t *config)
{
    static jitter_stats_t stats;

    qnxbpf_shm_state_t *state = bpfd_shm_open(true);
    if (state == NULL && (errno == ENOENT || errno == EAGAIN)) {
        state = bpfd_shm_create();
    }
    if (state == NULL) {
        fprintf(stderr, "rt_control_loop: cannot map %s: %s\n", QNXBPF_SHM_PATH, strerror(errno));
        return EXIT_FAILURE;
    }
    if (config->stress_on) {
        set_stress_flag(state, 1);
    }

    /* Start these first. Later they would inherit the real-time settings. */
    for (unsigned i = 0; i < STRESS_THREAD_COUNT; i++) {
        pthread_t thread;
        int error = pthread_create(&thread, NULL, run_stress_probe, state);
        if (error != 0) {
            fprintf(stderr, "rt_control_loop: cannot start stress thread: %s\n", strerror(error));
            return EXIT_FAILURE;
        }
        pthread_detach(thread);
    }
    become_real_time(config->priority);

    bool publish_is_due = false;
    uint64_t total_ticks = 0;
    uint32_t last_sporadic = state->rt.sporadic_enabled;
    uint32_t last_stress = state->rt.stress_probe_active;
    uint64_t wake_ns = monotonic_ns() + PERIOD_NS;
    while (config->duration_ticks == 0 || total_ticks < config->duration_ticks) {
        uint64_t jitter_ns = sleep_and_measure_jitter(wake_ns);
        record_jitter(&stats, jitter_ns, config->deadline_ns);
        total_ticks++;

        /* After a long delay, skip the lost periods and do not run in a burst. */
        wake_ns += PERIOD_NS * (1U + jitter_ns / PERIOD_NS);

        if (total_ticks % PUBLISH_EVERY_TICKS == 0) {
            publish_is_due = true;
        }
        if (publish_is_due && try_publish(state, &stats, &last_sporadic, &last_stress)) {
            publish_is_due = false;
        }
    }

    if (config->stress_on) {
        set_stress_flag(state, 0);
    }
    printf("ticks=%llu misses=%llu p50=%llu ns p99=%llu ns max=%llu ns\n",
           (unsigned long long)stats.ticks, (unsigned long long)stats.misses,
           (unsigned long long)percentile(&stats, 50), (unsigned long long)percentile(&stats, 99),
           (unsigned long long)stats.max_ns);
    return EXIT_SUCCESS;
}

static int run_bypass_test(void)
{
#ifdef __QNX__
    int fd = bpfd_dev_open(QNXBPF_PRIV_SENSOR_PATH);
    int error = fd == -1 ? errno : 0;
    const char *denied_summary = "secpol denied direct open of " QNXBPF_PRIV_SENSOR_PATH;
    if (fd != -1) {
        close(fd);
    }
#else
    /* A host has no secpol. Record the expected event, and say that it is not real. */
    int error = EPERM;
    const char *denied_summary = "SIMULATED secpol denial of " QNXBPF_PRIV_SENSOR_PATH;
#endif

    if (error == 0) {
        printf("FAIL: opened %s directly. The security policy is not active.\n",
               QNXBPF_PRIV_SENSOR_PATH);
        return 1;
    }
    if (error == EACCES) {
        /* The driver's 0600 file mode gives EACCES, with or without a policy. */
        printf("NO RESULT: the file mode of %s denied access, so this does not prove that "
               "secpol is active.\n", QNXBPF_PRIV_SENSOR_PATH);
        return 2;
    }
    if (error != EPERM) {
        printf("NO RESULT: open(%s) gave %s. Is sensor_backend running?\n",
               QNXBPF_PRIV_SENSOR_PATH, strerror(error));
        return 2;
    }

    printf("PASS: %s: %s\n", denied_summary, strerror(error));
    qnxbpf_shm_state_t *state = bpfd_shm_open(true);
    if (state == NULL) {
        fprintf(stderr, "rt_control_loop: event not recorded, cannot write %s: %s\n",
                QNXBPF_SHM_PATH, strerror(errno));
        return 0;
    }
    bpfd_shm_log_event(state, (uint32_t)getpid(), BPFD_EVENT_SECPOL_EPERM, 0, error,
                       denied_summary);
    return 0;
}

static bool parse_u64_arg(const char *text, uint64_t *out)
{
    if (text == NULL || *text < '0' || *text > '9') {
        return false;
    }
    char *end = NULL;
    unsigned long long val = strtoull(text, &end, 10);
    if (end == text || *end != '\0') {
        return false;
    }
    *out = (uint64_t)val;
    return true;
}

static bool parse_options(int argc, char **argv, loop_config_t *config)
{
    int option;
    uint64_t parsed = 0;
    while ((option = getopt(argc, argv, "t:p:m:sb")) != -1) {
        switch (option) {
        case 't':
            if (!parse_u64_arg(optarg, &parsed)) {
                return false;
            }
            config->duration_ticks = parsed * TICKS_PER_SECOND;
            break;
        case 'p':
            if (!parse_u64_arg(optarg, &parsed) || parsed == 0 || parsed > 63U) {
                return false;
            }
            config->priority = (int)parsed;
            break;
        case 'm':
            if (!parse_u64_arg(optarg, &parsed)) {
                return false;
            }
            config->deadline_ns = parsed * 1000U;
            break;
        case 's':
            config->stress_on = true;
            break;
        case 'b':
            config->bypass_test = true;
            break;
        default:
            return false;
        }
    }
    return optind == argc;
}

int main(int argc, char **argv)
{
    loop_config_t config = {
        .duration_ticks = 0,
        .priority = 50,
        .deadline_ns = 100000,
        .stress_on = false,
        .bypass_test = false,
    };
    if (!parse_options(argc, argv, &config)) {
        fprintf(stderr, "usage: %s [-t seconds] [-p priority] [-m deadline-us] [-s] | -b\n",
                argv[0]);
        return 2;
    }
    if (config.bypass_test) {
        return run_bypass_test();
    }
    return run_control_loop(&config);
}
