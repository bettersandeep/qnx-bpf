/*
 * qnx-bpf-trace: live QNX OS 8.0 kernel trace consumer running verified
 * clang -target bpf programs in user space ("bpftrace for QNX 8.0").
 *
 * Attaches to QNX 8.0's instrumented microkernel trace buffer ring via
 * TraceEvent(_NTO_TRACE_LOGGER_ATTACH / _NTO_TRACE_ALLOCBUFFER /
 * _NTO_TRACE_WAITBUFFER), runs pinned on Core 1 under SCHED_SPORADIC,
 * executes a verified eBPF ELF object on each live kernel event, updates
 * /dev/shmem/qnxbpf_maps, and writes an in-memory flight-recorder ring dump
 * when a probe triggers (returns QNXBPF_ACTION_DROP).
 */
#define _DEFAULT_SOURCE

#include <errno.h>
#include <inttypes.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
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
#include <sys/syspage.h>
#include <sys/trace.h>
#include <sys/utsname.h>
#endif

#include "bpfd_shm.h"
#include "qnxbpf_abi.h"
#include "qnxbpf_vm.h"

#define FLIGHT_RING_BUFS 4U
#define BUFS_PER_CPU     4U

typedef struct trace_rec {
    uint32_t header;
    uint32_t ev_class;
    uint32_t ev_id;
    uint32_t cpu;
    uint32_t data0;
    uint32_t data1;
    uint32_t data2;
} trace_rec_t;

static atomic_bool stop_requested = false;

static void vm_event_sink(void *userdata, uint32_t client_pid, uint32_t action,
                          uint32_t prog_id, int32_t err_code, const char *summary)
{
    qnxbpf_shm_state_t *shm = userdata;
    bpfd_shm_log_event(shm, client_pid, action, prog_id, err_code, summary);
}

static void handle_signal(int sig)
{
    (void)sig;
    atomic_store(&stop_requested, true);
}

static uint8_t *read_file_all(const char *path, size_t *out_len)
{
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        return NULL;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return NULL;
    }
    long sz = ftell(fp);
    if (sz <= 0 || sz > 65536L) {
        fclose(fp);
        errno = EINVAL;
        return NULL;
    }
    rewind(fp);
    uint8_t *buf = malloc((size_t)sz);
    if (buf == NULL) {
        fclose(fp);
        return NULL;
    }
    if (fread(buf, 1, (size_t)sz, fp) != (size_t)sz) {
        free(buf);
        fclose(fp);
        errno = EIO;
        return NULL;
    }
    fclose(fp);
    *out_len = (size_t)sz;
    return buf;
}

#ifdef __QNX__

static void isolate_consumer_thread(void)
{
    /* Pin trace consumer to Core 1 (if >= 2 CPUs) so Core 0 RT loop is untouched. */
    if (_syspage_ptr != NULL && _syspage_ptr->num_cpu >= 2U) {
        unsigned runmask = 1U << 1;
        (void)ThreadCtl(_NTO_TCTL_RUNMASK, (void *)(uintptr_t)runmask);
    }

    struct sched_param sp;
    memset(&sp, 0, sizeof(sp));
    sp.sched_priority = 15;
    sp.sched_ss_low_priority = 8;
    sp.sched_ss_max_repl = 8;
    sp.sched_ss_init_budget.tv_sec = 0;
    sp.sched_ss_init_budget.tv_nsec = 15L * 1000L * 1000L;
    sp.sched_ss_repl_period.tv_sec = 0;
    sp.sched_ss_repl_period.tv_nsec = 100L * 1000L * 1000L;
    (void)pthread_setschedparam(pthread_self(), SCHED_SPORADIC, &sp);
}

typedef struct {
    unsigned duration_sec;
} stopper_args_t;

static void *stopper_thread(void *arg)
{
    stopper_args_t *cfg = arg;
    for (unsigned s = 0; s < cfg->duration_sec && !atomic_load(&stop_requested); s++) {
        sleep(1);
    }
    atomic_store(&stop_requested, true);
    (void)TraceEvent((int)_NTO_TRACE_FLUSHBUFFER);
    (void)TraceEvent((int)_NTO_TRACE_STOP);
    return NULL;
}

static void write_kev_kv(FILE *fp, const char *key, const char *val)
{
    fputs(key, fp);
    fputs("::", fp);
    fputs(val, fp);
}

static void dump_flight_ring(const char *path, tracebuf_t *ring, uint32_t count)
{
    FILE *fp = fopen(path, "wb");
    if (fp == NULL) {
        fprintf(stderr, "qnx-bpf-trace: cannot open flight dump %s: %s\n", path, strerror(errno));
        return;
    }
    uint32_t n = count < FLIGHT_RING_BUFS ? count : FLIGHT_RING_BUFS;
    uint32_t first = (count > FLIGHT_RING_BUFS) ? (count % FLIGHT_RING_BUFS) : 0U;
    uint32_t syspage_len = _syspage_ptr != NULL ? (uint32_t)_syspage_ptr->total_size : 0U;
    uint64_t cps = (_syspage_ptr != NULL) ? SYSPAGE_ENTRY(qtime)->cycles_per_sec : 1000000000ULL;
    uint32_t ncpu = (_syspage_ptr != NULL && _syspage_ptr->num_cpu > 0U) ? _syspage_ptr->num_cpu : 1U;
    char numbuf[64];
    struct utsname uts;
    bool have_uts = (uname(&uts) == 0);

    /* Write standard QNX .kev header (no NULs between fields) compatible with traceprinter. */
    fputs("TRACE_HEADER_BEGIN::", fp);
    write_kev_kv(fp, "TRACE_FILE_NAME", path);
    write_kev_kv(fp, "TRACE_VER_MAJOR", "2");
    write_kev_kv(fp, "TRACE_VER_MINOR", "01");
    write_kev_kv(fp, "TRACE_LITTLE_ENDIAN", "TRUE");
    write_kev_kv(fp, "TRACE_ENCODING", "16 byte events");
    snprintf(numbuf, sizeof(numbuf), "%" PRIu64, cps);
    write_kev_kv(fp, "TRACE_CYCLES_PER_SEC", numbuf);
    snprintf(numbuf, sizeof(numbuf), "%u", ncpu);
    write_kev_kv(fp, "TRACE_CPU_NUM", numbuf);
    write_kev_kv(fp, "TRACE_SYSNAME", have_uts ? uts.sysname : "QNX");
    write_kev_kv(fp, "TRACE_NODENAME", have_uts ? uts.nodename : "noname");
    write_kev_kv(fp, "TRACE_SYS_RELEASE", have_uts ? uts.release : "8.0.0");
    write_kev_kv(fp, "TRACE_MACHINE", have_uts ? uts.machine : "unknown");
    snprintf(numbuf, sizeof(numbuf), "%u", syspage_len);
    write_kev_kv(fp, "TRACE_SYSPAGE_LEN", numbuf);
    fputs("TRACE_HEADER_END::", fp);

    if (syspage_len > 0U && _syspage_ptr != NULL) {
        (void)fwrite(_syspage_ptr, 1, syspage_len, fp);
    }

    size_t total_events = 0;
    for (uint32_t i = 0; i < n; i++) {
        tracebuf_t *tb = &ring[(first + i) % FLIGHT_RING_BUFS];
        uint32_t cnt = tb->h.num_events;
        if (cnt > _TRACELEMENTS) {
            cnt = _TRACELEMENTS;
        }
        if (cnt > 0U) {
            /* QNX kernel leaves CONTROL:BUFFER data[2] (event count) as 0;
             * tracelogger patches it to cnt before writing so libtraceparser accepts it. */
            for (uint32_t j = 0; j < 2U && j < cnt; j++) {
                uint32_t hdr = tb->data[j].header;
                if ((_NTO_TRACE_GETEVENT_C(hdr) >> 10) == _NTO_TRACE_CONTROL &&
                    _NTO_TRACE_GETEVENT(hdr) == _NTO_TRACE_CONTROLBUFFER) {
                    tb->data[j].data[2] = cnt;
                }
            }
            total_events += fwrite(tb->data, sizeof(traceevent_t), cnt, fp);
        }
    }
    long file_bytes = ftell(fp);
    bool write_err = ferror(fp) != 0;
    if (fclose(fp) != 0 || write_err) {
        fprintf(stderr, "qnx-bpf-trace: write error while dumping %s: %s\n",
                path, strerror(errno));
        return;
    }
    printf("qnx-bpf-trace: FLIGHT RECORDER TRIGGERED -> wrote valid .kev (%zu events, %ld bytes) to %s\n",
           total_events, file_bytes, path);
    fflush(stdout);
}

static int run_live_trace(qnxbpf_vm_t *vm, qnxbpf_shm_state_t *shm,
                          unsigned duration_sec, const char *dump_path)
{
    isolate_consumer_thread();

    (void)TraceEvent((int)_NTO_TRACE_STOP);
    (void)TraceEvent((int)_NTO_TRACE_LOGGER_DETACH);
    (void)TraceEvent((int)_NTO_TRACE_DEALLOCBUFFER);

    if (TraceEvent((int)_NTO_TRACE_LOGGER_ATTACH, NULL, NULL) == -1) {
        fprintf(stderr, "qnx-bpf-trace: _NTO_TRACE_LOGGER_ATTACH failed: %s\n", strerror(errno));
        return EXIT_FAILURE;
    }

    unsigned num_cpus = (_syspage_ptr != NULL && _syspage_ptr->num_cpu > 0U)
                            ? _syspage_ptr->num_cpu
                            : 1U;
    unsigned bufs_per_cpu = BUFS_PER_CPU;
    unsigned total_bufs = bufs_per_cpu * num_cpus;
    tracebuf_t *bufs = NULL;
    if (TraceEvent((int)_NTO_TRACE_ALLOCBUFFER, bufs_per_cpu, &bufs) == -1 || bufs == NULL) {
        fprintf(stderr, "qnx-bpf-trace: _NTO_TRACE_ALLOCBUFFER (%u/cpu) failed: %s\n",
                bufs_per_cpu, strerror(errno));
        (void)TraceEvent((int)_NTO_TRACE_LOGGER_DETACH);
        return EXIT_FAILURE;
    }

    tracebuf_t *flight_ring = calloc(FLIGHT_RING_BUFS, sizeof(tracebuf_t));
    if (flight_ring == NULL) {
        (void)TraceEvent((int)_NTO_TRACE_DEALLOCBUFFER);
        (void)TraceEvent((int)_NTO_TRACE_LOGGER_DETACH);
        return EXIT_FAILURE;
    }

    (void)TraceEvent((int)_NTO_TRACE_DELALLCLASSES);
    (void)TraceEvent((int)_NTO_TRACE_ADDALLCLASSES);
    (void)TraceEvent((int)_NTO_TRACE_SETALLCLASSESFAST);
    (void)TraceEvent((int)_NTO_TRACE_SETLINEARMODE);

    if (TraceEvent((int)_NTO_TRACE_START) == -1) {
        fprintf(stderr, "qnx-bpf-trace: _NTO_TRACE_START failed: %s\n", strerror(errno));
        free(flight_ring);
        (void)TraceEvent((int)_NTO_TRACE_DEALLOCBUFFER);
        (void)TraceEvent((int)_NTO_TRACE_LOGGER_DETACH);
        return EXIT_FAILURE;
    }

    stopper_args_t stop_cfg = { .duration_sec = duration_sec };
    pthread_t stopper;
    int terr = pthread_create(&stopper, NULL, stopper_thread, &stop_cfg);
    if (terr != 0) {
        fprintf(stderr, "qnx-bpf-trace: pthread_create(stopper) failed: %s\n", strerror(terr));
        (void)TraceEvent((int)_NTO_TRACE_STOP);
        free(flight_ring);
        (void)TraceEvent((int)_NTO_TRACE_DEALLOCBUFFER);
        (void)TraceEvent((int)_NTO_TRACE_LOGGER_DETACH);
        return EXIT_FAILURE;
    }

    uint64_t buffers_seen = 0;
    uint64_t events_seen = 0;
    uint64_t triggers = 0;
    uint32_t ring_count = 0;
    bool dumped = false;
    bool *processed_slot = calloc(total_bufs, sizeof(bool));
    unsigned poll_cpu = 0;

    for (;;) {
        int buf_idx = -1;
        int rc = TraceEvent((int)_NTO_TRACE_WAITBUFFER_CPU, poll_cpu, &buf_idx);
        if (rc == _TRACE_WAITBUFFER_DONE) {
            if (poll_cpu + 1U < num_cpus) {
                poll_cpu++;
                continue;
            }
            break;
        }
        if (rc == -1) {
            fprintf(stderr, "qnx-bpf-trace: _NTO_TRACE_WAITBUFFER_CPU(cpu=%u) rc=-1 errno=%d (%s)\n",
                    poll_cpu, errno, strerror(errno));
            break;
        }
        if (buffers_seen < 2U) {
            printf("qnx-bpf-trace: kernel delivered buf_idx=%d (cpu=%u, num_events=%u)\n",
                   buf_idx, poll_cpu,
                   (buf_idx >= 0 && (unsigned)buf_idx < total_bufs) ? bufs[buf_idx].h.num_events : 0U);
            fflush(stdout);
        }
        if (buf_idx < 0 || (unsigned)buf_idx >= total_bufs) {
            if (atomic_load(&stop_requested)) {
                break;
            }
            continue;
        }
        unsigned idx = (unsigned)buf_idx;

        const tracebuf_t *tb = &bufs[idx];
        uint32_t n = tb->h.num_events;
        if (n > _TRACELEMENTS) {
            n = _TRACELEMENTS;
        }
        if (processed_slot != NULL) {
            processed_slot[idx] = true;
        }
        memcpy(&flight_ring[ring_count % FLIGHT_RING_BUFS], tb, sizeof(tracebuf_t));
        ring_count++;
        buffers_seen++;

        for (uint32_t i = 0; i < n; i++) {
            const traceevent_t *ev = &tb->data[i];
            if (ev->data[1] == _TRACECOOKIE && ev->data[2] == _TRACECOOKIE) {
                break;
            }
            if ((ev->header & 0x80000000U) != 0U) {
                continue;
            }
            trace_rec_t rec = {
                .header = ev->header,
                .ev_class = _NTO_TRACE_GETEVENT_C(ev->header) >> 10,
                .ev_id = _NTO_TRACE_GETEVENT(ev->header),
                .cpu = _NTO_TRACE_GETCPU(ev->header),
                .data0 = ev->data[0],
                .data1 = ev->data[1],
                .data2 = ev->data[2],
            };
            qnxbpf_ctx_t ctx;
            memset(&ctx, 0, sizeof(ctx));
            ctx.magic = QNXBPF_MAGIC;
            ctx.version = QNXBPF_ABI_VERSION;
            ctx.op = QNXBPF_OP_READ;
            ctx.timestamp_cycles = ev->data[0];
            ctx.payload_len = sizeof(rec);
            memcpy(ctx.payload, &rec, sizeof(rec));

            uint64_t action = qnxbpf_vm_exec(vm, &ctx, NULL);
            events_seen++;
            if (action == QNXBPF_ACTION_DROP) {
                triggers++;
                if (!dumped && dump_path != NULL) {
                    dump_flight_ring(dump_path, flight_ring, ring_count);
                    dumped = true;
                }
            }
        }
        if (atomic_load(&stop_requested)) {
            break;
        }
    }

    atomic_store(&stop_requested, true);
    pthread_join(stopper, NULL);
    (void)TraceEvent((int)_NTO_TRACE_STOP);

    /* Drain any remaining filled or partially-filled kernel ring buffers. */
    for (unsigned idx = 0; idx < total_bufs; idx++) {
        if (processed_slot != NULL && processed_slot[idx]) {
            continue;
        }
        const tracebuf_t *tb = &bufs[idx];
        uint32_t n = tb->h.num_events;
        if (n == 0U) {
            continue;
        }
        if (n > _TRACELEMENTS) {
            n = _TRACELEMENTS;
        }
        memcpy(&flight_ring[ring_count % FLIGHT_RING_BUFS], tb, sizeof(tracebuf_t));
        ring_count++;
        buffers_seen++;
        for (uint32_t i = 0; i < n; i++) {
            const traceevent_t *ev = &tb->data[i];
            if (ev->data[1] == _TRACECOOKIE && ev->data[2] == _TRACECOOKIE) {
                break;
            }
            if ((ev->header & 0x80000000U) != 0U) {
                continue;
            }
            trace_rec_t rec = {
                .header = ev->header,
                .ev_class = _NTO_TRACE_GETEVENT_C(ev->header) >> 10,
                .ev_id = _NTO_TRACE_GETEVENT(ev->header),
                .cpu = _NTO_TRACE_GETCPU(ev->header),
                .data0 = ev->data[0],
                .data1 = ev->data[1],
                .data2 = ev->data[2],
            };
            qnxbpf_ctx_t ctx;
            memset(&ctx, 0, sizeof(ctx));
            ctx.magic = QNXBPF_MAGIC;
            ctx.version = QNXBPF_ABI_VERSION;
            ctx.op = QNXBPF_OP_READ;
            ctx.timestamp_cycles = ev->data[0];
            ctx.payload_len = sizeof(rec);
            memcpy(ctx.payload, &rec, sizeof(rec));

            uint64_t action = qnxbpf_vm_exec(vm, &ctx, NULL);
            events_seen++;
            if (action == QNXBPF_ACTION_DROP) {
                triggers++;
                if (!dumped && dump_path != NULL) {
                    dump_flight_ring(dump_path, flight_ring, ring_count);
                    dumped = true;
                }
            }
        }
    }
    free(processed_slot);
    (void)TraceEvent((int)_NTO_TRACE_DEALLOCBUFFER);
    (void)TraceEvent((int)_NTO_TRACE_LOGGER_DETACH);
    free(flight_ring);

    printf("qnx-bpf-trace: consumed %" PRIu64 " kernel buffers, %" PRIu64 " live events, %" PRIu64
           " triggers\n", buffers_seen, events_seen, triggers);
    printf("qnx-bpf-trace: /dev/shmem maps: total=%" PRIu64 " comm=%" PRIu64 " thread=%" PRIu64
           " kercall=%" PRIu64 " cpu0=%" PRIu64 " cpu1=%" PRIu64 " triggers=%" PRIu64 "\n",
           shm->map_values[40], shm->map_values[41], shm->map_values[42],
           shm->map_values[43], shm->map_values[44], shm->map_values[45],
           shm->map_values[46]);
    uint64_t hist_sum = 0;
    for (unsigned b = 0; b < 16U; b++) {
        hist_sum += shm->map_values[16U + b];
    }
    if (hist_sum > 0U) {
        printf("qnx-bpf-trace: /dev/shmem latency hist[0..15]:");
        for (unsigned b = 0; b < 16U; b++) {
            printf(" b%u=%" PRIu64, b, shm->map_values[16U + b]);
        }
        printf("\n");
    }
    return EXIT_SUCCESS;
}

#else

static int run_live_trace(qnxbpf_vm_t *vm, qnxbpf_shm_state_t *shm,
                          unsigned duration_sec, const char *dump_path)
{
    (void)duration_sec;
    /* Host simulation feeds 30 synthetic trace events so CI exercises the full eBPF path. */
    uint64_t triggers = 0;
    for (uint32_t i = 0; i < 30U; i++) {
        trace_rec_t rec = {
            .header = 0,
            .ev_class = (i % 3U == 0U) ? 4U : 7U,
            .ev_id = i,
            .cpu = i & 1U,
            .data0 = i * 1000U,
            .data1 = 4242U,
            .data2 = 1U,
        };
        qnxbpf_ctx_t ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.magic = QNXBPF_MAGIC;
        ctx.version = QNXBPF_ABI_VERSION;
        ctx.op = QNXBPF_OP_READ;
        ctx.payload_len = sizeof(rec);
        memcpy(ctx.payload, &rec, sizeof(rec));
        if (qnxbpf_vm_exec(vm, &ctx, NULL) == QNXBPF_ACTION_DROP) {
            triggers++;
        }
    }
    printf("qnx-bpf-trace: HOST SIMULATION processed 30 events, triggers=%" PRIu64
           " (dump=%s, total=%" PRIu64 " comm=%" PRIu64 ")\n",
           triggers, dump_path ? dump_path : "none", shm->map_values[40], shm->map_values[41]);
    return EXIT_SUCCESS;
}

#endif

int main(int argc, char **argv)
{
    const char *prog_path = NULL;
    const char *dump_path = "/tmp/qnxbpf-flight.kev";
    unsigned duration_sec = 2U;
    int opt;

    while ((opt = getopt(argc, argv, "p:s:o:")) != -1) {
        if (opt == 'p') {
            prog_path = optarg;
        } else if (opt == 's') {
            duration_sec = (unsigned)strtoul(optarg, NULL, 10);
            if (duration_sec == 0U) {
                duration_sec = 1U;
            }
        } else if (opt == 'o') {
            dump_path = optarg;
        } else {
            fprintf(stderr, "usage: %s -p <probe.bpf.o> [-s seconds] [-o flight-dump.bin]\n",
                    argv[0]);
            return EXIT_FAILURE;
        }
    }
    if (prog_path == NULL) {
        fprintf(stderr, "usage: %s -p <probe.bpf.o> [-s seconds] [-o flight-dump.bin]\n", argv[0]);
        return EXIT_FAILURE;
    }

    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);

    size_t elf_len = 0;
    uint8_t *elf = read_file_all(prog_path, &elf_len);
    if (elf == NULL) {
        fprintf(stderr, "qnx-bpf-trace: cannot read %s: %s\n", prog_path, strerror(errno));
        return EXIT_FAILURE;
    }

    qnxbpf_shm_state_t *shm = bpfd_shm_open(true);
    if (shm == NULL && (errno == ENOENT || errno == EAGAIN)) {
        shm = bpfd_shm_create();
    }
    if (shm == NULL) {
        fprintf(stderr, "qnx-bpf-trace: cannot open %s: %s\n", QNXBPF_SHM_PATH, strerror(errno));
        free(elf);
        return EXIT_FAILURE;
    }

    uint64_t held = bpfd_shm_write_lock(shm);
    for (unsigned slot = 16U; slot <= 31U; slot++) {
        __atomic_store_n(&shm->map_values[slot], 0, __ATOMIC_RELAXED);
    }
    for (unsigned slot = 40U; slot <= 47U; slot++) {
        __atomic_store_n(&shm->map_values[slot], 0, __ATOMIC_RELAXED);
    }
    bpfd_shm_write_unlock(shm, held);

    qnxbpf_vm_t *vm = qnxbpf_vm_create(QNXBPF_MODE_INTERPRETER, shm);
    if (vm == NULL) {
        free(elf);
        return EXIT_FAILURE;
    }
    qnxbpf_vm_set_event_callback(vm, vm_event_sink, shm);
    qnxbpf_verify_report_t report;
    if (qnxbpf_vm_load_elf(vm, elf, elf_len, &report) != 0) {
        fprintf(stderr, "qnx-bpf-trace: verifier rejected %s: %s\n", prog_path, report.error_msg);
        qnxbpf_vm_destroy(vm);
        free(elf);
        return EXIT_FAILURE;
    }
    free(elf);
    printf("qnx-bpf-trace: verified %s (%u insns, W^X interpreter)\n", prog_path,
           report.insn_count);
    fflush(stdout);

    int rc = run_live_trace(vm, shm, duration_sec, dump_path);
    qnxbpf_vm_destroy(vm);
    return rc;
}
