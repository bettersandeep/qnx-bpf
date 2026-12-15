/*
 * qnx-bpfd: user-space eBPF mediation daemon for QNX OS 8.0.
 *
 *   client -> /dev/sensor0 (this daemon) -> eBPF programs -> /dev/priv/sensor0
 *
 * /dev/qnx-bpf is the control device. Its mode is 0600 because secpol grants
 * "connect" per server type, not per path: a client that is allowed to reach
 * /dev/sensor0 can also reach this device, and the file mode is what stops it.
 *
 * The daemon fails closed. If a program faults, or the private sensor is not
 * available, the client gets an error and never gets data that was not checked.
 */
#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#ifdef __QNX__
#include <sched.h>
#include <stdatomic.h>
#include <sys/iofunc.h> /* must come before dispatch.h: it sets the OCB types */
#include <sys/dispatch.h>
#include <sys/iomsg.h>
#include <sys/neutrino.h>
#include <sys/resmgr.h>
#include <sys/stat.h>
#include <sys/syspage.h>
#endif

#include "bpfd_shm.h"
#include "qnxbpf_abi.h"
#include "qnxbpf_vm.h"

/* The direction bits differ between QNX and the host fallback, so derive them. */
#define DCMD_DIRECTION_MASK 0xC0000000U
#define DCMD_SENDS_DATA     ((uint32_t)__DIOT(0, 0, char) & DCMD_DIRECTION_MASK)
#define DCMD_RETURNS_DATA   ((uint32_t)__DIOF(0, 0, char) & DCMD_DIRECTION_MASK)

#define MAX_ERRNO_VALUE       4095
#define DEFAULT_PROBE_PRIO    10U

typedef struct client {
    uint32_t pid;
    uint32_t tid;
} client_t;

typedef struct program {
    qnxbpf_vm_t *vm;          /* NULL = free slot */
    bool attached;
    char target_path[QNXBPF_MAX_PATH];
} program_t;

static qnxbpf_shm_state_t *shared_state;

/*
 * Slot number = prog_id. The lock is also held while a program runs, so unload
 * cannot free a program in use.
 */
static program_t programs[QNXBPF_MAX_PROGS];
static pthread_mutex_t programs_lock;

static char public_device_path[QNXBPF_MAX_PATH] = QNXBPF_PUB_SENSOR_PATH;
static char private_device_path[QNXBPF_MAX_PATH] = QNXBPF_PRIV_SENSOR_PATH;
static bool overlay_mode = false;

static int backend_fd = -1;
static pthread_mutex_t backend_lock = PTHREAD_MUTEX_INITIALIZER;

static int error_for_action(uint64_t action, const qnxbpf_ctx_t *ctx, size_t capacity)
{
    switch (action) {
    case QNXBPF_ACTION_PASS:
        return 0;
    case QNXBPF_ACTION_DROP:
        return EACCES;
    case QNXBPF_ACTION_MODIFY:
        return ctx->payload_len <= capacity ? 0 : EIO;
    case QNXBPF_ACTION_INJECT_ERR:
        if (ctx->inject_errno > 0 && ctx->inject_errno <= MAX_ERRNO_VALUE) {
            return ctx->inject_errno;
        }
        return EIO;
    default:
        return EIO;
    }
}

static const char *describe_action(uint64_t action)
{
    switch (action) {
    case QNXBPF_ACTION_DROP:
        return "dropped";
    case QNXBPF_ACTION_MODIFY:
        return "modified";
    case QNXBPF_ACTION_INJECT_ERR:
        return "got an injected error";
    default:
        return "denied, program fault";
    }
}

static const char *describe_operation(uint32_t op)
{
    switch (op) {
    case QNXBPF_OP_READ:
        return "read";
    case QNXBPF_OP_WRITE:
        return "write";
    default:
        return "devctl";
    }
}

static void record_execution(uint32_t prog_id, const qnxbpf_ctx_t *ctx, uint64_t action,
                             int error, uint64_t cycles, uint64_t cpu_ns)
{
    uint64_t held = bpfd_shm_write_lock(shared_state);
    qnxbpf_prog_stats_t *stats = &shared_state->progs[prog_id];

    stats->invocations++;
    stats->total_cycles += cycles;
    stats->last_exec_ns = cpu_ns;
    if (cycles > stats->max_cycles) {
        stats->max_cycles = cycles;
    }

    if (action == QNXBPF_ACTION_PASS) {
        stats->passes++;
    } else if (action == QNXBPF_ACTION_MODIFY && error == 0) {
        stats->modifications++;
    } else if (action == QNXBPF_ACTION_INJECT_ERR) {
        stats->injected_errors++;
    } else {
        stats->drops++;
    }

    /* A PASS is only counted. Logging it would push real events out of the ring. */
    if (action != QNXBPF_ACTION_PASS) {
        char summary[sizeof(((qnxbpf_event_t *)0)->summary)];
        snprintf(summary, sizeof(summary), "%s on %.48s %s", describe_operation(ctx->op),
                 public_device_path, describe_action(action));
        uint32_t logged_action = action <= QNXBPF_ACTION_INJECT_ERR ? (uint32_t)action
                                                                   : QNXBPF_ACTION_DROP;
        bpfd_shm_append_event(shared_state, ctx->client_pid, logged_action, prog_id, error,
                              summary);
    }
    bpfd_shm_write_unlock(shared_state, held);
}

static uint64_t thread_cpu_ns(void)
{
    struct timespec now;
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &now);
    return (uint64_t)now.tv_sec * 1000000000ULL + (uint64_t)now.tv_nsec;
}

/*
 * Run every program attached to /dev/sensor0, in prog_id order. Each program
 * sees the payload that the one before it left. The first refusal stops the run.
 * Returns 0 or the errno value for the client.
 */
static int run_attached_programs(const client_t *client, uint32_t op, uint32_t dcmd,
                                 uint8_t *payload, size_t *payload_len, size_t capacity)
{
    if (capacity > QNXBPF_MAX_PAYLOAD) {
        capacity = QNXBPF_MAX_PAYLOAD;
    }

    int error = 0;
    pthread_mutex_lock(&programs_lock);
    for (uint32_t prog_id = 0; prog_id < QNXBPF_MAX_PROGS && error == 0; prog_id++) {
        program_t *program = &programs[prog_id];
        if (program->vm == NULL || !program->attached) {
            continue;
        }

        qnxbpf_ctx_t ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.magic = QNXBPF_MAGIC;
        ctx.version = QNXBPF_ABI_VERSION;
        ctx.op = op;
        ctx.client_pid = client->pid;
        ctx.client_tid = client->tid;
        ctx.dcmd = dcmd;
        ctx.payload_len = (uint32_t)*payload_len;
        memcpy(ctx.payload, payload, *payload_len);

        uint64_t cpu_start = thread_cpu_ns();
        uint64_t cycles = 0;
        ctx.timestamp_cycles = bpfd_cycles();
        uint64_t action = qnxbpf_vm_exec(program->vm, &ctx, &cycles);
        uint64_t cpu_ns = thread_cpu_ns() - cpu_start;

        error = error_for_action(action, &ctx, capacity);
        if (error == 0 && action == QNXBPF_ACTION_MODIFY) {
            *payload_len = ctx.payload_len;
            memcpy(payload, ctx.payload, ctx.payload_len);
        }

        /* The program can write to ctx, so restore the facts before logging them. */
        ctx.op = op;
        ctx.client_pid = client->pid;
        record_execution(prog_id, &ctx, action, error, cycles, cpu_ns);
    }
    pthread_mutex_unlock(&programs_lock);
    return error;
}

/* Call with backend_lock held. The driver can start after us or restart. */
static int open_backend_if_needed(void)
{
    if (backend_fd != -1) {
        return 0;
    }
    if (overlay_mode) {
        /* Reopening public_device_path after _RESMGR_FLAG_BEFORE would deadlock on ourselves. */
        return ENXIO;
    }
    backend_fd = bpfd_dev_open(private_device_path);
    if (backend_fd == -1) {
        int error = errno;
        fprintf(stderr, "qnx-bpfd: cannot open %s: %s\n", private_device_path,
                strerror(error));
        return EIO;
    }
    return 0;
}

/* Call with backend_lock held. Drops a connection whose server is gone. */
static void close_backend_if_lost(int error)
{
    if (error == EBADF || error == ESRCH || error == EPIPE || error == ENXIO) {
        close(backend_fd);
        backend_fd = -1;
    }
}

/* buffer must have room for QNXBPF_MAX_PAYLOAD bytes. */
static int mediate_read(const client_t *client, uint8_t *buffer, size_t requested,
                        size_t *received)
{
    /* A short read is legal, and every byte must fit in the program context. */
    if (requested > QNXBPF_MAX_PAYLOAD) {
        requested = QNXBPF_MAX_PAYLOAD;
    }

    *received = 0;
    pthread_mutex_lock(&backend_lock);
    int error = open_backend_if_needed();
    if (error == 0) {
        error = bpfd_dev_read(backend_fd, buffer, requested, received);
        close_backend_if_lost(error);
    }
    pthread_mutex_unlock(&backend_lock);
    if (error != 0) {
        return error;
    }
    return run_attached_programs(client, QNXBPF_OP_READ, 0, buffer, received, requested);
}

/* buffer must have room for QNXBPF_MAX_PAYLOAD bytes: a program can extend it. */
static int mediate_write(const client_t *client, uint8_t *buffer, size_t length)
{
    int error = run_attached_programs(client, QNXBPF_OP_WRITE, 0, buffer, &length,
                                      QNXBPF_MAX_PAYLOAD);
    if (error != 0) {
        return error;
    }

    pthread_mutex_lock(&backend_lock);
    error = open_backend_if_needed();
    if (error == 0) {
        error = bpfd_dev_write(backend_fd, buffer, length);
        close_backend_if_lost(error);
    }
    pthread_mutex_unlock(&backend_lock);
    return error;
}

/*
 * Programs check the request, and then also the reply if the command returns
 * data. Otherwise a devctl would be a way to read the sensor without a check.
 */
static int mediate_devctl(const client_t *client, uint32_t dcmd, uint8_t *buffer,
                          size_t request_len, size_t reply_capacity, size_t *reply_len,
                          int32_t *ret_val)
{
    *reply_len = 0;
    int error = run_attached_programs(client, QNXBPF_OP_DEVCTL, dcmd, buffer, &request_len,
                                      QNXBPF_MAX_PAYLOAD);
    if (error != 0) {
        return error;
    }

    uint8_t reply[QNXBPF_MAX_PAYLOAD];
    pthread_mutex_lock(&backend_lock);
    error = open_backend_if_needed();
    if (error == 0) {
        error = bpfd_dev_devctl(backend_fd, dcmd, buffer, request_len, reply, reply_capacity,
                                reply_len, ret_val);
        close_backend_if_lost(error);
    }
    pthread_mutex_unlock(&backend_lock);
    if (error != 0 || *reply_len == 0) {
        return error;
    }

    memcpy(buffer, reply, *reply_len);
    return run_attached_programs(client, QNXBPF_OP_DEVCTL_REPLY, dcmd, buffer, reply_len,
                                 reply_capacity);
}

#ifdef __QNX__

#define PROBE_WORKER_COUNT 2U

static pthread_t probe_workers[PROBE_WORKER_COUNT];
static _Atomic uint32_t probe_run_mask;

static uint32_t all_cores_mask(void)
{
    uint32_t core_count = _syspage_ptr->num_cpu;
    return core_count >= 32U ? UINT32_MAX : (1U << core_count) - 1U;
}

static struct timespec milliseconds_to_timespec(uint32_t milliseconds)
{
    struct timespec result = {
        .tv_sec = (time_t)(milliseconds / 1000U),
        .tv_nsec = (long)(milliseconds % 1000U) * 1000000L,
    };
    return result;
}

static int schedule_probe_workers(const qnxbpf_config_req_t *config)
{
    struct sched_param param;
    memset(&param, 0, sizeof(param));
    param.sched_priority = (int)(config->high_prio != 0 ? config->high_prio : DEFAULT_PROBE_PRIO);

    int policy = SCHED_RR;
    uint32_t run_mask = all_cores_mask();
    if (config->sporadic_enabled != 0) {
        if ((config->probe_core_mask & ~run_mask) != 0) {
            return EINVAL;
        }
        policy = SCHED_SPORADIC;
        run_mask = config->probe_core_mask;
        param.sched_ss_low_priority = (int)config->low_prio;
        param.sched_ss_max_repl = 8;
        param.sched_ss_repl_period = milliseconds_to_timespec(config->period_ms);
        param.sched_ss_init_budget = milliseconds_to_timespec(config->budget_ms);
    }

    for (uint32_t i = 0; i < PROBE_WORKER_COUNT; i++) {
        int error = pthread_setschedparam(probe_workers[i], policy, &param);
        if (error != 0) {
            /* Roll back workers already switched so all workers keep one policy. */
            struct sched_param fallback;
            memset(&fallback, 0, sizeof(fallback));
            fallback.sched_priority = (int)DEFAULT_PROBE_PRIO;
            for (uint32_t j = 0; j < i; j++) {
                pthread_setschedparam(probe_workers[j], SCHED_RR, &fallback);
            }
            return error;
        }
    }
    /* ThreadCtl() acts on the calling thread, so each worker applies this itself. */
    atomic_store(&probe_run_mask, run_mask);
    return 0;
}

static void apply_run_mask(uint32_t *applied_mask)
{
    uint32_t wanted_mask = atomic_load(&probe_run_mask);
    if (wanted_mask == *applied_mask) {
        return;
    }
    *applied_mask = wanted_mask;
    if (ThreadCtl(_NTO_TCTL_RUNMASK, (void *)(uintptr_t)wanted_mask) == -1) {
        int error = errno;
        fprintf(stderr, "qnx-bpfd: cannot set runmask 0x%x: %s\n", (unsigned)wanted_mask,
                strerror(error));
        bpfd_shm_log_event(shared_state, (uint32_t)getpid(), QNXBPF_ACTION_PASS, 0, error,
                           "probe worker could not apply its runmask");
    }
}

#else

static int schedule_probe_workers(const qnxbpf_config_req_t *config)
{
    /* A host has no SCHED_SPORADIC or runmask. The settings are only recorded. */
    (void)config;
    return 0;
}

#endif

static bool is_terminated(const char *text, size_t size)
{
    return memchr(text, '\0', size) != NULL;
}

static void publish_program_count(void)
{
    uint32_t active_count = 0;
    for (uint32_t i = 0; i < QNXBPF_MAX_PROGS; i++) {
        if (shared_state->progs[i].active != 0) {
            active_count++;
        }
    }
    shared_state->active_prog_count = active_count;
}

static void vm_event_sink(void *userdata, uint32_t client_pid, uint32_t action,
                          uint32_t prog_id, int32_t err_code, const char *summary)
{
    (void)userdata;
    bpfd_shm_log_event(shared_state, client_pid, action, prog_id, err_code, summary);
}

static void publish_loaded_program(const qnxbpf_load_req_t *request, const qnxbpf_vm_t *vm,
                                   uint32_t client_pid)
{
    uint64_t held = bpfd_shm_write_lock(shared_state);
    qnxbpf_prog_stats_t *stats = &shared_state->progs[request->prog_id];
    memset(stats, 0, sizeof(*stats));
    stats->prog_id = request->prog_id;
    stats->exec_mode = qnxbpf_vm_jit_status(vm) == 0 ? QNXBPF_MODE_JIT : QNXBPF_MODE_INTERPRETER;
    stats->insn_count = request->report.insn_count;
    memcpy(stats->name, request->name, sizeof(stats->name));
    memcpy(stats->target_path, request->target_path, sizeof(stats->target_path));
    bpfd_shm_append_event(shared_state, client_pid, QNXBPF_ACTION_PASS, request->prog_id, 0,
                          "program verified and loaded");
    bpfd_shm_write_unlock(shared_state, held);
}

/*
 * A program that the verifier rejects is not a devctl error: an error reply
 * carries no data, and the caller needs the report. Check report.passed.
 */
static int load_program(qnxbpf_load_req_t *request, uint32_t client_pid)
{
    memset(&request->report, 0, sizeof(request->report));
    if (request->prog_id >= QNXBPF_MAX_PROGS || request->code_len == 0 ||
        request->code_len > QNXBPF_MAX_PROG_BYTES || request->exec_mode > QNXBPF_MODE_JIT ||
        !is_terminated(request->name, sizeof(request->name)) ||
        !is_terminated(request->target_path, sizeof(request->target_path))) {
        return EINVAL;
    }

    /* Verify without the lock, so that sensor traffic does not wait for it. */
    qnxbpf_vm_t *vm = qnxbpf_vm_create(request->exec_mode, shared_state);
    if (vm == NULL) {
        return ENOMEM;
    }
    qnxbpf_vm_set_prog_id(vm, request->prog_id);
    qnxbpf_vm_set_event_callback(vm, vm_event_sink, NULL);
    int load_error = request->is_elf
        ? qnxbpf_vm_load_elf(vm, request->code, request->code_len, &request->report)
        : qnxbpf_vm_load_raw(vm, request->code, request->code_len, &request->report);
    if (load_error != 0 || request->report.passed == 0) {
        qnxbpf_vm_destroy(vm);
        request->report.passed = 0;
        if (request->report.error_msg[0] == '\0') {
            snprintf(request->report.error_msg, sizeof(request->report.error_msg),
                     "program rejected (code %d)", load_error);
        }
        bpfd_shm_log_event(shared_state, client_pid, QNXBPF_ACTION_DROP, request->prog_id, EINVAL,
                           "verifier rejected program");
        return 0;
    }

    int error = 0;
    pthread_mutex_lock(&programs_lock);
    program_t *program = &programs[request->prog_id];
    if (program->vm != NULL) {
        error = EEXIST;
    } else {
        program->vm = vm;
        program->attached = false;
        memcpy(program->target_path, request->target_path, sizeof(program->target_path));
        publish_loaded_program(request, vm, client_pid);
    }
    pthread_mutex_unlock(&programs_lock);

    if (error != 0) {
        qnxbpf_vm_destroy(vm);
    }
    return error;
}

static int unload_program(uint32_t prog_id, uint32_t client_pid)
{
    if (prog_id >= QNXBPF_MAX_PROGS) {
        return EINVAL;
    }

    pthread_mutex_lock(&programs_lock);
    qnxbpf_vm_t *vm = programs[prog_id].vm;
    if (vm != NULL) {
        memset(&programs[prog_id], 0, sizeof(programs[prog_id]));

        uint64_t held = bpfd_shm_write_lock(shared_state);
        memset(&shared_state->progs[prog_id], 0, sizeof(shared_state->progs[prog_id]));
        publish_program_count();
        bpfd_shm_append_event(shared_state, client_pid, QNXBPF_ACTION_PASS, prog_id, 0,
                              "program unloaded");
        bpfd_shm_write_unlock(shared_state, held);
    }
    pthread_mutex_unlock(&programs_lock);

    if (vm == NULL) {
        return ENOENT;
    }
    qnxbpf_vm_destroy(vm);
    return 0;
}

static int attach_program(const qnxbpf_attach_req_t *request, uint32_t client_pid)
{
    if (request->prog_id >= QNXBPF_MAX_PROGS ||
        !is_terminated(request->target_path, sizeof(request->target_path))) {
        return EINVAL;
    }
    if (request->attach != 0 && strcmp(request->target_path, public_device_path) != 0) {
        return ENOENT;
    }

    int error = 0;
    pthread_mutex_lock(&programs_lock);
    program_t *program = &programs[request->prog_id];
    if (program->vm == NULL) {
        error = ENOENT;
    } else {
        program->attached = request->attach != 0;
        if (program->attached) {
            memcpy(program->target_path, request->target_path, sizeof(program->target_path));
        }

        uint64_t held = bpfd_shm_write_lock(shared_state);
        qnxbpf_prog_stats_t *stats = &shared_state->progs[request->prog_id];
        stats->active = program->attached ? 1U : 0U;
        memcpy(stats->target_path, program->target_path, sizeof(stats->target_path));
        publish_program_count();
        bpfd_shm_append_event(shared_state, client_pid, QNXBPF_ACTION_PASS, request->prog_id, 0,
                              program->attached ? "program attached" : "program detached");
        bpfd_shm_write_unlock(shared_state, held);
    }
    pthread_mutex_unlock(&programs_lock);
    return error;
}

static int configure_probes(const qnxbpf_config_req_t *config, uint32_t client_pid)
{
    bool enabled = config->sporadic_enabled != 0;
    if (enabled) {
        bool budget_is_valid = config->budget_ms > 0 && config->budget_ms <= config->period_ms;
        bool priority_is_valid = config->low_prio > 0 && config->low_prio < config->high_prio;
        if (!budget_is_valid || !priority_is_valid || config->probe_core_mask == 0) {
            return EINVAL;
        }
    }
    /* Priorities above 63 need PROCMGR_AID_PRIORITY, which the policy does not give. */
    if (config->high_prio > 63U) {
        return EINVAL;
    }

    int error = schedule_probe_workers(config);
    if (error != 0) {
        bpfd_shm_log_event(shared_state, client_pid, QNXBPF_ACTION_PASS, 0, error,
                           "probe scheduling change failed");
        return error;
    }

    uint64_t held = bpfd_shm_write_lock(shared_state);
    shared_state->rt.sporadic_enabled = enabled ? 1U : 0U;
    shared_state->rt.probe_core = enabled ? (uint32_t)__builtin_ctz(config->probe_core_mask) : 0U;
    bpfd_shm_append_event(shared_state, client_pid, QNXBPF_ACTION_PASS, 0, 0,
                          enabled ? "sporadic isolation on" : "sporadic isolation off");
    bpfd_shm_write_unlock(shared_state, held);
    return 0;
}

/*
 * data holds the argument and receives the reply. It must be aligned for the
 * request structures. Returns 0 or an errno value, ENOTTY for unknown commands.
 */
static int handle_control_command(uint32_t dcmd, void *data, size_t length, uint32_t client_pid,
                                  size_t *reply_len)
{
    *reply_len = 0;
    switch (dcmd) {
    case (uint32_t)DCMD_QNXBPF_LOAD: {
        if (length != sizeof(qnxbpf_load_req_t)) {
            return EINVAL;
        }
        int error = load_program(data, client_pid);
        if (error == 0) {
            *reply_len = sizeof(qnxbpf_load_req_t);
        }
        return error;
    }
    case (uint32_t)DCMD_QNXBPF_UNLOAD: {
        if (length != sizeof(uint32_t)) {
            return EINVAL;
        }
        uint32_t prog_id;
        memcpy(&prog_id, data, sizeof(prog_id));
        return unload_program(prog_id, client_pid);
    }
    case (uint32_t)DCMD_QNXBPF_ATTACH:
        if (length != sizeof(qnxbpf_attach_req_t)) {
            return EINVAL;
        }
        return attach_program(data, client_pid);
    case (uint32_t)DCMD_QNXBPF_CONFIG:
        if (length != sizeof(qnxbpf_config_req_t)) {
            return EINVAL;
        }
        return configure_probes(data, client_pid);
    case (uint32_t)DCMD_QNXBPF_PING:
        return 0;
    default:
        return ENOTTY;
    }
}

#ifdef __QNX__

static client_t client_of(const resmgr_context_t *ctp)
{
    client_t client = {
        .pid = (uint32_t)ctp->info.pid,
        .tid = (uint32_t)ctp->info.tid,
    };
    return client;
}

static int reply_to_devctl(resmgr_context_t *ctp, int32_t ret_val, void *data, size_t length)
{
    io_devctl_t header;
    memset(&header, 0, sizeof(header));
    header.o.ret_val = ret_val;
    header.o.nbytes = (int32_t)length;

    iov_t parts[2];
    SETIOV(&parts[0], &header.o, sizeof(header.o));
    SETIOV(&parts[1], data, length);
    MsgReplyv(ctp->rcvid, 0, parts, 2);
    return _RESMGR_NOREPLY;
}

/* Copies the client data that follows the message header. Returns 0 or errno. */
static int copy_client_data(resmgr_context_t *ctp, void *buffer, size_t length, size_t header_size)
{
    if (length == 0) {
        return 0;
    }
    ssize_t copied = resmgr_msgread(ctp, buffer, length, header_size);
    if (copied == -1) {
        return errno;
    }
    return (size_t)copied == length ? 0 : EBADMSG;
}

static int control_io_devctl(resmgr_context_t *ctp, io_devctl_t *msg, iofunc_ocb_t *ocb)
{
    /* One thread serves the control device, so one static buffer is enough. */
    static _Alignas(8) uint8_t buffer[sizeof(qnxbpf_load_req_t)];

    uint32_t dcmd = (uint32_t)msg->i.dcmd;
    size_t length = (size_t)msg->i.nbytes;

    bool is_ours = dcmd == (uint32_t)DCMD_QNXBPF_LOAD || dcmd == (uint32_t)DCMD_QNXBPF_UNLOAD ||
                   dcmd == (uint32_t)DCMD_QNXBPF_ATTACH || dcmd == (uint32_t)DCMD_QNXBPF_CONFIG ||
                   dcmd == (uint32_t)DCMD_QNXBPF_PING;
    if (!is_ours) {
        int status = iofunc_devctl_default(ctp, msg, ocb);
        return status != _RESMGR_DEFAULT ? status : ENOTTY;
    }
    if (length > sizeof(buffer)) {
        return EINVAL;
    }

    int error = copy_client_data(ctp, buffer, length, sizeof(msg->i));
    if (error == EBADMSG) {
        fprintf(stderr, "qnx-bpfd: devctl 0x%x came without its data. DCMD_QNXBPF_LOAD must be "
                        "sent with devctlv() or MsgSendv(), not devctl()\n", (unsigned)dcmd);
    }
    if (error != 0) {
        return error;
    }

    size_t reply_len = 0;
    error = handle_control_command(dcmd, buffer, length, (uint32_t)ctp->info.pid, &reply_len);
    if (error != 0) {
        return error;
    }
    return reply_to_devctl(ctp, 0, buffer, reply_len);
}

static int sensor_io_read(resmgr_context_t *ctp, io_read_t *msg, iofunc_ocb_t *ocb)
{
    int status = iofunc_read_verify(ctp, msg, ocb, NULL);
    if (status != EOK) {
        return status;
    }
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE) {
        return ENOSYS;
    }

    uint8_t buffer[QNXBPF_MAX_PAYLOAD];
    size_t received = 0;
    client_t client = client_of(ctp);
    int error = mediate_read(&client, buffer, _IO_READ_GET_NBYTES(msg), &received);
    if (error != 0) {
        return error;
    }
    MsgReply(ctp->rcvid, (long)received, buffer, received);
    return _RESMGR_NOREPLY;
}

static int sensor_io_write(resmgr_context_t *ctp, io_write_t *msg, iofunc_ocb_t *ocb)
{
    int status = iofunc_write_verify(ctp, msg, ocb, NULL);
    if (status != EOK) {
        return status;
    }
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE) {
        return ENOSYS;
    }
    size_t length = _IO_WRITE_GET_NBYTES(msg);
    if (length > QNXBPF_MAX_PAYLOAD) {
        return EMSGSIZE;
    }

    uint8_t buffer[QNXBPF_MAX_PAYLOAD];
    int error = copy_client_data(ctp, buffer, length, sizeof(msg->i));
    if (error != 0) {
        return error;
    }
    client_t client = client_of(ctp);
    error = mediate_write(&client, buffer, length);
    if (error != 0) {
        return error;
    }
    /* The client's data was used in full, also if a program changed its length. */
    _IO_SET_WRITE_NBYTES(ctp, length);
    return _RESMGR_NPARTS(0);
}

static int sensor_io_devctl(resmgr_context_t *ctp, io_devctl_t *msg, iofunc_ocb_t *ocb)
{
    int status = iofunc_devctl_default(ctp, msg, ocb);
    if (status != _RESMGR_DEFAULT) {
        return status;
    }

    uint32_t dcmd = (uint32_t)msg->i.dcmd;
    size_t length = (size_t)msg->i.nbytes;
    if (length > QNXBPF_MAX_PAYLOAD) {
        return EMSGSIZE;
    }
    size_t request_len = (dcmd & DCMD_SENDS_DATA) != 0 ? length : 0;
    size_t reply_capacity = (dcmd & DCMD_RETURNS_DATA) != 0 ? length : 0;

    uint8_t buffer[QNXBPF_MAX_PAYLOAD];
    int error = copy_client_data(ctp, buffer, request_len, sizeof(msg->i));
    if (error != 0) {
        return error;
    }

    client_t client = client_of(ctp);
    size_t reply_len = 0;
    int32_t ret_val = 0;
    error = mediate_devctl(&client, dcmd, buffer, request_len, reply_capacity, &reply_len,
                           &ret_val);
    if (error != 0) {
        return error;
    }
    return reply_to_devctl(ctp, ret_val, buffer, reply_len);
}

static void fail_startup(const char *step)
{
    fprintf(stderr, "qnx-bpfd: %s failed: %s\n", step, strerror(errno));
    exit(EXIT_FAILURE);
}

static dispatch_t *create_dispatch(unsigned extra_channel_flags)
{
    int chid = ChannelCreate(_NTO_CHF_DISCONNECT | _NTO_CHF_UNBLOCK | extra_channel_flags);
    if (chid == -1) {
        fail_startup("ChannelCreate");
    }
    dispatch_t *dispatch = dispatch_create_channel(chid, 0);
    if (dispatch == NULL) {
        fail_startup("dispatch_create_channel");
    }
    return dispatch;
}

static void mount_device(dispatch_t *dispatch, const char *path, resmgr_connect_funcs_t *connect,
                         resmgr_io_funcs_t *io, iofunc_attr_t *attr, unsigned flags)
{
    resmgr_attr_t attributes;
    memset(&attributes, 0, sizeof(attributes));
    attributes.nparts_max = 1;
    attributes.msg_max_size = 2048;
    if (resmgr_attach(dispatch, &attributes, path, _FTYPE_ANY, flags, connect, io, attr) == -1) {
        fail_startup(path);
    }
}

static void *serve_dispatch(void *argument)
{
    dispatch_context_t *context = dispatch_context_alloc(argument);
    if (context == NULL) {
        fail_startup("dispatch_context_alloc");
    }
    for (;;) {
        context = dispatch_block(context);
        if (context == NULL) {
            fail_startup("dispatch_block");
        }
        dispatch_handler(context);
    }
    return NULL;
}

static void *run_probe_worker(void *argument)
{
    dispatch_context_t *context = dispatch_context_alloc(argument);
    if (context == NULL) {
        fail_startup("dispatch_context_alloc");
    }
    uint32_t applied_mask = all_cores_mask();
    for (;;) {
        context = dispatch_block(context);
        if (context == NULL) {
            fail_startup("dispatch_block");
        }
        /* Before the probe runs, so that it never runs on a forbidden core. */
        apply_run_mask(&applied_mask);
        dispatch_handler(context);
    }
    return NULL;
}

static void serve_devices(void)
{
    static resmgr_connect_funcs_t control_connect;
    static resmgr_connect_funcs_t sensor_connect;
    static resmgr_io_funcs_t control_io;
    static resmgr_io_funcs_t sensor_io;
    static iofunc_attr_t control_attr;
    static iofunc_attr_t sensor_attr;

    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &control_connect, _RESMGR_IO_NFUNCS, &control_io);
    control_io.devctl = control_io_devctl;
    iofunc_attr_init(&control_attr, S_IFNAM | 0600, NULL, NULL);

    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &sensor_connect, _RESMGR_IO_NFUNCS, &sensor_io);
    sensor_io.read = sensor_io_read;
    sensor_io.write = sensor_io_write;
    sensor_io.devctl = sensor_io_devctl;
    iofunc_attr_init(&sensor_attr, S_IFNAM | 0666, NULL, NULL);

    /*
     * Probe workers use their own channel with a fixed priority. With normal
     * priority inheritance, a client would lift the worker above the priority
     * that SCHED_SPORADIC gives it, and the budget would not protect anything.
     */
    dispatch_t *control_dispatch = create_dispatch(0);
    dispatch_t *sensor_dispatch = create_dispatch(_NTO_CHF_FIXED_PRIORITY);
    atomic_store(&probe_run_mask, all_cores_mask());

    /*
     * In overlay mode (-O), open the existing stock QNX driver BEFORE calling
     * resmgr_attach(..., _RESMGR_FLAG_BEFORE) so backend_fd talks directly to
     * the stock driver while all subsequent client opens route through qnx-bpfd.
     */
    if (overlay_mode) {
        snprintf(private_device_path, sizeof(private_device_path), "%s", public_device_path);
        backend_fd = bpfd_dev_open(private_device_path);
        if (backend_fd == -1) {
            fprintf(stderr, "qnx-bpfd: overlay open(%s) failed: %s\n",
                    private_device_path, strerror(errno));
            exit(EXIT_FAILURE);
        }
        struct stat st;
        if (fstat(backend_fd, &st) != 0) {
            fail_startup("fstat");
        }
        sensor_attr.mode = (mode_t)(st.st_mode & (S_IFMT | 0777));
        sensor_attr.uid = st.st_uid;
        sensor_attr.gid = st.st_gid;
        sensor_attr.rdev = st.st_rdev;
    }

    mount_device(sensor_dispatch, public_device_path, &sensor_connect, &sensor_io,
                 &sensor_attr, overlay_mode ? _RESMGR_FLAG_BEFORE : 0U);
    for (uint32_t i = 0; i < PROBE_WORKER_COUNT; i++) {
        errno = pthread_create(&probe_workers[i], NULL, run_probe_worker, sensor_dispatch);
        if (errno != 0) {
            fail_startup("pthread_create");
        }
    }

    /* Mount the control device last: CONFIG needs the workers to exist. */
    mount_device(control_dispatch, QNXBPF_DEV_PATH, &control_connect, &control_io, &control_attr, 0U);
    printf("qnx-bpfd: serving %s and %s (%s %s)\n", QNXBPF_DEV_PATH, public_device_path,
           overlay_mode ? "overlay BEFORE" : "backend", private_device_path);
    fflush(stdout);
    serve_dispatch(control_dispatch);
}

#else /* POSIX host simulation */

static int handle_sim_control(bpfd_sim_msg_t *message)
{
    if (message->op != QNXBPF_OP_DEVCTL) {
        return ENOSYS;
    }
    size_t reply_len = 0;
    int error = handle_control_command(message->dcmd, message->data, message->data_len,
                                       message->client_pid, &reply_len);
    if (error == 0) {
        message->reply_len = reply_len < message->reply_capacity ? (uint32_t)reply_len
                                                                 : message->reply_capacity;
    }
    return error;
}

static int handle_sim_sensor(bpfd_sim_msg_t *message)
{
    client_t client = { .pid = message->client_pid, .tid = message->client_tid };
    size_t reply_len = 0;
    int error;

    if (message->data_len > QNXBPF_MAX_PAYLOAD) {
        return EMSGSIZE;
    }
    switch (message->op) {
    case QNXBPF_OP_READ:
        error = mediate_read(&client, message->data, message->reply_capacity, &reply_len);
        break;
    case QNXBPF_OP_WRITE:
        error = mediate_write(&client, message->data, message->data_len);
        break;
    case QNXBPF_OP_DEVCTL:
        if (message->reply_capacity > QNXBPF_MAX_PAYLOAD) {
            return EMSGSIZE;
        }
        error = mediate_devctl(&client, message->dcmd, message->data, message->data_len,
                               message->reply_capacity, &reply_len, &message->ret_val);
        break;
    default:
        return ENOSYS;
    }
    message->reply_len = (uint32_t)reply_len;
    return error;
}

static void *serve_sim_control(void *argument)
{
    (void)argument;
    int error = bpfd_sim_serve(QNXBPF_DEV_PATH, handle_sim_control);
    fprintf(stderr, "qnx-bpfd: cannot serve %s: %s\n", QNXBPF_DEV_PATH, strerror(error));
    exit(EXIT_FAILURE);
}

static void serve_devices(void)
{
    pthread_t control_thread;
    int error = pthread_create(&control_thread, NULL, serve_sim_control, NULL);
    if (error != 0) {
        fprintf(stderr, "qnx-bpfd: cannot start control thread: %s\n", strerror(error));
        exit(EXIT_FAILURE);
    }
    printf("qnx-bpfd: HOST SIMULATION of %s and %s (backend %s; no secpol, no real-time scheduling)\n",
           QNXBPF_DEV_PATH, public_device_path, private_device_path);
    fflush(stdout);
    error = bpfd_sim_serve(public_device_path, handle_sim_sensor);
    fprintf(stderr, "qnx-bpfd: cannot serve %s: %s\n", public_device_path, strerror(error));
}

#endif

int main(int argc, char **argv)
{
    int opt;
    bool backend_arg_set = false;
    while ((opt = getopt(argc, argv, "p:b:O")) != -1) {
        if (opt == 'p') {
            if (optarg[0] != '/' || strlen(optarg) >= sizeof(public_device_path)) {
                fprintf(stderr, "qnx-bpfd: invalid public path %s\n", optarg);
                return EXIT_FAILURE;
            }
            snprintf(public_device_path, sizeof(public_device_path), "%s", optarg);
        } else if (opt == 'b') {
            if (optarg[0] != '/' || strlen(optarg) >= sizeof(private_device_path)) {
                fprintf(stderr, "qnx-bpfd: invalid backend path %s\n", optarg);
                return EXIT_FAILURE;
            }
            snprintf(private_device_path, sizeof(private_device_path), "%s", optarg);
            backend_arg_set = true;
        } else if (opt == 'O') {
            overlay_mode = true;
        } else {
            fprintf(stderr, "usage: %s [-O] [-p public-path] [-b private-backend-path]\n", argv[0]);
            return EXIT_FAILURE;
        }
    }
    if (overlay_mode && backend_arg_set) {
        fprintf(stderr, "qnx-bpfd: -O overlay mode cannot be combined with -b\n");
        return EXIT_FAILURE;
    }
    if (!overlay_mode && strcmp(public_device_path, private_device_path) == 0) {
        fprintf(stderr, "qnx-bpfd: public and private backend paths must differ\n");
        return EXIT_FAILURE;
    }
    pthread_mutexattr_t lock_attr;
    int lock_err = pthread_mutexattr_init(&lock_attr);
    if (lock_err != 0) {
        fprintf(stderr, "qnx-bpfd: pthread_mutexattr_init failed: %s\n", strerror(lock_err));
        return EXIT_FAILURE;
    }
    (void)pthread_mutexattr_setprotocol(&lock_attr, PTHREAD_PRIO_INHERIT);
    lock_err = pthread_mutex_init(&programs_lock, &lock_attr);
    pthread_mutexattr_destroy(&lock_attr);
    if (lock_err != 0) {
        fprintf(stderr, "qnx-bpfd: pthread_mutex_init failed: %s\n", strerror(lock_err));
        return EXIT_FAILURE;
    }

    shared_state = bpfd_shm_create();
    if (shared_state == NULL) {
        fprintf(stderr, "qnx-bpfd: cannot create shared memory %s: %s\n", QNXBPF_SHM_PATH,
                strerror(errno));
        return EXIT_FAILURE;
    }
    serve_devices();
    return EXIT_FAILURE; /* serve_devices() returns only after a failure */
}
