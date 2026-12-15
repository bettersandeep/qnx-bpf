/*
 * eBPF interpreter, QNX helpers and timing layer.
 *
 * The interpreter never needs executable memory, so it runs under a strict
 * W^X policy. Programs are verified before load, and each memory access is
 * checked against the BPF stack and the context at run time.
 */
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef __QNX__
#include <sys/mman.h>
#include <sys/neutrino.h>
#include <sys/syspage.h>
#include <unistd.h>
#endif

#include "qnxbpf_vm.h"

#define HELPER_FAILED UINT64_MAX

struct qnxbpf_vm {
    qnxbpf_shm_state_t *shm;
    qnxbpf_insn_t *insns;
    uint32_t insn_count;
    uint32_t exec_mode;
    uint32_t prog_id;
    int jit_status;
    qnxbpf_event_cb_t event_cb;
    void *event_cb_userdata;
};

/* State of one program run. It lives on the caller's stack, so runs can overlap. */
typedef struct run_state {
    uint64_t regs[11];
    uint8_t stack[QNXBPF_STACK_SIZE];
    qnxbpf_ctx_t *ctx;
    uint32_t client_pid; /* copied first, because the program can overwrite ctx */
} run_state_t;

uint64_t qnxbpf_clock_cycles(void)
{
#if defined(__QNX__)
    return ClockCycles();
#elif defined(__aarch64__)
    uint64_t ticks;
    __asm__ volatile("mrs %0, cntvct_el0" : "=r"(ticks));
    return ticks;
#else
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (uint64_t)now.tv_sec * 1000000000ULL + (uint64_t)now.tv_nsec;
#endif
}

uint64_t qnxbpf_cycles_per_sec(void)
{
#if defined(__QNX__)
    return SYSPAGE_ENTRY(qtime)->cycles_per_sec;
#elif defined(__aarch64__)
    uint64_t frequency;
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(frequency));
    return frequency;
#else
    return 1000000000ULL;
#endif
}

#if defined(__QNX__) && defined(QNXBPF_ENABLE_JIT)
/* Make freshly written code visible to instruction fetch on all cores. */
static int flush_instruction_cache(void *code, size_t len)
{
    if (msync(code, len, MS_SYNC | MS_INVALIDATE_ICACHE) != 0) {
        return -errno;
    }
    return 0;
}

/*
 * JIT hook. It walks the W^X-safe path for native code: map read-write, change
 * to read-execute, flush the I-cache. A code generator would write its output
 * before the mprotect call and return 0. There is none in this build, so the
 * result is always an error and the VM interprets the program.
 */
static int prepare_jit(void)
{
    size_t len = (size_t)sysconf(_SC_PAGESIZE);
    void *code = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (code == MAP_FAILED) {
        return -errno;
    }

    int status;
    if (mprotect(code, len, PROT_READ | PROT_EXEC) != 0) {
        status = -errno; /* no PROCMGR_AID_PROT_EXEC ability */
    } else {
        status = flush_instruction_cache(code, len);
    }
    munmap(code, len);

    return status != 0 ? status : -ENOTSUP;
}
#else
static int prepare_jit(void)
{
    return -ENOTSUP;
}
#endif

qnxbpf_vm_t *qnxbpf_vm_create(uint32_t exec_mode, qnxbpf_shm_state_t *shm)
{
    if (exec_mode != QNXBPF_MODE_INTERPRETER && exec_mode != QNXBPF_MODE_JIT) {
        return NULL;
    }

    qnxbpf_vm_t *vm = calloc(1, sizeof(*vm));
    if (vm == NULL) {
        return NULL;
    }
    vm->shm = shm;
    vm->exec_mode = exec_mode;
    vm->jit_status = -ENOTSUP;
    return vm;
}

void qnxbpf_vm_destroy(qnxbpf_vm_t *vm)
{
    if (vm == NULL) {
        return;
    }
    free(vm->insns);
    free(vm);
}

void qnxbpf_vm_set_prog_id(qnxbpf_vm_t *vm, uint32_t prog_id)
{
    if (vm == NULL) {
        return;
    }
    vm->prog_id = prog_id;
}

void qnxbpf_vm_set_event_callback(qnxbpf_vm_t *vm, qnxbpf_event_cb_t cb, void *userdata)
{
    if (vm == NULL) {
        return;
    }
    vm->event_cb = cb;
    vm->event_cb_userdata = userdata;
}

int qnxbpf_vm_jit_status(const qnxbpf_vm_t *vm)
{
    return vm != NULL ? vm->jit_status : -EINVAL;
}

static int fail_load(qnxbpf_verify_report_t *report, int status, const char *message)
{
    if (report != NULL) {
        memset(report, 0, sizeof(*report));
        report->max_insn_limit = QNXBPF_MAX_INSNS;
        snprintf(report->error_msg, sizeof(report->error_msg), "%s", message);
    }
    return status;
}

int qnxbpf_vm_load_raw(qnxbpf_vm_t *vm, const uint8_t *insns, size_t len,
                       qnxbpf_verify_report_t *report)
{
    if (vm == NULL) {
        return fail_load(report, -EINVAL, "VM is NULL");
    }
    if (insns == NULL || len == 0 || len > QNXBPF_MAX_PROG_BYTES) {
        /* The verifier rejects these sizes and writes the reason. */
        return qnxbpf_vm_verify(insns, len, report);
    }

    /* Verify the private copy, so the caller cannot change the code after the check. */
    qnxbpf_insn_t *copy = malloc(len);
    if (copy == NULL) {
        return fail_load(report, -ENOMEM, "out of memory");
    }
    memcpy(copy, insns, len);

    int status = qnxbpf_vm_verify((const uint8_t *)copy, len, report);
    if (status != 0) {
        free(copy);
        return status;
    }

    free(vm->insns);
    vm->insns = copy;
    vm->insn_count = (uint32_t)(len / sizeof(*copy));
    if (vm->exec_mode == QNXBPF_MODE_JIT) {
        vm->jit_status = prepare_jit();
    }
    return 0;
}

int qnxbpf_vm_load_elf(qnxbpf_vm_t *vm, const uint8_t *elf, size_t len,
                       qnxbpf_verify_report_t *report)
{
    const uint8_t *insns = NULL;
    size_t insns_len = 0;
    char message[sizeof(report->error_msg)];

    int status = qnxbpf_elf_find_program(elf, len, &insns, &insns_len, message, sizeof(message));
    if (status != 0) {
        return fail_load(report, status, message);
    }
    return qnxbpf_vm_load_raw(vm, insns, insns_len, report);
}

/*
 * Append one event to the ring. event_head counts all events ever written and
 * the slot is event_head % QNXBPF_EVENT_RING_SIZE. seq is 0 while a slot is
 * being written, and is stored last, so readers can skip partial events.
 */
static void append_event(const qnxbpf_vm_t *vm, uint32_t client_pid, uint32_t action,
                         int32_t err_code, const char *summary)
{
    if (vm->event_cb != NULL) {
        vm->event_cb(vm->event_cb_userdata, client_pid, action, vm->prog_id, err_code, summary);
        return;
    }
    qnxbpf_shm_state_t *shm = vm->shm;
    if (shm == NULL) {
        return;
    }
    uint32_t position = __atomic_fetch_add(&shm->event_head, 1, __ATOMIC_RELAXED);
    qnxbpf_event_t *event = &shm->events[position % QNXBPF_EVENT_RING_SIZE];

    __atomic_store_n(&event->seq, 0, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    event->timestamp_cycles = qnxbpf_clock_cycles();
    event->client_pid = client_pid;
    event->action = action;
    event->prog_id = vm->prog_id;
    event->err_code = err_code;
    snprintf(event->summary, sizeof(event->summary), "%s", summary);
    __atomic_store_n(&event->seq, (uint64_t)position + 1, __ATOMIC_RELEASE);
}

static uint64_t call_helper(const qnxbpf_vm_t *vm, const run_state_t *run, int32_t helper_id)
{
    qnxbpf_shm_state_t *shm = vm->shm;
    uint64_t key = run->regs[1];
    bool key_is_valid = shm != NULL && key < QNXBPF_MAP_ENTRIES;

    switch ((uint32_t)helper_id) {
    case QNXBPF_HELPER_CLOCK_CYCLES:
        return qnxbpf_clock_cycles();
    case QNXBPF_HELPER_MAP_INC:
        if (!key_is_valid) {
            return 0;
        }
        return __atomic_add_fetch(&shm->map_values[key],
                                  run->regs[2] != 0 ? run->regs[2] : 1ULL,
                                  __ATOMIC_RELAXED);
    case QNXBPF_HELPER_MAP_UPDATE:
        if (!key_is_valid) {
            return HELPER_FAILED;
        }
        __atomic_store_n(&shm->map_values[key], run->regs[2], __ATOMIC_RELAXED);
        return 0;
    case QNXBPF_HELPER_MAP_LOOKUP:
        if (!key_is_valid) {
            return 0;
        }
        return __atomic_load_n(&shm->map_values[key], __ATOMIC_RELAXED);
    case QNXBPF_HELPER_LOG_EVENT: {
        if (shm == NULL && vm->event_cb == NULL) {
            return HELPER_FAILED;
        }
        uint32_t action = (uint32_t)run->regs[1];
        int32_t err_code = (int32_t)run->regs[2];
        uint64_t value = run->regs[3];
        char summary[sizeof(((qnxbpf_event_t *)0)->summary)];
        snprintf(summary, sizeof(summary), "probe event: action=%u err=%d val=%llu",
                 action, err_code, (unsigned long long)value);
        append_event(vm, run->client_pid, action, err_code, summary);
        return 0;
    }
    case QNXBPF_HELPER_GET_PID:
        return run->client_pid;
    default:
        return HELPER_FAILED; /* the verifier rejects all other IDs */
    }
}

/* Return a host pointer for a BPF address, or NULL when any byte is out of bounds. */
static uint8_t *resolve_address(run_state_t *run, uint64_t address, unsigned size)
{
    /* An address below the base wraps to a large offset and fails the comparison. */
    uint64_t stack_offset = address - (uint64_t)(uintptr_t)run->stack;
    if (stack_offset <= sizeof(run->stack) - size) {
        return run->stack + stack_offset;
    }
    uint64_t ctx_offset = address - (uint64_t)(uintptr_t)run->ctx;
    if (ctx_offset <= sizeof(*run->ctx) - size) {
        return (uint8_t *)run->ctx + ctx_offset;
    }
    return NULL;
}

static bool load_memory(run_state_t *run, uint64_t address, unsigned size, uint64_t *value_out)
{
    const uint8_t *memory = resolve_address(run, address, size);
    if (memory == NULL) {
        return false;
    }

    /* Constant sizes let the compiler emit one load for each memcpy. */
    uint64_t value = 0;
    switch (size) {
    case 1:
        value = *memory;
        break;
    case 2:
        memcpy(&value, memory, 2);
        break;
    case 4:
        memcpy(&value, memory, 4);
        break;
    default:
        memcpy(&value, memory, 8);
        break;
    }
    *value_out = value;
    return true;
}

static bool store_memory(run_state_t *run, uint64_t address, unsigned size, uint64_t value)
{
    /* Protect read-only context header fields (magic..timestamp_cycles) from mutation. */
    uint64_t ctx_offset = address - (uint64_t)(uintptr_t)run->ctx;
    if (ctx_offset < sizeof(*run->ctx) &&
        ctx_offset < offsetof(qnxbpf_ctx_t, payload_len)) {
        return false;
    }
    uint8_t *memory = resolve_address(run, address, size);
    if (memory == NULL) {
        return false;
    }

    switch (size) {
    case 1:
        *memory = (uint8_t)value;
        break;
    case 2:
        memcpy(memory, &value, 2);
        break;
    case 4:
        memcpy(memory, &value, 4);
        break;
    default:
        memcpy(memory, &value, 8);
        break;
    }
    return true;
}

/* As the eBPF ISA defines: x / 0 is 0, x % 0 is x, shift counts are masked. */
static uint64_t compute_alu64(unsigned op, uint64_t dst, uint64_t src)
{
    switch (op) {
    case QBPF_ALU_ADD:
        return dst + src;
    case QBPF_ALU_SUB:
        return dst - src;
    case QBPF_ALU_MUL:
        return dst * src;
    case QBPF_ALU_DIV:
        return src == 0 ? 0 : dst / src;
    case QBPF_ALU_OR:
        return dst | src;
    case QBPF_ALU_AND:
        return dst & src;
    case QBPF_ALU_LSH:
        return dst << (src & 63);
    case QBPF_ALU_RSH:
        return dst >> (src & 63);
    case QBPF_ALU_NEG:
        return 0 - dst;
    case QBPF_ALU_MOD:
        return src == 0 ? dst : dst % src;
    case QBPF_ALU_XOR:
        return dst ^ src;
    case QBPF_ALU_ARSH:
        return (uint64_t)((int64_t)dst >> (src & 63));
    default: /* QBPF_ALU_MOV */
        return src;
    }
}

static uint32_t compute_alu32(unsigned op, uint32_t dst, uint32_t src)
{
    switch (op) {
    case QBPF_ALU_ADD:
        return dst + src;
    case QBPF_ALU_SUB:
        return dst - src;
    case QBPF_ALU_MUL:
        return dst * src;
    case QBPF_ALU_DIV:
        return src == 0 ? 0 : dst / src;
    case QBPF_ALU_OR:
        return dst | src;
    case QBPF_ALU_AND:
        return dst & src;
    case QBPF_ALU_LSH:
        return dst << (src & 31);
    case QBPF_ALU_RSH:
        return dst >> (src & 31);
    case QBPF_ALU_NEG:
        return 0 - dst;
    case QBPF_ALU_MOD:
        return src == 0 ? dst : dst % src;
    case QBPF_ALU_XOR:
        return dst ^ src;
    case QBPF_ALU_ARSH:
        return (uint32_t)((int32_t)dst >> (src & 31));
    default: /* QBPF_ALU_MOV */
        return src;
    }
}

static uint64_t convert_byte_order(uint8_t opcode, int32_t width, uint64_t value)
{
    bool swap = opcode == QBPF_OPCODE_TO_BE; /* all supported hosts are little-endian */

    switch (width) {
    case 16:
        return swap ? __builtin_bswap16((uint16_t)value) : (uint16_t)value;
    case 32:
        return swap ? __builtin_bswap32((uint32_t)value) : (uint32_t)value;
    default:
        return swap ? __builtin_bswap64(value) : value;
    }
}

/*
 * The 32-bit jumps pass sign-extended operands. Sign extension keeps both the
 * signed and the unsigned order of 32-bit values, and it keeps JSET correct
 * because bits 32-63 are only set when bit 31 is set in both operands.
 */
static bool is_jump_taken(unsigned op, uint64_t dst, uint64_t src)
{
    switch (op) {
    case QBPF_JMP_JEQ:
        return dst == src;
    case QBPF_JMP_JGT:
        return dst > src;
    case QBPF_JMP_JGE:
        return dst >= src;
    case QBPF_JMP_JSET:
        return (dst & src) != 0;
    case QBPF_JMP_JNE:
        return dst != src;
    case QBPF_JMP_JSGT:
        return (int64_t)dst > (int64_t)src;
    case QBPF_JMP_JSGE:
        return (int64_t)dst >= (int64_t)src;
    case QBPF_JMP_JLT:
        return dst < src;
    case QBPF_JMP_JLE:
        return dst <= src;
    case QBPF_JMP_JSLT:
        return (int64_t)dst < (int64_t)src;
    case QBPF_JMP_JSLE:
        return (int64_t)dst <= (int64_t)src;
    default: /* QBPF_JMP_JA */
        return true;
    }
}

static uint64_t sign_extend_32(uint64_t value)
{
    return (uint64_t)(int64_t)(int32_t)(uint32_t)value;
}

/*
 * Interpret the program until EXIT.
 * Returns false on an out-of-bounds access, with its index in *fault_pc.
 */
static bool run_program(const qnxbpf_vm_t *vm, run_state_t *run, uint32_t *fault_pc)
{
    uint64_t *regs = run->regs;
    uint32_t pc = 0;

    while (pc < vm->insn_count) {
        const qnxbpf_insn_t *insn = &vm->insns[pc];
        uint8_t opcode = insn->opcode;
        unsigned op = opcode & QBPF_OP_MASK;
        uint64_t *dst = &regs[qnxbpf_insn_dst(insn)];
        uint64_t src = regs[qnxbpf_insn_src(insn)];
        uint64_t offset = (uint64_t)(int64_t)insn->off;
        uint64_t imm = (uint64_t)(int64_t)insn->imm;
        uint64_t operand = (opcode & QBPF_SRC_REG) != 0 ? src : imm;
        bool access_ok = true;

        *fault_pc = pc;
        pc++;

        switch (opcode & QBPF_CLASS_MASK) {
        case QBPF_CLASS_LD:
            *dst = (uint64_t)(uint32_t)insn->imm | (uint64_t)(uint32_t)vm->insns[pc].imm << 32;
            pc++;
            break;
        case QBPF_CLASS_LDX:
            access_ok = load_memory(run, src + offset, qnxbpf_access_size(opcode), dst);
            break;
        case QBPF_CLASS_ST:
            access_ok = store_memory(run, *dst + offset, qnxbpf_access_size(opcode), imm);
            break;
        case QBPF_CLASS_STX:
            access_ok = store_memory(run, *dst + offset, qnxbpf_access_size(opcode), src);
            break;
        case QBPF_CLASS_ALU32:
            if (op == QBPF_ALU_END) {
                *dst = convert_byte_order(opcode, insn->imm, *dst);
            } else {
                *dst = compute_alu32(op, (uint32_t)*dst, (uint32_t)operand);
            }
            break;
        case QBPF_CLASS_ALU64:
            *dst = compute_alu64(op, *dst, operand);
            break;
        case QBPF_CLASS_JMP:
            if (opcode == QBPF_OPCODE_EXIT) {
                return true;
            }
            if (opcode == QBPF_OPCODE_CALL) {
                regs[0] = call_helper(vm, run, insn->imm);
            } else if (is_jump_taken(op, *dst, operand)) {
                pc += (uint32_t)insn->off;
            }
            break;
        case QBPF_CLASS_JMP32:
            if (is_jump_taken(op, sign_extend_32(*dst), sign_extend_32(operand))) {
                pc += (uint32_t)insn->off;
            }
            break;
        }

        if (!access_ok) {
            return false;
        }
    }
    return false; /* not reachable: a verified program ends with EXIT */
}

uint64_t qnxbpf_vm_exec(qnxbpf_vm_t *vm, qnxbpf_ctx_t *ctx, uint64_t *exec_cycles_out)
{
    if (exec_cycles_out != NULL) {
        *exec_cycles_out = 0;
    }
    if (vm == NULL || vm->insns == NULL || ctx == NULL) {
        return QNXBPF_ACTION_DROP;
    }

    uint64_t start = qnxbpf_clock_cycles();

    /* Zero everything, so a program cannot read stale host stack data. */
    run_state_t run = {0};
    run.ctx = ctx;
    run.client_pid = ctx->client_pid;
    run.regs[1] = (uint64_t)(uintptr_t)ctx;
    run.regs[QBPF_REG_FRAME] = (uint64_t)(uintptr_t)(run.stack + sizeof(run.stack));

    uint32_t fault_pc = 0;
    uint64_t result = QNXBPF_ACTION_DROP;
    if (run_program(vm, &run, &fault_pc)) {
        result = run.regs[0];
    } else if (vm->shm != NULL || vm->event_cb != NULL) {
        char summary[sizeof(((qnxbpf_event_t *)0)->summary)];
        snprintf(summary, sizeof(summary), "vm fault: out-of-bounds access at insn %u", fault_pc);
        append_event(vm, run.client_pid, QNXBPF_ACTION_DROP, EFAULT, summary);
    }

    /* The program can write payload_len. Fail closed if MODIFY overflows the buffer. */
    if (ctx->payload_len > QNXBPF_MAX_PAYLOAD) {
        uint32_t bad_len = ctx->payload_len;
        ctx->payload_len = QNXBPF_MAX_PAYLOAD;
        if (result == QNXBPF_ACTION_MODIFY) {
            if (vm->shm != NULL || vm->event_cb != NULL) {
                char summary[sizeof(((qnxbpf_event_t *)0)->summary)];
                snprintf(summary, sizeof(summary),
                         "vm fault: MODIFY payload_len %u exceeds max %u",
                         bad_len, (unsigned)QNXBPF_MAX_PAYLOAD);
                append_event(vm, run.client_pid, QNXBPF_ACTION_DROP, EMSGSIZE, summary);
            }
            result = QNXBPF_ACTION_DROP;
        }
    }

    if (exec_cycles_out != NULL) {
        *exec_cycles_out = qnxbpf_clock_cycles() - start;
    }
    return result;
}
