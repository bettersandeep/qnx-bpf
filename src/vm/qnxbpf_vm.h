/*
 * qnx-bpf VM: eBPF verifier, ELF loader, interpreter and timing layer.
 *
 * All int functions return 0 on success and a negative errno on failure.
 * Every report argument may be NULL.
 *
 * Helper calling convention (arguments in R1..R5, result in R0):
 *   CLOCK_CYCLES()                         -> current cycle counter
 *   MAP_INC(key, delta)                    -> new value, or 0 when the key is invalid
 *   MAP_UPDATE(key, value)                 -> 0, or -1 when the key is invalid
 *   MAP_LOOKUP(key)                        -> the value (not a pointer), or 0 when the key is invalid
 *   LOG_EVENT(action, err_code, detail)    -> 0, or -1 when no event sink is configured
 *   GET_PID()                              -> client_pid of the intercepted request
 */
#ifndef QNXBPF_VM_H
#define QNXBPF_VM_H

#include <stddef.h>
#include <stdint.h>

#include "qnxbpf_abi.h"

#define QNXBPF_STACK_SIZE 512

/* One eBPF instruction slot, in the standard little-endian wire format. */
typedef struct qnxbpf_insn {
    uint8_t opcode;
    uint8_t regs; /* low nibble = dst, high nibble = src */
    int16_t off;
    int32_t imm;
} qnxbpf_insn_t;

_Static_assert(sizeof(qnxbpf_insn_t) == 8, "eBPF instructions are 8 bytes");
_Static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__, "only little-endian targets are supported");

/* The QBPF_ prefix prevents a clash with the classic BPF_ macros in <net/bpf.h>. */

/* Instruction class: opcode & 0x07 */
#define QBPF_CLASS_MASK   0x07
#define QBPF_CLASS_LD     0x00
#define QBPF_CLASS_LDX    0x01
#define QBPF_CLASS_ST     0x02
#define QBPF_CLASS_STX    0x03
#define QBPF_CLASS_ALU32  0x04
#define QBPF_CLASS_JMP    0x05
#define QBPF_CLASS_JMP32  0x06
#define QBPF_CLASS_ALU64  0x07

/* Operand source for ALU and JMP: opcode & 0x08 */
#define QBPF_SRC_REG      0x08

/* Memory access size: opcode & 0x18, and memory access mode: opcode & 0xe0 */
#define QBPF_SIZE_MASK    0x18
#define QBPF_SIZE_W       0x00
#define QBPF_SIZE_H       0x08
#define QBPF_SIZE_B       0x10
#define QBPF_SIZE_DW      0x18
#define QBPF_MODE_MASK    0xe0
#define QBPF_MODE_MEM     0x60

/* Operation for ALU and JMP: opcode & 0xf0 */
#define QBPF_OP_MASK      0xf0

#define QBPF_ALU_ADD      0x00
#define QBPF_ALU_SUB      0x10
#define QBPF_ALU_MUL      0x20
#define QBPF_ALU_DIV      0x30
#define QBPF_ALU_OR       0x40
#define QBPF_ALU_AND      0x50
#define QBPF_ALU_LSH      0x60
#define QBPF_ALU_RSH      0x70
#define QBPF_ALU_NEG      0x80
#define QBPF_ALU_MOD      0x90
#define QBPF_ALU_XOR      0xa0
#define QBPF_ALU_MOV      0xb0
#define QBPF_ALU_ARSH     0xc0
#define QBPF_ALU_END      0xd0

#define QBPF_JMP_JA       0x00
#define QBPF_JMP_JEQ      0x10
#define QBPF_JMP_JGT      0x20
#define QBPF_JMP_JGE      0x30
#define QBPF_JMP_JSET     0x40
#define QBPF_JMP_JNE      0x50
#define QBPF_JMP_JSGT     0x60
#define QBPF_JMP_JSGE     0x70
#define QBPF_JMP_CALL     0x80
#define QBPF_JMP_EXIT     0x90
#define QBPF_JMP_JLT      0xa0
#define QBPF_JMP_JLE      0xb0
#define QBPF_JMP_JSLT     0xc0
#define QBPF_JMP_JSLE     0xd0

/* Complete opcodes */
#define QBPF_OPCODE_LD_IMM64  0x18
#define QBPF_OPCODE_JA        0x05
#define QBPF_OPCODE_CALL      0x85
#define QBPF_OPCODE_EXIT      0x95
#define QBPF_OPCODE_TO_LE     0xd4
#define QBPF_OPCODE_TO_BE     0xdc

#define QBPF_REG_FRAME        10

static inline unsigned qnxbpf_insn_dst(const qnxbpf_insn_t *insn)
{
    return insn->regs & 0x0fU;
}

static inline unsigned qnxbpf_insn_src(const qnxbpf_insn_t *insn)
{
    return insn->regs >> 4;
}

/* Bytes accessed by an LDX, ST or STX opcode. */
static inline unsigned qnxbpf_access_size(uint8_t opcode)
{
    switch (opcode & QBPF_SIZE_MASK) {
    case QBPF_SIZE_B:
        return 1;
    case QBPF_SIZE_H:
        return 2;
    case QBPF_SIZE_W:
        return 4;
    default:
        return 8;
    }
}

typedef struct qnxbpf_vm qnxbpf_vm_t;

/* Optional event sink so daemons serialize event-ring writes under their own lock. */
typedef void (*qnxbpf_event_cb_t)(void *userdata, uint32_t client_pid, uint32_t action,
                                  uint32_t prog_id, int32_t err_code, const char *summary);

/*
 * shm may be NULL: the map and event helpers then return their failure value.
 * The caller keeps ownership of shm and must keep it mapped until destroy.
 * Returns NULL when exec_mode is unknown or memory is exhausted.
 */
qnxbpf_vm_t *qnxbpf_vm_create(uint32_t exec_mode, qnxbpf_shm_state_t *shm);
void qnxbpf_vm_destroy(qnxbpf_vm_t *vm);

/* Set the prog_id written into ring events. The default is 0. */
void qnxbpf_vm_set_prog_id(qnxbpf_vm_t *vm, uint32_t prog_id);
void qnxbpf_vm_set_event_callback(qnxbpf_vm_t *vm, qnxbpf_event_cb_t cb, void *userdata);

/*
 * Report why native code is not in use.
 * 0 = native code is active, -ENOTSUP = this build has no code generator,
 * other negative errno = the OS denied executable memory.
 * This build always interprets, so telemetry must report QNXBPF_MODE_INTERPRETER
 * while this value is not 0.
 */
int qnxbpf_vm_jit_status(const qnxbpf_vm_t *vm);

/* report->helper_mask has bit (1 << helper_id) set for each helper in use. */
int qnxbpf_vm_verify(const uint8_t *insns, size_t len, qnxbpf_verify_report_t *report);

/*
 * Verify a program and make it the active one.
 * On failure the previously loaded program stays active.
 * Do not load while another thread executes the same VM.
 */
int qnxbpf_vm_load_raw(qnxbpf_vm_t *vm, const uint8_t *insns, size_t len,
                       qnxbpf_verify_report_t *report);
int qnxbpf_vm_load_elf(qnxbpf_vm_t *vm, const uint8_t *elf, size_t len,
                       qnxbpf_verify_report_t *report);

/*
 * Run the loaded program and return R0 (a QNXBPF_ACTION_* value).
 * Fails closed: a missing program, a NULL ctx or an out-of-bounds access
 * returns QNXBPF_ACTION_DROP. An out-of-bounds access also logs an EFAULT event.
 * Several threads may execute the same VM with different contexts.
 * exec_cycles_out may be NULL.
 */
uint64_t qnxbpf_vm_exec(qnxbpf_vm_t *vm, qnxbpf_ctx_t *ctx, uint64_t *exec_cycles_out);

/*
 * Find the single program section of an eBPF relocatable object.
 * On success *insns_out points into elf and can be unaligned.
 * On failure a message is written to error_msg.
 */
int qnxbpf_elf_find_program(const uint8_t *elf, size_t len, const uint8_t **insns_out,
                            size_t *insns_len_out, char *error_msg, size_t error_msg_size);

/* Free-running counter and its frequency. The counter is not always the CPU clock. */
uint64_t qnxbpf_clock_cycles(void);
uint64_t qnxbpf_cycles_per_sec(void);

#endif /* QNXBPF_VM_H */
