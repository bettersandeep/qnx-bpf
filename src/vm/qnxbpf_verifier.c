/*
 * Static eBPF verifier.
 *
 * Termination proof: every jump goes forward and stays in the program, and the
 * last instruction is EXIT. Each instruction therefore runs at most once.
 *
 * Memory accesses through R10 are checked here because R10 is read-only.
 * The interpreter checks every access again at run time, for all registers.
 */
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "qnxbpf_vm.h"

__attribute__((format(printf, 2, 3)))
static int reject(qnxbpf_verify_report_t *report, const char *format, ...)
{
    va_list args;

    va_start(args, format);
    vsnprintf(report->error_msg, sizeof(report->error_msg), format, args);
    va_end(args);
    return -EINVAL;
}

static qnxbpf_insn_t read_insn(const uint8_t *insns, uint32_t index)
{
    qnxbpf_insn_t insn;

    memcpy(&insn, insns + (size_t)index * sizeof(insn), sizeof(insn));
    return insn;
}

static int check_ld_imm64(const uint8_t *insns, uint32_t pc, const qnxbpf_insn_t *insn,
                          qnxbpf_verify_report_t *report)
{
    if (insn->opcode != QBPF_OPCODE_LD_IMM64) {
        return reject(report, "insn %u: unsupported opcode 0x%02x", pc, insn->opcode);
    }
    if (pc + 1 >= report->insn_count) {
        return reject(report, "insn %u: LD_IMM64 has no second slot", pc);
    }
    if (qnxbpf_insn_src(insn) != 0) {
        return reject(report, "insn %u: LD_IMM64 map and symbol references are not supported", pc);
    }

    qnxbpf_insn_t second = read_insn(insns, pc + 1);
    if (insn->off != 0 || second.opcode != 0 || second.regs != 0 || second.off != 0) {
        return reject(report, "insn %u: malformed LD_IMM64", pc);
    }
    return 0;
}

static int check_memory_access(uint32_t pc, const qnxbpf_insn_t *insn,
                               qnxbpf_verify_report_t *report)
{
    unsigned class = insn->opcode & QBPF_CLASS_MASK;

    if ((insn->opcode & QBPF_MODE_MASK) != QBPF_MODE_MEM) {
        return reject(report, "insn %u: unsupported opcode 0x%02x", pc, insn->opcode);
    }
    if (class == QBPF_CLASS_ST && qnxbpf_insn_src(insn) != 0) {
        return reject(report, "insn %u: reserved field is not zero", pc);
    }
    if (class != QBPF_CLASS_ST && insn->imm != 0) {
        return reject(report, "insn %u: reserved field is not zero", pc);
    }

    unsigned base = class == QBPF_CLASS_LDX ? qnxbpf_insn_src(insn) : qnxbpf_insn_dst(insn);
    int size = (int)qnxbpf_access_size(insn->opcode);
    if (base == QBPF_REG_FRAME && (insn->off < -QNXBPF_STACK_SIZE || insn->off > -size)) {
        return reject(report, "insn %u: stack access at offset %d size %d is out of bounds",
                      pc, insn->off, size);
    }
    return 0;
}

static int check_alu(uint32_t pc, const qnxbpf_insn_t *insn, qnxbpf_verify_report_t *report)
{
    unsigned class = insn->opcode & QBPF_CLASS_MASK;
    unsigned op = insn->opcode & QBPF_OP_MASK;
    int uses_register = (insn->opcode & QBPF_SRC_REG) != 0;

    if (insn->off != 0) {
        /* A non-zero offset selects signed DIV, MOD and MOV from ISA v4. */
        return reject(report, "insn %u: ALU offset is not zero (signed v4 forms are unsupported)",
                      pc);
    }

    if (op == QBPF_ALU_END) {
        if (class != QBPF_CLASS_ALU32) {
            return reject(report, "insn %u: unsupported opcode 0x%02x", pc, insn->opcode);
        }
        if (qnxbpf_insn_src(insn) != 0 ||
            (insn->imm != 16 && insn->imm != 32 && insn->imm != 64)) {
            return reject(report, "insn %u: malformed byte swap", pc);
        }
        return 0;
    }
    if (op > QBPF_ALU_END) {
        return reject(report, "insn %u: unsupported opcode 0x%02x", pc, insn->opcode);
    }
    if (op == QBPF_ALU_NEG) {
        if (uses_register || qnxbpf_insn_src(insn) != 0 || insn->imm != 0) {
            return reject(report, "insn %u: malformed NEG", pc);
        }
        return 0;
    }
    if (uses_register) {
        if (insn->imm != 0) {
            return reject(report, "insn %u: reserved field is not zero", pc);
        }
        return 0;
    }

    if (qnxbpf_insn_src(insn) != 0) {
        return reject(report, "insn %u: reserved field is not zero", pc);
    }
    if ((op == QBPF_ALU_DIV || op == QBPF_ALU_MOD) && insn->imm == 0) {
        return reject(report, "insn %u: division by zero", pc);
    }
    if (op == QBPF_ALU_LSH || op == QBPF_ALU_RSH || op == QBPF_ALU_ARSH) {
        int width = class == QBPF_CLASS_ALU64 ? 64 : 32;
        if (insn->imm < 0 || insn->imm >= width) {
            return reject(report, "insn %u: shift by %d is out of range", pc, insn->imm);
        }
    }
    return 0;
}

static int check_call(uint32_t pc, const qnxbpf_insn_t *insn, qnxbpf_verify_report_t *report)
{
    if (insn->opcode != QBPF_OPCODE_CALL || insn->regs != 0 || insn->off != 0) {
        return reject(report, "insn %u: only direct helper calls are supported", pc);
    }

    switch ((uint32_t)insn->imm) {
    case QNXBPF_HELPER_CLOCK_CYCLES:
    case QNXBPF_HELPER_MAP_INC:
    case QNXBPF_HELPER_MAP_UPDATE:
    case QNXBPF_HELPER_MAP_LOOKUP:
    case QNXBPF_HELPER_LOG_EVENT:
    case QNXBPF_HELPER_GET_PID:
        report->helper_mask |= 1U << insn->imm;
        return 0;
    default:
        return reject(report, "insn %u: helper %d is not in the allowlist", pc, insn->imm);
    }
}

static int check_jump(const uint8_t *insns, uint32_t pc, const qnxbpf_insn_t *insn,
                      qnxbpf_verify_report_t *report)
{
    unsigned class = insn->opcode & QBPF_CLASS_MASK;
    unsigned op = insn->opcode & QBPF_OP_MASK;

    if (class == QBPF_CLASS_JMP && op == QBPF_JMP_CALL) {
        return check_call(pc, insn, report);
    }
    if (insn->opcode == QBPF_OPCODE_EXIT) {
        if (insn->regs != 0 || insn->off != 0 || insn->imm != 0) {
            return reject(report, "insn %u: malformed EXIT", pc);
        }
        return 0;
    }
    if (op == QBPF_JMP_JA) {
        if (insn->opcode != QBPF_OPCODE_JA) {
            return reject(report, "insn %u: unsupported opcode 0x%02x", pc, insn->opcode);
        }
        if (insn->regs != 0 || insn->imm != 0) {
            return reject(report, "insn %u: reserved field is not zero", pc);
        }
    } else if (op == QBPF_JMP_CALL || op == QBPF_JMP_EXIT || op > QBPF_JMP_JSLE) {
        return reject(report, "insn %u: unsupported opcode 0x%02x", pc, insn->opcode);
    } else if ((insn->opcode & QBPF_SRC_REG) != 0 ? insn->imm != 0 : qnxbpf_insn_src(insn) != 0) {
        return reject(report, "insn %u: reserved field is not zero", pc);
    }

    if (insn->off < 0) {
        report->uses_backward_jump = 1;
        return reject(report, "insn %u: backward jump (offset %d), termination is not guaranteed",
                      pc, insn->off);
    }
    uint32_t target = pc + 1 + (uint32_t)insn->off;
    if (target >= report->insn_count) {
        return reject(report, "insn %u: jump target %u is out of bounds", pc, target);
    }
    /* Opcode 0 is valid only as the second slot of LD_IMM64. */
    if (read_insn(insns, target).opcode == 0) {
        return reject(report, "insn %u: jump target %u is inside an LD_IMM64", pc, target);
    }
    return 0;
}

static int check_registers(uint32_t pc, const qnxbpf_insn_t *insn, qnxbpf_verify_report_t *report)
{
    unsigned class = insn->opcode & QBPF_CLASS_MASK;

    if (qnxbpf_insn_dst(insn) > QBPF_REG_FRAME || qnxbpf_insn_src(insn) > QBPF_REG_FRAME) {
        return reject(report, "insn %u: invalid register", pc);
    }

    int writes_dst = class == QBPF_CLASS_LD || class == QBPF_CLASS_LDX ||
                     class == QBPF_CLASS_ALU32 || class == QBPF_CLASS_ALU64;
    if (writes_dst && qnxbpf_insn_dst(insn) == QBPF_REG_FRAME) {
        return reject(report, "insn %u: R10 is read-only", pc);
    }
    return 0;
}

static int check_insn(const uint8_t *insns, uint32_t pc, const qnxbpf_insn_t *insn,
                      qnxbpf_verify_report_t *report)
{
    int status = check_registers(pc, insn, report);
    if (status != 0) {
        return status;
    }

    switch (insn->opcode & QBPF_CLASS_MASK) {
    case QBPF_CLASS_LD:
        return check_ld_imm64(insns, pc, insn, report);
    case QBPF_CLASS_LDX:
    case QBPF_CLASS_ST:
    case QBPF_CLASS_STX:
        return check_memory_access(pc, insn, report);
    case QBPF_CLASS_ALU32:
    case QBPF_CLASS_ALU64:
        return check_alu(pc, insn, report);
    default:
        return check_jump(insns, pc, insn, report);
    }
}

int qnxbpf_vm_verify(const uint8_t *insns, size_t len, qnxbpf_verify_report_t *report)
{
    qnxbpf_verify_report_t unused_report;

    if (report == NULL) {
        report = &unused_report;
    }
    memset(report, 0, sizeof(*report));
    report->max_insn_limit = QNXBPF_MAX_INSNS;

    if (insns == NULL || len == 0) {
        return reject(report, "program is empty");
    }
    if (len % sizeof(qnxbpf_insn_t) != 0) {
        return reject(report, "program length %zu is not a multiple of 8", len);
    }
    size_t slots = len / sizeof(qnxbpf_insn_t);
    report->insn_count = slots > UINT32_MAX ? UINT32_MAX : (uint32_t)slots;
    if (slots > QNXBPF_MAX_INSNS) {
        return reject(report, "program has %zu instructions, the limit is %u", slots,
                      QNXBPF_MAX_INSNS);
    }

    for (uint32_t pc = 0; pc < report->insn_count; pc++) {
        qnxbpf_insn_t insn = read_insn(insns, pc);

        int status = check_insn(insns, pc, &insn, report);
        if (status != 0) {
            return status;
        }
        if (insn.opcode == QBPF_OPCODE_LD_IMM64) {
            pc++; /* the second slot was checked with the first */
        }
    }

    if (read_insn(insns, report->insn_count - 1).opcode != QBPF_OPCODE_EXIT) {
        return reject(report, "program does not end with EXIT");
    }

    report->passed = 1;
    return 0;
}
