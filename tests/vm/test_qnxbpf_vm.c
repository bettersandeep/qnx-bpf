/*
 * Unit tests and microbenchmark for the qnx-bpf VM.
 * Exit status is 0 only when every check passes.
 */
#include <errno.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "qnxbpf_vm.h"

#define BENCHMARK_INVOCATIONS 100000
#define FUZZ_PROGRAMS 200000
#define FUZZ_PROGRAM_INSNS 12

static int checks_run;
static int checks_failed;

#define CHECK(condition) record_check((condition), #condition, __LINE__)

#define CHECK_EQUAL(actual, expected) \
    record_equal((uint64_t)(actual), (uint64_t)(expected), #actual, __LINE__)

static bool record_check(bool passed, const char *text, int line)
{
    checks_run++;
    if (!passed) {
        checks_failed++;
        printf("FAIL line %d: %s\n", line, text);
    }
    return passed;
}

static bool record_equal(uint64_t actual, uint64_t expected, const char *text, int line)
{
    bool passed = record_check(actual == expected, text, line);
    if (!passed) {
        printf("     actual 0x%" PRIx64 ", expected 0x%" PRIx64 "\n", actual, expected);
    }
    return passed;
}

#define PAYLOAD_OFFSET ((int16_t)offsetof(qnxbpf_ctx_t, payload))
#define ERRNO_OFFSET ((int16_t)offsetof(qnxbpf_ctx_t, inject_errno))

#define INSN(op, dst, src, offset, immediate) \
    {.opcode = (op), .regs = (uint8_t)((src) << 4 | (dst)), .off = (offset), .imm = (immediate)}

#define MOV_IMM(dst, imm) INSN(QBPF_CLASS_ALU64 | QBPF_ALU_MOV, dst, 0, 0, imm)
#define MOV_REG(dst, src) INSN(QBPF_CLASS_ALU64 | QBPF_ALU_MOV | QBPF_SRC_REG, dst, src, 0, 0)
#define LOAD(size, dst, src, off) INSN(QBPF_CLASS_LDX | QBPF_MODE_MEM | (size), dst, src, off, 0)
#define STORE(size, dst, src, off) INSN(QBPF_CLASS_STX | QBPF_MODE_MEM | (size), dst, src, off, 0)
#define STORE_IMM(size, dst, off, imm) INSN(QBPF_CLASS_ST | QBPF_MODE_MEM | (size), dst, 0, off, imm)
#define JUMP_IMM(op, dst, imm, off) INSN(QBPF_CLASS_JMP | (op), dst, 0, off, imm)
#define JUMP(off) INSN(QBPF_OPCODE_JA, 0, 0, off, 0)
#define CALL(helper) INSN(QBPF_OPCODE_CALL, 0, 0, 0, (int32_t)(helper))
#define EXIT INSN(QBPF_OPCODE_EXIT, 0, 0, 0, 0)

/* LD_IMM64 uses two slots. */
#define LD_IMM64(dst, value) \
    INSN(QBPF_OPCODE_LD_IMM64, dst, 0, 0, (int32_t)(uint32_t)(uint64_t)(value)), \
    INSN(0, 0, 0, 0, (int32_t)(uint32_t)((uint64_t)(value) >> 32))

static qnxbpf_ctx_t make_ctx(void)
{
    qnxbpf_ctx_t ctx = {0};

    ctx.magic = QNXBPF_MAGIC;
    ctx.version = QNXBPF_ABI_VERSION;
    ctx.op = QNXBPF_OP_READ;
    ctx.client_pid = 4242;
    ctx.payload_len = 16;
    return ctx;
}

/* Load and run a program once in a new VM. A program that does not load is a failure. */
static uint64_t run_once(const qnxbpf_insn_t *program, size_t len, qnxbpf_ctx_t *ctx,
                         qnxbpf_shm_state_t *shm, int line)
{
    qnxbpf_verify_report_t report;
    qnxbpf_vm_t *vm = qnxbpf_vm_create(QNXBPF_MODE_INTERPRETER, shm);

    int status = qnxbpf_vm_load_raw(vm, (const uint8_t *)program, len, &report);
    if (!record_check(status == 0, "program loads", line)) {
        printf("     %s\n", report.error_msg);
    }
    uint64_t result = qnxbpf_vm_exec(vm, ctx, NULL);
    qnxbpf_vm_destroy(vm);
    return result;
}

#define RUN(program, ctx, shm) run_once(program, sizeof(program), ctx, shm, __LINE__)

static void expect_rejected(const qnxbpf_insn_t *program, size_t len, const char *message, int line)
{
    qnxbpf_verify_report_t report;

    int status = qnxbpf_vm_verify((const uint8_t *)program, len, &report);
    record_check(status == -EINVAL && report.passed == 0, "program is rejected", line);
    if (!record_check(strstr(report.error_msg, message) != NULL, message, line)) {
        printf("     got: %s\n", report.error_msg);
    }
}

#define EXPECT_REJECTED(program, message) \
    expect_rejected(program, sizeof(program), message, __LINE__)

static void test_verifier_accepts_valid_program(void)
{
    const qnxbpf_insn_t program[] = {
        MOV_IMM(1, 0),
        CALL(QNXBPF_HELPER_MAP_INC),
        CALL(QNXBPF_HELPER_GET_PID),
        MOV_IMM(0, 0),
        EXIT,
    };
    qnxbpf_verify_report_t report;

    CHECK(qnxbpf_vm_verify((const uint8_t *)program, sizeof(program), &report) == 0);
    CHECK_EQUAL(report.passed, 1);
    CHECK_EQUAL(report.insn_count, 5);
    CHECK_EQUAL(report.max_insn_limit, QNXBPF_MAX_INSNS);
    CHECK_EQUAL(report.helper_mask, 1U << QNXBPF_HELPER_MAP_INC | 1U << QNXBPF_HELPER_GET_PID);
    CHECK_EQUAL(report.uses_backward_jump, 0);
    CHECK(report.error_msg[0] == '\0');
    CHECK(qnxbpf_vm_verify((const uint8_t *)program, sizeof(program), NULL) == 0);
}

static void test_verifier_rejects_bad_length(void)
{
    const qnxbpf_insn_t program[] = {MOV_IMM(0, 0), EXIT};

    expect_rejected(program, 0, "empty", __LINE__);
    expect_rejected(NULL, 8, "empty", __LINE__);
    expect_rejected(program, sizeof(program) - 1, "multiple of 8", __LINE__);
}

static void test_verifier_enforces_size_limit(void)
{
    static qnxbpf_insn_t program[QNXBPF_MAX_INSNS + 1];
    const qnxbpf_insn_t mov = MOV_IMM(0, 0);
    const qnxbpf_insn_t exit_insn = EXIT;

    for (size_t i = 0; i < QNXBPF_MAX_INSNS + 1; i++) {
        program[i] = mov;
    }
    program[QNXBPF_MAX_INSNS - 1] = exit_insn;
    program[QNXBPF_MAX_INSNS] = exit_insn;

    CHECK(qnxbpf_vm_verify((const uint8_t *)program, QNXBPF_MAX_PROG_BYTES, NULL) == 0);
    EXPECT_REJECTED(program, "the limit is 1024");

    qnxbpf_verify_report_t report;
    qnxbpf_vm_t *vm = qnxbpf_vm_create(QNXBPF_MODE_INTERPRETER, NULL);
    CHECK(qnxbpf_vm_load_raw(vm, (const uint8_t *)program, sizeof(program), &report) == -EINVAL);
    CHECK_EQUAL(report.insn_count, QNXBPF_MAX_INSNS + 1);
    qnxbpf_vm_destroy(vm);
}

static void test_verifier_rejects_bad_jumps(void)
{
    const qnxbpf_insn_t backward[] = {MOV_IMM(0, 0), JUMP(-2), EXIT};
    const qnxbpf_insn_t self_loop[] = {JUMP(-1), EXIT};
    const qnxbpf_insn_t conditional_backward[] = {
        MOV_IMM(0, 0), JUMP_IMM(QBPF_JMP_JEQ, 0, 0, -2), EXIT};
    const qnxbpf_insn_t out_of_bounds[] = {MOV_IMM(0, 0), JUMP(1), EXIT};
    const qnxbpf_insn_t into_imm64[] = {JUMP(1), LD_IMM64(0, 1), EXIT};
    qnxbpf_verify_report_t report;

    EXPECT_REJECTED(backward, "backward jump");
    EXPECT_REJECTED(self_loop, "backward jump");
    EXPECT_REJECTED(conditional_backward, "backward jump");
    EXPECT_REJECTED(out_of_bounds, "out of bounds");
    EXPECT_REJECTED(into_imm64, "inside an LD_IMM64");

    qnxbpf_vm_verify((const uint8_t *)backward, sizeof(backward), &report);
    CHECK_EQUAL(report.uses_backward_jump, 1);
}

static void test_verifier_rejects_bad_helpers(void)
{
    const qnxbpf_insn_t helper_zero[] = {CALL(0), EXIT};
    const qnxbpf_insn_t helper_seven[] = {CALL(7), EXIT};
    const qnxbpf_insn_t helper_negative[] = {CALL(-1), EXIT};
    /* 33 and 1 select the same bit when a shift count wraps at 32. */
    const qnxbpf_insn_t helper_wrapped[] = {CALL(33), EXIT};
    const qnxbpf_insn_t local_call[] = {INSN(QBPF_OPCODE_CALL, 0, 1, 0, 1), EXIT};

    EXPECT_REJECTED(helper_zero, "allowlist");
    EXPECT_REJECTED(helper_seven, "allowlist");
    EXPECT_REJECTED(helper_negative, "allowlist");
    EXPECT_REJECTED(helper_wrapped, "allowlist");
    EXPECT_REJECTED(local_call, "only direct helper calls");
}

static void test_verifier_rejects_bad_alu(void)
{
    const uint8_t classes[] = {QBPF_CLASS_ALU32, QBPF_CLASS_ALU64};

    for (size_t i = 0; i < sizeof(classes); i++) {
        const qnxbpf_insn_t div_zero[] = {INSN(classes[i] | QBPF_ALU_DIV, 0, 0, 0, 0), EXIT};
        const qnxbpf_insn_t mod_zero[] = {INSN(classes[i] | QBPF_ALU_MOD, 0, 0, 0, 0), EXIT};
        const qnxbpf_insn_t wide_shift[] = {INSN(classes[i] | QBPF_ALU_LSH, 0, 0, 0, 64), EXIT};
        const qnxbpf_insn_t signed_div[] = {INSN(classes[i] | QBPF_ALU_DIV, 0, 0, 1, 2), EXIT};
        EXPECT_REJECTED(div_zero, "division by zero");
        EXPECT_REJECTED(mod_zero, "division by zero");
        EXPECT_REJECTED(wide_shift, "shift by 64");
        EXPECT_REJECTED(signed_div, "ALU offset");
    }
}

static void test_verifier_rejects_malformed_insns(void)
{
    const qnxbpf_insn_t missing_exit[] = {MOV_IMM(0, 0), MOV_IMM(0, 1)};
    const qnxbpf_insn_t truncated_imm64[] = {INSN(QBPF_OPCODE_LD_IMM64, 0, 0, 0, 1)};
    const qnxbpf_insn_t map_reference[] = {
        INSN(QBPF_OPCODE_LD_IMM64, 0, 1, 0, 1), INSN(0, 0, 0, 0, 0), EXIT};
    const qnxbpf_insn_t bad_register[] = {MOV_IMM(11, 0), EXIT};
    const qnxbpf_insn_t frame_write[] = {MOV_IMM(10, 0), EXIT};
    const qnxbpf_insn_t unknown_opcode[] = {INSN(0xff, 0, 0, 0, 0), EXIT};
    const qnxbpf_insn_t atomic_add[] = {INSN(0xdb, 10, 0, -8, 0), EXIT};
    const qnxbpf_insn_t stack_overflow[] = {STORE_IMM(QBPF_SIZE_B, 10, -513, 0), EXIT};
    const qnxbpf_insn_t stack_underflow[] = {STORE_IMM(QBPF_SIZE_DW, 10, -7, 0), EXIT};

    EXPECT_REJECTED(missing_exit, "does not end with EXIT");
    EXPECT_REJECTED(truncated_imm64, "no second slot");
    EXPECT_REJECTED(map_reference, "references are not supported");
    EXPECT_REJECTED(bad_register, "invalid register");
    EXPECT_REJECTED(frame_write, "R10 is read-only");
    EXPECT_REJECTED(unknown_opcode, "unsupported opcode 0xff");
    EXPECT_REJECTED(atomic_add, "unsupported opcode 0xdb");
    EXPECT_REJECTED(stack_overflow, "out of bounds");
    EXPECT_REJECTED(stack_underflow, "out of bounds");
}

static void test_alu_operations(void)
{
    static const struct {
        const char *name;
        uint8_t op;
        uint64_t dst;
        int32_t src;
        uint64_t expected64;
        uint32_t expected32;
    } cases[] = {
        {"add", QBPF_ALU_ADD, 0xffffffff, 1, 0x100000000, 0},
        {"sub", QBPF_ALU_SUB, 0, 1, UINT64_MAX, UINT32_MAX},
        {"mul", QBPF_ALU_MUL, 0x80000001, 2, 0x100000002, 2},
        {"div", QBPF_ALU_DIV, 0x100000064, 10, 0x199999a3, 10},
        {"div is unsigned", QBPF_ALU_DIV, UINT64_MAX, 2, INT64_MAX, INT32_MAX},
        {"or", QBPF_ALU_OR, 0xf0, 0x0f, 0xff, 0xff},
        {"and", QBPF_ALU_AND, 0x1234567890, -256, 0x1234567800, 0x34567800},
        {"lsh", QBPF_ALU_LSH, 0x80000001, 4, 0x800000010, 0x10},
        {"rsh", QBPF_ALU_RSH, 0xf000000080000000, 4, 0x0f00000008000000, 0x08000000},
        {"mod", QBPF_ALU_MOD, 0x100000007, 5, 3, 2},
        {"xor", QBPF_ALU_XOR, 0xff, -1, 0xffffffffffffff00, 0xffffff00},
        {"mov sign-extends", QBPF_ALU_MOV, 7, -1, UINT64_MAX, UINT32_MAX},
        {"arsh", QBPF_ALU_ARSH, 0x8000000080000000, 4, 0xf800000008000000, 0xf8000000},
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        for (int use_register = 0; use_register < 2; use_register++) {
            uint8_t source = use_register ? QBPF_SRC_REG : 0;
            int src_reg = use_register ? 2 : 0;
            int32_t imm = use_register ? 0 : cases[i].src;
            const qnxbpf_insn_t program64[] = {
                LD_IMM64(0, cases[i].dst),
                MOV_IMM(2, cases[i].src),
                INSN(QBPF_CLASS_ALU64 | cases[i].op | source, 0, src_reg, 0, imm),
                EXIT,
            };
            const qnxbpf_insn_t program32[] = {
                LD_IMM64(0, cases[i].dst),
                MOV_IMM(2, cases[i].src),
                INSN(QBPF_CLASS_ALU32 | cases[i].op | source, 0, src_reg, 0, imm),
                EXIT,
            };
            qnxbpf_ctx_t ctx = make_ctx();
            bool ok = CHECK_EQUAL(RUN(program64, &ctx, NULL), cases[i].expected64);
            ok = CHECK_EQUAL(RUN(program32, &ctx, NULL), cases[i].expected32) && ok;
            if (!ok) {
                printf("     case: %s, register source: %d\n", cases[i].name, use_register);
            }
        }
    }
}

static void test_alu_special_cases(void)
{
    const uint64_t value = 0x1122334455667788;
    qnxbpf_ctx_t ctx = make_ctx();
    const qnxbpf_insn_t neg64[] = {
        MOV_IMM(0, 5), INSN(QBPF_CLASS_ALU64 | QBPF_ALU_NEG, 0, 0, 0, 0), EXIT};
    const qnxbpf_insn_t neg32[] = {
        MOV_IMM(0, 5), INSN(QBPF_CLASS_ALU32 | QBPF_ALU_NEG, 0, 0, 0, 0), EXIT};
    const qnxbpf_insn_t div_by_zero_register[] = {
        MOV_IMM(0, 5), MOV_IMM(2, 0),
        INSN(QBPF_CLASS_ALU64 | QBPF_ALU_DIV | QBPF_SRC_REG, 0, 2, 0, 0), EXIT};
    const qnxbpf_insn_t mod_by_zero_register[] = {
        MOV_IMM(0, 5), MOV_IMM(2, 0),
        INSN(QBPF_CLASS_ALU64 | QBPF_ALU_MOD | QBPF_SRC_REG, 0, 2, 0, 0), EXIT};

    CHECK_EQUAL(RUN(neg64, &ctx, NULL), -5);
    CHECK_EQUAL(RUN(neg32, &ctx, NULL), 0xfffffffb);
    CHECK_EQUAL(RUN(div_by_zero_register, &ctx, NULL), 0);
    CHECK_EQUAL(RUN(mod_by_zero_register, &ctx, NULL), 5);

    static const struct {
        uint8_t opcode;
        int32_t width;
        uint64_t expected;
    } swaps[] = {
        {QBPF_OPCODE_TO_BE, 16, 0x8877},
        {QBPF_OPCODE_TO_BE, 32, 0x88776655},
        {QBPF_OPCODE_TO_BE, 64, 0x8877665544332211},
        {QBPF_OPCODE_TO_LE, 16, 0x7788},
        {QBPF_OPCODE_TO_LE, 32, 0x55667788},
        {QBPF_OPCODE_TO_LE, 64, 0x1122334455667788},
    };
    for (size_t i = 0; i < sizeof(swaps) / sizeof(swaps[0]); i++) {
        const qnxbpf_insn_t swap[] = {
            LD_IMM64(0, value), INSN(swaps[i].opcode, 0, 0, 0, swaps[i].width), EXIT};
        CHECK_EQUAL(RUN(swap, &ctx, NULL), swaps[i].expected);
    }
}

static void test_jump_operations(void)
{
    /* The high half of dst makes the 64-bit and 32-bit results differ. */
    static const struct {
        const char *name;
        uint8_t op;
        uint64_t dst;
        int32_t src;
        bool taken64;
        bool taken32;
    } cases[] = {
        {"jeq", QBPF_JMP_JEQ, 0x100000005, 5, false, true},
        {"jeq equal", QBPF_JMP_JEQ, 5, 5, true, true},
        {"jne", QBPF_JMP_JNE, 0x100000005, 5, true, false},
        {"jgt", QBPF_JMP_JGT, 0x100000005, 5, true, false},
        {"jgt is unsigned", QBPF_JMP_JGT, UINT64_MAX, 1, true, true},
        {"jge", QBPF_JMP_JGE, 0x100000004, 5, true, false},
        {"jge equal", QBPF_JMP_JGE, 5, 5, true, true},
        {"jlt", QBPF_JMP_JLT, 0x100000004, 5, false, true},
        {"jle", QBPF_JMP_JLE, 0x100000005, 5, false, true},
        {"jset", QBPF_JMP_JSET, 0xf00000000, -1, true, false},
        {"jset no common bits", QBPF_JMP_JSET, 0xf0, 0x0f, false, false},
        {"jsgt", QBPF_JMP_JSGT, 0xffffffff, -2, true, true},
        {"jsgt negative", QBPF_JMP_JSGT, UINT64_MAX, 1, false, false},
        {"jsge", QBPF_JMP_JSGE, 0x80000000, 0, true, false},
        {"jslt", QBPF_JMP_JSLT, 0x80000000, 0, false, true},
        {"jsle", QBPF_JMP_JSLE, 0xffffffff, -1, false, true},
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        for (int use_register = 0; use_register < 2; use_register++) {
            uint8_t source = use_register ? QBPF_SRC_REG : 0;
            int src_reg = use_register ? 2 : 0;
            int32_t imm = use_register ? 0 : cases[i].src;
            const qnxbpf_insn_t program64[] = {
                LD_IMM64(3, cases[i].dst), MOV_IMM(2, cases[i].src), MOV_IMM(0, 1),
                INSN(QBPF_CLASS_JMP | cases[i].op | source, 3, src_reg, 1, imm),
                MOV_IMM(0, 0), EXIT,
            };
            const qnxbpf_insn_t program32[] = {
                LD_IMM64(3, cases[i].dst), MOV_IMM(2, cases[i].src), MOV_IMM(0, 1),
                INSN(QBPF_CLASS_JMP32 | cases[i].op | source, 3, src_reg, 1, imm),
                MOV_IMM(0, 0), EXIT,
            };
            qnxbpf_ctx_t ctx = make_ctx();
            bool ok = CHECK_EQUAL(RUN(program64, &ctx, NULL), cases[i].taken64);
            ok = CHECK_EQUAL(RUN(program32, &ctx, NULL), cases[i].taken32) && ok;
            if (!ok) {
                printf("     case: %s, register source: %d\n", cases[i].name, use_register);
            }
        }
    }

    const qnxbpf_insn_t unconditional[] = {MOV_IMM(0, 1), JUMP(1), MOV_IMM(0, 0), EXIT};
    qnxbpf_ctx_t ctx = make_ctx();
    CHECK_EQUAL(RUN(unconditional, &ctx, NULL), 1);
}

static void test_ld_imm64(void)
{
    const qnxbpf_insn_t high_bits[] = {LD_IMM64(0, 0xdeadbeefcafef00d), EXIT};
    const qnxbpf_insn_t low_half_not_sign_extended[] = {LD_IMM64(0, 0x00000000ffffffff), EXIT};
    qnxbpf_ctx_t ctx = make_ctx();

    CHECK_EQUAL(RUN(high_bits, &ctx, NULL), 0xdeadbeefcafef00d);
    CHECK_EQUAL(RUN(low_half_not_sign_extended, &ctx, NULL), 0xffffffff);
}

static void test_stack_load_store(void)
{
    static const struct {
        uint8_t size;
        uint64_t expected;
    } widths[] = {
        {QBPF_SIZE_B, 0x88},
        {QBPF_SIZE_H, 0x7788},
        {QBPF_SIZE_W, 0x55667788},
        {QBPF_SIZE_DW, 0x1122334455667788},
    };
    qnxbpf_ctx_t ctx = make_ctx();

    for (size_t i = 0; i < sizeof(widths) / sizeof(widths[0]); i++) {
        const qnxbpf_insn_t narrow_load[] = {
            LD_IMM64(2, 0x1122334455667788), STORE(QBPF_SIZE_DW, 10, 2, -8),
            LOAD(widths[i].size, 0, 10, -8), EXIT};
        const qnxbpf_insn_t narrow_store[] = {
            LD_IMM64(2, 0x1122334455667788), STORE(widths[i].size, 10, 2, -512),
            LOAD(QBPF_SIZE_DW, 0, 10, -512), EXIT};
        CHECK_EQUAL(RUN(narrow_load, &ctx, NULL), widths[i].expected);
        CHECK_EQUAL(RUN(narrow_store, &ctx, NULL), widths[i].expected);
    }

    const qnxbpf_insn_t store_imm_sign_extends[] = {
        STORE_IMM(QBPF_SIZE_DW, 10, -8, -2), LOAD(QBPF_SIZE_DW, 0, 10, -8), EXIT};
    const qnxbpf_insn_t stack_starts_zeroed[] = {LOAD(QBPF_SIZE_DW, 0, 10, -256), EXIT};
    CHECK_EQUAL(RUN(store_imm_sign_extends, &ctx, NULL), -2);
    CHECK_EQUAL(RUN(stack_starts_zeroed, &ctx, NULL), 0);
}

/* Run "load size bytes at base register + offset" and tell if it faulted. */
static bool load_faults(int base_reg, int32_t offset, uint8_t size)
{
    static qnxbpf_shm_state_t shm;
    const qnxbpf_insn_t program[] = {
        MOV_REG(2, base_reg),
        INSN(QBPF_CLASS_ALU64 | QBPF_ALU_ADD, 2, 0, 0, offset),
        LOAD(size, 3, 2, 0),
        MOV_IMM(0, QNXBPF_ACTION_PASS),
        EXIT,
    };
    qnxbpf_ctx_t ctx = make_ctx();

    memset(&shm, 0, sizeof(shm));
    uint64_t result = RUN(program, &ctx, &shm);
    if (result == QNXBPF_ACTION_PASS) {
        CHECK_EQUAL(shm.event_head, 0);
        return false;
    }
    CHECK_EQUAL(result, QNXBPF_ACTION_DROP);
    CHECK_EQUAL(shm.event_head, 1);
    CHECK_EQUAL(shm.events[0].err_code, EFAULT);
    CHECK(strstr(shm.events[0].summary, "insn 2") != NULL);
    return true;
}

static void test_runtime_bounds(void)
{
    const int32_t ctx_size = (int32_t)sizeof(qnxbpf_ctx_t);

    CHECK(!load_faults(1, 0, QBPF_SIZE_DW));
    CHECK(!load_faults(1, ctx_size - 8, QBPF_SIZE_DW));
    CHECK(!load_faults(1, ctx_size - 1, QBPF_SIZE_B));
    CHECK(load_faults(1, ctx_size - 7, QBPF_SIZE_DW));
    CHECK(load_faults(1, ctx_size, QBPF_SIZE_B));
    CHECK(load_faults(1, -1, QBPF_SIZE_B));

    CHECK(!load_faults(10, -512, QBPF_SIZE_DW));
    CHECK(!load_faults(10, -1, QBPF_SIZE_B));
    CHECK(load_faults(10, -3, QBPF_SIZE_W));
    CHECK(load_faults(10, 0, QBPF_SIZE_B));
    CHECK(load_faults(10, -513, QBPF_SIZE_B));

    const qnxbpf_insn_t null_store[] = {
        MOV_IMM(2, 0), STORE_IMM(QBPF_SIZE_DW, 2, 0, 1), MOV_IMM(0, 0), EXIT};
    const qnxbpf_insn_t wrapped_store[] = {
        MOV_IMM(2, -1), STORE(QBPF_SIZE_DW, 2, 2, 0), MOV_IMM(0, 0), EXIT};
    qnxbpf_ctx_t ctx = make_ctx();
    CHECK_EQUAL(RUN(null_store, &ctx, NULL), QNXBPF_ACTION_DROP);
    CHECK_EQUAL(RUN(wrapped_store, &ctx, NULL), QNXBPF_ACTION_DROP);
}

static const qnxbpf_insn_t payload_filter[] = {
    LOAD(QBPF_SIZE_B, 2, 1, PAYLOAD_OFFSET),
    MOV_IMM(0, QNXBPF_ACTION_DROP),
    JUMP_IMM(QBPF_JMP_JEQ, 2, 0x42, 1),
    MOV_IMM(0, QNXBPF_ACTION_PASS),
    EXIT,
};

static void test_payload_filter(void)
{
    qnxbpf_ctx_t ctx = make_ctx();

    ctx.payload[0] = 0x42;
    CHECK_EQUAL(RUN(payload_filter, &ctx, NULL), QNXBPF_ACTION_DROP);
    ctx.payload[0] = 0x41;
    CHECK_EQUAL(RUN(payload_filter, &ctx, NULL), QNXBPF_ACTION_PASS);
}

static void test_payload_modification(void)
{
    const qnxbpf_insn_t program[] = {
        LOAD(QBPF_SIZE_W, 2, 1, PAYLOAD_OFFSET),
        INSN(QBPF_CLASS_ALU32 | QBPF_ALU_ADD, 2, 0, 0, 100),
        STORE(QBPF_SIZE_W, 1, 2, PAYLOAD_OFFSET),
        STORE_IMM(QBPF_SIZE_B, 1, PAYLOAD_OFFSET + 5, 0xaa),
        MOV_IMM(0, QNXBPF_ACTION_MODIFY),
        EXIT,
    };
    qnxbpf_ctx_t ctx = make_ctx();
    uint32_t sensor_value = 1000;
    memcpy(ctx.payload, &sensor_value, sizeof(sensor_value));

    CHECK_EQUAL(RUN(program, &ctx, NULL), QNXBPF_ACTION_MODIFY);
    memcpy(&sensor_value, ctx.payload, sizeof(sensor_value));
    CHECK_EQUAL(sensor_value, 1100);
    CHECK_EQUAL(ctx.payload[4], 0);
    CHECK_EQUAL(ctx.payload[5], 0xaa);
    CHECK_EQUAL(ctx.payload[6], 0);
}

static void test_payload_len_is_clamped(void)
{
    const qnxbpf_insn_t program[] = {
        STORE_IMM(QBPF_SIZE_W, 1, (int16_t)offsetof(qnxbpf_ctx_t, payload_len), 100000),
        MOV_IMM(0, QNXBPF_ACTION_MODIFY),
        EXIT,
    };
    qnxbpf_ctx_t ctx = make_ctx();

    CHECK_EQUAL(RUN(program, &ctx, NULL), QNXBPF_ACTION_MODIFY);
    CHECK_EQUAL(ctx.payload_len, QNXBPF_MAX_PAYLOAD);
}

static void test_fault_injection(void)
{
    const qnxbpf_insn_t program[] = {
        STORE_IMM(QBPF_SIZE_W, 1, ERRNO_OFFSET, EIO),
        MOV_IMM(0, QNXBPF_ACTION_INJECT_ERR),
        EXIT,
    };
    qnxbpf_ctx_t ctx = make_ctx();

    CHECK_EQUAL(RUN(program, &ctx, NULL), QNXBPF_ACTION_INJECT_ERR);
    CHECK_EQUAL(ctx.inject_errno, EIO);
}

static void test_map_helpers(void)
{
    static qnxbpf_shm_state_t shm;
    const qnxbpf_insn_t increment[] = {MOV_IMM(1, 3), CALL(QNXBPF_HELPER_MAP_INC), EXIT};
    const qnxbpf_insn_t update_then_lookup[] = {
        MOV_IMM(1, 63), LD_IMM64(2, 0x123456789abcdef0), CALL(QNXBPF_HELPER_MAP_UPDATE),
        MOV_REG(6, 0),
        MOV_IMM(1, 63), CALL(QNXBPF_HELPER_MAP_LOOKUP),
        INSN(QBPF_CLASS_ALU64 | QBPF_ALU_ADD | QBPF_SRC_REG, 0, 6, 0, 0),
        EXIT,
    };
    qnxbpf_ctx_t ctx = make_ctx();

    CHECK_EQUAL(RUN(increment, &ctx, &shm), 1);
    CHECK_EQUAL(RUN(increment, &ctx, &shm), 2);
    CHECK_EQUAL(shm.map_values[3], 2);
    CHECK_EQUAL(RUN(update_then_lookup, &ctx, &shm), 0x123456789abcdef0);
    CHECK_EQUAL(shm.map_values[63], 0x123456789abcdef0);

    /* An invalid key must not touch memory next to the map. */
    static qnxbpf_shm_state_t before;
    const int32_t bad_keys[] = {64, -1};
    memcpy(&before, &shm, sizeof(shm));
    for (size_t i = 0; i < sizeof(bad_keys) / sizeof(bad_keys[0]); i++) {
        const qnxbpf_insn_t bad_increment[] = {
            MOV_IMM(1, bad_keys[i]), CALL(QNXBPF_HELPER_MAP_INC), EXIT};
        const qnxbpf_insn_t bad_update[] = {
            MOV_IMM(1, bad_keys[i]), MOV_IMM(2, 9), CALL(QNXBPF_HELPER_MAP_UPDATE), EXIT};
        const qnxbpf_insn_t bad_lookup[] = {
            MOV_IMM(1, bad_keys[i]), CALL(QNXBPF_HELPER_MAP_LOOKUP), EXIT};
        CHECK_EQUAL(RUN(bad_increment, &ctx, &shm), 0);
        CHECK_EQUAL(RUN(bad_update, &ctx, &shm), -1);
        CHECK_EQUAL(RUN(bad_lookup, &ctx, &shm), 0);
    }
    CHECK(memcmp(&before, &shm, sizeof(shm)) == 0);

    /* Without shared memory the helpers fail safely. */
    CHECK_EQUAL(RUN(increment, &ctx, NULL), 0);
}

static void test_log_event_helper(void)
{
    static qnxbpf_shm_state_t shm;
    const qnxbpf_insn_t program[] = {
        MOV_IMM(1, QNXBPF_ACTION_INJECT_ERR), MOV_IMM(2, EIO),
        CALL(QNXBPF_HELPER_LOG_EVENT), EXIT};
    qnxbpf_ctx_t ctx = make_ctx();

    qnxbpf_vm_t *vm = qnxbpf_vm_create(QNXBPF_MODE_INTERPRETER, &shm);
    qnxbpf_vm_set_prog_id(vm, 7);
    CHECK(qnxbpf_vm_load_raw(vm, (const uint8_t *)program, sizeof(program), NULL) == 0);
    for (unsigned i = 0; i < QNXBPF_EVENT_RING_SIZE + 1; i++) {
        CHECK_EQUAL(qnxbpf_vm_exec(vm, &ctx, NULL), 0);
    }
    qnxbpf_vm_destroy(vm);

    /* One event more than the ring size, so slot 0 was written twice. */
    CHECK_EQUAL(shm.event_head, QNXBPF_EVENT_RING_SIZE + 1);
    CHECK_EQUAL(shm.events[0].seq, QNXBPF_EVENT_RING_SIZE + 1);
    CHECK_EQUAL(shm.events[1].seq, 2);
    CHECK_EQUAL(shm.events[0].client_pid, 4242);
    CHECK_EQUAL(shm.events[0].action, QNXBPF_ACTION_INJECT_ERR);
    CHECK_EQUAL(shm.events[0].prog_id, 7);
    CHECK_EQUAL(shm.events[0].err_code, EIO);
    CHECK(shm.events[0].timestamp_cycles != 0);
    CHECK(strncmp(shm.events[0].summary, "probe event", 11) == 0);

    CHECK_EQUAL(RUN(program, &ctx, NULL), -1);
}

static void test_pid_and_clock_helpers(void)
{
    /* Context header fields are read-only: writing client_pid faults and drops. */
    const qnxbpf_insn_t spoof_pid[] = {
        STORE_IMM(QBPF_SIZE_W, 1, (int16_t)offsetof(qnxbpf_ctx_t, client_pid), 1),
        CALL(QNXBPF_HELPER_GET_PID), EXIT};
    const qnxbpf_insn_t get_pid[] = {CALL(QNXBPF_HELPER_GET_PID), EXIT};
    const qnxbpf_insn_t clock[] = {CALL(QNXBPF_HELPER_CLOCK_CYCLES), EXIT};
    qnxbpf_ctx_t ctx = make_ctx();

    CHECK_EQUAL(RUN(spoof_pid, &ctx, NULL), QNXBPF_ACTION_DROP);
    CHECK_EQUAL(ctx.client_pid, 4242);
    CHECK_EQUAL(RUN(get_pid, &ctx, NULL), 4242);

    uint64_t before = qnxbpf_clock_cycles();
    uint64_t inside = RUN(clock, &ctx, NULL);
    uint64_t after = qnxbpf_clock_cycles();
    CHECK(before <= inside && inside <= after);
    CHECK(qnxbpf_cycles_per_sec() > 0);
}

static void test_vm_life_cycle(void)
{
    const qnxbpf_insn_t invalid[] = {CALL(99), EXIT};
    qnxbpf_verify_report_t report;
    qnxbpf_ctx_t ctx = make_ctx();
    uint64_t cycles = 1;

    CHECK(qnxbpf_vm_create(2, NULL) == NULL);
    qnxbpf_vm_destroy(NULL);

    qnxbpf_vm_t *vm = qnxbpf_vm_create(QNXBPF_MODE_JIT, NULL);
    CHECK(vm != NULL);
    CHECK_EQUAL(qnxbpf_vm_exec(vm, &ctx, &cycles), QNXBPF_ACTION_DROP);
    CHECK_EQUAL(cycles, 0);

    /* JIT mode falls back to the interpreter. */
    CHECK(qnxbpf_vm_load_raw(vm, (const uint8_t *)payload_filter, sizeof(payload_filter),
                             &report) == 0);
    CHECK(qnxbpf_vm_jit_status(vm) < 0);
    CHECK_EQUAL(qnxbpf_vm_exec(vm, &ctx, &cycles), QNXBPF_ACTION_PASS);
    CHECK_EQUAL(qnxbpf_vm_exec(vm, NULL, NULL), QNXBPF_ACTION_DROP);

    /* A failed load keeps the active program. */
    CHECK(qnxbpf_vm_load_raw(vm, (const uint8_t *)invalid, sizeof(invalid), &report) == -EINVAL);
    CHECK_EQUAL(report.passed, 0);
    CHECK_EQUAL(qnxbpf_vm_exec(vm, &ctx, NULL), QNXBPF_ACTION_PASS);
    qnxbpf_vm_destroy(vm);

    CHECK(qnxbpf_vm_load_raw(NULL, (const uint8_t *)payload_filter, sizeof(payload_filter),
                             &report) == -EINVAL);
}

/*
 * Synthetic object, laid out as clang does it:
 * header | program | section names | section header table
 * Sections: 0 null, 1 empty .text, 2 program, 3 relocations, 4 .shstrtab
 */
#define ELF_HEADER_SIZE 64
#define ELF_SECTION_SIZE 64
#define ELF_SECTION_COUNT 5
#define ELF_MAX_SIZE 1024

static const char elf_names[] = "\0.text\0probe/read\0.relprobe/read\0.shstrtab";

typedef struct elf_image {
    uint8_t bytes[ELF_MAX_SIZE];
    size_t len;
    size_t section_table;
} elf_image_t;

static void put_u16(elf_image_t *image, size_t offset, uint16_t value)
{
    memcpy(image->bytes + offset, &value, sizeof(value));
}

static void put_u32(elf_image_t *image, size_t offset, uint32_t value)
{
    memcpy(image->bytes + offset, &value, sizeof(value));
}

static void put_u64(elf_image_t *image, size_t offset, uint64_t value)
{
    memcpy(image->bytes + offset, &value, sizeof(value));
}

static size_t section_field(const elf_image_t *image, unsigned section, size_t field)
{
    return image->section_table + section * ELF_SECTION_SIZE + field;
}

static void put_section(elf_image_t *image, unsigned index, uint32_t name, uint32_t type,
                        uint64_t flags, uint64_t offset, uint64_t size)
{
    put_u32(image, section_field(image, index, 0), name);
    put_u32(image, section_field(image, index, 4), type);
    put_u64(image, section_field(image, index, 8), flags);
    put_u64(image, section_field(image, index, 24), offset);
    put_u64(image, section_field(image, index, 32), size);
    put_u64(image, section_field(image, index, 48), 8);
}

static elf_image_t build_elf(const qnxbpf_insn_t *program, size_t program_len)
{
    static const uint8_t ident[16] = {0x7f, 'E', 'L', 'F', 2, 1, 1};
    elf_image_t image = {0};
    size_t names = ELF_HEADER_SIZE + program_len;

    image.section_table = (names + sizeof(elf_names) + 7) / 8 * 8;
    image.len = image.section_table + ELF_SECTION_COUNT * ELF_SECTION_SIZE;

    memcpy(image.bytes, ident, sizeof(ident));
    put_u16(&image, 16, 1);   /* e_type = ET_REL */
    put_u16(&image, 18, 247); /* e_machine = EM_BPF */
    put_u32(&image, 20, 1);   /* e_version */
    put_u64(&image, 40, image.section_table);
    put_u16(&image, 52, ELF_HEADER_SIZE);
    put_u16(&image, 58, ELF_SECTION_SIZE);
    put_u16(&image, 60, ELF_SECTION_COUNT);
    put_u16(&image, 62, 4);   /* e_shstrndx */

    memcpy(image.bytes + ELF_HEADER_SIZE, program, program_len);
    memcpy(image.bytes + names, elf_names, sizeof(elf_names));

    put_section(&image, 1, 1, 1, 0x6, ELF_HEADER_SIZE, 0);
    put_section(&image, 2, 7, 1, 0x6, ELF_HEADER_SIZE, program_len);
    put_section(&image, 3, 18, 9, 0, ELF_HEADER_SIZE, 0);
    put_u32(&image, section_field(&image, 3, 44), 2); /* relocations apply to section 2 */
    put_section(&image, 4, 33, 3, 0, names, sizeof(elf_names));
    return image;
}

/* Load from an exact-size heap copy, so that ASan sees any read past the end. */
static int load_elf_copy(qnxbpf_vm_t *vm, const elf_image_t *image, size_t len,
                         qnxbpf_verify_report_t *report)
{
    uint8_t *copy = malloc(len == 0 ? 1 : len);
    if (copy == NULL) {
        abort();
    }
    memcpy(copy, image->bytes, len);
    int status = qnxbpf_vm_load_elf(vm, copy, len, report);
    free(copy);
    return status;
}

static void expect_elf_rejected(const elf_image_t *image, const char *message, int line)
{
    qnxbpf_verify_report_t report;
    qnxbpf_vm_t *vm = qnxbpf_vm_create(QNXBPF_MODE_INTERPRETER, NULL);

    int status = load_elf_copy(vm, image, image->len, &report);
    record_check(status == -EINVAL && report.passed == 0, "ELF is rejected", line);
    if (!record_check(strstr(report.error_msg, message) != NULL, message, line)) {
        printf("     got: %s\n", report.error_msg);
    }
    qnxbpf_vm_destroy(vm);
}

static void test_elf_loads_and_runs(void)
{
    const elf_image_t image = build_elf(payload_filter, sizeof(payload_filter));
    qnxbpf_verify_report_t report;
    qnxbpf_ctx_t ctx = make_ctx();
    qnxbpf_vm_t *vm = qnxbpf_vm_create(QNXBPF_MODE_INTERPRETER, NULL);

    if (!CHECK(load_elf_copy(vm, &image, image.len, &report) == 0)) {
        printf("     %s\n", report.error_msg);
    }
    CHECK_EQUAL(report.passed, 1);
    CHECK_EQUAL(report.insn_count, sizeof(payload_filter) / sizeof(payload_filter[0]));
    ctx.payload[0] = 0x42;
    CHECK_EQUAL(qnxbpf_vm_exec(vm, &ctx, NULL), QNXBPF_ACTION_DROP);
    ctx.payload[0] = 0;
    CHECK_EQUAL(qnxbpf_vm_exec(vm, &ctx, NULL), QNXBPF_ACTION_PASS);

    /* The section table is last, so every shorter file must fail. */
    for (size_t len = 0; len < image.len; len++) {
        CHECK(load_elf_copy(vm, &image, len, &report) == -EINVAL);
    }
    CHECK(qnxbpf_vm_load_elf(vm, NULL, 100, NULL) == -EINVAL);

    /* An unaligned buffer is legal. */
    static uint8_t unaligned[ELF_MAX_SIZE + 1];
    memcpy(unaligned + 1, image.bytes, image.len);
    CHECK(qnxbpf_vm_load_elf(vm, unaligned + 1, image.len, NULL) == 0);
    qnxbpf_vm_destroy(vm);
}

static void test_elf_rejects_malformed_files(void)
{
    const qnxbpf_insn_t bad_program[] = {CALL(99), EXIT};
    const elf_image_t valid = build_elf(payload_filter, sizeof(payload_filter));
    elf_image_t image;

    image = valid;
    image.bytes[0] = 0;
    expect_elf_rejected(&image, "bad magic", __LINE__);

    image = valid;
    image.bytes[4] = 1;
    expect_elf_rejected(&image, "ELFCLASS64", __LINE__);

    image = valid;
    image.bytes[5] = 2;
    expect_elf_rejected(&image, "little-endian", __LINE__);

    image = valid;
    put_u16(&image, 18, 183); /* EM_AARCH64 */
    expect_elf_rejected(&image, "EM_BPF", __LINE__);

    image = valid;
    put_u64(&image, 40, UINT64_MAX - 8);
    expect_elf_rejected(&image, "table is out of bounds", __LINE__);

    image = valid;
    put_u16(&image, 60, UINT16_MAX);
    expect_elf_rejected(&image, "table is out of bounds", __LINE__);

    image = valid;
    put_u16(&image, 60, 0);
    expect_elf_rejected(&image, "no section headers", __LINE__);

    image = valid;
    put_u16(&image, 58, 40);
    expect_elf_rejected(&image, "section header entry size", __LINE__);

    /* offset + size wraps to a small number */
    image = valid;
    put_u64(&image, section_field(&image, 2, 24), UINT64_MAX - 7);
    expect_elf_rejected(&image, "section 2 is out of bounds", __LINE__);

    image = valid;
    put_u64(&image, section_field(&image, 2, 32), UINT64_MAX - 7);
    expect_elf_rejected(&image, "section 2 is out of bounds", __LINE__);

    image = valid;
    put_u64(&image, section_field(&image, 2, 8), 0);
    expect_elf_rejected(&image, "no executable program", __LINE__);

    image = valid;
    put_u64(&image, section_field(&image, 1, 32), 8);
    expect_elf_rejected(&image, "both hold code", __LINE__);

    image = valid;
    put_u64(&image, section_field(&image, 3, 32), 16);
    expect_elf_rejected(&image, "needs relocations", __LINE__);

    /* A well-formed file still goes through the verifier. */
    image = build_elf(bad_program, sizeof(bad_program));
    expect_elf_rejected(&image, "allowlist", __LINE__);
}

static uint64_t next_random(uint64_t *state)
{
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    return *state;
}

/*
 * Run random programs that pass the verifier. A crash, a hang or a sanitizer
 * report is the failure. Guard bytes after ctx catch stray writes without ASan.
 */
static void test_random_programs(void)
{
    static const uint8_t special_opcodes[] = {
        QBPF_OPCODE_CALL, QBPF_OPCODE_EXIT, QBPF_OPCODE_TO_BE, QBPF_OPCODE_TO_LE};
    static qnxbpf_shm_state_t shm;
    static struct {
        uint8_t guard_before[64];
        qnxbpf_ctx_t ctx;
        uint8_t guard_after[64];
    } guarded, pristine;
    uint64_t random = 0x9e3779b97f4a7c15;
    int accepted = 0;

    qnxbpf_vm_t *vm = qnxbpf_vm_create(QNXBPF_MODE_INTERPRETER, &shm);
    memset(&pristine, 0xa5, sizeof(pristine));
    memcpy(&guarded, &pristine, sizeof(guarded));

    for (int i = 0; i < FUZZ_PROGRAMS; i++) {
        qnxbpf_insn_t program[FUZZ_PROGRAM_INSNS];
        for (int pc = 0; pc < FUZZ_PROGRAM_INSNS - 1; pc++) {
            uint64_t bits = next_random(&random);
            uint8_t opcode = (uint8_t)bits;
            if ((bits >> 8 & 7) == 0) {
                opcode = special_opcodes[bits >> 11 & 3];
            }
            int has_imm = (opcode & QBPF_SRC_REG) == 0 || (bits >> 12 & 7) == 0;
            program[pc] = (qnxbpf_insn_t){
                .opcode = opcode,
                .regs = (uint8_t)((has_imm ? 0 : (bits >> 16) % 11 << 4) | (bits >> 24) % 10),
                .off = (int16_t)((bits >> 32 & 1) != 0 ? 0 : (bits >> 33) % 8),
                .imm = has_imm ? (int32_t)(bits >> 40) % 70 : 0,
            };
            if (opcode == QBPF_OPCODE_CALL || opcode == QBPF_OPCODE_EXIT) {
                program[pc].regs = 0;
                program[pc].off = 0;
                program[pc].imm = opcode == QBPF_OPCODE_CALL ? (int32_t)((bits >> 40) % 7) : 0;
            }
        }
        program[FUZZ_PROGRAM_INSNS - 1] = (qnxbpf_insn_t)EXIT;

        /* Use a random suffix, because most long random programs are invalid. */
        size_t count = 2 + next_random(&random) % (FUZZ_PROGRAM_INSNS - 1);
        const qnxbpf_insn_t *start = program + FUZZ_PROGRAM_INSNS - count;
        if (qnxbpf_vm_load_raw(vm, (const uint8_t *)start, count * sizeof(*start), NULL) != 0) {
            continue;
        }
        accepted++;
        guarded.ctx = make_ctx();
        qnxbpf_vm_exec(vm, &guarded.ctx, NULL);
    }
    qnxbpf_vm_destroy(vm);

    CHECK(memcmp(guarded.guard_before, pristine.guard_before, 64) == 0);
    CHECK(memcmp(guarded.guard_after, pristine.guard_after, 64) == 0);
    CHECK(accepted > 1000);
    printf("random programs: %d of %d passed the verifier and ran\n", accepted, FUZZ_PROGRAMS);
}

static double read_wall_clock_ns(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (double)now.tv_sec * 1e9 + (double)now.tv_nsec;
}

static void benchmark_program(const char *name, const qnxbpf_insn_t *program, size_t len)
{
    static qnxbpf_shm_state_t shm;
    qnxbpf_ctx_t ctx = make_ctx();
    uint64_t passed = 0;

    qnxbpf_vm_t *vm = qnxbpf_vm_create(QNXBPF_MODE_INTERPRETER, &shm);
    CHECK(qnxbpf_vm_load_raw(vm, (const uint8_t *)program, len, NULL) == 0);

    double start_ns = read_wall_clock_ns();
    uint64_t start_cycles = qnxbpf_clock_cycles();
    for (int i = 0; i < BENCHMARK_INVOCATIONS; i++) {
        passed += qnxbpf_vm_exec(vm, &ctx, NULL) == QNXBPF_ACTION_PASS;
    }
    uint64_t total_cycles = qnxbpf_clock_cycles() - start_cycles;
    double total_ns = read_wall_clock_ns() - start_ns;
    qnxbpf_vm_destroy(vm);

    CHECK_EQUAL(passed, BENCHMARK_INVOCATIONS);
    printf("  %-28s %3zu insns  %9.2f cycles/op  %9.2f ns/op\n", name, len / sizeof(*program),
           (double)total_cycles / BENCHMARK_INVOCATIONS, total_ns / BENCHMARK_INVOCATIONS);
}

static void run_benchmarks(void)
{
    const qnxbpf_insn_t minimal[] = {MOV_IMM(0, 0), EXIT};
    const qnxbpf_insn_t map_increment[] = {
        MOV_IMM(1, 0), CALL(QNXBPF_HELPER_MAP_INC), MOV_IMM(0, 0), EXIT};

    static qnxbpf_insn_t long_program[1000];
    const qnxbpf_insn_t add = INSN(QBPF_CLASS_ALU64 | QBPF_ALU_ADD, 2, 0, 0, 1);
    for (size_t i = 0; i < 998; i++) {
        long_program[i] = add;
    }
    long_program[998] = minimal[0];
    long_program[999] = minimal[1];

    printf("benchmark: %d invocations, cycle counter at %" PRIu64 " Hz (not the CPU clock)\n",
           BENCHMARK_INVOCATIONS, qnxbpf_cycles_per_sec());
    benchmark_program("minimal", minimal, sizeof(minimal));
    benchmark_program("payload filter", payload_filter, sizeof(payload_filter));
    benchmark_program("map increment", map_increment, sizeof(map_increment));
    benchmark_program("1000 instructions", long_program, sizeof(long_program));
}

static void test_ctx_header_write_protection(void)
{
    const int16_t readonly_offsets[] = {
        (int16_t)offsetof(qnxbpf_ctx_t, magic),
        (int16_t)offsetof(qnxbpf_ctx_t, version),
        (int16_t)offsetof(qnxbpf_ctx_t, op),
        (int16_t)offsetof(qnxbpf_ctx_t, client_pid),
        (int16_t)offsetof(qnxbpf_ctx_t, client_tid),
        (int16_t)offsetof(qnxbpf_ctx_t, dcmd),
        (int16_t)offsetof(qnxbpf_ctx_t, timestamp_cycles),
    };
    for (size_t i = 0; i < sizeof(readonly_offsets) / sizeof(readonly_offsets[0]); i++) {
        const qnxbpf_insn_t mutate[] = {
            STORE_IMM(QBPF_SIZE_W, 1, readonly_offsets[i], 0x1337),
            MOV_IMM(0, QNXBPF_ACTION_PASS),
            EXIT,
        };
        qnxbpf_ctx_t ctx = make_ctx();
        qnxbpf_ctx_t pristine = ctx;
        CHECK_EQUAL(RUN(mutate, &ctx, NULL), QNXBPF_ACTION_DROP);
        CHECK(memcmp(&ctx, &pristine, offsetof(qnxbpf_ctx_t, payload_len)) == 0);
    }

    /* A straddling 8-byte write starting 4 bytes before payload_len must also fault. */
    const qnxbpf_insn_t straddle[] = {
        STORE_IMM(QBPF_SIZE_DW, 1, (int16_t)(offsetof(qnxbpf_ctx_t, payload_len) - 4), 1),
        MOV_IMM(0, QNXBPF_ACTION_PASS),
        EXIT,
    };
    qnxbpf_ctx_t ctx = make_ctx();
    CHECK_EQUAL(RUN(straddle, &ctx, NULL), QNXBPF_ACTION_DROP);
}

static void test_stack_isolation_and_unaligned_access(void)
{
    /* Unaligned 2-, 4-, and 8-byte stack accesses must succeed without UBSan faults. */
    const qnxbpf_insn_t unaligned_prog[] = {
        LD_IMM64(2, 0x0102030405060708ULL),
        STORE(QBPF_SIZE_DW, 10, 2, -9),
        STORE_IMM(QBPF_SIZE_W, 10, -15, 0x11223344),
        STORE_IMM(QBPF_SIZE_H, 10, -19, 0x5566),
        LOAD(QBPF_SIZE_DW, 0, 10, -9),
        EXIT,
    };
    qnxbpf_ctx_t ctx = make_ctx();
    CHECK_EQUAL(RUN(unaligned_prog, &ctx, NULL), 0x0102030405060708ULL);

    /* Stack memory must be zeroed between executions on the same VM (no secret leak). */
    const qnxbpf_insn_t write_secret[] = {
        LD_IMM64(2, 0xdeadbeefcafebabeULL),
        STORE(QBPF_SIZE_DW, 10, 2, -64),
        MOV_IMM(0, QNXBPF_ACTION_PASS),
        EXIT,
    };
    const qnxbpf_insn_t read_stack[] = {
        LOAD(QBPF_SIZE_DW, 0, 10, -64),
        EXIT,
    };
    qnxbpf_vm_t *vm = qnxbpf_vm_create(QNXBPF_MODE_INTERPRETER, NULL);
    CHECK(qnxbpf_vm_load_raw(vm, (const uint8_t *)write_secret, sizeof(write_secret), NULL) == 0);
    CHECK_EQUAL(qnxbpf_vm_exec(vm, &ctx, NULL), QNXBPF_ACTION_PASS);
    CHECK(qnxbpf_vm_load_raw(vm, (const uint8_t *)read_stack, sizeof(read_stack), NULL) == 0);
    CHECK_EQUAL(qnxbpf_vm_exec(vm, &ctx, NULL), 0);
    qnxbpf_vm_destroy(vm);
}

static void test_div_zero_and_signed_edge_cases(void)
{
    /* Register div/mod by zero must yield 0 cleanly (no SIGFPE). */
    const qnxbpf_insn_t reg_div0[] = {
        MOV_IMM(0, 42),
        MOV_IMM(2, 0),
        INSN(QBPF_CLASS_ALU64 | QBPF_ALU_DIV | QBPF_SRC_REG, 0, 2, 0, 0),
        EXIT,
    };
    const qnxbpf_insn_t reg_mod0[] = {
        MOV_IMM(0, 42),
        MOV_IMM(2, 0),
        INSN(QBPF_CLASS_ALU32 | QBPF_ALU_MOD | QBPF_SRC_REG, 0, 2, 0, 0),
        EXIT,
    };
    /* INT64_MIN / -1 in unsigned eBPF division must not trap. */
    const qnxbpf_insn_t int64_min_div[] = {
        LD_IMM64(0, 0x8000000000000000ULL),
        MOV_IMM(2, -1),
        INSN(QBPF_CLASS_ALU64 | QBPF_ALU_DIV | QBPF_SRC_REG, 0, 2, 0, 0),
        EXIT,
    };
    /* Signed vs unsigned comparison of -1 against 1. */
    const qnxbpf_insn_t signed_vs_unsigned_jmp[] = {
        MOV_IMM(2, -1),
        MOV_IMM(0, 1),
        JUMP_IMM(QBPF_JMP_JSGT, 2, 1, 2), /* -1 > 1 signed is false */
        JUMP_IMM(QBPF_JMP_JGT, 2, 1, 1),  /* UINT64_MAX > 1 unsigned is true -> skip */
        MOV_IMM(0, 0),
        EXIT,
    };
    qnxbpf_ctx_t ctx = make_ctx();
    /* Register div by 0 yields 0; mod by 0 leaves dst unchanged (RFC 9669 eBPF ISA). */
    CHECK_EQUAL(RUN(reg_div0, &ctx, NULL), 0);
    CHECK_EQUAL(RUN(reg_mod0, &ctx, NULL), 42);
    CHECK_EQUAL(RUN(int64_min_div, &ctx, NULL), 0);
    CHECK_EQUAL(RUN(signed_vs_unsigned_jmp, &ctx, NULL), 1);
}

typedef struct {
    int count;
    uint32_t action;
    int32_t err_code;
    char summary[64];
} test_cb_capture_t;

static void capture_event_cb(void *user, uint32_t client_pid, uint32_t action,
                             uint32_t prog_id, int32_t err_code, const char *summary)
{
    test_cb_capture_t *cap = user;
    (void)client_pid;
    (void)prog_id;
    cap->count++;
    cap->action = action;
    cap->err_code = err_code;
    snprintf(cap->summary, sizeof(cap->summary), "%s", summary ? summary : "");
}

static void test_event_callback_on_efault_without_shm(void)
{
    const qnxbpf_insn_t oob_load[] = {
        LOAD(QBPF_SIZE_B, 2, 1, (int16_t)sizeof(qnxbpf_ctx_t)),
        MOV_IMM(0, QNXBPF_ACTION_PASS),
        EXIT,
    };
    qnxbpf_ctx_t ctx = make_ctx();
    test_cb_capture_t cap = {0};

    qnxbpf_vm_t *vm = qnxbpf_vm_create(QNXBPF_MODE_INTERPRETER, NULL);
    qnxbpf_vm_set_event_callback(vm, capture_event_cb, &cap);
    CHECK(qnxbpf_vm_load_raw(vm, (const uint8_t *)oob_load, sizeof(oob_load), NULL) == 0);
    CHECK_EQUAL(qnxbpf_vm_exec(vm, &ctx, NULL), QNXBPF_ACTION_DROP);
    CHECK_EQUAL(cap.count, 1);
    CHECK_EQUAL(cap.action, QNXBPF_ACTION_DROP);
    CHECK_EQUAL(cap.err_code, EFAULT);
    CHECK(strstr(cap.summary, "vm fault") != NULL);
    qnxbpf_vm_destroy(vm);
}

int main(void)
{
    test_verifier_accepts_valid_program();
    test_verifier_rejects_bad_length();
    test_verifier_enforces_size_limit();
    test_verifier_rejects_bad_jumps();
    test_verifier_rejects_bad_helpers();
    test_verifier_rejects_bad_alu();
    test_verifier_rejects_malformed_insns();
    test_alu_operations();
    test_alu_special_cases();
    test_jump_operations();
    test_ld_imm64();
    test_stack_load_store();
    test_runtime_bounds();
    test_payload_filter();
    test_payload_modification();
    test_payload_len_is_clamped();
    test_fault_injection();
    test_map_helpers();
    test_log_event_helper();
    test_pid_and_clock_helpers();
    test_vm_life_cycle();
    test_elf_loads_and_runs();
    test_elf_rejects_malformed_files();
    test_ctx_header_write_protection();
    test_stack_isolation_and_unaligned_access();
    test_div_zero_and_signed_edge_cases();
    test_event_callback_on_efault_without_shm();
    test_random_programs();
    run_benchmarks();

    printf("%d checks, %d failed\n", checks_run, checks_failed);
    return checks_failed == 0 ? 0 : 1;
}
