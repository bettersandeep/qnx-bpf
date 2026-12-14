#!/usr/bin/env python3
"""qnxbpf: compile, verify, attach and draft eBPF programs for QNX OS 8.0.

Python 3.9+ standard library only. Runs on macOS and Linux.
"""

import argparse
import base64
import http.client
import json
import os
import re
import struct
import subprocess
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
BPF_PROGS_DIR = REPO_ROOT / "bpf_progs"
ABI_INCLUDE_DIR = REPO_ROOT / "include"

# Values from include/qnxbpf_abi.h. cli/test_cli.py checks that they match.
MAX_INSNS = 1024
MAX_PROG_BYTES = 8192
MAX_NAME = 64
MAX_PATH = 128
EXEC_MODES = {"interpreter": 0, "jit": 1}
HELPER_NAMES = {
    1: "clock_cycles",
    2: "map_inc",
    3: "map_update",
    4: "map_lookup",
    5: "log_event",
    6: "get_pid",
}

# The HTTP contract with the bridge. Request and response fields use the field
# names of the ABI structs. The program bytes travel as base64 in "code_b64".
DEFAULT_BRIDGE = "http://127.0.0.1:8765"
STATUS_ENDPOINT = "/api/state"
CONTROL_ENDPOINT = "/api/control"
BRIDGE_TIMEOUT_SECONDS = 10
AI_TIMEOUT_SECONDS = 120

CLANG_CANDIDATES = [
    "clang",
    "/opt/homebrew/opt/llvm/bin/clang",
    "/usr/local/opt/llvm/bin/clang",
]


# ELF64 constants
ELF_HEADER = struct.Struct("<16sHHIQQQIHHHHHH")
ELF_SECTION = struct.Struct("<IIQQQQIIQQ")
ELF_SYMBOL = struct.Struct("<IBBHQQ")
ELF_MACHINE_BPF = 247
SECTION_PROGBITS = 1
SECTION_SYMTAB = 2
SECTION_RELA = 4
SECTION_NOBITS = 8
SECTION_REL = 9
SECTION_FLAG_EXEC = 0x4
SYMBOL_TYPE_FUNC = 2


@dataclass
class ElfSection:
    name: str
    type: int
    flags: int
    link: int
    info: int
    data: bytes


@dataclass
class BpfProgram:
    name: str
    section: str
    code: bytes
    relocation_count: int


def read_string(table, offset):
    end = table.find(b"\0", offset)
    if offset >= len(table) or end < 0:
        raise ValueError("ELF string offset is out of range")
    return table[offset:end].decode("utf-8", "replace")


def read_elf_sections(data):
    if len(data) < ELF_HEADER.size or data[:4] != b"\x7fELF":
        raise ValueError("not an ELF file")
    header = ELF_HEADER.unpack_from(data)
    ident, machine = header[0], header[2]
    section_offset, section_entry_size = header[6], header[11]
    section_count, names_index = header[12], header[13]

    if ident[4] != 2:
        raise ValueError("not a 64-bit ELF file")
    if ident[5] != 1:
        raise ValueError("not a little-endian ELF file")
    if machine != ELF_MACHINE_BPF:
        raise ValueError(f"ELF machine is {machine}, expected {ELF_MACHINE_BPF} (EM_BPF)")
    if section_count == 0 or section_entry_size != ELF_SECTION.size:
        raise ValueError("ELF section header table is missing or malformed")
    if section_offset + section_count * section_entry_size > len(data):
        raise ValueError("ELF section header table is truncated")
    if names_index >= section_count:
        raise ValueError("ELF section name table index is out of range")

    raw_sections = []
    for index in range(section_count):
        fields = ELF_SECTION.unpack_from(data, section_offset + index * section_entry_size)
        name_offset, section_type, flags, _, offset, size, link, info, _, _ = fields
        contents = b""
        if section_type != SECTION_NOBITS:
            if offset + size > len(data):
                raise ValueError(f"ELF section {index} is truncated")
            contents = data[offset:offset + size]
        raw_sections.append((name_offset, section_type, flags, link, info, contents))

    name_table = raw_sections[names_index][5]
    sections = []
    for name_offset, section_type, flags, link, info, contents in raw_sections:
        name = read_string(name_table, name_offset) if name_table else ""
        sections.append(ElfSection(name, section_type, flags, link, info, contents))
    return sections


def find_function_names(sections, code_index):
    names = []
    for section in sections:
        if section.type != SECTION_SYMTAB:
            continue
        if section.link >= len(sections):
            raise ValueError("ELF symbol string table index is out of range")
        strings = sections[section.link].data
        for offset in range(0, len(section.data) - ELF_SYMBOL.size + 1, ELF_SYMBOL.size):
            name_offset, info, _, section_index, _, _ = ELF_SYMBOL.unpack_from(section.data, offset)
            if info & 0xF == SYMBOL_TYPE_FUNC and section_index == code_index:
                names.append(read_string(strings, name_offset))
    return names


def parse_bpf_elf(data):
    """Return the single eBPF program in an ELF64 EM_BPF object."""
    sections = read_elf_sections(data)

    code_indexes = []
    for index, section in enumerate(sections):
        is_code = section.type == SECTION_PROGBITS and section.flags & SECTION_FLAG_EXEC
        # Clang always emits .text, even when it is empty.
        if is_code and section.data:
            code_indexes.append(index)
    if not code_indexes:
        raise ValueError("ELF file has no eBPF code")
    if len(code_indexes) > 1:
        names = ", ".join(sections[index].name for index in code_indexes)
        raise ValueError(f"ELF file has more than one code section ({names}); use one program per file")

    code_index = code_indexes[0]
    function_names = find_function_names(sections, code_index)
    if len(function_names) > 1:
        names = ", ".join(function_names)
        raise ValueError(f"ELF file has more than one function ({names}); use one program per file")

    relocation_count = 0
    for section in sections:
        if section.info != code_index:
            continue
        if section.type == SECTION_REL:
            relocation_count += len(section.data) // 16
        elif section.type == SECTION_RELA:
            relocation_count += len(section.data) // 24

    code_section = sections[code_index]
    name = function_names[0] if function_names else code_section.name
    return BpfProgram(name, code_section.name, code_section.data, relocation_count)


# eBPF instruction encoding
INSTRUCTION = struct.Struct("<BBhi")
CLASS_LDX = 0x01
CLASS_ALU32 = 0x04
CLASS_JMP = 0x05
CLASS_JMP32 = 0x06
CLASS_ALU64 = 0x07
OP_LDDW = 0x18
OP_JA = 0x05
OP_CALL = 0x85
OP_EXIT = 0x95
FRAME_POINTER = 10


def build_supported_opcodes():
    """Return the eBPF v1 to v3 opcodes, without atomics."""
    opcodes = {OP_LDDW, OP_JA, OP_CALL, OP_EXIT}
    for size in (0x00, 0x08, 0x10, 0x18):
        opcodes.add(0x61 | size)  # load from memory to register
        opcodes.add(0x62 | size)  # store immediate to memory
        opcodes.add(0x63 | size)  # store register to memory
    for operation in (0x0, 0x1, 0x2, 0x3, 0x4, 0x5, 0x6, 0x7, 0x9, 0xA, 0xB, 0xC):
        for instruction_class in (CLASS_ALU32, CLASS_ALU64):
            opcodes.add(operation << 4 | instruction_class)
            opcodes.add(operation << 4 | 0x08 | instruction_class)
    opcodes.update((0x84, 0x87))  # negate
    opcodes.update((0xD4, 0xDC))  # byte swap
    for condition in (0x1, 0x2, 0x3, 0x4, 0x5, 0x6, 0x7, 0xA, 0xB, 0xC, 0xD):
        for instruction_class in (CLASS_JMP, CLASS_JMP32):
            opcodes.add(condition << 4 | instruction_class)
            opcodes.add(condition << 4 | 0x08 | instruction_class)
    return opcodes


SUPPORTED_OPCODES = build_supported_opcodes()

CHECK_SIZE = "program size"
CHECK_INSTRUCTIONS = "opcodes and registers"
CHECK_JUMPS = "forward jumps only, targets in range"
CHECK_HELPERS = "allowlisted helpers (1..6)"
CHECK_RELOCATIONS = "no unresolved relocations"
CHECK_EXIT = "last instruction is EXIT"
ALL_CHECKS = [
    CHECK_SIZE,
    CHECK_INSTRUCTIONS,
    CHECK_JUMPS,
    CHECK_HELPERS,
    CHECK_RELOCATIONS,
    CHECK_EXIT,
]


@dataclass
class VerifyReport:
    insn_count: int = 0
    jump_count: int = 0
    backward_jump_count: int = 0
    helper_calls: dict = field(default_factory=dict)
    errors: list = field(default_factory=list)

    @property
    def passed(self):
        return not self.errors

    def add_error(self, check, message):
        self.errors.append((check, message))


def check_instruction_fields(report, pc, instruction):
    opcode, registers, offset, immediate = instruction
    destination, source = registers & 0xF, registers >> 4
    instruction_class = opcode & 0x07
    is_alu = instruction_class in (CLASS_ALU32, CLASS_ALU64)

    if destination > FRAME_POINTER or source > FRAME_POINTER:
        report.add_error(CHECK_INSTRUCTIONS, f"insn {pc}: register number is above r10")
    writes_destination = is_alu or instruction_class == CLASS_LDX or opcode == OP_LDDW
    if writes_destination and destination == FRAME_POINTER:
        report.add_error(CHECK_INSTRUCTIONS, f"insn {pc}: write to read-only register r10")
    # eBPF v4 encodes signed division and sign extension in the ALU offset.
    if is_alu and offset != 0:
        report.add_error(CHECK_INSTRUCTIONS, f"insn {pc}: eBPF v4 ALU instruction is not supported")
    if opcode in (0x34, 0x37, 0x94, 0x97) and immediate == 0:
        report.add_error(CHECK_INSTRUCTIONS, f"insn {pc}: division by constant zero")
    if opcode in (0xD4, 0xDC) and immediate not in (16, 32, 64):
        report.add_error(CHECK_INSTRUCTIONS, f"insn {pc}: byte swap width {immediate} is not valid")


def check_wide_load(report, pc, instructions):
    """Check the two slots of a 64-bit immediate load."""
    source = instructions[pc][1] >> 4
    if source != 0:
        report.add_error(CHECK_INSTRUCTIONS, f"insn {pc}: map or address references are not supported")
    if pc + 1 >= len(instructions):
        report.add_error(CHECK_INSTRUCTIONS, f"insn {pc}: 64-bit load has no second slot")
        return
    opcode, registers, offset, _ = instructions[pc + 1]
    if opcode != 0 or registers != 0 or offset != 0:
        report.add_error(CHECK_INSTRUCTIONS, f"insn {pc}: 64-bit load has a malformed second slot")


def check_helper_call(report, pc, instruction):
    _, registers, _, helper_id = instruction
    if registers >> 4 != 0:
        report.add_error(CHECK_HELPERS, f"insn {pc}: calls to other eBPF functions are not supported")
    elif helper_id not in HELPER_NAMES:
        report.add_error(CHECK_HELPERS, f"insn {pc}: helper {helper_id} is not in the allowlist")
    else:
        report.helper_calls[helper_id] = report.helper_calls.get(helper_id, 0) + 1


def check_jump_targets(report, jumps, wide_load_second_slots):
    for pc, target in jumps:
        if target <= pc:
            report.backward_jump_count += 1
            report.add_error(CHECK_JUMPS, f"insn {pc}: backward jump to insn {target}")
        elif target >= report.insn_count:
            report.add_error(CHECK_JUMPS, f"insn {pc}: jump to insn {target} leaves the program")
        elif target in wide_load_second_slots:
            report.add_error(CHECK_JUMPS, f"insn {pc}: jump into the middle of a 64-bit load")


def verify_bytecode(code, relocation_count=0):
    """Check raw eBPF bytecode against the loader rules."""
    report = VerifyReport()
    report.insn_count = len(code) // INSTRUCTION.size

    if not code or len(code) % INSTRUCTION.size != 0:
        report.add_error(CHECK_SIZE, f"code length {len(code)} is not a positive multiple of 8")
        return report
    if report.insn_count > MAX_INSNS:
        report.add_error(CHECK_SIZE, f"{report.insn_count} instructions, limit is {MAX_INSNS}")
        return report
    if relocation_count:
        report.add_error(
            CHECK_RELOCATIONS,
            f"{relocation_count} relocation(s); remove globals, string literals and function calls",
        )

    instructions = list(INSTRUCTION.iter_unpack(code))
    jumps = []
    wide_load_second_slots = set()
    last_opcode = None
    pc = 0
    while pc < len(instructions):
        instruction = instructions[pc]
        opcode, _, offset, _ = instruction
        last_opcode = opcode
        if opcode not in SUPPORTED_OPCODES:
            report.add_error(CHECK_INSTRUCTIONS, f"insn {pc}: opcode 0x{opcode:02x} is not supported")
            pc += 1
            continue

        check_instruction_fields(report, pc, instruction)
        if opcode == OP_LDDW:
            check_wide_load(report, pc, instructions)
            wide_load_second_slots.add(pc + 1)
            pc += 2
            continue
        if opcode == OP_CALL:
            check_helper_call(report, pc, instruction)
        elif opcode != OP_EXIT and opcode & 0x07 in (CLASS_JMP, CLASS_JMP32):
            report.jump_count += 1
            jumps.append((pc, pc + 1 + offset))
        pc += 1

    check_jump_targets(report, jumps, wide_load_second_slots)
    if last_opcode != OP_EXIT:
        report.add_error(CHECK_EXIT, "the last instruction is not EXIT")
    return report


def verify_object(data):
    """Parse and verify a .bpf.o file. Return the program and its report."""
    program = parse_bpf_elf(data)
    report = verify_bytecode(program.code, program.relocation_count)
    if len(data) > MAX_PROG_BYTES:
        report.add_error(CHECK_SIZE, f"object file is {len(data)} bytes, limit is {MAX_PROG_BYTES}")
    return program, report


def format_verify_report(path, program, report):
    lines = [
        f"File:          {path}",
        f"Program:       {program.name} (section {program.section})",
        f"Instructions:  {report.insn_count} of {MAX_INSNS} maximum",
        f"Jumps:         {report.jump_count} ({report.backward_jump_count} backward)",
    ]
    helpers = []
    for helper_id, count in sorted(report.helper_calls.items()):
        helpers.append(f"{helper_id}:{HELPER_NAMES[helper_id]} x{count}")
    lines.append(f"Helpers:       {', '.join(helpers) or 'none'}")
    lines.append("")

    failed_checks = {check for check, _ in report.errors}
    for check in ALL_CHECKS:
        result = "FAIL" if check in failed_checks else "PASS"
        lines.append(f"  [{result}] {check}")

    if report.errors:
        lines.append("")
        for _, message in report.errors[:10]:
            lines.append(f"  error: {message}")
        if len(report.errors) > 10:
            lines.append(f"  ... and {len(report.errors) - 10} more errors")
    lines.append("")
    lines.append(f"Verdict: {'PASSED' if report.passed else 'REJECTED'}")
    return "\n".join(lines)


def find_bpf_clang():
    """Return a clang that has the BPF backend. Apple clang does not have it."""
    candidates = [os.environ["CLANG"]] if os.environ.get("CLANG") else CLANG_CANDIDATES
    for candidate in candidates:
        try:
            result = subprocess.run([candidate, "--print-targets"], capture_output=True, text=True)
        except OSError:
            continue
        if re.search(r"^\s*bpf\s", result.stdout, re.MULTILINE):
            return candidate
    raise ValueError(
        "no clang with the BPF backend found. "
        "Install LLVM (macOS: brew install llvm, Debian: apt install clang) or set CLANG."
    )


def compile_bpf(source, output):
    """Compile one eBPF C file. Return the clang exit status."""
    command = [
        find_bpf_clang(), "-O2", "-target", "bpf",
        "-I", str(ABI_INCLUDE_DIR), "-I", str(BPF_PROGS_DIR),
        "-c", str(source), "-o", str(output),
    ]
    return subprocess.run(command).returncode


def request_json(url, body=None, headers=None, timeout=BRIDGE_TIMEOUT_SECONDS):
    """GET the URL, or POST the body as JSON. Return the decoded JSON object."""
    if not url.startswith(("http://", "https://")):
        raise ValueError(f"URL must start with http:// or https://: {url}")
    request_headers = {"Accept": "application/json", **(headers or {})}
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        request_headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=request_headers)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            text = response.read().decode("utf-8")
    except urllib.error.HTTPError as error:
        details = printable(error.read().decode("utf-8", "replace"))[:500]
        raise ValueError(f"{url} returned HTTP {error.code}: {details}")
    result = json.loads(text)
    if not isinstance(result, dict):
        raise ValueError(f"{url} did not return a JSON object")
    return result


def call_bridge(bridge, endpoint, body=None):
    result = request_json(bridge.rstrip("/") + endpoint, body)
    if result.get("ok") is False or result.get("error"):
        raise ValueError(f"bridge refused the request: {printable(result.get('error', 'no reason given'))}")
    return result


def printable(value):
    """Remove control characters, so remote text cannot drive the terminal."""
    return "".join(character if character.isprintable() else " " for character in str(value))


def show(record, key):
    """Show a status field. A missing field is n/a, never a false zero."""
    value = record.get(key)
    return "n/a" if value is None else printable(value)


def show_microseconds(record, key):
    value = record.get(key)
    return "n/a" if value is None else f"{float(value) / 1000:.1f} us"


def show_enabled(record, key):
    value = record.get(key)
    if value is None:
        return "n/a"
    return "on" if value else "off"


def format_table(headers, rows):
    widths = []
    for column, header in enumerate(headers):
        cells = [header] + [row[column] for row in rows]
        widths.append(max(len(cell) for cell in cells))
    lines = []
    for row in [headers, ["-" * width for width in widths]] + rows:
        padded = [cell.ljust(width) for cell, width in zip(row, widths)]
        lines.append("  " + "  ".join(padded).rstrip())
    return lines


def describe_map_slot(index):
    names = {0: "frames passed", 1: "frames dropped", 2: "fault counter", 3: "stress hash"}
    if 16 <= index <= 31:
        return f"latency bucket 2^{index - 16}"
    return names.get(index, "")


def format_status(status):
    lines = ["Programs"]
    program_rows = []
    for program in status.get("progs") or []:
        if not program.get("active", 1):
            continue
        mode = program.get("exec_mode")
        for mode_name, mode_number in EXEC_MODES.items():
            if mode == mode_number:
                mode = mode_name
        program_rows.append([
            show(program, "prog_id"), show(program, "name"), show(program, "target_path"),
            "n/a" if mode is None else printable(mode), show(program, "insn_count"),
            show(program, "invocations"), show(program, "passes"), show(program, "drops"),
            show(program, "injected_errors"), show(program, "max_cycles"),
        ])
    if program_rows:
        headers = ["ID", "NAME", "TARGET", "MODE", "INSNS", "CALLS", "PASS", "DROP", "INJECT", "MAX CYCLES"]
        lines.extend(format_table(headers, program_rows))
    else:
        lines.append("  no active programs" if "progs" in status else "  n/a")

    lines.extend(["", "Maps (/dev/shmem/qnxbpf_maps)"])
    map_rows = []
    for index, value in enumerate(status.get("map_values") or []):
        if value:
            map_rows.append([str(index), printable(value), describe_map_slot(index)])
    if map_rows:
        lines.extend(format_table(["SLOT", "VALUE", "USE"], map_rows))
    else:
        lines.append("  all slots are 0" if "map_values" in status else "  n/a")

    rt = status.get("rt") or {}
    lines.extend([
        "",
        "Real-time control loop",
        f"  Jitter P50:       {show_microseconds(rt, 'p50_jitter_ns')}",
        f"  Jitter P99:       {show_microseconds(rt, 'p99_jitter_ns')}",
        f"  Jitter max:       {show_microseconds(rt, 'max_jitter_ns')}",
        f"  Deadline misses:  {show(rt, 'deadline_misses')} of {show(rt, 'ticks_total')} ticks",
        f"  SCHED_SPORADIC:   {show_enabled(rt, 'sporadic_enabled')}",
        "",
        "Security policy",
        f"  EPERM denials:    {show(status, 'secpol_eperm_count')}",
    ])
    return "\n".join(lines)


# Draft templates
DRAFT_HEADER = """\
/*
 * DRAFT - a person must review this file before it is attached.
 *
 * Rule:   {rule}
 * Target: {target}
 * Logic:  {logic}
 */
#include "qnxbpf_helpers.h"
"""

FILTER_TEMPLATE = """
uint64_t drafted_filter(struct qnxbpf_ctx *ctx)
{{
    struct qnxbpf_sensor_frame frame;
{operation_guard}
    if (ctx->payload_len != sizeof(frame)) {{
        /* A read or devctl without a frame is normal traffic. */
        if (ctx->op != QNXBPF_OP_WRITE) {{
            return QNXBPF_ACTION_PASS;
        }}
        /* A write of another size could hide a second, unchecked frame. */
        qnxbpf_map_inc(QNXBPF_MAP_DROPPED, 1);
        qnxbpf_log_event(QNXBPF_ACTION_DROP, 0, ctx->payload_len);
        return QNXBPF_ACTION_DROP;
    }}

    __builtin_memcpy(&frame, ctx->payload, sizeof(frame));

    if ({drop_condition}) {{
        qnxbpf_map_inc(QNXBPF_MAP_DROPPED, 1);
        qnxbpf_log_event(QNXBPF_ACTION_DROP, frame.msg_id, (uint64_t)frame.value);
        return QNXBPF_ACTION_DROP;
    }}

    qnxbpf_map_inc(QNXBPF_MAP_PASSED, 1);
    return QNXBPF_ACTION_PASS;
}}
"""

FAULT_TEMPLATE = """
uint64_t drafted_fault(struct qnxbpf_ctx *ctx)
{{
    uint64_t count;
{operation_guard}
    qnxbpf_map_inc(QNXBPF_MAP_FAULT_COUNT, 1);
    count = qnxbpf_map_lookup(QNXBPF_MAP_FAULT_COUNT);
    if ({skip_condition}) {{
        return QNXBPF_ACTION_PASS;
    }}

    ctx->inject_errno = {error_number}; /* {error_name} */
    qnxbpf_log_event(QNXBPF_ACTION_INJECT_ERR, {error_number}, count);
    return QNXBPF_ACTION_INJECT_ERR;
}}
"""

DRAFT_EXAMPLES = """\
Examples of rules that the offline engine understands:
  drop frames where value > 1500 or value < -1500 or msg_id > 0x700
  block writes when value is outside -200 to 200
  allow only msg ids 0x100, 0x101 and 0x200
  block ids 0x300 and 0x301
  inject EIO on every 5th write or devctl
  fail 10% of reads with EBUSY"""

# These numbers are the same on QNX, Linux and macOS, except EAGAIN on macOS.
ERROR_NUMBERS = {
    "EPERM": 1, "EIO": 5, "ENXIO": 6, "EAGAIN": 11, "ENOMEM": 12,
    "EACCES": 13, "EBUSY": 16, "ENODEV": 19, "EINVAL": 22,
}
# "second" is absent because "every second" can also mean time.
ORDINAL_WORDS = {
    "other": 2, "third": 3, "fourth": 4, "fifth": 5,
    "sixth": 6, "seventh": 7, "eighth": 8, "ninth": 9, "tenth": 10,
}
COMPARATOR_PHRASES = {
    ">=": ">=", "<=": "<=", "==": "==", "!=": "!=", ">": ">", "<": "<", "=": "==",
    "greater than or equal to": ">=", "at least": ">=", "no less than": ">=",
    "less than or equal to": "<=", "at most": "<=", "no more than": "<=",
    "greater than": ">", "more than": ">", "larger than": ">", "above": ">",
    "over": ">", "exceeds": ">", "exceeding": ">",
    "less than": "<", "lower than": "<", "smaller than": "<", "below": "<", "under": "<",
    "equal to": "==", "equals": "==", "is": "==",
}
CONNECTOR_WORDS = {"or": "||", "||": "||", "and": "&&", "&&": "&&"}
FILLER_WORDS = {
    "if", "when", "where", "with", "the", "a", "an", "any", "its", "whose", "frame", "frames",
}
# Words that change the meaning of a rule in a way that the templates cannot express.
UNSUPPORTED_WORDS = re.compile(
    r"\b(?:unless|except|excluding|not|no|never|don't|without|absolute|per|before|after|during"
    r"|between|outside|within|modify|clamp|delay|only|pid|tid|every|half|percent|random|randomly"
    r"|first|last|until|while|ms|milliseconds?|seconds?|minutes?|hz)\b"
)

NUMBER = r"-?(?:0x[0-9a-f]+|[0-9]+)(?![\w%]|\.[0-9])"
ID_FIELD = r"(?:msg[_ ]?ids?|message[_ ]ids?|ids?)"
VALUE_FIELD = r"(?:(?:sensor |actuator )?(?:values?|readings?))"
ID_LIST = re.compile(
    rf"\b{ID_FIELD}\b\s*(?:==|=|:|\bis\b|\bare\b|\bin\b)?\s*[\[({{]?\s*"
    rf"(?P<numbers>{NUMBER}(?:(?:\s*,\s*(?:(?:and|or)\s+)?|\s+(?:and|or)\s+|\s+){NUMBER})*)\s*[\])}}]?"
)
COMPARATOR_PATTERN = "|".join(
    re.escape(phrase) for phrase in sorted(COMPARATOR_PHRASES, key=len, reverse=True)
)
CONDITION = re.compile(
    rf"(?:\b(?:(?P<id>{ID_FIELD})|(?P<value>{VALUE_FIELD}))\b\s*)?"
    rf"(?:(?:is|are)\s+)?"
    rf"(?:"
    rf"(?P<range>outside|between|within)\s+(?:of\s+)?(?:the\s+)?(?:range\s+)?(?:of\s+)?\[?"
    rf"(?:(?:\+/-|±)\s*(?P<limit>{NUMBER})"
    rf"|(?P<low>-?(?:0x[0-9a-f]+|[0-9]+))\s*(?:to|and|\.\.|,)\s*(?P<high>{NUMBER}))\]?"
    rf"|(?P<comparator>{COMPARATOR_PATTERN})\s*(?P<number>{NUMBER})"
    rf")"
)
OPERATIONS = {"read": "QNXBPF_OP_READ", "write": "QNXBPF_OP_WRITE", "devctl": "QNXBPF_OP_DEVCTL"}
FIELD_LIMITS = {"msg_id": (0, 0xFFFFFFFF), "value": (-0x80000000, 0x7FFFFFFF)}
MAX_LISTED_IDS = 64


@dataclass
class Condition:
    field_name: str
    expression: str
    minimum: int
    maximum: int


def parse_number(text):
    negative = text.startswith("-")
    digits = text.lstrip("-")
    number = int(digits, 16) if digits.startswith("0x") else int(digits)
    return -number if negative else number


def format_number(field_name, number):
    low, high = FIELD_LIMITS[field_name]
    if not low <= number <= high:
        raise ValueError(f"{number} is out of range for {field_name} ({low} to {high})")
    return f"0x{number:X}U" if field_name == "msg_id" else str(number)


def build_range_condition(field_name, range_word, low, high):
    if low > high:
        raise ValueError(f"the range {low} to {high} is reversed")
    low_text, high_text = format_number(field_name, low), format_number(field_name, high)
    name = f"frame.{field_name}"
    if range_word == "outside":
        field_low, field_high = FIELD_LIMITS[field_name]
        return Condition(field_name, f"({name} < {low_text} || {name} > {high_text})", field_low, field_high)
    return Condition(field_name, f"({name} >= {low_text} && {name} <= {high_text})", low, high)


def build_comparison(field_name, comparator, number):
    expression = f"frame.{field_name} {comparator} {format_number(field_name, number)}"
    minimum, maximum = FIELD_LIMITS[field_name]
    if comparator in (">", ">="):
        minimum = number + 1 if comparator == ">" else number
    elif comparator in ("<", "<="):
        maximum = number - 1 if comparator == "<" else number
    elif comparator == "==":
        minimum = maximum = number
    return Condition(field_name, expression, minimum, maximum)


def build_condition(match, field_name):
    if not match["range"]:
        return build_comparison(field_name, COMPARATOR_PHRASES[match["comparator"]], parse_number(match["number"]))
    if match["limit"]:
        limit = parse_number(match["limit"])
        return build_range_condition(field_name, match["range"], -limit, limit)
    return build_range_condition(field_name, match["range"], parse_number(match["low"]), parse_number(match["high"]))


def read_connector(text):
    """Return the operator between two conditions, or stop on unknown words."""
    connectors = set()
    for word in re.findall(r"[^\s,;]+", text):
        if word in CONNECTOR_WORDS:
            connectors.add(CONNECTOR_WORDS[word])
        elif word not in FILLER_WORDS:
            raise ValueError(f"cannot understand '{word}' between two conditions")
    if len(connectors) != 1:
        raise ValueError("join each pair of conditions with exactly one 'and' or 'or'")
    return connectors.pop()


def reject_condition_that_never_matches(conditions, connector):
    bounds = {}
    for condition in conditions:
        low, high = FIELD_LIMITS[condition.field_name]
        if connector == "&&" and condition.field_name in bounds:
            low, high = bounds[condition.field_name]
        low, high = max(low, condition.minimum), min(high, condition.maximum)
        if low > high:
            raise ValueError(f"the condition on {condition.field_name} can never match; did you mean 'or'?")
        bounds[condition.field_name] = (low, high)


def parse_conditions(text):
    """Return the C expression for the conditions, and the text that is left."""
    conditions = []
    connectors = set()
    field_name = None
    previous_end = None
    for match in CONDITION.finditer(text):
        if match["id"]:
            field_name = "msg_id"
        elif match["value"]:
            field_name = "value"
        if field_name is None:
            raise ValueError(f"'{match.group().strip()}' does not name a field; use msg_id or value")
        if previous_end is not None:
            connectors.add(read_connector(text[previous_end:match.start()]))
        conditions.append(build_condition(match, field_name))
        previous_end = match.end()

    if not conditions:
        raise ValueError("no condition found; name msg_id or value and a limit")
    if len(connectors) > 1:
        raise ValueError("the rule mixes 'and' with 'or'; write one rule for each case")
    connector = connectors.pop() if connectors else "||"
    reject_condition_that_never_matches(conditions, connector)
    expression = f" {connector} ".join(condition.expression for condition in conditions)
    return expression, CONDITION.sub(" ", text)


def parse_id_list(text):
    """Return the C expression for an ID list, or None if there is no list."""
    match = ID_LIST.search(text)
    if not match:
        return None
    remainder = text[:match.start()] + " " + text[match.end():]
    if re.search(r"[0-9]", remainder) or CONDITION.search(remainder):
        return None
    numbers = sorted({parse_number(number) for number in re.findall(NUMBER, match["numbers"])})
    if len(numbers) > MAX_LISTED_IDS:
        raise ValueError(f"the rule lists {len(numbers)} IDs, limit is {MAX_LISTED_IDS}")
    tests = [f"frame.msg_id == {format_number('msg_id', number)}" for number in numbers]
    return " ||\n        ".join(tests), remainder


def reject_leftover_meaning(text):
    """Stop if a part of the rule did not reach the generated program."""
    leftover = re.search(r"\S*[0-9]\S*", text) or UNSUPPORTED_WORDS.search(text)
    if leftover:
        raise ValueError(f"cannot understand '{leftover.group()}' in this rule")


def find_operations(text):
    operations = []
    for word in OPERATIONS:
        if re.search(rf"\b{word}s?\b", text):
            operations.append(word)
    return operations


def build_operation_guard(operations):
    if not operations:
        return ""
    tests = " && ".join(f"ctx->op != {OPERATIONS[operation]}" for operation in operations)
    return f"\n    if ({tests}) {{\n        return QNXBPF_ACTION_PASS;\n    }}\n"


def draft_fault(rule, text):
    """Return the program body and a one-line summary for a fault rule."""
    if re.search(r"\b(?:drop|block|reject|deny|discard|allow|pass)\b", text):
        raise ValueError("the rule mixes fault injection with a filter; write two rules")

    every = re.search(rf"\bevery\s+(?:([0-9]+)(?:st|nd|rd|th)?|({'|'.join(ORDINAL_WORDS)}))\b", text)
    one_in = re.search(r"\b(?:1|one)\s+(?:in|out of)\s+(?:every\s+)?([0-9]+)\b", text)
    percent = re.search(r"(?<![\w.])([0-9]+)\s*(?:%|percent\b)", text)
    matches = [match for match in (one_in, every, percent) if match]
    if not matches:
        raise ValueError("no fault rate found; say 'every 5th write' or '10% of writes'")
    rate = matches[0]

    if rate is percent:
        share = int(percent[1])
        if not 1 <= share <= 100:
            raise ValueError("the fault percentage must be 1 to 100")
        # This spreads the faults evenly: exactly "share" faults in 100 requests.
        skip_condition = f"(count * {share}) % 100 >= {share}"
        frequency = f"{share}% of requests"
    else:
        interval = int(rate[1]) if rate[1] else ORDINAL_WORDS[rate[2]]
        if not 1 <= interval <= 0x7FFFFFFF:
            raise ValueError("the fault interval is out of range")
        skip_condition = f"count % {interval} != 0"
        frequency = f"one in {interval} requests"

    text = text[:rate.start()] + " " + text[rate.end():]
    reject_leftover_meaning(text)

    named_errors = set(re.findall(r"\bE[A-Z]{2,}\b", rule)) - {"EVERY", "ERROR", "ERRORS", "EACH"}
    for name in ERROR_NUMBERS:
        if re.search(rf"\b{name.lower()}\b", text):
            named_errors.add(name)
    if len(named_errors) > 1:
        raise ValueError("the rule names more than one error")
    error_name = named_errors.pop() if named_errors else "EIO"
    if error_name not in ERROR_NUMBERS:
        raise ValueError(f"error {error_name} is not supported; use one of {', '.join(ERROR_NUMBERS)}")

    operations = find_operations(text) or ["write", "devctl"]
    body = FAULT_TEMPLATE.format(
        operation_guard=build_operation_guard(operations),
        skip_condition=skip_condition,
        error_number=ERROR_NUMBERS[error_name],
        error_name=error_name,
    )
    return body, f"inject {error_name} into {frequency} ({', '.join(operations)})"


def draft_filter(text):
    """Return the program body and a one-line summary for a filter rule."""
    drop_rest = re.compile(
        r"\b(?:drop|block|reject|deny|discard)\s+"
        r"(?:everything else|anything else|all (?:the )?others?|others|the rest)\b"
    )
    allow_only = re.compile(
        r"\b(?:only\s+(?:allow|pass|permit|accept)|(?:allow|pass|permit|accept)\s+only|allowlist|whitelist)\b"
    )
    allow = re.compile(r"\b(?:allow|pass|permit|accept)\b")
    deny = re.compile(r"\b(?:drop|block|reject|deny|discard|filter out|denylist|blacklist)\b")

    text, drop_rest_count = drop_rest.subn(" ", text)
    text, allow_only_count = allow_only.subn(" ", text)
    text, allow_count = allow.subn(" ", text)
    text, deny_count = deny.subn(" ", text)
    keeps_matches = bool(allow_only_count or (allow_count and drop_rest_count))
    if (allow_count or keeps_matches) and deny_count:
        raise ValueError("the rule has both allow and drop; write one rule for each")
    if not keeps_matches and not deny_count:
        raise ValueError("no action found; start the rule with 'drop', 'allow only' or 'inject'")

    expression, remainder = parse_id_list(text) or parse_conditions(text)
    reject_leftover_meaning(remainder)
    operations = find_operations(remainder)
    body = FILTER_TEMPLATE.format(
        operation_guard=build_operation_guard(operations),
        drop_condition=f"!({expression})" if keeps_matches else expression,
    )
    action = "pass only" if keeps_matches else "drop"
    scope = ", ".join(operations) if operations else "every operation"
    return body, f"{action} frames where {' '.join(expression.split())} ({scope})"


def make_comment_safe(text):
    """Keep user text on one ASCII line that cannot close a C comment."""
    one_line = " ".join(text.split())
    ascii_text = one_line.encode("ascii", "backslashreplace").decode("ascii")
    return printable(ascii_text).replace("*/", "* /").replace("/*", "/ *")


def draft_program(rule):
    """Turn one English rule into eBPF C source with the offline templates."""
    text = " ".join(rule.lower().split()).rstrip(".!")
    if not text:
        raise ValueError("the rule is empty")
    targets = set()
    for path in re.findall(r"/dev/[\w./-]+", text):
        targets.add(path.rstrip("."))
    if len(targets) > 1:
        raise ValueError("the rule names more than one device; write one rule for each")
    text = re.sub(r"(?:\b(?:on|to|from|for|at)\s+)?/dev/[\w./-]+", " ", text)

    if re.search(r"\b(?:inject|fails?|faults?|errors?)\b", text):
        body, logic = draft_fault(rule, text)
    else:
        body, logic = draft_filter(text)
    header = DRAFT_HEADER.format(
        rule=make_comment_safe(rule),
        target=make_comment_safe(targets.pop() if targets else "/dev/sensor0"),
        logic=make_comment_safe(logic),
    )
    return header + body


def request_ai_draft(rule):
    """Ask the configured AI provider for a draft. The rule leaves this computer."""
    prompt = (
        "Write one eBPF C program for this rule. Reply with only one C code block.\n"
        "Use one function that takes struct qnxbpf_ctx * and returns a QNXBPF_ACTION_* value.\n"
        "Do not use loops, global variables, string literals or other functions.\n"
        "Include only \"qnxbpf_helpers.h\", which is:\n\n"
        + (BPF_PROGS_DIR / "qnxbpf_helpers.h").read_text(encoding="utf-8")
        + f"\n\nRule: {rule}\n"
    )
    anthropic_key = os.environ.get("ANTHROPIC_API_KEY")
    openai_key = os.environ.get("OPENAI_API_KEY")
    messages = [{"role": "user", "content": prompt}]

    if anthropic_key:
        print("Sending the rule to the Anthropic API.", file=sys.stderr)
        response = request_json(
            "https://api.anthropic.com/v1/messages",
            {
                "model": os.environ.get("ANTHROPIC_MODEL") or "claude-sonnet-4-6",
                "max_tokens": 16000,
                "messages": messages,
            },
            {"x-api-key": anthropic_key, "anthropic-version": "2023-06-01"},
            AI_TIMEOUT_SECONDS,
        )
        blocks = response.get("content") or []
        reply = "".join(block.get("text", "") for block in blocks if block.get("type") == "text")
    elif openai_key:
        print("Sending the rule to the OpenAI API.", file=sys.stderr)
        response = request_json(
            "https://api.openai.com/v1/chat/completions",
            {"model": os.environ.get("OPENAI_MODEL") or "gpt-5", "messages": messages},
            {"Authorization": f"Bearer {openai_key}"},
            AI_TIMEOUT_SECONDS,
        )
        choices = response.get("choices") or [{}]
        reply = choices[0].get("message", {}).get("content") or ""
    else:
        raise ValueError("--ai needs ANTHROPIC_API_KEY or OPENAI_API_KEY")

    code_block = re.search(r"```[a-zA-Z]*\n(.*?)```", reply, re.DOTALL)
    if not code_block:
        raise ValueError("the AI reply has no complete code block")
    header = DRAFT_HEADER.format(
        rule=make_comment_safe(rule), target="see rule", logic="written by an AI model, not by the template engine"
    )
    source = code_block[1].replace('#include "qnxbpf_helpers.h"\n', "", 1)
    return header + "\n" + source.strip() + "\n"


def run_compile(args):
    source = Path(args.source)
    if source.suffix != ".c" or not source.is_file():
        raise ValueError(f"{source} is not an existing .c file")
    output = Path(args.output) if args.output else source.with_suffix(".o")
    if output.resolve() == source.resolve():
        raise ValueError("the output file is the source file")
    if compile_bpf(source, output) != 0:
        raise ValueError(f"clang could not compile {source}")
    print(f"Compiled {source} to {output}")
    return 0


def format_instruction(pc, opcode, dst, src, offset, imm, next_imm=None):
    if opcode == OP_EXIT:
        return f"{pc:04d}: ({opcode:02x}) exit"
    if opcode == OP_CALL:
        helper_name = HELPER_NAMES.get(imm, f"unknown_{imm}")
        return f"{pc:04d}: ({opcode:02x}) call {helper_name} (#{imm})"
    if opcode == OP_JA:
        return f"{pc:04d}: ({opcode:02x}) goto pc+{offset} (->{pc + 1 + offset})"
    if opcode == OP_LDDW and next_imm is not None:
        val64 = (next_imm << 32) | (imm & 0xFFFFFFFF)
        return f"{pc:04d}: ({opcode:02x}) r{dst} = 0x{val64:x}ll"
    return f"{pc:04d}: ({opcode:02x}) dst=r{dst} src=r{src} off={offset:+d} imm={imm}"


def format_disassembly(source_name, program):
    if len(program.code) % INSTRUCTION.size != 0:
        raise ValueError("program bytecode length is not a multiple of 8")
    count = len(program.code) // INSTRUCTION.size
    lines = [f"Program: {program.name} ({source_name}, section {program.section}, {count} insns)"]
    pc = 0
    while pc < count:
        opcode, regs, offset, imm = INSTRUCTION.unpack_from(program.code, pc * INSTRUCTION.size)
        dst = regs & 0x0F
        src = (regs >> 4) & 0x0F
        if opcode == OP_LDDW and pc + 1 < count:
            _, _, _, next_imm = INSTRUCTION.unpack_from(program.code, (pc + 1) * INSTRUCTION.size)
            lines.append(format_instruction(pc, opcode, dst, src, offset, imm, next_imm))
            pc += 2
            continue
        lines.append(format_instruction(pc, opcode, dst, src, offset, imm))
        pc += 1
    return "\n".join(lines)


def run_dump(args):
    program = parse_bpf_elf(Path(args.program).read_bytes())
    print(format_disassembly(args.program, program))
    return 0


def run_feature(args):
    lines = [
        "qnx-bpf runtime features (bpftool-style capability matrix):",
        f"  max_insns:      {MAX_INSNS}",
        f"  max_prog_bytes: {MAX_PROG_BYTES}",
        "  exec_modes:     interpreter (W^X default; JIT codegen reserved)",
        "  helpers:        " + ", ".join(f"{k}:{v}" for k, v in sorted(HELPER_NAMES.items())),
        "  isolation:      QNX secpol mandatory mediation + SCHED_SPORADIC + RUNMASK",
    ]
    if args.bridge:
        try:
            state = call_bridge(args.bridge, STATUS_ENDPOINT)
            target = state.get("target") or {}
            rt = state.get("rt") or {}
            lines.append(f"  target_os:      {target.get('os', 'unknown')} {target.get('release', '')}".rstrip())
            lines.append(f"  target_arch:    {target.get('arch') or target.get('machine', 'unknown')}")
            lines.append(f"  cycles_per_sec: {state.get('cycles_per_sec', 0)}")
            lines.append(f"  sporadic_on:    {bool(rt.get('sporadic_enabled', 0))}")
        except (ValueError, OSError, http.client.HTTPException) as error:
            if args.bridge_explicit:
                raise
            lines.append(f"  live_probe:     offline ({error})")
    print("\n".join(lines))
    return 0


def run_verify(args):
    program, report = verify_object(Path(args.program).read_bytes())
    print(format_verify_report(args.program, program, report))
    return 0 if report.passed else 1


def run_attach(args):
    path = Path(args.prog)
    name = path.name[:-len(".bpf.o")] if path.name.endswith(".bpf.o") else path.stem
    # The ABI fields are C strings, so keep one byte for the terminator.
    if len(name.encode("utf-8")) >= MAX_NAME:
        raise ValueError(f"program name is longer than {MAX_NAME - 1} bytes")
    if not args.target.startswith("/") or len(args.target.encode("utf-8")) >= MAX_PATH:
        raise ValueError(f"target must be an absolute path shorter than {MAX_PATH} bytes")

    data = path.read_bytes()
    program, report = verify_object(data)
    if not report.passed:
        print(format_verify_report(path, program, report))
        raise ValueError("the program was not sent to the bridge")

    result = call_bridge(args.bridge, CONTROL_ENDPOINT, {
        "action": "load_attach",
        "name": name,
        "target_path": args.target,
        "exec_mode": EXEC_MODES[args.mode],
        "is_elf": 1,
        "code_len": len(data),
        "code_b64": base64.b64encode(data).decode("ascii"),
    })
    print(f"Attached {name} to {args.target} ({args.mode}), program ID {show(result, 'prog_id')}")
    return 0


def run_detach(args):
    call_bridge(args.bridge, CONTROL_ENDPOINT, {"action": "detach", "prog_id": args.prog_id})
    print(f"Detached program {args.prog_id}")
    return 0


def run_status(args):
    print(format_status(call_bridge(args.bridge, STATUS_ENDPOINT)))
    return 0


def run_sporadic(args):
    if not 0 < args.budget_ms <= args.period_ms:
        raise ValueError("the budget must be more than 0 and not more than the period")
    call_bridge(args.bridge, CONTROL_ENDPOINT, {
        "action": "sporadic",
        "enabled": bool(args.enable),
        "sporadic_enabled": 1 if args.enable else 0,
        "budget_ms": args.budget_ms,
        "period_ms": args.period_ms,
    })
    if args.enable:
        print(f"SCHED_SPORADIC enabled: {args.budget_ms} ms budget in each {args.period_ms} ms period")
    else:
        print("SCHED_SPORADIC disabled")
    return 0


def run_draft(args):
    if args.ai:
        source = request_ai_draft(args.rule)
    else:
        try:
            source = draft_program(args.rule)
        except ValueError as error:
            raise ValueError(f"{error}\n\n{DRAFT_EXAMPLES}")

    if args.output:
        # Mode "x" fails if the file exists, so a reviewed file is never lost.
        with open(args.output, "x", encoding="utf-8") as output:
            output.write(source)
        print(f"Wrote {args.output}", file=sys.stderr)
    else:
        print(source, end="")
    print("Draft only. Nothing was attached. Review the code, then run compile, verify and attach.", file=sys.stderr)
    return 0


def build_argument_parser():
    parser = argparse.ArgumentParser(prog="qnxbpf", description="eBPF tool for QNX OS 8.0")
    commands = parser.add_subparsers(dest="command", required=True)

    compile_parser = commands.add_parser("compile", help="compile eBPF C with clang -O2 -target bpf")
    compile_parser.add_argument("source", metavar="src.bpf.c")
    compile_parser.add_argument("-o", "--output", metavar="out.bpf.o")
    compile_parser.set_defaults(run=run_compile)

    verify_parser = commands.add_parser("verify", help="check a compiled program against the loader rules")
    verify_parser.add_argument("program", metavar="prog.bpf.o")
    verify_parser.set_defaults(run=run_verify)

    dump_parser = commands.add_parser("dump", help="disassemble eBPF bytecode in an ELF object (like bpftool prog dump)")
    dump_parser.add_argument("program", metavar="prog.bpf.o")
    dump_parser.set_defaults(run=run_dump)

    feature_parser = commands.add_parser("feature", help="show VM and target eBPF capabilities (like bpftool feature)")
    feature_parser.add_argument("--bridge", default=None, help="optional bridge URL to probe live target")
    feature_parser.set_defaults(run=run_feature, bridge_explicit=True)

    bridge_parser = argparse.ArgumentParser(add_help=False)
    bridge_parser.add_argument("--bridge", default=DEFAULT_BRIDGE, help="bridge URL (default: %(default)s)")

    attach_parser = commands.add_parser("attach", parents=[bridge_parser], help="verify, load and attach a program")
    attach_parser.add_argument("--prog", required=True, metavar="prog.bpf.o")
    attach_parser.add_argument("--target", default="/dev/sensor0", help="device path (default: %(default)s)")
    attach_parser.add_argument("--mode", choices=list(EXEC_MODES), default="interpreter")
    attach_parser.set_defaults(run=run_attach)

    detach_parser = commands.add_parser("detach", parents=[bridge_parser], help="detach a program")
    detach_parser.add_argument("--prog-id", required=True, type=int)
    detach_parser.set_defaults(run=run_detach)

    status_parser = commands.add_parser("status", parents=[bridge_parser], help="show programs, maps and jitter")
    status_parser.set_defaults(run=run_status)

    sporadic_parser = commands.add_parser("sporadic", parents=[bridge_parser], help="set SCHED_SPORADIC isolation")
    switch = sporadic_parser.add_mutually_exclusive_group(required=True)
    switch.add_argument("--enable", action="store_true")
    switch.add_argument("--disable", action="store_true")
    sporadic_parser.add_argument("--budget-ms", type=int, default=15)
    sporadic_parser.add_argument("--period-ms", type=int, default=100)
    sporadic_parser.set_defaults(run=run_sporadic)

    draft_parser = commands.add_parser(
        "draft", help="draft eBPF C from an English rule, for human review",
        epilog=DRAFT_EXAMPLES, formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    draft_parser.add_argument("rule")
    draft_parser.add_argument("-o", "--output", metavar="draft.bpf.c", help="write a new file instead of stdout")
    draft_parser.add_argument(
        "--ai", action="store_true",
        help="send the rule to the provider of ANTHROPIC_API_KEY or OPENAI_API_KEY (default: offline)",
    )
    draft_parser.set_defaults(run=run_draft)
    return parser


def main(argv=None):
    args = build_argument_parser().parse_args(argv)
    # One handler for the whole command: bad input, missing files and network
    # failures become one readable line. Other exceptions are bugs in this tool.
    try:
        return args.run(args)
    except (ValueError, OSError, http.client.HTTPException) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
