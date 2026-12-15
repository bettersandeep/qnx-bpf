#!/usr/bin/env python3
"""Tests for cli/qnxbpf.py. Run: python3 cli/test_cli.py

The tests that need clang with the BPF backend are skipped when it is absent.
"""

import base64
import contextlib
import io
import json
import os
import re
import struct
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import qnxbpf

REPO_ROOT = qnxbpf.REPO_ROOT


def insn(opcode, dst=0, src=0, offset=0, imm=0):
    return struct.pack("<BBhi", opcode, src << 4 | dst, offset, imm)


MOV_R0_ZERO = insn(0xB7)
EXIT = insn(0x95)
PASS_PROGRAM = MOV_R0_ZERO + EXIT


def call(helper_id, src=0):
    return insn(0x85, src=src, imm=helper_id)


def build_elf(code, machine=247, functions=("probe",), relocations=0, extra_code=b""):
    """Build a small ELF64 object with the section layout that clang emits."""
    strings = b"\0"
    symbols = struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0)
    for name in functions:
        symbols += struct.pack("<IBBHQQ", len(strings), 0x12, 0, 1, 0, len(code))
        strings += name.encode() + b"\0"

    # Each entry: name, type, flags, link, info, contents
    sections = [
        ("", 0, 0, 0, 0, b""),
        (".text", 1, 0x6, 0, 0, code),
        (".strtab", 3, 0, 0, 0, strings),
        (".symtab", 2, 0, 2, 1, symbols),
        (".rel.text", 9, 0, 3, 1, bytes(16) * relocations),
        ("extra", 1, 0x6, 0, 0, extra_code),
    ]
    name_table = b""
    name_offsets = []
    for name, *_ in sections + [(".shstrtab",)]:
        name_offsets.append(len(name_table))
        name_table += name.encode() + b"\0"
    sections.append((".shstrtab", 3, 0, 0, 0, name_table))

    body = b""
    headers = b""
    for name_offset, (_, kind, flags, link, info, contents) in zip(name_offsets, sections):
        headers += struct.pack(
            "<IIQQQQIIQQ", name_offset, kind, flags, 0, 64 + len(body), len(contents), link, info, 8, 0
        )
        body += contents
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    header = struct.pack(
        "<16sHHIQQQIHHHHHH", ident, 1, machine, 1, 0, 0, 64 + len(body), 0, 64, 0, 0, 64,
        len(sections), len(sections) - 1,
    )
    return header + body + headers


def has_bpf_clang():
    try:
        qnxbpf.find_bpf_clang()
    except ValueError:
        return False
    return True


def run_cli(*arguments):
    """Run the CLI in this process. Return exit status, stdout and stderr."""
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        status = qnxbpf.main(list(arguments))
    return status, stdout.getvalue(), stderr.getvalue()


class AbiTest(unittest.TestCase):
    def read_constants(self, path):
        constants = {}
        pattern = r"^#define\s+(QNXBPF_\w+)\s+(\d+)U\b"
        for name, value in re.findall(pattern, path.read_text(), re.MULTILINE):
            constants[name] = int(value)
        return constants

    def test_constants_match_the_abi_header(self):
        abi = self.read_constants(REPO_ROOT / "include" / "qnxbpf_abi.h")
        helpers = self.read_constants(REPO_ROOT / "bpf_progs" / "qnxbpf_helpers.h")
        local_names = {name for name in helpers if name.startswith("QNXBPF_MAP_")} - {"QNXBPF_MAP_ENTRIES"}
        for name in set(helpers) - local_names:
            self.assertEqual(helpers[name], abi[name], name)
        self.assertEqual(qnxbpf.MAX_INSNS, abi["QNXBPF_MAX_INSNS"])
        self.assertEqual(qnxbpf.MAX_PROG_BYTES, abi["QNXBPF_MAX_PROG_BYTES"])
        self.assertEqual(qnxbpf.MAX_NAME, abi["QNXBPF_MAX_NAME"])
        self.assertEqual(qnxbpf.MAX_PATH, abi["QNXBPF_MAX_PATH"])
        for helper_id, name in qnxbpf.HELPER_NAMES.items():
            self.assertEqual(abi[f"QNXBPF_HELPER_{name.upper()}"], helper_id)
        for mode, number in qnxbpf.EXEC_MODES.items():
            self.assertEqual(abi[f"QNXBPF_MODE_{mode.upper()}"], number)


class ElfParserTest(unittest.TestCase):
    def test_reads_code_name_and_relocations(self):
        program = qnxbpf.parse_bpf_elf(build_elf(PASS_PROGRAM, relocations=2))
        self.assertEqual(program.name, "probe")
        self.assertEqual(program.section, ".text")
        self.assertEqual(program.code, PASS_PROGRAM)
        self.assertEqual(program.relocation_count, 2)

    def test_uses_custom_section_when_text_is_empty(self):
        program = qnxbpf.parse_bpf_elf(build_elf(b"", functions=(), extra_code=PASS_PROGRAM))
        self.assertEqual(program.section, "extra")
        self.assertEqual(program.code, PASS_PROGRAM)

    def test_rejects_bad_files(self):
        good = build_elf(PASS_PROGRAM)
        cases = {
            "not an ELF": b"int main;" * 20,
            "not a 64-bit": good[:4] + b"\x01" + good[5:],
            "not a little-endian": good[:5] + b"\x02" + good[6:],
            "ELF machine is 62": build_elf(PASS_PROGRAM, machine=62),
            "truncated": good[:-1],
            "no eBPF code": build_elf(b""),
            "more than one code section": build_elf(PASS_PROGRAM, extra_code=PASS_PROGRAM),
            "more than one function": build_elf(PASS_PROGRAM, functions=("a", "b")),
        }
        for message, data in cases.items():
            with self.subTest(message), self.assertRaisesRegex(ValueError, message):
                qnxbpf.parse_bpf_elf(data)

    def test_every_truncation_is_a_clean_error(self):
        good = build_elf(PASS_PROGRAM)
        for length in range(len(good)):
            with self.subTest(length), self.assertRaises(ValueError):
                qnxbpf.parse_bpf_elf(good[:length])


class VerifierTest(unittest.TestCase):
    def assert_accepted(self, code):
        report = qnxbpf.verify_bytecode(code)
        self.assertEqual(report.errors, [])
        return report

    def assert_rejected(self, code, check, message, relocations=0):
        report = qnxbpf.verify_bytecode(code, relocations)
        self.assertFalse(report.passed)
        matches = [text for name, text in report.errors if name == check and re.search(message, text)]
        self.assertTrue(matches, report.errors)
        return report

    def test_accepts_valid_programs(self):
        self.assertEqual(self.assert_accepted(PASS_PROGRAM).insn_count, 2)
        forward_jump = insn(0x15, dst=1, offset=1) + MOV_R0_ZERO + EXIT
        self.assertEqual(self.assert_accepted(forward_jump).jump_count, 1)
        self.assert_accepted(insn(0x16, dst=1, offset=1) + MOV_R0_ZERO + EXIT)
        self.assert_accepted(insn(0x18, dst=1, imm=7) + insn(0) + PASS_PROGRAM)
        self.assert_accepted(insn(0x61, dst=2, src=1, offset=32) + PASS_PROGRAM)

    def test_accepts_every_allowlisted_helper(self):
        code = b"".join(call(helper_id) for helper_id in range(1, 7))
        report = self.assert_accepted(code + PASS_PROGRAM)
        self.assertEqual(report.helper_calls, {1: 1, 2: 1, 3: 1, 4: 1, 5: 1, 6: 1})

    def test_rejects_backward_jumps(self):
        for opcode in (0x05, 0x15, 0x2D, 0x16):
            with self.subTest(opcode=hex(opcode)):
                code = MOV_R0_ZERO + insn(opcode, offset=-2) + EXIT
                report = self.assert_rejected(code, qnxbpf.CHECK_JUMPS, "backward jump to insn 0")
                self.assertEqual(report.backward_jump_count, 1)
        self.assert_rejected(insn(0x05, offset=-1) + EXIT, qnxbpf.CHECK_JUMPS, "backward jump to insn 0")

    def test_rejects_bad_jump_targets(self):
        self.assert_rejected(insn(0x05, offset=1) + EXIT, qnxbpf.CHECK_JUMPS, "leaves the program")
        into_load = insn(0x05, offset=1) + insn(0x18) + insn(0) + PASS_PROGRAM
        self.assert_rejected(into_load, qnxbpf.CHECK_JUMPS, "middle of a 64-bit load")

    def test_rejects_bad_helpers(self):
        for helper_id in (0, 7, 999, -1):
            with self.subTest(helper_id):
                self.assert_rejected(call(helper_id) + PASS_PROGRAM, qnxbpf.CHECK_HELPERS, "not in the allowlist")
        self.assert_rejected(call(1, src=1) + PASS_PROGRAM, qnxbpf.CHECK_HELPERS, "other eBPF functions")

    def test_rejects_missing_exit(self):
        self.assert_rejected(MOV_R0_ZERO, qnxbpf.CHECK_EXIT, "not EXIT")
        self.assert_rejected(EXIT + MOV_R0_ZERO, qnxbpf.CHECK_EXIT, "not EXIT")
        # The second slot of a 64-bit load looks like EXIT here, but it is data.
        self.assert_rejected(insn(0x18) + EXIT, qnxbpf.CHECK_EXIT, "not EXIT")

    def test_instruction_limit(self):
        self.assert_accepted(MOV_R0_ZERO * (qnxbpf.MAX_INSNS - 1) + EXIT)
        self.assert_rejected(
            MOV_R0_ZERO * qnxbpf.MAX_INSNS + EXIT,
            qnxbpf.CHECK_SIZE,
            f"{qnxbpf.MAX_INSNS + 1} instructions",
        )
        self.assert_rejected(b"", qnxbpf.CHECK_SIZE, "multiple of 8")
        self.assert_rejected(PASS_PROGRAM[:-1], qnxbpf.CHECK_SIZE, "multiple of 8")

    def test_rejects_malformed_instructions(self):
        cases = {
            "opcode 0xff": insn(0xFF),
            "opcode 0x06": insn(0x06),
            "read-only register r10": insn(0xB7, dst=10),
            "above r10": insn(0xB7, dst=11),
            "constant zero": insn(0x37),
            "v4 ALU": insn(0x3F, dst=1, src=2, offset=1),
            "byte swap width": insn(0xDC, imm=8),
            "map or address": insn(0x18, src=1) + insn(0),
            "malformed second slot": insn(0x18) + MOV_R0_ZERO,
        }
        for message, code in cases.items():
            with self.subTest(message):
                self.assert_rejected(code + PASS_PROGRAM, qnxbpf.CHECK_INSTRUCTIONS, message)

    def test_rejects_relocations_and_large_files(self):
        self.assert_rejected(PASS_PROGRAM, qnxbpf.CHECK_RELOCATIONS, "1 relocation", relocations=1)
        _, report = qnxbpf.verify_object(build_elf(MOV_R0_ZERO * (qnxbpf.MAX_INSNS - 1) + EXIT))
        self.assertFalse(report.passed)
        self.assertIn("object file is", report.errors[0][1])


class DraftTest(unittest.TestCase):
    def assert_draft(self, rule, *expected):
        source = qnxbpf.draft_program(rule)
        for text in expected:
            self.assertIn(text, source)
        self.assertTrue(source.isascii())
        return source

    def test_threshold_filters(self):
        self.assert_draft(
            "Drop frames where value > 1500 or value < -1500 or msg_id > 0x700.",
            "if (frame.value > 1500 || frame.value < -1500 || frame.msg_id > 0x700U) {",
        )
        self.assert_draft("block value above 10 or below -10", "(frame.value > 10 || frame.value < -10)")
        self.assert_draft("drop if value is at least 5 and msg_id is 3", "(frame.value >= 5 && frame.msg_id == 0x3U)")
        self.assert_draft("drop value no more than 5", "(frame.value <= 5)")
        self.assert_draft("drop value outside -200 to 200", "(frame.value < -200 || frame.value > 200)")
        self.assert_draft("drop value outside +/-200", "(frame.value < -200 || frame.value > 200)")
        self.assert_draft("drop msg_id between 1 and 9", "(frame.msg_id >= 0x1U && frame.msg_id <= 0x9U)")
        self.assert_draft("allow only value < 100", "if (!(frame.value < 100)) {")

    def test_operation_words_limit_the_filter(self):
        guarded = self.assert_draft("block writes when value > 5 on /dev/sensor1", "Target: /dev/sensor1")
        self.assertIn("if (ctx->op != QNXBPF_OP_WRITE) {\n        return QNXBPF_ACTION_PASS;\n    }\n\n    if", guarded)

    def test_id_lists(self):
        allowed = r"if (!(frame.msg_id == 0x100U ||" + "\n        frame.msg_id == 0x200U)) {"
        self.assert_draft("allow only msg ids 0x200, 0x100 and 0x200", allowed)
        self.assert_draft("allow ids 0x100, 0x200 and drop everything else", allowed)
        self.assert_draft("block ids 0x300", "if (frame.msg_id == 0x300U) {")

    def test_fault_injection(self):
        source = self.assert_draft(
            "Inject EIO on every 5th write or devctl", "count % 5 != 0", "ctx->inject_errno = 5;",
            "if (ctx->op != QNXBPF_OP_WRITE && ctx->op != QNXBPF_OP_DEVCTL) {",
        )
        self.assertIn("return QNXBPF_ACTION_INJECT_ERR;", source)
        self.assert_draft("fail 1 in 3 reads with EBUSY", "count % 3 != 0", "inject_errno = 16;", "QNXBPF_OP_READ")
        self.assert_draft("fail every other write", "count % 2 != 0")
        self.assert_draft("fail 30% of writes", "(count * 30) % 100 >= 30")
        faults = [count for count in range(1, 101) if not (count * 30) % 100 >= 30]
        self.assertEqual(len(faults), 30)

    def test_rejects_rules_it_cannot_express(self):
        rules = [
            "", "make it safe", "drop everything", "drop frames where temperature > 5",
            "drop value > 5 unless msg_id is 3", "drop value > 1.5", "drop value > 1500ms",
            "drop value is not above 5", "drop value > 5 or msg_id > 3 and value < 9",
            "drop value > 1500 and value < -1500", "drop value > 99999999999", "drop msg_id < 0",
            "drop value > 5 or temperature < 3", "drop every other frame where value > 5",
            "drop value > 5 7", "allow ids 5", "allow only ids 5-10", "drop value between 9 and 1",
            "block ids " + ", ".join(str(number) for number in range(65)),
            "inject EIO", "inject EIO every 5 seconds", "inject EFOO every 5th write",
            "fail every 0th write", "fail 101% of writes", "fail 0.5% of writes",
            "fail every 5th write where value > 100", "drop and fail every 5th write",
            "drop value > 5 on /dev/a and /dev/b",
        ]
        for rule in rules:
            with self.subTest(rule[:60]), self.assertRaises(ValueError):
                qnxbpf.draft_program(rule)

    def test_rule_text_cannot_leave_the_comment(self):
        em_dash = chr(0x2014)
        source = qnxbpf.draft_program(f"drop value > 5 */ int {em_dash} injected\nnext; /*")
        self.assertEqual(source.count("*/"), source.count("/*"))
        self.assertLess(source.index("injected"), source.index("*/"))
        self.assertTrue(source.isascii())

    def test_command_never_uses_the_network_by_default(self):
        keys = {"ANTHROPIC_API_KEY": "test", "OPENAI_API_KEY": "test"}
        with mock.patch.dict(os.environ, keys), mock.patch.object(qnxbpf, "request_json") as request:
            status, stdout, stderr = run_cli("draft", "drop value > 5")
        request.assert_not_called()
        self.assertEqual(status, 0)
        self.assertIn("a person must review", stdout)
        self.assertIn("Nothing was attached", stderr)

    def test_command_does_not_overwrite_a_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "draft.bpf.c"
            self.assertEqual(run_cli("draft", "drop value > 5", "-o", str(path))[0], 0)
            path.write_text("reviewed")
            self.assertEqual(run_cli("draft", "drop value > 6", "-o", str(path))[0], 1)
            self.assertEqual(path.read_text(), "reviewed")

    def test_ai_draft(self):
        reply = {"content": [{"type": "text", "text": '```c\n#include "qnxbpf_helpers.h"\nint x;\n```'}]}
        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "test"}):
            with mock.patch.object(qnxbpf, "request_json", return_value=reply):
                status, stdout, _ = run_cli("draft", "--ai", "any rule")
        self.assertEqual(status, 0)
        self.assertIn("a person must review", stdout)
        self.assertEqual(stdout.count("#include"), 1)
        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "", "OPENAI_API_KEY": ""}):
            self.assertEqual(run_cli("draft", "--ai", "any rule")[0], 1)


class FakeBridge(BaseHTTPRequestHandler):
    requests = []
    status = {
        "progs": [
            {"active": 1, "prog_id": 4, "name": "guard\x1b[2J", "target_path": "/dev/sensor0", "exec_mode": 1},
            {"active": 0, "prog_id": 5, "name": "unused"},
        ],
        "map_values": [12, 3] + [0] * 62,
        "rt": {"p50_jitter_ns": 1500, "p99_jitter_ns": 9000, "max_jitter_ns": 12000, "sporadic_enabled": 1},
        "secpol_eperm_count": 7,
    }

    def reply(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.reply(200, self.status)

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.requests.append((self.path, body))
        if body.get("prog_id") == 99:
            self.reply(404, {"error": "no such program"})
        else:
            self.reply(200, {"ok": True, "prog_id": 4})

    def log_message(self, *args):
        """Keep the test output clean."""


class BridgeTest(unittest.TestCase):
    def setUp(self):
        FakeBridge.requests.clear()
        self.server = HTTPServer(("127.0.0.1", 0), FakeBridge)
        self.url = f"http://127.0.0.1:{self.server.server_port}/"
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def test_attach_sends_a_verified_program(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "guard.bpf.o"
            path.write_bytes(build_elf(PASS_PROGRAM))
            status, stdout, stderr = run_cli("attach", "--bridge", self.url, "--prog", str(path), "--mode", "jit")
            self.assertEqual((status, stderr), (0, ""))
            self.assertIn("program ID 4", stdout)
            endpoint, body = FakeBridge.requests.pop()
            self.assertEqual(endpoint, "/api/control")
            self.assertEqual(body["action"], "load_attach")
            self.assertEqual((body["name"], body["target_path"], body["exec_mode"]), ("guard", "/dev/sensor0", 1))
            self.assertEqual(base64.b64decode(body["code_b64"]), path.read_bytes())

            path.write_bytes(build_elf(MOV_R0_ZERO))
            self.assertEqual(run_cli("attach", "--bridge", self.url, "--prog", str(path))[0], 1)
            self.assertEqual(FakeBridge.requests, [])

    def test_detach_and_sporadic(self):
        self.assertEqual(run_cli("detach", "--bridge", self.url, "--prog-id", "4")[0], 0)
        self.assertEqual(run_cli("sporadic", "--bridge", self.url, "--enable", "--budget-ms", "20")[0], 0)
        self.assertEqual(run_cli("sporadic", "--bridge", self.url, "--enable", "--budget-ms", "101")[0], 1)
        self.assertEqual(FakeBridge.requests, [
            ("/api/control", {"action": "detach", "prog_id": 4}),
            ("/api/control", {"action": "sporadic", "enabled": True, "sporadic_enabled": 1, "budget_ms": 20, "period_ms": 100}),
        ])
        status, _, stderr = run_cli("detach", "--bridge", self.url, "--prog-id", "99")
        self.assertEqual(status, 1)
        self.assertIn("no such program", stderr)

    def test_status_table(self):
        status, stdout, _ = run_cli("status", "--bridge", self.url)
        self.assertEqual(status, 0)
        self.assertRegex(stdout, r"4\s+guard \[2J\s+/dev/sensor0\s+jit\s+n/a")
        self.assertNotIn("\x1b", stdout)
        self.assertNotIn("unused", stdout)
        self.assertRegex(stdout, r"1\s+3\s+frames dropped")
        self.assertRegex(stdout, r"P50:\s+1\.5 us")
        self.assertRegex(stdout, r"P99:\s+9\.0 us")
        self.assertRegex(stdout, r"max:\s+12\.0 us")
        self.assertRegex(stdout, r"EPERM denials:\s+7")

    def test_bad_bridge_url(self):
        self.assertEqual(run_cli("status", "--bridge", "file:///etc/hosts")[0], 1)

    def test_feature_live_and_offline(self):
        status, stdout, stderr = run_cli("feature")
        self.assertEqual((status, stderr), (0, ""))
        self.assertIn("max_insns:      1024", stdout)
        self.assertIn("2:map_inc", stdout)

        status2, stdout2, stderr2 = run_cli("feature", "--bridge", self.url)
        self.assertEqual((status2, stderr2), (0, ""))
        self.assertIn("cycles_per_sec:", stdout2)


class VerifyCommandTest(unittest.TestCase):
    def test_report_and_exit_status(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "probe.bpf.o"
            path.write_bytes(build_elf(call(5) + PASS_PROGRAM))
            status, stdout, _ = run_cli("verify", str(path))
            self.assertEqual(status, 0)
            self.assertIn("5:log_event x1", stdout)
            self.assertIn("Verdict: PASSED", stdout)

            dump_status, dump_out, dump_err = run_cli("dump", str(path))
            self.assertEqual((dump_status, dump_err), (0, ""))
            self.assertIn("call log_event (#5)", dump_out)
            self.assertIn("exit", dump_out)

            path.write_bytes(build_elf(call(9) + PASS_PROGRAM))
            status, stdout, _ = run_cli("verify", str(path))
            self.assertEqual(status, 1)
            self.assertIn("helper 9 is not in the allowlist", stdout)
            self.assertIn("Verdict: REJECTED", stdout)


@unittest.skipUnless(has_bpf_clang(), "clang with the BPF backend is not installed")
class ClangTest(unittest.TestCase):
    def compile_and_verify(self, source):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "out.bpf.o"
            status, _, stderr = run_cli("compile", str(source), "-o", str(output))
            self.assertEqual(status, 0, stderr)
            program, report = qnxbpf.verify_object(output.read_bytes())
        self.assertEqual(report.errors, [])
        return program, report

    def test_shipped_programs_pass_the_verifier(self):
        sources = sorted((REPO_ROOT / "bpf_progs").glob("*.bpf.c"))
        self.assertEqual(len(sources), 7)
        for source in sources:
            with self.subTest(source.name):
                program, _ = self.compile_and_verify(source)
                self.assertEqual(program.name, source.name[:-len(".bpf.c")])

    def test_stress_probe_is_heavy_and_has_no_branch(self):
        _, report = self.compile_and_verify(REPO_ROOT / "bpf_progs" / "stress_probe.bpf.c")
        self.assertGreater(report.insn_count, 500)
        self.assertEqual(report.jump_count, 0)

    def test_drafts_pass_the_verifier(self):
        rules = [
            "drop frames where value > 1500 or value < -1500 or msg_id > 0x700",
            "allow only msg ids 0x100, 0x101 and 0x200",
            "block writes with ids 0x300 and 0x301",
            "inject EIO on every 5th write or devctl",
            "fail 10% of reads with EBUSY",
        ]
        for rule in rules:
            with self.subTest(rule), tempfile.TemporaryDirectory() as directory:
                source = Path(directory) / "draft.bpf.c"
                source.write_text(qnxbpf.draft_program(rule))
                self.compile_and_verify(source)


if __name__ == "__main__":
    unittest.main()
