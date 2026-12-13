#!/usr/bin/env python3
"""Real end-to-end integration tests for qnx-bpf (zero mocks).

Spawns real sensor_backend, qnx-bpfd, rt_control_loop, qnxbpf-bridge, and
studio/server.py, then exercises real clang -target bpf compilation,
cli/qnxbpf.py attach/status/sporadic/detach, Studio proxy + compile_attach,
and SSRF protection.
"""

import base64
import concurrent.futures
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
BUILD_DIR = Path(os.environ.get("QNXBPF_BUILD_DIR", str(REPO_ROOT / "build")))
CLI_PATH = REPO_ROOT / "cli" / "qnxbpf.py"
STUDIO_SERVER = REPO_ROOT / "studio" / "server.py"
STUDIO_HTML = REPO_ROOT / "studio" / "index.html"
BPF_PROGS_DIR = REPO_ROOT / "bpf_progs"


def http_json(url, payload=None, headers=None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


def wait_for_http(url, timeout_s=8.0):
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            time.sleep(0.15)
    return False


class RealEndToEndTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.procs = []
        cls.bridge_port = 18765
        cls.studio_port = 18080
        cls.bridge_url = f"http://127.0.0.1:{cls.bridge_port}"
        cls.studio_url = f"http://127.0.0.1:{cls.studio_port}"

        sensor_bin = BUILD_DIR / "src" / "demo_targets" / "sensor_backend"
        bpfd_bin = BUILD_DIR / "src" / "bpfd" / "qnx-bpfd"
        bridge_bin = BUILD_DIR / "src" / "bpfd" / "qnxbpf-bridge"
        rt_bin = BUILD_DIR / "src" / "demo_targets" / "rt_control_loop"

        for b in (sensor_bin, bpfd_bin, bridge_bin, rt_bin):
            if not b.is_file():
                raise unittest.SkipTest(f"Binary not built: {b} (set QNXBPF_BUILD_DIR)")

        cls.procs.append(subprocess.Popen([str(sensor_bin)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        time.sleep(0.25)
        cls.procs.append(subprocess.Popen([str(bpfd_bin)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        time.sleep(0.35)
        cls.procs.append(subprocess.Popen([str(rt_bin)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        cls.procs.append(subprocess.Popen(
            [str(bridge_bin), "-p", str(cls.bridge_port)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        ))
        cls.procs.append(subprocess.Popen(
            [sys.executable, str(STUDIO_SERVER), "--port", str(cls.studio_port), "--bridge", cls.bridge_url],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        ))

        if not wait_for_http(f"{cls.bridge_url}/api/state"):
            cls.tearDownClass()
            raise RuntimeError("qnxbpf-bridge did not become ready")
        if not wait_for_http(f"{cls.studio_url}/api/state"):
            cls.tearDownClass()
            raise RuntimeError("studio/server.py did not become ready")

    @classmethod
    def tearDownClass(cls):
        for p in reversed(getattr(cls, "procs", [])):
            p.terminate()
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()

    def test_01_live_bridge_and_studio_state(self):
        deadline = time.time() + 3.0
        state = {}
        while time.time() < deadline:
            code, state = http_json(f"{self.bridge_url}/api/state")
            self.assertEqual(code, 200)
            if state.get("rt", {}).get("ticks_total", 0) > 0:
                break
            time.sleep(0.15)
        self.assertIn("target", state)
        self.assertIn("rt", state)
        self.assertGreater(state["rt"]["ticks_total"], 0)

        code2, state2 = http_json(f"{self.studio_url}/api/state")
        self.assertEqual(code2, 200)
        self.assertEqual(state2["version"], state["version"])

    def test_02_studio_ssrf_header_blocked(self):
        code, body = http_json(
            f"{self.studio_url}/api/state",
            headers={"X-QNXBPF-Bridge": "http://169.254.169.254:80"},
        )
        self.assertEqual(code, 403)
        self.assertIn("error", body)

    def test_03_studio_config_toggles_work_against_real_bridge(self):
        code, body = http_json(
            f"{self.studio_url}/api/control",
            payload={"action": "config", "sporadic_enabled": True, "stress_probe_active": False},
        )
        self.assertEqual(code, 200, body)
        self.assertTrue(body["ok"])

        _, state = http_json(f"{self.bridge_url}/api/state")
        self.assertEqual(state["rt"]["sporadic_enabled"], 1)

    def test_04_cli_compile_attach_status_sporadic_detach(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            obj_path = Path(tmpdir) / "sensor_guard.bpf.o"
            comp = subprocess.run(
                [sys.executable, str(CLI_PATH), "compile", str(BPF_PROGS_DIR / "sensor_guard.bpf.c"), "-o", str(obj_path)],
                capture_output=True, text=True,
            )
            if comp.returncode != 0 and "BPF backend" in (comp.stderr + comp.stdout):
                self.skipTest("clang BPF backend not installed")
            self.assertEqual(comp.returncode, 0, comp.stderr)

            attach = subprocess.run(
                [sys.executable, str(CLI_PATH), "attach", "--bridge", self.bridge_url, "--prog", str(obj_path)],
                capture_output=True, text=True,
            )
            self.assertEqual(attach.returncode, 0, attach.stderr)
            self.assertNotIn("program ID n/a", attach.stdout)
            self.assertIn("program ID 0", attach.stdout)

            status = subprocess.run(
                [sys.executable, str(CLI_PATH), "status", "--bridge", self.bridge_url],
                capture_output=True, text=True,
            )
            self.assertEqual(status.returncode, 0, status.stderr)
            self.assertIn("sensor_guard", status.stdout)

            spor = subprocess.run(
                [
                    sys.executable, str(CLI_PATH), "sporadic", "--bridge", self.bridge_url,
                    "--enable", "--budget-ms", "2", "--period-ms", "20",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(spor.returncode, 0, spor.stderr)

            detach = subprocess.run(
                [sys.executable, str(CLI_PATH), "detach", "--bridge", self.bridge_url, "--prog-id", "0"],
                capture_output=True, text=True,
            )
            self.assertEqual(detach.returncode, 0, detach.stderr)

    def test_05_studio_compile_attach_latency_hist_and_prog_id(self):
        latency_src = (
            '#include "qnxbpf_helpers.h"\n'
            '__attribute__((section("qnxbpf/latency_hist"), used))\n'
            'uint64_t latency_hist(struct qnxbpf_ctx *ctx)\n'
            '{\n'
            '    uint64_t now = qnxbpf_clock_cycles();\n'
            '    uint64_t delta = now > ctx->timestamp_cycles ? now - ctx->timestamp_cycles : 0;\n'
            '    uint32_t bucket = 0;\n'
            '    if (delta > 0xFFFF) delta = 0xFFFF;\n'
            '    if (delta >= 256) { bucket += 8; delta >>= 8; }\n'
            '    if (delta >= 16)  { bucket += 4; delta >>= 4; }\n'
            '    if (delta >= 4)   { bucket += 2; delta >>= 2; }\n'
            '    if (delta >= 2)   { bucket += 1; }\n'
            '    qnxbpf_map_inc(16 + bucket, 1);\n'
            '    return QNXBPF_ACTION_PASS;\n'
            '}\n'
        )
        code, body = http_json(
            f"{self.studio_url}/api/control",
            payload={
                "action": "compile_attach",
                "name": "latency_hist",
                "target_path": "/dev/sensor0",
                "exec_mode": 0,
                "source": latency_src,
                "human_reviewed": True,
            },
        )
        if code == 422 and "BPF backend" in body.get("error", ""):
            self.skipTest("clang BPF backend not installed")
        self.assertEqual(code, 200, body)
        self.assertTrue(body.get("ok"), body)
        self.assertIn("prog_id", body)
        prog_id = body["prog_id"]

        code_det, det_body = http_json(
            f"{self.bridge_url}/api/control",
            payload={"action": "detach", "prog_id": prog_id},
        )
        self.assertEqual(code_det, 200, det_body)

    def test_06_oversized_origin_rejected_with_403(self):
        oversized_origin = "http://localhost:" + ("1" * 300)
        code, body = http_json(
            f"{self.bridge_url}/api/control",
            payload={"action": "config", "sporadic_enabled": True, "stress_probe_active": False},
            headers={"Origin": oversized_origin},
        )
        self.assertEqual(code, 403, body)

        code2, body2 = http_json(
            f"{self.studio_url}/api/control",
            payload={"action": "config", "sporadic_enabled": True, "stress_probe_active": False},
            headers={"Origin": "http://evil.example"},
        )
        self.assertEqual(code2, 403, body2)

    def test_07_all_studio_presets_compile_verify_and_attach(self):
        html = STUDIO_HTML.read_text(encoding="utf-8")
        script = html.split("<script>", 1)[1]

        # Guard against Round-1-style regressions: Studio C generators must use qnxbpf_* helpers.
        self.assertIsNone(re.search(r'(?<![A-Za-z0-9_])(map_inc|map_lookup|clock_cycles)\(', script))

        latency_match = re.search(r'const LATENCY_LINES = \[(.*?)\];', script, re.S)
        self.assertIsNotNone(latency_match, "LATENCY_LINES not found in studio/index.html")
        latency_lines = [json.loads(m) for m in re.findall(r'"(?:[^"\\]|\\.)*"', latency_match.group(1))]

        presets_match = re.search(r'const PRESETS = \[(.*?)\n\];', script, re.S)
        self.assertIsNotNone(presets_match, "PRESETS not found in studio/index.html")
        preset_blocks = re.findall(
            r'name:\s*"([a-z_]+)".*?body:\s*\[(.*?)\]',
            presets_match.group(1),
            re.S,
        )
        self.assertEqual([name for name, _ in preset_blocks],
                         ["sensor_guard", "latency_hist", "chaos_fault", "stress_probe"])

        for name, body_raw in preset_blocks:
            body_lines = []
            if "...LATENCY_LINES" in body_raw:
                body_lines.extend(latency_lines)
            for token in re.findall(r'"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'', body_raw):
                if token.startswith("'"):
                    body_lines.append(token[1:-1])
                else:
                    body_lines.append(json.loads(token))
            source = (
                '#include "qnxbpf_helpers.h"\n\n'
                f'__attribute__((section("qnxbpf/{name}"), used))\n'
                f'uint64_t {name}(struct qnxbpf_ctx *ctx)\n'
                "{\n"
                + "\n".join(body_lines)
                + "\n}\n"
            )
            code, body = http_json(
                f"{self.studio_url}/api/control",
                payload={
                    "action": "compile_attach",
                    "name": name,
                    "target_path": "/dev/sensor0",
                    "exec_mode": 0,
                    "source": source,
                    "human_reviewed": True,
                },
            )
            if code == 422 and "BPF backend" in body.get("error", ""):
                self.skipTest("clang BPF backend not installed")
            self.assertEqual(code, 200, f"Preset {name} failed: {body}")
            self.assertIn("prog_id", body)
            code_det, det_body = http_json(
                f"{self.bridge_url}/api/control",
                payload={"action": "detach", "prog_id": body["prog_id"]},
            )
            self.assertEqual(code_det, 200, det_body)

    def test_08_parallel_bridge_concurrency_stress(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            obj_path = Path(tmpdir) / "sensor_guard.bpf.o"
            comp = subprocess.run(
                [sys.executable, str(CLI_PATH), "compile", str(BPF_PROGS_DIR / "sensor_guard.bpf.c"), "-o", str(obj_path)],
                capture_output=True, text=True,
            )
            if comp.returncode != 0 and "BPF backend" in (comp.stderr + comp.stdout):
                self.skipTest("clang BPF backend not installed")
            self.assertEqual(comp.returncode, 0, comp.stderr)
            elf_b64 = base64.b64encode(obj_path.read_bytes()).decode("ascii")

        def worker(idx):
            code_s, state = http_json(f"{self.bridge_url}/api/state")
            self.assertEqual(code_s, 200)
            self.assertIn("rt", state)

            code_c, cfg = http_json(
                f"{self.bridge_url}/api/control",
                payload={"action": "config", "sporadic_enabled": (idx % 2 == 0), "stress_probe_active": False},
            )
            self.assertEqual(code_c, 200, cfg)

            code_a, att = http_json(
                f"{self.bridge_url}/api/control",
                payload={
                    "action": "load_attach",
                    "name": f"race_{idx}",
                    "target_path": "/dev/sensor0",
                    "exec_mode": 0,
                    "is_elf": 1,
                    "code_b64": elf_b64,
                },
            )
            self.assertEqual(code_a, 200, att)
            prog_id = att["prog_id"]
            code_d, det = http_json(
                f"{self.bridge_url}/api/control",
                payload={"action": "detach", "prog_id": prog_id},
            )
            self.assertEqual(code_d, 200, det)
            return prog_id

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(worker, range(12)))
        self.assertEqual(len(results), 12)

    def test_09_http_parser_and_control_fuzz(self):
        # Raw malformed HTTP inputs sent directly to qnxbpf-bridge must not crash it.
        raw_payloads = [
            b"GARBAGE\r\n\r\n",
            b"POST /api/control HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: " + (b"9" * 60) + b"\r\n\r\n",
            b"POST /api/control HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 5\r\n\r\n{",
            b"GET /api/nonexistent HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        ]
        for raw in raw_payloads:
            with socket.create_connection(("127.0.0.1", self.bridge_port), timeout=2) as sock:
                sock.sendall(raw)
                sock.shutdown(socket.SHUT_WR)
                resp = sock.recv(512)
                self.assertTrue(resp.startswith(b"HTTP/1.1 4"), f"Expected 4xx, got: {resp!r}")

        # Bad control JSON fields must return 400 (never 500 or crash).
        bad_controls = [
            {"action": "load_attach", "name": "bad", "exec_mode": 99, "is_elf": 1, "code_b64": "AAAA"},
            {"action": "load_attach", "name": "bad", "exec_mode": 0, "is_elf": 2, "code_b64": "AAAA"},
            {"action": "load_attach", "name": "bad", "exec_mode": 0, "is_elf": 1, "code_b64": "!!!not-base64!!!"},
            {"action": "unknown_action"},
        ]
        for payload in bad_controls:
            code, body = http_json(f"{self.bridge_url}/api/control", payload=payload)
            self.assertEqual(code, 400, f"Payload {payload} returned {code}: {body}")

        # Studio path traversal must return 400.
        code_trav, _ = http_json(f"{self.studio_url}/api/../etc/passwd")
        self.assertIn(code_trav, (400, 404))

        # Live topology probe buttons work against the real bridge.
        code_r, body_r = http_json(f"{self.studio_url}/api/control", payload={"action": "probe_read"})
        self.assertEqual(code_r, 200, body_r)
        self.assertIn("mediated read", body_r.get("message", ""))

        code_d, body_d = http_json(f"{self.studio_url}/api/control", payload={"action": "probe_direct"})
        self.assertEqual(code_d, 200, body_d)
        self.assertIn("direct open", body_d.get("message", ""))

        # Bridge must remain healthy after fuzzing.
        code_ok, state = http_json(f"{self.bridge_url}/api/state")
        self.assertEqual(code_ok, 200, state)


if __name__ == "__main__":
    unittest.main()
