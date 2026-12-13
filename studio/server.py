#!/usr/bin/env python3
"""QNX-BPF Studio dev server.

Serves studio/index.html and forwards /api/* to qnxbpf-bridge, so the browser
only talks to one origin and needs no CORS.

    ./studio/server.py
    ./studio/server.py --bridge http://192.168.1.50:8765 --port 8080

The page can override the bridge for its own requests with the
X-QNXBPF-Bridge header (the "Bridge" box in the Studio header bar).
"""
import argparse
import base64
import http.client
import json
import os
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

INDEX_PATH = Path(__file__).resolve().parent / "index.html"
BRIDGE_HEADER = "X-QNXBPF-Bridge"
BRIDGE_TIMEOUT_SECONDS = 3
COMPILE_TIMEOUT_SECONDS = 30
MAX_POST_BYTES = 256 * 1024
LOCAL_HOSTNAMES = {"localhost", "127.0.0.1", "::1"}

# The browser enforces "no external dependencies": only inline code and same-origin calls.
CONTENT_SECURITY_POLICY = (
    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
    "img-src data:; connect-src 'self'; base-uri 'none'; form-action 'none'; "
    "frame-ancestors 'none'"
)

# The bridge is on this machine or on the LAN, so ignore any http_proxy setting.
bridge_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def is_valid_bridge_url(url):
    try:
        parts = urlsplit(url)
        parts.port  # raises ValueError for a bad port
    except ValueError:
        return False
    has_only_origin = parts.path in ("", "/") and not parts.query and not parts.fragment
    return parts.scheme in ("http", "https") and bool(parts.hostname) and has_only_origin


def truncate_utf8(text, max_bytes):
    raw = str(text).encode("utf-8")
    if len(raw) <= max_bytes:
        return raw.decode("utf-8")
    return raw[:max_bytes].decode("utf-8", errors="ignore")


def is_local_origin(origin):
    try:
        parts = urlsplit(origin)
    except ValueError:
        return False
    return parts.scheme in ("http", "https") and parts.hostname in LOCAL_HOSTNAMES


class StudioHandler(BaseHTTPRequestHandler):
    default_bridge = ""
    allow_custom_bridge = False

    def do_GET(self):
        if not self.request_is_local():
            return
        path = urlsplit(self.path).path
        if path in ("/", "/index.html"):
            self.send_body(200, "text/html; charset=utf-8", INDEX_PATH.read_bytes())
        elif path.startswith("/api/"):
            self.forward_to_bridge(None)
        else:
            self.send_json_error(404, "Not found")

    def do_POST(self):
        if not self.request_is_local():
            return
        origin = self.headers.get("Origin")
        if origin is not None and not is_local_origin(origin):
            self.send_json_error(403, "Origin is not allowed")
            return
        if not urlsplit(self.path).path.startswith("/api/"):
            self.send_json_error(404, "Not found")
            return
        # Another site can send a "simple" POST without preflight, but not with this type.
        if self.headers.get_content_type() != "application/json":
            self.send_json_error(415, "Content-Type must be application/json")
            return
        length_header = self.headers.get("Content-Length", "")
        if not length_header.isdigit():
            self.send_json_error(411, "Content-Length is required")
            return
        if int(length_header) > MAX_POST_BYTES:
            self.send_json_error(413, "Request body is too large")
            return
        raw_body = self.rfile.read(int(length_header))
        if urlsplit(self.path).path == "/api/control":
            try:
                parsed = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self.send_json_error(400, "Invalid JSON payload")
                return
            if isinstance(parsed, dict) and parsed.get("action") == "compile_attach":
                self.handle_compile_attach(parsed)
                return
        self.forward_to_bridge(raw_body)

    def handle_compile_attach(self, payload):
        """Compile human-reviewed C eBPF source with clang -target bpf, verify, and forward."""
        if not payload.get("human_reviewed"):
            self.send_json_error(400, "Human review confirmation is required before attach")
            return
        source = payload.get("source", "")
        if not isinstance(source, str) or not source.strip():
            self.send_json_error(400, "eBPF C source is required")
            return
        cli_path = Path(__file__).resolve().parent.parent / "cli" / "qnxbpf.py"
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                src_file = Path(tmpdir) / "probe.bpf.c"
                obj_file = Path(tmpdir) / "probe.bpf.o"
                src_file.write_text(source, encoding="utf-8")
                comp = subprocess.run(
                    [sys.executable, str(cli_path), "compile", str(src_file), "-o", str(obj_file)],
                    capture_output=True, text=True, timeout=COMPILE_TIMEOUT_SECONDS,
                )
                if comp.returncode != 0:
                    self.send_json_error(422, (comp.stderr or comp.stdout or "compile failed").strip())
                    return
                ver = subprocess.run(
                    [sys.executable, str(cli_path), "verify", str(obj_file)],
                    capture_output=True, text=True, timeout=COMPILE_TIMEOUT_SECONDS,
                )
                if ver.returncode != 0:
                    self.send_json_error(422, (ver.stdout or ver.stderr or "verifier rejected").strip())
                    return
                elf_bytes = obj_file.read_bytes()
        except subprocess.TimeoutExpired:
            self.send_json_error(504, "Compiler or verifier timed out")
            return
        except OSError as error:
            self.send_json_error(500, "Failed to invoke compiler: %s" % error)
            return
        forwarded = json.dumps({
            "action": "load_attach",
            "name": truncate_utf8(payload.get("name", "studio_probe"), 63),
            "target_path": truncate_utf8(payload.get("target_path", "/dev/sensor0"), 127),
            "exec_mode": 1 if payload.get("exec_mode") == 1 else 0,
            "is_elf": 1,
            "code_b64": base64.b64encode(elf_bytes).decode("ascii"),
        }).encode("utf-8")
        self.forward_to_bridge(forwarded)

    def request_is_local(self):
        """Reject foreign Host headers, which stops DNS rebinding from a web page."""
        try:
            hostname = urlsplit("//" + self.headers.get("Host", "")).hostname
        except ValueError:
            hostname = None
        if hostname in LOCAL_HOSTNAMES:
            return True
        self.send_json_error(403, "Open Studio through http://localhost")
        return False

    def forward_to_bridge(self, body):
        path = urlsplit(self.path).path
        if ".." in path.split("/"):
            self.send_json_error(400, "Invalid path")
            return
        requested_bridge = self.headers.get(BRIDGE_HEADER)
        if (
            requested_bridge
            and requested_bridge.rstrip("/") != self.default_bridge.rstrip("/")
            and not self.allow_custom_bridge
        ):
            self.send_json_error(403, "Custom bridge header disabled; start server with --allow-custom-bridge")
            return
        bridge = requested_bridge or self.default_bridge
        if not is_valid_bridge_url(bridge):
            self.send_json_error(400, "Bridge URL must look like http://host:port")
            return

        request = urllib.request.Request(bridge.rstrip("/") + self.path, data=body)
        request.add_header("Accept", "application/json")
        timeout = BRIDGE_TIMEOUT_SECONDS
        if body is not None:
            request.add_header("Content-Type", "application/json")
            timeout = COMPILE_TIMEOUT_SECONDS

        try:
            with bridge_opener.open(request, timeout=timeout) as response:
                status = response.status
                content_type = response.headers.get("Content-Type", "application/json")
                payload = response.read()
        except urllib.error.HTTPError as error:
            status = error.code
            content_type = error.headers.get("Content-Type", "application/json")
            payload = error.read()
        except (OSError, http.client.HTTPException) as error:
            reason = getattr(error, "reason", None) or error
            self.send_json_error(502, "Bridge offline: %s" % reason)
            return
        self.send_body(status, content_type, payload)

    def send_json_error(self, status, message):
        # The request body may be unread here, so do not reuse the connection.
        self.close_connection = True
        self.send_body(status, "application/json", json.dumps({"error": message}).encode())

    def send_body(self, status, content_type, payload):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", CONTENT_SECURITY_POLICY)
        self.send_header(BRIDGE_HEADER, self.default_bridge)
        self.end_headers()
        try:
            self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError):
            pass  # The browser closed the tab or cancelled the poll.

    def log_request(self, code="-", size="-"):
        # Studio polls /api/state twice per second. Log everything else.
        # self.path is not set yet when the request line is malformed.
        if " /api/state" not in self.requestline:
            super().log_request(code, size)


def main():
    parser = argparse.ArgumentParser(description="QNX-BPF Studio dev server")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument(
        "--bridge",
        default=os.environ.get("QNXBPF_BRIDGE_URL", "http://localhost:8765"),
        help="qnxbpf-bridge URL (default: $QNXBPF_BRIDGE_URL or http://localhost:8765)",
    )
    parser.add_argument(
        "--allow-custom-bridge",
        action="store_true",
        help="Allow X-QNXBPF-Bridge header to override --bridge (disabled by default to prevent SSRF)",
    )
    args = parser.parse_args()
    if not is_valid_bridge_url(args.bridge):
        parser.error("--bridge must look like http://host:port")

    StudioHandler.default_bridge = args.bridge
    StudioHandler.allow_custom_bridge = args.allow_custom_bridge
    server = ThreadingHTTPServer(("127.0.0.1", args.port), StudioHandler)
    print("QNX-BPF Studio: http://localhost:%d" % args.port, flush=True)
    print("Bridge:         %s" % args.bridge, flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
