"""Disposable, bounded MCP 2025-03-26 fixture; no Core or Runtime imports.

Only synthetic messages are accepted. IO is restricted to stdio or loopback
and two new files beneath an explicitly owned TEMP directory. This fixture
does not authorize product IO or establish provider/installed qualification.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer


VERSION = "2025-03-26"
MODES = ("json", "sse", "stateless", "get405", "delete405", "expired",
         "wrong-id", "incomplete", "invalid-json", "empty202", "batch")
MAX_FRAME = 65536
TOOLS = [{"name": "echo", "description": "echo synthetic fixture text",
          "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}},
                          "required": ["text"], "additionalProperties": False}}]


def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def event(value, number):
    return b"id: fixture-" + str(number).encode() + b"\r\ndata: " + encode(value) + b"\r\n\r\n"


class Fixture:
    def __init__(self, mode="json"):
        if mode not in MODES:
            raise ValueError("unknown fixture mode")
        self.mode = mode
        self.initialized = False
        self.session_id = "synthetic-session-20250326"
        self.http_session_assigned = False
        self.events = 0

    def reply(self, message):
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            raise ValueError("fixture expects one JSON-RPC object")
        method = message.get("method")
        rpc_id = message.get("id")
        if method is None:  # Explicit responses to server requests.
            if rpc_id is None or ("result" in message) == ("error" in message):
                raise ValueError("invalid response")
            return None
        if method == "notifications/initialized":
            self.initialized = True
            return None
        if rpc_id is None:
            return None
        response_id = "fixture-wrong-id" if self.mode == "wrong-id" and method != "initialize" else rpc_id
        result = {"jsonrpc": "2.0", "id": response_id}
        if method == "initialize":
            result["result"] = {"protocolVersion": VERSION, "capabilities": {"tools": {}},
                                "serverInfo": {"name": "bounded-native-fixture", "version": "1"}}
        elif not self.initialized:
            result["error"] = {"code": -32002, "message": "not initialized"}
        elif method == "tools/list":
            result["result"] = {"tools": TOOLS}
        elif method == "tools/call":
            params = message.get("params", {})
            arguments = params.get("arguments", {})
            if params.get("name") != "echo" or set(arguments) != {"text"} or type(arguments["text"]) is not str:
                result["error"] = {"code": -32602, "message": "synthetic echo arguments required"}
            else:
                result["result"] = {"content": [{"type": "text", "text": arguments["text"]}], "isError": False}
        elif method == "ping":
            result["result"] = {}
        else:
            result["error"] = {"code": -32601, "message": "unknown fixture method"}
        return result

    def transfer(self, verb, message=None, session_id=None):
        """Pure transfer selection; deliberately bounded fault modes are explicit."""
        self.events += 1
        headers = {}
        method = message.get("method") if isinstance(message, dict) else None
        if self.mode == "expired" and session_id:
            return 404, headers, b""
        if self.http_session_assigned and method != "initialize" and session_id != self.session_id:
            return 400, headers, b""
        if verb == "DELETE":
            return (405 if self.mode == "delete405" else 200), headers, b""
        if verb == "GET":
            if self.mode == "get405":
                return 405, headers, b""
            requests = [{"jsonrpc": "2.0", "id": f"server-ping-{self.events}", "method": "ping"},
                        {"jsonrpc": "2.0", "id": f"server-sampling-{self.events}", "method": "sampling/createMessage",
                         "params": {"messages": [], "maxTokens": 1}}]
            body = event(requests if self.mode == "batch" else requests[0], self.events)
            return 200, {"Content-Type": "text/event-stream"}, body
        if verb != "POST":
            return 405, headers, b""
        response = self.reply(message)
        if response is None:
            return 202, headers, b""
        if method == "initialize" and self.mode != "stateless":
            headers["Mcp-Session-Id"] = self.session_id
            self.http_session_assigned = True
        if self.mode == "empty202" and method != "initialize":
            return 202, headers, b""
        if self.mode == "invalid-json" and method != "initialize":
            return 200, {**headers, "Content-Type": "application/json"}, b"{invalid"
        if self.mode in ("sse", "batch", "incomplete") and method != "initialize":
            payload = [response, {"jsonrpc": "2.0", "method": "notifications/progress",
                                  "params": {"progressToken": "fixture", "progress": 1}}] if self.mode == "batch" else response
            body = event(payload, self.events)
            if self.mode == "incomplete":
                body = body[:-4]  # Fault: no complete SSE event at EOF.
            return 200, {**headers, "Content-Type": "text/event-stream"}, body
        return 200, {**headers, "Content-Type": "application/json"}, encode(response)


def owned_directory(value):
    selected = Path(value).resolve(strict=True)
    temp_root = Path(tempfile.gettempdir()).resolve(strict=True)
    if not selected.is_relative_to(temp_root) or selected == temp_root or not selected.name.startswith("zonghe-mcp-"):
        raise ValueError("fixture files require a new owned zonghe-mcp-* TEMP directory")
    current = selected
    while current != temp_root:
        if current.is_symlink() or getattr(current.stat(), "st_file_attributes", 0) & 1024:
            raise ValueError("reparse fixture path")
        current = current.parent
    return selected


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--transport", choices=("stdio", "http"), required=True)
    parser.add_argument("--mode", choices=MODES, default="json")
    parser.add_argument("--owned-temp", required=True)
    parser.add_argument("--max-requests", type=int, default=64)
    parser.add_argument("--wall-seconds", type=int, default=60)
    options = parser.parse_args()
    if not 1 <= options.max_requests <= 128 or not 1 <= options.wall_seconds <= 120:
        raise ValueError("fixture bounds exceeded")
    directory = owned_directory(options.owned_temp)
    fixture = Fixture(options.mode)
    deadline = time.monotonic() + options.wall_seconds
    count = 0
    with (directory / "fixture-transcript.jsonl").open("xb") as transcript:
        def record(verb, request, status, body):
            nonlocal count
            count += 1
            transcript.write(encode({"sequence": count, "verb": verb,
                                     "method": request.get("method") if isinstance(request, dict) else None,
                                     "request_sha256": hashlib.sha256(encode(request)).hexdigest(),
                                     "status": status, "response_size": len(body),
                                     "response_sha256": hashlib.sha256(body).hexdigest()}) + b"\n")
            transcript.flush()

        if options.transport == "stdio":
            # An idle blocking pipe cannot inspect the clock. The fixture's
            # explicit hard stop is a nonzero exit, never a graceful-close proof.
            watchdog = threading.Timer(options.wall_seconds, lambda: os._exit(124))
            watchdog.daemon = True
            watchdog.start()
            try:
                while count < options.max_requests and time.monotonic() < deadline:
                    raw = sys.stdin.buffer.readline(MAX_FRAME + 1)
                    if not raw:
                        break
                    if len(raw) > MAX_FRAME or not raw.endswith(b"\n"):
                        raise ValueError("fixture frame bound")
                    message = json.loads(raw)
                    response = fixture.reply(message)
                    if options.mode == "batch" and response is not None and message.get("method") != "initialize":
                        response = [response, {"jsonrpc": "2.0", "method": "notifications/progress",
                                               "params": {"progressToken": "fixture", "progress": count}}]
                    body = b"" if response is None else encode(response) + b"\n"
                    record("STDIO", message, None, body)
                    if body:
                        sys.stdout.buffer.write(body)
                        sys.stdout.buffer.flush()
            finally:
                watchdog.cancel()
            return 0

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                return

            def serve(self):
                self.connection.settimeout(5)
                if self.path != "/mcp" or self.headers.get("Origin") != "http://127.0.0.1":
                    self.send_error(403)
                    return
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 <= size <= MAX_FRAME:
                    self.send_error(413)
                    return
                message = json.loads(self.rfile.read(size)) if size else None
                status, headers, body = fixture.transfer(self.command, message, self.headers.get("Mcp-Session-Id"))
                record(self.command, message, status, body)
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_POST = serve
            do_GET = serve
            do_DELETE = serve

        with HTTPServer(("127.0.0.1", 0), Handler) as server:
            server.timeout = 0.2
            with (directory / "fixture-endpoint.json").open("xb") as target:
                target.write(encode({"endpoint": f"http://127.0.0.1:{server.server_port}/mcp", "origin": "http://127.0.0.1"}))
            while count < options.max_requests and time.monotonic() < deadline:
                server.handle_request()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
