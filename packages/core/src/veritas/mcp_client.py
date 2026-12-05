"""Minimal stdio MCP client (ADR-0060, I1 increment 1).

The Model Context Protocol (stdio transport) is a newline-delimited JSON-RPC
2.0 session over a server process's stdin/stdout. This module speaks exactly
that: one server process per client, an initialize handshake pinned to one
protocol version, notifications/initialized, then tools/list and tools/call
with a per-request deadline.

Why a dedicated module: ADR-0030 declared the governance half (what an
external tool must satisfy to ENTER the boundary); the transport half --
spawn, handshake, framing, deadlines, shutdown -- was deliberately absent.
This module adds only the transport. It performs NO authorization and NO
trust decisions: an operator still registers the server's tools through
extensions.ExtensionRuntime (manifest hash anchoring, capability mapping,
candidate intents), and every execution still rides a v1 channel through
authorize. A client that returned tools the boundary never saw would be a
second, ungoverned tool surface.

Concurrency: one reader thread drains stdout into a queue, so a request
deadline is a plain queue.get(timeout=...) and notifications between
requests are drained, never blocked on. One request at a time (serial per
stdio connection in this increment).
"""

from __future__ import annotations

import json
import queue
import subprocess
import threading
from typing import Any


MCP_PROTOCOL_VERSION = "2024-11-05"


class McpClientError(RuntimeError):
    """The server violated the protocol, or died, or never answered in time."""

    def __init__(self, message: str, *, detail: str | None = None):
        super().__init__(message)
        self.detail = detail


class McpStdioClient:
    """One stdio MCP server connection. Serial requests, deadline per request."""

    def __init__(self, argv, *, cwd=None, env=None, startup_timeout_s: float = 30.0):
        if not argv:
            raise ValueError("an MCP server needs a non-empty argv")
        self._argv = list(argv)
        self._next_id = 1
        self._closed = False
        try:
            self._process = subprocess.Popen(
                argv,
                cwd=cwd,
                env=env,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                shell=False,
            )
        except OSError as exc:
            raise McpClientError(f"cannot spawn MCP server {argv!r}: {exc}") from exc
        self._queue = queue.Queue()
        self._reader = threading.Thread(target=self._drain, daemon=True, name="mcp-stdio-reader")
        self._reader.start()
        self.initialize(timeout_s=startup_timeout_s)

    def _drain(self) -> None:
        """Reader thread: every complete line lands on the queue as
        ("message", parsed) or ("eof", None). Malformed lines surface as
        protocol errors -- never silently dropped."""
        for raw in self._process.stdout:
            line = raw.strip()
            if not line:
                continue
            try:
                parsed = json.loads(line)
            except json.JSONDecodeError as exc:
                self._queue.put(("message", {
                    "jsonrpc": "2.0", "id": 0,
                    "error": {"code": -32700, "message": f"malformed line from server: {exc}"},
                }))
                continue
            self._queue.put(("message", parsed))
        self._queue.put(("eof", None))

    def _send(self, payload: dict) -> None:
        if self._closed or self._process.poll() is not None:
            raise McpClientError("the MCP server connection is closed")
        try:
            self._process.stdin.write(json.dumps(payload, ensure_ascii=False) + "\n")
            self._process.stdin.flush()
        except (OSError, ValueError) as exc:
            raise McpClientError(f"cannot write to the MCP server: {exc}") from exc

    def _wait_response(self, request_id: int, method: str, timeout_s: float) -> dict:
        try:
            kind, parsed = self._queue.get(timeout=max(0.05, timeout_s))
        except queue.Empty:
            raise McpClientError(
                f"the MCP server did not answer {method!r} within {timeout_s}s"
            ) from None
        if kind == "eof":
            raise McpClientError(f"the MCP server closed its stdout before answering {method!r}")
        if not isinstance(parsed, dict):
            raise McpClientError(f"the MCP server sent a non-object line for {method!r}")
        if parsed.get("id") != request_id:
            raise McpClientError(
                f"the MCP server sent an unexpected message while {method!r} was pending",
                detail=json.dumps(parsed)[:2000],
            )
        if parsed.get("error"):
            err = parsed["error"]
            raise McpClientError(
                f"the MCP server returned an error for {method!r}: {err.get('message', err)}",
                detail=json.dumps(err)[:2000],
            )
        return parsed

    def _request(self, method: str, params, timeout_s: float) -> dict:
        request_id = self._next_id
        self._next_id += 1
        payload: dict[str, Any] = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not None:
            payload["params"] = params
        self._send(payload)
        return self._wait_response(request_id, method, timeout_s)

    def initialize(self, *, timeout_s: float = 30.0) -> dict:
        response = self._request(
            "initialize",
            {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "veritas-mcp-client", "version": "0.1"},
            },
            timeout_s,
        )
        result = response.get("result") or {}
        server_version = result.get("protocolVersion")
        if server_version != MCP_PROTOCOL_VERSION:
            raise McpClientError(
                f"the MCP server speaks protocol {server_version!r}; this client speaks {MCP_PROTOCOL_VERSION!r}"
            )
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return result

    def list_tools(self, *, timeout_s: float = 30.0) -> list:
        response = self._request("tools/list", {}, timeout_s)
        tools = (response.get("result") or {}).get("tools")
        if not isinstance(tools, list):
            raise McpClientError("the MCP server's tools/list response carries no tools list")
        return tools

    def call_tool(self, tool: str, arguments=None, *, timeout_s: float = 60.0) -> dict:
        response = self._request("tools/call", {"name": tool, "arguments": dict(arguments or {})}, timeout_s)
        result = response.get("result") or {}
        return {
            "content": result.get("content", []),
            "is_error": bool(result.get("isError", False)),
        }

    def close(self) -> None:
        """Terminate the server. KILL_ON_CLOSE: the process never outlives the client."""
        if self._closed:
            return
        self._closed = True
        try:
            if self._process.poll() is None:
                self._process.kill()
                try:
                    self._process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
        finally:
            for stream in (self._process.stdin, self._process.stdout, self._process.stderr):
                try:
                    if stream is not None:
                        stream.close()
                except Exception:  # noqa: BLE001 - shutdown must not raise
                    pass

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        self.close()
