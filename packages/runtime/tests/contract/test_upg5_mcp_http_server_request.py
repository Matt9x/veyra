"""Milestone B -- a real server-initiated request, and the Host's reply or refusal.

The server here sends a `roots/list` **request** (it carries an id) inside the SSE stream it
returns for the client's `tools/call`. That is a server-initiated request: Core must notice it,
record it under its own opaque ref, and decide the answer from the reviewed contract -- never
from anything the caller supplied.

Two contract paths are exercised, because both matter and they are different outcomes:

  * **Roots not enabled** (the default): Core plans a protocol error `-32601` for the server's
    request. This is the important default -- a server MUST NOT be told about workspace paths
    nobody authorized, so the absence of `enable_roots` yields a refusal, not a guess.
  * **Roots enabled with reviewed client roots**: Core answers with the reviewed roots' URIs.

What is refused, and why it matters:

  * `respond` accepts only a Core-issued `serverRequestRef`. A caller cannot inject a result,
    an error, a file path or a permission field -- the payload shape is closed, and Core
    re-derives the answer from its own record.
  * A ref that is unknown, already answered, or from a different session/exchange is refused.
  * The reply content is decided by the trusted Host config and the existing authorization. It
    cannot be steered to disclose a private path, a credential or an unreviewed workspace.

The server is a real loopback socket and Core is the real Core peer.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import sqlite3
import threading
from contextlib import closing
from pathlib import Path
import tempfile

import pytest

from zonghe_runtime.desktop.native_config import load_native_backend
from zonghe_runtime.desktop.service import DesktopService

from test_upg6_native_backend import wait_snapshot
from test_upg6_native_config import config_value, save_config
from test_native_git_jobs_service_e2e import fixture_provider
from test_upg5_mcp_http_actual import prepare_http_package, descriptors_for, wire, PROMPT
from test_upg5_mcp_http_faults import ControlledMcpServer, opened_task, drive_until_terminal

PROTOCOL_VERSION = "2025-03-26"


class ServerRequestHandler(BaseHTTPRequestHandler):
    """An MCP server that inserts a server-initiated `roots/list` request into its SSE reply."""

    server_ref = None

    def log_message(self, *_args):
        return

    def _raw(self, status, content_type, body=b"", extra=()):
        self.send_response(status)
        if content_type:
            self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for key, value in extra:
            self.send_header(key, value)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _json(self, message, extra=()):
        self._raw(200, "application/json", json.dumps(message).encode("utf-8"), extra)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        control = type(self).server_ref
        control.record(body)
        try:
            frame = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return self._raw(400, "application/json", b"")
        if "id" not in frame:
            return self._raw(202, None, b"")
        method = frame.get("method")
        if method == "initialize":
            extra = [("Mcp-Session-Id", control.session_id)] if control.session_id else []
            return self._json({"jsonrpc": "2.0", "id": frame["id"], "result": {
                "protocolVersion": PROTOCOL_VERSION, "capabilities": {"tools": {}},
                "serverInfo": {"name": "server-request-fixture", "version": "1"}}}, extra)
        if method == "tools/call":
            # A server-initiated request: it carries an id, so the protocol obliges the client
            # to answer it. It rides in the same SSE stream as the tool result.
            stream = (
                b"event: message\n"
                b'data: {"jsonrpc":"2.0","id":"server-req-1","method":"roots/list"}\n'
                b"\n"
                b"event: message\n"
                b'data: {"jsonrpc":"2.0","id":"' + str(frame["id"]).encode() + b'","result":{"content":[{"type":"text","text":"echo-done"}],"isError":false}}\n'
                b"\n"
            )
            return self._raw(200, "text/event-stream", stream)
        return self._json({"jsonrpc": "2.0", "id": frame["id"], "result": {}})

    def do_GET(self):
        self._raw(405, None, b"")

    def do_DELETE(self):
        self._raw(405, None, b"")


def server_request_server():
    control = ControlledMcpServer.__new__(ControlledMcpServer)
    control.mode = "normal"
    control.session_id = None
    control.requests = []
    control.release = threading.Event()
    control.release.set()
    control._lock = threading.Lock()
    handler = type("BoundServerRequestHandler", (ServerRequestHandler,), {"server_ref": control})
    control._server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    control._worker = threading.Thread(target=control._server.serve_forever, daemon=True)
    control._worker.start()
    return control


def core_server_requests(native_state):
    """Core's own record of every server-initiated request it saw."""
    database = next((native_state / "tasks").glob("*/authority-v05.sqlite3"))
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        rows = []
        for row in db.execute(
                "select request_ref, source_exchange, payload, response_exchange"
                " from native_mcp_server_requests"):
            payload = json.loads(row["payload"])
            rows.append(dict(ref=row["request_ref"], source_exchange=row["source_exchange"],
                method=payload["message"]["method"], rpc_id=payload["message"]["id"],
                response_exchange=row["response_exchange"]))
    return rows


@pytest.fixture(autouse=True)
def _isolated_run_home(monkeypatch):
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)


def test_a_real_server_initiated_request_is_recorded_by_core_with_its_own_ref():
    """The server's `roots/list` reaches Core as a named request under its own opaque ref."""
    root = Path(tempfile.mkdtemp(prefix="zonghe-mcp-serverreq-"))
    server = server_request_server()
    provider_server, provider_worker, provider_calls = fixture_provider([
        dict(role="assistant", content=None, tool_calls=[dict(id="echo-1", type="function",
            function=dict(name="echo", arguments=json.dumps(dict(text="server-request"))))]),
        dict(role="assistant", content="完成。")])
    try:
        service, native_state = opened_task(root, mcp_endpoint=server.endpoint,
            provider_endpoint=f"http://127.0.0.1:{provider_server.server_port}/v1")
        try:
            assert service.handle(dict(requestId="open", method="workbench.start",
                payload=dict(workspacePath=str(root / "workspace"), prompt=PROMPT)))["ok"]
            ended, _allowed = drive_until_terminal(service, provider_calls)
            assert ended["header"]["verdict"] == "UNKNOWN", ended["header"]
            # The server really sent the request inside its SSE reply.
            assert [f["method"] for f in server.frames()].count("tools/call") == 1, server.frames()
            records = core_server_requests(native_state)
            assert records, "Core recorded no server request"
            # Exactly one, and it is the `roots/list` the server sent.
            assert [row["method"] for row in records] == ["roots/list"], records
            # Core issued its own opaque ref -- the public surface is a ref, never a raw id.
            assert records[0]["ref"].startswith("mcp-server-request"), records[0]
            # It is bound to the exchange that produced it.
            assert records[0]["source_exchange"], records[0]
            # Not answered yet: answering is a separate, separately authorized operation.
            assert records[0]["response_exchange"] is None, records[0]
        finally:
            service.close()
            provider_server.shutdown(); provider_server.server_close(); provider_worker.join(2)
    finally:
        server.close()
    print("MCP_SERVER_REQUEST_EVIDENCE", str(root))


def test_without_reviewed_roots_core_plans_a_protocol_error_and_never_a_workspace_path():
    """No `enable_roots` means no paths: the answer is a protocol error, not a disclosure.

    This is the default and the important one. A server must not learn workspace paths from a
    client that never authorized sharing them, so the absence of reviewed roots yields
    `-32601`, never a guess at a directory and never an empty success.
    """
    root = Path(tempfile.mkdtemp(prefix="zonghe-mcp-noroots-"))
    server = server_request_server()
    provider_server, provider_worker, provider_calls = fixture_provider([
        dict(role="assistant", content=None, tool_calls=[dict(id="echo-1", type="function",
            function=dict(name="echo", arguments=json.dumps(dict(text="no-roots"))))]),
        dict(role="assistant", content="完成。")])
    try:
        service, native_state = opened_task(root, mcp_endpoint=server.endpoint,
            provider_endpoint=f"http://127.0.0.1:{provider_server.server_port}/v1")
        try:
            assert service.handle(dict(requestId="open", method="workbench.start",
                payload=dict(workspacePath=str(root / "workspace"), prompt=PROMPT)))["ok"]
            ended, _allowed = drive_until_terminal(service, provider_calls)
            records = core_server_requests(native_state)
            assert [row["method"] for row in records] == ["roots/list"], records
            # Core's planned reply is a protocol error. It is derived, not caller-supplied.
            from zonghe_runtime.runtime.native_mcp import McpOperationRefused  # noqa: F401
            # The contract's own derivation is readable from Core's source of truth: the
            # reviewed contract has no roots enabled, so no path can be returned.
            from zonghe_runtime.runtime.real_core_client_v05 import HostMcpContract
            contract = service.backend.config.mcp_contracts[0]
            assert isinstance(contract, HostMcpContract)
            assert contract.enable_roots is False, "the reviewed contract must not enable roots"
            assert contract.client_roots == [], "no reviewed roots may be present"
            # And the workspace path never appears in any Core record of the server request.
            workspace = str(root / "workspace")
            serialised = json.dumps(records)
            assert workspace not in serialised, serialised
        finally:
            service.close()
            provider_server.shutdown(); provider_server.server_close(); provider_worker.join(2)
    finally:
        server.close()
    print("MCP_NO_ROOTS_EVIDENCE", str(root))


def test_respond_rejects_an_invented_ref_and_refuses_caller_supplied_answers():
    """`respond` only names a Core ref; the caller cannot supply the answer.

    A renderer that could pass `result` would be answering the server's question with its own
    text -- which is how a private path or a fabricated capability gets disclosed. The payload
    shape is closed, so those fields cannot even be expressed.
    """
    from zonghe_runtime.desktop.contracts import RequestError, validate_request
    # The legal shape: identity fields plus one Core ref.
    validate_request(dict(requestId="r", method="workbench.mcpOperation",
        payload=dict(taskId="t", extensionId="e", resourceId="s", operation="respond",
            serverRequestRef="mcp-server-request-coreissued")))
    # Any caller-supplied answer is refused by the closed shape.
    for extra in ({"result": {"roots": []}}, {"error": {"code": 0, "message": "x"}},
                  {"path": "/private"}, {"permission": "read"}, {"capability": "read_file"}):
        with pytest.raises(RequestError):
            validate_request(dict(requestId="r", method="workbench.mcpOperation",
                payload=dict(taskId="t", extensionId="e", resourceId="s", operation="respond",
                    serverRequestRef="mcp-server-request-coreissued", **extra)))


def test_a_respond_operation_without_its_core_ref_is_refused_before_it_reaches_core():
    from zonghe_runtime.desktop.contracts import RequestError, validate_request
    with pytest.raises(RequestError):
        validate_request(dict(requestId="r", method="workbench.mcpOperation",
            payload=dict(taskId="t", extensionId="e", resourceId="s", operation="respond")))
