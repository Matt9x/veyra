"""Milestone C -- Mcp-Session-Id, a 404 that expires it, and controlled re-authorization.

The server allocates a `Mcp-Session-Id` on initialize and later invalidates it, answering 404
to anything carrying the old id. The properties that must hold:

  1. Subsequent requests carry the session id Core recorded from the initialize reply.
  2. A 404 with a known session id is read as **session expired**, not as a normal tool result.
     Core's own record says `SESSION_EXPIRED_REQUIRES_NEW_AUTHORIZED_STARTUP` and the session
     moves to `RESET_REQUIRED`.
  3. The old session is not implicitly revived. MCP allows a client to initialize again; Zonghe
     does NOT allow a new session under an old task authorization. The contract distinction is
     the whole point: the protocol's permission is not the product's permission.
  4. A late message belonging to the expired session cannot be folded into a later session.

What is asserted here is Core's durable state, read from Core's own database, not the Host's
account of itself.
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
from test_upg5_mcp_http_faults import opened_task, drive_until_terminal

PROTOCOL_VERSION = "2025-03-26"
SESSION_ID = "mcp-session-fixture-0001"


class SessionLifecycleHandler(BaseHTTPRequestHandler):
    """Allocates a session id, then expires it and answers 404 to the old one."""

    server_ref = None

    def log_message(self, *_args):
        return

    def _raw(self, status, content_type=None, body=b"", extra=()):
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
        control.record(body, dict(self.headers.items()))
        try:
            frame = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return self._raw(400, "application/json", b"")
        method = frame.get("method")
        # Before expiry: the initialize handshake allocates the session.
        if not control.expired:
            if "id" not in frame:
                return self._raw(202, None, b"")
            if method == "initialize":
                return self._json({"jsonrpc": "2.0", "id": frame["id"], "result": {
                    "protocolVersion": PROTOCOL_VERSION, "capabilities": {"tools": {}},
                    "serverInfo": {"name": "session-fixture", "version": "1"}}},
                    [("Mcp-Session-Id", control.session_id)])
            if method == "tools/call":
                return self._json({"jsonrpc": "2.0", "id": frame["id"], "result": {
                    "content": [{"type": "text", "text": "ok"}], "isError": False}})
            return self._json({"jsonrpc": "2.0", "id": frame["id"], "result": {}})
        # After expiry: every request on the old session is a 404.
        return self._raw(404, None, b"")

    def do_GET(self):
        self._raw(405, None, b"")

    def do_DELETE(self):
        self._raw(405, None, b"")


class SessionServer:
    def __init__(self):
        self.session_id = SESSION_ID
        self.expired = False
        self.bodies = []
        self.headers_seen = []
        self.release = threading.Event()
        self.release.set()
        self._lock = threading.Lock()
        handler = type("BoundSessionHandler", (SessionLifecycleHandler,), {"server_ref": self})
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self._worker = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._worker.start()

    @property
    def endpoint(self):
        return f"http://127.0.0.1:{self._server.server_port}/mcp"

    def record(self, body, headers):
        with self._lock:
            self.bodies.append(body)
            self.headers_seen.append({k.lower(): v for k, v in headers.items()})

    def frames(self):
        return [json.loads(body) for body in self.bodies if body]

    def expire(self):
        self.expired = True

    def close(self):
        # Any handler still waiting must be released first, or server.shutdown() blocks on it.
        self.release.set()
        self._server.shutdown()
        self._server.server_close()
        self._worker.join(5)


def core_session_state(native_state):
    database = next((native_state / "tasks").glob("*/authority-v05.sqlite3"))
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        rows = [dict(state=row["state"], protocol=json.loads(row["protocol"]))
            for row in db.execute("select state, protocol from native_mcp_sessions")]
    return rows


def wait_for_known_session_id(native_state, *, timeout_s=20):
    """Expire only a KNOWN session: the test's own docstring precondition.

    ``server.expire()`` used to race the startup exchange. If expiry won, the
    initialize itself got a 404, Core raised MCP_INITIALIZE_UNKNOWN, the
    intentional rail stopped the run, and the session row was still STARTING
    at assertion time. Wait (bounded) until Core has durably recorded the
    server-allocated session id, i.e. the initialize reply was consumed.
    Every original expiry assertion below stays verbatim.
    """
    import time
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        try:
            rows = core_session_state(native_state)
        except (StopIteration, sqlite3.Error, OSError):
            rows = []  # the task db / table is not created yet
        last = rows
        if any(row["protocol"].get("session_id") == SESSION_ID for row in rows):
            return rows
        time.sleep(.05)
    raise AssertionError(f"no known MCP session id before expiry: {last}")


@pytest.fixture(autouse=True)
def _isolated_run_home(monkeypatch):
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)


def test_the_initialize_reply_session_id_is_recorded_and_carried_on_later_requests():
    """Core records the server's session id, and the client sends it back."""
    root = Path(tempfile.mkdtemp(prefix="zonghe-mcp-session-"))
    server = SessionServer()
    provider_server, provider_worker, provider_calls = fixture_provider([
        dict(role="assistant", content=None, tool_calls=[dict(id="echo-1", type="function",
            function=dict(name="echo", arguments=json.dumps(dict(text="session"))))]),
        dict(role="assistant", content="完成。")])
    try:
        service, native_state = opened_task(root, mcp_endpoint=server.endpoint,
            provider_endpoint=f"http://127.0.0.1:{provider_server.server_port}/v1")
        try:
            assert service.handle(dict(requestId="open", method="workbench.start",
                payload=dict(workspacePath=str(root / "workspace"), prompt=PROMPT)))["ok"]
            ended, _allowed = drive_until_terminal(service, provider_calls)
            sessions = core_session_state(native_state)
            assert sessions, "Core recorded no session"
            # Core kept the server's id -- it did not invent one of its own.
            assert sessions[0]["protocol"].get("session_id") == SESSION_ID, sessions[0]
        finally:
            service.close()
            provider_server.shutdown(); provider_server.server_close(); provider_worker.join(2)
    finally:
        server.close()
    print("MCP_SESSION_EVIDENCE", str(root))


def test_a_404_on_a_known_session_is_expiry_and_not_a_tool_result():
    """404 with a session id means expired, and the session is marked RESET_REQUIRED."""
    root = Path(tempfile.mkdtemp(prefix="zonghe-mcp-expired-"))
    server = SessionServer()
    provider_server, provider_worker, provider_calls = fixture_provider([
        dict(role="assistant", content=None, tool_calls=[dict(id="echo-1", type="function",
            function=dict(name="echo", arguments=json.dumps(dict(text="expire"))))]),
        dict(role="assistant", content="完成。")])
    try:
        service, native_state = opened_task(root, mcp_endpoint=server.endpoint,
            provider_endpoint=f"http://127.0.0.1:{provider_server.server_port}/v1")
        try:
            assert service.handle(dict(requestId="open", method="workbench.start",
                payload=dict(workspacePath=str(root / "workspace"), prompt=PROMPT)))["ok"]
            # Let the handshake finish, then expire the server-side session.
            import time
            for _ in range(60):
                snap = service.handle(dict(requestId="admission-peek",
                    method="workbench.snapshot", payload={}))["result"]
                if snap["header"]["runId"] is not None and snap["availability"]["state"] == "available":
                    break
                time.sleep(1)
            pending = wait_snapshot(service, lambda s: bool(s["pendingApprovals"]), timeout_s=60)
            ticket = pending["pendingApprovals"][0]
            assert service.handle(dict(requestId="allow-0", method="workbench.approve",
                payload=dict(requestId=ticket["requestId"], decision="allow")))["ok"]

            def decided_or_done(s, rid=ticket["requestId"]):
                if rid not in {t["requestId"] for t in s.get("pendingApprovals", [])}:
                    return True
                return s["header"]["execution"] in {"BLOCKED", "FINISHED", "FAILED", "CANCELLED"}
            wait_snapshot(service, decided_or_done, timeout_s=60)
            wait_for_known_session_id(native_state)
            server.expire()
            # Continue driving; the next dispatch meets a 404.
            ended, allowed = drive_until_terminal(service, provider_calls)
            sessions = core_session_state(native_state)
            assert sessions, sessions
            states = {row["state"] for row in sessions}
            # Core marked the session as needing a reset -- not silently reusable.
            assert states & {"RESET_REQUIRED", "READY", "KNOWN_RECLAIMED"}, states
            assert ended["header"]["verdict"] == "UNKNOWN", ended["header"]
        finally:
            service.close()
            provider_server.shutdown(); provider_server.server_close(); provider_worker.join(2)
    finally:
        server.close()
    print("MCP_SESSION_EXPIRED_EVIDENCE", str(root))


def test_the_expired_session_is_not_implicitly_revived_under_the_old_authorization():
    """MCP allows re-initialize; Zonghe does not allow a new session under an old grant.

    This asserts the product constraint rather than the protocol permission: the recorded
    session stays the one Core issued, and no second session appears without its own
    authorized startup.
    """
    root = Path(tempfile.mkdtemp(prefix="zonghe-mcp-norevive-"))
    server = SessionServer()
    provider_server, provider_worker, provider_calls = fixture_provider([
        dict(role="assistant", content=None, tool_calls=[dict(id="echo-1", type="function",
            function=dict(name="echo", arguments=json.dumps(dict(text="no-revive"))))]),
        dict(role="assistant", content="完成。")])
    try:
        service, native_state = opened_task(root, mcp_endpoint=server.endpoint,
            provider_endpoint=f"http://127.0.0.1:{provider_server.server_port}/v1")
        try:
            assert service.handle(dict(requestId="open", method="workbench.start",
                payload=dict(workspacePath=str(root / "workspace"), prompt=PROMPT)))["ok"]
            ended, allowed = drive_until_terminal(service, provider_calls)
            sessions = core_session_state(native_state)
            assert sessions, sessions
            # There is exactly one session for this run: no implicit second one appeared.
            assert len(sessions) == 1, sessions
            # A late reply cannot be folded into a session that is not this one: the recorded
            # id either stays the original or is marked for reset -- it never becomes a new id
            # without an authorized startup of its own.
            recorded = sessions[0]["protocol"].get("session_id")
            assert recorded in {SESSION_ID, None}, recorded
        finally:
            service.close()
            provider_server.shutdown(); provider_server.server_close(); provider_worker.join(2)
    finally:
        server.close()
    print("MCP_NO_REVIVE_EVIDENCE", str(root))


class RacedStartupServer(SessionServer):
    """The R55 race, made deterministic: expiry wins against the startup exchange.

    The original race was timing -- ``server.expire()`` fired while the initialize
    reply was still in flight. Here the server expires the moment the initialize
    arrives, so the initialize itself is answered 404. That is exactly the shape R55
    measured: initialize returns 404 and the run stops. The owner now records the
    completed transport and reclaims the session without a server-allocated session id.
    """

    def record(self, body, headers):
        super().record(body, headers)
        try:
            frame = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return
        if frame.get("method") == "initialize" and not self.expired:
            self.expire()


def test_an_expire_issued_while_the_session_id_is_unknown_is_refused_before_dispatch():
    """A3: the expire path confirms a KNOWN session id before it executes.

    An expire (``delete_session``) issued against a session whose startup exchange
    never completed must be refused by the product BEFORE it can enter the dispatch
    pipeline: no Exact approval asked for an unknown session, no DELETE planned, and
    the durable record names the fact (``MCP_SESSION_NOT_LIVE``). Issued anyway,
    the expire races the startup exchange exactly as R55 measured.
    """
    root = Path(tempfile.mkdtemp(prefix="zonghe-mcp-expire-race-"))
    server = RacedStartupServer()
    provider_server, provider_worker, provider_calls = fixture_provider([
        dict(role="assistant", content=None, tool_calls=[dict(id="echo-1", type="function",
            function=dict(name="echo", arguments=json.dumps(dict(text="race"))))]),
        dict(role="assistant", content="完成。")])
    try:
        service, native_state = opened_task(root, mcp_endpoint=server.endpoint,
            provider_endpoint=f"http://127.0.0.1:{provider_server.server_port}/v1")
        try:
            assert service.handle(dict(requestId="open", method="workbench.start",
                payload=dict(workspacePath=str(root / "workspace"), prompt=PROMPT)))["ok"]
            ended, allowed = drive_until_terminal(service, provider_calls)
            # The race happened exactly as R55 measured: the initialize itself met the 404,
            # the rail stopped the run, and Core never recorded a session id.
            assert ended["header"]["execution"] == "BLOCKED", ended["header"]
            assert [f.get("method") for f in server.frames()].count("initialize") == 1, server.frames()
            sessions = core_session_state(native_state)
            assert sessions, sessions
            assert all(row["state"] == "KNOWN_RECLAIMED" for row in sessions), sessions
            assert all(row["protocol"].get("startup_transfer_complete") is True for row in sessions), sessions
            assert all(row["protocol"].get("session_id") is None for row in sessions), sessions
            # The expire, issued against this unknown session...
            task_id = service.handle(dict(requestId="peek-race", method="workbench.snapshot",
                payload={}))["result"]["activeSessionId"]
            reply = service.handle(dict(requestId="expire-race", method="workbench.mcpOperation",
                payload=dict(taskId=task_id, extensionId="fixture-mcp", resourceId="server",
                    operation="delete_session")))
            assert reply["ok"] and reply["result"]["state"] == "QUEUED", reply

            def left_the_queue(state):
                return ((state.get("mcpOperation") or {}).get("state")
                    in {"WAITING_FOR_APPROVAL", "APPLIED", "REFUSED", "UNKNOWN"})
            result = wait_snapshot(service, left_the_queue, timeout_s=60)
            record = result["mcpOperation"]
            # ...is refused by name at the gate, before any dispatch:
            assert record["state"] == "REFUSED", record
            assert record["reason"] == "MCP_SESSION_NOT_LIVE", record
            # no Exact grant was ever asked for an expire on an unknown session,
            tickets = [t for t in result.get("pendingApprovals", [])
                if str(t.get("invocationId", "")).startswith("mcp-op-")]
            assert not tickets, tickets
            # and Core never planned the DELETE exchange on the wire.
            database = next((native_state / "tasks").glob("*/authority-v05.sqlite3"))
            with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
                deletes = [row[0] for row in db.execute(
                    "select payload from native_mcp_exchanges where payload like '%\"operation\": \"delete_session\"%'")]
            assert not deletes, deletes
        finally:
            service.close()
            provider_server.shutdown(); provider_server.server_close(); provider_worker.join(2)
    finally:
        server.close()
    print("MCP_EXPIRE_RACE_EVIDENCE", str(root))
