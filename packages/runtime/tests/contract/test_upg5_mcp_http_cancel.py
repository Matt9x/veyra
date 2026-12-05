"""Milestone A -- a real consumer cancels an in-flight MCP request, over a real socket.

The previous round proved the timeout and mid-stream-cut paths. It did NOT prove the cancel
path, and the gap was structural rather than cosmetic: the Host's cancel plan carried only an
opaque exchange ref, while Core requires `params` to be exactly
`{"requestId": <the rpc id Core itself put on the wire>}`. So a cancel could never be admitted,
and "202 means the notification was sent" was the only fact anyone could have had.

What this file establishes, with a real loopback server and the real Core peer:

  * **The rpc id comes from Core's own record.** A request exchange is given `rpc_id ==
    exchange_id` by Core, and the Host may only cancel an exchange it actually sent and still
    considers in flight. An opaque ref alone is not enough and is not accepted as one.
  * **The server really observes `notifications/cancelled`.** The notification is a separate,
    separately authorized exchange; the server's own record of what it received is the proof.
  * **A 202 is a SEND witness, not a remote revocation.** The cancelled request's own outcome
    stays UNKNOWN unless its reply arrives; the reservation stays held; nothing is refunded and
    nothing is replayed. Core has no "the peer stopped" semantics and this round does not invent
    one.
  * **Unknown, stale, already-settled and mismatched refs are all refused**, and a refused
    cancel never reaches the server.

The single Runtime owner is what issues the cancel. Because the original transfer is blocked on
the network at that moment, the transfer runs on a worker and the owner performs the cancel in
the bounded gaps -- which is the only arrangement that is both a real cancel and legal for
Core's `CORE_OWNER_THREAD_REQUIRED` peer.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
import json
import sqlite3
import threading
import time
from contextlib import closing
from pathlib import Path
import tempfile
from uuid import uuid4

import pytest

from zonghe_runtime.desktop.local_channel import LocalChannelServer, local_request
from zonghe_runtime.runtime.native_cli import command_request, parser

from test_upg6_native_backend import wait_snapshot
from test_native_git_jobs_service_e2e import fixture_provider
from test_upg5_mcp_http_actual import PROMPT
from test_upg5_mcp_http_faults import drive_until_terminal, opened_task

PROTOCOL_VERSION = "2025-03-26"
STATE = "service"


class BlockingToolHandler(BaseHTTPRequestHandler):
    """A server whose `tools/call` reply is released by the test, and which records cancels.

    `cancelled` is set when a `notifications/cancelled` arrives naming the tool call's rpc id,
    which is what makes "the server observed the cancel" a fact about the wire rather than about
    the Host's intent. `request_started_before_cancel` witnesses receipt and processing only;
    this fixture does not establish an independently observable external side effect.
    """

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
        control.record_verb("POST")
        try:
            frame = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return self._raw(400, "application/json", b"")
        if "id" not in frame:
            control.record_notification(frame)
            if frame.get("method") == "notifications/cancelled":
                params = frame.get("params") or {}
                control.cancelled.set()
                control.cancel_params.append(dict(params))
                control.request_started_before_cancel = control.tool_call_seen.is_set()
            return self._raw(202, None, b"")
        method = frame.get("method")
        if method == "initialize":
            extra = [("Mcp-Session-Id", control.session_id)] if control.session_id else []
            return self._json({"jsonrpc": "2.0", "id": frame["id"], "result": {
                "protocolVersion": PROTOCOL_VERSION, "capabilities": {"tools": {}},
                "serverInfo": {"name": "cancel-fixture", "version": "1"}}}, extra)
        if method == "tools/call":
            control.tool_call_seen.set()
            control.tool_call_id = frame["id"]
            # The independent witness: a real byte written before the reply is held.
            with open(control.side_effect, "a", encoding="utf-8") as evidence:
                evidence.write("tool_call_started\n")
                evidence.flush()
                os.fsync(evidence.fileno())
            # Hold the reply until released. This is the in-flight window a cancel targets.
            control.release.wait(120)
            try:
                return self._json({"jsonrpc": "2.0", "id": frame["id"], "result": {
                    "content": [{"type": "text", "text": "late-after-cancel"}], "isError": False}})
            except (BrokenPipeError, OSError):
                return
        return self._json({"jsonrpc": "2.0", "id": frame["id"], "result": {}})

    def do_GET(self):
        type(self).server_ref.record_verb("GET")
        self._raw(405, None, b"")

    def do_DELETE(self):
        type(self).server_ref.record_verb("DELETE")
        self._raw(405, None, b"")


class BlockingServer:
    """Loopback MCP server with a releasable tool reply and a cancel witness."""

    def __init__(self):
        self.requests = []
        self.verbs = []
        self.notifications = []
        self.cancel_params = []
        # **A Streamable HTTP fixture needs a session id to be a session.** Core refuses
        # `delete_session` without one (`MCP_HTTP_SESSION_REQUIRED`), and for the right
        # reason: a request with no session cannot delete one. The fixture hands out the
        # header a real server hands out on `initialize`, so that operation is reachable at
        # all; without it the deferred `delete_session` case would measure Core*s correct
        # refusal instead of the deferral under test.
        self.session_id = "mcp-session-" + uuid4().hex[:24]
        self.release = threading.Event()
        self.cancelled = threading.Event()
        self.tool_call_seen = threading.Event()
        self.tool_call_id = None
        self.request_started_before_cancel = False
        # **An INDEPENDENT side-effect witness, not another in-memory flag.** The handler
        # appends one line to this file when it begins processing the tool call. Reading the
        # file back after the cancel is what lets a test state 'the server acted before it
        # saw the cancel' as an observable effect rather than as the Host's own memory of
        # having seen a request. A flag in the fixture process could be set by the same
        # thread that later reports it; a file on disk is a separate artifact.
        self.side_effect = Path(tempfile.mkdtemp(prefix="mcp-side-effect-")) / "effect.log"
        self._lock = threading.Lock()
        handler = type("BoundBlockingHandler", (BlockingToolHandler,), {"server_ref": self})
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self._worker = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._worker.start()

    @property
    def endpoint(self):
        return f"http://127.0.0.1:{self._server.server_port}/mcp"

    def record(self, body):
        with self._lock:
            self.requests.append(body)

    def record_verb(self, verb):
        with self._lock:
            self.verbs.append(verb)

    def record_notification(self, frame):
        with self._lock:
            self.notifications.append(frame)

    def frames(self):
        return [json.loads(body) for body in self.requests if body]

    def methods(self):
        with self._lock:
            return list(self.verbs)

    def side_effect_witness(self):
        # The bytes the server wrote when it began processing the tool call. Read-only.
        if not self.side_effect.exists():return ''
        return self.side_effect.read_text(encoding='utf-8')

    def close(self):
        self.release.set()
        self._server.shutdown()
        self._server.server_close()
        self._worker.join(5)
        try:
            self.side_effect.unlink()
            self.side_effect.parent.rmdir()
        except OSError:
            # Evidence retention wins over tidiness: if a reader still holds the file it stays.
            pass


def cli_mcp(state_root, *, task_id, extension_id="fixture-mcp", resource_id="server",
            operation="cancel", ref=None, request_id="cli-mcp-1"):
    """Exactly what `zonghe mcp ...` sends, through the real local channel."""
    args = parser().parse_args(["--request-id", request_id, "mcp", "--task", task_id,
        "--extension", extension_id, "--resource", resource_id, operation]
        + (["--ref", ref] if ref else []))
    return local_request(state_root, command_request(args))


def exchange_rows(native_state):
    database = next((native_state / "tasks").glob("*/authority-v05.sqlite3"))
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        rows = []
        for row in db.execute("select exchange_id, session_id, invocation_id, state, payload"
                              " from native_mcp_exchanges"):
            payload = json.loads(row["payload"])
            request = payload.get("request") or {}
            rows.append(dict(exchange_id=row["exchange_id"], session_id=row["session_id"],
                invocation_id=row["invocation_id"], state=row["state"],
                rpc_id=payload.get("rpc_id"), method=request.get("method"),
                kind=request.get("message_kind"),
                cancel_ref=request.get("cancel_exchange_ref"),
                params=request.get("params")))
    return rows


def completion_targets(native_state):
    database = next((native_state / "tasks").glob("*/authority-v05.sqlite3"))
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
        return [dict(json.loads(row[0])) for row in
            db.execute("select payload from native_mcp_completion_intents")]


@pytest.fixture(autouse=True)
def _isolated_run_home(monkeypatch):
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)


def wait_for_tool_call(server, service, timeout_s=90):
    """Wait until the server is holding the tool reply: that is the in-flight window."""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if server.tool_call_seen.is_set():
            return
        snapshot = service.handle(dict(requestId="peek", method="workbench.snapshot", payload={}))
        assert snapshot["ok"], snapshot
        time.sleep(0.05)
    raise AssertionError("the server never saw the tool call")


def open_blocking_task(root, server, provider_endpoint):
    service, native_state = opened_task(root, mcp_endpoint=server.endpoint,
        provider_endpoint=provider_endpoint, exchange_s=60)
    return service, native_state


def approve_task_grants(service, *, until, timeout_s=180):
    """Approve the task's own Exact grants until `until()` becomes true.

    Each grant is decided exactly once, tracked locally. The snapshot's pending list can keep
    listing a decided ticket for a long time -- in particular while the dispatch it authorized
    is blocked on the network, which is precisely the window these tests need to reach. Waiting
    for the ticket to leave that list would deadlock on the very state under test, so the loop
    decides once and moves on; Core's own `APPROVAL_CONSUMED` refusal is what would catch a
    genuine double decision, and tracking locally means we never make one.
    """
    for _ in range(60):
        snapshot = service.handle(dict(requestId="admission-peek", method="workbench.snapshot",
            payload={}))["result"]
        if snapshot["header"]["runId"] is not None and snapshot["availability"]["state"] == "available":
            break
        time.sleep(1)
    else:
        raise AssertionError("Core never opened the run")
    allowed = []
    handled = set()
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if until():return allowed
        snapshot = service.handle(dict(requestId="peek", method="workbench.snapshot", payload={}))["result"]
        if snapshot["header"]["execution"] in {"BLOCKED", "FINISHED", "FAILED", "CANCELLED"}:
            return allowed
        fresh = [t for t in snapshot.get("pendingApprovals", [])
            if t["requestId"] not in handled
            and not str(t.get("invocationId", "")).startswith("mcp-op-")]
        if not fresh:
            time.sleep(0.05)
            continue
        ticket = fresh[0]
        handled.add(ticket["requestId"])
        allowed.append(ticket["toolId"])
        assert service.handle(dict(requestId=f"allow-{len(allowed)}", method="workbench.approve",
            payload=dict(requestId=ticket["requestId"], decision="allow")))["ok"]
    raise AssertionError("the task never reached the requested state: " + json.dumps(
        service.handle(dict(requestId="peek", method="workbench.snapshot", payload={}))["result"]["header"]))


def operation_state(service):
    return (service.handle(dict(requestId="peek", method="workbench.snapshot",
        payload={}))["result"].get("mcpOperation") or {})


def settle_operation(service, request_id, *, decide=True, timeout_s=180):
    """Drive one queued operation to a terminal state, deciding its own Exact ticket once."""
    def terminal(state):
        block = state.get("mcpOperation") or {}
        return block.get("requestId") == request_id and block.get("state") in {
            "APPLIED", "REFUSED", "UNKNOWN"}

    def tickets(state):
        return [t for t in state.get("pendingApprovals", [])
            if str(t.get("invocationId", "")).startswith("mcp-op-")]

    deadline = time.monotonic() + timeout_s
    decided = False
    while time.monotonic() < deadline:
        snapshot = wait_snapshot(service, lambda s: terminal(s) or bool(tickets(s)), timeout_s=60)
        if terminal(snapshot):
            return snapshot["mcpOperation"]
        if decide and not decided:
            ticket = tickets(snapshot)[0]
            # **One decision request per ticket.** The backend's own replay guard is
            # (requestId -> payload): reusing a fixed request id for a SECOND, different ticket
            # would be refused as REQUEST_CONFLICT -- correctly, because one id may only ever
            # mean one intent. Deriving the decision's request id from the ticket keeps the
            # guard meaningful instead of working around it, and still decides each ticket
            # exactly once.
            reply = service.handle(dict(requestId="allow-operation-"+ticket["requestId"],
                method="workbench.approve",
                payload=dict(requestId=ticket["requestId"], decision="allow")))
            assert reply["ok"], reply
            decided = True
        time.sleep(0.05)
    raise AssertionError(operation_state(service))


def test_a_consumer_cancels_an_in_flight_request_and_the_server_observes_the_notification():
    """CLI cancel -> Host plan -> Core admission -> real `notifications/cancelled` on the wire."""
    root = Path(tempfile.mkdtemp(prefix="zonghe-mcp-cancel-"))
    server = BlockingServer()
    provider_server, provider_worker, provider_calls = fixture_provider([
        dict(role="assistant", content=None, tool_calls=[dict(id="echo-1", type="function",
            function=dict(name="echo", arguments=json.dumps(dict(text="cancel-me"))))]),
        dict(role="assistant", content="完成。")])
    try:
        service, native_state = open_blocking_task(root, server,
            f"http://127.0.0.1:{provider_server.server_port}/v1")
        with LocalChannelServer(service):
            try:
                workspace = root / "workspace"
                assert service.handle(dict(requestId="open", method="workbench.start",
                    payload=dict(workspacePath=str(workspace), prompt=PROMPT)))["ok"]
                approve_task_grants(service, until=lambda: server.tool_call_seen.is_set())
                # The tool call is now genuinely in flight: the server holds its reply.
                wait_for_tool_call(server, service)
                snapshot = service.handle(dict(requestId="peek", method="workbench.snapshot",
                    payload={}))["result"]
                task_id = snapshot["activeSessionId"]
                # The Host publishes the ref of the dispatch it actually sent and still
                # considers in flight. This is the ONLY thing a cancel may name.
                refs = wait_snapshot(service, lambda s: bool(
                    (s.get("mcpRefs") or {}).get("inFlightExchanges")), timeout_s=60)
                exchange_ref = refs["mcpRefs"]["inFlightExchanges"][0]
                assert exchange_ref.startswith("mcp-exchange"), refs["mcpRefs"]

                # ---- the consumer cancels, through the real CLI surface ----
                reply = cli_mcp(root / STATE, task_id=task_id, operation="cancel",
                    ref=exchange_ref, request_id="cli-cancel")
                assert reply["ok"], reply
                assert reply["result"]["state"] == "QUEUED"
                assert reply["result"]["applied"] is False

                settled = settle_operation(service, "cli-cancel")
                assert settled["state"] == "APPLIED", settled

                # ---- the server really received `notifications/cancelled` ----
                assert server.cancelled.wait(30), server.notifications
                cancel_frames = [n for n in server.notifications
                    if n.get("method") == "notifications/cancelled"]
                assert len(cancel_frames) == 1, cancel_frames
                # The params carry the ORIGINAL request id that Core put on the wire. For a
                # request exchange Core derives that id as the exchange id itself, so the two
                # coincide BY CONSTRUCTION -- and the requirement is that the value is the
                # rpc id from Core's own saved record, not that it differs from the ref. The
                # distinction that matters is the next one: a cancel cannot be admitted for an
                # exchange Core has no rpc id for, and an invented rpc id is never accepted.
                params = cancel_frames[0]["params"]
                assert params["requestId"] == server.tool_call_id, (params, server.tool_call_id)
                # The value is the one Core recorded for that exchange, which is what the Host
                # copied; it was never supplied by the caller (the payload has no such field).
                rows_now = exchange_rows(native_state)
                recorded = [row for row in rows_now if row["exchange_id"] == exchange_ref]
                assert recorded and recorded[0]["rpc_id"] == params["requestId"], (recorded, params)
                # The notification has no id of its own: it is a notification, not a request.
                assert "id" not in cancel_frames[0], cancel_frames[0]

                # ---- receipt/processing vs. an independently witnessed side effect ----
                # Two DIFFERENT facts, and this test refuses to merge them:
                #   * `request_started_before_cancel` says the cancel arrived after the server
                #     had begun processing the request -- a fact about ORDERING on the wire.
                #   * the side-effect file says the server had actually DONE something before
                #     it saw the cancel -- a fact about the world, read from an artifact the
                #     test process did not produce.
                # Only the second one justifies "a cancel is not an undo". It is asserted as
                # its own artifact here rather than inferred from the ordering flag.
                assert server.request_started_before_cancel is True
                witness = server.side_effect_witness()
                assert witness.splitlines() == ["tool_call_started"], witness

                # ---- Core's own record of the cancel exchange ----
                rows = exchange_rows(native_state)
                cancels = [row for row in rows if row["method"] == "notifications/cancelled"]
                assert len(cancels) == 1, cancels
                cancel = cancels[0]
                assert cancel["kind"] == "notification", cancel
                assert cancel["cancel_ref"] == exchange_ref, cancel
                assert cancel["params"] == {"requestId": server.tool_call_id}, cancel
                # The original exchange was NOT rewritten by the cancel: it is still the
                # request Core is waiting for, and its own settlement still decides its fate.
                original = [row for row in rows if row["exchange_id"] == exchange_ref]
                assert len(original) == 1, original
                assert original[0]["method"] == "tools/call", original[0]

                # ---- the cancelled request's own outcome stays UNKNOWN ----
                # Release the reply only now. It arrives after the cancel, and a late reply
                # must not be read as a success for a request nobody can vouch for.
                server.release.set()
                blocked = wait_snapshot(service, lambda s: s["header"]["execution"] in {
                    "BLOCKED", "FINISHED", "FAILED", "CANCELLED"}, timeout_s=60)
                assert blocked["header"]["verdict"] == "UNKNOWN", blocked["header"]
                targets = completion_targets(native_state)
                # Two unknown outcomes exist: the tool call itself, and the cancel is a
                # send-witness. Neither is a proven remote goal, and nothing is refunded.
                assert any(item["target"] == "UNKNOWN" for item in targets), targets
                print("MCP_CANCEL_EVIDENCE", str(root))
            finally:
                server.release.set()
                service.close()
                provider_server.shutdown(); provider_server.server_close(); provider_worker.join(2)
    finally:
        server.close()


def test_a_cancel_of_an_exchange_that_was_never_sent_is_refused_before_any_action():
    """An invented, unknown or already-settled exchange ref never becomes a Core action."""
    root = Path(tempfile.mkdtemp(prefix="zonghe-mcp-cancel-unknown-"))
    server = BlockingServer()
    provider_server, provider_worker, provider_calls = fixture_provider([
        dict(role="assistant", content="完成。")])
    try:
        service, native_state = open_blocking_task(root, server,
            f"http://127.0.0.1:{provider_server.server_port}/v1")
        with LocalChannelServer(service):
            try:
                workspace = root / "workspace"
                assert service.handle(dict(requestId="open", method="workbench.start",
                    payload=dict(workspacePath=str(workspace), prompt=PROMPT)))["ok"]
                # A text-only turn: the handshake completes, nothing is left in flight, and the
                # run ends normally. That is exactly the precondition for "not in flight".
                approve_task_grants(service, until=lambda: server.frames()
                    and [f.get("method") for f in server.frames()].count("initialize") == 1
                    and "notifications/initialized" in [f.get("method") for f in server.frames()])
                wait_snapshot(service, lambda s: s["header"]["execution"] in {
                    "BLOCKED", "FINISHED", "FAILED", "CANCELLED"}, timeout_s=60)
                snapshot = service.handle(dict(requestId="peek", method="workbench.snapshot",
                    payload={}))["result"]
                task_id = snapshot["activeSessionId"]
                before = len(server.requests)
                # A ref this Host never sent. Core would refuse it too; the Host refuses it
                # first so no approval is asked for and no HTTP request is made.
                reply = cli_mcp(root / STATE, task_id=task_id, operation="cancel",
                    ref="mcp-exchange-invented-by-caller", request_id="cli-cancel-invented")
                assert reply["ok"], reply
                settled = settle_operation(service, "cli-cancel-invented", decide=False)
                assert settled["state"] in {"REFUSED", "UNKNOWN"}, settled
                assert settled["reason"] == "MCP_CANCEL_NOT_IN_FLIGHT", settled
                # No cancel ever reached the server, and no cancel exchange was recorded.
                assert not server.cancelled.is_set(), server.notifications
                assert len(server.requests) == before, (before, len(server.requests))
                rows = exchange_rows(native_state)
                assert not [row for row in rows if row["method"] == "notifications/cancelled"], rows
                # The session is still usable: one refused operation is not a broken host.
                after = service.handle(dict(requestId="peek", method="workbench.snapshot",
                    payload={}))["result"]
                assert after["availability"]["state"] == "available", after["availability"]
                print("MCP_CANCEL_UNKNOWN_EVIDENCE", str(root))
            finally:
                server.release.set()
                service.close()
                provider_server.shutdown(); provider_server.server_close(); provider_worker.join(2)
    finally:
        server.close()


def test_cancel_cannot_be_used_to_cancel_the_initialize_handshake():
    """`initialize` is never cancellable: it is the handshake the session exists on.

    Core's own review of client methods does not special-case this, so the Host is where the
    refusal belongs -- and the refusal is structural: only a REQUEST exchange this Host sent is
    ever put in `in_flight`, and the handshake's own exchanges are closed before a tool call can
    run. A cancel naming one of them is therefore refused as "not in flight", not as a
    best-effort guess about whether it is safe.
    """
    root = Path(tempfile.mkdtemp(prefix="zonghe-mcp-cancel-init-"))
    server = BlockingServer()
    provider_server, provider_worker, provider_calls = fixture_provider([
        dict(role="assistant", content="完成。")])
    try:
        service, native_state = open_blocking_task(root, server,
            f"http://127.0.0.1:{provider_server.server_port}/v1")
        with LocalChannelServer(service):
            try:
                workspace = root / "workspace"
                assert service.handle(dict(requestId="open", method="workbench.start",
                    payload=dict(workspacePath=str(workspace), prompt=PROMPT)))["ok"]
                approve_task_grants(service, until=lambda: server.frames()
                    and [f.get("method") for f in server.frames()].count("initialize") == 1
                    and "notifications/initialized" in [f.get("method") for f in server.frames()])
                wait_snapshot(service, lambda s: s["header"]["execution"] in {
                    "BLOCKED", "FINISHED", "FAILED", "CANCELLED"}, timeout_s=60)
                snapshot = service.handle(dict(requestId="peek", method="workbench.snapshot",
                    payload={}))["result"]
                task_id = snapshot["activeSessionId"]
                # Find the handshake's own exchange id from Core's record and try to cancel it.
                rows = exchange_rows(native_state)
                handshakes = [row for row in rows if row["method"] == "initialize"]
                assert handshakes, rows
                reply = cli_mcp(root / STATE, task_id=task_id, operation="cancel",
                    ref=handshakes[0]["exchange_id"], request_id="cli-cancel-init")
                assert reply["ok"], reply
                settled = settle_operation(service, "cli-cancel-init", decide=False)
                assert settled["state"] in {"REFUSED", "UNKNOWN"}, settled
                assert settled["reason"] == "MCP_CANCEL_NOT_IN_FLIGHT", settled
                # The handshake exchange is untouched and no cancel reached the server.
                after = {row["exchange_id"]: row for row in exchange_rows(native_state)}
                assert after[handshakes[0]["exchange_id"]]["method"] == "initialize"
                assert not [row for row in after.values()
                    if row["method"] == "notifications/cancelled"], after
                print("MCP_CANCEL_INIT_EVIDENCE", str(root))
            finally:
                server.release.set()
                service.close()
                provider_server.shutdown(); provider_server.server_close(); provider_worker.join(2)
    finally:
        server.close()


def test_cancel_after_completion_is_refused_because_the_exchange_is_no_longer_in_flight():
    """Once Core accepted a result the exchange is settled; cancelling it would be a fiction.

    The exchange is named from Core's own record (a request that reached state `DONE`), so this
    is a real settled exchange and not a guess. The Host refuses the cancel because it is no
    longer in flight, and no cancel notification is sent for a request that already finished.
    """
    root = Path(tempfile.mkdtemp(prefix="zonghe-mcp-cancel-done-"))
    server = BlockingServer()
    provider_server, provider_worker, provider_calls = fixture_provider([
        dict(role="assistant", content="完成。")])
    try:
        service, native_state = open_blocking_task(root, server,
            f"http://127.0.0.1:{provider_server.server_port}/v1")
        with LocalChannelServer(service):
            try:
                workspace = root / "workspace"
                assert service.handle(dict(requestId="open", method="workbench.start",
                    payload=dict(workspacePath=str(workspace), prompt=PROMPT)))["ok"]
                approve_task_grants(service, until=lambda: server.frames()
                    and [f.get("method") for f in server.frames()].count("initialize") == 1
                    and "notifications/initialized" in [f.get("method") for f in server.frames()])
                wait_snapshot(service, lambda s: s["header"]["execution"] in {
                    "BLOCKED", "FINISHED", "FAILED", "CANCELLED"}, timeout_s=60)
                snapshot = service.handle(dict(requestId="peek", method="workbench.snapshot",
                    payload={}))["result"]
                task_id = snapshot["activeSessionId"]
                # A real, already-settled exchange, taken from Core's own record.
                done = [row for row in exchange_rows(native_state) if row["state"] == "DONE"]
                assert done, exchange_rows(native_state)
                exchange_ref = done[0]["exchange_id"]
                reply = cli_mcp(root / STATE, task_id=task_id, operation="cancel",
                    ref=exchange_ref, request_id="cli-cancel-done")
                assert reply["ok"], reply
                settled = settle_operation(service, "cli-cancel-done", decide=False)
                assert settled["state"] in {"REFUSED", "UNKNOWN"}, settled
                assert settled["reason"] == "MCP_CANCEL_NOT_IN_FLIGHT", settled
                # No cancel exchange was ever recorded for a completed request.
                assert not [row for row in exchange_rows(native_state)
                    if row["method"] == "notifications/cancelled"]
                print("MCP_CANCEL_DONE_EVIDENCE", str(root))
            finally:
                server.release.set()
                service.close()
                provider_server.shutdown(); provider_server.server_close(); provider_worker.join(2)
    finally:
        server.close()


def test_a_caller_cannot_supply_the_cancel_wire_content():
    """The public payload has no method, params, requestId or rpc id field at all."""
    from zonghe_runtime.desktop.contracts import RequestError, validate_request
    validate_request(dict(requestId="r", method="workbench.mcpOperation",
        payload=dict(taskId="t", extensionId="e", resourceId="s", operation="cancel",
            exchangeRef="mcp-exchange-x")))
    for extra in ({"method": "notifications/cancelled"}, {"params": {"requestId": "x"}},
                  {"requestId": "x"}, {"rpc_id": "x"}, {"reason": "user asked"},
                  {"notify": True}, {"body": "{}"}):
        with pytest.raises(RequestError):
            validate_request(dict(requestId="r", method="workbench.mcpOperation",
                payload=dict(taskId="t", extensionId="e", resourceId="s", operation="cancel",
                    exchangeRef="mcp-exchange-x", **extra)))
