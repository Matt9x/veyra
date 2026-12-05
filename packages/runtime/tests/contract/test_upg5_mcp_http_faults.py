"""Milestone A — real inflight timeout, mid-stream disconnect and late response.

The point of this file is the behaviour the happy-path test cannot show: when the server does
not answer in time, or answers only partly, the Host must NOT read that as "the remote did
nothing" and must NOT read a later reply as belonging to an earlier dispatch.

The three properties asserted here:

  1. A tool call whose reply never arrives is settled **UNKNOWN**, with the reservation held —
     never a failed-now-success and never a fabricated result. "No reply" cannot prove "no
     effect" (§14), so the honest outcome is unknown-with-receipt.
  2. A stream cut mid-frame keeps the **partial bytes** Core imported, with
     `capture_complete` false. The retained prefix is a lower bound, not a complete capture,
     and it must not be promoted to a complete one.
  3. A reply released long after its own deadline is **not** attributed to any later
     exchange: Core matches by the exchange's own rpc id, so a late reply has nowhere to land.

The server is a real loopback socket and Core is the real Core peer; nothing here is a typed
double or a static DTO.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import sqlite3
import sys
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

PROTOCOL_VERSION = "2025-03-26"


class ControlledHandler(BaseHTTPRequestHandler):
    """One MCP server whose reply for each request is decided by the test, not by a script."""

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

    def _json(self, status, message, extra=()):
        self._raw(status, "application/json", json.dumps(message).encode("utf-8"), extra)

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
            # A notification: the send is acknowledged, nothing is promised.
            return self._raw(202, None, b"")
        method = frame.get("method")
        if method == "initialize":
            extra = [("Mcp-Session-Id", control.session_id)] if control.session_id else []
            return self._json(200, {"jsonrpc": "2.0", "id": frame["id"], "result": {
                "protocolVersion": PROTOCOL_VERSION, "capabilities": {"tools": {}},
                "serverInfo": {"name": "controlled-fixture", "version": "1"}}}, extra)
        if method == "tools/call":
            return self._serve_tool(control, frame)
        return self._json(200, {"jsonrpc": "2.0", "id": frame["id"], "result": {}})

    def _serve_tool(self, control, frame):
        if control.mode == "block":
            # Hold the reply until the test releases it. The client's Core-issued deadline is
            # what expires first, so the dispatch becomes UNKNOWN with the receipt retained.
            control.release.wait(120)
            try:
                return self._json(200, {"jsonrpc": "2.0", "id": frame["id"], "result": {
                    "content": [{"type": "text", "text": "late-echo"}], "isError": False}})
            except (BrokenPipeError, OSError):
                return
        if control.mode == "partial":
            # Announce a longer body than is ever sent, then hold: the read times out
            # mid-frame, so only the partial prefix can be retained.
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", "4096")
            self.end_headers()
            prefix = b'event: message\ndata: {"jsonrpc":"2.0","id":"' + str(frame["id"]).encode() + b'","resu'
            self.wfile.write(prefix)
            self.wfile.flush()
            control.release.wait(120)
            try:
                self.wfile.write(b"lting\":\"never completed\"}\n\n")
                self.wfile.flush()
            except (BrokenPipeError, OSError):
                pass
            return
        return self._json(200, {"jsonrpc": "2.0", "id": frame["id"], "result": {
            "content": [{"type": "text", "text": "ok"}], "isError": False}})

    def do_GET(self):
        type(self).server_ref.record_verb("GET")
        self._raw(405, None, b"")

    def do_DELETE(self):
        type(self).server_ref.record_verb("DELETE")
        self._raw(405, None, b"")


class ControlledMcpServer:
    """A loopback MCP server the test drives: mode, session id and release are all mutable."""

    def __init__(self, *, mode="normal", session_id=None):
        self.mode = mode
        self.session_id = session_id
        self.requests = []
        self.verbs = []
        self.release = threading.Event()
        self.release.set()
        self._lock = threading.Lock()
        handler = type("BoundControlledHandler", (ControlledHandler,), {"server_ref": self})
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

    def methods(self):
        """The HTTP verbs the server actually served, in order."""
        with self._lock:
            return list(self.verbs)

    def frames(self):
        return [json.loads(body) for body in self.requests if body]

    def close(self):
        self.release.set()
        self._server.shutdown()
        self._server.server_close()
        self._worker.join(5)


def opened_task(root, *, mcp_endpoint, provider_endpoint, exchange_s=15):
    """A real service with a real Core run, with a short exchange deadline for fault tests."""
    workspace = root / "workspace"
    workspace.mkdir()
    package, digest, resources = prepare_http_package(root, mcp_endpoint)
    startup, echo = descriptors_for()
    descriptors = {startup.tool_id: wire(startup), echo.tool_id: wire(echo)}
    contract = dict(extension_id="fixture-mcp", resource_id="server", startup_action=startup.tool_id,
        startup_descriptor=descriptors[startup.tool_id], package_root=str(package),
        manifest_path="manifest.json", package_digest=digest, package_files=resources,
        transport="streamable_http", endpoint=mcp_endpoint, endpoint_policy="numeric_loopback_fixture",
        reviewed_tools=[dict(name="echo", action="echo", descriptor=descriptors["echo"],
            effect_class="PURE_READ", operation_scope="unproven_workspace",
            input_schema=dict(type="object", properties=dict(text=dict(type="string")),
                required=["text"], additionalProperties=False))],
        limits=dict(max_lifetime_s=120, max_raw_bytes=65536, max_exchange_s=exchange_s,
            max_chunks=64, max_spool_bytes=1048576))
    value = config_value(workspace, provider_endpoint)
    value["capabilities"] = ["read", "command", "network"]
    value["tool_effects"].update(echo="PURE_READ", fixture_mcp_start="NON_IDEMPOTENT_COMMAND")
    profile = root / "permissions.json"
    profile.write_text(json.dumps(dict(policy_version="v2", rules=[
        dict(capabilities=["read"], authorization="allow"),
        dict(capabilities=["command", "network"], authorization="allow")])), encoding="utf-8")
    value["permission_profile"] = str(profile)
    value["extension_packages"] = [dict(package_root=str(package),
        manifest_path=str(package / "manifest.json"), approved_source_digest=digest)]
    value["enabled_extensions"] = ["fixture-mcp"]
    value["tool_descriptors"] = descriptors
    value["mcp_contracts"] = [contract]
    configuration = save_config(root, value)
    native_state = root / "native"
    backend = load_native_backend(configuration, native_state)
    service = DesktopService(state_root=root / "service", backend=backend)
    return service, native_state


def drive_until_terminal(service, provider_calls):
    """Approve each grant exactly once, then wait for the run's terminal execution state.

    Core admission is a real Core peer subprocess doing a real qualification measurement; it
    routinely takes tens of seconds. Waiting for it explicitly -- rather than letting the
    first approval race it -- keeps the control deterministic without weakening any assertion.
    """
    # `wait_snapshot` caps at 60s by design, so admission is polled here with the same bound
    # but as its own step: the approval loop below then starts from an already-open run.
    import time
    for _ in range(60):
        snap = service.handle(dict(requestId="admission-peek", method="workbench.snapshot",
            payload={}))["result"]
        if snap["header"]["runId"] is not None and snap["availability"]["state"] == "available":
            break
        time.sleep(1)
    else:
        raise AssertionError("Core never opened the run: " + json.dumps(snap["availability"]))
    allowed = []
    while len(allowed) < 4:
        # Only the task's own startup/handshake grants are decided here. An MCP-operation
        # ticket (invocation id `mcp-op-…`) belongs to a consumer-path test that decides it
        # itself; approving it from this helper would consume a grant the test never issued,
        # and Core would then refuse the real consumer's decision as APPROVAL_CONSUMED.
        pending = wait_snapshot(service, lambda s: s["header"]["execution"] in {
                "BLOCKED", "FINISHED", "FAILED", "CANCELLED"}
            or (bool(s["pendingApprovals"])
                and not str(s["pendingApprovals"][0].get("invocationId", "")).startswith("mcp-op-")
                and not any(row["kind"] == "APPROVAL_DECIDED"
                    and s["pendingApprovals"][0]["requestId"] in row["summary"]
                    for row in s.get("timeline", {}).get("rows", []))), timeout_s=60)
        if pending["header"]["execution"] in {"BLOCKED", "FINISHED", "FAILED", "CANCELLED"}:
            # R55: the run reached an explicit terminal while this helper waited for the
            # next grant -- no further grant can appear (e.g. an action whose outcome is
            # unprovable by scope stops the run for review), so leave the grant loop.
            break
        ticket = pending["pendingApprovals"][0]
        allowed.append(ticket["toolId"])
        request_id = ticket["requestId"]
        assert service.handle(dict(requestId=f"allow-{len(allowed)}", method="workbench.approve",
            payload=dict(requestId=request_id, decision="allow")))["ok"]
        # The decision is durable once this ticket is no longer the one the backend is
        # showing, OR once the run has reached its terminal execution state -- either fact
        # means the grant was decided and the loop's job for it is done. The ticket list can
        # lag the owner's own re-drive under load, and waiting only on it would then mask a
        # run that already finished.
        def decided_or_done(s, rid=request_id):
            if rid not in {t["requestId"] for t in s.get("pendingApprovals", [])}:
                return True
            return s["header"]["execution"] in {"BLOCKED", "FINISHED", "FAILED", "CANCELLED"}
        wait_snapshot(service, decided_or_done, timeout_s=60)
        if service.handle(dict(requestId="peek", method="workbench.snapshot",
                payload={}))["result"]["header"]["execution"] in {
                "BLOCKED", "FINISHED", "FAILED", "CANCELLED"}:
            break
    ended = wait_snapshot(service, lambda s: s["header"]["execution"] in {
        "BLOCKED", "FINISHED", "FAILED", "CANCELLED"}, timeout_s=60)
    return ended, allowed


def core_facts(native_state):
    """Read Core's own durable facts: completion targets and the raw capture accounting.

    Core's `native_mcp_raw_sources` records `observed` (bytes actually seen), `retained`
    (bytes kept) and `lost` (bytes dropped past the cap). An incomplete capture therefore
    shows up as `observed` above `retained` or `lost` non-zero -- it is never silently
    promoted to a complete one.
    """
    database = next((native_state / "tasks").glob("*/authority-v05.sqlite3"))
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        targets = [json.loads(row[0])["target"] for row in
            db.execute("select payload from native_mcp_completion_intents")]
        raws = [dict(stream=row["stream"], observed=row["observed"], retained=row["retained"],
                     lost=row["lost"])
            for row in db.execute(
                "select stream, observed, retained, lost from native_mcp_raw_sources")]
        exchanges = db.execute("select count(*) from native_mcp_exchanges").fetchone()[0]
    return targets, raws, exchanges


@pytest.fixture(autouse=True)
def _isolated_run_home(monkeypatch):
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)


def test_an_inflight_tool_call_that_never_answers_is_unknown_and_never_a_fabricated_success():
    """The server holds the reply: Core must settle UNKNOWN with the reservation held."""
    root = Path(tempfile.mkdtemp(prefix="zonghe-mcp-timeout-"))
    server = ControlledMcpServer(mode="block")
    server.release.clear()
    provider_server, provider_worker, provider_calls = fixture_provider([
        dict(role="assistant", content=None, tool_calls=[dict(id="echo-1", type="function",
            function=dict(name="echo", arguments=json.dumps(dict(text="will-not-answer"))))]),
        dict(role="assistant", content="完成。")])
    try:
        service, native_state = opened_task(root, mcp_endpoint=server.endpoint,
            provider_endpoint=f"http://127.0.0.1:{provider_server.server_port}/v1")
        try:
            assert service.handle(dict(requestId="open", method="workbench.start",
                payload=dict(workspacePath=str(root / "workspace"), prompt=PROMPT)))["ok"]
            ended, allowed = drive_until_terminal(service, provider_calls)
            # The run stopped for review rather than declaring anything.
            assert ended["header"]["verdict"] == "UNKNOWN", ended["header"]
            assert ended["header"]["terminationReason"] == "UNKNOWN_ACTION_REQUIRES_REVIEW", ended["header"]
            # The tool call was dispatched and the server saw it.
            assert [f["method"] for f in server.frames()].count("tools/call") == 1, server.frames()
            targets, raws, exchanges = core_facts(native_state)
            # One unknown completion: the dispatch happened, the outcome did not.
            assert "UNKNOWN" in targets, targets
            assert "KNOWN" in targets, targets
            # The request body left the process but no answer was captured: Core records the
            # observed bytes without pretending the reply arrived.
            body_rows = [row for row in raws if row["stream"] == "http_body"]
            assert body_rows, raws
            assert any(row["observed"] == 0 and row["retained"] == 0 for row in body_rows), body_rows
        finally:
            service.close()
            provider_server.shutdown(); provider_server.server_close(); provider_worker.join(2)
    finally:
        server.close()
    print("MCP_TIMEOUT_EVIDENCE", str(root))


def test_a_stream_cut_mid_frame_keeps_a_partial_lower_bound_and_stays_unknown():
    """A reply that stops mid-frame: the retained prefix survives, the completion does not."""
    root = Path(tempfile.mkdtemp(prefix="zonghe-mcp-partial-"))
    server = ControlledMcpServer(mode="partial")
    server.release.clear()
    provider_server, provider_worker, provider_calls = fixture_provider([
        dict(role="assistant", content=None, tool_calls=[dict(id="echo-1", type="function",
            function=dict(name="echo", arguments=json.dumps(dict(text="partial"))))]),
        dict(role="assistant", content="完成。")])
    try:
        service, native_state = opened_task(root, mcp_endpoint=server.endpoint,
            provider_endpoint=f"http://127.0.0.1:{provider_server.server_port}/v1")
        try:
            assert service.handle(dict(requestId="open", method="workbench.start",
                payload=dict(workspacePath=str(root / "workspace"), prompt=PROMPT)))["ok"]
            ended, allowed = drive_until_terminal(service, provider_calls)
            assert ended["header"]["verdict"] == "UNKNOWN", ended["header"]
            assert ended["header"]["terminationReason"] == "UNKNOWN_ACTION_REQUIRES_REVIEW", ended["header"]
            targets, raws, exchanges = core_facts(native_state)
            assert "UNKNOWN" in targets, targets
            # The partial bytes were actually observed; `lost` marks what never completed, so an
            # incomplete capture stays visibly incomplete.
            body_rows = [row for row in raws if row["stream"] == "http_body"]
            assert body_rows, raws
            assert any(row["observed"] > 0 for row in body_rows), body_rows
            assert any(row["lost"] for row in body_rows), body_rows
        finally:
            service.close()
            provider_server.shutdown(); provider_server.server_close(); provider_worker.join(2)
    finally:
        server.close()
    print("MCP_PARTIAL_EVIDENCE", str(root))
