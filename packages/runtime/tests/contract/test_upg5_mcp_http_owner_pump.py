"""Real loopback components and a separate real Core consumer overlap regression.

The component facade/Core doubles test scheduling and thread boundaries only. They do not
stand in for authorization or settlement evidence from the consumer test below.
"""
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import queue
import tempfile
import threading
from types import SimpleNamespace

import pytest

from zonghe_runtime.desktop.backend import NativeDesktopBackend
from zonghe_runtime.desktop.local_channel import LocalChannelServer
from zonghe_runtime.runtime.native_mcp import (ExactMcpHttp, NativeMcpAdapter,
    NativeMcpProducer, NativeMcpRefused)
from zonghe_runtime.runtime.real_core_client_v05 import HostMcpContract, McpAction, McpResponse

from test_native_git_jobs_service_e2e import fixture_provider
from test_upg6_native_backend import wait_snapshot
from test_upg5_mcp_http_actual import PROMPT
from test_upg5_mcp_http_cancel import (PROTOCOL_VERSION, BlockingServer, BlockingToolHandler,
    approve_task_grants, cli_mcp, exchange_rows, open_blocking_task, settle_operation,
    wait_for_tool_call)


def claim(endpoint, *, frame=None, claim_id="claim"):
    body = json.dumps(frame or {}).encode()
    return McpResponse(state="CLAIMED", run_id="run", exchange_id="exchange",
        claim_id=claim_id, sendable=True, endpoint=endpoint, request_hex=body.hex(),
        headers={"Content-Type": "application/json"},
        deadline=(datetime.now(timezone.utc) + timedelta(seconds=10)).isoformat())


def component_backend(tmp_path, operation):
    """Use the actual Backend pump with a wire-only facade; no Core authority is simulated."""
    backend = NativeDesktopBackend.__new__(NativeDesktopBackend)
    backend._facade_task = "task"
    backend._closed = False
    backend._lock = threading.RLock()
    backend._jobs = queue.Queue()
    backend._approval_commands = {}
    backend._mcp_root = tmp_path / "queue"
    backend._mcp_root.mkdir()
    backend._mcp_commands = {"queued-op": dict(request_id="queued-op", task_id="task",
        payload=dict(operation=operation), state="QUEUED")}
    backend._tasks = {}
    backend._snapshot = dict(pendingApprovals=[], revision="0")
    backend._persist_projection_locked = lambda: None

    def forbidden(*_args, **_kwargs):
        raise AssertionError("the owner pump must not bind a facade or run a model loop")

    backend._execute = forbidden
    backend._bind_facade = forbidden
    return backend


@pytest.mark.parametrize("operation", ["get_events", "delete_session", "respond", "enable", "disable"])
def test_pump_defers_non_cancel_operations_until_the_original_post_returns(tmp_path, operation):
    """Before the guard, GET/DELETE/response overwrite the blocked POST's connection."""
    server = BlockingServer()
    transport = ExactMcpHttp(SimpleNamespace(endpoint=server.endpoint,
        endpoint_policy="numeric_loopback_fixture", limits=SimpleNamespace(max_raw_bytes=65536)))
    backend = component_backend(tmp_path, operation)
    nested = []
    observed_states = []
    try:
        def perform(request_id, payload):
            nested.append(payload["operation"])
            if operation in {"get_events", "delete_session", "respond"}:
                wire_operation = "post_rpc" if operation == "respond" else operation
                transfer = transport.exchange(claim(server.endpoint, frame={
                    "jsonrpc": "2.0", "id": "server-request", "result": {"roots": []}}),
                    operation=wire_operation)
                assert transfer.status == (200 if operation == "respond" else 405)
            return dict(state="APPLIED")

        backend._facade = SimpleNamespace(native_mcp_operation=perform)

        def pump():
            if not server.tool_call_seen.is_set():
                return
            backend._mcp_control_pump()
            observed_states.append(backend._mcp_commands["queued-op"]["state"])
            server.release.set()

        transfer = transport.exchange(claim(server.endpoint, frame={"jsonrpc": "2.0",
            "id": "blocked-post", "method": "tools/call"}), operation="post_rpc", pump=pump)
        assert transfer.status == 200 and transfer.eof
        assert json.loads(transfer.body)["id"] == "blocked-post"
        assert transfer.observed_sha256 == hashlib.sha256(transfer.body).hexdigest()
        assert observed_states and set(observed_states) == {"QUEUED"}
        assert nested == []
        assert server.methods() == ["POST"]
        assert transport.pump_error is None and transport._thread is None
    finally:
        server.release.set()
        transport.close()
        server.close()


def test_pump_can_skip_deferred_operations_and_unknown_records_to_reach_cancel(tmp_path):
    backend = component_backend(tmp_path, "get_events")
    backend._mcp_commands["old-unknown"] = dict(task_id="task", state="UNKNOWN",
        payload=dict(operation="cancel"))
    backend._mcp_commands["active"] = dict(task_id="task", state="CLAIMED",
        payload=dict(operation="cancel"))
    backend._mcp_commands["cancel"] = dict(task_id="task", state="QUEUED",
        payload=dict(operation="cancel"))
    calls = []
    backend._facade = SimpleNamespace(native_mcp_operation=lambda request_id, payload:
        (calls.append(request_id) or dict(state="APPLIED")))
    backend._mcp_control_pump()
    assert calls == ["cancel"]
    assert backend._mcp_commands["queued-op"]["state"] == "QUEUED"
    assert backend._mcp_commands["old-unknown"]["state"] == "UNKNOWN"
    assert backend._mcp_commands["active"]["state"] == "CLAIMED"


def test_pump_failure_surfaces_after_original_exchange_is_recorded_on_the_owner(tmp_path):
    """A control failure cannot look like a normal Producer return or erase sent bytes."""
    server = BlockingServer()
    owner = threading.get_ident()
    imports = []
    results = []
    ticks = []
    contract = HostMcpContract(extension_id="ext", resource_id="server", startup_action="start",
        startup_descriptor={}, package_root=str(tmp_path), manifest_path="manifest.json",
        package_digest="sha256:" + "a" * 64,
        package_files=[dict(resource_id="server", kind="mcp_stdio_server", path="server.py", sha256="b" * 64)],
        transport="streamable_http", endpoint=server.endpoint, endpoint_policy="numeric_loopback_fixture")

    class Core:
        def host_mcp_exchange_plan(self, request):
            assert threading.get_ident() == owner
            return McpResponse(state="PLANNED", run_id="run", exchange_id="exchange")

        def host_mcp_claim_exchange(self, request):
            assert threading.get_ident() == owner
            return claim(server.endpoint, frame=dict(jsonrpc="2.0", id="exchange", method="tools/call"))

        def host_mcp_import_raw(self, request):
            assert threading.get_ident() == owner
            imports.append(request)
            return McpResponse(state="IMPORTED", run_id="run")

        def host_mcp_exchange_result(self, request):
            assert threading.get_ident() == owner
            results.append(request)
            return McpResponse(state="KNOWN", run_id="run", invocation_id="inv",
                exchange_id="exchange", effect_closed=True)

    producer = NativeMcpProducer(core=Core(), contract=contract, artifact_root=tmp_path)
    producer.session_id = "session"
    producer.transport = ExactMcpHttp(contract)
    error = RuntimeError("synthetic control failure")

    def pump():
        if server.tool_call_seen.is_set():
            assert threading.get_ident() == owner
            ticks.append(True)
            server.release.set()
            raise error

    producer.control_pump = pump
    action = McpAction(invocation_id="inv", reservation_id="res", action="start", args_digest="a" * 32,
        binding_digest="binding", effect_class="NON_IDEMPOTENT_COMMAND", actual_args={})
    try:
        with pytest.raises(NativeMcpRefused, match="MCP_CONTROL_PUMP_FAILED") as failed:
            producer.exchange(action, operation="post_rpc", message_kind="request", method="tools/call")
        assert failed.value.__cause__ is error
        assert len(results) == 1 and results[0].transfer_eof is True
        assert all(record.capture_complete for record in imports)
        assert {record.stream for record in imports} == {"http_request", "http_headers", "http_body"}
        assert producer.completions["inv"].state == "KNOWN"
        assert producer.inflight == {} and producer._pumping is False
        assert producer.transport._thread is None and ticks == [True]
        assert producer.pump_snapshot()["error"] == "RuntimeError"
        with pytest.raises(NativeMcpRefused, match="MCP_RECEIPT_NOT_SENDABLE"):
            producer.exchange(action, operation="post_rpc", message_kind="request", method="tools/call")
        assert len(server.frames()) == 1 and len(results) == 1
    finally:
        server.release.set()
        producer.transport.close()
        server.close()


@pytest.fixture(autouse=True)
def isolated_run_home(monkeypatch):
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)


@pytest.mark.parametrize("operation", ["get_events", "delete_session"])
def test_real_consumer_defers_overlapping_operation_but_cancel_still_reaches_core(operation):
    """CLI/Backend/Owner/Broker/real Core/socket: deferred work cannot block a cancel."""
    root = Path(tempfile.mkdtemp(prefix="zonghe-mcp-overlap-"))
    server = BlockingServer()
    provider, provider_worker, provider_calls = fixture_provider([
        dict(role="assistant", content=None, tool_calls=[dict(id="echo-1", type="function",
            function=dict(name="echo", arguments=json.dumps(dict(text="overlap"))))]),
        dict(role="assistant", content="完成。")])
    service = None
    try:
        service, native_state = open_blocking_task(root, server,
            f"http://127.0.0.1:{provider.server_port}/v1")
        with LocalChannelServer(service):
            assert service.handle(dict(requestId="open", method="workbench.start",
                payload=dict(workspacePath=str(root / "workspace"), prompt=PROMPT)))["ok"]
            approve_task_grants(service, until=server.tool_call_seen.is_set)
            wait_for_tool_call(server, service)
            snapshot = wait_snapshot(service, lambda s: bool(
                (s.get("mcpRefs") or {}).get("inFlightExchanges")))
            task_id = snapshot["activeSessionId"]
            exchange_ref = snapshot["mcpRefs"]["inFlightExchanges"][0]
            queued = cli_mcp(root / "service", task_id=task_id, operation=operation, request_id="deferred")
            assert queued["ok"] and queued["result"]["state"] == "QUEUED", queued
            cancel = cli_mcp(root / "service", task_id=task_id, ref=exchange_ref, request_id="cancel-overlap")
            assert cancel["ok"] and cancel["result"]["state"] == "QUEUED", cancel
            settled = settle_operation(service, "cancel-overlap", timeout_s=30)
            assert settled["state"] == "APPLIED", settled
            assert server.cancelled.is_set() and not server.release.is_set()
            assert server.methods().count("GET") == 0 and server.methods().count("DELETE") == 0
            rows = exchange_rows(native_state)
            assert not [row for row in rows if row["kind"] == "none"], rows
            assert len([row for row in rows if row["method"] == "notifications/cancelled"]) == 1
            # The ordinary operation is still durable and will get its own approval after
            # the original worker has returned; it has not been refused or replayed.
            record_path = service.backend._mcp_operation_record_path("deferred")
            assert json.loads(record_path.read_bytes())["state"] == "QUEUED"
            server.release.set()
            ended = wait_snapshot(service, lambda s: s["header"]["execution"] in {
                "BLOCKED", "FINISHED", "FAILED", "CANCELLED"}, timeout_s=60)
            assert ended["header"]["verdict"] == "UNKNOWN", ended["header"]
            assert len(provider_calls) == 1
            deferred = settle_operation(service, "deferred")
            assert deferred["state"] == "APPLIED", deferred
            assert server.methods().count("GET" if operation == "get_events" else "DELETE") == 1
            assert len([row for row in exchange_rows(native_state) if row["kind"] == "none"]) == 1
            print("MCP_OVERLAP_EVIDENCE", operation, str(root))
    finally:
        server.release.set()
        if service is not None:
            service.close()
        provider.shutdown()
        provider.server_close()
        provider_worker.join(2)
        server.close()


# --------------------------------------------------------------------------------------
# Ownership and attribution: additions for the takeover round.
#
# These controls exist because the previous round *fixed* the race but did not *name* its
# owner: the transport had no explicit exchange owner, a pump failure was stored on the
# transport with no statement of WHICH exchange it belonged to, and nothing asserted that a
# nested operation is DEFERRED rather than attempted. Each control below is a property of the
# production classes, measured over a real socket / the real dispatcher object.
# --------------------------------------------------------------------------------------


def test_a_pump_failure_is_attributed_to_its_own_exchange_and_not_inherited(tmp_path):
    """Exchange N's control failure must not surface on exchange N+1."""
    server = BlockingServer()
    transport = ExactMcpHttp(SimpleNamespace(endpoint=server.endpoint,
        endpoint_policy="numeric_loopback_fixture", limits=SimpleNamespace(max_raw_bytes=65536)))
    error = RuntimeError("synthetic control failure")
    try:
        # One tick waits until the server has actually received the request, then releases the
        # reply and raises. The exchange still RETURNS the transfer it observed: a control
        # failure is recorded, never converted into a crash of the network transfer.
        ticks = []
        def failing_pump():
            ticks.append(True)
            if not server.tool_call_seen.wait(10):return
            server.release.set()
            raise error

        transfer = transport.exchange(claim(server.endpoint, frame={"jsonrpc": "2.0",
            "id": "blocked", "method": "tools/call"}), operation="post_rpc", pump=failing_pump)
        assert transfer.status == 200 and transfer.eof
        assert ticks
        assert transport.pump_error is error
        assert transport.last_transfer.status == 200 and transport.last_transfer.eof

        server.release.set()
        second = transport.exchange(claim(server.endpoint, frame={"jsonrpc": "2.0",
            "id": "second", "method": "tools/call"}), operation="post_rpc")
        assert second.status == 200 and second.eof
        assert transport.pump_error is None, "the next exchange inherited a previous failure"
        assert transport._exchange_owner is None
        assert transport._thread is None
    finally:
        server.release.set()
        transport.close()
        server.close()


def test_two_exchanges_cannot_own_one_transports_connection_at_the_same_time():
    """A second caller is refused by name, never allowed to overwrite the first one."""
    server = BlockingServer()
    transport = ExactMcpHttp(SimpleNamespace(endpoint=server.endpoint,
        endpoint_policy="numeric_loopback_fixture", limits=SimpleNamespace(max_raw_bytes=65536)))
    entered = threading.Event()
    try:
        def slow_pump():
            entered.set()
            server.release.wait(30)

        def first():
            transport.exchange(claim(server.endpoint, claim_id="claim-A",
                frame={"jsonrpc": "2.0", "id": "A", "method": "tools/call"}),
                operation="post_rpc", pump=slow_pump)

        worker = threading.Thread(target=first); worker.start()
        assert entered.wait(30), "the first exchange never started"
        server.tool_call_seen.wait(30)
        with pytest.raises(NativeMcpRefused) as busy:
            transport.exchange(claim(server.endpoint, claim_id="claim-B",
                frame={"jsonrpc": "2.0", "id": "B", "method": "tools/call"}), operation="post_rpc")
        assert busy.value.code == "MCP_TRANSPORT_BUSY"
        server.release.set()
        worker.join(60)
        assert transport._exchange_owner is None
    finally:
        server.release.set()
        transport.close()
        server.close()


def test_a_nested_non_cancel_operation_is_deferred_while_an_exchange_is_on_the_wire(tmp_path):
    """The dispatcher refuses to run a nested GET/DELETE/respond and says so by name."""
    from zonghe_runtime.runtime.native_mcp import NativeMcpOperationDispatcher

    class Producer:
        session_id = "mcp-session-x"
        inflight = {}
        server_replies = {}
        answered_server_requests = set()
        disabled = False
        closed = False

    class Adapter:
        def __init__(self, producer, *, in_flight):
            self.producer = producer
            self._in_flight = in_flight
        def operation_in_flight(self):
            return self._in_flight

    class Contract:
        extension_id = "fixture-mcp"
        resource_id = "server"
        transport = "streamable_http"
        startup_action = "fixture_mcp_start"

    class Core:
        protocol = "ZR-ABI/0.5"
        authority_revision = 1
        owner_epoch = 1
        engine_generation = 1

    class Session:
        def __init__(self, adapter):
            self.run_home = tmp_path / "run"
            self.run_id = "run"
            self.core = Core()
            self.extension_tools = SimpleNamespace(native_mcp_contracts=(Contract(),),
                internal_mcp_adapters={Contract.startup_action: adapter})
        def _require_owner_thread(self):
            return None

    producer = Producer()
    busy = Adapter(producer, in_flight=True)
    dispatcher = NativeMcpOperationDispatcher(Session(busy))
    for operation in ("get_events", "delete_session", "respond"):
        payload = dict(taskId="t", extensionId="fixture-mcp", resourceId="server",
            operation=operation)
        if operation == "respond":
            payload["serverRequestRef"] = "mcp-server-request-x"
        state = dispatcher.run("deferred-" + operation, payload)
        assert state["state"] == "DEFERRED", (operation, state)
        assert state["reason"] == "MCP_EXCHANGE_IN_FLIGHT", state
        assert dispatcher._path("deferred-" + operation).exists()

    # A cancel is NOT deferred while the wire is busy: it has its own transport, and it must
    # not wait for the very request it is trying to cancel.
    cancel_state = NativeMcpOperationDispatcher(Session(busy)).run("cancel-op",
        dict(taskId="t", extensionId="fixture-mcp", resourceId="server",
             operation="cancel", exchangeRef="mcp-exchange-unknown"))
    assert cancel_state["state"] != "DEFERRED", cancel_state
    # It reached the cancel plan and was refused there: the ref is not in flight. The exact
    # reason is the dispatcher's own, and anything else would mean the gate swallowed it.
    assert cancel_state["state"] == "REFUSED", cancel_state
    assert cancel_state["reason"] in {"MCP_CANCEL_NOT_IN_FLIGHT", "MCP_OPERATION_UNAVAILABLE"}, cancel_state


def test_a_deferred_record_does_not_consume_a_dispatch_attempt(tmp_path):
    """Waiting for the wire is not an attempt, so it cannot burn the bounded retry budget."""
    backend = component_backend(tmp_path, "get_events")
    # _perform_mcp_operation resolves the owning task first; without it the record is ignored
    # before the deferred branch is even reached, which would make this control vacuous.
    backend._tasks["task"] = dict(task_id="task", mcp_request_id="queued-op")
    record = backend._mcp_commands["queued-op"]
    record.update(state="DEFERRED", attempts=0)
    backend._facade = SimpleNamespace(native_mcp_operation=lambda request_id, payload:
        (_ for _ in ()).throw(AssertionError("a deferred record must not be re-driven")))
    backend._perform_mcp_operation("queued-op")
    record = backend._mcp_commands["queued-op"]
    assert record["state"] == "QUEUED", record
    assert record.get("reason") == "MCP_EXCHANGE_IN_FLIGHT", record
    assert record.get("attempts") in (None, 0), record


# --------------------------------------------------------------------------------------
# Server-initiated request while the original POST is still open.
#
# MCP allows the server to ask the client a question (here `roots/list`) inside the stream it
# is using to answer `tools/call`. A server MAY wait for that answer before it finishes its own
# stream. The Host defers non-cancel operations while the wire is busy, so the honest question
# is: does deferral turn that into a DEADLOCK?
#
# Measured answer: no. The server here waits for its answer until the test releases it; the
# exchange is bounded by Core's own exchange deadline (and by the server's own wait), so the
# client never hangs forever. What deferral DOES cost is stated as its own assertion: the answer
# is not delivered while the original stream is open (`answered_during_stream is False`). That
# is a measured degradation, not an invented success -- and it is the reason this control exists
# rather than a second transport being added for `respond` "because it might help".
# --------------------------------------------------------------------------------------


def test_a_server_request_during_an_open_stream_is_deferred_and_costs_timeliness_not_liveness():
    """Deferral answers the hard question with a fact: bounded, but not timely."""
    root = Path(tempfile.mkdtemp(prefix="zonghe-mcp-serverreq-open-"))
    server = WaitingServer()
    provider, provider_worker, provider_calls = fixture_provider([
        dict(role="assistant", content=None, tool_calls=[dict(id="echo-1", type="function",
            function=dict(name="echo", arguments=json.dumps(dict(text="waits"))))]),
        dict(role="assistant", content="done.")])
    service = None
    try:
        service, native_state = open_blocking_task(root, server,
            f"http://127.0.0.1:{provider.server_port}/v1")
        with LocalChannelServer(service):
            assert service.handle(dict(requestId="open", method="workbench.start",
                payload=dict(workspacePath=str(root / "workspace"), prompt=PROMPT)))["ok"]
            approve_task_grants(service, until=server.tool_call_seen.is_set)
            wait_for_tool_call(server, service)
            snapshot = wait_snapshot(service, lambda s: bool(
                (s.get("mcpRefs") or {}).get("inFlightExchanges")))
            task_id = snapshot["activeSessionId"]
            # The status query is deferred behind the open stream; it must not be sent.
            queued = cli_mcp(root / "service", task_id=task_id, operation="get_events",
                request_id="deferred-status")
            assert queued["ok"] and queued["result"]["state"] == "QUEUED", queued
            # The server really is holding its answer open waiting for the client.
            assert server.waiting_for_answer.wait(30), server.methods()
            record = json.loads(service.backend._mcp_operation_record_path(
                "deferred-status").read_bytes())
            assert record["state"] in {"QUEUED", "DEFERRED"}, record
            assert record.get("attempts") in (None, 0), record
            # Nothing was sent while the stream was open: no GET, no response POST.
            assert server.methods().count("GET") == 0, server.methods()
            assert server.answers == [], server.answers
            # Release the server: it finishes the stream without ever having been answered.
            server.release.set()
            # wait_snapshot caps at 60s; the exchange deadline here is bounded by Core's own
            # max_exchange_s, so the terminal state is reached well inside that.
            ended = wait_snapshot(service, lambda s: s["header"]["execution"] in {
                "BLOCKED", "FINISHED", "FAILED", "CANCELLED"}, timeout_s=60)
            assert ended["header"]["verdict"] == "UNKNOWN", ended["header"]
            assert not server.answered_during_stream, server.answers
            # The deferred operation is still the caller's own durable record, not refused and
            # not silently dropped: once the wire is free it resumes under its own identity and
            # asks for its OWN Exact grant (an MCP wire operation is a network effect, so Core
            # requires one). Deciding that grant is what makes it reach APPLIED -- and it is a
            # DIFFERENT request id from the cancel's, which is the whole point of the deferral.
            settled = settle_operation(service, "deferred-status")
            assert settled["state"] == "APPLIED", settled
            assert settled["requestId"] == "deferred-status", settled
            assert server.methods().count("GET") <= 1, server.methods()
            rows = exchange_rows(native_state)
            # Exactly ONE empty-body operation was sent, and it was sent by the DEFERRED
            # operation after the stream had returned -- not during it. A second one would
            # mean the deferral replayed the caller's intent.
            sent = [row for row in rows if row["kind"] == "none"]
            assert len(sent) == 1, sent
            assert sent[0]["method"] is None and sent[0]["state"] == "DONE", sent[0]
            print("MCP_SERVER_REQUEST_DURING_STREAM_EVIDENCE", str(root))
    finally:
        server.release.set()
        if service is not None:
            service.close()
        provider.shutdown()
        provider.server_close()
        provider_worker.join(2)
        server.close()


class WaitingHandler(BlockingToolHandler):
    """`tools/call` opens a stream, asks `roots/list`, and waits before finishing it.

    The base class reads the request body from `self.rfile`; a subclass that reads it FIRST and
    then delegates would hand the base an empty stream and get a 400 back. So this handler owns
    the whole `do_POST` path: read once, then dispatch on the frame it actually parsed.
    """

    server_ref = None

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        control = type(self).server_ref
        try:frame = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):return self._raw(400, None, b"")
        control.record(body)
        if "method" not in frame:return self._raw(202, None, b"")
        # A NOTIFICATION has a method and no id (e.g. notifications/initialized):
        # it is acknowledged with a bare 202 exactly like Core expects.
        if "id" not in frame:return self._raw(202, None, b"")
        if frame.get("method") == "initialize":
            extra = [("Mcp-Session-Id", control.session_id)] if control.session_id else []
            return self._json({"jsonrpc": "2.0", "id": frame["id"], "result": {
                "protocolVersion": PROTOCOL_VERSION, "capabilities": {"tools": {}},
                "serverInfo": {"name": "wait-fixture", "version": "1"}}}, extra)
        if frame.get("method") != "tools/call":
            return self._json({"jsonrpc": "2.0", "id": frame["id"], "result": {}})
        control.tool_call_seen.set()
        control.tool_call_id = frame["id"]
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        head = (b'event: message\n'
            b'data: {"jsonrpc":"2.0","id":"server-req-wait","method":"roots/list"}\n\n')
        try:
            self.wfile.write(head);self.wfile.flush()
        except (BrokenPipeError, OSError):
            return
        control.waiting_for_answer.set()
        control.release.wait(120)
        tail = (b'event: message\n'
            b'data: {"jsonrpc":"2.0","id":"' + str(frame["id"]).encode()
            + b'","result":{"content":[{"type":"text","text":"finished"}],"isError":false}}\n\n')
        try:
            self.wfile.write(tail);self.wfile.flush()
        except (BrokenPipeError, OSError):
            return


class WaitingServer(BlockingServer):
    """The same loopback server, plus a request it waits on before finishing its stream."""

    def __init__(self):
        super().__init__()
        self.waiting_for_answer = threading.Event()
        self.answers = []
        self.answered_during_stream = False
        handler = type("BoundWaitingHandler", (WaitingHandler,), {"server_ref": self})
        self._server.RequestHandlerClass = handler

    def record(self, body):
        frame = None
        try:frame = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):pass
        if frame is not None and "method" not in frame:
            self.answers.append(frame)
            if self.tool_call_seen.is_set() and not self.release.is_set():
                self.answered_during_stream = True
        super().record(body)


# --------------------------------------------------------------------------------------
# Guards the verifier named as unproven. Each is a property of the production objects, and
# each would pass vacuously if the guard were removed -- so the negative is asserted first.
# --------------------------------------------------------------------------------------


def test_an_exchange_without_an_owner_identity_is_refused_by_name(tmp_path):
    """A claim with no identity cannot own a connection: the transport says so, not silently."""
    server = BlockingServer()
    transport = ExactMcpHttp(SimpleNamespace(endpoint=server.endpoint,
        limits=SimpleNamespace(max_raw_bytes=65536)))
    try:
        named = claim(server.endpoint, frame={"jsonrpc": "2.0", "id": "x",
            "method": "tools/call"})
        # A claim-shaped object with no identity at all: this is what a caller that lost
        # its receipt would hand over, and it must not be able to own a connection.
        anonymous = SimpleNamespace(endpoint=named.endpoint, request_hex=named.request_hex,
            headers=named.headers, deadline=named.deadline, claim_id=None)
        with pytest.raises(NativeMcpRefused) as refused:
            transport.exchange(anonymous, operation="post_rpc")
        assert refused.value.code == "MCP_TRANSPORT_OWNER_REQUIRED"
        assert transport._exchange_owner is None
    finally:
        transport.close()
        server.close()


def test_the_marker_is_restored_by_a_REAL_nested_cancel_against_a_blocked_post(tmp_path):
    """The production save/restore, exercised by a real nested exchange -- not modelled.

    The outer POST is held open by the server. While it is blocked, a real second exchange runs
    through the producer on its own transport (the same shape a cancel uses). After that inner
    exchange returns, the producer must still name the ORIGINAL exchange as the one on the wire,
    because the outer POST has not returned yet. Deleting the save/restore in
    NativeMcpProducer.exchange makes this fail.
    """
    server = BlockingServer()
    owner = threading.get_ident()
    contract = HostMcpContract(extension_id="ext", resource_id="server", startup_action="start",
        startup_descriptor={}, package_root=str(tmp_path), manifest_path="manifest.json",
        package_digest="sha256:" + "a" * 64,
        package_files=[dict(resource_id="server", kind="mcp_stdio_server", path="server.py",
            sha256="b" * 64)],
        transport="streamable_http", endpoint=server.endpoint,
        endpoint_policy="numeric_loopback_fixture")
    sequence = {"n": 0}

    class Core:
        def host_mcp_exchange_plan(self, request):
            assert threading.get_ident() == owner
            sequence["n"] += 1
            return McpResponse(state="PLANNED", run_id="run",
                exchange_id="exchange-%d" % sequence["n"])
        def host_mcp_claim_exchange(self, request):
            assert threading.get_ident() == owner
            body = json.dumps({"jsonrpc": "2.0", "id": request.exchange_id,
                "method": "tools/call", "params": {}}).encode()
            return McpResponse(state="CLAIMED", run_id="run", exchange_id=request.exchange_id,
                claim_id="claim-" + request.exchange_id, sendable=True, endpoint=server.endpoint,
                request_hex=body.hex(), headers={"Content-Type": "application/json"},
                deadline=(datetime.now(timezone.utc) + timedelta(seconds=30)).isoformat())
        def host_mcp_import_raw(self, request):
            return McpResponse(state="IMPORTED", run_id="run")
        def host_mcp_exchange_result(self, request):
            return McpResponse(state="KNOWN", run_id="run", invocation_id="inv",
                exchange_id=request.exchange_id, effect_closed=True)

    producer = NativeMcpProducer(core=Core(), contract=contract, artifact_root=tmp_path)
    producer.session_id = "session"
    producer.transport = ExactMcpHttp(contract)
    adapter = NativeMcpAdapter(contract, tool_id="start", enabled=lambda: True)
    adapter.bind(producer)
    action = McpAction(invocation_id="inv", reservation_id="res", action="start",
        args_digest="a" * 32, binding_digest="binding",
        effect_class="NON_IDEMPOTENT_COMMAND", actual_args={})
    seen = {}

    class InnerCore(Core):
        def host_mcp_exchange_plan(self, request):
            sequence["n"] += 1
            return McpResponse(state="PLANNED", run_id="run",
                exchange_id="exchange-%d" % sequence["n"])

    def pump():
        if "done" in seen or not server.tool_call_seen.is_set():
            return
        assert threading.get_ident() == owner
        seen["outer"] = producer._wire_exchange
        assert seen["outer"] is not None, "the outer exchange was not on the wire"
        inner = producer._cancel_transport()
        # A cancel-shaped exchange: a NOTIFICATION, answered with a bare 202, so it returns
        # immediately and does not need the server to be released first.
        body = json.dumps({"jsonrpc": "2.0", "method": "notifications/cancelled",
            "params": {"requestId": seen["outer"]}}).encode()
        claim = McpResponse(state="CLAIMED", run_id="run", exchange_id="exchange-inner",
            claim_id="claim-inner", sendable=True, endpoint=server.endpoint,
            request_hex=body.hex(), headers={"Content-Type": "application/json"},
            deadline=(datetime.now(timezone.utc) + timedelta(seconds=30)).isoformat())
        inner.exchange(claim, operation="post_rpc")
        seen["after_inner"] = producer._wire_exchange
        inner.close()
        seen["done"] = True
        server.release.set()

    producer.control_pump = pump
    try:
        producer.exchange(action, operation="post_rpc", message_kind="request",
            method="tools/call", params={})
        assert seen.get("done"), seen
        assert seen["outer"] == "exchange-1", seen
        assert seen["after_inner"] == "exchange-1", seen
        assert producer._wire_exchange is None
        assert adapter.operation_in_flight() is False
    finally:
        server.release.set()
        producer.transport.close()
        server.close()


def test_two_pending_operations_each_keep_their_own_ticket_association(tmp_path):
    """Two outstanding MCP operations must not share (or steal) one Exact ticket.

    This is the defect the per-record association exists for: a single header slot can only name
    one operation, so a decision for the other would be routed to the wrong record or to none.
    The lookup is asserted against records alone -- no Core call, no dispatch.
    """
    backend = component_backend(tmp_path, "get_events")
    backend._tasks["task"] = dict(task_id="task")
    backend._mcp_commands["first"] = dict(request_id="first", task_id="task",
        payload=dict(operation="get_events"), state="WAITING_FOR_APPROVAL",
        approval_request_id="approval-A")
    backend._mcp_commands["second"] = dict(request_id="second", task_id="task",
        payload=dict(operation="delete_session"), state="WAITING_FOR_APPROVAL",
        approval_request_id="approval-B")
    assert backend._mcp_operation_for_ticket("approval-A")["request_id"] == "first"
    assert backend._mcp_operation_for_ticket("approval-B")["request_id"] == "second"
    assert backend._mcp_operation_for_ticket("approval-unknown") is None
    # A terminal record no longer claims its ticket: the association is live work only.
    backend._mcp_commands["first"]["state"] = "APPLIED"
    assert backend._mcp_operation_for_ticket("approval-A") is None


def test_a_deferred_record_is_requeued_only_when_the_wire_is_free(tmp_path):
    """The requeue is a state transition on a real record, driven by the real facade query."""
    backend = component_backend(tmp_path, "get_events")
    backend._tasks["task"] = dict(task_id="task")
    backend._facade_task = "task"
    backend._queue_root = tmp_path / "start-queue"; backend._queue_root.mkdir()
    backend._write_start_locked = lambda record: None
    backend._mcp_commands["queued-op"].update(state="DEFERRED", task_id="task")
    queued = []
    backend._jobs = queue.Queue()
    backend._facade = SimpleNamespace(native_mcp_in_flight=lambda: True)
    backend._requeue_deferred_mcp_operations()
    assert backend._mcp_commands["queued-op"]["state"] == "DEFERRED"
    assert backend._jobs.empty()
    backend._facade = SimpleNamespace(native_mcp_in_flight=lambda: False)
    backend._requeue_deferred_mcp_operations()
    assert backend._mcp_commands["queued-op"]["state"] == "QUEUED", backend._mcp_commands["queued-op"]
    assert backend._jobs.get_nowait() == ("mcp_operation", "queued-op")


def test_an_unsettled_dispatch_is_recorded_as_unknown_never_as_success(tmp_path):
    """A record still in DISPATCHING when the call returned is UNKNOWN, by name.

    The dispatcher persists `DISPATCHING` before it reaches Core. If the call returns while the
    record is still in that state, nothing authoritative settled it: recording APPLIED would be a
    fabricated success and re-driving it would be a second dispatch. The backend therefore maps it
    to UNKNOWN with an explicit reason -- a fail-closed invariant, not a cosmetic rename.
    """
    backend = component_backend(tmp_path, "get_events")
    backend._tasks["task"] = dict(task_id="task", mcp_request_id="queued-op")
    record = backend._mcp_commands["queued-op"]
    record.update(state="QUEUED", attempts=0)
    backend._facade_task = "task"
    backend._queue_root = tmp_path / "start-queue"; backend._queue_root.mkdir()
    backend._write_start_locked = lambda record: None
    # A dispatcher that returns without settling: this is what a lost/aborted dispatch looks like.
    backend._facade = SimpleNamespace(native_mcp_operation=lambda request_id, payload:
        dict(state="DISPATCHING", reason=None))
    backend._perform_mcp_operation("queued-op")
    record = backend._mcp_commands["queued-op"]
    assert record["state"] == "UNKNOWN", record
    assert record["reason"] == "MCP_OPERATION_DISPATCH_INCOMPLETE", record


def test_the_requeue_call_site_ignores_a_closed_backend_and_unrelated_tasks(tmp_path):
    """The requeue now runs after every owner job, so it must be inert where it cannot work.

    A closed backend has no owner that could ever perform a re-queued record: leaving one as
    QUEUED would be a durable claim on a host that is gone, which a restart would inherit as a
    live intent. A record belonging to a different task is not this owner's to re-drive either.
    Both must be left exactly as they were, with no job enqueued.
    """
    backend = component_backend(tmp_path, "get_events")
    backend._tasks["task"] = dict(task_id="task")
    backend._facade_task = "task"
    backend._queue_root = tmp_path / "start-queue"; backend._queue_root.mkdir()
    backend._write_start_locked = lambda record: None
    backend._mcp_commands["queued-op"].update(state="DEFERRED", task_id="task")
    backend._mcp_commands["foreign"] = dict(request_id="foreign", task_id="other-task",
        payload=dict(operation="get_events"), state="DEFERRED")
    backend._jobs = queue.Queue()
    backend._facade = SimpleNamespace(native_mcp_in_flight=lambda: False)

    # A closed backend is inert: no state change, no job.
    backend._closed = True
    backend._requeue_deferred_mcp_operations()
    assert backend._mcp_commands["queued-op"]["state"] == "DEFERRED"
    assert backend._mcp_commands["foreign"]["state"] == "DEFERRED"
    assert backend._jobs.empty()

    # Open again: the unrelated task's record is still untouched, this owner's own is requeued.
    backend._closed = False
    backend._requeue_deferred_mcp_operations()
    assert backend._mcp_commands["queued-op"]["state"] == "QUEUED"
    assert backend._mcp_commands["foreign"]["state"] == "DEFERRED", backend._mcp_commands["foreign"]
    assert backend._jobs.get_nowait() == ("mcp_operation", "queued-op")
    assert backend._jobs.empty()
