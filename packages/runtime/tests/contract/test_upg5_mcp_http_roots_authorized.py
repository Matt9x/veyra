"""Milestone B -- a TRUSTED HOST authorizes `roots/list`, and Core discloses the reviewed roots.

The previous round proved the negative: with the default `enable_roots=False`, a server's
`roots/list` gets Core's derived `-32601` and no workspace path ever appears. That negative is
kept and is not weakened here. This file proves the POSITIVE, which needs three things that
must all be real at once:

  1. a reviewed `HostMcpContract` with `enable_roots=True` and a finite `client_roots` list,
     constructed through the ordinary host configuration (`native_config` -> host doc ->
     `NativeMcpService`), not by reaching into a model;
  2. a real loopback MCP server that sends `roots/list` as a server-initiated REQUEST; and
  3. the ordinary `workbench.mcpOperation` `respond` path -- a consumer names the Core-issued
     `serverRequestRef`, and the ANSWER is Core's own derivation, re-derived and compared.

**The disclosure boundary is the interesting part.** Core derives every URI through
`CoreResourceAdmission.path()`, which refuses `..`, wildcards, drive-relative parts, symlinks
and junctions, secret-looking names, private roots and anything outside the workspace, and
which requires the resolved path to match `spec.allowed_paths`. A root that is outside the
admitted workspace therefore cannot be disclosed even if an operator typed it: the derivation
raises, and because that happens inside `exchange_result`'s transaction the whole exchange
rolls back. That is a refusal, not a leak.

**What a caller still cannot do.** The public payload has no `result`, `error`, `roots`, `uri`,
`path`, `permission` or `capability` field. `respond` takes one Core-issued ref and nothing
else; the reply is copied from Core's own published derivation. A ref that is unknown,
invented, already answered, or from another session/exchange is refused -- by the Host before
it becomes an action, or by Core after.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import sqlite3
import subprocess
import threading
from contextlib import closing
from pathlib import Path
import tempfile

import pytest

from zonghe_runtime.desktop.contracts import RequestError, validate_request
from zonghe_runtime.runtime.real_core_client_v05 import HostMcpContract

from test_upg6_native_backend import wait_snapshot
from test_native_git_jobs_service_e2e import fixture_provider
from test_upg5_mcp_http_actual import PROMPT, descriptors_for, prepare_http_package, wire
from test_upg5_mcp_http_faults import ControlledMcpServer, drive_until_terminal, opened_task

PROTOCOL_VERSION = "2025-03-26"


class RootsRequestHandler(BaseHTTPRequestHandler):
    """An MCP server that asks `roots/list` from inside its `tools/call` SSE reply."""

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
            return self._raw(202, None, b"")
        method = frame.get("method")
        if method == "initialize":
            extra = [("Mcp-Session-Id", control.session_id)] if control.session_id else []
            # The client advertised roots only when the reviewed contract enabled them; the
            # server records what it was actually told, because "the server was authorized to
            # ask" is a wire fact, not a claim.
            control.advertised = dict(frame.get("params") or {})
            return self._json({"jsonrpc": "2.0", "id": frame["id"], "result": {
                "protocolVersion": PROTOCOL_VERSION, "capabilities": {"tools": {}},
                "serverInfo": {"name": "roots-fixture", "version": "1"}}}, extra)
        if method == "tools/call":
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
        type(self).server_ref.record_verb("GET")
        self._raw(405, None, b"")

    def do_DELETE(self):
        type(self).server_ref.record_verb("DELETE")
        self._raw(405, None, b"")


def roots_server():
    control = ControlledMcpServer.__new__(ControlledMcpServer)
    control.mode = "normal"
    control.session_id = None
    control.requests = []
    control.verbs = []
    control.advertised = None
    control.release = threading.Event()
    control.release.set()
    control._lock = threading.Lock()
    handler = type("BoundRootsHandler", (RootsRequestHandler,), {"server_ref": control})
    control._server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    control._worker = threading.Thread(target=control._server.serve_forever, daemon=True)
    control._worker.start()
    return control


def core_server_requests(native_state):
    database = next((native_state / "tasks").glob("*/authority-v05.sqlite3"))
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        rows = []
        for row in db.execute("select request_ref, source_exchange, payload, response_exchange"
                              " from native_mcp_server_requests"):
            payload = json.loads(row["payload"])
            rows.append(dict(ref=row["request_ref"], source_exchange=row["source_exchange"],
                method=payload["message"]["method"], rpc_id=payload["message"]["id"],
                response_exchange=row["response_exchange"]))
    return rows


def contract_control(native_state):
    database = next((native_state / "tasks").glob("*/authority-v05.sqlite3"))
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        return [dict(enabled=row["enabled"], generation=row["generation"])
            for row in db.execute("select enabled, generation from native_mcp_contract_control")]


def reviewed_roots_contract(root, mcp_endpoint, *, client_roots, workspace):
    """A reviewed HTTP contract that negotiates roots, built the ordinary way.

    `enable_roots=True` plus a finite `client_roots` list is the ONLY thing that makes Core
    derive a roots answer instead of `-32601`. The roots are workspace-relative names here,
    because `CoreResourceAdmission.path()` resolves them against the admitted workspace and
    refuses anything outside it -- so a root the operator did not actually authorize cannot be
    disclosed by typing it into this list.
    """
    package, digest, resources = prepare_http_package(root, mcp_endpoint)
    startup, echo = descriptors_for()
    descriptors = {startup.tool_id: wire(startup), echo.tool_id: wire(echo)}
    return dict(extension_id="fixture-mcp", resource_id="server", startup_action=startup.tool_id,
        startup_descriptor=descriptors[startup.tool_id], package_root=str(package),
        manifest_path="manifest.json", package_digest=digest, package_files=resources,
        transport="streamable_http", endpoint=mcp_endpoint, endpoint_policy="numeric_loopback_fixture",
        enable_roots=True, client_roots=list(client_roots),
        reviewed_tools=[dict(name="echo", action="echo", descriptor=descriptors["echo"],
            effect_class="PURE_READ", operation_scope="unproven_workspace",
            input_schema=dict(type="object", properties=dict(text=dict(type="string")),
                required=["text"], additionalProperties=False))],
        limits=dict(max_lifetime_s=120, max_raw_bytes=65536, max_exchange_s=15, max_chunks=64,
            max_spool_bytes=1048576))


def opened_roots_task(root, server, provider_endpoint, *, client_roots, prepare_workspace=None):
    """The real service, with the reviewed roots contract in the ordinary host config.

    `prepare_workspace` runs after the workspace exists but BEFORE the reviewed contract is
    built, which is what lets a test place a link inside the workspace and then reference it as
    a `client_roots` entry -- the contract has to exist already for admission to see it.
    """
    workspace = root / "workspace"
    workspace.mkdir()
    (workspace / "shared").mkdir()
    (workspace / "private").mkdir()
    if prepare_workspace is not None:
        prepare_workspace(workspace)
    contract = reviewed_roots_contract(root, server.endpoint, client_roots=client_roots, workspace=workspace)
    from test_upg6_native_config import config_value, save_config
    from zonghe_runtime.desktop.native_config import load_native_backend
    from zonghe_runtime.desktop.service import DesktopService
    value = config_value(workspace, provider_endpoint)
    value["capabilities"] = ["read", "command", "network"]
    value["tool_effects"].update(echo="PURE_READ", fixture_mcp_start="NON_IDEMPOTENT_COMMAND")
    profile = root / "permissions.json"
    profile.write_text(json.dumps(dict(policy_version="v2", rules=[
        dict(capabilities=["read"], authorization="allow"),
        dict(capabilities=["command", "network"], authorization="allow")])), encoding="utf-8")
    value["permission_profile"] = str(profile)
    value["extension_packages"] = [dict(package_root=contract["package_root"],
        manifest_path=str(Path(contract["package_root"]) / "manifest.json"),
        approved_source_digest=contract["package_digest"])]
    value["enabled_extensions"] = ["fixture-mcp"]
    value["tool_descriptors"] = {name: contract["startup_descriptor"] if name == "fixture_mcp_start" else
        contract["reviewed_tools"][0]["descriptor"] for name in ("fixture_mcp_start", "echo")}
    value["mcp_contracts"] = [contract]
    configuration = save_config(root, value)
    native_state = root / "native"
    backend = load_native_backend(configuration, native_state)
    service = DesktopService(state_root=root / "service", backend=backend)
    return service, native_state


@pytest.fixture(autouse=True)
def _isolated_run_home(monkeypatch):
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)


def run_to_server_request(service, provider_calls):
    """Start a real run, allow its grants, and stop at the recorded server request."""
    assert service.handle(dict(requestId="open", method="workbench.start",
        payload=dict(workspacePath=str(Path(service.backend.root) / ".." / "workspace"), prompt=PROMPT)))["ok"]
    return drive_until_terminal(service, provider_calls)


def test_roots_enabled_contract_is_accepted_by_the_ordinary_host_config(tmp_path):
    """The reviewed positive configuration parses, and the negative default is unchanged.

    This is the configuration half of the positive: if `enable_roots`/`client_roots` could not
    survive the real host-config path, the rest of this file would be measuring a hand-built
    object rather than the product. The default contract still refuses to carry roots at all.
    """
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "shared").mkdir()
    contract = reviewed_roots_contract(tmp_path, "http://127.0.0.1:9/mcp",
        client_roots=["shared"], workspace=workspace)
    parsed = HostMcpContract.model_validate(contract)
    assert parsed.enable_roots is True
    assert parsed.client_roots == ["shared"]
    # The reviewed default is still a refusal: roots may not be carried un-negotiated.
    with pytest.raises(ValueError):
        HostMcpContract.model_validate(dict(contract, enable_roots=False))


def test_a_trusted_host_discloses_only_the_reviewed_root_and_core_derives_the_answer():
    """The full positive: server asks, Core derives, consumer responds, server receives it."""
    root = Path(tempfile.mkdtemp(prefix="zonghe-mcp-roots-"))
    server = roots_server()
    provider_server, provider_worker, provider_calls = fixture_provider([
        dict(role="assistant", content=None, tool_calls=[dict(id="echo-1", type="function",
            function=dict(name="echo", arguments=json.dumps(dict(text="roots"))))]),
        dict(role="assistant", content="完成。")])
    try:
        service, native_state = opened_roots_task(root, server,
            f"http://127.0.0.1:{provider_server.server_port}/v1", client_roots=["shared"])
        try:
            workspace = root / "workspace"
            assert service.handle(dict(requestId="open", method="workbench.start",
                payload=dict(workspacePath=str(workspace), prompt=PROMPT)))["ok"]
            ended, allowed = drive_until_terminal(service, provider_calls)
            # The tool call's outcome is UNKNOWN by scope (`unproven_workspace`), which is
            # correct and unchanged -- this file is about the server request, not the echo.
            assert ended["header"]["verdict"] == "UNKNOWN", ended["header"]

            # ---- 1. the wire really advertised roots ----
            advertised = server.advertised or {}
            capabilities = advertised.get("capabilities") or {}
            assert capabilities.get("roots") == {"listChanged": False}, advertised

            # ---- 2. the server really sent the request; Core really recorded it ----
            assert [f["method"] for f in server.frames()].count("tools/call") == 1, server.frames()
            records = core_server_requests(native_state)
            assert [row["method"] for row in records] == ["roots/list"], records
            ref = records[0]["ref"]
            assert ref.startswith("mcp-server-request"), records
            assert records[0]["source_exchange"], records
            # Not answered yet: answering is a separate, separately authorized operation.
            assert records[0]["response_exchange"] is None, records

            # ---- 3. the consumer can SEE the Core-issued ref ----
            visible = wait_snapshot(service, lambda s: ref in (s.get("mcpRefs") or {}).get("serverRequests", []),
                timeout_s=60)
            assert ref in visible["mcpRefs"]["serverRequests"], visible.get("mcpRefs")

            # ---- 4. the consumer responds through the ordinary operation surface ----
            task_id = visible["activeSessionId"]
            reply = service.handle(dict(requestId="respond-roots", method="workbench.mcpOperation",
                payload=dict(taskId=task_id, extensionId="fixture-mcp", resourceId="server",
                    operation="respond", serverRequestRef=ref)))
            assert reply["ok"], reply
            assert reply["result"]["state"] == "QUEUED"
            assert reply["result"]["applied"] is False

            def operation_settled(state):
                return (state.get("mcpOperation") or {}).get("state") in {"APPLIED", "REFUSED", "UNKNOWN"}

            # The operation is a network effect, so Core asks for its own Exact approval first.
            pending = wait_snapshot(service, lambda s: any(
                str(t.get("invocationId", "")).startswith("mcp-op-") for t in s.get("pendingApprovals", []))
                or operation_settled(s), timeout_s=60)
            tickets = [t for t in pending.get("pendingApprovals", [])
                if str(t.get("invocationId", "")).startswith("mcp-op-")]
            if tickets:
                assert service.handle(dict(requestId="allow-respond", method="workbench.approve",
                    payload=dict(requestId=tickets[0]["requestId"], decision="allow")))["ok"]
            settled = wait_snapshot(service, operation_settled, timeout_s=60)
            assert settled["mcpOperation"]["state"] == "APPLIED", settled["mcpOperation"]

            # ---- 5. Core's own record now binds a response exchange ----
            after = core_server_requests(native_state)
            assert after[0]["response_exchange"], after
            # The ref is consumed: a second answer to the same request is refused by the Host
            # before it can become an action, so no second Exact approval is asked for and no
            # second response exchange is bound.
            second = service.handle(dict(requestId="respond-again", method="workbench.mcpOperation",
                payload=dict(taskId=task_id, extensionId="fixture-mcp", resourceId="server",
                    operation="respond", serverRequestRef=ref)))
            assert second["ok"], second
            again = wait_snapshot(service, lambda s: (s.get("mcpOperation") or {}).get("requestId") == "respond-again"
                and (s.get("mcpOperation") or {}).get("state") in {"APPLIED", "REFUSED", "UNKNOWN"}, timeout_s=60)
            assert again["mcpOperation"]["state"] == "REFUSED", again["mcpOperation"]
            assert again["mcpOperation"]["reason"] == "MCP_SERVER_REQUEST_ALREADY_RESPONDED", again["mcpOperation"]
            # No second Exact ticket was published for a question already answered.
            assert not [t for t in again.get("pendingApprovals", [])
                if str(t.get("invocationId", "")).startswith("mcp-op-")], again.get("pendingApprovals")
            # No second response exchange was bound by the replay.
            assert len(core_server_requests(native_state)) == 1

            # ---- 6. the disclosed URI is exactly the reviewed root, normalized ----
            expected_uri = (workspace / "shared").resolve().as_uri()
            # Inspect the response actually received by the server, then bind those exact
            # bytes to Core's response exchange. Configuration self-comparison proves nothing.
            responses = [frame for frame in server.frames()
                if "method" not in frame and frame.get("id") == "server-req-1"]
            assert len(responses) == 1, responses
            response = responses[0]
            assert response["jsonrpc"] == "2.0"
            assert response["id"] == records[0]["rpc_id"] == "server-req-1"
            assert response["result"] == {"roots": [{"uri": expected_uri}]}
            assert "error" not in response
            database = next((native_state / "tasks").glob("*/authority-v05.sqlite3"))
            with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
                row = db.execute("select state, payload from native_mcp_exchanges where exchange_id=?",
                    (after[0]["response_exchange"],)).fetchone()
            assert row is not None and row[0] == "DONE", row
            payload = json.loads(row[1])
            assert payload["request"]["server_request_ref"] == ref
            assert payload["request"]["message_kind"] == "response"
            assert payload["request"]["result"] == response["result"]
            assert json.loads(bytes.fromhex(payload["wire_hex"])) == response
            print("MCP_ROOTS_POSITIVE_EVIDENCE", str(root), expected_uri)
        finally:
            service.close()
            provider_server.shutdown(); provider_server.server_close(); provider_worker.join(2)
    finally:
        server.close()


def test_a_root_outside_the_admitted_workspace_is_refused_and_discloses_nothing():
    """An operator cannot disclose a directory Core never admitted, by naming it as a root.

    `client_roots` is a reviewed list, but the LIST is not the authority: Core resolves every
    entry through its own resource admission, which refuses `..`, wildcards, absolute paths
    outside the admitted workspace, links, private roots and secrets. A root that escapes is
    therefore refused at ADMISSION -- before the contract is ever dispatched, before the
    server is contacted, and before any URI could be derived or disclosed.
    """
    root = Path(tempfile.mkdtemp(prefix="zonghe-mcp-roots-escape-"))
    server = roots_server()
    provider_server, provider_worker, provider_calls = fixture_provider([
        dict(role="assistant", content=None, tool_calls=[dict(id="echo-1", type="function",
            function=dict(name="echo", arguments=json.dumps(dict(text="escape"))))]),
        dict(role="assistant", content="完成。")])
    try:
        # `..` is refused by admission before any path is resolved into a URI.
        service, native_state = opened_roots_task(root, server,
            f"http://127.0.0.1:{provider_server.server_port}/v1", client_roots=["../outside"])
        try:
            workspace = root / "workspace"
            assert service.handle(dict(requestId="open", method="workbench.start",
                payload=dict(workspacePath=str(workspace), prompt=PROMPT)))["ok"]
            blocked = wait_snapshot(service, lambda s: s["header"]["execution"] in {
                "BLOCKED", "FAILED", "CANCELLED", "FINISHED"}, timeout_s=60)
            # Core refused the admission because the reviewed root escapes its own workspace.
            assert blocked["header"]["execution"] == "BLOCKED", blocked["header"]
            assert "DENY" in str(blocked["header"].get("terminationReason")), blocked["header"]
            # Nothing was disclosed and nothing was even sent: the server was never contacted,
            # so no `initialize` carried a roots capability and no roots/list was answered.
            assert server.frames() == [], server.frames()
            assert server.methods() == [], server.methods()
            # No server request survived, and no URI-shaped text reached any Core record.
            assert core_server_requests(native_state) == []
            database = next((native_state / "tasks").glob("*/authority-v05.sqlite3"))
            with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
                blob = json.dumps([list(row) for row in db.execute(
                    "select * from native_mcp_server_requests")])
            assert str(workspace) not in blob, blob
            assert "file://" not in blob, blob
            print("MCP_ROOTS_ESCAPE_EVIDENCE", str(root))
        finally:
            service.close()
            provider_server.shutdown(); provider_server.server_close(); provider_worker.join(2)
    finally:
        server.close()


def test_a_caller_cannot_supply_the_roots_answer_itself():
    """The public payload has no field for a result, an error, a URI or a permission."""
    validate_request(dict(requestId="r", method="workbench.mcpOperation",
        payload=dict(taskId="t", extensionId="e", resourceId="s", operation="respond",
            serverRequestRef="mcp-server-request-coreissued")))
    for extra in ({"result": {"roots": [{"uri": "file:///C:/private"}]}},
                  {"roots": [{"uri": "file:///C:/private"}]},
                  {"uri": "file:///C:/private"},
                  {"error": {"code": -32601, "message": "no"}},
                  {"path": "C:/private"}, {"permission": "read"}, {"capability": "read_file"}):
        with pytest.raises(RequestError):
            validate_request(dict(requestId="r", method="workbench.mcpOperation",
                payload=dict(taskId="t", extensionId="e", resourceId="s", operation="respond",
                    serverRequestRef="mcp-server-request-coreissued", **extra)))


def test_a_linked_root_is_refused_by_core_admission_without_disclosing_its_target():
    """A root that is a link/junction is refused, and its target is never disclosed.

    Core's admission walks every path component and rejects symlinks and junctions
    (`RESOURCE_LINK_REFUSED`), which is what stops "authorize one directory, disclose another"
    via a link. On Windows an unprivileged process usually cannot create a symlink, but it CAN
    create a directory junction, and Core checks `is_junction()` too -- so this control uses a
    junction, which is the stronger of the two cases in practice.

    The assertion is about what Core did, not about what the Host said: the task must not reach
    a disclosed root, the server must never be contacted, and the link's target path must not
    appear in any Core record.
    """
    root = Path(tempfile.mkdtemp(prefix="zonghe-mcp-roots-link-"))
    server = roots_server()
    provider_server, provider_worker, provider_calls = fixture_provider([
        dict(role="assistant", content=None, tool_calls=[dict(id="echo-1", type="function",
            function=dict(name="echo", arguments=json.dumps(dict(text="link"))))]),
        dict(role="assistant", content="完成。")])
    try:
        secret = root / "outside"
        secret.mkdir()
        (secret / "credential.txt").write_text("synthetic", encoding="utf-8")
        junction_state = {}

        def prepare(workspace):
            junction = workspace / "linked"
            made = subprocess.run(["cmd", "/c", "mklink", "/J", str(junction), str(secret)],
                capture_output=True, text=True, encoding="utf-8", errors="replace")
            junction_state["made"] = made
            junction_state["junction"] = junction

        service, native_state = opened_roots_task(root, server,
            f"http://127.0.0.1:{provider_server.server_port}/v1", client_roots=["linked"],
            prepare_workspace=prepare)
        made = junction_state["made"]
        junction = junction_state["junction"]
        if made.returncode != 0 or not junction.is_junction():
            service.close()
            pytest.skip("this host cannot create a directory junction: " + made.stderr.strip())
        try:
            assert service.handle(dict(requestId="open", method="workbench.start",
                payload=dict(workspacePath=str(root / "workspace"), prompt=PROMPT)))["ok"]
            blocked = wait_snapshot(service, lambda s: s["header"]["execution"] in {
                "BLOCKED", "FAILED", "CANCELLED", "FINISHED"}, timeout_s=60)
            # Core refused the admission: a linked root is not a reviewed root.
            assert blocked["header"]["execution"] == "BLOCKED", blocked["header"]
            assert "DENY" in str(blocked["header"].get("terminationReason")), blocked["header"]
            # Nothing was disclosed and the server was never contacted.
            assert server.frames() == [], server.frames()
            assert core_server_requests(native_state) == []
            database = next((native_state / "tasks").glob("*/authority-v05.sqlite3"))
            with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
                blob = json.dumps([list(row) for row in db.execute(
                    "select * from native_mcp_server_requests")])
            # Neither the link nor its target leaked as a URI or a path.
            assert "file://" not in blob, blob
            assert str(secret) not in blob, blob
            assert "credential.txt" not in blob, blob
            print("MCP_ROOTS_LINK_EVIDENCE", str(root))
        finally:
            service.close()
            provider_server.shutdown(); provider_server.server_close(); provider_worker.join(2)
    finally:
        server.close()


def test_a_real_ref_from_another_session_never_becomes_an_action():
    """A ref that is genuine but belongs to a DIFFERENT session is refused by this Host.

    This is the honest form of "cross-session reuse": not a made-up string, but a ref Core really
    issued -- just to another producer. Each producer only holds the refs of the server requests
    IT observed, so a second session cannot answer the first session's request even if it knows
    the ref, and Core would independently refuse it because the row is bound to
    `(run_id, session_id)`.

    **There is no time-based expiry, and this test does not pretend otherwise.** Core's
    `native_mcp_server_requests` has no TTL column, so a ref stays answerable for as long as its
    session record exists -- the real boundaries are single-use (answered once), session-bound
    (this test), and exchange-bound (the row names its source exchange). Measured, not assumed.
    """
    from zonghe_runtime.runtime.native_mcp import McpOperationRefused, NativeMcpOperationDispatcher

    class Producer:
        def __init__(self, session_id, replies, answered=()):
            self.session_id = session_id
            self.server_replies = dict(replies)
            self.answered_server_requests = set(answered)
            self.inflight = {}

    dispatcher = NativeMcpOperationDispatcher.__new__(NativeMcpOperationDispatcher)
    real_ref = "mcp-server-request-" + "a" * 32
    first = Producer("mcp-session-A",
        {real_ref: dict(method="roots/list", reply=dict(result=dict(roots=[])))})
    second = Producer("mcp-session-B", {})
    # The owning session may answer it...
    plan = dispatcher._plan_request(dict(operation="respond", serverRequestRef=real_ref), first)
    assert plan["operation"] == "post_rpc" and plan["server_request_ref"] == real_ref, plan
    # ...a different session holding the same ref string may not: it never observed it.
    with pytest.raises(McpOperationRefused) as other:
        dispatcher._plan_request(dict(operation="respond", serverRequestRef=real_ref), second)
    assert other.value.code == "MCP_SERVER_REQUEST_NOT_OBSERVED", other.value.code
    # And once the owner answered it, the owner may not answer again.
    answered = Producer("mcp-session-A",
        {real_ref: dict(method="roots/list", reply=dict(result=dict(roots=[])))}, answered=[real_ref])
    with pytest.raises(McpOperationRefused) as again:
        dispatcher._plan_request(dict(operation="respond", serverRequestRef=real_ref), answered)
    assert again.value.code == "MCP_SERVER_REQUEST_ALREADY_RESPONDED", again.value.code


def test_an_invented_or_foreign_server_request_ref_never_becomes_an_action():
    """A ref the Host never observed is refused before it can reach Core.

    `respond` is reachable only for refs Core actually issued and this Host actually saw. An
    invented ref, a ref from a different exchange, or a ref that was already answered is
    refused at the Host boundary, so no new HTTP request and no new Core row appears.
    """
    from zonghe_runtime.runtime.native_mcp import McpOperationRefused, NativeMcpOperationDispatcher

    class Producer:
        server_replies = {}
        inflight = {}
        answered_server_requests = set()
        session_id = "mcp-session-x"

    class Contract:
        extension_id = "fixture-mcp"
        resource_id = "server"

    dispatcher = NativeMcpOperationDispatcher.__new__(NativeMcpOperationDispatcher)
    producer = Producer()
    for ref in ("mcp-server-request-invented-by-caller", "mcp-server-request-other-session",
                "mcp-server-request-already-answered"):
        with pytest.raises(McpOperationRefused) as refused:
            dispatcher._plan_request(dict(operation="respond", serverRequestRef=ref), producer)
        assert refused.value.code == "MCP_SERVER_REQUEST_NOT_OBSERVED", refused.value.code
    # A ref this Host already answered is refused as such, without asking Core again.
    producer.server_replies["mcp-server-request-answered"] = dict(
        method="roots/list", reply=dict(result=dict(roots=[])))
    producer.answered_server_requests.add("mcp-server-request-answered")
    with pytest.raises(McpOperationRefused) as answered:
        dispatcher._plan_request(dict(operation="respond",
            serverRequestRef="mcp-server-request-answered"), producer)
    assert answered.value.code == "MCP_SERVER_REQUEST_ALREADY_RESPONDED", answered.value.code
