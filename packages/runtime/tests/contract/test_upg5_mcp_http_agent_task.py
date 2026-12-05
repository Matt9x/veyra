"""Milestone C -- an ordinary Agent task uses a reviewed MCP tool, through the ordinary paths.

Earlier rounds proved two separate things: that a real HTTP `tools/call` reaches a real server
(the Producer path), and that a consumer can drive MCP *management* operations (`get_events`,
`respond`, `cancel`). Neither of those is the claim a user cares about. The claim here is:

    `workbench.start` -> the Runtime's own model loop proposes a tool call -> the one Broker /
    Dispatcher path authorizes it against Core (budget, Exact approval) -> the Native MCP
    Producer performs a REAL HTTP `tools/call` -> Core settles the effect -> the Runtime feeds
    the result back to the model and continues.

and the four facts that decide whether that claim is honest:

  1. **A normal call completes and the Runtime uses its result.** With a reviewed
     `echo_no_workspace` tool, Core settles KNOWN, the model receives the real server text in
     its next turn, and the run continues. This is the "user-usable chain" evidence.
  2. **The approval a user must give is the real Core ticket, and the CLI can give it.** The
     ticket the model's tool call is blocked on is decided through the ordinary
     `workbench.approve` path -- the same command `zonghe approve` sends.
  3. **An UNKNOWN outcome stops the loop.** A tool whose scope cannot prove a remote effect
     (`unproven_workspace`) yields UNKNOWN, and the model is NOT asked to continue from it.
  4. **A disabled extension cannot dispatch under its old enabled generation.** After a
     revoke, a brand-new task cannot reach the server at all, and Core's own control row is
     what says so.

**What is not claimed.** The model is the deterministic local fixture provider -- a real
`chat_completions` server, but not a cloud model. Nothing here qualifies any cloud provider,
and a passing run says nothing about model quality; it says the plumbing a real model would use
is the plumbing that was exercised.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import sqlite3
import threading
import time
from contextlib import closing
from pathlib import Path
import tempfile

import pytest

from zonghe_runtime.desktop.local_channel import LocalChannelServer, local_request
from zonghe_runtime.runtime.native_cli import command_request, parser

from test_upg6_native_backend import wait_snapshot
from test_native_git_jobs_service_e2e import fixture_provider
from test_upg5_mcp_http_actual import PROMPT, descriptors_for, prepare_http_package, wire
from test_upg5_mcp_http_faults import ControlledMcpServer

PROTOCOL_VERSION = "2025-03-26"
STATE = "service"


def tool_call(text):
    return dict(role="assistant", content=None, tool_calls=[dict(id="echo-1", type="function",
        function=dict(name="echo", arguments=json.dumps(dict(text=text))))])


def text_turn(content="完成。"):
    return dict(role="assistant", content=content)


def operator_cli(state_root, argv, request_id):
    """Exactly what the `zonghe` CLI sends, through the real local channel."""
    args = parser().parse_args(["--request-id", request_id] + list(argv))
    return local_request(state_root, command_request(args))


def cli_approve(state_root, ticket_request_id, *, decision="allow", request_id="cli-approve"):
    return operator_cli(state_root, ["approve", ticket_request_id, decision], request_id)


def cli_mcp(state_root, *, task_id, operation, ref=None, request_id="cli-mcp",
            extension_id="fixture-mcp", resource_id="server"):
    argv = ["mcp", "--task", task_id, "--extension", extension_id,
            "--resource", resource_id, operation]
    if ref is not None:
        argv += ["--ref", ref]
    return operator_cli(state_root, argv, request_id)


def build_service(root, mcp_endpoint, provider_endpoint, *, scope):
    """The real service: reviewed HTTP contract, real Core, real owner thread."""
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
            effect_class="PURE_READ", operation_scope=scope,
            input_schema=dict(type="object", properties=dict(text=dict(type="string")),
                required=["text"], additionalProperties=False))],
        limits=dict(max_lifetime_s=120, max_raw_bytes=65536, max_exchange_s=15, max_chunks=64,
            max_spool_bytes=1048576))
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
    value["extension_packages"] = [dict(package_root=str(package),
        manifest_path=str(package / "manifest.json"), approved_source_digest=digest)]
    value["enabled_extensions"] = ["fixture-mcp"]
    value["tool_descriptors"] = descriptors
    value["mcp_contracts"] = [contract]
    configuration = save_config(root, value)
    native_state = root / "native"
    backend = load_native_backend(configuration, native_state)
    service = DesktopService(state_root=root / "service", backend=backend)
    return service, native_state, workspace


def exchange_rows(native_state):
    database = next((native_state / "tasks").glob("*/authority-v05.sqlite3"))
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        return [dict(exchange_id=row["exchange_id"], state=row["state"], payload=row["payload"])
            for row in db.execute("select exchange_id, state, payload from native_mcp_exchanges")]


def completion_intents(native_state):
    database = next((native_state / "tasks").glob("*/authority-v05.sqlite3"))
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
        return [dict(json.loads(row[0])) for row in
            db.execute("select payload from native_mcp_completion_intents")]


def contract_control(native_state):
    database = next((native_state / "tasks").glob("*/authority-v05.sqlite3"))
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        return [dict(enabled=row["enabled"], generation=row["generation"],
                     total_started=row["total_started"])
            for row in db.execute("select enabled, generation, total_started"
                                  " from native_mcp_contract_control")]


def binding_generations(native_state):
    database = next((native_state / "tasks").glob("*/authority-v05.sqlite3"))
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
        return [json.loads(row[0])["enabled_generation"] for row in
            db.execute("select payload from native_mcp_bindings")]


@pytest.fixture(autouse=True)
def _isolated_run_home(monkeypatch):
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)


def _ticket_for(service, tool_id):
    """Whether the run is currently waiting on a Core ticket for `tool_id`."""
    snapshot = service.handle(dict(requestId="ticket-peek", method="workbench.snapshot",
        payload={}))["result"]
    return any(t["toolId"] == tool_id for t in snapshot.get("pendingApprovals", []))


def drive_with_operator(state_root, service, *, until, limit=6, timeout_s=240):
    """Decide each Exact ticket the run asks for through the CLI, until `until()` holds.

    This is deliberately the operator's own path (`zonghe approve` -> local channel ->
    `workbench.approve`), not a direct Core call: the point is that the ticket the model's tool
    call is waiting on is one a user can actually see and answer.
    """
    for _ in range(60):
        snapshot = service.handle(dict(requestId="admission-peek", method="workbench.snapshot",
            payload={}))["result"]
        if snapshot["header"]["runId"] is not None and snapshot["availability"]["state"] == "available":
            break
        time.sleep(1)
    else:
        raise AssertionError("Core never opened the run")
    decided = []
    handled = set()
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if until():return decided
        snapshot = service.handle(dict(requestId="peek", method="workbench.snapshot", payload={}))["result"]
        if snapshot["header"]["execution"] in {"BLOCKED", "FINISHED", "FAILED", "CANCELLED"}:
            return decided
        fresh = [t for t in snapshot.get("pendingApprovals", []) if t["requestId"] not in handled]
        if not fresh:
            time.sleep(0.05)
            continue
        ticket = fresh[0]
        if len(decided) >= limit:return decided
        handled.add(ticket["requestId"])
        reply = cli_approve(state_root, ticket["requestId"], request_id=f"cli-allow-{len(decided)}")
        assert reply["ok"], reply
        assert reply["result"]["state"] == "ACKNOWLEDGED", reply
        assert reply["result"]["applied"] is False, reply
        decided.append(ticket["toolId"])
    raise AssertionError("run did not reach the requested state: " + json.dumps(
        service.handle(dict(requestId="peek", method="workbench.snapshot", payload={}))["result"]["header"]))


def test_an_ordinary_task_calls_the_reviewed_tool_and_the_result_reaches_the_next_model_turn():
    """The user-usable chain: model proposes, Broker authorizes, real HTTP call, Core settles KNOWN.

    Three facts make this the "ordinary Agent" claim rather than a Producer claim:

      * the tool call comes from the Runtime's own model loop (the deterministic local fixture
        provider), not from a test calling the producer;
      * the exact ticket the call waits on is a real Core Exact approval, decided through the
        CLI surface a user has;
      * after Core settles the effect KNOWN, the Runtime asks the model a SECOND time and the
        `role: "tool"` message in that request carries the server's real reply body.
    """
    root = Path(tempfile.mkdtemp(prefix="zonghe-mcp-agent-normal-"))
    server = ControlledMcpServer(mode="normal")
    provider_server, provider_worker, provider_calls = fixture_provider([
        tool_call("real-agent-call"), text_turn("回显已收到。")])
    try:
        # `echo_no_workspace` is the reviewed scope that CAN be proven: the echo tool has no
        # workspace effect, so Core can close its effect instead of leaving it UNKNOWN.
        service, native_state, workspace = build_service(root, server.endpoint,
            f"http://127.0.0.1:{provider_server.server_port}/v1", scope="echo_no_workspace")
        with LocalChannelServer(service):
            try:
                assert service.handle(dict(requestId="open", method="workbench.start",
                    payload=dict(workspacePath=str(workspace), prompt=PROMPT)))["ok"]

                def model_finished():
                    snapshot = service.handle(dict(requestId="model-peek",
                        method="workbench.snapshot", payload={}))["result"]
                    return len(provider_calls) >= 2 and snapshot["header"]["execution"] in {
                        "BLOCKED", "FINISHED", "FAILED", "CANCELLED"}

                decided = drive_with_operator(root / STATE, service, until=model_finished)
                ended = wait_snapshot(service, lambda s: s["header"]["execution"] in {
                    "BLOCKED", "FINISHED", "FAILED", "CANCELLED"}, timeout_s=60)

                # ---- 1. the three grants the run needed, in order, all decided by the CLI ----
                # startup, then the HTTP initialized notification (its own grant), then the
                # reviewed tool itself -- which is what "the ordinary dispatch path authorized
                # a tool call" means.
                assert decided == ["fixture_mcp_start", "fixture_mcp_start", "echo"], decided
                assert ended["header"]["execution"] == "FINISHED", ended["header"]

                # ---- 2. the model was asked a SECOND time, and the tool result was in the
                # request body: that is "the Runtime received the result and continued" ----
                assert len(provider_calls) == 2, provider_calls
                second = provider_calls[1]
                tool_messages = [m for m in second["messages"] if m.get("role") == "tool"]
                assert len(tool_messages) == 1, second["messages"]
                # The tool message content is the JSON-RPC response Core settled, as a string:
                # unwrap it to prove the SERVER's own reply body is in the model's transcript.
                tool_payload = json.loads(tool_messages[0]["content"])
                assert tool_payload["jsonrpc"] == "2.0", tool_payload
                result = tool_payload["result"]
                assert result["isError"] is False, result
                assert result["content"][0]["text"] == "ok", result
                assert tool_messages[0]["tool_call_id"] == "echo-1", tool_messages[0]
                # The assistant's own proposal is in the transcript too, so the result is
                # attached to the call that produced it.
                assistant_calls = [m for m in second["messages"]
                    if m.get("role") == "assistant" and m.get("tool_calls")]
                assert assistant_calls and assistant_calls[0]["tool_calls"][0]["id"] == "echo-1", \
                    assistant_calls

                # ---- 3. the wire: one real tools/call with the model's own argument ----
                frames = [f for f in server.frames() if f.get("method")]
                methods = [f["method"] for f in frames]
                assert methods.count("tools/call") == 1, methods
                call = next(f for f in frames if f["method"] == "tools/call")
                assert call["params"] == {"name": "echo",
                    "arguments": {"text": "real-agent-call"}}, call

                # ---- 4. Core's own facts: the call settled KNOWN and closed its effect ----
                intents = completion_intents(native_state)
                targets = sorted(item.get("target") for item in intents)
                assert "KNOWN" in targets, targets
                scopes = sorted(item["binding"].get("scope") for item in intents)
                assert "echo_no_workspace" in scopes, scopes
                done = [row for row in exchange_rows(native_state) if row["state"] == "DONE"]
                methods_in_core = []
                for row in done:
                    payload = json.loads(row["payload"]) if isinstance(row["payload"], str) else row["payload"]
                    request = payload.get("request") or {}
                    if request.get("method"):
                        methods_in_core.append(request["method"])
                assert methods_in_core == ["initialize", "notifications/initialized",
                    "tools/call"], methods_in_core
                print("MCP_AGENT_NORMAL_EVIDENCE", str(root))
            finally:
                service.close()
                provider_server.shutdown(); provider_server.server_close(); provider_worker.join(2)
    finally:
        server.close()


def test_the_approval_the_model_waits_on_is_the_real_core_ticket_the_cli_can_see():
    """The ticket is Core's, it is visible to the consumer, and the CLI decides it."""
    root = Path(tempfile.mkdtemp(prefix="zonghe-mcp-agent-approval-"))
    server = ControlledMcpServer(mode="normal")
    provider_server, provider_worker, provider_calls = fixture_provider([
        tool_call("approval-visible"), text_turn("完成。")])
    try:
        service, native_state, workspace = build_service(root, server.endpoint,
            f"http://127.0.0.1:{provider_server.server_port}/v1", scope="echo_no_workspace")
        with LocalChannelServer(service):
            try:
                assert service.handle(dict(requestId="open", method="workbench.start",
                    payload=dict(workspacePath=str(workspace), prompt=PROMPT)))["ok"]
                # Bring the MCP session up: the two startup grants are decided, but the TOOL's
                # grant is deliberately NOT. The question is whether the ticket the model's own
                # tool call waits on is a real Core ticket a user can see and answer.
                drive_with_operator(root / STATE, service, until=lambda: _ticket_for(service, "echo"),
                    limit=2)
                visible = wait_snapshot(service, lambda s: any(
                    t["toolId"] == "echo" for t in s.get("pendingApprovals", [])), timeout_s=60)
                ticket = next(t for t in visible["pendingApprovals"] if t["toolId"] == "echo")
                assert ticket["requestId"].startswith("approval-"), ticket
                assert ticket["status"] == "PENDING", ticket
                assert ticket["invocationId"] and not ticket["invocationId"].startswith("mcp-op-"), ticket
                assert "approval-visible" in ticket["summary"], ticket
                assert ticket["expiresAt"] and ticket["authorityRevision"] == 1, ticket
                # The server has NOT been called yet: an approval nobody gave means no effect.
                assert [f for f in server.frames() if f.get("method") == "tools/call"] == [], server.frames()

                # The operator decides it through the CLI, exactly as `zonghe approve` does.
                reply = cli_approve(root / STATE, ticket["requestId"], request_id="cli-allow-echo")
                assert reply["ok"], reply
                assert reply["result"]["state"] == "ACKNOWLEDGED", reply
                assert reply["result"]["applied"] is False, reply

                # The pending ticket can disappear before the owner publishes its decision.
                # Read the evidence from a snapshot where both publication and execution settled.
                def decision_rows(snapshot):
                    return [row for row in snapshot["timeline"]["rows"]
                            if row["kind"] == "APPROVAL_DECIDED"
                            and ticket["requestId"] in row["summary"]]

                def settled(snapshot):
                    pending = any(row["requestId"] == ticket["requestId"]
                                  for row in snapshot.get("pendingApprovals", []))
                    return (not pending and bool(decision_rows(snapshot))
                            and snapshot["header"]["execution"] in {
                                "BLOCKED", "FINISHED", "FAILED", "CANCELLED"})

                closed = wait_snapshot(service, settled, timeout_s=60)
                assert [f for f in server.frames() if f.get("method") == "tools/call"], server.frames()
                decided_rows = decision_rows(closed)
                assert decided_rows, closed["timeline"]["rows"]
                assert "ALLOWED" in decided_rows[0]["summary"], decided_rows
                print("MCP_AGENT_APPROVAL_EVIDENCE", str(root))
            finally:
                service.close()
                provider_server.shutdown(); provider_server.server_close(); provider_worker.join(2)
    finally:
        server.close()


def test_an_unknown_tool_outcome_is_never_continued_as_if_it_succeeded():
    """`unproven_workspace` cannot be proven, so the loop stops instead of asking the model on."""
    root = Path(tempfile.mkdtemp(prefix="zonghe-mcp-agent-unknown-"))
    server = ControlledMcpServer(mode="normal")
    provider_server, provider_worker, provider_calls = fixture_provider([
        tool_call("cannot-prove"), text_turn("我把它当作成功了。")])
    try:
        service, native_state, workspace = build_service(root, server.endpoint,
            f"http://127.0.0.1:{provider_server.server_port}/v1",
            scope="unproven_workspace")
        with LocalChannelServer(service):
            try:
                assert service.handle(dict(requestId="open", method="workbench.start",
                    payload=dict(workspacePath=str(workspace), prompt=PROMPT)))["ok"]

                def stopped():
                    return service.handle(dict(requestId="stop-peek", method="workbench.snapshot",
                        payload={}))["result"]["header"]["execution"] in {
                        "BLOCKED", "FINISHED", "FAILED", "CANCELLED"}

                drive_with_operator(root / STATE, service, until=stopped)
                ended = wait_snapshot(service, lambda s: s["header"]["execution"] in {
                    "BLOCKED", "FINISHED", "FAILED", "CANCELLED"}, timeout_s=60)
                # The call really happened on the wire...
                assert [f for f in server.frames() if f.get("method") == "tools/call"], server.frames()
                # ...and its outcome is UNKNOWN, so the loop stopped for review.
                assert ended["header"]["verdict"] == "UNKNOWN", ended["header"]
                assert ended["header"]["terminationReason"] == "UNKNOWN_ACTION_REQUIRES_REVIEW", ended["header"]
                # The model was NEVER asked a second time: it cannot treat uncertainty as
                # success, because it is not given the chance to.
                assert len(provider_calls) == 1, provider_calls
                assert "我把它当作成功了" not in json.dumps(
                    [call for call in provider_calls], ensure_ascii=False)
                intents = completion_intents(native_state)
                assert any(item.get("target") == "UNKNOWN" for item in intents), intents
                print("MCP_AGENT_UNKNOWN_EVIDENCE", str(root))
            finally:
                service.close()
                provider_server.shutdown(); provider_server.server_close(); provider_worker.join(2)
    finally:
        server.close()


def test_a_disabled_extension_cannot_dispatch_under_its_old_enabled_generation():
    """After a revoke, a NEW task cannot reach the server: Core's own generation says so."""
    root = Path(tempfile.mkdtemp(prefix="zonghe-mcp-agent-disabled-"))
    server = ControlledMcpServer(mode="normal")
    provider_server, provider_worker, provider_calls = fixture_provider([
        tool_call("before-disable"), text_turn("完成。")])
    try:
        service, native_state, workspace = build_service(root, server.endpoint,
            f"http://127.0.0.1:{provider_server.server_port}/v1", scope="echo_no_workspace")
        with LocalChannelServer(service):
            try:
                assert service.handle(dict(requestId="open", method="workbench.start",
                    payload=dict(workspacePath=str(workspace), prompt=PROMPT)))["ok"]
                drive_with_operator(root / STATE, service, until=lambda: False,
                    limit=3, timeout_s=240)
                wait_snapshot(service, lambda s: s["header"]["execution"] in {
                    "BLOCKED", "FINISHED", "FAILED", "CANCELLED"}, timeout_s=60)
                snapshot = service.handle(dict(requestId="peek", method="workbench.snapshot",
                    payload={}))["result"]
                task_id = snapshot["activeSessionId"]
                control_before = contract_control(native_state)
                assert control_before and control_before[0]["enabled"] == 1, control_before
                generation_before = control_before[0]["generation"]
                dispatched_before = len([f for f in server.frames() if f.get("method") == "tools/call"])
                assert dispatched_before == 1, server.frames()

                # ---- revoke through the consumer surface ----
                reply = cli_mcp(root / STATE, task_id=task_id, operation="disable",
                    request_id="cli-disable")
                assert reply["ok"], reply
                assert reply["result"]["state"] == "QUEUED", reply

                def revoked(state):
                    block = state.get("mcpOperation") or {}
                    return block.get("requestId") == "cli-disable" and block.get("state") in {
                        "APPLIED", "REFUSED", "UNKNOWN"}

                # A revoke is itself an authorized effect, so it gets its own ticket; decide it
                # through the same CLI path and let the owner re-drive the same record.
                decided_revoke = False
                deadline = time.monotonic() + 240
                while time.monotonic() < deadline:
                    state = service.handle(dict(requestId="peek", method="workbench.snapshot",
                        payload={}))["result"]
                    if revoked(state):break
                    tickets = [t for t in state.get("pendingApprovals", [])
                        if str(t.get("invocationId", "")).startswith("mcp-op-")]
                    if tickets and not decided_revoke:
                        assert cli_approve(root / STATE, tickets[0]["requestId"],
                            request_id="cli-allow-disable")["ok"]
                        decided_revoke = True
                    time.sleep(0.05)
                assert revoked(service.handle(dict(requestId="peek", method="workbench.snapshot",
                    payload={}))["result"]), "the revoke never settled"

                # ---- Core's own control row moved forward and is now disabled ----
                control_after = contract_control(native_state)
                assert control_after[0]["enabled"] == 0, control_after
                assert control_after[0]["generation"] > generation_before, (generation_before, control_after)
                # Every binding already made carries the OLD generation; none carries the new
                # one, so no old dispatch can claim to be current.
                assert generation_before in binding_generations(native_state)
                assert control_after[0]["generation"] not in binding_generations(native_state)

                # ---- a NEW task cannot dispatch the disabled resource ----
                # Two independent fences exist here, and the assertion names both rather than
                # pretending one of them is the other:
                #
                #   (a) Core itself now refuses the resource: `enabled=0` and the generation
                #       advanced, so the reviewed startup action can no longer be admitted;
                #   (b) the Host will not start a second run while this session still holds a
                #       live MCP producer, which is why the second `workbench.start` is refused
                #       before it can reach Core at all.
                #
                # Either way the property under test holds -- the old enabled generation buys
                # no new dispatch -- and the evidence for it is Core's own row plus the
                # unchanged server record, not the Host's account of itself.
                before = len(server.requests)
                second = service.handle(dict(requestId="open-2", method="workbench.start",
                    payload=dict(workspacePath=str(workspace), prompt=PROMPT)))
                if second["ok"]:
                    wait_snapshot(service, lambda s: s["header"]["execution"] in {
                        "BLOCKED", "FAILED", "CANCELLED", "FINISHED"}, timeout_s=60)
                else:
                    # (b): the Host refused to start a competing session; no Core action and no
                    # wire traffic can have happened, which is exactly what is asserted next.
                    assert second["error"]["code"] in {"NATIVE_JOBS_ACTIVE", "TASK_BUSY"}, second
                control_final = contract_control(native_state)
                # Core's own counter proves no new reviewed startup was ever admitted.
                assert control_final[0]["total_started"] == control_after[0]["total_started"], (
                    control_after, control_final)
                # Not one new byte reached the MCP server for the disabled extension.
                assert len(server.requests) == before, (before, len(server.requests))
                # And no second tool call was ever made.
                assert len([f for f in server.frames() if f.get("method") == "tools/call"]) == 1
                print("MCP_AGENT_DISABLED_EVIDENCE", str(root))
            finally:
                service.close()
                provider_server.shutdown(); provider_server.server_close(); provider_worker.join(2)
    finally:
        server.close()
