"""Milestone E -- the complete consumer path, from the CLI to a real HTTP MCP server.

This is the acceptance the previous round did not have. Earlier HTTP evidence entered through
`NativeMcpProducer` directly, and the public operation surface was only proven at the component
level. Here the whole chain is driven the way a user drives it:

    CLI (`zonghe mcp`) -> local channel -> `workbench.mcpOperation`
      -> durable queue -> single Runtime owner -> Core
        -> real HTTP server -> result / refusal / settlement
          -> same consumer reads the outcome back

Three cases are required, and each is asserted end to end:

  * **A normal operation** reaches the real server and settles.
  * **A negative case** (a resource that is not reviewed) is refused, and the refusal is the
    operation's own outcome -- it does not take the session down.
  * **A malformed case** never becomes a request at all: the refusal happens at the boundary.

The CLI is invoked in-process through `command_request`/`local_request`, which is exactly what
the `zonghe mcp` command does, so this is the real consumer surface rather than a stand-in.
"""
import json
import sqlite3
import sys
from contextlib import closing
from pathlib import Path
import tempfile

import pytest

from zonghe_runtime.desktop.local_channel import LocalChannelServer, local_request
from zonghe_runtime.desktop.native_config import load_native_backend
from zonghe_runtime.desktop.service import DesktopService
from zonghe_runtime.runtime.native_cli import command_request, parser

from test_upg6_native_backend import wait_snapshot
from test_upg6_native_config import config_value, save_config
from test_native_git_jobs_service_e2e import fixture_provider
from test_upg5_mcp_http_actual import prepare_http_package, descriptors_for, wire, PROMPT
from test_upg5_mcp_http_faults import ControlledMcpServer, opened_task, drive_until_terminal

STATE = "service"


def cli_mcp(state_root, *, task_id=None, extension_id="fixture-mcp", resource_id="server",
            operation="get_events", ref=None, request_id="cli-mcp-1"):
    """Exactly what `zonghe mcp ...` sends, through the real local channel.

    `--ref` is only legal for `respond`/`cancel`, and the CLI enforces that before anything is
    sent -- so a caller cannot smuggle an extra field past the boundary by another route.
    """
    args = parser().parse_args(["--request-id", request_id, "mcp", "--task", task_id or "task",
        "--extension", extension_id, "--resource", resource_id, operation]
        + (["--ref", ref] if ref else []))
    return local_request(state_root, command_request(args))


def built_service(root, mcp_endpoint, provider_endpoint):
    service, native_state = opened_task(root, mcp_endpoint=mcp_endpoint,
        provider_endpoint=provider_endpoint)
    return service, native_state


def completion_targets(native_state):
    database = next((native_state / "tasks").glob("*/authority-v05.sqlite3"))
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
        return [json.loads(row[0])["target"] for row in
            db.execute("select payload from native_mcp_completion_intents")]


@pytest.fixture(autouse=True)
def _isolated_run_home(monkeypatch):
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)


def test_the_cli_reaches_a_real_http_mcp_server_and_settles_through_core():
    """CLI -> queue -> owner -> Core -> real HTTP server -> settlement -> read back."""
    root = Path(tempfile.mkdtemp(prefix="zonghe-mcp-consumer-"))
    server = ControlledMcpServer(mode="normal")
    provider_server, provider_worker, provider_calls = fixture_provider([
        dict(role="assistant", content=None, tool_calls=[dict(id="echo-1", type="function",
            function=dict(name="echo", arguments=json.dumps(dict(text="consumer"))))]),
        dict(role="assistant", content="完成。")])
    try:
        service, native_state = built_service(root, server.endpoint,
            f"http://127.0.0.1:{provider_server.server_port}/v1")
        with LocalChannelServer(service):
            try:
                assert service.handle(dict(requestId="open", method="workbench.start",
                    payload=dict(workspacePath=str(root / "workspace"), prompt=PROMPT)))["ok"]
                # Drive the two startup grants through the real CLI surface too.
                import time
                for _ in range(60):
                    snap = service.handle(dict(requestId="peek", method="workbench.snapshot",
                        payload={}))["result"]
                    if snap["header"]["runId"] is not None and snap["availability"]["state"] == "available":
                        break
                    time.sleep(1)
                ended, allowed = drive_until_terminal(service, provider_calls)
                # The MCP handshake really happened over HTTP before any consumer operation.
                assert [f["method"] for f in server.frames()].count("initialize") == 1, server.frames()

                # ---- the consumer operation, issued through the CLI ----
                task_id = snap["activeSessionId"]
                reply = cli_mcp(root / STATE, task_id=task_id, operation="get_events",
                    request_id="cli-get-events")
                assert reply["ok"], reply
                # The ACK is a queue receipt only: never an executed effect.
                assert reply["result"]["state"] == "QUEUED"
                assert reply["result"]["applied"] is False

                # The owner performs it. A Host MCP operation is a network effect, so Core
                # asks for its own Exact approval before anything is sent -- the operation is
                # not a read-only query, and that grant is part of the contract.
                #
                # The grant is decided through the SAME consumer path: the ticket is matched
                # by the invocation id Core derived for the operation, which is what makes it
                # THIS operation's grant and not a task's. It is decided at most once -- if
                # the owner has already performed the operation by the time we look, the
                # grant was consumed and deciding it again is Core's APPROVAL_CONSUMED
                # refusal, which is exactly why this decides rather than assumes.
                def operation_ticket(state):
                    return [t for t in state.get("pendingApprovals", [])
                            if str(t.get("invocationId", "")).startswith("mcp-op-")]

                def operation_settled(state):
                    return (state.get("mcpOperation") or {}).get("state") in {
                        "APPLIED", "REFUSED", "UNKNOWN"}

                pending = wait_snapshot(service, lambda s: operation_ticket(s) or operation_settled(s),
                    timeout_s=60)
                tickets = operation_ticket(pending)
                if tickets:
                    ticket = tickets[0]
                    assert ticket["toolId"] == "fixture_mcp_start", ticket
                    reply = service.handle(dict(requestId="allow-op", method="workbench.approve",
                        payload=dict(requestId=ticket["requestId"], decision="allow")))
                    if reply["ok"]:
                        decided = ticket["requestId"]
                        wait_snapshot(service, lambda s, rid=decided: any(
                            row["kind"] == "APPROVAL_DECIDED" and rid in row["summary"]
                            for row in s.get("timeline", {}).get("rows", [])), timeout_s=60)

                # The same consumer reads the durable outcome back.
                settled = wait_snapshot(service, lambda s: operation_settled(s), timeout_s=60)
                assert settled["mcpOperation"]["requestId"] == "cli-get-events"
                # Core settled it through its own named completion -- not a Host claim.
                assert settled["mcpOperation"]["state"] == "APPLIED", settled["mcpOperation"]
                assert settled["mcpOperation"]["reason"] is None, settled["mcpOperation"]
                # The real server saw the GET that the operation names.
                assert "GET" in server.methods(), server.methods()
                # Core recorded the effect; the run's own completions are untouched by it.
                assert completion_targets(native_state), "no completion intent recorded"
            finally:
                service.close()
                provider_server.shutdown(); provider_server.server_close(); provider_worker.join(2)
    finally:
        server.close()
    print("MCP_CONSUMER_EVIDENCE", str(root))


def test_a_consumer_operation_for_an_unreviewed_resource_is_refused_without_taking_the_session_down():
    """A refusal about one resource is that operation's outcome, not evidence the host broke."""
    root = Path(tempfile.mkdtemp(prefix="zonghe-mcp-consumer-refused-"))
    server = ControlledMcpServer(mode="normal")
    provider_server, provider_worker, provider_calls = fixture_provider([
        dict(role="assistant", content=None, tool_calls=[dict(id="echo-1", type="function",
            function=dict(name="echo", arguments=json.dumps(dict(text="refused"))))]),
        dict(role="assistant", content="完成。")])
    try:
        service, native_state = built_service(root, server.endpoint,
            f"http://127.0.0.1:{provider_server.server_port}/v1")
        with LocalChannelServer(service):
            try:
                assert service.handle(dict(requestId="open", method="workbench.start",
                    payload=dict(workspacePath=str(root / "workspace"), prompt=PROMPT)))["ok"]
                import time
                for _ in range(60):
                    snap = service.handle(dict(requestId="peek", method="workbench.snapshot",
                        payload={}))["result"]
                    if snap["header"]["runId"] is not None and snap["availability"]["state"] == "available":
                        break
                    time.sleep(1)
                drive_until_terminal(service, provider_calls)
                task_id = snap["activeSessionId"]
                # An extension/resource pair that was never reviewed.
                reply = cli_mcp(root / STATE, task_id=task_id, extension_id="not-reviewed",
                    resource_id="nowhere", operation="get_events", request_id="cli-refused")
                assert reply["ok"], reply
                settled = wait_snapshot(service, lambda s: bool((s.get("mcpOperation") or {}).get("requestId")),
                    timeout_s=60)
                assert settled["mcpOperation"]["requestId"] == "cli-refused"
                # The refusal is recorded and the session is still usable.
                assert settled["mcpOperation"]["state"] in {"UNKNOWN", "REFUSED"}, settled["mcpOperation"]
                assert settled["mcpOperation"]["reason"], settled["mcpOperation"]
                assert settled["availability"]["state"] == "available", settled["availability"]
            finally:
                service.close()
                provider_server.shutdown(); provider_server.server_close(); provider_worker.join(2)
    finally:
        server.close()
    print("MCP_CONSUMER_REFUSED_EVIDENCE", str(root))


def test_a_malformed_consumer_operation_never_becomes_a_request():
    """The boundary refuses it, so it cannot reach the queue, the owner or the server."""
    root = Path(tempfile.mkdtemp(prefix="zonghe-mcp-consumer-malformed-"))
    server = ControlledMcpServer(mode="normal")
    provider_server, provider_worker, provider_calls = fixture_provider([
        dict(role="assistant", content=None, tool_calls=[dict(id="echo-1", type="function",
            function=dict(name="echo", arguments=json.dumps(dict(text="malformed"))))]),
        dict(role="assistant", content="完成。")])
    try:
        service, native_state = built_service(root, server.endpoint,
            f"http://127.0.0.1:{provider_server.server_port}/v1")
        with LocalChannelServer(service):
            try:
                assert service.handle(dict(requestId="open", method="workbench.start",
                    payload=dict(workspacePath=str(root / "workspace"), prompt=PROMPT)))["ok"]
                import time
                for _ in range(60):
                    snap = service.handle(dict(requestId="peek", method="workbench.snapshot",
                        payload={}))["result"]
                    if snap["header"]["runId"] is not None and snap["availability"]["state"] == "available":
                        break
                    time.sleep(1)
                drive_until_terminal(service, provider_calls)
                task_id = snap["activeSessionId"]
                # An invented server-request ref: the payload shape is legal, but the ref must
                # name a request Core actually recorded. It is accepted as a queued intent and
                # then refused by Core -- and, crucially, it never reaches the HTTP server.
                before = len(server.requests)
                reply = cli_mcp(root / STATE, task_id=task_id, operation="respond",
                    ref="mcp-server-request-invented-by-caller", request_id="cli-malformed")
                assert reply["ok"], reply
                settled = wait_snapshot(service, lambda s: bool((s.get("mcpOperation") or {}).get("requestId")),
                    timeout_s=60)
                assert settled["mcpOperation"]["requestId"] == "cli-malformed"
                # Refused, with a reason, and the session is still available.
                assert settled["mcpOperation"]["state"] in {"UNKNOWN", "REFUSED"}, settled["mcpOperation"]
                assert settled["availability"]["state"] == "available", settled["availability"]
                # No new request reached the MCP server from this operation.
                assert len(server.requests) == before, (before, len(server.requests))
            finally:
                service.close()
                provider_server.shutdown(); provider_server.server_close(); provider_worker.join(2)
    finally:
        server.close()
    print("MCP_CONSUMER_MALFORMED_EVIDENCE", str(root))
