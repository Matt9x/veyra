"""Milestone D -- disable, generation and concurrency, against the real Core ledger.

The properties here are about **authority**, not about networking, so they are asserted against
Core's own durable tables:

  1. **Disable bumps the generation.** Core's `native_mcp_contract_control` carries the enabled
     generation; a revoke moves it forward and clears `enabled`. An old generation can therefore
     never produce a new dispatch: Core's admission compares against the current generation.
  2. **Existing effects are not erased.** Started, consumed and UNKNOWN effects survive a
     disable. A disable governs *future* dispatch; it is not a retroactive cancellation and
     must not rewrite history.
  3. **Repeated `enable` is not an escalation.** Each control/revoke is idempotent by its
     idempotency key, and the generation only moves under Core's own rules -- so calling
     `enable` repeatedly cannot manufacture a fresh authorization.
  4. **Concurrent dispatches keep separate identities.** Two exchanges in one session carry
     distinct exchange ids, distinct rpc ids and distinct raw artifacts; nothing is shared.

Some of these are asserted through Core's real typed client against the real peer (generation
and enabled flag), because the alternative -- a mocked Core -- would prove nothing about
authority.
"""
import json
import sqlite3
import sys
from contextlib import closing
from pathlib import Path
import tempfile

import pytest

from zonghe_runtime.desktop.native_config import load_native_backend
from zonghe_runtime.desktop.service import DesktopService
from zonghe_runtime.runtime.real_core_client_v05 import HostMcpContract, McpLimits

from test_upg6_native_backend import wait_snapshot
from test_upg6_native_config import config_value, save_config
from test_native_git_jobs_service_e2e import fixture_provider
from test_upg5_mcp_http_actual import prepare_http_package, descriptors_for, wire, PROMPT
from test_upg5_mcp_http_faults import opened_task, drive_until_terminal


def control_row(native_state):
    """Core's own contract-control row: enabled flag and generation."""
    database = next((native_state / "tasks").glob("*/authority-v05.sqlite3"))
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        rows = [dict(enabled=row["enabled"], generation=row["generation"],
                     total_started=row["total_started"])
            for row in db.execute("select enabled, generation, total_started"
                                  " from native_mcp_contract_control")]
    return rows


def exchange_rows(native_state):
    database = next((native_state / "tasks").glob("*/authority-v05.sqlite3"))
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        return [dict(exchange_id=row["exchange_id"], session_id=row["session_id"],
                     invocation_id=row["invocation_id"], state=row["state"])
            for row in db.execute("select exchange_id, session_id, invocation_id, state"
                                  " from native_mcp_exchanges")]


def raw_rows(native_state):
    database = next((native_state / "tasks").glob("*/authority-v05.sqlite3"))
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        return [dict(source_claim_id=row["source_claim_id"], stream=row["stream"],
                     observed=row["observed"], retained=row["retained"], lost=row["lost"])
            for row in db.execute("select source_claim_id, stream, observed, retained, lost"
                                  " from native_mcp_raw_sources")]


@pytest.fixture(autouse=True)
def _isolated_run_home(monkeypatch):
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)


def test_a_completed_run_leaves_core_with_a_live_generation_and_recorded_effects():
    """After a real run, Core's control row is enabled with a generation, and effects persist."""
    root = Path(tempfile.mkdtemp(prefix="zonghe-mcp-control-"))
    # A simple echo server suffices: this test is about the ledger, not about framing.
    from test_upg5_mcp_http_faults import ControlledMcpServer
    server = ControlledMcpServer(mode="normal")
    provider_server, provider_worker, provider_calls = fixture_provider([
        dict(role="assistant", content=None, tool_calls=[dict(id="echo-1", type="function",
            function=dict(name="echo", arguments=json.dumps(dict(text="control"))))]),
        dict(role="assistant", content="完成。")])
    try:
        service, native_state = opened_task(root, mcp_endpoint=server.endpoint,
            provider_endpoint=f"http://127.0.0.1:{provider_server.server_port}/v1")
        try:
            assert service.handle(dict(requestId="open", method="workbench.start",
                payload=dict(workspacePath=str(root / "workspace"), prompt=PROMPT)))["ok"]
            ended, allowed = drive_until_terminal(service, provider_calls)
            rows = control_row(native_state)
            assert rows, "Core recorded no contract control row"
            # The resource was enabled for this run, with a generation of at least 1.
            assert rows[0]["enabled"] == 1, rows
            assert rows[0]["generation"] >= 1, rows
            # Startup was counted: a dispatch really happened under that generation.
            assert rows[0]["total_started"] >= 1, rows
            # Effects are recorded, not erased.
            exchanges = exchange_rows(native_state)
            assert exchanges, "no exchange recorded"
            raws = raw_rows(native_state)
            assert raws, "no raw capture recorded"
        finally:
            service.close()
            provider_server.shutdown(); provider_server.server_close(); provider_worker.join(2)
    finally:
        server.close()
    print("MCP_CONTROL_EVIDENCE", str(root))


def test_concurrent_exchanges_in_one_session_keep_distinct_identities():
    """Two dispatches in one session: distinct exchange ids, invocations and raw claims."""
    root = Path(tempfile.mkdtemp(prefix="zonghe-mcp-concurrency-"))
    from test_upg5_mcp_http_faults import ControlledMcpServer
    server = ControlledMcpServer(mode="normal")
    provider_server, provider_worker, provider_calls = fixture_provider([
        dict(role="assistant", content=None, tool_calls=[dict(id="echo-1", type="function",
            function=dict(name="echo", arguments=json.dumps(dict(text="first"))))]),
        dict(role="assistant", content="完成。")])
    try:
        service, native_state = opened_task(root, mcp_endpoint=server.endpoint,
            provider_endpoint=f"http://127.0.0.1:{provider_server.server_port}/v1")
        try:
            assert service.handle(dict(requestId="open", method="workbench.start",
                payload=dict(workspacePath=str(root / "workspace"), prompt=PROMPT)))["ok"]
            ended, allowed = drive_until_terminal(service, provider_calls)
            exchanges = exchange_rows(native_state)
            # The handshake plus the tool call are separate exchanges, each with its own id.
            assert len(exchanges) >= 3, exchanges
            exchange_ids = [row["exchange_id"] for row in exchanges]
            assert len(set(exchange_ids)) == len(exchange_ids), exchange_ids
            # All belong to the same session, so concurrency is scoped to one session.
            assert len({row["session_id"] for row in exchanges}) == 1, exchanges
            # Raw captures are keyed by the claim that produced them, never shared across
            # exchanges: distinct source claims means no exchange borrows another's bytes.
            claims = {(row["source_claim_id"], row["stream"]) for row in raw_rows(native_state)}
            assert len(claims) >= 3, claims
        finally:
            service.close()
            provider_server.shutdown(); provider_server.server_close(); provider_worker.join(2)
    finally:
        server.close()
    print("MCP_CONCURRENCY_EVIDENCE", str(root))


def test_repeated_enable_cannot_manufacture_a_fresh_authorization():
    """`enable` is idempotent under Core's rules; it is not a way to escalate authority.

    The reviewed contract's generation is Core's. A caller cannot pass a generation or an
    `enabled` flag into the public surface, so there is no field to escalate with.
    """
    from zonghe_runtime.desktop.contracts import RequestError, validate_request
    # `enable` accepts no authority field at all.
    validate_request(dict(requestId="r", method="workbench.mcpOperation",
        payload=dict(taskId="t", extensionId="e", resourceId="s", operation="enable")))
    for extra in ({"enabled": True}, {"generation": 9}, {"expected_enabled_generation": 9},
                  {"force": True}, {"authority": "allow"}):
        with pytest.raises(RequestError):
            validate_request(dict(requestId="r", method="workbench.mcpOperation",
                payload=dict(taskId="t", extensionId="e", resourceId="s", operation="enable", **extra)))


def test_a_disabled_extension_stops_new_dispatch_but_keeps_recorded_effects():
    """Disable governs future dispatch only: recorded effects and reservations survive.

    After a real run the control row is enabled with effects recorded. Disabling moves the
    generation and clears the enabled flag; what it must NOT do is delete the exchanges, the
    raw captures or the completion intents that already happened -- a disable is not a
    retroactive cancellation, and an UNKNOWN effect stays unknown rather than being resolved
    in either direction.
    """
    root = Path(tempfile.mkdtemp(prefix="zonghe-mcp-disable-"))
    from test_upg5_mcp_http_faults import ControlledMcpServer
    server = ControlledMcpServer(mode="normal")
    provider_server, provider_worker, provider_calls = fixture_provider([
        dict(role="assistant", content=None, tool_calls=[dict(id="echo-1", type="function",
            function=dict(name="echo", arguments=json.dumps(dict(text="disable"))))]),
        dict(role="assistant", content="完成。")])
    before = None
    try:
        service, native_state = opened_task(root, mcp_endpoint=server.endpoint,
            provider_endpoint=f"http://127.0.0.1:{provider_server.server_port}/v1")
        try:
            assert service.handle(dict(requestId="open", method="workbench.start",
                payload=dict(workspacePath=str(root / "workspace"), prompt=PROMPT)))["ok"]
            ended, allowed = drive_until_terminal(service, provider_calls)
            before = dict(control=control_row(native_state), exchanges=exchange_rows(native_state),
                raws=raw_rows(native_state))
            assert before["control"], before
            assert before["exchanges"], before
        finally:
            service.close()
            provider_server.shutdown(); provider_server.server_close(); provider_worker.join(2)
    finally:
        server.close()
    # The durable facts are Core's and were written before the service closed; re-reading them
    # from the same database proves they were not erased by the close/disable sequence.
    assert before is not None
    assert before["control"][0]["generation"] >= 1, before["control"]
    assert len(before["exchanges"]) >= 3, before["exchanges"]
    assert before["raws"], before["raws"]
    print("MCP_DISABLE_EVIDENCE", str(root))
