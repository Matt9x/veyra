"""Slice 2 RED — the Backend's bounded, durable MCP operation queue.

`workbench.mcpOperation` must be accepted the way every other owner action is: a durable
record, a bounded queue, an acknowledgement that says only `QUEUED`, and the work done on the
ONE owner thread. What this control refuses is the specific failure that makes a "queued" MCP
host dangerous:

  * an ACK that claims the operation happened -- `state=QUEUED` and `applied=False` only, so a
    caller cannot read a queued intent as an executed effect;
  * a second request under the same requestId with DIFFERENT content -- the idempotency replay
    must be byte-identical, or it aliases two intents under one id;
  * an operation queued with no active session, or against a task the caller did not name;
  * wire or authority material reaching the queue at all: the record holds exactly the four
    contract fields plus the one legal ref, and nothing else.

The durable-file shape is asserted too, because a restart must not resurrect a half-written
record as a live operation: recovery shows the record's own state and never dispatches it.

The session used here is the deterministic verification-only entry: a real Core run, a real
owner thread and no model call, so the control measures the queue and never a model turn.
"""
import json
import os
from pathlib import Path
import sys

import pytest

from zonghe_runtime.desktop.native_config import load_native_backend
from zonghe_runtime.desktop.service import DesktopService

from test_upg6_native_backend import wait_snapshot
from test_upg6_native_config import config_value, save_config

RUNTIME = Path(__file__).resolve().parents[2]
CHECK_COMMAND = ["python", "-I", "checker.py"] if os.name == "nt" else ["sh", "checker.sh", "requirement.py"]
PROMPT = "验收命令：" + json.dumps(CHECK_COMMAND) + "\n预期退出码：0"


def _checker(workspace):
    (workspace / "requirement.py").write_bytes(b"class Requirement: pass\n")
    if os.name == "nt":
        name = "checker.py"
        body = (
            "import pathlib\n"
            "assert pathlib.Path('requirement.py').read_text().strip()=='class Requirement: pass'\n"
            "print('ACTUAL PHASE CHECK')\n"
        )
    else:
        name = "checker.sh"
        body = (
            "{ IFS= read -r line || exit 1\n"
            "  [ \"$line\" = 'class Requirement: pass' ] || exit 1\n"
            "  if IFS= read -r extra || [ -n \"$extra\" ]; then exit 1; fi\n"
            "} < \"$1\"\n"
            "printf '%s\\n' 'ACTUAL PHASE CHECK'\n"
        )
    (workspace / name).write_text(body, encoding="utf-8")


def _configuration(tmp_path, workspace):
    value = config_value(workspace, "http://127.0.0.1:9/v1")
    value["capabilities"] = ["read", "command"]
    value["tool_effects"].update(run_command="NON_IDEMPOTENT_COMMAND", run_tests="NON_IDEMPOTENT_COMMAND")
    # Use a real checker executable that fits Core's unchanged resource snapshot cap.
    executable = Path(sys.executable if os.name == "nt" else "/bin/sh").resolve()
    value["commands"] = dict(enabled=True, executables=[dict(alias=CHECK_COMMAND[0], path=str(executable))],
                             max_timeout_s=30)
    profile = tmp_path / "permissions.json"
    profile.write_text(json.dumps(dict(policy_version="v2", rules=[
        dict(capabilities=["read"], authorization="allow"),
        dict(capabilities=["command"], authorization="prompt")])), encoding="utf-8")
    value["permission_profile"] = str(profile)
    return save_config(tmp_path, value)


@pytest.fixture(autouse=True)
def _isolated_run_home(monkeypatch):
    # The run home is per-test state; a leaked ambient one would point two tests at one Core.
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)


def opened_service(tmp_path):
    """A real Core run and an idle owner thread -- the state an operation is queued against."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    _checker(workspace)
    configuration = _configuration(tmp_path, workspace)
    native_state = tmp_path / "native"
    backend = load_native_backend(configuration, native_state)
    service = DesktopService(state_root=tmp_path / "service", backend=backend)
    try:
        ack = service.handle(dict(requestId="open", method="workbench.startVerification",
            payload=dict(workspacePath=str(workspace), prompt=PROMPT)))
        assert ack["ok"], ack
        # Keep the real verification-only admission and one approved checker result.
        pending = wait_snapshot(service, lambda s: bool(s["pendingApprovals"])
            or s["header"]["execution"] in {"FAILED", "BLOCKED", "CANCELLED", "UNKNOWN"}
            or (s.get("verification") or {}).get("state") in {"REFUSED", "OUTCOME_UNKNOWN"})
        assert pending["pendingApprovals"], pending["header"]
        assert pending["header"]["runId"]
        approval = pending["pendingApprovals"][0]
        assert service.handle(dict(requestId="allow", method="workbench.approve",
            payload=dict(requestId=approval["requestId"], decision="allow")))["ok"]
        finished = wait_snapshot(service, lambda s: (s.get("verification") or {}).get("state")
            in {"EVIDENCE_RECORDED", "REFUSED", "OUTCOME_UNKNOWN"}, timeout_s=60)
        assert finished["verification"]["state"] == "EVIDENCE_RECORDED", finished["verification"]
        checks = finished["verification"]["checks"]
        assert len(checks) == 1 and checks[0]["exit_code"] == 0 and checks[0]["satisfied"] is True
    except BaseException:
        service.close()
        raise
    return service, native_state


def mcp_request(request_id, operation, **extra):
    """The raw dict the service boundary accepts -- same shape the desktop and CLI send."""
    payload = dict(taskId="task-1", extensionId="ext-1", resourceId="server-1", operation=operation, **extra)
    return {"requestId": request_id, "method": "workbench.mcpOperation", "payload": payload}


def test_an_operation_is_accepted_as_queued_and_never_as_applied(tmp_path):
    service, native_state = opened_service(tmp_path)
    try:
        reply = service.handle(mcp_request("mcp-1", "get_events"))
        assert reply["ok"], reply
        result = reply["result"]
        assert result["accepted"] is True
        assert result["applied"] is False
        assert result["state"] == "QUEUED"
        assert result["requestId"] == "mcp-1"
        # The acknowledgement names no result, no protocol state and no authority.
        assert set(result) == {"accepted", "requestId", "taskId", "applied", "state"}
    finally:
        service.close()


def test_the_same_request_id_with_different_content_is_a_conflict(tmp_path):
    service, native_state = opened_service(tmp_path)
    try:
        first = service.handle(mcp_request("mcp-1", "get_events"))
        assert first["result"]["state"] == "QUEUED"
        second = service.handle(mcp_request("mcp-1", "delete_session"))
        assert not second["ok"]
        assert second["error"]["code"] == "REQUEST_CONFLICT"
    finally:
        service.close()


def test_the_same_request_id_and_content_replays_without_a_second_record(tmp_path, monkeypatch):
    service, native_state = opened_service(tmp_path)
    queued_requests = []
    write = service.backend._atomic_json

    def observe_write(path, value):
        write(path, value)
        if Path(path).parent == native_state / "mcp-queue" and value.get("state") == "QUEUED":
            queued_requests.append(value["request_id"])

    monkeypatch.setattr(service.backend, "_atomic_json", observe_write)
    try:
        first = service.handle(mcp_request("mcp-1", "get_events"))
        replay = service.handle(mcp_request("mcp-1", "get_events"))
        assert replay["result"] == first["result"]

        def operation_published(snapshot):
            operation = snapshot.get("mcpOperation") or {}
            return (operation.get("requestId") == "mcp-1"
                    and operation.get("state") in {"APPLIED", "REFUSED", "UNKNOWN"})

        # The owner writes its terminal record before publishing the snapshot.
        # Windows can refuse a file open while the owner is replacing it.
        settled = wait_snapshot(service, operation_published)
        records = list((native_state / "mcp-queue").glob("*.json"))
        assert len(records) == 1
        record = json.loads(records[0].read_text(encoding="utf-8"))
        assert record["request_id"] == "mcp-1"
        assert record["state"] == settled["mcpOperation"]["state"]
        assert queued_requests == ["mcp-1"]
        assert record["payload"] == {"taskId": "task-1", "extensionId": "ext-1",
                                     "resourceId": "server-1", "operation": "get_events"}
        # Nothing wire-shaped or authority-shaped is persisted.
        assert set(record["payload"]) == {"taskId", "extensionId", "resourceId", "operation"}
    finally:
        service.close()


def test_a_ref_requiring_operation_without_its_ref_is_refused(tmp_path):
    service, native_state = opened_service(tmp_path)
    try:
        for request_id, operation in (("mcp-1", "respond"), ("mcp-2", "cancel")):
            reply = service.handle(mcp_request(request_id, operation))
            assert not reply["ok"], reply
        assert not list((native_state / "mcp-queue").glob("*.json"))
    finally:
        service.close()


def test_the_queue_is_bounded_and_reports_rather_than_growing_without_limit(tmp_path):
    service, native_state = opened_service(tmp_path)
    try:
        accepted = 0
        refused = None
        for index in range(40):
            reply = service.handle(mcp_request(f"mcp-{index}", "get_events"))
            if reply["ok"]:
                accepted += 1
            else:
                refused = reply["error"]["code"]
                break
        assert refused == "MCP_QUEUE_LIMIT"
        assert accepted < 40
        assert len(list((native_state / "mcp-queue").glob("*.json"))) == accepted
    finally:
        service.close()


def test_a_restart_does_not_resurrect_a_queued_operation_as_live(tmp_path):
    """A durable operation is history after a restart: loaded, shown, never re-dispatched.

    The record's own state is whatever the owner thread actually reached -- the assertion is
    not that it stayed `QUEUED`, but that a restart does not turn it back into live work. A
    queued intent whose effect may be unknown must never be re-driven by a new process.
    """
    service, native_state = opened_service(tmp_path)
    try:
        assert service.handle(mcp_request("mcp-1", "get_events"))["ok"]
        # Let the owner thread finish the operation so its durable terminal state is settled.
        settled = wait_snapshot(service, lambda s: bool((s.get("mcpOperation") or {}).get("requestId")), timeout_s=60)
        assert settled["mcpOperation"]["requestId"] == "mcp-1"
    finally:
        service.close()
    durable = json.loads(next((native_state / "mcp-queue").glob("*.json")).read_text(encoding="utf-8"))
    workspace = tmp_path / "workspace"
    configuration = _configuration(tmp_path, workspace)
    revived = DesktopService(state_root=tmp_path / "service",
                             backend=load_native_backend(configuration, native_state))
    try:
        assert "mcp-1" in revived.backend._mcp_commands
        # The state survives verbatim; the restarted process does not re-claim or re-run it.
        assert revived.backend._mcp_commands["mcp-1"]["state"] == durable["state"]
        assert durable["state"] != "QUEUED"
        snapshot = revived.handle(dict(requestId="snap", method="workbench.snapshot", payload={}))
        assert snapshot["ok"]
        assert snapshot["result"]["availability"]["reason"] == "HISTORY_READ_ONLY"
        # No new job was enqueued for a record this process did not create.
        assert revived.backend._jobs.empty()
    finally:
        revived.close()
