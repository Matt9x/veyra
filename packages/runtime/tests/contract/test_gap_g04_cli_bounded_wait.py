"""G04-CLI — bounded creation wait + requestId recovery (owner decision G04-CLI=A).

Creation commands (start/startVerification/startDiscovery/fork and submitMessage follow_up) use
an explicit finite wait capped at 15s. On HOST_REQUEST_TIMEOUT the SAME requestId and payload are
resent once to recover the Host's settled result (the Host dedups by requestId and refuses a
different payload under the same id with REQUEST_CONFLICT). If still unsettled the receipt records
OUTCOME_UNKNOWN and automatic retry stops. Ordinary requests keep the existing 5s wait.

Every fixture here monkeypatches ``native_cli.local_request``: no Host/Core subprocess, no real
profile, credential, model or network is read. The genuine separate-Host golden path (the preserved
6.03s registered-workspace start) is exercised by the G04 conversation-inheritance window, not here.
"""
from __future__ import annotations

import importlib
from pathlib import Path

import pytest

cli = importlib.import_module("zonghe_runtime.runtime.native_cli")
contracts = importlib.import_module("zonghe_runtime.desktop.contracts")


def _ok(request_id, **extra):
    return {"requestId": request_id, "ok": True, **extra}


def _err(request_id, code):
    return {"requestId": request_id, "ok": False, "error": {"code": code, "message": code}}


def _req(method, payload=None, rid="r1"):
    return {"requestId": rid, "method": method, "payload": payload or {}}


@pytest.fixture
def host(monkeypatch):
    calls = []

    def install(script):
        calls.clear()
        seq = list(script)

        def fake(state_root, request, *, timeout_s):
            calls.append({"request": request, "timeout_s": timeout_s})
            return seq.pop(0) if seq else _ok(request.get("requestId"))
        monkeypatch.setattr(cli, "local_request", fake)
        return calls
    return install


def test_ordinary_request_keeps_the_existing_five_second_wait(host):
    calls = host([_ok("r1", state="QUEUED")])
    reply = cli.dispatch_request(Path("."), _req("workbench.snapshot"))
    assert calls[0]["timeout_s"] == 5.0 and len(calls) == 1 and reply["ok"]


def test_creation_start_uses_the_fifteen_second_cap_without_recovery(host):
    calls = host([_ok("r1", taskId="t1", state="QUEUED")])
    reply = cli.dispatch_request(Path("."), _req("workbench.start", {"workspacePath": "/w", "prompt": "p"}))
    assert calls[0]["timeout_s"] == 15.0 and len(calls) == 1 and reply.get("taskId") == "t1"


def test_timeout_recovers_the_settled_result_with_the_same_request_id_and_payload(host):
    calls = host([_err("r1", "HOST_REQUEST_TIMEOUT"), _ok("r1", taskId="t1", state="QUEUED")])
    request = _req("workbench.start", {"workspacePath": "/w", "prompt": "p"})
    reply = cli.dispatch_request(Path("."), request)
    assert len(calls) == 2 and reply.get("taskId") == "t1"
    assert calls[0]["request"] == calls[1]["request"] == request
    assert calls[1]["timeout_s"] == 15.0


def test_double_timeout_records_outcome_unknown_and_stops_retrying(host):
    calls = host([_err("r1", "HOST_REQUEST_TIMEOUT"), _err("r1", "HOST_REQUEST_TIMEOUT")])
    reply = cli.dispatch_request(Path("."), _req("workbench.start", {"workspacePath": "/w", "prompt": "p"}))
    assert len(calls) == 2 and reply["ok"] is False
    assert reply["error"]["code"] == "OUTCOME_UNKNOWN" and reply["requestId"] == "r1"
    assert "taskId" not in reply  # never claims an applied task on unknown effect


def test_follow_up_is_a_creation_command(host):
    calls = host([_ok("r1", taskId="t2", state="QUEUED")])
    cli.dispatch_request(Path("."), _req("workbench.submitMessage", {"kind": "follow_up", "content": "c"}))
    assert calls[0]["timeout_s"] == 15.0


def test_fork_is_a_creation_command(host):
    calls = host([_ok("r1", taskId="t3", state="QUEUED")])
    cli.dispatch_request(Path("."), _req("workbench.fork", {"prompt": "p"}))
    assert calls[0]["timeout_s"] == 15.0


def test_ordinary_message_is_not_a_creation_command(host):
    calls = host([_ok("r1")])
    cli.dispatch_request(Path("."), _req("workbench.submitMessage", {"kind": "answer", "content": "c"}))
    assert calls[0]["timeout_s"] == 5.0


def test_recovery_conflict_is_surfaced_not_swallowed(host):
    host([_err("r1", "HOST_REQUEST_TIMEOUT"), _err("r1", "REQUEST_CONFLICT")])
    reply = cli.dispatch_request(Path("."), _req("workbench.start", {"workspacePath": "/w", "prompt": "p"}))
    assert reply["ok"] is False and reply["error"]["code"] == "REQUEST_CONFLICT"


def test_non_timeout_error_returns_directly_without_recovery(host):
    calls = host([_err("r1", "WORKSPACE_NOT_AUTHORIZED")])
    reply = cli.dispatch_request(Path("."), _req("workbench.start", {"workspacePath": "/w", "prompt": "p"}))
    assert len(calls) == 1 and reply["error"]["code"] == "WORKSPACE_NOT_AUTHORIZED"


def test_the_creation_wait_control_can_go_red(host):
    # Plant the defect: serve creation at the ordinary 5s wait. The 15s assertion must fail.
    calls = host([_ok("r1", taskId="t1", state="QUEUED")])
    original = cli.CREATION_WAIT_CAP_S
    try:
        cli.CREATION_WAIT_CAP_S = 5.0
        cli.dispatch_request(Path("."), _req("workbench.start", {"workspacePath": "/w", "prompt": "p"}))
        assert calls[0]["timeout_s"] == 15.0, "the control failed to detect a planted 5s creation wait"
    except AssertionError:
        pass  # expected: the planted defect reddens the control
    else:
        raise AssertionError("plant-back did not redden the 15s control")
    finally:
        cli.CREATION_WAIT_CAP_S = original