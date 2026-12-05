"""CLI coverage for the same Host protocol used by the workbench."""
import io
import json
import time

import pytest

from zonghe_runtime.desktop.contracts import validate_request as parse_request
from zonghe_runtime.runtime import native_cli, native_settings_cli


BINDING = "sha256:" + "a" * 64


@pytest.mark.parametrize(("argv", "method", "payload"), [
    (["status", "--session", "task-a"], "workbench.taskStatus", {"sessionId": "task-a"}),
    (["draft-mode", "draft-a", BINDING, "--display-binding", BINDING, "auto_edit"],
     "workbench.setDraftAutonomy", {"draftId": "draft-a", "digest": BINDING,
         "displayBinding": BINDING, "autonomyMode": "auto_edit"}),
    (["confirm-draft", "draft-a", BINDING, "accept", "--display-binding", BINDING],
     "workbench.confirmDraft", {"draftId": "draft-a", "digest": BINDING,
         "displayBinding": BINDING, "decision": "accept"}),
    (["delivery", "accept", "task-a", "delivery-a", "--display-binding", BINDING],
     "workbench.acknowledgeDelivery", {"sessionId": "task-a", "deliveryId": "delivery-a",
         "displayBinding": BINDING}),
    (["rollback", "preview", "--session", "task-a"], "workbench.rollbackPreview",
     {"sessionId": "task-a"}),
    (["rollback", "apply", "plan-a", "a" * 64, "--session", "task-a"], "workbench.rollback",
     {"sessionId": "task-a", "planId": "plan-a", "digest": "a" * 64}),
    (["steer", "adjust", "--session", "task-a"], "workbench.submitMessage",
     {"kind": "steer", "content": "adjust", "payload": {"sessionId": "task-a"}}),
    (["follow-up", "continue", "--session", "task-a"], "workbench.submitMessage",
     {"kind": "follow_up", "content": "continue", "payload": {"sessionId": "task-a"}}),
])
def test_targeted_cli_operation_matches_host_contract(argv, method, payload):
    request = parse_request(native_cli.command_request(native_cli.parser().parse_args(argv)))
    assert (request.method, request.payload) == (method, payload)


@pytest.mark.parametrize("explicit", [False, True])
def test_start_relies_on_host_resolved_mode_and_does_not_send_implicit_override(tmp_path, explicit):
    args = ["start", "--workspace", str(tmp_path), "read"]
    if explicit:
        args += ["--autonomy-mode", "plan"]
    request = parse_request(native_cli.command_request(native_cli.parser().parse_args(args)))
    assert request.payload == ({"workspacePath": str(tmp_path.resolve()), "prompt": "read"}
                               | ({"autonomyMode": "plan"} if explicit else {}))


def test_invalid_mode_is_refused_before_dispatch(monkeypatch, capsys):
    def no_request(*_args, **_kwargs):
        pytest.fail("invalid mode crossed the CLI boundary")

    monkeypatch.setattr(native_cli, "local_request", no_request)
    assert native_cli.main(["start", "--workspace", ".", "--autonomy-mode", "unsafe", "read"]) == 2
    assert capsys.readouterr().err == "CONTRACT_UNSUPPORTED\n"


def _ok(request, result):
    return {"requestId": request["requestId"], "ok": True, "result": result}


def _task(phase, *, task="task-a", verdict="UNKNOWN", **fields):
    return {"sessionId": task, "runId": "run-" + task, "phase": phase, "terminalReason": None,
            "verdict": verdict, "autonomyMode": "auto_edit", "isolationState": "VERIFIED", **fields}


def _delivery(task="task-a", *, verdict="PASS"):
    return {"sessionId": task, "runId": "run-" + task, "deliveryId": "delivery-a",
            "coreVerdict": verdict, "currentValidity": "CURRENT"}


def _wire_monitor(monkeypatch, states):
    requests = []
    states = iter(states)

    def reply(_root, request, **_kwargs):
        requests.append(request)
        if request["method"] == "workbench.start":
            return _ok(request, {"accepted": True, "taskId": "task-a", "autonomyMode": "auto_edit"})
        if request["method"] == "workbench.taskStatus":
            state = next(states)
            if state is None:
                return {"requestId": request["requestId"], "ok": False,
                        "error": {"code": "HOST_UNAVAILABLE"}}
            return _ok(request, state)
        assert request["method"] == "workbench.activityEvents", request
        payload = request["payload"]
        after = payload["afterSequence"]
        return _ok(request, {"schemaVersion": 1, "sessionId": payload["sessionId"], "cursor": after,
                             "events": [], "hasMore": False, "resetRequired": False})

    monkeypatch.setattr(native_cli, "local_request", reply)
    return requests


def test_autonomy_jsonl_continues_after_old_deadline_and_uses_task_identity(tmp_path, monkeypatch, capsys):
    requests = _wire_monitor(monkeypatch, [_task("VERIFYING"), _task("REPAIRING"),
        _task("DELIVERED", verdict="PASS", deliveryReview=_delivery())])
    elapsed = [0]
    monkeypatch.setattr(time, "monotonic", lambda: elapsed[0])
    monkeypatch.setattr(time, "sleep", lambda _duration: elapsed.__setitem__(0, elapsed[0] + 130))
    code = native_cli.main(["--state-root", str(tmp_path), "start", "--jsonl",
                            "--workspace", str(tmp_path), "read"])
    capture = capsys.readouterr()
    events = [json.loads(line) for line in capture.out.splitlines()]
    assert code == 0 and capture.err == ""
    assert elapsed[0] >= 260
    assert [event["kind"] for event in events] == ["VERIFYING", "REPAIRING", "DELIVERED"]
    assert all(event["session_id"] == "task-a" for event in events)
    assert all(r["payload"]["sessionId"] == "task-a" for r in requests[1:])
    assert "autonomyMode" not in requests[0]["payload"]


@pytest.mark.parametrize("state", [
    None,
    _task("DELIVERED", deliveryReview=_delivery()),
    _task("DELIVERED", task="someone-else", verdict="PASS", deliveryReview=_delivery("someone-else")),
    _task("DELIVERED", verdict="PASS", deliveryReview=_delivery("someone-else")),
    _task("BLOCKED", terminalReason="WRITE_SCOPE"),
    _task("UNKNOWN", terminalReason="PROCESS_LAUNCH_OUTCOME_UNKNOWN"),
])
def test_autonomy_jsonl_never_succeeds_on_refusal_unknown_or_foreign_outcome(tmp_path, state, monkeypatch, capsys):
    _wire_monitor(monkeypatch, [_task("VERIFYING"), state])
    monkeypatch.setattr(time, "sleep", lambda _duration: None)
    assert native_cli.main(["--state-root", str(tmp_path), "start", "--jsonl",
                            "--workspace", str(tmp_path), "read"]) in {2, 5}
    captured = capsys.readouterr()
    assert not any(json.loads(line)["kind"] == "DONE" for line in captured.out.splitlines())
    assert all(event.get("delivery_review", {}).get("sessionId") != "someone-else"
               for event in map(json.loads, captured.out.splitlines()))


def test_jsonl_surfaces_pending_brief_without_waiting_for_desktop(tmp_path, monkeypatch, capsys):
    brief = {"draftId": "draft-a", "digest": BINDING, "confirmationBinding": BINDING}
    _wire_monitor(monkeypatch, [_task("BRIEF_READY", pendingDraft=brief)])
    assert native_cli.main(["--state-root", str(tmp_path), "start", "--jsonl",
                            "--workspace", str(tmp_path), "read"]) == 3
    captured = capsys.readouterr()
    assert json.loads(captured.out)["pending_draft"] == brief


def test_jsonl_follows_only_the_accepted_brief_successor(tmp_path, monkeypatch, capsys):
    requests = _wire_monitor(monkeypatch, [
        _task("BRIEF_ACCEPTED", nextSessionId="task-b"),
        _task("DELIVERED", task="task-b", verdict="PASS", deliveryReview=_delivery("task-b")),
    ])
    assert native_cli.main(["--state-root", str(tmp_path), "start", "--jsonl",
                            "--workspace", str(tmp_path), "read"]) == 0
    assert [r["payload"]["sessionId"] for r in requests if r["method"] == "workbench.taskStatus"] == ["task-a", "task-b"]
    events = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert [event["session_id"] for event in events] == ["task-a", "task-b"]
    assert all(event["task_id"] == "task-a" for event in events)


def test_delivery_show_retrieves_only_the_presented_version(tmp_path, monkeypatch, capsys):
    calls = []

    def reply(_root, request, **_kwargs):
        calls.append(request)
        if request["method"] == "workbench.presentDeliveryReview":
            return _ok(request, {**_delivery(), "displayBinding": BINDING, "reviewRef": "review-a"})
        assert request["method"] == "workbench.reviewChangeProjection"
        assert request["payload"] == {"reviewRef": "review-a"}
        return _ok(request, {"reviewRef": "review-a", "files": [{"unifiedDiff": "+changed"}]})

    monkeypatch.setattr(native_cli, "local_request", reply)
    assert native_cli.main(["--state-root", str(tmp_path), "delivery", "show", "task-a", "delivery-a"]) == 0
    result = json.loads(capsys.readouterr().out)["result"]
    assert result["displayBinding"] == BINDING
    assert result["changeProjection"]["files"][0]["unifiedDiff"] == "+changed"
    assert calls[0]["payload"] == {"sessionId": "task-a", "deliveryId": "delivery-a"}


@pytest.mark.parametrize("race", [False, True])
def test_settings_mode_confirms_scope_and_retains_host_cas(tmp_path, monkeypatch, race):
    from test_gap_g05_settings_cli import TTY, intent, store
    from zonghe_runtime.desktop.service import DesktopService

    subject = store(tmp_path)

    def save(values):
        preview = subject.validate(values)
        return subject.save(values, preview["currentRevision"], preview["scopeDigest"])

    save({**intent(tmp_path), "autonomy_mode": "plan"})
    args = native_cli.parser().parse_args(["--state-root", str(subject.state_root),
                                          "settings", "mode", "auto_edit"])
    stdout, stderr = io.StringIO(), io.StringIO()
    requests = []

    class Confirm(TTY):
        def readline(self, size=-1):
            if race:
                save({"autonomy_mode": "full_auto"})
            return super().readline(size)

    with DesktopService(state_root=subject.state_root, settings_store=subject) as service:
        class Bound:
            def request(self, value):
                requests.append(value)
                return service.handle(value)

        monkeypatch.setattr(native_settings_cli, "bind_local_channel", lambda _root: Bound())
        code = native_settings_cli.run_settings(args, stdin=Confirm("保存\n"), stdout=stdout, stderr=stderr)
    validate, submitted = [req for req in requests if req["method"] in {"settings.validate", "settings.save"}]
    assert validate["payload"]["intent"] == submitted["payload"]["intent"] == {"autonomy_mode": "auto_edit"}
    assert '"autonomyMode":"auto_edit"' in stdout.getvalue()
    assert code == (2 if race else 0)
    assert subject.read()["editable"]["autonomy_mode"] == ("full_auto" if race else "auto_edit")
    assert ("SETTINGS_REVISION_CONFLICT" in stderr.getvalue()) is race
