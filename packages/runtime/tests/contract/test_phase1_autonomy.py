"""Phase 1.1 Host, authority, and lifecycle controls."""

from dataclasses import replace
from io import StringIO
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import time

import pytest

from zonghe_runtime.desktop.api import create_service
from zonghe_runtime.desktop.backend import NativeDesktopBackend
from zonghe_runtime.desktop.contracts import RequestError, validate_request
from zonghe_runtime.desktop.local_channel import LocalChannelServer
from zonghe_runtime.desktop.native_config import NativeConfigError, load_native_backend, parse_native_config_bytes
from zonghe_runtime.desktop.native_settings import NativeSettingsStore
from zonghe_runtime.desktop.service import DesktopService
from zonghe_runtime.runtime.native_cli import main as native_cli_main

from test_gap_g02_discovery_admission import _plain, _tool_call
from test_ov02_runtime_truth import configuration
from test_upg6_native_config import CORE, RUNTIME, config_value


def request(method, payload=None, *, identity="phase1-test"):
    return dict(requestId=identity, method=method, payload=payload or {})


def test_autonomy_request_shapes_are_finite():
    binding = "sha256:" + "a" * 64
    for method, payload in (
        ("workbench.start", {"workspacePath": "workspace", "prompt": "edit src/app.py", "autonomyMode": "auto_edit"}),
        ("workbench.setDraftAutonomy", {"draftId": "draft", "digest": binding, "displayBinding": binding, "autonomyMode": "full_auto"}),
        ("workbench.taskStatus", {"sessionId": "task-1"}),
        ("workbench.presentDeliveryReview", {"sessionId": "task-1", "deliveryId": "delivery-1"}),
        ("workbench.acknowledgeDelivery", {"sessionId": "task-1", "deliveryId": "delivery-1", "displayBinding": binding}),
        ("workbench.rollbackPreview", {"sessionId": "task-1"}),
        ("workbench.rollback", {"sessionId": "task-1", "planId": "plan", "digest": "a" * 64}),
        ("workbench.submitMessage", {"kind": "steer", "content": "continue", "payload": {"sessionId": "task-1"}}),
    ):
        assert validate_request(request(method, payload)).payload == payload
        with pytest.raises(RequestError):
            validate_request(request(method, dict(payload, authority={"allow": True})))
    legacy = {"workspacePath": "workspace", "prompt": "read"}
    assert validate_request(request("workbench.start", legacy)).payload == legacy
    with pytest.raises(RequestError):
        validate_request(request("workbench.startDiscovery", dict(legacy, autonomyMode="plan")))


@pytest.mark.parametrize("mode", [None, False, 1, "full-auto", "admin"])
def test_invalid_mode_never_enters_request_ledger(tmp_path, mode):
    with DesktopService(state_root=tmp_path / "state") as service:
        reply = service.handle(request("workbench.start", {"workspacePath": str(tmp_path / "workspace"),
            "prompt": "read", "autonomyMode": mode}))
        assert reply["error"]["code"] == "SCHEMA_INVALID"
        assert service.db.execute("SELECT count(*) FROM requests").fetchone()[0] == 0


def test_delivery_reads_are_directed_and_acknowledgement_is_idempotent(tmp_path):
    class Recorder:
        def __init__(self):
            self.calls = []

        def handle(self, entry):
            self.calls.append((entry.method, entry.payload["sessionId"]))
            return {"sessionId": entry.payload["sessionId"]}

        def close(self):
            pass

    backend = Recorder()
    with DesktopService(state_root=tmp_path / "state", backend=backend) as service:
        for method, data in (
            ("workbench.taskStatus", {"sessionId": "task-1"}),
            ("workbench.presentDeliveryReview", {"sessionId": "task-1", "deliveryId": "delivery-1"}),
        ):
            assert service.handle(request(method, data))["ok"]
        assert service.db.execute("SELECT count(*) FROM requests").fetchone()[0] == 0
        payload = {"sessionId": "task-1", "deliveryId": "delivery-1", "displayBinding": "sha256:" + "a" * 64}
        acknowledgement = request("workbench.acknowledgeDelivery", payload)
        assert service.handle(acknowledgement)["ok"]
        assert service.handle(acknowledgement)["ok"]
        conflict = request("workbench.acknowledgeDelivery", dict(payload, sessionId="task-2"))
        assert service.handle(conflict)["error"]["code"] == "REQUEST_CONFLICT"
        assert backend.calls.count(("workbench.acknowledgeDelivery", "task-1")) == 1


@pytest.mark.parametrize("committed", [True, False])
def test_interrupted_delivery_acknowledgement_reads_receipt_without_reexecuting(tmp_path, committed):
    class Recorder:
        calls = 0
        receipt = None

        def handle(self, entry):
            self.calls += 1
            if committed:
                self.receipt = {"accepted": True, "deliveryId": entry.payload["deliveryId"], "acknowledged": True}
            raise OSError("interrupted response")

        def read_autonomy_command_receipt(self, entry):
            return self.receipt

        def close(self):
            pass

    payload = {"sessionId": "task-1", "deliveryId": "delivery-1", "displayBinding": "sha256:" + "a" * 64}
    command = request("workbench.acknowledgeDelivery", payload)
    backend = Recorder()
    with DesktopService(state_root=tmp_path / "state", backend=backend) as service:
        assert service.handle(command)["error"]["code"] == "OUTCOME_UNKNOWN"
        recovered = service.handle(command)
        if committed:
            assert recovered["result"] == backend.receipt
            assert service.handle(command) == recovered
            assert service.db.execute("SELECT state FROM requests").fetchone()[0] == "SETTLED"
        else:
            assert recovered["error"]["code"] == "OUTCOME_UNKNOWN"
            assert service.db.execute("SELECT state FROM requests").fetchone()[0] == "PENDING"
        assert backend.calls == 1


def _configured_settings(tmp_path, **trusted):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    config_path = tmp_path / "host.json"
    config_path.write_text(json.dumps(dict(config_value(workspace, "http://127.0.0.1:9/v1"), **trusted)), encoding="utf-8")
    return config_path, workspace


def test_saved_autonomy_is_confirmed_and_activated_on_host_restart(tmp_path):
    config_path, _ = _configured_settings(tmp_path, autonomy_mode="plan")
    state_root = tmp_path / "state"
    with create_service(state_root, config_path) as service:
        saved = service.handle(request("settings.read"))["result"]
        assert saved["editable"]["autonomy_mode"] == "plan"
        assert saved["effectiveAutonomyMode"] == "plan"
        intent = {"autonomy_mode": "auto_edit"}
        preview = service.handle(request("settings.validate", {"intent": intent}))["result"]
        assert preview["scopePreview"]["autonomyMode"] == "auto_edit"
        other = service.handle(request("settings.validate", {"intent": {"autonomy_mode": "full_auto"}}))["result"]
        assert preview["scopeDigest"] != other["scopeDigest"]
        saved = service.handle(request("settings.save", {"intent": intent, "expectedRevision": preview["currentRevision"],
            "confirmedScopeDigest": preview["scopeDigest"]}))["result"]
        assert saved["editable"]["autonomy_mode"] == "auto_edit"
        assert saved["effectiveAutonomyMode"] == "plan"
        assert saved["restartRequired"]
        assert service.backend.config.autonomy_mode == "plan"
    with create_service(state_root, config_path) as service:
        saved = service.handle(request("settings.read"))["result"]
        assert saved["editable"]["autonomy_mode"] == saved["effectiveAutonomyMode"] == "auto_edit"
        assert not saved["restartRequired"]
        assert service.backend.config.autonomy_mode == "auto_edit"


def test_cli_mode_confirmation_cannot_overwrite_another_host_settings_save(tmp_path, capsys, monkeypatch):
    config_path, _ = _configured_settings(tmp_path, autonomy_mode="plan")
    state_root = tmp_path / "state"
    with create_service(state_root, config_path) as service, LocalChannelServer(service):
        class Operator(StringIO):
            def isatty(self):
                return True

            def readline(self, *_):
                other_intent = {"autonomy_mode": "full_auto"}
                preview = _result(_call(service, "settings.validate", {"intent": other_intent}))
                saved = _result(_call(service, "settings.save", {"intent": other_intent,
                    "expectedRevision": preview["currentRevision"], "confirmedScopeDigest": preview["scopeDigest"]}))
                assert saved["editable"]["autonomy_mode"] == "full_auto"
                return "保存\n"

        monkeypatch.setattr(sys, "stdin", Operator())
        code = native_cli_main(["--state-root", str(state_root), "settings", "mode", "auto_edit"])
        assert code == 2
        assert "SETTINGS_REVISION_CONFLICT" in capsys.readouterr().err
        final = _result(_call(service, "settings.read"))
        assert final["editable"]["autonomy_mode"] == "full_auto"
        assert final["effectiveAutonomyMode"] == "plan"


def test_omitted_autonomy_keeps_settings_shape_and_registry_is_private(tmp_path):
    config_path, _ = _configured_settings(tmp_path)
    store = NativeSettingsStore(config_path, tmp_path / "state", CORE, RUNTIME)
    editable = store.read()
    assert "autonomy_mode" not in editable["editable"]
    assert "effectiveAutonomyMode" not in editable
    assert "autonomyMode" not in store.validate({"task_max_turns": 4})["scopePreview"]
    parsed = parse_native_config_bytes(config_path.read_bytes()).model_dump(mode="json", by_alias=True)
    assert not {"autonomous_checks", "autonomy_supply_manifest", "autonomy_mode"} & parsed.keys()
    for intent in ({"autonomy_mode": None}, {"autonomous_checks": []}, {"autonomy_supply_manifest": {}},
                   {"autonomy_supply_manifest_ref": {"path": "manifest.json", "sha256": "d" * 64}}):
        with pytest.raises(RequestError, match="SETTINGS_INVALID"):
            validate_request(request("settings.validate", {"intent": intent}))


def test_private_trusted_check_registry_refuses_unsafe_or_ambiguous_records(tmp_path):
    _, workspace = _configured_settings(tmp_path)
    base = config_value(workspace, "http://127.0.0.1:9/v1")
    base["commands"] = {"enabled": True, "max_timeout_s": 30, "max_output_bytes": 4096,
        "executables": [{"alias": "pytest", "path": str(tmp_path / "pytest.exe"), "sha256": "b" * 64}]}
    base["capabilities"].append("command")
    base["tool_effects"].update(run_tests="NON_IDEMPOTENT_COMMAND", run_command="NON_IDEMPOTENT_COMMAND")
    check = {"recipe_id": "pytest_g03_v1", "workspace": str(workspace), "argv": ["pytest", "tests/test_app.py"],
        "cwd": ".", "timeout_s": 15, "input_paths": ["app.py", "tests/test_app.py"], "oracle_paths": ["tests/test_app.py"]}

    def parse(rows, manifest=None):
        return parse_native_config_bytes(json.dumps(dict(base, autonomous_checks=rows,
            autonomy_supply_manifest={"python.exe": "a" * 64} if manifest is None else manifest)).encode())

    assert parse([check]).autonomous_checks[0].model_dump(mode="json") == check
    for candidate in (
        dict(check, argv=["pytest", "-p", "attacker_plugin"]),
        dict(check, input_paths=["../outside.py", "tests/test_app.py"]),
        dict(check, input_paths=["app.py", "APP.PY", "tests/test_app.py"]),
        dict(check, oracle_paths=["tests/unregistered.py"]),
        dict(check, workspace=str(tmp_path / "outside")),
        dict(check, timeout_s=31),
    ):
        with pytest.raises(NativeConfigError):
            parse([candidate])
    with pytest.raises(NativeConfigError):
        parse([check, check])
    with pytest.raises(NativeConfigError):
        parse([check], {"Lib/site.py": "a" * 64, "lib/SITE.py": "b" * 64})
    base["commands"]["executables"][0].pop("sha256")
    with pytest.raises(NativeConfigError):
        parse([check])


def test_private_supply_manifest_sidecar_preserves_existing_host_config_bound(tmp_path):
    manifest = {f"Lib/synthetic_{index:04}_module.py": "a" * 64 for index in range(800)}
    body = json.dumps(manifest, sort_keys=True).encode()
    assert len(body) > 65536
    sidecar = tmp_path / "supply-manifest.json"
    sidecar.write_bytes(body)
    ref = dict(path=str(sidecar), sha256=hashlib.sha256(body).hexdigest())
    config_path, workspace = _configured_settings(tmp_path, autonomy_mode="plan", autonomy_supply_manifest_ref=ref)
    state_root = tmp_path / "state"
    with create_service(state_root, config_path) as service:
        assert service.backend.config.autonomy_supply_manifest == manifest
        public = _result(_call(service, "settings.read"))
        assert "autonomy_supply_manifest_ref" not in json.dumps(public)
        assert json.dumps(str(sidecar)) not in json.dumps(public)
        assert config_path.stat().st_size < 65536

    sidecar.write_bytes(body + b"\n")
    with pytest.raises(NativeConfigError, match="NATIVE_CONFIG_INVALID"):
        load_native_backend(config_path, state_root)
    workspace_manifest = workspace / sidecar.name
    workspace_manifest.write_bytes(body)
    invalid_config = dict(config_value(workspace, "http://127.0.0.1:9/v1"),
        autonomy_supply_manifest_ref=dict(ref, path=str(workspace_manifest)))
    with pytest.raises(NativeConfigError):
        parse_native_config_bytes(json.dumps(invalid_config).encode())
    conflict = dict(invalid_config, autonomy_supply_manifest_ref=ref, autonomy_supply_manifest={"python.exe": "a" * 64})
    with pytest.raises(NativeConfigError):
        parse_native_config_bytes(json.dumps(conflict).encode())
    sidecar.write_bytes(body)
    alias = tmp_path / "hardlinked-manifest.json"
    os.link(sidecar, alias)
    aliased = dict(invalid_config, autonomy_supply_manifest_ref=dict(ref, path=str(alias)))
    snapshot = parse_native_config_bytes(json.dumps(aliased).encode())
    with pytest.raises(NativeConfigError, match="NATIVE_CONFIG_INVALID"):
        load_native_backend(None, state_root, config_snapshot=snapshot)


def _native_fixture(tmp_path, monkeypatch, *responses, **settings):
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    config, workspace, transport = configuration(tmp_path)
    issued = []
    responses = iter(responses)

    def send(entry, *, timeout_s):
        issued.append(json.loads(entry.body))
        return next(responses)

    monkeypatch.setattr(transport, "send", send)
    defaults = dict(capabilities=("read", "write"),
        tool_effects=(("read_file", "PURE_READ"), ("apply_patch", "RECONCILABLE_WRITE")),
        task_max_turns=12)
    return replace(config, **(defaults | settings)), workspace, issued


def _call(service, method, data=None, *, identity=None):
    return service.handle(request(method, data, identity=identity or method))


def _result(reply):
    assert reply["ok"], reply
    return reply["result"]


def _cli(state_root, capsys, *args):
    code = native_cli_main(["--state-root", str(state_root), *args])
    captured = capsys.readouterr()
    return code, json.loads(captured.out)


def _start(service, workspace, mode, prompt, *, identity="phase1-start"):
    return _call(service, "workbench.start",
                 dict(workspacePath=str(workspace), prompt=prompt, autonomyMode=mode), identity=identity)


def _task_status(service, session_id):
    return _result(_call(service, "workbench.taskStatus", {"sessionId": session_id}))


def _wait_for(read, ready, *, timeout=60):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = read()
        if ready(value):
            return value
        time.sleep(0.025)
    raise AssertionError(value)


def _wait_task(service, session_id, *accepted, timeout=60):
    def ready(status):
        if status["phase"] in accepted:
            return True
        assert status["phase"] not in {"REFUSED", "FAILED", "UNKNOWN", "CANCELLED", "BLOCKED"}, status
        return False
    return _wait_for(lambda: _task_status(service, session_id), ready, timeout=timeout)


def _core_rows(config, task_id, sql):
    """Evidence read from the new Core fixture; this never supplies Host authority."""
    matches = list((config.state_root / "tasks").rglob("authority-v05.sqlite3"))
    for database in matches:
        with sqlite3.connect(database.as_uri() + "?mode=ro", uri=True) as connection:
            if connection.execute("SELECT count(*) FROM tasks WHERE task_id=?", (task_id,)).fetchone()[0]:
                return list(connection.execute(sql))
    raise AssertionError(f"no Core authority for {task_id}")


def _confirmation(brief):
    return dict(draftId=brief["draftId"], digest=brief["digest"],
                displayBinding=brief["confirmationBinding"])


def test_full_auto_refuses_unavailable_isolation_before_provider_or_core(tmp_path, monkeypatch):
    config, workspace, issued = _native_fixture(tmp_path, monkeypatch)
    with DesktopService(state_root=tmp_path / "service", backend=NativeDesktopBackend(config)) as service:
        reply = _start(service, workspace, "full_auto", "请创建 hello.py，内容为 hello")
        assert reply["error"]["code"] == "ISOLATION_UNAVAILABLE"
        assert not list((config.state_root / "tasks").glob("*"))
        assert not list(workspace.iterdir())
        assert not issued


def test_plan_is_readonly_and_persists_one_shot_brief_across_restart(tmp_path, monkeypatch, capsys):
    config, workspace, issued = _native_fixture(tmp_path, monkeypatch,
        _tool_call("candidate", "propose_scope", {"files": ["hello.py"], "checks": [], "summary": "Change hello.py only"}),
        _plain("The brief is ready."),
        _tool_call("", "apply_patch", {"op": "replace", "path": "hello.py", "content": "fixed\n"}),
        _plain("The file is updated."))
    target = workspace / "hello.py"
    target.write_text("old\n", encoding="utf-8")
    protected = workspace / "README.md"
    protected.write_text("unchanged", encoding="utf-8")
    service_root = tmp_path / "service"
    with DesktopService(state_root=service_root, backend=NativeDesktopBackend(config)) as service:
        started = _result(_start(service, workspace, "plan", "请查清并修复处理逻辑，不要修改 `README.md`"))
        exploration = started["taskId"]
        planned = _wait_task(service, exploration, "BRIEF_READY")
        brief = planned["pendingDraft"]
        assert brief["writePaths"] == ["hello.py"]
        assert "README.md" in brief["mustNotModify"]
        assert target.read_text(encoding="utf-8") == "old\n"
        assert protected.read_text(encoding="utf-8") == "unchanged"
        offered = {tool["function"]["name"] for tool in issued[0]["tools"]}
        assert "propose_scope" in offered and {"apply_patch", "run_tests", "run_command"}.isdisjoint(offered)
        assert _core_rows(config, exploration, "SELECT capabilities FROM tasks") == [('["read"]',)]
        assert _core_rows(config, exploration, "SELECT count(*) FROM effect_bindings WHERE json_extract(content, '$.effect_class') <> 'PURE_READ'") == [(0,)]
        rollback = _call(service, "workbench.rollback", {"sessionId": exploration, "planId": "forged", "digest": "a" * 64})
        assert rollback["error"]["code"] == "AUTONOMY_PLAN_READ_ONLY"
        premature = _call(service, "workbench.confirmDraft", dict(_confirmation(brief), decision="accept"), identity="premature")
        assert premature["error"]["code"] == "AUTONOMY_EXECUTION_MODE_REQUIRED"

    with DesktopService(state_root=service_root, backend=NativeDesktopBackend(config)) as service, LocalChannelServer(service):
        assert _task_status(service, exploration)["pendingDraft"] == brief
        code, directed = _cli(service_root, capsys, "status", "--session", exploration)
        assert code == 0 and _result(directed)["pendingDraft"] == brief
        code, configured_reply = _cli(service_root, capsys, "draft-mode", brief["draftId"], brief["digest"],
                                      "--display-binding", brief["confirmationBinding"], "auto_edit")
        assert code == 0
        configured = _result(configured_reply)
        updated = configured["pendingDraft"]
        assert updated["confirmationBinding"] != brief["confirmationBinding"]
        stale = _call(service, "workbench.confirmDraft", dict(_confirmation(brief), decision="accept"), identity="stale")
        assert stale["error"]["code"] == "DRAFT_CONFIRMATION_STALE"
        accept = dict(_confirmation(updated), decision="accept")
        receipt = _call(service, "workbench.confirmDraft", accept, identity="accept")
        assert receipt["ok"] and _call(service, "workbench.confirmDraft", accept, identity="accept") == receipt
        child = _task_status(service, exploration)["nextSessionId"]
        assert child != exploration
        final = _wait_task(service, child, "DELIVERED_UNVERIFIED")
        assert final["verdict"] != "PASS" and final["runId"] != planned["runId"]
        code, directed = _cli(service_root, capsys, "status", "--session", exploration)
        assert code == 0 and _result(directed)["nextSessionId"] == child
        assert _result(_call(service, "workbench.snapshot"))["activeSessionId"] == child
        assert target.read_text(encoding="utf-8") == "fixed\n"
        assert protected.read_text(encoding="utf-8") == "unchanged"
        assert len(issued) == 4


def test_direct_artifact_review_survives_300_seconds_restart_and_workspace_drift(tmp_path, monkeypatch, capsys):
    config, workspace, issued = _native_fixture(tmp_path, monkeypatch,
        _tool_call("", "apply_patch", {"op": "replace", "path": "hello.py", "content": "updated\n"}),
        _plain("The file has been changed."))
    target = workspace / "hello.py"
    target.write_bytes(b"before\n")
    service_root = tmp_path / "service"
    with DesktopService(state_root=service_root, backend=NativeDesktopBackend(config)) as service, LocalChannelServer(service):
        code, started_reply = _cli(service_root, capsys, "start", "--workspace", str(workspace),
                                   "--autonomy-mode", "auto_edit", "请修改 hello.py，写入 updated")
        assert code == 0
        started = _result(started_reply)
        session_id = started["taskId"]
        terminal = _wait_task(service, session_id, "DELIVERED_UNVERIFIED")
        assert "pendingDraft" not in terminal and terminal["verdict"] != "PASS"
        assert target.read_text(encoding="utf-8") == "updated\n"
        assert _core_rows(config, session_id, "SELECT (SELECT count(*) FROM native_checks), (SELECT count(*) FROM native_reviews)") == [(0, 0)]
        delivery_id = terminal["deliveryReview"]["deliveryId"]
        payload = dict(sessionId=session_id, deliveryId=delivery_id)
        first = _result(_call(service, "workbench.presentDeliveryReview", payload))
        changes = _result(_call(service, "workbench.reviewChangeProjection", {"reviewRef": first["reviewRef"]}))
        diff = changes["files"][0]["unifiedDiff"]
        assert "-before\n+updated\n" in diff
        plan = _wait_for(lambda: _result(_call(service, "workbench.rollbackPreview", {"sessionId": session_id})),
                         lambda result: result.get("reason") != "INSPECTION_PENDING")
        assert plan["state"] == "READY", plan
        rollback = {key: plan[key] for key in ("planId", "digest")}
        foreign = _call(service, "workbench.rollback", dict(rollback, sessionId="unrelated"), identity="foreign-rollback")
        assert foreign["error"]["code"] == "ROLLBACK_SESSION_MISMATCH"
        assert target.read_text(encoding="utf-8") == "updated\n"
        queued = _result(_call(service, "workbench.rollback", dict(rollback, sessionId=session_id)))
        assert queued["accepted"] and not queued["applied"]
        snapshot = lambda: _result(_call(service, "workbench.snapshot"))
        stalled = _wait_for(snapshot, lambda s: s.get("rollback", {}).get("state") not in {"QUEUED", "CLAIMED"})
        assert stalled["rollback"]["state"] == "WAITING_FOR_APPROVAL", stalled["rollback"]
        ticket, = stalled["pendingApprovals"]
        assert target.read_text(encoding="utf-8") == "updated\n"
        args = ("--request-id", "cli-exact-rollback", "approve", ticket["requestId"], "allow")
        code, receipt = _cli(service_root, capsys, *args)
        assert code == 0 and receipt["ok"]
        assert _cli(service_root, capsys, *args) == (0, receipt)
        restored = _wait_for(snapshot, lambda s: s.get("rollback", {}).get("state") != "WAITING_FOR_APPROVAL")
        assert restored["rollback"]["state"] == "APPLIED", restored["rollback"]
        assert target.read_bytes() == b"before\n"
        assert _core_rows(config, session_id, "SELECT status, count(*) FROM exact_approvals GROUP BY status") == [("CONSUMED", 1)]

    wall_time = time.time()
    monkeypatch.setattr(time, "time", lambda: wall_time + 301)
    target.write_text("external drift\n", encoding="utf-8")  # fixture external edit
    with DesktopService(state_root=service_root, backend=NativeDesktopBackend(config)) as service, LocalChannelServer(service):
        code, historic_reply = _cli(service_root, capsys, "delivery", "show", session_id, delivery_id)
        assert code == 0
        historic = _result(historic_reply)
        assert historic["displayBinding"] == first["displayBinding"]
        assert historic["currentValidity"] == "HISTORICAL" and not historic["rollbackAvailable"]
        historical_changes = historic["changeProjection"]
        assert historical_changes["files"][0]["unifiedDiff"] == diff
        ack = _call(service, "workbench.acknowledgeDelivery", dict(payload, displayBinding=historic["displayBinding"]))
        assert ack["ok"] and _call(service, "workbench.acknowledgeDelivery",
            dict(payload, displayBinding=historic["displayBinding"])) == ack
        stale = _call(service, "workbench.acknowledgeDelivery",
            dict(payload, displayBinding="sha256:" + "a" * 64), identity="stale-delivery")
        assert not stale["ok"], stale
        assert _task_status(service, session_id)["verdict"] != "PASS"
        assert target.read_text(encoding="utf-8") == "external drift\n" and len(issued) == 2


@pytest.mark.parametrize("repair", [False, True], ids=["single-green", "failed-then-repaired"])
def test_registered_g03_single_green_is_core_pass_without_an_approval_ticket(tmp_path, monkeypatch, repair):
    from zonghe_runtime.runtime.native_commands import NativeCommandConfig

    runtime_value = os.environ.get("ZONGHE_G03_RUNTIME")
    if os.name != "nt" or not runtime_value:
        pytest.skip("requires Windows and a dedicated ZONGHE_G03_RUNTIME with pytest")
    runtime = Path(runtime_value).resolve(strict=True)
    if not any((root / "pytest" / "__init__.py").is_file()
               for root in (runtime, runtime / "Lib" / "site-packages", runtime / "Lib")):
        pytest.skip("the configured G03 supply does not contain pytest")
    manifest = {}
    for file in runtime.rglob("*"):
        if file.is_file():
            with file.open("rb") as source:
                manifest[file.relative_to(runtime).as_posix()] = hashlib.file_digest(source, "sha256").hexdigest()
    stage = tmp_path / "staging"
    stage.mkdir()
    interpreter = runtime / "python.exe"
    policy = dict(version=1, interpreter_path=str(interpreter), interpreter_sha256=manifest["python.exe"],
                  staging_root=str(stage), max_timeout_s=30)
    first = "VALUE = 0\n" if repair else "VALUE = 2\n"
    responses = [
        _tool_call("", "apply_patch", {"op": "replace", "path": "app.py", "content": first}),
        _plain("The file is updated."),
    ]
    if repair:
        responses += [
            _tool_call("", "apply_patch", {"op": "replace", "path": "app.py", "content": "VALUE = 2\n"}),
            _plain("I addressed the measured check failure."),
        ]
    config, workspace, issued = _native_fixture(tmp_path, monkeypatch, *responses,
        isolated_check=policy, autonomy_supply_manifest=manifest,
        capabilities=("read", "write", "command"),
        tool_effects=(("read_file", "PURE_READ"), ("apply_patch", "RECONCILABLE_WRITE"),
                      ("run_tests", "NON_IDEMPOTENT_COMMAND"), ("run_command", "NON_IDEMPOTENT_COMMAND")),
        native_command_config=NativeCommandConfig(executables=(("pytest", str(interpreter)),), max_timeout_s=30,
                                                  max_output_bytes=65536))
    (workspace / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    (workspace / "tests").mkdir()
    outside = tmp_path / "synthetic-outside.txt"
    outside.write_text("outside the admitted workspace", encoding="utf-8")
    test_file = workspace / "tests" / "test_app.py"
    test_file.write_text(
        "from pathlib import Path\nimport pytest\n"
        "def test_value():\n    assert 'VALUE = 2' in (Path(__file__).parents[1] / 'app.py').read_text()\n"
        f"def test_appcontainer_boundary():\n"
        f"    with pytest.raises(OSError):\n        Path({str(outside)!r}).read_bytes()\n"
        f"    with pytest.raises(OSError):\n        Path({str(workspace / 'app.py')!r}).write_bytes(b'unconfined')\n",
        encoding="utf-8",
    )
    argv = ["pytest", "tests/test_app.py", "-q"]
    registration = {"recipe_id": "pytest_g03_v1", "workspace": str(workspace), "argv": argv, "cwd": ".",
        "timeout_s": 20, "input_paths": ["app.py", "tests/test_app.py"], "oracle_paths": ["tests/test_app.py"]}
    config = replace(config, autonomous_checks=(registration,))
    with DesktopService(state_root=tmp_path / "service", backend=NativeDesktopBackend(config)) as service:
        prompt = "请修改 app.py，把 VALUE 改为 2。\n测试命令：" + json.dumps(argv)
        started = _result(_start(service, workspace, "full_auto", prompt))
        session_id = started["taskId"]
        terminal = _wait_task(service, session_id, "DELIVERED", timeout=180)
        assert terminal["verdict"] == "PASS"
        assert _core_rows(config, session_id, "SELECT count(*), count(DISTINCT run_id) FROM native_checks") == [(2 if repair else 1, 1)]
        assert _core_rows(config, session_id, "SELECT count(*) FROM exact_approvals") == [(0,)]
        assert _core_rows(config, session_id, "SELECT count(*) FROM native_reviews") == [(0,)]
        assert outside.read_text(encoding="utf-8") == "outside the admitted workspace"
        if not repair:
            test_file.write_text("# independent fixture change after delivery\n", encoding="utf-8")
            assert _task_status(service, session_id)["verdict"] == "UNKNOWN"
            observed = _result(_call(service, "workbench.presentDeliveryReview", {
                "sessionId": session_id, "deliveryId": terminal["deliveryReview"]["deliveryId"],
            }))
            assert observed["currentValidity"] == "HISTORICAL"
            assert observed["coreVerdict"] == "PASS"
        assert (workspace / "app.py").read_bytes() == b"VALUE = 2\n"
        assert len(issued) == (4 if repair else 2)
        if repair:
            check_results = _core_rows(config, session_id, "SELECT json_extract(payload, '$.exit_code') FROM native_checks ORDER BY rowid")
            assert check_results == [(1,), (0,)]
