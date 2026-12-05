"""A8: the commands.executables USER grant path (settings intent -> host config -> Core).

Decision A8 (r125, owner-approved): the trusted-host preseeding variant (b) already exists
de facto — the desktop backend always writes into Core exactly the registry it runs with
(backend.py:2580 projects `c.native_command_config.executables`, which comes solely from
the host config file via load_native_backend). The gap was therefore (a): a user could not
GRANT a new executable through settings — the intent schema had no executables field and
forbids unknown fields, leaving out-of-band hand-editing of config.json as the only path.

This window implements (a), minimally: the settings intent gains an explicit
`commands_executables` field (whole-set replacement, alias + absolute path + sha256),
validate binds existence and content digest at grant time, the persisted host config
carries the digest (NativeExecutable.sha256), and every restart re-verifies it and fails
closed (load_native_backend). The grant takes effect through the EXISTING restart contract
(restartRequired -> next Host composition). Core semantics are untouched (A19b): the
registry stays host-written data (alias -> absolute path), default empty = default deny,
and an owned command still requires Core's Exact approval — the grant never exempts it.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from zonghe_runtime.desktop.contracts import DesktopRequest
from zonghe_runtime.desktop.native_config import load_native_backend, NativeConfigError
from zonghe_runtime.desktop.native_settings import NativeSettingsStore, SettingsError
from zonghe_runtime.desktop.task_drafts import build_task_draft
from zonghe_runtime.runtime.native_verification import NativeVerificationDispatcher
from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
from zonghe_runtime.runtime.session import RuntimeSession
from test_upg6_native_config import config_value, save_config

RUNTIME = Path(__file__).resolve().parents[2]
CORE = RUNTIME.parent / "core"


def digest_of(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def granted_ready_config(tmp_path, workspace, *, commands_enabled=False, executables=()):
    """A config whose trusted command authorization skeleton is host-authored.

    tool_effects / bounds are NOT intent-editable (deliberate: settings grants no task
    authority); they represent the pre-existing trusted host declaration. The A8 field
    under test is only the executable registry itself.
    """
    value = config_value(workspace, "http://127.0.0.1:9/v1")
    value["tool_effects"].update(run_command="NON_IDEMPOTENT_COMMAND", run_tests="NON_IDEMPOTENT_COMMAND")
    if commands_enabled:
        value["capabilities"] = ["read", "command"]
    value["commands"] = dict(enabled=commands_enabled, executables=list(executables),
        max_output_bytes=65536, max_timeout_s=30)
    return save_config(tmp_path, value)


def store(tmp_path, path=None):
    return NativeSettingsStore(path or (tmp_path / "runtime-config.json"), tmp_path / "state", CORE, RUNTIME)


def grant_intent(executable=None, *, commands_enabled=True, capabilities=("read", "command"), **overrides):
    intent = {"capabilities": list(capabilities), "commands_enabled": commands_enabled}
    if executable is not None:
        intent["commands_executables"] = [dict(alias="python", path=str(executable),
            sha256=digest_of(executable), **overrides)]
    return intent


def test_settings_grant_reaches_host_config_backend_record_and_core_admission(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "check.py").write_text(
        "import pathlib\npathlib.Path('count.txt').write_text('1')\nprint('granted check ran')\n", encoding="utf-8")
    path = granted_ready_config(tmp_path, workspace)
    subject = store(tmp_path, path)
    assert subject.read()["status"] == "VALID"
    executable = Path(sys.executable).resolve()
    intent = grant_intent(executable)
    preview = subject.validate(intent)
    assert preview["scopePreview"]["changedFields"] == ["capabilities", "commands_enabled", "commands_executables"]
    result = subject.save(intent, preview["currentRevision"], preview["scopeDigest"])
    assert result["restartRequired"] is True
    # The saved host config carries the grant, bound to content, not just a path.
    raw = json.loads(path.read_text())
    assert raw["commands"]["enabled"] is True
    assert raw["commands"]["executables"] == [{"alias": "python", "path": str(executable), "sha256": digest_of(executable)}]
    # Restart contract: the next Host composition loads the granted registry...
    backend = load_native_backend(path, tmp_path / "native")
    try:
        assert backend.config.native_command_config.executables == (("python", str(executable)),)
        # ...and the production writer (backend.py:2580) projects exactly that registry.
        record = backend._make_start_record(DesktopRequest("a8-grant", "workbench.start",
            dict(workspacePath=str(workspace), prompt="请只读查看工作区。")))
        granted_registry = record["host"]["command_executables"]
        assert granted_registry == {"python": str(executable)}
    finally:
        backend.close()
    # Real Core admission with the settings-granted registry: the granted alias resolves,
    # EXECUTABLE_NOT_REGISTERED never appears, and the owned command still passes Core's
    # Exact approval gate (the grant must not exempt it — A19b semantics preserved).
    prompt = '验收命令：["python","-I","check.py"]\n预期退出码：0'
    draft = build_task_draft(task_id="a8-admission", workspace=workspace, prompt=prompt).draft
    # Same alignment as the upg3 fixture: the Core artifact_root IS the runtime raw store's
    # parent (run_home/artifacts), so the registered check output is readable back.
    artifacts = tmp_path / "runtime" / "artifacts"
    artifacts.mkdir(parents=True)
    env = dict(os.environ, PYTHONPATH=str(CORE / "src"))
    identity = json.loads(subprocess.check_output(
        [sys.executable, "-B", "-m", "veritas.zr_abi_v05", "--workspace-identity", str(workspace)], env=env))
    host = dict(task_id="a8-admission", workspace_id=identity["workspace_id"], draft=draft,
        workspace_registry_path=str(tmp_path / "registry.sqlite3"), entry_qualification="offline_disposable_v05",
        runtime_source_root=None, holder="a8-fixture", lease_expires_at="2999-01-01T00:00:00Z",
        budget=dict(requests=20, tool_calls=20, tokens=100000, output_bytes=1000000, wall_seconds=1000),
        capabilities=["read", "command"], tool_effects={"run_tests": "NON_IDEMPOTENT_COMMAND"},
        artifact_root=str(artifacts), command_executables=granted_registry)
    host_path = tmp_path / "host.json"
    host_path.write_text(json.dumps(host), encoding="utf-8")
    profile = tmp_path / "permission.json"
    profile.write_text(json.dumps(dict(policy_version="v2", rules=[
        dict(capabilities=["command"], authorization="allow"), dict(capabilities=["read"], authorization="allow")])),
        encoding="utf-8")
    session = RuntimeSession(core_root=CORE, runtime_root=RUNTIME, workspace=workspace,
        meta_root=tmp_path / "core", run_home=tmp_path / "runtime", native_host_config=host_path,
        permission_profile=profile, use_workspace_catalogue=True,
        native_command_config=backend.config.native_command_config,
        tool_call_bounds=ResourceBounds(requests=0, tool_calls=1, tokens=0, output_bytes=65536, wall_seconds=30))
    try:
        session.open(spec_ref="a8-admission", idempotency_key="native")
        dispatcher = NativeVerificationDispatcher(session)
        before = dispatcher.run("check-request")
        assert before["state"] == "WAITING_FOR_APPROVAL", before
        assert not (workspace / "count.txt").exists()
        approval = session.core.list_approvals()[0]
        assert approval.actual_args["commands"] == [["python", "-I", "check.py"]]
        session.core.host_decide_approval(approval.request_id, decision="allow")
        outcome = dispatcher.run("check-request")
        assert outcome["state"] == "EVIDENCE_RECORDED", outcome
        check = outcome["checks"][0]
        assert check["exit_code"] == 0 and check["satisfied"] is True
        assert outcome["acceptance"]["verdict"] == "PASS"
        assert outcome["acceptance"]["acceptance_kind"] == "MECHANICAL_CHECKED"
        assert (workspace / "count.txt").read_text() == "1"
        assert session.core.list_approvals()[0].status == "CONSUMED"
        assert not any("EXECUTABLE_NOT_REGISTERED" in entry.entry.detail for entry in session.log.entries)
    finally:
        session.close()


@pytest.mark.parametrize("mutation", [
    pytest.param(lambda intent: intent["commands_executables"][0].update(path="relative/python.exe"),
        id="relative-path"),
    pytest.param(lambda intent: intent["commands_executables"][0].update(path=str(Path(sys.executable).parent / "absent.exe")),
        id="absent-file"),
    pytest.param(lambda intent: intent["commands_executables"][0].update(sha256="0" * 64), id="digest-mismatch"),
    pytest.param(lambda intent: intent["commands_executables"][0].update(sha256="not-a-digest"), id="digest-format"),
    pytest.param(lambda intent: intent["commands_executables"][0].update(extra="field"), id="unknown-item-field"),
    pytest.param(lambda intent: intent.update(commands_executables=[
        dict(alias="python", path=str(sys.executable), sha256=digest_of(sys.executable)),
        dict(alias="python", path=str(sys.executable), sha256=digest_of(sys.executable))]), id="duplicate-alias"),
    pytest.param(lambda intent: intent.update(commands_executables=[]), id="enabled-without-grant"),
])
def test_invalid_grants_are_refused_without_file_change(tmp_path, mutation):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    path = granted_ready_config(tmp_path, workspace)
    subject = store(tmp_path, path)
    before = path.read_bytes()
    intent = grant_intent(Path(sys.executable))
    mutation(intent)
    with pytest.raises(SettingsError):
        subject.validate(intent)
    assert path.read_bytes() == before


def test_enabling_commands_without_any_grant_stays_refused(tmp_path):
    # The A8 pre-existing negative control: `commands_enabled` alone grants nothing —
    # with an empty registry the trusted-command composition stays refused.
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    path = granted_ready_config(tmp_path, workspace)
    subject = store(tmp_path, path)
    before = path.read_bytes()
    with pytest.raises(SettingsError):
        subject.validate(grant_intent(None))
    assert path.read_bytes() == before


def test_granted_digest_reverifies_at_restart_and_fails_closed_on_drift(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    tool_root = tmp_path / "tool"
    tool_root.mkdir()
    helper = tool_root / "helper.bin"
    helper.write_bytes(b"payload-v1")
    path = granted_ready_config(tmp_path, workspace)
    subject = store(tmp_path, path)
    intent = {"capabilities": ["read", "command"], "commands_enabled": True,
        "commands_executables": [{"alias": "helper", "path": str(helper), "sha256": digest_of(helper)}]}
    preview = subject.validate(intent)
    subject.save(intent, preview["currentRevision"], preview["scopeDigest"])
    backend = load_native_backend(path, tmp_path / "native")
    try:
        assert backend.config.native_command_config.executables == (("helper", str(helper)),)
    finally:
        backend.close()
    # A patch that does not touch the grant keeps validating (grant checks are
    # patch-scoped at settings time)...
    assert subject.validate({"task_max_turns": 5})["status"] == "VALID"
    # ...but the binding is live: every restart re-verifies the declared digest and
    # drift fails closed instead of silently running different content.
    helper.write_bytes(b"payload-v1-drifted")
    with pytest.raises(NativeConfigError):
        load_native_backend(path, tmp_path / "native-drift")


def test_legacy_executables_without_digest_keep_loading(tmp_path):
    # Hand-authored host configs predate the field: absolute path + existence remains
    # the only obligation for an entry without a declared digest.
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    path = granted_ready_config(tmp_path, workspace,
        commands_enabled=True, executables=[{"alias": "python", "path": str(sys.executable)}])
    backend = load_native_backend(path, tmp_path / "native")
    try:
        assert backend.config.native_command_config.executables == (("python", str(sys.executable)),)
    finally:
        backend.close()


def test_ungranted_executable_stays_default_denied_by_core(tmp_path):
    # Negative control at Core: the same shape as the grant leg, but the registry is the
    # no-grant projection (backend.py:2580's else branch: command_executables={}) while
    # the Runtime side is configured — the R119 shape. Core hard-refuses the unregistered
    # executable; the dispatcher reports REFUSED (never waiting), no approval ticket is
    # created, and nothing runs.
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "check.py").write_text(
        "import pathlib\npathlib.Path('count.txt').write_text('1')\nprint('must never run')\n", encoding="utf-8")
    prompt = '验收命令：["python","-I","check.py"]\n预期退出码：0'
    draft = build_task_draft(task_id="a8-negative", workspace=workspace, prompt=prompt).draft
    artifacts = tmp_path / "runtime" / "artifacts"
    artifacts.mkdir(parents=True)
    env = dict(os.environ, PYTHONPATH=str(CORE / "src"))
    identity = json.loads(subprocess.check_output(
        [sys.executable, "-B", "-m", "veritas.zr_abi_v05", "--workspace-identity", str(workspace)], env=env))
    host = dict(task_id="a8-negative", workspace_id=identity["workspace_id"], draft=draft,
        workspace_registry_path=str(tmp_path / "registry.sqlite3"), entry_qualification="offline_disposable_v05",
        runtime_source_root=None, holder="a8-fixture", lease_expires_at="2999-01-01T00:00:00Z",
        budget=dict(requests=20, tool_calls=20, tokens=100000, output_bytes=1000000, wall_seconds=1000),
        capabilities=["read", "command"], tool_effects={"run_tests": "NON_IDEMPOTENT_COMMAND"},
        artifact_root=str(artifacts), command_executables={})
    host_path = tmp_path / "host.json"
    host_path.write_text(json.dumps(host), encoding="utf-8")
    profile = tmp_path / "permission.json"
    profile.write_text(json.dumps(dict(policy_version="v2", rules=[
        dict(capabilities=["command"], authorization="allow"), dict(capabilities=["read"], authorization="allow")])),
        encoding="utf-8")
    from zonghe_runtime.runtime.native_commands import NativeCommandConfig
    session = RuntimeSession(core_root=CORE, runtime_root=RUNTIME, workspace=workspace,
        meta_root=tmp_path / "core", run_home=tmp_path / "runtime", native_host_config=host_path,
        permission_profile=profile, use_workspace_catalogue=True,
        native_command_config=NativeCommandConfig(executables=(("python", sys.executable),), max_timeout_s=30),
        tool_call_bounds=ResourceBounds(requests=0, tool_calls=1, tokens=0, output_bytes=65536, wall_seconds=30))
    try:
        session.open(spec_ref="a8-negative", idempotency_key="native")
        dispatcher = NativeVerificationDispatcher(session)
        outcome = dispatcher.run("check-request")
        assert outcome["state"] == "REFUSED", outcome
        assert outcome.get("reason") == "CORE_DISPATCH_REFUSED" or outcome["checks"][0]["state"] == "REFUSED"
        assert not session.core.list_approvals()
        assert not (workspace / "count.txt").exists()
        assert any("EXECUTABLE_NOT_REGISTERED" in entry.entry.detail for entry in session.log.entries)
    finally:
        session.close()
