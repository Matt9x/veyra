"""G05 Host-only settings: disposable files, no provider/credential activity."""
from concurrent.futures import ThreadPoolExecutor
import importlib
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from unittest.mock import patch

import pytest


@pytest.fixture(autouse=True)
def no_egress(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("settings must not perform provider/credential activity")
    from zonghe_runtime.desktop.native_config import WindowsCredentialStore, NativeProviderService
    from zonghe_runtime.runtime.provider_transport import CancellableTransport
    monkeypatch.setattr(WindowsCredentialStore, "resolve", forbidden)
    monkeypatch.setattr(NativeProviderService, "_credential", forbidden)
    for name in ("send", "send_split", "stream"):
        monkeypatch.setattr(CancellableTransport, name, forbidden)


def module():
    assert importlib.util.find_spec("zonghe_runtime.desktop.native_settings") is not None, "Host settings store is missing"
    return importlib.import_module("zonghe_runtime.desktop.native_settings")


def store(tmp_path, **kwargs):
    return module().NativeSettingsStore(tmp_path/"config.json", tmp_path/"state",
        tmp_path/"core", tmp_path/"runtime", **kwargs)


def workspace_intent(tmp_path):
    workspace = tmp_path/"workspace"
    workspace.mkdir(exist_ok=True)
    return {"workspace_allowlist": [str(workspace)], "provider": dict(provider_id="synthetic-local", name="Explicit synthetic fixture", model="synthetic-v2", protocol="chat_completions", base_url="http://127.0.0.1:9/v1", credential_mode="none")}


def save(subject, intent):
    preview = subject.validate(intent)
    return subject.save(intent, preview["currentRevision"], preview["scopeDigest"])


def test_missing_is_explicit_and_first_save_is_conservative(tmp_path):
    subject = store(tmp_path)
    before = subject.read()
    assert before["status"] == "UNCONFIGURED" and before["currentRevision"] == "missing"
    assert not (tmp_path/"config.json").exists()
    result = save(subject, workspace_intent(tmp_path))
    raw = json.loads((tmp_path/"config.json").read_text())
    assert raw["profile"] == "test" and raw["live_enabled"] is False
    assert raw["capabilities"] == ["read"] and raw["commands"]["enabled"] is False
    assert not raw["extension_packages"] and not raw["enabled_extensions"]
    assert not raw["native_capabilities"]["sdk"]["enabled"] and not raw["native_capabilities"]["child"]["enabled"]
    assert not raw["git"]["enabled"] and not raw["jobs"]["enabled"]
    assert result["restartRequired"] and result["effectiveRevision"] is None


@pytest.mark.parametrize("intent", [
    {"version": 2}, {"core_root": "C:/caller"}, {"runtime_root": "C:/caller"},
    {"tool_effects": {"read_file": "PURE_READ"}}, {"tool_descriptors": {}},
    {"permission_profile": "C:/caller"}, {"extension_packages": []}, {"native_capabilities": {}},
    {"commands": {"executables": []}}, {"provider": {"api_key": "synthetic-forbidden"}},
    {"provider": {"base_url": "https://fixture:invalid@example.invalid/v1"}},
    {"provider": {"base_url": "https://example.invalid/v1?token=synthetic"}},
    {"provider": {"base_url": "https://example.invalid/v1#synthetic"}},
    {"task_max_turns": True}, {"task_budget": {"requests": 10**100}},
])
def test_rejects_unbounded_secret_authority_and_types_without_file_change(tmp_path, intent):
    subject = store(tmp_path)
    save(subject, workspace_intent(tmp_path))
    before = (tmp_path/"config.json").read_bytes()
    with pytest.raises(module().SettingsError):
        subject.validate(intent)
    assert (tmp_path/"config.json").read_bytes() == before


def test_cas_scope_and_raw_backup(tmp_path):
    subject = store(tmp_path)
    save(subject, workspace_intent(tmp_path))
    path = tmp_path/"config.json"
    before = path.read_bytes()
    preview = subject.validate({"task_max_turns": 4})
    with pytest.raises(module().SettingsError, match="SETTINGS_SCOPE_CONFIRMATION_REQUIRED"):
        subject.save({"task_max_turns": 4}, preview["currentRevision"], "0"*64)
    result = subject.save({"task_max_turns": 4}, preview["currentRevision"], preview["scopeDigest"])
    assert result["currentRevision"] == preview["desiredRevision"]
    assert any(p.read_bytes() == before for p in (tmp_path/"config.json.backups").glob("*.json"))
    with pytest.raises(module().SettingsError, match="SETTINGS_REVISION_CONFLICT"):
        subject.save({"task_max_turns": 4}, preview["currentRevision"], preview["scopeDigest"])


@pytest.mark.parametrize("fault", ["replace", "fsync"])
def test_write_fault_preserves_exact_original_bytes(tmp_path, monkeypatch, fault):
    subject = store(tmp_path)
    save(subject, workspace_intent(tmp_path))
    path = tmp_path/"config.json"
    before = path.read_bytes()
    preview = subject.validate({"task_max_turns": 4})
    monkeypatch.setattr(module().os, fault, lambda *args: (_ for _ in ()).throw(OSError("synthetic fault")))
    with pytest.raises(module().SettingsError, match="SETTINGS_WRITE_FAILED"):
        subject.save({"task_max_turns": 4}, preview["currentRevision"], preview["scopeDigest"])
    assert path.read_bytes() == before
    assert not list(tmp_path.glob("*.tmp"))


@pytest.mark.parametrize("raw", [b'{"version":99}', b'{broken', b'{"version":1,"version":1}'])
def test_invalid_recovery_requires_explicit_raw_revision_and_backups(tmp_path, raw):
    path = tmp_path/"config.json"
    path.write_bytes(raw)
    subject = store(tmp_path)
    before = subject.read()
    assert before["status"] == "INVALID" and before["currentRevision"].startswith("invalid:")
    intent = workspace_intent(tmp_path)
    with pytest.raises(module().SettingsError, match="SETTINGS_RECOVERY_CONFIRMATION_REQUIRED"):
        subject.validate(intent)
    intent["recover_invalid"] = True
    preview = subject.validate(intent)
    assert preview["scopePreview"]["recoverInvalid"] is True
    subject.save(intent, before["currentRevision"], preview["scopeDigest"])
    assert any(p.read_bytes() == raw for p in (tmp_path/"config.json.backups").glob("*.json"))


def test_different_state_roots_share_config_lock_and_single_cas_winner(tmp_path):
    first = store(tmp_path)
    save(first, workspace_intent(tmp_path))
    second = module().NativeSettingsStore(tmp_path/"config.json", tmp_path/"other-state", tmp_path/"core", tmp_path/"runtime")
    a, b = {"task_max_turns": 4}, {"task_max_turns": 5}
    pa, pb = first.validate(a), second.validate(b)
    def run(subject, intent, preview):
        try:
            subject.save(intent, preview["currentRevision"], preview["scopeDigest"])
            return "saved"
        except module().SettingsError as exc:
            return exc.code
    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(lambda x: run(*x), [(first, a, pa), (second, b, pb)]))
    assert sorted(results) == ["SETTINGS_REVISION_CONFLICT", "saved"]


def test_unreadable_file_is_never_recovered_or_clobbered(tmp_path, monkeypatch):
    subject = store(tmp_path)
    save(subject, workspace_intent(tmp_path))
    before = (tmp_path/"config.json").read_bytes()
    original = Path.open
    def denied(path, *args, **kwargs):
        if path == tmp_path/"config.json" and args and args[0] == "rb":
            raise PermissionError("synthetic denied")
        return original(path, *args, **kwargs)
    with monkeypatch.context() as fault:
        fault.setattr(Path, "open", denied)
        assert subject.read()["errorCode"] == "SETTINGS_CONFIG_UNREADABLE"
        with pytest.raises(module().SettingsError, match="SETTINGS_CONFIG_UNREADABLE"):
            subject.validate(dict(workspace_intent(tmp_path), recover_invalid=True))
    assert (tmp_path/"config.json").read_bytes() == before


def test_live_never_inferred_and_provider_dependent_metadata_reset_is_visible(tmp_path):
    subject = store(tmp_path)
    save(subject, workspace_intent(tmp_path))
    with pytest.raises(module().SettingsError):
        subject.validate({"provider": {"base_url": "https://example.invalid/v1", "credential_mode": "env", "credential_env": "SYNTHETIC_KEY"}})
    save(subject, {"live_enabled": True, "provider": {"base_url": "https://example.invalid/v1", "credential_mode": "env", "credential_env": "SYNTHETIC_KEY", "reasoning_capability": {"chat_summary_field": "reasoning"}, "context_window_tokens": 4096}})
    patch = {"provider": {"base_url": "https://other.example.invalid/v1", "model": "synthetic-new"}}
    before = subject.path.read_bytes()
    with pytest.raises(module().SettingsError):
        subject.validate(patch)
    assert subject.path.read_bytes() == before

    patch["provider"]["credential_env"] = "SYNTHETIC_OTHER_KEY"
    preview = subject.validate(patch)
    assert sorted(preview["scopePreview"]["resetFields"]) == [
        "provider.context_window_tokens", "provider.credential_env", "provider.reasoning_capability",
    ]
    save(subject, patch)
    provider = json.loads((tmp_path/"config.json").read_text())["provider"]
    assert provider["credential_env"] == "SYNTHETIC_OTHER_KEY"
    assert provider["reasoning_capability"] is None and provider["context_window_tokens"] is None


def test_preserves_trusted_fields_and_refuses_new_command_executables(tmp_path):
    subject = store(tmp_path)
    save(subject, workspace_intent(tmp_path))
    path = tmp_path/"config.json"
    raw = json.loads(path.read_text())
    raw.update(tool_descriptors={"trusted": {"schema": "opaque"}}, mcp_environment_recipes={"trusted": {"PRIVATE": "synthetic-private"}})
    path.write_text(json.dumps(raw))
    save(subject, {"task_max_turns": 5})
    current = json.loads(path.read_text())
    assert current["tool_descriptors"] == raw["tool_descriptors"]
    assert current["mcp_environment_recipes"] == raw["mcp_environment_recipes"]
    assert "synthetic-private" not in json.dumps(subject.read())
    with pytest.raises(module().SettingsError):
        subject.validate({"commands_enabled": True, "capabilities": ["read", "command"]})


def test_canonical_revision_and_no_eager_model_factory(tmp_path, monkeypatch):
    subject = store(tmp_path)
    save(subject, workspace_intent(tmp_path))
    revision = subject.read()["currentRevision"]
    path = tmp_path/"config.json"
    path.write_text(json.dumps(json.loads(path.read_text()), indent=4))
    monkeypatch.setitem(sys.modules, "zonghe_runtime.runtime.native_model", None)
    assert subject.read()["currentRevision"] == revision
    assert subject.validate({"task_max_turns": 4})["desiredRevision"] != revision


def request(method, payload=None, identity="fixture"):
    return dict(requestId=identity, method=method, payload=payload or {})


def test_service_settings_available_and_task_refuses_fresh_and_invalid_config(tmp_path):
    from zonghe_runtime.desktop.service import DesktopService
    for label, raw, status in [("missing", None, "UNCONFIGURED"), ("broken", b'{broken', "INVALID"), ("unsupported", b'{"version":99}', "INVALID")]:
        root = tmp_path/label
        root.mkdir()
        if raw:
            (root/"config.json").write_bytes(raw)
        with DesktopService(state_root=root/"service", settings_store=store(root)) as service:
            reply = service.handle(request("settings.read"))
            assert reply["ok"] and reply["result"]["status"] == status
            workspace = root / "workspace"
            workspace.mkdir()
            start = service.handle(request("workbench.start", dict(workspacePath=str(workspace), prompt="synthetic"), identity="start"))
            assert not start["ok"] and start["error"]["code"] == "PROVIDER_UNAVAILABLE"


def test_service_rejects_private_fields_before_any_journal_write(tmp_path):
    from zonghe_runtime.desktop.service import DesktopService
    with DesktopService(state_root=tmp_path/"service", settings_store=store(tmp_path)) as service:
        for n, bad in enumerate([{"provider": {"api_key": "synthetic-forbidden"}}, {"core_root": "C:/synthetic"}, {"provider": {"base_url": "https://example.invalid?token=synthetic"}}, {"provider": {"base_url": "https://fixture:invalid@example.invalid"}}]):
            reply = service.handle(request("settings.save", dict(intent=bad, expectedRevision="missing", confirmedScopeDigest="0"*64), identity=f"bad-{n}"))
            assert not reply["ok"]
        assert service.db.execute("SELECT count(*) FROM requests").fetchone()[0] == 0


def test_service_journals_host_assignment_idempotently_and_never_replays_pending(tmp_path):
    from zonghe_runtime.desktop.service import DesktopService
    subject = store(tmp_path)
    intent = workspace_intent(tmp_path)
    with DesktopService(state_root=tmp_path/"service", settings_store=subject) as service:
        preview = service.handle(request("settings.validate", {"intent": intent}))["result"]
        value = request("settings.save", dict(intent=intent, expectedRevision=preview["currentRevision"], confirmedScopeDigest=preview["scopeDigest"]))
        result = service.handle(value)
        assert result["ok"]
        assert service.handle(value) == result
        changed = json.loads(json.dumps(value))
        changed["payload"]["intent"]["task_max_turns"] = 7
        assert service.handle(changed)["error"]["code"] == "REQUEST_CONFLICT"
        recorded = json.loads(service.db.execute("SELECT request_json FROM requests").fetchone()[0])
        assert recorded["settingsAssignment"] == {"expectedRevision": "missing", "desiredRevision": preview["desiredRevision"]}
        service.db.execute("UPDATE requests SET state='PENDING', response=NULL")
        service.db.commit()
        recovered = service.handle(value)
        assert recovered["ok"] and recovered["result"]["recoveryState"] == "DESIRED_CURRENT"
        (tmp_path/"config.json").unlink()
        service.db.execute("UPDATE requests SET state='PENDING', response=NULL")
        service.db.commit()
        assert service.handle(value)["error"]["code"] == "SETTINGS_OUTCOME_UNKNOWN"
        assert not (tmp_path/"config.json").exists()
        (tmp_path/"config.json").write_text('{"unsupported":99}')
        assert service.handle(value)["error"]["code"] == "SETTINGS_RECOVERY_CONFLICT"


def test_restart_only_activation_binds_exact_snapshot_after_save(tmp_path, monkeypatch):
    from zonghe_runtime.desktop import api
    class SyntheticBackend:
        def __init__(self, host): self.host = host
        def handle(self, req): return {"model": self.host.provider.model}
        def close(self): pass
    core = tmp_path/"core/src/veritas"
    core.mkdir(parents=True)
    (core/"zr_abi_v05.py").write_text("# fixture only")
    (tmp_path/"runtime/src/zonghe_runtime").mkdir(parents=True)
    subject = store(tmp_path)
    save(subject, workspace_intent(tmp_path))
    loaded = subject.read()["currentRevision"]
    seen = []
    def load(config_path, state_root, *, config_snapshot=None):
        seen.append(config_snapshot)
        # Changing the file between capture and composition must not change loaded identity.
        raw = json.loads((tmp_path/"config.json").read_text())
        raw["provider"]["model"] = "synthetic-concurrent"
        (tmp_path/"config.json").write_text(json.dumps(raw))
        return SyntheticBackend(config_snapshot)
    monkeypatch.setattr("zonghe_runtime.desktop.native_config.load_native_backend", load)
    with api.create_service(tmp_path/"service", tmp_path/"config.json", settings_store=subject) as service:
        assert service.settings_store.read()["effectiveRevision"] == loaded
        assert service.backend.host.provider.model == "synthetic-v2"
        save(subject, {"provider": {"model": "synthetic-after-save"}})
        assert subject.read()["restartRequired"]
        assert service.backend.host.provider.model == "synthetic-v2"
        assert service.settings_store.read()["effectiveRevision"] == loaded
    reopened = store(tmp_path)
    next_revision = reopened.read()["currentRevision"]
    with api.create_service(tmp_path/"service", tmp_path/"config.json", settings_store=reopened) as service:
        assert service.backend.host.provider.model == "synthetic-after-save"
        assert reopened.effective_revision == next_revision


def test_api_startup_bad_and_dependency_missing_keep_settings_usable(tmp_path):
    from zonghe_runtime.desktop import api
    path = tmp_path/"config.json"
    path.write_text('{"version":99}')
    with api.create_service(tmp_path/"service", path, settings_store=store(tmp_path)) as service:
        assert service.handle(request("settings.read"))["result"]["status"] == "INVALID"
    subject = store(tmp_path)
    intent = dict(workspace_intent(tmp_path), recover_invalid=True)
    save(subject, intent)
    with api.create_service(tmp_path/"service", path, settings_store=store(tmp_path)) as service:
        result = service.handle(request("settings.read"))["result"]
        assert result["status"] == "DEPENDENCY_UNAVAILABLE" and result["effectiveRevision"] is None
        assert service.backend is None


def test_host_only_methods_compatible_without_controller(tmp_path):
    from zonghe_runtime.desktop.service import DesktopService
    with DesktopService(state_root=tmp_path/"service") as service:
        assert service.handle(request("settings.providers"))["ok"]
        assert service.handle(request("settings.read"))["error"]["code"] == "SETTINGS_UNAVAILABLE"


@pytest.mark.parametrize("field,value", [("provider_id", "synthetic-other"), ("base_url", "http://127.0.0.1:10/v1"), ("model", "synthetic-other"), ("protocol", "openai_responses"), ("name", "New display name")])
def test_provider_deployment_identity_resets_declarations_but_display_name_does_not(tmp_path, field, value):
    subject = store(tmp_path)
    initial = workspace_intent(tmp_path)
    initial["provider"].update(reasoning_capability={"chat_summary_field": "reasoning"}, context_window_tokens=4096)
    save(subject, initial)
    preview = subject.validate({"provider": {field: value}})
    expected = [] if field == "name" else ["provider.context_window_tokens", "provider.reasoning_capability"]
    assert sorted(preview["scopePreview"]["resetFields"]) == expected


def test_partial_environment_reference_edit_uses_current_mode(tmp_path):
    subject = store(tmp_path)
    initial = workspace_intent(tmp_path)
    initial.update(live_enabled=True)
    initial["provider"].update(base_url="https://example.invalid/v1", credential_mode="env", credential_env="SYNTHETIC_OLD")
    save(subject, initial)
    save(subject, {"provider": {"credential_env": "SYNTHETIC_NEW"}})
    assert subject.read()["editable"]["provider"]["credential_env"] == "SYNTHETIC_NEW"


def test_missing_store_does_not_save_or_claim_a_placeholder_provider(tmp_path):
    subject = store(tmp_path)
    with pytest.raises(module().SettingsError):
        subject.validate({"workspace_allowlist": [str(tmp_path/"workspace")]})
    assert not (tmp_path/"config.json").exists()
    assert subject.read()["editable"] is None


@pytest.mark.parametrize("stage,exit_code,state", [("before", 80, "SETTINGS_OUTCOME_UNKNOWN"), ("after", 81, "DESIRED_CURRENT")])
def test_process_exit_releases_os_lock_and_pending_save_is_reconciled_without_replay(tmp_path, stage, exit_code, state):
    from zonghe_runtime.desktop.service import DesktopService
    subject = store(tmp_path)
    save(subject, workspace_intent(tmp_path))
    before = (tmp_path/"config.json").read_bytes()
    intent = {"task_max_turns": 4}
    preview = subject.validate(intent)
    value = request("settings.save", dict(intent=intent, expectedRevision=preview["currentRevision"], confirmedScopeDigest=preview["scopeDigest"]), identity="interrupted")
    code = '''import json,os,sys
from pathlib import Path
from zonghe_runtime.desktop.native_settings import NativeSettingsStore
from zonghe_runtime.desktop.service import DesktopService
root=Path(sys.argv[1]); value=json.loads(sys.argv[2]); stage=sys.argv[3]
subject=NativeSettingsStore(root/"config.json",root/"state",root/"core",root/"runtime")
original=os.replace
def interrupted(*args):
    if stage=="before": os._exit(80)
    original(*args)
    os._exit(81)
os.replace=interrupted
with DesktopService(state_root=root/"service",settings_store=subject) as service:
    service.handle(value)
'''
    child_env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[2]/"src"))
    child = subprocess.run([sys.executable, "-c", code, str(tmp_path), json.dumps(value), stage], env=child_env, capture_output=True, timeout=15)
    assert child.returncode == exit_code, child.stderr.decode()
    after = (tmp_path/"config.json").read_bytes()
    assert (after == before) == (stage == "before")
    # A second state-root store must immediately acquire the same kernel lock
    # after process exit, without deleting the persistent .lock file.
    another = module().NativeSettingsStore(tmp_path/"config.json", tmp_path/"other-state", tmp_path/"core", tmp_path/"runtime")
    assert another.read()["currentRevision"] == (preview["currentRevision"] if stage == "before" else preview["desiredRevision"])
    with DesktopService(state_root=tmp_path/"service", settings_store=another) as service:
        assert service.db.execute("SELECT state FROM requests").fetchone()[0] == "PENDING"
        reply = service.handle(value)
        assert (reply["result"]["recoveryState"] if reply["ok"] else reply["error"]["code"]) == state
    assert (tmp_path/"config.json").read_bytes() == after


def test_host_json_lines_recovery_protocol_with_explicit_disposable_paths(tmp_path):
    import io
    from zonghe_runtime.desktop import api
    (tmp_path/"config.json").write_bytes(b'{broken')
    source = io.BytesIO((json.dumps(request("settings.read")) + "\n").encode())
    destination = io.BytesIO()
    with api.create_service(tmp_path/"service", tmp_path/"config.json", settings_store=store(tmp_path)) as service:
        assert api.serve(source, destination, service) == 0
    assert json.loads(destination.getvalue())["result"]["status"] == "INVALID"


def test_live_process_holds_same_config_lock_across_state_roots(tmp_path):
    import threading
    subject = store(tmp_path)
    save(subject, workspace_intent(tmp_path))
    preview = subject.validate({"task_max_turns": 4})
    code = '''import sys
from pathlib import Path
from zonghe_runtime.desktop.native_settings import NativeSettingsStore
root=Path(sys.argv[1])
subject=NativeSettingsStore(root/"config.json",root/"child-state",root/"core",root/"runtime")
with subject._lock():
    print("LOCKED",flush=True)
    sys.stdin.read()
'''
    child_env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[2]/"src"))
    child = subprocess.Popen([sys.executable, "-c", code, str(tmp_path)], env=child_env,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        assert child.stdout.readline().strip() == "LOCKED"
        entered = threading.Event()
        def write():
            entered.set()
            return subject.save({"task_max_turns": 4}, preview["currentRevision"], preview["scopeDigest"])
        with ThreadPoolExecutor(1) as pool:
            future = pool.submit(write)
            assert entered.wait(2)
            assert not future.done()
            child.terminate()
            child.wait(timeout=5)
            assert future.result(timeout=5)["currentRevision"] == preview["desiredRevision"]
    finally:
        if child.poll() is None:
            child.terminate()
            child.wait(timeout=5)
        for handle in (child.stdin, child.stdout, child.stderr):
            handle.close()


def test_partial_reasoning_metadata_uses_current_provider_protocol(tmp_path):
    subject = store(tmp_path)
    initial = workspace_intent(tmp_path)
    initial["provider"].update(protocol="openai_responses")
    save(subject, initial)
    save(subject, {"provider": {"reasoning_capability": {"responses_summary": "concise"}}})
    assert subject.read()["editable"]["provider"]["reasoning_capability"] == {"responses_summary": "concise"}


def test_save_cannot_create_a_config_larger_than_the_existing_parser_limit(tmp_path):
    subject = store(tmp_path)
    save(subject, workspace_intent(tmp_path))
    path = tmp_path/"config.json"
    value = json.loads(path.read_text())
    value["tool_descriptors"] = {"trusted": {"padding": ""}}
    base = json.dumps(value, separators=(",", ":"))
    value["tool_descriptors"]["trusted"]["padding"] = "x" * (65000 - len(base.encode()))
    path.write_text(json.dumps(value, separators=(",", ":")))
    before = path.read_bytes()
    assert len(before) == 65000 and subject.read()["status"] != "INVALID"
    with pytest.raises(module().SettingsError):
        subject.validate({"provider": {"base_url": "http://127.0.0.1:9/" + "x"*1900}})
    assert path.read_bytes() == before


def test_lock_io_error_is_coded_and_save_payload_is_not_journalled(tmp_path, monkeypatch):
    from zonghe_runtime.desktop.service import DesktopService
    subject = store(tmp_path)
    intent = workspace_intent(tmp_path)
    preview = subject.validate(intent)
    with DesktopService(state_root=tmp_path/"service", settings_store=subject) as service:
        original = Path.open
        def denied(path, *args, **kwargs):
            if path == subject.lock_path:
                raise PermissionError("synthetic private lock detail")
            return original(path, *args, **kwargs)
        monkeypatch.setattr(Path, "open", denied)
        reply = service.handle(request("settings.save", dict(intent=intent, expectedRevision="missing", confirmedScopeDigest=preview["scopeDigest"])))
        assert reply["error"]["code"] == "SETTINGS_CONFIG_UNREADABLE"
        assert "private lock" not in json.dumps(reply)
        assert service.db.execute("SELECT count(*) FROM requests").fetchone()[0] == 0


def test_validate_reports_missing_dependencies_and_rejects_state_inside_workspace(tmp_path):
    subject = store(tmp_path)
    intent = workspace_intent(tmp_path)
    preview = subject.validate(intent)
    assert preview["status"] == "DEPENDENCY_UNAVAILABLE"
    assert preview["errorCode"] == "SETTINGS_DEPENDENCY_UNAVAILABLE"
    with pytest.raises(module().SettingsError):
        subject.validate(dict(intent, workspace_allowlist=[str(tmp_path)]))
    assert not (tmp_path/"config.json").exists()


def test_existing_invalid_host_layout_is_not_projected_as_valid(tmp_path):
    subject = store(tmp_path)
    save(subject, workspace_intent(tmp_path))
    path = tmp_path/"config.json"
    value = json.loads(path.read_text())
    value["workspace_allowlist"] = [str(tmp_path)]
    path.write_text(json.dumps(value))
    assert subject.read()["status"] == "INVALID"
    with pytest.raises(module().SettingsError):
        subject.validate({"task_max_turns": 5})
    # The bounded workspace edit itself can repair the layout.
    save(subject, workspace_intent(tmp_path))


def test_missing_trusted_permission_dependency_is_visible_without_reading_it(tmp_path):
    subject = store(tmp_path)
    save(subject, workspace_intent(tmp_path))
    (tmp_path/"core/src/veritas").mkdir(parents=True)
    (tmp_path/"core/src/veritas/zr_abi_v05.py").write_text("# fixture")
    (tmp_path/"runtime/src/zonghe_runtime").mkdir(parents=True)
    path = tmp_path/"config.json"
    value = json.loads(path.read_text())
    value["permission_profile"] = str(tmp_path/"missing-permission.json")
    path.write_text(json.dumps(value))
    assert subject.validate({"task_max_turns": 5})["status"] == "DEPENDENCY_UNAVAILABLE"
    assert subject.read()["status"] == "DEPENDENCY_UNAVAILABLE"


@pytest.mark.parametrize("failure", ["raise", "short_return"])
def test_partial_backup_write_does_not_poison_healthy_retry(tmp_path, monkeypatch, failure):
    import io
    subject = store(tmp_path)
    save(subject, workspace_intent(tmp_path))
    path = tmp_path/"config.json"
    before = path.read_bytes()
    intent = {"task_max_turns": 4}
    preview = subject.validate(intent)
    original = io.open
    class PartialWrite:
        def __init__(self, handle): self.handle = handle
        def __getattr__(self, key): return getattr(self.handle, key)
        def __enter__(self): return self
        def __exit__(self, *args): return self.handle.__exit__(*args)
        def write(self, raw):
            self.handle.write(raw[:11])
            self.handle.flush()
            if failure == "short_return":
                return 11
            raise OSError("synthetic partial backup write")
    def partial_open(file, mode="r", *args, **kwargs):
        handle = original(file, mode, *args, **kwargs)
        return PartialWrite(handle) if "b" in mode and ("x" in mode or "w" in mode) else handle
    with monkeypatch.context() as fault:
        fault.setattr(io, "open", partial_open)
        with pytest.raises(module().SettingsError, match="SETTINGS_WRITE_FAILED"):
            subject.save(intent, preview["currentRevision"], preview["scopeDigest"])
    assert path.read_bytes() == before
    result = subject.save(intent, preview["currentRevision"], preview["scopeDigest"])
    assert result["currentRevision"] == preview["desiredRevision"]
    assert any(p.read_bytes() == before for p in subject.backup_root.glob("*.json"))


def test_process_exit_during_backup_allows_healthy_retry(tmp_path):
    subject = store(tmp_path)
    save(subject, workspace_intent(tmp_path))
    before = (tmp_path/"config.json").read_bytes()
    intent = {"task_max_turns": 4}
    preview = subject.validate(intent)
    code = '''import io,json,os,sys
from pathlib import Path
from zonghe_runtime.desktop.native_settings import NativeSettingsStore
root=Path(sys.argv[1]); preview=json.loads(sys.argv[2])
subject=NativeSettingsStore(root/"config.json",root/"state",root/"core",root/"runtime")
original=io.open
class InterruptedWrite:
    def __init__(self,handle): self.handle=handle
    def __getattr__(self,key): return getattr(self.handle,key)
    def __enter__(self): return self
    def __exit__(self,*args): return self.handle.__exit__(*args)
    def write(self,raw):
        self.handle.write(raw[:11]); self.handle.flush(); os._exit(83)
def interrupted_open(file,mode="r",*args,**kwargs):
    handle=original(file,mode,*args,**kwargs)
    return InterruptedWrite(handle) if "b" in mode and ("x" in mode or "w" in mode) else handle
io.open=interrupted_open
subject.save({"task_max_turns":4},preview["currentRevision"],preview["scopeDigest"])
'''
    child_env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[2]/"src"))
    child = subprocess.run([sys.executable, "-c", code, str(tmp_path), json.dumps(preview)], env=child_env, capture_output=True, timeout=15)
    assert child.returncode == 83, child.stderr.decode()
    assert (tmp_path/"config.json").read_bytes() == before
    result = subject.save(intent, preview["currentRevision"], preview["scopeDigest"])
    assert result["currentRevision"] == preview["desiredRevision"]
    assert any(p.read_bytes() == before for p in subject.backup_root.glob("*.json"))


def test_unknown_existing_hash_backup_is_preserved_and_save_refuses(tmp_path):
    import hashlib
    subject = store(tmp_path)
    save(subject, workspace_intent(tmp_path))
    before = (tmp_path/"config.json").read_bytes()
    subject.backup_root.mkdir()
    backup = subject.backup_root/(hashlib.sha256(before).hexdigest() + ".json")
    backup.write_bytes(b"unknown-preexisting-content")
    preview = subject.validate({"task_max_turns": 4})
    with pytest.raises(module().SettingsError, match="SETTINGS_WRITE_FAILED"):
        subject.save({"task_max_turns": 4}, preview["currentRevision"], preview["scopeDigest"])
    assert backup.read_bytes() == b"unknown-preexisting-content"
    assert (tmp_path/"config.json").read_bytes() == before


@pytest.mark.parametrize("grow_after_open", [False, True])
def test_config_reads_are_bounded_and_oversize_is_not_recoverable_from_a_prefix(tmp_path, monkeypatch, grow_after_open):
    subject = store(tmp_path)
    path = tmp_path/"config.json"
    initial = b'{"version":99}'
    path.write_bytes(initial if grow_after_open else initial + b" "*1000000)
    original = Path.open
    requests = []
    grown = False
    class BoundedObservation:
        def __init__(self, handle): self.handle = handle
        def __getattr__(self, key): return getattr(self.handle, key)
        def __enter__(self): return self
        def __exit__(self, *args): return self.handle.__exit__(*args)
        def read(self, size=-1):
            nonlocal grown
            requests.append(size)
            if grow_after_open and not grown:
                with original(path, "ab") as writer:
                    writer.write(b" "*1000000)
                grown = True
            return self.handle.read(size)
    def observe_open(target, mode="r", *args, **kwargs):
        handle = original(target, mode, *args, **kwargs)
        return BoundedObservation(handle) if target == path and mode == "rb" else handle
    with monkeypatch.context() as observation:
        observation.setattr(Path, "open", observe_open)
        current = subject.read()
        assert current["status"] == "INVALID" and current["errorCode"] == "SETTINGS_CONFIG_TOO_LARGE"
        assert current["currentRevision"] == "unsupported-size"
        assert not current["currentRevision"].startswith("invalid:")
        intent = dict(workspace_intent(tmp_path), recover_invalid=True)
        with pytest.raises(module().SettingsError, match="SETTINGS_CONFIG_TOO_LARGE"):
            subject.validate(intent)
        with pytest.raises(module().SettingsError, match="SETTINGS_CONFIG_TOO_LARGE"):
            subject.save(intent, current["currentRevision"], "0"*64)
    assert requests and all(0 < size <= 65537 for size in requests)
    assert path.stat().st_size > 65536
    assert not subject.backup_root.exists()


def external_config_fixture(tmp_path):
    """Backup directory is outside every pre-existing Host control root."""
    subject = module().NativeSettingsStore(tmp_path/"external-config/host.json", tmp_path/"state", tmp_path/"core", tmp_path/"runtime")
    (tmp_path/"core/src/veritas").mkdir(parents=True)
    (tmp_path/"core/src/veritas/zr_abi_v05.py").write_text("# disposable dependency marker")
    (tmp_path/"runtime/src/zonghe_runtime").mkdir(parents=True)
    intent = workspace_intent(tmp_path)
    save(subject, intent)
    value = json.loads(subject.path.read_text())
    value["mcp_environment_recipes"] = {"trusted": {"PRIVATE": "synthetic-private-old-backup"}}
    subject.path.write_text(json.dumps(value))
    save(subject, {"task_max_turns": 4})
    assert subject.read()["status"] == "VALID"
    assert any(b"synthetic-private-old-backup" in path.read_bytes() for path in subject.backup_root.glob("*.json"))
    return subject, intent


@pytest.mark.parametrize("relation", ["exact", "descendant", "ancestor"])
def test_external_config_backup_domain_is_refused_before_save(tmp_path, relation):
    subject, _ = external_config_fixture(tmp_path)
    target = {"exact": subject.backup_root, "descendant": subject.backup_root/"nested", "ancestor": subject.backup_root.parent}[relation]
    target.mkdir(exist_ok=True)
    before = subject.path.read_bytes()
    revision = subject.read()["currentRevision"]
    intent = {"workspace_allowlist": [str(target)]}
    with pytest.raises(module().SettingsError, match="^SETTINGS_INVALID$"):
        subject.validate(intent)
    with pytest.raises(module().SettingsError, match="^SETTINGS_INVALID$"):
        subject.save(intent, revision, "0"*64)
    assert subject.path.read_bytes() == before
    assert "synthetic-private-old-backup" not in json.dumps(subject.read())


@pytest.mark.parametrize("relation", ["exact", "descendant", "ancestor"])
def test_existing_backup_workspace_is_invalid_at_read_startup_and_explicitly_repairable(tmp_path, monkeypatch, relation):
    from zonghe_runtime.desktop import api
    subject, normal = external_config_fixture(tmp_path)
    target = {"exact": subject.backup_root, "descendant": subject.backup_root/"nested", "ancestor": subject.backup_root.parent}[relation]
    target.mkdir(exist_ok=True)
    value = json.loads(subject.path.read_text())
    value["workspace_allowlist"] = [str(target)]
    subject.path.write_text(json.dumps(value))
    unsafe = subject.path.read_bytes()
    assert subject.read()["status"] == "INVALID"
    assert subject.read()["errorCode"] == "SETTINGS_HOST_LAYOUT_INVALID"
    assert subject.startup_snapshot() == (None, None)
    assert subject.path.read_bytes() == unsafe
    composed = []
    def forbidden(*args, **kwargs):
        composed.append(True)
        raise AssertionError("unsafe backup workspace must never compose a task backend")
    monkeypatch.setattr("zonghe_runtime.desktop.native_config.load_native_backend", forbidden)
    with api.create_service(tmp_path/"state", subject.path, settings_store=subject) as service:
        reply = service.handle(request("settings.read"))
        assert reply["result"]["status"] == "INVALID" and service.backend is None
        assert composed == [] and "synthetic-private-old-backup" not in json.dumps(reply)
        preview = subject.validate(normal)
        result = subject.save(normal, preview["currentRevision"], preview["scopeDigest"])
        assert result["editable"]["workspace_allowlist"] == normal["workspace_allowlist"]
        assert "synthetic-private-old-backup" not in json.dumps(result)
    reopened = module().NativeSettingsStore(subject.path, tmp_path/"state", tmp_path/"core", tmp_path/"runtime")
    assert reopened.read()["status"] == "VALID"
