"""Keep the layout guard ahead of state writes and profile diagnostic recovery."""

import json
from pathlib import Path

import pytest

from test_upg6_native_config import config_value, save_config
from zonghe_runtime.desktop import api, native_config
from zonghe_runtime.desktop.native_settings import NativeSettingsStore
from zonghe_runtime.desktop.service import ServiceError


@pytest.mark.parametrize("profile", [None, '{"policy_version":"v2","rules":[]}', '{"rules":"invalid"}'])
def test_layout_refusal_precedes_lock_and_profile_startup(tmp_path, monkeypatch, profile):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    state = workspace / "uncreated-state"
    profile_path = tmp_path / "synthetic-profile.json"
    if profile is not None:
        profile_path.write_text(profile, encoding="utf-8")
    configuration = config_value(workspace, "http://127.0.0.1:9/v1")
    configuration["permission_profile"] = str(profile_path)
    path = save_config(tmp_path, configuration)

    def must_not_lock(_store):
        pytest.fail("overlap reached the configuration lock")

    monkeypatch.setattr(NativeSettingsStore, "_lock", must_not_lock)
    with pytest.raises(ServiceError, match="STATE_ROOT_OVERLAPS_WORKSPACE"):
        api.create_service(state, path)
    assert not state.exists()
    assert not path.with_name(path.name + ".lock").exists()


def test_layout_and_backend_share_one_config_snapshot(tmp_path, monkeypatch):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    state = tmp_path / "state"
    value = config_value(workspace, "http://127.0.0.1:9/v1")
    path = save_config(tmp_path, value)
    store = NativeSettingsStore(path, state, Path(value["core_root"]), Path(value["runtime_root"]))
    original = store._current()
    captured = []

    def read_and_simulate_external_replacement():
        assert not captured, "startup must not read a different configuration for composition"
        captured.append(original)
        path.write_text(json.dumps(dict(value, workspace_allowlist=[str(tmp_path)])), encoding="utf-8")
        return original

    def compose(_path, *, state_root, config_snapshot):
        assert config_snapshot is original.host
        assert state_root == state
        return None

    monkeypatch.setattr(store, "_current", read_and_simulate_external_replacement)
    monkeypatch.setattr(native_config, "load_native_backend", compose)
    with api.create_service(state, path, settings_store=store):
        assert store.effective_revision == original.revision


def test_missing_profile_identifies_the_configuration_and_keeps_settings_recovery(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    profile = tmp_path / "synthetic-private-profile.json"
    value = config_value(workspace, "http://127.0.0.1:9/v1")
    value["permission_profile"] = str(profile)
    path = save_config(tmp_path, value)
    with api.create_service(tmp_path / "state", path) as service:
        response = service.handle({
            "requestId": "missing-profile", "method": "workbench.start",
            "payload": {"workspacePath": str(workspace), "prompt": "Inspect the fixture."},
        })
        assert response["error"]["code"] == "PERMISSION_PROFILE_MISSING"
        assert "permission_profile" in response["error"]["message"]
        assert profile.name not in json.dumps(response, ensure_ascii=False)
        settings = service.handle({"requestId": "settings", "method": "settings.read", "payload": {}})
        assert settings["result"]["status"] == "DEPENDENCY_UNAVAILABLE"
        assert service.backend is None
