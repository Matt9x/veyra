"""Phase 1.2 production dual-protocol and R130 compatibility controls."""
from __future__ import annotations

import io
import json
import types
from pathlib import Path

import pytest
from pydantic import ValidationError

from zonghe_runtime.desktop.native_config import (
    NativeConfigError,
    NativeHostConfig,
    NativeProviderConfig,
    NativeProviderService,
    load_native_backend,
    parse_native_config_bytes,
)
from zonghe_runtime.desktop.native_settings import (
    NativeSettingsStore,
    ProviderIntent,
    SettingsError,
    SettingsIntent,
)
from zonghe_runtime.desktop.service import DesktopService
from zonghe_runtime.runtime import native_settings_cli, protocols
from zonghe_runtime.runtime.provider_transport import CancellableTransport


@pytest.fixture(autouse=True)
def no_egress(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("protocol matrix tests must not resolve credentials or send HTTP")

    from zonghe_runtime.desktop.native_config import WindowsCredentialStore

    monkeypatch.setattr(WindowsCredentialStore, "resolve", forbidden)
    monkeypatch.setattr(NativeProviderService, "_credential", forbidden)
    for name in ("send", "send_split", "stream"):
        monkeypatch.setattr(CancellableTransport, name, forbidden)


def _setup_roots(tmp_path: Path) -> tuple[Path, Path, Path, Path, Path]:
    core = tmp_path / "core"
    (core / "src" / "veritas").mkdir(parents=True, exist_ok=True)
    (core / "src" / "veritas" / "zr_abi_v05.py").write_text("# synthetic marker", encoding="utf-8")
    runtime = tmp_path / "runtime"
    (runtime / "src" / "zonghe_runtime").mkdir(parents=True, exist_ok=True)
    workspace = tmp_path / "workspace"
    workspace.mkdir(exist_ok=True)
    state = tmp_path / "state"
    state.mkdir(exist_ok=True)
    config_path = tmp_path / "config.json"
    return config_path, state, core, runtime, workspace


def _make_store(tmp_path: Path) -> tuple[NativeSettingsStore, Path]:
    config_path, state, core, runtime, workspace = _setup_roots(tmp_path)
    return NativeSettingsStore(config_path, state, core, runtime), workspace


def _host_dict(
    tmp_path: Path,
    *,
    protocol: str,
    live_enabled: bool,
    profile: str | None = None,
) -> tuple[dict, Path]:
    _, state, core, runtime, workspace = _setup_roots(tmp_path)
    resolved_profile = profile if profile is not None else ("production" if live_enabled else "test")
    provider = {
        "provider_id": "synthetic-g16",
        "name": "G16 Fixture",
        "model": "synthetic-v2",
        "protocol": protocol,
        "base_url": "https://example.invalid/v1" if resolved_profile == "production" else "http://127.0.0.1:9/v1",
        "credential_mode": "env" if resolved_profile == "production" else "none",
        "credential_env": "SYNTHETIC_API_KEY" if resolved_profile == "production" else None,
        "request_timeout_seconds": 30,
        "max_output_tokens": 512,
        "context_window_tokens": 4096 if protocol == "openai_responses" else None,
        "max_actions": 16,
        "streaming": False,
        "reasoning_capability": None,
        "continuation_contract": None,
    }
    payload = {
        "schema": "zonghe-native-desktop",
        "version": 1,
        "model_contract_version": 2,
        "profile": resolved_profile,
        "live_enabled": live_enabled,
        "core_root": str(core),
        "runtime_root": str(runtime),
        "workspace_allowlist": [str(workspace)],
        "task_budget": {
            "requests": 10,
            "tool_calls": 10,
            "tokens": 16384,
            "output_bytes": 1000000,
            "wall_seconds": 300,
        },
        "model_request_bounds": {
            "requests": 1,
            "tool_calls": 0,
            "tokens": 4096,
            "output_bytes": 65536,
            "wall_seconds": 60,
        },
        "tool_call_bounds": {
            "requests": 0,
            "tool_calls": 1,
            "tokens": 0,
            "output_bytes": 65536,
            "wall_seconds": 30,
        },
        "task_max_turns": 10,
        "capabilities": ["read"],
        "tool_effects": {"read_file": "PURE_READ"},
        "provider": provider,
    }
    return payload, state


def _save(store: NativeSettingsStore, intent: dict) -> dict:
    preview = store.validate(intent)
    return store.save(intent, preview["currentRevision"], preview["scopeDigest"])


def test_protocol_constants_and_wire_enum_preserved():
    assert protocols.LIVE_SUPPORTED_PROTOCOLS == frozenset({"chat_completions", "openai_responses"})
    assert protocols.DEFERRED_PROTOCOLS == frozenset({"anthropic_messages"})
    assert protocols.PROTOCOL_UNSUPPORTED_IN_V01 == "PROVIDER_PROTOCOL_UNSUPPORTED_IN_V01"
    assert [member.value for member in protocols.WireProtocol] == [
        "chat_completions",
        "anthropic_messages",
        "openai_responses",
    ]


@pytest.mark.parametrize("protocol", ["anthropic_messages"])
def test_live_deferred_protocols_refused_across_all_three_layers(tmp_path: Path, protocol: str):
    # Layer 1: NativeSettingsStore validate/save + DesktopService
    store, workspace = _make_store(tmp_path / "settings")
    live_intent = {
        "live_enabled": True,
        "workspace_allowlist": [str(workspace)],
        "provider": {
            "provider_id": "synthetic-g16",
            "name": "G16 Fixture",
            "model": "synthetic-v2",
            "protocol": protocol,
            "base_url": "https://example.invalid/v1",
            "credential_mode": "env",
            "credential_env": "SYNTHETIC_API_KEY",
        },
    }
    with pytest.raises(SettingsError) as exc_val:
        store.validate(live_intent)
    assert exc_val.value.code == "PROVIDER_PROTOCOL_UNSUPPORTED_IN_V01"
    with pytest.raises(SettingsError) as exc_save:
        store.save(live_intent, "missing", "0" * 64)
    assert exc_save.value.code == "PROVIDER_PROTOCOL_UNSUPPORTED_IN_V01"
    assert not store.path.exists()

    with DesktopService(state_root=tmp_path / "svc", settings_store=store) as service:
        val_reply = service.handle(
            {"requestId": f"val-{protocol}", "method": "settings.validate", "payload": {"intent": live_intent}}
        )
        assert val_reply["ok"] is False
        assert val_reply["error"]["code"] == "PROVIDER_PROTOCOL_UNSUPPORTED_IN_V01"
        save_reply = service.handle(
            {
                "requestId": f"save-{protocol}",
                "method": "settings.save",
                "payload": {
                    "intent": live_intent,
                    "expectedRevision": "missing",
                    "confirmedScopeDigest": "0" * 64,
                },
            }
        )
        assert save_reply["ok"] is False
        assert save_reply["error"]["code"] == "PROVIDER_PROTOCOL_UNSUPPORTED_IN_V01"
        assert not store.path.exists()

    # Layer 2: NativeHostConfig / parse_native_config_bytes / load_native_backend
    payload, state = _host_dict(tmp_path / "host", protocol=protocol, live_enabled=True, profile="production")
    with pytest.raises(ValidationError) as exc_model:
        NativeHostConfig.model_validate(payload)
    assert "PROVIDER_PROTOCOL_UNSUPPORTED_IN_V01" in str(exc_model.value)

    raw_bytes = json.dumps(payload).encode("utf-8")
    with pytest.raises(NativeConfigError) as exc_parse:
        parse_native_config_bytes(raw_bytes)
    assert exc_parse.value.code == "PROVIDER_PROTOCOL_UNSUPPORTED_IN_V01"

    cfg_file = tmp_path / "host" / "host-config.json"
    cfg_file.write_bytes(raw_bytes)
    with pytest.raises(NativeConfigError) as exc_load:
        load_native_backend(cfg_file, state)
    assert exc_load.value.code == "PROVIDER_PROTOCOL_UNSUPPORTED_IN_V01"

    # Also refuse live_enabled=True even if profile="test" was hand-authored
    inconsistent_payload, _ = _host_dict(tmp_path / "inconsistent", protocol=protocol, live_enabled=True, profile="test")
    with pytest.raises(NativeConfigError) as exc_inconsistent:
        parse_native_config_bytes(json.dumps(inconsistent_payload).encode("utf-8"))
    assert exc_inconsistent.value.code == "PROVIDER_PROTOCOL_UNSUPPORTED_IN_V01"

    # Layer 3: NativeProviderService.adapter(test_profile=False)
    provider_cfg = NativeProviderConfig.model_validate(payload["provider"])
    provider_svc = NativeProviderService(provider_cfg, test_profile=False, max_output_bytes=65536)
    with pytest.raises(NativeConfigError) as exc_adapter:
        provider_svc.adapter(provider_cfg.provider_id)
    assert exc_adapter.value.code == "PROVIDER_PROTOCOL_UNSUPPORTED_IN_V01"


@pytest.mark.parametrize("protocol", ["chat_completions", "openai_responses"])
def test_live_openai_protocols_accepted_across_all_three_layers(tmp_path: Path, protocol: str):
    # Layer 1: NativeSettingsStore
    store, workspace = _make_store(tmp_path / "settings")
    live_intent = {
        "live_enabled": True,
        "workspace_allowlist": [str(workspace)],
        "provider": {
            "provider_id": "synthetic-g16",
            "name": "G16 Live OpenAI",
            "model": "synthetic-v2",
            "protocol": protocol,
            "base_url": "https://example.invalid/v1",
            "credential_mode": "env",
            "credential_env": "SYNTHETIC_API_KEY",
        },
    }
    if protocol == "openai_responses":
        live_intent["provider"].update(context_window_tokens=1024, reasoning_effort="low")
        live_intent["model_request_bounds"] = {
            "requests": 1, "tool_calls": 0, "tokens": 1024,
            "output_bytes": 65536, "wall_seconds": 30,
        }
    saved = _save(store, live_intent)
    assert saved["editable"]["live_enabled"] is True
    assert saved["editable"]["provider"]["protocol"] == protocol

    # Layer 2: parse_native_config_bytes & load_native_backend
    payload, state = _host_dict(tmp_path / "host", protocol=protocol, live_enabled=True, profile="production")
    raw_bytes = json.dumps(payload).encode("utf-8")
    host = parse_native_config_bytes(raw_bytes)
    assert host.profile == "production" and host.live_enabled is True
    assert host.provider.protocol == protocol

    cfg_file = tmp_path / "host" / "host-config.json"
    cfg_file.write_bytes(raw_bytes)
    backend = load_native_backend(cfg_file, state)
    assert backend is not None
    try:
        assert backend.config.test_profile is False
    finally:
        backend.close()

    # Layer 3: NativeProviderService.adapter(test_profile=False)
    provider_svc = NativeProviderService(host.provider, test_profile=False, max_output_bytes=65536)
    adapter = provider_svc.adapter(host.provider.provider_id)
    assert adapter.protocol == protocol


@pytest.mark.parametrize("protocol", ["anthropic_messages", "openai_responses", "chat_completions"])
def test_test_profile_accepts_all_three_protocols_for_synthetic_contracts(tmp_path: Path, protocol: str):
    # Layer 1: NativeSettingsStore
    store, workspace = _make_store(tmp_path / "settings")
    test_intent = {
        "live_enabled": False,
        "workspace_allowlist": [str(workspace)],
        "provider": {
            "provider_id": "synthetic-test",
            "name": "G16 Test Fixture",
            "model": "synthetic-v2",
            "protocol": protocol,
            "base_url": "http://127.0.0.1:9/v1",
            "credential_mode": "none",
        },
    }
    saved = _save(store, test_intent)
    assert saved["editable"]["live_enabled"] is False
    assert saved["editable"]["provider"]["protocol"] == protocol

    # Layer 2: parse_native_config_bytes & load_native_backend
    payload, state = _host_dict(tmp_path / "host", protocol=protocol, live_enabled=False, profile="test")
    raw_bytes = json.dumps(payload).encode("utf-8")
    host = parse_native_config_bytes(raw_bytes)
    assert host.profile == "test" and host.live_enabled is False
    assert host.provider.protocol == protocol

    cfg_file = tmp_path / "host" / "host-config.json"
    cfg_file.write_bytes(raw_bytes)
    backend = load_native_backend(cfg_file, state)
    assert backend is not None
    try:
        assert backend.config.test_profile is True
    finally:
        backend.close()

    # Layer 3: NativeProviderService.adapter(test_profile=True)
    provider_svc = NativeProviderService(host.provider, test_profile=True, max_output_bytes=65536)
    adapter = provider_svc.adapter(host.provider.provider_id)
    assert adapter.protocol == protocol


@pytest.mark.parametrize("protocol", ["anthropic_messages"])
def test_switching_existing_test_deferred_protocol_to_live_without_protocol_change_is_refused(
    tmp_path: Path, protocol: str
):
    store, workspace = _make_store(tmp_path)
    initial = {
        "live_enabled": False,
        "workspace_allowlist": [str(workspace)],
        "provider": {
            "provider_id": "synthetic-test",
            "name": "G16 Test Fixture",
            "model": "synthetic-v2",
            "protocol": protocol,
            "base_url": "http://127.0.0.1:9/v1",
            "credential_mode": "none",
        },
    }
    saved = _save(store, initial)
    before_bytes = store.path.read_bytes()
    revision = saved["currentRevision"]

    # Switch only live_enabled=True (keeping existing deferred protocol)
    with pytest.raises(SettingsError) as exc_val:
        store.validate({"live_enabled": True})
    assert exc_val.value.code == "PROVIDER_PROTOCOL_UNSUPPORTED_IN_V01"

    # Also switch live_enabled=True with production credential/endpoint without changing protocol
    patch_with_creds = {
        "live_enabled": True,
        "provider": {
            "base_url": "https://example.invalid/v1",
            "credential_mode": "env",
            "credential_env": "SYNTHETIC_API_KEY",
        },
    }
    with pytest.raises(SettingsError) as exc_creds:
        store.validate(patch_with_creds)
    assert exc_creds.value.code == "PROVIDER_PROTOCOL_UNSUPPORTED_IN_V01"

    with pytest.raises(SettingsError) as exc_save:
        store.save({"live_enabled": True}, revision, "0" * 64)
    assert exc_save.value.code == "PROVIDER_PROTOCOL_UNSUPPORTED_IN_V01"

    assert store.path.read_bytes() == before_bytes


def test_cli_and_service_preserve_exact_protocol_unsupported_code(tmp_path: Path, monkeypatch):
    class TTY(io.StringIO):
        def isatty(self):
            return True

    store, workspace = _make_store(tmp_path / "cli")
    lines = [
        "synthetic-cli",
        "CLI Fixture",
        "synthetic-v2",
        "anthropic_messages",
        "https://example.invalid/v1",
        "env",
        "SYNTHETIC_KEY",
        str(workspace),
        "yes",
        "no",
        "production",
        "",
        "",
        "",
        "",
        "",
        "",
        "",
        "保存",
    ]
    with DesktopService(state_root=store.state_root, settings_store=store) as service:
        class Bound:
            def request(self, request, **_kwargs):
                return service.handle(request)

        monkeypatch.setattr(native_settings_cli, "bind_local_channel", lambda _root: Bound())
        stdout, stderr = io.StringIO(), io.StringIO()
        args = types.SimpleNamespace(
            state_root=store.state_root,
            settings_action="configure",
            preview=False,
            repair_invalid=False,
            json=False,
            request_id=None,
        )
        exit_code = native_settings_cli.run_settings(
            args,
            stdin=TTY("\n".join(lines) + "\n"),
            stdout=stdout,
            stderr=stderr,
        )
        assert exit_code == 2
        assert "PROVIDER_PROTOCOL_UNSUPPORTED_IN_V01" in stderr.getvalue()
        assert "SETTINGS_HOST_ERROR" not in stderr.getvalue()
        assert "SETTINGS_OUTCOME_UNKNOWN" not in stderr.getvalue()
        assert not store.path.exists()

    # Also verify CLI preserves PROVIDER_PROTOCOL_UNSUPPORTED_IN_V01 when a refusal happens on settings.save
    store2, workspace2 = _make_store(tmp_path / "cli-save-race")
    valid_lines = [
        "synthetic-cli",
        "CLI Fixture",
        "synthetic-v2",
        "chat_completions",
        "http://127.0.0.1:9/v1",
        "none",
        str(workspace2),
        "yes",
        "no",
        "test",
        "",
        "",
        "",
        "",
        "",
        "",
        "",
        "保存",
    ]
    with DesktopService(state_root=store2.state_root, settings_store=store2) as service2:
        class SaveRefusalBound:
            def request(self, request, **_kwargs):
                if request["method"] == "settings.save":
                    return {
                        "requestId": request["requestId"],
                        "ok": False,
                        "error": {"code": "PROVIDER_PROTOCOL_UNSUPPORTED_IN_V01", "message": "refused"},
                    }
                return service2.handle(request)

        monkeypatch.setattr(native_settings_cli, "bind_local_channel", lambda _root: SaveRefusalBound())
        stdout2, stderr2 = io.StringIO(), io.StringIO()
        args2 = types.SimpleNamespace(
            state_root=store2.state_root,
            settings_action="configure",
            preview=False,
            repair_invalid=False,
            json=False,
            request_id="g16-cli-save-refusal",
        )
        exit_code2 = native_settings_cli.run_settings(
            args2,
            stdin=TTY("\n".join(valid_lines) + "\n"),
            stdout=stdout2,
            stderr=stderr2,
        )
        assert exit_code2 == 2
        assert "PROVIDER_PROTOCOL_UNSUPPORTED_IN_V01" in stderr2.getvalue()
        assert "SETTINGS_OUTCOME_UNKNOWN" not in stderr2.getvalue()


def test_b6_settings_projection_and_provider_schema_keys_unchanged(tmp_path: Path):
    store, workspace = _make_store(tmp_path)
    read_keys = {
        "schemaVersion",
        "status",
        "errorCode",
        "editable",
        "currentRevision",
        "desiredRevision",
        "effectiveRevision",
        "scopeDigest",
        "scopePreview",
        "restartRequired",
    }
    initial = store.read()
    assert set(initial.keys()) == read_keys

    intent = {
        "live_enabled": False,
        "workspace_allowlist": [str(workspace)],
        "provider": {
            "provider_id": "synthetic-b6",
            "name": "B6 Fixture",
            "model": "synthetic-v2",
            "protocol": "chat_completions",
            "base_url": "http://127.0.0.1:9/v1",
            "credential_mode": "none",
        },
    }
    preview = store.validate(intent)
    assert set(preview.keys()) == read_keys - {"editable"}
    saved = store.save(intent, preview["currentRevision"], preview["scopeDigest"])
    assert set(saved.keys()) == read_keys
    assert set(saved["editable"].keys()) == {
        "provider",
        "workspace_allowlist",
        "task_budget",
        "model_request_bounds",
        "tool_call_bounds",
        "task_max_turns",
        "capabilities",
        "commands_enabled",
        "commands_executables",
        "live_enabled",
    }
    # G17 vision and G20 prompt cache extended the archived Host configuration.
    # Disabled or unspecified option fields are omitted from this fixture's projection.
    projected_provider_keys = {
        "provider_id",
        "name",
        "model",
        "protocol",
        "base_url",
        "credential_mode",
        "credential_env",
        "request_timeout_seconds",
        "max_output_tokens",
        "context_window_tokens",
        "max_actions",
        "streaming",
        "reasoning_capability",
        "continuation_contract",
    }
    optional_host_keys = {
        "reasoning_effort", "vision", "vision_image_tokens",
        "openai_prompt_cache", "prompt_cache_capability",
    }
    assert set(NativeProviderConfig.model_fields) == projected_provider_keys | optional_host_keys
    assert set(saved["editable"]["provider"]) == projected_provider_keys
    editable_provider_keys = projected_provider_keys - {"continuation_contract"}
    assert set(ProviderIntent.model_fields) == editable_provider_keys | {
        "reasoning_effort", "openai_prompt_cache",
    }
    assert set(SettingsIntent.model_fields.keys()) == {
        "advisory_controls",
        "extension_controls",
        "provider",
        "workspace_allowlist",
        "task_budget",
        "model_request_bounds",
        "tool_call_bounds",
        "task_max_turns",
        "autonomy_mode",
        "capabilities",
        "commands_enabled",
        "commands_executables",
        "live_enabled",
        "recover_invalid",
    }


@pytest.mark.parametrize(("window", "reserved", "output"), [
    (None, 4096, 512), (4096, 4095, 512), (4096, 4096, 4096), (16385, 4096, 512),
])
def test_live_responses_requires_declared_total_token_envelope(tmp_path, window, reserved, output):
    payload, _ = _host_dict(tmp_path, protocol="openai_responses", live_enabled=True)
    payload["provider"].update(context_window_tokens=window, max_output_tokens=output)
    payload["model_request_bounds"]["tokens"] = reserved
    with pytest.raises(ValidationError, match="total context capacity"):
        NativeHostConfig.model_validate(payload)


def test_live_responses_accepts_bounded_long_timeout(tmp_path):
    payload, _ = _host_dict(tmp_path, protocol="openai_responses", live_enabled=True)
    payload["task_budget"]["wall_seconds"] = 1000
    payload["model_request_bounds"]["wall_seconds"] = 605
    payload["provider"].update(request_timeout_seconds=600, reasoning_effort="high")
    cfg = NativeHostConfig.model_validate(payload)
    native = NativeProviderService(cfg.provider, test_profile=False, max_output_bytes=65536)
    model = native.adapter(cfg.provider.provider_id)
    assert model.spec.request_timeout_s == 600
    assert model.reasoning_capability["reasoning_effort"] == "high"
    payload["provider"]["request_timeout_seconds"] = 601
    with pytest.raises(ValidationError):
        NativeHostConfig.model_validate(payload)


def test_credential_origin_requires_explicit_distinct_handle(tmp_path):
    config_path, state, core, runtime, _ = _setup_roots(tmp_path)
    payload, _ = _host_dict(tmp_path, protocol="openai_responses", live_enabled=True)
    payload["provider"].update(base_url="https://api.openai.com/v1", credential_env="OPENAI_API_KEY",
                               reasoning_effort="low")
    config_path.write_text(json.dumps(payload), encoding="utf-8")
    store = NativeSettingsStore(config_path, state, core, runtime)
    before = config_path.read_bytes()
    new_endpoint = {"base_url": "https://relay.invalid/v1", "context_window_tokens": 4096}
    with pytest.raises(SettingsError):
        store.validate({"provider": new_endpoint})
    with pytest.raises(SettingsError):
        store.validate({"provider": dict(new_endpoint, credential_env="OPENAI_API_KEY")})
    assert config_path.read_bytes() == before
    preview = store.validate({"provider": dict(new_endpoint, credential_env="RELAY_FIXTURE_KEY")})
    assert {"provider.credential_env", "provider.reasoning_effort"} <= set(preview["scopePreview"]["resetFields"])
    provider = preview["scopePreview"]["provider"]
    assert provider["credential_env"] == "RELAY_FIXTURE_KEY" and "reasoning_effort" not in provider
    with pytest.raises(SettingsError):
        store.validate({"provider": dict(new_endpoint, base_url="http://relay.invalid/v1",
                                        credential_env="RELAY_FIXTURE_KEY")})
