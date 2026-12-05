"""RA07-A: legal production admission of a credential-free numeric-loopback model service.

A local Ollama answers on 127.0.0.1 with no authentication at all. Until now the
trusted host document could express that endpoint only as the ``test`` profile
(synthetic, never-live semantics) or as ``production`` with a credential handle
that would have to be faked. These controls pin the third, legal shape:
``production`` + ``live_enabled`` + ``credential_mode: none`` is admissible
exactly when the endpoint is a numeric loopback address, and nothing about the
test profile or remote-production contracts changes.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sqlite3
import threading
from unittest.mock import patch

import pytest

from zonghe_runtime.desktop.native_config import (
    NativeConfigError,
    NativeProviderService,
    load_native_backend,
)
from zonghe_runtime.desktop.service import DesktopService
from test_upg6_native_backend import wait_snapshot

RUNTIME = Path(__file__).resolve().parents[2]
CORE = RUNTIME.parent / "core"


def production_config(workspace, endpoint, *, live=True, loopback=True):
    if loopback:
        url = endpoint if endpoint.startswith("http://127.0.0.1:") else "http://127.0.0.1:9000/v1"
    else:
        url = endpoint
    return dict(schema="zonghe-native-desktop", version=1, model_contract_version=2,
        profile="production", live_enabled=live,
        core_root=str(CORE), runtime_root=str(RUNTIME), workspace_allowlist=[str(workspace)], task_max_turns=3,
        task_budget=dict(requests=10, tool_calls=10, tokens=8192, output_bytes=1000000, wall_seconds=300),
        model_request_bounds=dict(requests=1, tool_calls=0, tokens=2048, output_bytes=65536, wall_seconds=30),
        tool_call_bounds=dict(requests=0, tool_calls=1, tokens=0, output_bytes=65536, wall_seconds=30),
        capabilities=["read"],
        tool_effects={"read_file": "PURE_READ"},
        provider=dict(provider_id="local-ollama", name="Local Ollama (no auth)",
        model="real-local-model", protocol="chat_completions", base_url=url, credential_mode="none",
        request_timeout_seconds=5, max_output_tokens=128, streaming=False))


def save_config(tmp_path, value):
    path = tmp_path / "runtime-config.json"
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def test_production_credential_free_loopback_is_admissible_without_credential_probes(tmp_path):
    """GREEN target: explicit live + no credential handle + numeric loopback loads."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    value = production_config(workspace, "http://127.0.0.1:9000/v1")
    with patch("zonghe_runtime.desktop.native_config.WindowsCredentialStore",
               side_effect=AssertionError("credential-free admission must not probe credentials")):
        backend = load_native_backend(save_config(tmp_path, value), tmp_path / "state")
    try:
        service = backend.config.provider_service
        option = service.catalogue()[0]
        assert option.configured is True and option.execution_ready
        spec = type("Spec", (), {"provider_id": "local-ollama"})()
        assert service._credential(spec) == ""
        adapter = service.adapter("local-ollama")
        assert adapter._transport.use_proxy is False
    finally:
        backend.close()


def test_production_credential_free_remote_endpoint_refused(tmp_path):
    """A remote host keeps the original obligation: bring a real credential handle."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    value = production_config(workspace, "https://example.invalid/v1", loopback=False)
    with pytest.raises(NativeConfigError):
        load_native_backend(save_config(tmp_path, value), tmp_path / "state")
    assert not (tmp_path / "state").exists()


def test_production_credential_free_hostname_loopback_refused(tmp_path):
    """`localhost` is not numeric loopback: the admitted shape stays exact."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    value = production_config(workspace, "http://localhost:9000/v1", loopback=False)
    with pytest.raises(NativeConfigError):
        load_native_backend(save_config(tmp_path, value), tmp_path / "state")


def test_production_credential_free_still_requires_explicit_live(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    value = production_config(workspace, "http://127.0.0.1:9000/v1", live=False)
    with pytest.raises(NativeConfigError):
        load_native_backend(save_config(tmp_path, value), tmp_path / "state")


def test_test_profile_contract_unchanged(tmp_path):
    """The synthetic test profile still refuses live/credentials/hostname endpoints."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    base = production_config(workspace, "http://127.0.0.1:9000/v1")
    base.update(profile="test")
    for mutation in (
        lambda c: c.update(live_enabled=True),
        lambda c: c["provider"].update(credential_mode="env", credential_env="SYNTHETIC_KEY"),
        lambda c: c["provider"].update(base_url="http://localhost:9000/v1"),
    ):
        value = production_config(workspace, "http://127.0.0.1:9000/v1")
        value.update(profile="test")
        mutation(value)
        with pytest.raises(NativeConfigError):
            load_native_backend(save_config(tmp_path, value), tmp_path / f"state-{id(mutation)}")


def test_credential_free_service_reports_configured_without_environment(tmp_path, monkeypatch):
    service = NativeProviderService.__new__(NativeProviderService)
    config = type("Config", (), {"provider_id": "local-ollama", "name": "n", "model": "m",
        "protocol": "chat_completions", "base_url": "http://127.0.0.1:9000/v1",
        "credential_mode": "none", "credential_env": None, "request_timeout_seconds": 5,
        "max_output_tokens": 128, "max_actions": 4, "streaming": False})()
    NativeProviderService.__init__(service, config, test_profile=False, max_output_bytes=65536)
    assert service.catalogue()[0].configured is True
    monkeypatch.delenv("ZONGHE_HOST_CREDENTIAL_HANDLE", raising=False)
    import os
    saved = dict(os.environ)
    try:
        os.environ.clear()
        assert service._credential(type("Spec", (), {"provider_id": "local-ollama"})()) == ""
    finally:
        os.environ.clear()
        os.environ.update(saved)


def test_production_credential_free_e2e_real_core_no_auth_header_no_proxy(tmp_path, monkeypatch):
    """One full production task through DesktopService and the real Core admission,
    against a numeric-loopback fixture, with a poisoned proxy environment."""
    requests = []

    class FixtureHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            requests.append((self.path, dict(self.headers), json.loads(body)))
            response = json.dumps(dict(choices=[dict(message=dict(
                content="Local production answer, awaiting human review."), finish_reason="stop")],
                usage=dict(prompt_tokens=10, completion_tokens=8, total_tokens=18))).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            self.wfile.write(response)

        def log_message(self, *_):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:1")
    monkeypatch.setenv("NO_PROXY", "")
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    value = production_config(workspace, f"http://127.0.0.1:{server.server_port}/v1")
    try:
        with patch("zonghe_runtime.desktop.native_config.WindowsCredentialStore",
                   side_effect=AssertionError("no real credentials")):
            backend = load_native_backend(save_config(tmp_path, value), tmp_path / "state")
            with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
                metadata = service.handle(dict(requestId="metadata", method="settings.providers", payload={}))
                assert metadata["result"]["items"][0]["configured"] is True
                ack = service.handle(dict(requestId="prod-start", method="workbench.start",
                    payload=dict(workspacePath=str(workspace), prompt="Give a brief explanation")))
                assert ack["ok"] and ack["result"]["state"] == "QUEUED"
                snapshot = wait_snapshot(service, lambda s: s["header"]["responseEnded"]
                    or s["availability"]["reason"] not in {None, "CORE_ADMISSION_PENDING"})
                assert snapshot["availability"]["state"] == "available", snapshot["availability"]
                assert snapshot["header"]["execution"] == "FINISHED" and snapshot["header"]["verdict"] == "UNKNOWN"
                assert len(requests) == 1 and requests[0][0] == "/v1/chat/completions"
                assert not any(k.lower() in {"authorization", "x-api-key"} for k in requests[0][1])
                assert list((tmp_path / "state" / "tasks").glob("*/authority-v05.sqlite3"))
                with sqlite3.connect(next((tmp_path / "state" / "tasks").glob("*/authority-v05.sqlite3"))) as database:
                    rows = list(database.execute("SELECT payload FROM native_artifacts"))
                assert rows and json.loads(rows[0][0])["source_kind"] == "model"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(3)
