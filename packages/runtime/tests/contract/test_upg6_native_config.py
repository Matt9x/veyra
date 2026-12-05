"""Trusted temporary config → actual Core and a local synthetic HTTP server."""
import copy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import threading
import sys
import sqlite3
from unittest.mock import patch

import pytest

from zonghe_runtime.desktop.native_config import load_native_backend, NativeConfigError, _LocalTestTransport
from zonghe_runtime.runtime.provider_transport import HttpRequest
from zonghe_runtime.desktop.service import DesktopService
from test_upg6_native_backend import wait_snapshot

RUNTIME = Path(__file__).resolve().parents[2]
CORE = RUNTIME.parent/"core"


def config_value(workspace, endpoint):
    return dict(schema="zonghe-native-desktop", version=1, model_contract_version=2, profile="test", live_enabled=False,
        core_root=str(CORE), runtime_root=str(RUNTIME), workspace_allowlist=[str(workspace)], task_max_turns=3,
        task_budget=dict(requests=10, tool_calls=10, tokens=4096, output_bytes=1000000, wall_seconds=300),
        model_request_bounds=dict(requests=1, tool_calls=0, tokens=512, output_bytes=65536, wall_seconds=30),
        tool_call_bounds=dict(requests=0, tool_calls=1, tokens=0, output_bytes=65536, wall_seconds=30), capabilities=["read"],
        tool_effects={"read_file":"PURE_READ"}, provider=dict(provider_id="synthetic-local", name="Temporary local fixture",
        model="synthetic-v2", protocol="chat_completions", base_url=endpoint, credential_mode="none", request_timeout_seconds=5, max_output_tokens=128))


def save_config(tmp_path, value):
    path = tmp_path/"runtime-config.json"
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


@pytest.mark.parametrize("mutation", [
    lambda c:c["provider"].update(api_key="synthetic-forbidden-value"),
    lambda c:c["provider"].update(credential_mode="env", credential_env="SYNTHETIC_KEY"),
    lambda c:c["provider"].update(base_url="http://localhost:9000/v1"),
    lambda c:c["provider"].update(base_url="http://example.invalid/v1"),
    lambda c:c["provider"].update(base_url="http://fixture@127.0.0.1:9000/v1"),
    lambda c:c["provider"].update(base_url="http://127.0.0.1:9000/v1?key=synthetic"),
    lambda c:c.update(profile="production"),
    lambda c:c["model_request_bounds"].update(requests=0),
    lambda c:c["tool_call_bounds"].update(tool_calls=2),
    lambda c:c.update(model_contract_version=1),
    lambda c:c.update(version=True),
    lambda c:c["task_budget"].update(tokens=float("inf")),
])
def test_invalid_config_fails_closed_without_echo_or_credentials(tmp_path, mutation):
    workspace = tmp_path/"workspace"
    workspace.mkdir()
    value = config_value(workspace, "http://127.0.0.1:9000/v1")
    mutation(value)
    path = save_config(tmp_path, value)
    with patch("zonghe_runtime.desktop.native_config.WindowsCredentialStore", side_effect=AssertionError("credential lookup forbidden")):
        with pytest.raises(NativeConfigError) as error:
            load_native_backend(path, tmp_path/"state")
    assert str(error.value) == "NATIVE_CONFIG_INVALID"
    assert not (tmp_path/"state").exists()


def test_unconfigured_and_production_metadata_never_probe_credential(tmp_path):
    assert load_native_backend(None, tmp_path/"absent") is None
    workspace = tmp_path/"workspace"
    workspace.mkdir()
    value = config_value(workspace, "https://example.invalid/v1")
    value.update(profile="production", live_enabled=True)
    value["provider"].update(credential_mode="windows")
    with patch("zonghe_runtime.desktop.native_config.WindowsCredentialStore", side_effect=AssertionError("no credential read before egress")):
        backend = load_native_backend(save_config(tmp_path, value), tmp_path/"state")
        try:
            option = backend.config.provider_service.catalogue()[0]
            assert option.configured is None and option.execution_ready
        finally:
            backend.close()


def test_duplicate_config_key_and_workspace_state_root_are_rejected(tmp_path):
    workspace = tmp_path/"workspace"
    workspace.mkdir()
    value = config_value(workspace, "http://127.0.0.1:9000/v1")
    path = save_config(tmp_path, value)
    with pytest.raises(NativeConfigError, match="NATIVE_CONFIG_INVALID"):
        load_native_backend(path, workspace/"hidden-state")
    path.write_text(json.dumps(value)[:-1] + ', "version": 1}', encoding="utf-8")
    with pytest.raises(NativeConfigError, match="NATIVE_CONFIG_INVALID"):
        load_native_backend(path, tmp_path/"native")
    assert not (workspace/"hidden-state").exists() and not (tmp_path/"native").exists()


def test_missing_v2_factory_start_is_explicit_unavailable_without_core_or_v1_fallback(tmp_path, monkeypatch):
    workspace = tmp_path/"workspace"
    workspace.mkdir()
    value = config_value(workspace, "http://127.0.0.1:9000/v1")
    monkeypatch.setitem(sys.modules, "zonghe_runtime.runtime.native_model", None)
    backend = load_native_backend(save_config(tmp_path, value), tmp_path/"native")
    with DesktopService(state_root=tmp_path/"service", backend=backend) as service:
        ack = service.handle(dict(requestId="missing-v2", method="workbench.start", payload=dict(workspacePath=str(workspace), prompt="read")))
        assert ack["ok"]
        snapshot = wait_snapshot(service, lambda s:s["availability"]["reason"] == "MODEL_CONTRACT_V2_UNAVAILABLE")
        assert snapshot["availability"]["state"] == "unavailable"
        assert not list((tmp_path/"native").glob("tasks/*/authority-v05.sqlite3"))


def test_local_test_transport_real_stream_signature_proxy_and_no_auth(monkeypatch):
    observed = []
    class StreamFixture(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            observed.append(dict(self.headers))
            body = b"data: [DONE]\n\n"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *_):
            pass
    server = ThreadingHTTPServer(("127.0.0.1", 0), StreamFixture)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
    monkeypatch.setenv("NO_PROXY", "")
    transport = _LocalTestTransport(provider_id="synthetic-local", max_response_bytes=4096, use_proxy=False)
    try:
        request = HttpRequest(f"http://127.0.0.1:{server.server_port}/fixture", headers={"Authorization":"synthetic-fake-test-only", "x-api-key":"synthetic"}, body=b"{}")
        stream = transport.stream(request, timeout_s=5)
        assert stream.status == 200 and b"[DONE]" in b"".join(stream.lines)
        response = transport.send_split(request, connect_timeout_s=3, request_timeout_s=5)
        assert response.status == 200
        assert len(observed) == 2
        assert all(not any(k.lower() in {"authorization","x-api-key"} for k in headers) for headers in observed)
    finally:
        transport.cancel()
        server.shutdown()
        server.server_close()
        thread.join(3)


@pytest.mark.parametrize("streaming", [False, True])
def test_temporary_json_to_actual_core_and_numeric_loopback_http(tmp_path, monkeypatch, streaming):
    requests = []
    class FixtureHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            requests.append((self.path, dict(self.headers), json.loads(body)))
            if streaming:
                first = dict(choices=[dict(index=0, delta=dict(content="Synthetic local answer, awaiting human review."), finish_reason=None)])
                terminal = dict(choices=[dict(index=0, delta={}, finish_reason="stop")], usage=dict(prompt_tokens=10, completion_tokens=8, total_tokens=18))
                response = ("data: " + json.dumps(first) + "\n\ndata: " + json.dumps(terminal) + "\n\ndata: [DONE]\n\n").encode()
            else:
                response = json.dumps(dict(choices=[dict(message=dict(content="Synthetic local answer, awaiting human review."), finish_reason="stop")],
                    usage=dict(prompt_tokens=10, completion_tokens=8, total_tokens=18))).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream" if streaming else "application/json")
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
    workspace = tmp_path/"workspace"
    workspace.mkdir()
    value = config_value(workspace, f"http://127.0.0.1:{server.server_port}/v1")
    value["provider"]["streaming"] = streaming
    try:
        with patch("zonghe_runtime.desktop.native_config.WindowsCredentialStore", side_effect=AssertionError("no real credentials")):
            backend = load_native_backend(save_config(tmp_path, value), tmp_path/"native")
            with DesktopService(state_root=tmp_path/"service", backend=backend) as service:
                metadata = service.handle(dict(requestId="metadata", method="settings.providers", payload={}))
                assert metadata["result"]["items"][0]["protocol"] == "chat_completions"
                ack = service.handle(dict(requestId="config-start", method="workbench.start", payload=dict(workspacePath=str(workspace), prompt="Give a brief explanation")))
                assert ack["ok"] and ack["result"]["state"] == "QUEUED"
                snapshot = wait_snapshot(service, lambda s:s["header"]["responseEnded"] or s["availability"]["reason"] not in {None,"CORE_ADMISSION_PENDING"})
                assert snapshot["availability"]["state"] == "available", snapshot["availability"]
                assert snapshot["header"]["responseEnded"] and snapshot["header"]["verdict"] == "UNKNOWN"
                assert snapshot["header"]["execution"] == "FINISHED"
                assert any(row["kind"] == "assistant_response" and "Synthetic local answer" in row["summary"] for row in snapshot["timeline"]["rows"])
                public_row = next(row for row in snapshot["timeline"]["rows"] if row["kind"] == "assistant_response")
                assert public_row["artifactId"] and any(a["artifactId"] == public_row["artifactId"] for a in snapshot["artifacts"])
                readback = service.handle(dict(requestId="public-text", method="workbench.readArtifact", payload=dict(artifactId=public_row["artifactId"], limit=65536)))
                assert readback["ok"] and "Synthetic local answer" in readback["result"]["content"]
                assert len(requests) == 1 and requests[0][0] == "/v1/chat/completions"
                assert not any(k.lower() in {"authorization", "x-api-key"} for k in requests[0][1])
                assert list((tmp_path/"native"/"tasks").glob("*/authority-v05.sqlite3"))
                with sqlite3.connect(next((tmp_path/"native"/"tasks").glob("*/authority-v05.sqlite3"))) as database:
                    sources = [json.loads(row[0]) for row in database.execute("SELECT payload FROM native_artifacts")]
                assert len(sources) == 1
                assert sources[0]["source_kind"] == "model" and sources[0]["producer_kind"] == "model_decoder"
                assert sources[0]["artifact_id"] == public_row["artifactId"]
                assert sources[0]["verification_source"] == "HOST_ATTESTED"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(3)
