"""Shared settings RPC controls using an in-process Host and numeric loopback."""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

import pytest

from test_gap_g16_protocol_matrix import _host_dict
from zonghe_runtime.desktop.native_settings import NativeSettingsStore
from zonghe_runtime.desktop.service import DesktopService

SENTINEL = "synthetic-phase12-preflight-value"


def rpc(service, method, payload, request_id):
    return service.handle(dict(method=method, payload=payload, requestId=request_id))


def test_preset_and_unconfigured_offline_without_receipts(tmp_path):
    config = tmp_path / "unsaved" / "native-config.json"
    store = NativeSettingsStore(config, tmp_path / "state", tmp_path, tmp_path)
    with DesktopService(state_root=store.state_root, settings_store=store) as service:
        options = rpc(service, "settings.providerOptions", {}, "options")["result"]
        assert {row["id"] for row in options["protocols"] if row["production"]} == {
            "openai_responses", "chat_completions",
        }
        preset = options["presets"]["openai"]
        assert preset["provider"]["credential_env"] == "OPENAI_API_KEY"
        assert preset["task_budget"]["tokens"] == 1048576
        assert not ({"capabilities", "workspace_allowlist", "live_enabled"} & preset.keys())
        result = rpc(service, "settings.preflight", {"live": False}, "offline")["result"]
        assert result["code"] == "SETTINGS_UNCONFIGURED" and result["attemptCount"] == 0
        assert service.db.execute("SELECT count(*) FROM requests").fetchone() == (0,)
        assert not config.parent.exists()


@pytest.fixture
def loopback(monkeypatch):
    calls = []
    monkeypatch.setenv("PHASE12_CUSTOM_PROBE", SENTINEL)

    class Fixture(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            calls.append((self.path, self.headers.get("Authorization"), body))
            if self.path.endswith("/responses"):
                document = dict(status="completed", output=[dict(type="message", content=[
                    dict(type="output_text", text="OK"), dict(type="ignored", private=SENTINEL)])])
            else:
                document = {"choices": [{"finish_reason": "stop", "message": {"content": "OK"}}]}
            document["provider_debug"] = SENTINEL
            content = json.dumps(document).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(content)))
            self.send_header("X-Fixture-Private", SENTINEL)
            self.end_headers()
            self.wfile.write(content)

        def log_message(self, *_):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Fixture) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}", calls
        finally:
            server.shutdown()
            thread.join()


def saved_store(tmp_path, url, protocol="openai_responses"):
    payload, state = _host_dict(tmp_path, protocol=protocol, live_enabled=True)
    payload["provider"].update(base_url=url, credential_env="PHASE12_CUSTOM_PROBE")
    path = tmp_path / "native-config.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    store = NativeSettingsStore(path, state, Path(payload["core_root"]), Path(payload["runtime_root"]))
    return store, store.read()["currentRevision"]


@pytest.mark.parametrize("protocol", ["openai_responses", "chat_completions"])
def test_saved_probe_is_single_fenced_and_never_projects_private_data(tmp_path, loopback, protocol):
    url, calls = loopback
    store, revision = saved_store(tmp_path, url, protocol)
    with DesktopService(state_root=store.state_root, settings_store=store) as service:
        offline = rpc(service, "settings.preflight", {"live": False}, "offline")
        assert offline["result"]["status"] == "PASS" and not calls
        for payload in ({"live": True}, {"live": 1}, {"live": False, "expectedRevision": revision},
                        {"live": True, "expectedRevision": revision, "url": url}):
            assert rpc(service, "settings.preflight", payload, "malformed")["error"]["code"] == "SCHEMA_INVALID"
        wrong = rpc(service, "settings.preflight", {"live": True, "expectedRevision": "f" * 64}, "stale")
        assert wrong["error"]["code"] == "SETTINGS_REVISION_CONFLICT" and not calls
        payload = {"live": True, "expectedRevision": revision}
        reply = rpc(service, "settings.preflight", payload, "explicit")
        assert reply["result"]["status"] == "PASS"
        assert rpc(service, "settings.preflight", payload, "explicit") == reply
        assert SENTINEL not in json.dumps(reply)
        assert SENTINEL not in str(service.db.execute("SELECT response,request_json FROM requests").fetchall())
        assert len(calls) == 1
    with DesktopService(state_root=store.state_root, settings_store=store) as reopened:
        assert rpc(reopened, "settings.preflight", payload, "explicit") == reply
    assert len(calls) == 1
    path, authorization, wire = calls[0]
    assert authorization == "Bearer " + SENTINEL and wire["stream"] is False
    assert SENTINEL not in json.dumps(wire)
    assert "tools" not in wire
    if protocol == "openai_responses":
        assert path == "/v1/responses"
        assert wire["input"] == "Reply OK." and wire["store"] is False and wire["max_output_tokens"] == 64
    else:
        assert path == "/v1/chat/completions"
        assert wire["messages"] == [dict(role="user", content="Reply OK.")]
        assert wire["max_completion_tokens"] == 64


def test_busy_host_and_pending_receipt_never_dispatch(tmp_path, loopback, monkeypatch):
    from types import SimpleNamespace

    url, calls = loopback
    store, revision = saved_store(tmp_path, url)
    payload = {"live": True, "expectedRevision": revision}
    backend = SimpleNamespace(ensure_preflight_idle=lambda: False, close=lambda: None)
    with DesktopService(state_root=store.state_root, settings_store=store, backend=backend) as service:
        denied = rpc(service, "settings.preflight", payload, "busy")
        assert denied["error"]["code"] == "SETTINGS_PREFLIGHT_TASK_ACTIVE" and not calls
        backend.ensure_preflight_idle = lambda: True
        actual = store.preflight

        def disconnected(**kwargs):
            actual(**kwargs)
            raise RuntimeError("simulate interruption before receipt")

        with monkeypatch.context() as local:
            local.setattr(store, "preflight", disconnected)
            assert rpc(service, "settings.preflight", payload, "pending")["error"]["code"] == "OUTCOME_UNKNOWN"
        assert rpc(service, "settings.preflight", payload, "pending")["error"]["code"] == "OUTCOME_UNKNOWN"
        assert len(calls) == 1


def test_window_gate_and_missing_handle_do_not_dispatch(tmp_path, loopback, monkeypatch):
    url, calls = loopback
    store, revision = saved_store(tmp_path, url)
    payload = {"live": True, "expectedRevision": revision}
    with DesktopService(state_root=store.state_root, settings_store=store) as service:
        monkeypatch.delenv("PHASE12_CUSTOM_PROBE")
        offline = rpc(service, "settings.preflight", {"live": False}, "offline")["result"]
        assert (offline["credentialState"], offline["code"]) == ("MISSING", "MISSING_CREDENTIAL")
        missing = rpc(service, "settings.preflight", payload, "missing")["result"]
        assert missing["attemptCount"] == 0 and not calls
        monkeypatch.setenv("PHASE12_CUSTOM_PROBE", SENTINEL)
        monkeypatch.setenv("ZONGHE_WINDOW_GATE_LEDGER", str(tmp_path / "window.json"))
        monkeypatch.setenv("ZONGHE_WINDOW_GATE_ID", "probe-fixture")
        monkeypatch.setenv("ZONGHE_WINDOW_GATE_CAP", "1")
        first = rpc(service, "settings.preflight", payload, "first")
        assert first["result"]["status"] == "PASS"
        assert rpc(service, "settings.preflight", payload, "first") == first
        refused = rpc(service, "settings.preflight", payload, "second")["result"]
        assert (refused["code"], refused["attemptCount"], len(calls)) == ("WINDOW_REQUEST_CAP_EXCEEDED", 0, 1)


def test_cli_offline_and_live_use_the_same_authenticated_local_host_receipt(tmp_path, loopback, capsys):
    from zonghe_runtime.desktop.local_channel import LocalChannelServer
    from zonghe_runtime.runtime.native_cli import main

    url, calls = loopback
    store, revision = saved_store(tmp_path, url)
    with DesktopService(state_root=store.state_root, settings_store=store) as service, LocalChannelServer(service):
        args = ["--state-root", str(store.state_root), "--request-id", "one-cli-probe", "settings", "preflight"]
        assert main(args) == 0
        offline = json.loads(capsys.readouterr().out)
        assert offline["mode"] == "offline" and offline["testedRevision"] == revision
        assert not calls
        for _ in range(2):
            assert main([*args, "--live"]) == 0
            printed = capsys.readouterr()
            assert SENTINEL not in printed.out and printed.err == ""
            assert json.loads(printed.out)["attemptCount"] == 1
        assert len(calls) == 1


def test_probe_budget_and_timeout_are_fixed_even_if_task_limits_are_higher(tmp_path, loopback, monkeypatch):
    from zonghe_runtime.runtime.provider_transport import CancellableTransport

    url, calls = loopback
    store, revision = saved_store(tmp_path, url)
    seen = []
    send = CancellableTransport.send

    def measured(self, request, *, timeout_s):
        seen.append((timeout_s, self.max_response_bytes))
        return send(self, request, timeout_s=timeout_s)

    monkeypatch.setattr(CancellableTransport, "send", measured)
    with DesktopService(state_root=store.state_root, settings_store=store) as service:
        assert rpc(service, "settings.preflight", {"live": True, "expectedRevision": revision}, "one")["result"]["status"] == "PASS"
    assert seen == [(8, 65536)]
    assert len(calls) == 1
