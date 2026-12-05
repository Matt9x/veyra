"""Actual DesktopService/Core fixtures; never open the original USER-UAT state."""
import json
import os
import time
from pathlib import Path
from types import SimpleNamespace

from zonghe_runtime.desktop.backend import NativeBackendConfig, NativeDesktopBackend
from zonghe_runtime.desktop.service import DesktopService
from zonghe_runtime.runtime.native_model import NativeModelAdapter
from zonghe_runtime.runtime.providers import ProviderSpec, ProviderFailure, ProviderFailureKind, RateLimitProfile
from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
from zonghe_runtime.runtime.provider_transport import HttpResponse

RUNTIME = Path(__file__).resolve().parents[2]
CORE = RUNTIME.parent / "core"


def capture_snapshot(name, snapshot):
    destination = os.environ.get("OV02_CAPTURE_DIR")
    if destination:
        from uuid import uuid4
        root = Path(destination)
        root.mkdir(parents=True, exist_ok=True)
        with (root/(name+"-"+uuid4().hex[:12]+".json")).open("x", encoding="utf-8") as output:
            json.dump(dict(evidenceKind="REAL_DESKTOP_SERVICE_SYNTHETIC_PROVIDER_NO_NETWORK", snapshot=snapshot),
                      output, ensure_ascii=False, indent=2)


class UnknownTransport:
    calls = 0

    def send(self, request, *, timeout_s):
        self.calls += 1
        raise ProviderFailure("fixture private body must not persist", kind=ProviderFailureKind.CONNECTION_FAILED,
                              provider_id="offline")


def configuration(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir(exist_ok=True)
    transport = UnknownTransport()
    class Provider:
        selected_provider_id = "offline"
        presentation = None
        def set_presentation(self, callback): self.presentation = callback
        def catalogue(self):
            return [SimpleNamespace(provider_id="offline", name="Offline", model="offline", configured=True, selected=True)]
        def adapter(self, *args, **kwargs):
            return NativeModelAdapter(ProviderSpec(provider_id="offline", model="offline", base_url="https://example.invalid",
                api_key_env="UNUSED_OV02_KEY", rate_limit=RateLimitProfile(max_retries=0)), transport=transport,
                credential_resolver=lambda _: "synthetic-fixture", on_presentation=self.presentation)
    config = NativeBackendConfig(core_root=CORE, runtime_root=RUNTIME, state_root=tmp_path/"native",
        workspace_allowlist=(workspace,), provider_service=Provider(), capabilities=("read",),
        task_budget=ResourceBounds(requests=10, tool_calls=10, tokens=10000, output_bytes=1000000, wall_seconds=1000),
        model_request_bounds=ResourceBounds(requests=1, tool_calls=0, tokens=50, output_bytes=4096, wall_seconds=30),
        tool_call_bounds=ResourceBounds(requests=0, tool_calls=1, tokens=0, output_bytes=65536, wall_seconds=30))
    return config, workspace, transport


def call(service, method, payload=None, request_id=None):
    return service.handle(dict(requestId=request_id or method, method=method, payload=payload or {}))


def wait(service, backend):
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        snap = call(service, "workbench.snapshot")["result"]
        if not backend._busy and snap["header"]["execution"] not in {None, "STARTING"}:
            return snap
        time.sleep(.025)
    raise AssertionError(snap)


def test_unknown_is_durable_consistent_and_read_only_on_restart(tmp_path, monkeypatch):
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    config, workspace, transport = configuration(tmp_path)
    backend = NativeDesktopBackend(config)
    with DesktopService(state_root=tmp_path/"service", backend=backend) as service:
        ack = call(service, "workbench.start", dict(workspacePath=str(workspace), prompt="Explain the workspace"), "unknown-start")
        assert ack["ok"], ack
        snap = wait(service, backend)
        assert snap["header"]["execution"] == "UNKNOWN"
        selected = next(s for s in snap["sessions"] if s["sessionId"] == snap["activeSessionId"])
        assert selected["state"] == "UNKNOWN", "RED: sidebar falsely remains RUNNING after model exception"
        assert transport.calls == 1
        assert snap["header"]["terminationReason"] == "MODEL_REQUEST_FAILED_OR_UNKNOWN"
        assert snap["outcome"]["execution"]["state"] == "UNKNOWN"
        assert "CONNECTION_FAILED" in snap["outcome"]["execution"]["reasonCodes"]
        assert snap["outcome"]["checks"]["state"] == "NOT_RUN"
        assert snap["outcome"]["humanReview"]["state"] == "REQUIRED_NOT_READY"
        assert snap["outcome"]["delivery"]["state"] == "NO_PROVEN_FILES"
        assert snap["outcome"]["delivery"]["changes"] == []
        assert not list(workspace.iterdir())
        assert not snap["header"]["responseEnded"]
        assert any(r.get("responseState") == "UNAVAILABLE" and r["summary"] for r in snap["timeline"]["rows"] if r["kind"] == "assistant_stream")
        start = json.loads(next((config.state_root/"start-queue").glob("*.json")).read_text(encoding="utf-8"))
        assert start["termination"]["failureKind"] == "CONNECTION_FAILED"
        assert "fixture private body" not in json.dumps(start)
        reason = snap["outcome"]["execution"]["reasonCodes"]
        assert call(service, "workbench.select", {"sessionId": snap["activeSessionId"]})["ok"]
        assert call(service, "workbench.snapshot")["result"]["outcome"]["execution"]["reasonCodes"] == reason
        capture_snapshot("unknown", snap)
    # Reopen the exact same fresh fixture, no recover/dispatch operation.
    before = {str(p): p.read_bytes() for p in (config.state_root/"tasks").rglob("*") if p.is_file() and p.suffix not in {".lock"} and not p.name.endswith(("-shm", "-wal"))}
    with DesktopService(state_root=tmp_path/"service", backend=NativeDesktopBackend(config)) as service:
        restored = call(service, "workbench.snapshot")["result"]
        assert restored["outcome"]["execution"]["reasonCodes"] == reason
        assert restored["outcome"]["freshness"]["coreAcceptance"] == "REVALIDATION_REQUIRED"
        assert restored["sessions"][0]["state"] == "UNKNOWN"
        assert transport.calls == 1
        for path, data in before.items(): assert Path(path).read_bytes() == data
        capture_snapshot("unknown-restored", restored)


def test_desktop_outside_workspace_blocks_before_admission(tmp_path, monkeypatch):
    from zonghe_runtime.desktop import task_drafts

    config, workspace, transport = configuration(tmp_path)
    desktop = tmp_path / "synthetic-desktop"
    desktop.mkdir()
    monkeypatch.setattr(task_drafts, "resolve_windows_desktop", lambda: desktop)
    with DesktopService(state_root=tmp_path/"service", backend=NativeDesktopBackend(config)) as service:
        result = call(service, "workbench.start", dict(workspacePath=str(workspace), prompt="在桌面上新建一个py文件，输出helloworld"), "desktop-conflict")
        assert result.get("error", {}).get("code") == "TARGET_OUTSIDE_WORKSPACE", result
        snap = call(service, "workbench.snapshot")["result"]
        assert snap["header"]["execution"] == "BLOCKED"
        outcome = snap["outcome"]
        assert outcome["target"]["kind"] == "WINDOWS_DESKTOP"
        assert outcome["target"]["sourceText"] == "桌面"
        assert outcome["target"]["selectedWorkspacePath"] == str(workspace.resolve())
        assert outcome["target"]["admittedWorkspacePath"] is None
        assert outcome["identity"]["taskId"] is None
        assert outcome["lastCompletedAction"] is None
        assert not list((config.state_root/"start-queue").glob("*.json"))
        assert not (config.state_root/"tasks").exists()
        assert transport.calls == 0
        capture_snapshot("desktop-conflict", snap)


def test_model_text_and_three_real_inspector_reads_never_prove_a_file(tmp_path, monkeypatch):
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    config, workspace, transport = configuration(tmp_path)
    def send(request, *, timeout_s):
        transport.calls += 1
        # Deliberately false model narration; the projection must ignore it.
        return HttpResponse(200, {}, json.dumps({"choices": [{"message": {"role": "assistant",
            "content": "Created helloworld.py successfully"}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 4, "completion_tokens": 5, "total_tokens": 9}}).encode())
    transport.send = send
    backend = NativeDesktopBackend(config)
    with DesktopService(state_root=tmp_path/"service", backend=backend) as service:
        assert call(service, "workbench.start", dict(workspacePath=str(workspace), prompt="Explain the workspace"), "narration")["ok"]
        snap = wait(service, backend)
        assert snap["header"]["execution"] == "FINISHED", snap["availability"]
        assert snap["outcome"]["delivery"]["state"] == "NO_PROVEN_FILES"
        for index in range(3):
            result = call(service, "workbench.files", request_id=f"inspect-{index}")
            assert result["ok"], result
            snap = wait(service, backend)
            action = snap["outcome"]["lastCompletedAction"]
            assert action is not None, snap["outcome"]
            assert action["origin"] == "INSPECTOR"
            assert action["toolId"] == "list_tree"
            assert action["settlement"] == "SETTLED_KNOWN"
            assert action["effectClass"] == "PURE_READ"
            # The next files request consumes the terminal inspector cache;
            # only the subsequent fresh request schedules another real read.
            assert call(service, "workbench.files", request_id=f"consume-{index}")["ok"]
        assert snap["outcome"]["checks"]["state"] == "NOT_RUN"
        assert snap["outcome"]["delivery"]["state"] == "NO_PROVEN_FILES"
        assert snap["outcome"]["delivery"]["changes"] == []
        assert not list(workspace.iterdir())
        assert transport.calls == 1
        sources = list((config.state_root/"tasks").glob("*/runtime/native-workbench/*.json"))
        assert len(sources) == 3
        for path in sources:
            row = json.loads(path.read_text(encoding="utf-8"))["rows"][0]
            assert row["core_settlement"]["origin"] == "INSPECTOR"
            assert row["core_settlement"]["usage_outcome_certainty"] == "known"
        action_id = snap["outcome"]["lastCompletedAction"]["invocationId"]
        capture_snapshot("three-inspectors-no-files", snap)
    with DesktopService(state_root=tmp_path/"service", backend=NativeDesktopBackend(config)) as service:
        restored = call(service, "workbench.snapshot")["result"]
        assert restored["outcome"]["lastCompletedAction"]["invocationId"] == action_id
        assert restored["outcome"]["lastCompletedAction"]["origin"] == "INSPECTOR"
        assert transport.calls == 1
