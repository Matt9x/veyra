import json
import time
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

from zonghe_runtime.desktop.backend import NativeBackendConfig, NativeDesktopBackend
from zonghe_runtime.desktop.service import DesktopService
from zonghe_runtime.desktop.contracts import DesktopRequest
from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
from zonghe_runtime.runtime.openai_compatible import OpenAICompatibleAdapter
from zonghe_runtime.runtime.providers import ProviderSpec, RateLimitProfile
from zonghe_runtime.runtime.provider_transport import HttpResponse

RUNTIME = Path(__file__).resolve().parents[2]
CORE = RUNTIME.parent / "core"


def wait_snapshot(service, predicate, *, timeout_s=60):
    # End-to-end task observation is distinct from the client's per-RPC deadline.
    # Fresh-source startup measured 29.66s; retain a finite wait and every predicate.
    assert 0 < timeout_s <= 60
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        result = service.handle(dict(requestId="snapshot", method="workbench.snapshot", payload={}))
        snapshot = result["result"]
        if predicate(snapshot):
            return snapshot
        time.sleep(.02)
    raise AssertionError(snapshot)


def test_service_actual_core_admission_question_answer_and_cancel(tmp_path, monkeypatch):
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "notes.txt").write_text("native desktop artifact", encoding="utf-8")
    profile = tmp_path / "profile.json"
    profile.write_text(json.dumps({"policy_version":"v2","rules":[{"capabilities":["read"],"authorization":"allow"}]}), encoding="utf-8")
    class OfflineTransport:
        calls = 0
        bodies = []
        def send(self, request, *, timeout_s):
            self.calls += 1
            self.bodies.append(request.body)
            proposal = {"kind":"TOOL_CALL","tool":"read_file","arguments":{"path":"notes.txt"}} if self.calls == 1 else {"kind": "REQUEST_INPUT", "question": "which note?"}
            return HttpResponse(200, {}, json.dumps({"choices": [{"message": {"content": json.dumps(proposal)}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 7, "completion_tokens": 3, "total_tokens": 10}}).encode())
    transport = OfflineTransport()
    class TestProvider:
        selected_provider_id = "offline"
        def catalogue(self):
            return [SimpleNamespace(provider_id="offline", name="Offline test", model="offline", configured=True, selected=True)]
        def adapter(self, *args, **kwargs):
            return OpenAICompatibleAdapter(ProviderSpec(provider_id="offline", model="offline", base_url="https://example.invalid", api_key_env="UNUSED_SYNTHETIC_TEST_KEY", rate_limit=RateLimitProfile(max_retries=0)), transport=transport, credential_resolver=lambda _: "synthetic-fixture")
    config = NativeBackendConfig(core_root=CORE, runtime_root=RUNTIME, state_root=tmp_path/"native", workspace_allowlist=(workspace,),
        task_budget=ResourceBounds(requests=20, tool_calls=20, tokens=10000, output_bytes=1000000, wall_seconds=1000),
        model_request_bounds=ResourceBounds(requests=1, tool_calls=0, tokens=50, output_bytes=4096, wall_seconds=30),
        tool_call_bounds=ResourceBounds(requests=0, tool_calls=1, tokens=0, output_bytes=65536, wall_seconds=30), provider_service=TestProvider(),
        tool_effects=(("read_file", "PURE_READ"),), permission_profile=profile)
    with DesktopService(state_root=tmp_path/"service", backend=NativeDesktopBackend(config)) as service:
        start = dict(requestId="start", method="workbench.start", payload=dict(workspacePath=str(workspace), prompt="Explain the note"))
        ack = service.handle(start)
        assert ack["ok"] and ack["result"]["state"] == "QUEUED"
        assert service.handle(start) == ack
        snap = wait_snapshot(service, lambda s: bool(s["pendingQuestions"]) or s["availability"]["reason"] not in {None, "CORE_ADMISSION_PENDING"})
        assert snap["availability"]["state"] == "available", snap["availability"]
        assert snap["header"]["verdict"] == "UNKNOWN"
        assert transport.calls == 2
        queued = json.loads(next((tmp_path/"native"/"start-queue").glob("*.json")).read_text(encoding="utf-8"))
        assert queued["state"] == "CLAIMED" and queued["task_id"] == ack["result"]["taskId"]
        assert list((tmp_path/"native"/"tasks").glob("*/authority-v05.sqlite3"))
        assert snap["artifacts"]
        artifact = service.handle(dict(requestId="artifact", method="workbench.readArtifact", payload=dict(artifactId=snap["artifacts"][0]["artifactId"], limit=65536)))
        assert artifact["ok"] and "native desktop artifact" in artifact["result"]["content"]
        foreign = service.handle(dict(requestId="foreign", method="workbench.readArtifact", payload=dict(artifactId="../../profile.json")))
        assert foreign["error"]["code"] == "UNKNOWN_ARTIFACT"
        pause = service.handle(dict(requestId="pause", method="workbench.control", payload=dict(verb="pause")))
        assert pause["ok"] and not pause["result"]["applied"]
        wait_snapshot(service, lambda s: s["header"]["execution"] == "PAUSED")
        resume = service.handle(dict(requestId="resume", method="workbench.control", payload=dict(verb="resume")))
        assert resume["ok"] and not resume["result"]["applied"]
        snap = wait_snapshot(service, lambda s: s["header"]["execution"] == "WAITING_FOR_INPUT" and s["revision"] != snap["revision"])
        assert transport.calls == 3
        question = snap["pendingQuestions"][0]["questionId"]
        answer = service.handle(dict(requestId="answer", method="workbench.submitAnswer", payload=dict(questionId=question, answer="first note")))
        assert answer["ok"] and not answer["result"]["applied"]
        wait_snapshot(service, lambda s: s["revision"] != snap["revision"])
        assert transport.calls == 4
        assert b"first note" in transport.bodies[-1]
        cancel = service.handle(dict(requestId="cancel", method="workbench.control", payload=dict(verb="cancel")))
        assert cancel["ok"] and not cancel["result"]["applied"]
        wait_snapshot(service, lambda s: s["header"]["execution"] == "CANCELLED")
        host = json.loads(next((tmp_path/"native"/"tasks").glob("*/host.json")).read_text())
        assert host["draft"]["request"]["origin"] == "user"
        assert "spec_ref" not in host
        assert list((tmp_path/"native"/"tasks").glob("*/runtime/inbox/*.json"))
        assert (tmp_path/"native"/"projection.json").is_file()
        timeline = service.handle(dict(requestId="timeline", method="workbench.timeline", payload={}))
        assert any(row["kind"] == "INBOX_APPLIED" for row in timeline["result"]["rows"])
        fork = service.handle(dict(requestId="fork", method="workbench.control", payload=dict(verb="fork")))
        assert fork["ok"] and fork["result"]["state"] == "QUEUED" and not fork["result"]["applied"]
        assert service.handle(dict(requestId="approve", method="workbench.approve", payload=dict(requestId="x", decision="allow")))["error"]["code"] == "UNKNOWN_APPROVAL"


def test_workspace_denial_before_core_and_no_authority_from_renderer(tmp_path):
    workspace = tmp_path / "allowed"
    workspace.mkdir()
    bounds = ResourceBounds(requests=1, tool_calls=1, tokens=100, output_bytes=100, wall_seconds=10)
    config = NativeBackendConfig(core_root=CORE, runtime_root=RUNTIME, state_root=tmp_path/"state", workspace_allowlist=(workspace,),
        task_budget=bounds, model_request_bounds=bounds, tool_call_bounds=bounds, provider_service=object())
    with DesktopService(state_root=tmp_path/"service", backend=NativeDesktopBackend(config)) as service:
        outside = tmp_path / "outside"
        outside.mkdir()
        response = service.handle(dict(requestId="denied", method="workbench.start", payload=dict(workspacePath=str(outside), prompt="read")))
        assert response["error"]["code"] == "WORKSPACE_NOT_AUTHORIZED"
        injected = service.handle(dict(requestId="injected", method="workbench.start", payload=dict(workspacePath=str(workspace), prompt="read", budget={"tokens":999999})))
        assert injected["error"]["code"] == "SCHEMA_INVALID"
        assert not (tmp_path/"state"/"tasks").exists()


def test_ack_then_actual_process_kill_preserves_input_task_identity_without_replay(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    script = tmp_path / "ack_crash.py"
    script.write_text('''import json,sys,threading
from pathlib import Path
from zonghe_runtime.desktop.backend import NativeBackendConfig,NativeDesktopBackend
from zonghe_runtime.desktop.service import DesktopService
from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
root=Path(sys.argv[1]); runtime=Path(sys.argv[2])
class PausedOwner(NativeDesktopBackend):
    def _work(self): threading.Event().wait(120)
b=ResourceBounds(requests=1,tool_calls=1,tokens=100,output_bytes=100,wall_seconds=10)
config=NativeBackendConfig(core_root=runtime.parent/'core',runtime_root=runtime,state_root=root/'state',workspace_allowlist=(root/'workspace',),task_budget=b,model_request_bounds=b,tool_call_bounds=b,provider_service=object())
service=DesktopService(state_root=root/'service',backend=PausedOwner(config))
request=dict(requestId='crash-after-ack',method='workbench.start',payload=dict(workspacePath=str(root/'workspace'),prompt='Original durable user input: 不得丢失'))
print(json.dumps(service.handle(request)),flush=True)
threading.Event().wait(120)
''', encoding="utf-8")
    env = {k:v for k,v in os.environ.items() if k.upper() in {"PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP"}}
    env["PYTHONPATH"] = str(RUNTIME/"src")
    process = subprocess.Popen([sys.executable, str(script), str(tmp_path), str(RUNTIME)], stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, text=True, encoding="utf-8", env=env)
    try:
        ack = json.loads(process.stdout.readline())
        assert ack["ok"] and ack["result"]["state"] == "QUEUED"
        record_path = next((tmp_path/"state"/"start-queue").glob("*.json"))
        record = json.loads(record_path.read_text(encoding="utf-8"))
        assert record["state"] == "QUEUED"
        assert record["host"]["draft"]["user_intent"] == "Original durable user input: 不得丢失"
        assert record["task_id"] == ack["result"]["taskId"]
        assert not (tmp_path/"state"/"tasks").exists()
    finally:
        process.kill()
        process.communicate(timeout=10)
    bounds = ResourceBounds(requests=1, tool_calls=1, tokens=100, output_bytes=100, wall_seconds=10)
    config = NativeBackendConfig(core_root=CORE, runtime_root=RUNTIME, state_root=tmp_path/"state", workspace_allowlist=(workspace,),
        task_budget=bounds, model_request_bounds=bounds, tool_call_bounds=bounds, provider_service=object())
    backend = NativeDesktopBackend(config)
    with DesktopService(state_root=tmp_path/"service", backend=backend) as service:
        snapshot = service.handle(dict(requestId="read", method="workbench.snapshot", payload={})) ["result"]
        assert snapshot["header"]["taskId"] == record["task_id"]
        assert snapshot["header"]["execution"] == "UNKNOWN"
        assert snapshot["sessions"][0]["taskId"] == record["task_id"]
        assert any("Original durable user input" in row["summary"] for row in snapshot["timeline"]["rows"])
        request = dict(requestId=record["request_id"], method="workbench.start", payload=record["payload"])
        assert service.handle(request) == ack
        assert backend.handle(DesktopRequest(record["request_id"], "workbench.start", record["payload"])) == ack["result"]
        assert len(list((tmp_path/"state"/"start-queue").glob("*.json"))) == 1
        assert not (tmp_path/"state"/"tasks").exists()


