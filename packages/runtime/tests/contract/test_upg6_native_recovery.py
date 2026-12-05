"""Graceful close preserves the durable wait, and explicit resume binds the original run."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading

import pytest

from zonghe_runtime.desktop.native_config import load_native_backend
from zonghe_runtime.desktop.service import DesktopService
from test_upg6_native_config import config_value, save_config
from test_upg6_native_backend import wait_snapshot


@pytest.mark.parametrize("wait_kind", ["question", "approval"])
def test_graceful_close_and_restart_preserves_original_wait_without_model_replay(tmp_path, monkeypatch, wait_kind):
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "note.txt").write_text("Original durable read", encoding="utf-8")
    requests = []
    class Fixture(BaseHTTPRequestHandler):
        def do_POST(self):
            requests.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            function = dict(name="request_input", arguments=json.dumps(dict(question="Which note?"))) if wait_kind == "question" else dict(name="read_file", arguments=json.dumps(dict(path="note.txt")))
            message = dict(role="assistant", content="Original task response, awaiting human review.")
            if len(requests) == 1:
                message = dict(role="assistant", content=None, tool_calls=[dict(id="original-call", type="function", function=function)])
            data = json.dumps(dict(choices=[dict(message=message, finish_reason="tool_calls" if len(requests) == 1 else "stop")],
                usage=dict(prompt_tokens=10, completion_tokens=5, total_tokens=15))).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        def log_message(self, *_): pass
    server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        value = config_value(workspace, f"http://127.0.0.1:{server.server_port}/v1")
        if wait_kind == "approval":
            profile = tmp_path / "read-prompt.json"
            profile.write_text(json.dumps({
                "policy_version": "v2",
                "rules": [{"capabilities": ["read"], "authorization": "prompt"}],
            }), encoding="utf-8")
            value["permission_profile"] = str(profile)
        configuration = save_config(tmp_path, value)

        def service():
            return DesktopService(state_root=tmp_path / "service", backend=load_native_backend(configuration, tmp_path / "native"))
        with service() as original:
            assert original.handle(dict(requestId="original-task", method="workbench.start", payload=dict(workspacePath=str(workspace), prompt="Describe the note")))["ok"]
            field = "pendingQuestions" if wait_kind == "question" else "pendingApprovals"
            before = wait_snapshot(original, lambda s: bool(s[field]))
            waiting = before[field][0]
            task_id, run_id = before["header"]["taskId"], before["header"]["runId"]
            assert len(requests) == 1
        projection = json.loads((tmp_path / "native" / "projection.json").read_text(encoding="utf-8"))
        waiting_state = "WAITING_FOR_INPUT" if wait_kind == "question" else "WAITING_FOR_APPROVAL"
        assert projection["snapshot"]["header"]["execution"] == waiting_state
        with service() as restored:
            snapshot = restored.handle(dict(requestId="read", method="workbench.snapshot", payload={}))["result"]
            assert snapshot["header"]["taskId"] == task_id
            assert snapshot["header"]["runId"] == run_id
            assert snapshot["header"]["recoveryRequired"]
            assert len(requests) == 1
            receipt = restored.handle(dict(requestId="resume-original", method="workbench.control", payload=dict(verb="resume")))
            assert receipt["ok"] and not receipt["result"]["applied"]
            resumed = wait_snapshot(restored, lambda s: not s["header"].get("recoveryRequired", True) and bool(s[field]))
            assert resumed["header"]["taskId"] == task_id and resumed["header"]["runId"] == run_id
            assert resumed[field][0] == waiting
            assert len(requests) == 1
            if wait_kind == "question":
                answer = restored.handle(dict(requestId="answer-original", method="workbench.submitAnswer", payload=dict(questionId=waiting["questionId"], answer="The first note")))
            else:
                answer = restored.handle(dict(requestId="allow-original", method="workbench.approve", payload=dict(requestId=waiting["requestId"], decision="allow")))
            assert answer["ok"]
            final = wait_snapshot(restored, lambda s: s["header"]["responseEnded"])
            assert final["header"]["taskId"] == task_id and final["header"]["runId"] == run_id
            assert final["header"]["verdict"] == "UNKNOWN"
            assert len(requests) == 2
    finally:
        server.shutdown()
        server.server_close()
        worker.join(3)
