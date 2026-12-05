"""A reply can end while its exact Core check still waits for approval."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import sqlite3
import sys
import threading

from zonghe_runtime.desktop.native_config import load_native_backend
from zonghe_runtime.desktop.service import DesktopService
from test_upg6_native_config import config_value, save_config
from test_upg6_native_backend import wait_snapshot


def test_reply_ended_check_reopens_original_approval_without_model_replay(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "checks.py").write_text("import pathlib,sys\np=pathlib.Path('count.txt')\np.write_text(str(int(p.read_text())+1) if p.exists() else '1')\nprint('real negative check')\nsys.exit(1)\n", encoding="utf-8")
    calls = []
    class Fixture(BaseHTTPRequestHandler):
        def do_POST(self):
            calls.append(self.rfile.read(int(self.headers["Content-Length"])))
            raw = json.dumps(dict(choices=[dict(message=dict(role="assistant", content="Ready for the declared check."), finish_reason="stop")],
                usage=dict(prompt_tokens=8, completion_tokens=4, total_tokens=12))).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(raw)
        def log_message(self, *_): pass
    server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        value = config_value(workspace, f"http://127.0.0.1:{server.server_port}/v1")
        value["capabilities"] = ["read", "command"]
        value["tool_effects"].update(run_command="NON_IDEMPOTENT_COMMAND", run_tests="NON_IDEMPOTENT_COMMAND")
        value["commands"] = dict(enabled=True, executables=[dict(alias="python", path=sys.executable)], max_timeout_s=30)
        profile = tmp_path / "permission.json"
        profile.write_text(json.dumps(dict(policy_version="v2", rules=[dict(capabilities=["read"], authorization="allow"), dict(capabilities=["command"], authorization="prompt")])), encoding="utf-8")
        value["permission_profile"] = str(profile)
        configuration = save_config(tmp_path, value)
        def open_service():
            return DesktopService(state_root=tmp_path / "service", backend=load_native_backend(configuration, tmp_path / "native"))
        with open_service() as original:
            prompt = '验收命令：["python","-I","checks.py"]\n预期退出码：1'
            assert original.handle(dict(requestId="task", method="workbench.start", payload=dict(workspacePath=str(workspace), prompt=prompt)))["ok"]
            ended = wait_snapshot(original, lambda s: s["header"]["responseEnded"])
            assert ended["header"]["verdict"] == "UNKNOWN"
            assert original.handle(dict(requestId="verify", method="workbench.verify", payload={}))["ok"]
            pending = wait_snapshot(original, lambda s: bool(s["pendingApprovals"]) and (s.get("verification") or {}).get("state") == "WAITING_FOR_APPROVAL")
            approval = pending["pendingApprovals"][0]
            invocation = pending["verification"]["checks"][0]["invocation_id"]
            run_id = pending["header"]["runId"]
            assert pending["header"]["responseEnded"] and not (workspace / "count.txt").exists()
            assert len(calls) == 1
        with open_service() as restored:
            before = restored.handle(dict(requestId="snapshot", method="workbench.snapshot", payload={}))['result']
            assert before["header"]["recoveryRequired"] and before["header"]["responseEnded"]
            assert before["verification"]["checks"][0]["invocation_id"] == invocation
            resumed = restored.handle(dict(requestId="resume-check", method="workbench.control", payload=dict(verb="resume")))
            assert resumed["ok"], resumed
            waiting = wait_snapshot(restored, lambda s: not s["header"].get("recoveryRequired") and bool(s["pendingApprovals"]))
            assert waiting["header"]["runId"] == run_id
            assert len(calls) == 1 and not (workspace / "count.txt").exists()
            receipt = restored.handle(dict(requestId="approve-check", method="workbench.approve", payload=dict(requestId=approval["requestId"], decision="allow")))
            assert receipt["ok"], receipt
            final = wait_snapshot(restored, lambda s: (s.get("verification") or {}).get("state") == "EVIDENCE_RECORDED")
            assert final["verification"]["checks"][0]["invocation_id"] == invocation
            assert final["verification"]["checks"][0]["exit_code"] == 1
            assert final["header"]["verdict"] == "PASS" and final["header"]["acceptanceKind"] == "MECHANICAL_CHECKED"
            assert (workspace / "count.txt").read_text() == "1" and len(calls) == 1
            database = next((tmp_path / "native" / "tasks").glob("*/authority-v05.sqlite3"))
            with sqlite3.connect(database) as db:
                row = db.execute("SELECT status,invocation_id FROM exact_approvals").fetchone()
                assert row == ("CONSUMED", invocation)
    finally:
        server.shutdown()
        server.server_close()
        worker.join(2)
