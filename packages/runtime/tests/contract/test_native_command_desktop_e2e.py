"""Real Native service/Loop/Core/owned process; only the HTTP provider is synthetic."""
import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import sqlite3
import sys
import threading

from zonghe_runtime.desktop.native_config import load_native_backend
from zonghe_runtime.desktop.service import DesktopService
from test_upg6_native_config import config_value, save_config
from test_upg6_native_backend import wait_snapshot


def test_exact_approved_process_completes_without_becoming_task_pass(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "command.py").write_text("import os,pathlib,sys\npathlib.Path('executed.txt').write_text('once')\nos.write(1,b'\\xff\\r\\n')\nos.write(2,b'bad\\x00')\nsys.exit(1)\n", encoding="utf-8")
    calls = []
    class Fixture(BaseHTTPRequestHandler):
        def do_POST(self):
            calls.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            message = (dict(role="assistant", content=None, tool_calls=[dict(id="command", type="function",
                function=dict(name="run_command", arguments=json.dumps(dict(argv=["python", "-I", "command.py"], cwd=".", timeout_s=5))))])
                if len(calls) == 1 else dict(role="assistant", content="The actual process exited 1; the output awaits review."))
            response = json.dumps(dict(choices=[dict(message=message, finish_reason="tool_calls" if len(calls) == 1 else "stop")],
                usage=dict(prompt_tokens=8, completion_tokens=4, total_tokens=12))).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            self.wfile.write(response)
        def log_message(self, *_): pass
    server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        value = config_value(workspace, f"http://127.0.0.1:{server.server_port}/v1")
        value["capabilities"] = ["read", "command"]
        value["tool_effects"].update(run_command="NON_IDEMPOTENT_COMMAND", run_tests="NON_IDEMPOTENT_COMMAND")
        value["commands"] = dict(enabled=True, executables=[dict(alias="python", path=sys.executable)], max_timeout_s=30)
        profile = tmp_path / "permissions.json"
        profile.write_text(json.dumps(dict(policy_version="v2", rules=[dict(capabilities=["read", "command"], authorization="allow")])), encoding="utf-8")
        value["permission_profile"] = str(profile)
        with DesktopService(state_root=tmp_path / "service", backend=load_native_backend(save_config(tmp_path, value), tmp_path / "native")) as service:
            assert service.handle(dict(requestId="start", method="workbench.start", payload=dict(workspacePath=str(workspace), prompt="执行配置的命令并报告实际退出状态。")))["ok"]
            pending = wait_snapshot(service, lambda s: bool(s["pendingApprovals"]) or (s["availability"]["state"] == "unavailable" and s["availability"]["reason"] != "CORE_ADMISSION_PENDING"))
            assert pending["pendingApprovals"], pending
            assert not (workspace / "executed.txt").exists() and len(calls) == 1
            approval = pending["pendingApprovals"][0]
            assert service.handle(dict(requestId="approve", method="workbench.approve", payload=dict(requestId=approval["requestId"], decision="allow")))["ok"]
            final = wait_snapshot(service, lambda s: s["header"]["responseEnded"] or (s["availability"]["state"] == "unavailable" and s["availability"]["reason"] != "CORE_ADMISSION_PENDING") or s["header"]["execution"] == "BLOCKED")
            assert final["header"]["responseEnded"], final
            assert final["header"]["verdict"] == "UNKNOWN" and len(calls) == 2
            assert (workspace / "executed.txt").read_text() == "once"
            raw = {item["stream"]: item for item in final["artifacts"] if item.get("storageKind") == "raw_bytes"}
            assert set(raw) == {"stdout", "stderr"} and all(not item["partial"] for item in raw.values())
            for stream, expected in (("stdout", b"\xff\r\n"), ("stderr", b"bad\x00")):
                page = service.handle(dict(requestId="read-" + stream, method="workbench.readArtifact", payload=dict(artifactId=raw[stream]["artifactId"])))
                assert page["ok"] and base64.b64decode(page["result"]["content_base64"]) == expected
            database = next((tmp_path / "native" / "tasks").glob("*/authority-v05.sqlite3"))
            with sqlite3.connect(database) as db:
                payload, result = db.execute("SELECT payload,result FROM native_process_results").fetchone()
                fact, receipt = json.loads(payload), json.loads(result)
                assert fact["exit_code"] == 1 and fact["status"] == "FAILED"
                assert receipt["state"] == "KNOWN" and receipt["scope_state"] == "UNPROVEN" and receipt["effect_closed"]
                settlements = [json.loads(row[0]) for row in db.execute("SELECT settlement FROM reservations")]
                assert all(row["outcome_certainty"] == "known" for row in settlements)
                assert sum(row["actual"]["requests"] for row in settlements) == 2
                assert sum(row["actual"]["tool_calls"] for row in settlements) == 1
    finally:
        server.shutdown()
        server.server_close()
        worker.join(2)
