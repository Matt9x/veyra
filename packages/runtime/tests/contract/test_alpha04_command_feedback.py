"""Bounded head/tail feedback; real process and consumer, synthetic provider only."""
import base64
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sqlite3
import sys
import threading

import pytest

from zonghe_runtime.runtime.native_commands import NativeCommandAdapter, NativeCommandConfig
from zonghe_runtime.runtime.tools import ToolInvocation
from zonghe_runtime.desktop.native_config import load_native_backend
from zonghe_runtime.desktop.service import DesktopService
from test_upg6_native_config import config_value, save_config
from test_upg6_native_backend import wait_snapshot


@pytest.mark.parametrize("raw", [b"", b"short\xff\r\n", b"a" * 4096, b"a" * 4097,
    b"HEAD_DIAGNOSTIC\n" + b"padding\n" * 1000 + b"TAIL_DIAGNOSTIC\n",
    ("中文🙂" * 1000).encode(), b"\xff" * 4096],
    ids=["empty", "short-invalid-utf8", "exact-limit", "limit-plus-one", "long-diagnostics", "unicode", "invalid-utf8-budget"])
def test_preview_budget_tail_and_raw_integrity(tmp_path, raw):
    runner = NativeCommandAdapter(workspace_root=tmp_path,
        config=NativeCommandConfig(executables=(("python", sys.executable),)))
    code = "import os,base64;raw=base64.b64decode(%r);os.write(1,raw);os.write(2,raw)" % base64.b64encode(raw).decode()
    outcome = runner.invoke(ToolInvocation("feedback", "run_tests", "digest",
        dict(commands=[["python", "-I", "-c", code]], cwd=".", timeout_s=5)))
    payload = json.loads(outcome.payload)
    display = raw.decode("utf-8", errors="replace")
    for stream in ("stdout", "stderr"):
        preview = payload[stream + "_preview"]
        assert len(preview.encode("utf-8")) <= 4096
        if len(display.encode("utf-8")) <= 4096:
            assert preview == display
        else:
            assert "UTF-8 preview bytes omitted" in preview
            assert preview.startswith(display[:10]) and preview.endswith(display[-10:])
    capture = runner.last_capture
    assert capture.stdout == capture.stderr == raw
    assert capture.capture_complete and outcome.capture_complete
    assert capture.observed_bytes == outcome.output_bytes == 2 * len(raw)
    assert outcome.output_digest == hashlib.sha256(raw + raw).hexdigest()
    assert capture.exit_code == 0 and not outcome.outcome_unknown


def test_failed_check_tail_reaches_next_actual_consumer_request(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    raw = b"HEAD_DIAGNOSTIC\n" + b"padding\n" * 850 + b"\nTAIL_DIAGNOSTIC expected='x' actual='y'\nFAILED (failures=1)\n"
    (workspace / "command.py").write_text(
        "import os,base64,sys\nos.write(2,base64.b64decode(%r))\nsys.exit(1)\n" % base64.b64encode(raw).decode(), encoding="utf-8")
    bodies = []
    class Fixture(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            bodies.append(body)
            (tmp_path / ("provider-%02d-request.json" % len(bodies))).write_bytes(body)
            first = len(bodies) == 1
            message = (dict(role="assistant", content=None, tool_calls=[dict(id="diagnostic", type="function",
                function=dict(name="run_command", arguments=json.dumps(dict(argv=["python", "-I", "command.py"], cwd=".", timeout_s=5))))])
                if first else dict(role="assistant", content="Observed a failed process; formal acceptance remains separate."))
            response = json.dumps(dict(choices=[dict(message=message, finish_reason="tool_calls" if first else "stop")],
                usage=dict(prompt_tokens=8, completion_tokens=4, total_tokens=12))).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            self.wfile.write(response)
        def log_message(self, *_):
            pass
    server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        value = config_value(workspace, f"http://127.0.0.1:{server.server_port}/v1")
        value["capabilities"] = ["read", "command"]
        value["tool_effects"].update(run_command="NON_IDEMPOTENT_COMMAND", run_tests="NON_IDEMPOTENT_COMMAND")
        value["commands"] = dict(enabled=True, executables=[dict(alias="python", path=str(Path(sys.executable).resolve()))], max_timeout_s=30)
        profile = tmp_path / "permissions.json"
        profile.write_text(json.dumps(dict(policy_version="v2", rules=[dict(capabilities=["read", "command"], authorization="allow")])), encoding="utf-8")
        value["permission_profile"] = str(profile)
        with DesktopService(state_root=tmp_path / "service", backend=load_native_backend(save_config(tmp_path, value), tmp_path / "native")) as service:
            assert service.handle(dict(requestId="start", method="workbench.start", payload=dict(workspacePath=str(workspace), prompt="Execute the configured command and report actual diagnostics.")))["ok"]
            pending = wait_snapshot(service, lambda s: bool(s["pendingApprovals"]) or (s["availability"]["state"] == "unavailable" and s["availability"]["reason"] != "CORE_ADMISSION_PENDING"))
            assert pending["pendingApprovals"] and len(bodies) == 1, pending
            ticket = pending["pendingApprovals"][0]
            assert service.handle(dict(requestId="approve", method="workbench.approve", payload=dict(requestId=ticket["requestId"], decision="allow")))["ok"]
            final = wait_snapshot(service, lambda s: s["header"]["responseEnded"] or s["header"]["execution"] == "BLOCKED")
            assert final["header"]["responseEnded"] and len(bodies) == 2, final
            second = json.loads(bodies[1])
            context = "\n".join(m.get("content", "") for m in second["messages"] if m["role"] == "user")
            assert "HEAD_DIAGNOSTIC" in context
            assert "TAIL_DIAGNOSTIC expected='x' actual='y'" in context
            assert "FAILED (failures=1)" in context
            assert "UTF-8 preview bytes omitted" in context
            assert final["header"]["verdict"] == "UNKNOWN"
            item = next(a for a in final["artifacts"] if a.get("storageKind") == "raw_bytes" and a["stream"] == "stderr")
            page = service.handle(dict(requestId="raw", method="workbench.readArtifact", payload=dict(artifactId=item["artifactId"])))
            assert page["ok"] and base64.b64decode(page["result"]["content_base64"]) == raw
            database = next((tmp_path / "native/tasks").glob("*/authority-v05.sqlite3"))
            with sqlite3.connect(database) as db:
                fact, receipt = map(json.loads, db.execute("SELECT payload,result FROM native_process_results").fetchone())
                assert fact["exit_code"] == 1 and fact["status"] == "FAILED"
                assert receipt["state"] == "KNOWN" and receipt["scope_state"] == "UNPROVEN" and receipt["effect_closed"]
                assert db.execute("SELECT count(*) FROM native_checks").fetchone()[0] == 0
            (tmp_path / "consumer-facts.json").write_text(json.dumps(dict(raw_bytes=len(raw), raw_sha256=hashlib.sha256(raw).hexdigest(),
                requests=len(bodies), request_body_sha256=[hashlib.sha256(b).hexdigest() for b in bodies],
                final_verdict=final["header"]["verdict"], provider="SYNTHETIC", actual_core=True, actual_process=True)), encoding="utf-8")
            print("CONSUMER_EVIDENCE_ROOT=" + str(tmp_path))
    finally:
        server.shutdown()
        server.server_close()
        worker.join(2)
