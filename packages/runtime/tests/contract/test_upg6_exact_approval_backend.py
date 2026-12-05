"""Visible approval commands must decide and resume one actual Core invocation."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sqlite3
import threading

import pytest

from zonghe_runtime.desktop.native_config import load_native_backend
from zonghe_runtime.desktop.service import DesktopService
from test_upg6_native_config import config_value, save_config
from test_upg6_native_backend import wait_snapshot


@pytest.mark.parametrize("decision, drifted", [("allow", False), ("deny", False), ("allow", True)])
def test_exact_approval_is_queued_then_decided_by_owner_and_never_preexecutes(tmp_path, decision, drifted):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    note = workspace / "note.txt"
    note.write_text("original note", encoding="utf-8")
    requests = []
    class Fixture(BaseHTTPRequestHandler):
        def do_POST(self):
            requests.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            message = {"role": "assistant", "content": "Read completed; human review remains required."}
            if len(requests) == 1:
                message = {"role": "assistant", "content": None, "tool_calls": [
                    {"id": "exact-read", "type": "function", "function": {"name": "read_file", "arguments": json.dumps({"path": "note.txt"})}}
                ]}
            data = json.dumps({"choices": [{"message": message, "finish_reason": "tool_calls" if len(requests) == 1 else "stop"}],
                "usage": {"prompt_tokens": 8, "completion_tokens": 4, "total_tokens": 12}}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        def log_message(self, *_): pass
    server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        config = config_value(workspace, f"http://127.0.0.1:{server.server_port}/v1")
        profile = tmp_path / "read-approval-profile.json"
        profile.write_text(json.dumps({
            "policy_version": "v2",
            "rules": [{"capabilities": ["read"], "authorization": "prompt"}],
        }), encoding="utf-8")
        config["permission_profile"] = str(profile)
        backend = load_native_backend(save_config(tmp_path, config), tmp_path / "native")
        with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
            assert service.handle(dict(requestId="start", method="workbench.start", payload=dict(workspacePath=str(workspace), prompt="read note")))["ok"]
            before = wait_snapshot(service, lambda s: bool(s["pendingApprovals"]) or s["header"]["execution"] in {"FINISHED", "FAILED", "BLOCKED", "CANCELLED"})
            assert before["pendingApprovals"], before
            approval = before["pendingApprovals"][0]
            assert approval["toolId"] == "read_file"
            assert before["header"]["execution"] == "WAITING_FOR_APPROVAL"
            assert len(requests) == 1
            assert not before["artifacts"]
            database = next((tmp_path / "native" / "tasks").glob("*/authority-v05.sqlite3"))
            with sqlite3.connect(database) as db:
                assert db.execute("SELECT status FROM exact_approvals").fetchone()[0] == "PENDING"
                assert db.execute("SELECT started FROM reservations WHERE idem LIKE 'tool:%'").fetchone()[0] == 0
            if drifted:
                note.write_text("changed after ASK", encoding="utf-8")
            injected = service.handle(dict(requestId="injected", method="workbench.approve", payload=dict(requestId=approval["requestId"], decision="allow", actual_args={"path": "other.txt"})))
            assert injected["error"]["code"] == "SCHEMA_INVALID"
            unrelated = service.handle(dict(requestId="unrelated", method="workbench.approve", payload=dict(requestId="unknown-approval", decision="allow")))
            assert unrelated["error"]["code"] == "UNKNOWN_APPROVAL"
            command = dict(requestId="user-decision", method="workbench.approve", payload=dict(requestId=approval["requestId"], decision=decision))
            receipt = service.handle(command)
            assert receipt["ok"] and receipt["result"]["state"] == "ACKNOWLEDGED"
            assert receipt["result"]["applied"] is False
            assert service.handle(command) == receipt
            after = wait_snapshot(service, lambda s: any(
                row["requestId"] == approval["requestId"] and row["state"] in {"DECIDED", "REFUSED"}
                for row in s["approvalDecisions"]
            ))
            settled = next(row for row in after["approvalDecisions"]
                           if row["requestId"] == approval["requestId"])
            if drifted:
                assert settled["state"] == "REFUSED" and settled["code"] == "APPROVAL_DESCRIPTOR_CHANGED"
                assert not after["artifacts"] and len(requests) == 1
                with sqlite3.connect(database) as db:
                    assert db.execute("SELECT started FROM reservations WHERE idem LIKE 'tool:%'").fetchone()[0] == 0
                return
            assert settled["state"] == "DECIDED"
            if decision == "allow":
                after = wait_snapshot(service, lambda s: s["header"]["responseEnded"])
            assert after["header"]["verdict"] == "UNKNOWN"
            with sqlite3.connect(database) as db:
                assert db.execute("SELECT status FROM exact_approvals").fetchone()[0] == ("CONSUMED" if decision == "allow" else "DENIED")
                assert db.execute("SELECT COUNT(*) FROM exact_approvals").fetchone()[0] == 1
                assert db.execute("SELECT started FROM reservations WHERE idem LIKE 'tool:%'").fetchone()[0] == (1 if decision == "allow" else 0)
            if decision == "allow":
                assert len(requests) == 2  # never re-fetch the already received tool batch
                assert "original note" in json.dumps(requests[1])
                assert after["artifacts"]
                replay = service.handle(dict(requestId="replay", method="workbench.approve", payload=command["payload"]))
                assert replay["error"]["code"] == "UNKNOWN_APPROVAL"
                assert len(requests) == 2
            else:
                assert len(requests) == 1
                assert not after["artifacts"]
            queued = list((tmp_path / "native" / "approval-queue").glob("*.json"))
            assert len(queued) == 1
            assert json.loads(queued[0].read_text(encoding="utf-8"))["state"] == "DECIDED"
            assert "host_capability" not in json.dumps(after)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(3)
