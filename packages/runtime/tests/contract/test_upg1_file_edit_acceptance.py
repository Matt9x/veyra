"""Actual file edit, read-only check source, and version-bound mixed acceptance."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json

import hashlib


def _displayed(presentation):
    view = json.loads(json.dumps(presentation))
    for document in view["documents"]:
        raw = document["content"].encode("utf-8")
        document.update(sha256=hashlib.sha256(raw).hexdigest(), sizeBytes=len(raw))
    return view

import sys
import threading

from zonghe_runtime.desktop.native_config import load_native_backend
from zonghe_runtime.desktop.service import DesktopService
from test_upg6_native_config import config_value, save_config
from test_upg6_native_backend import wait_snapshot


def test_edit_and_declared_check_do_not_grant_write_to_check_source(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "answer.txt").write_text("old\n", encoding="utf-8")
    check_source = b"import pathlib,sys\nsys.exit(0 if pathlib.Path('answer.txt').read_text()=='ready\\n' else 1)\n"
    (workspace / "checks.py").write_bytes(check_source)
    calls = []
    class Fixture(BaseHTTPRequestHandler):
        def do_POST(self):
            calls.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            if len(calls) == 1:
                message = dict(role="assistant", content=None, tool_calls=[dict(id="edit-answer", type="function",
                    function=dict(name="apply_patch", arguments=json.dumps(dict(op="replace", path="answer.txt", content="ready\n"))))])
                reason = "tool_calls"
            else:
                message, reason = dict(role="assistant", content="The answer file is ready for review."), "stop"
            raw = json.dumps(dict(choices=[dict(message=message, finish_reason=reason)],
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
        value["capabilities"] = ["read", "write", "command"]
        value["tool_effects"].update(apply_patch="RECONCILABLE_WRITE", run_command="NON_IDEMPOTENT_COMMAND", run_tests="NON_IDEMPOTENT_COMMAND")
        value["commands"] = dict(enabled=True, executables=[dict(alias="python", path=sys.executable)], max_timeout_s=30)
        permission = tmp_path / "permission.json"
        permission.write_text(json.dumps(dict(policy_version="v2", rules=[
            dict(capabilities=["read", "write"], authorization="allow"),
            dict(capabilities=["command"], authorization="prompt")])), encoding="utf-8")
        value["permission_profile"] = str(permission)
        configuration = save_config(tmp_path, value)
        with DesktopService(state_root=tmp_path / "service", backend=load_native_backend(configuration, tmp_path / "native")) as service:
            prompt = ('请把 answer.txt 的内容改为 ready 并换行。\n'
                      '文件范围：["answer.txt"]\n'
                      '验收命令：["python","-I","checks.py"]\n'
                      '预期退出码：0\n'
                      '内容断言：' + json.dumps([dict(
                          assertion_id="IA-1", criterion_ids=["CHECK-1"],
                          kind="forbidden_text",
                          params=dict(path="answer.txt", pattern="old"),
                          description="the original old answer is gone")], ensure_ascii=False))
            assert service.handle(dict(requestId="edit-task", method="workbench.start", payload=dict(workspacePath=str(workspace), prompt=prompt)))["ok"]
            # A content condition changes what "done" means; the user confirms the exact draft.
            waiting = wait_snapshot(service, lambda s: bool(s.get("pendingDraft")))
            draft = waiting["pendingDraft"]
            assert draft["assertions"][0]["assertion_id"] == "IA-1"
            assert service.handle(dict(requestId="confirm-edit", method="workbench.confirmDraft",
                payload=dict(draftId=draft["draftId"], digest=draft["digest"],
                displayBinding=draft["confirmationBinding"], decision="accept")))["ok"]
            ended = wait_snapshot(service, lambda s: s["header"]["responseEnded"])
            assert (workspace / "answer.txt").read_text() == "ready\n"
            assert (workspace / "checks.py").read_bytes() == check_source
            assert ended["header"]["verdict"] == "UNKNOWN" and len(calls) == 2
            assert service.handle(dict(requestId="verify-edit", method="workbench.verify", payload={}))["ok"]
            pending = wait_snapshot(service, lambda s: bool(s["pendingApprovals"]) or (s.get("verification") or {}).get("state") in {"REFUSED", "OUTCOME_UNKNOWN"} or s["availability"]["state"] == "unavailable")
            assert pending["pendingApprovals"], pending
            approval = pending["pendingApprovals"][0]
            assert service.handle(dict(requestId="allow-check", method="workbench.approve", payload=dict(requestId=approval["requestId"], decision="allow")))["ok"]
            checked = wait_snapshot(service, lambda s: (s.get("verification") or {}).get("state") == "EVIDENCE_RECORDED")
            assert checked["header"]["verdict"] == "UNKNOWN"  # The human criterion remains open.
            assert checked["verification"]["checks"][0]["exit_code"] == 0
            assert checked["pendingReviews"] and len(calls) == 2
            review = checked["pendingReviews"][0]
            presented = service.handle(dict(requestId="present-edit", method="workbench.presentReview",
                payload=dict(sessionId=checked["activeSessionId"], reviewId=review["reviewId"])))
            assert presented["ok"], presented
            shown = presented["result"]["presentation"]
            decided = service.handle(dict(requestId="review-edit", method="workbench.decideReview",
                payload=dict(reviewRef=presented["result"]["reviewRef"], decision="accept",
                    objectKind=shown["objectKind"], displayBinding=_displayed(shown))))
            assert decided["ok"], decided
            final = wait_snapshot(service, lambda s: s["header"]["verdict"] == "PASS")
            assert final["header"]["acceptanceKind"] == "MIXED"
            assert (workspace / "checks.py").read_bytes() == check_source and len(calls) == 2
    finally:
        server.shutdown()
        server.server_close()
        worker.join(2)
