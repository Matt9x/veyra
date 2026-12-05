"""Deterministic consumer checks. The provider is a labelled fixture, not model evidence."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import json
import os
from pathlib import Path


def _displayed(presentation):
    """Python test consumer only: recompute per-document sha256 + size."""
    view = json.loads(json.dumps(presentation))
    for document in view["documents"]:
        raw = document["content"].encode("utf-8")
        document.update(sha256=hashlib.sha256(raw).hexdigest(), sizeBytes=len(raw))
    return view

import shutil
import sqlite3
import sys
import threading

from zonghe_runtime.desktop.native_config import load_native_backend
from zonghe_runtime.desktop.service import DesktopService
from test_upg6_native_config import config_value, save_config
from test_upg6_native_backend import wait_snapshot


def facts(root):
    database = next((root / "native/tasks").glob("*/authority-v05.sqlite3"))
    with sqlite3.connect(database) as db:
        return {table: [json.loads(row[0]) for row in db.execute("SELECT " + column + " FROM " + table)]
                for table, column in (("native_process_results", "result"), ("native_demands", "payload"),
                                      ("native_checks", "payload"), ("native_reviews", "payload"))}


def test_ordinary_completion_hands_off_to_new_formal_check_on_same_run(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "answer.txt").write_text("old\n", encoding="utf-8")
    checker = b"from pathlib import Path\nimport sys\nprint('actual check')\nsys.exit(0 if Path('answer.txt').read_text() == 'ready\\n' else 1)\n"
    (workspace / "checks.py").write_bytes(checker)
    requests = []
    class Fixture(BaseHTTPRequestHandler):
        def do_POST(self):
            requests.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            name, args = [("apply_patch", dict(op="replace", path="answer.txt", content="ready\n")),
                          ("run_tests", dict(commands=[["python", "-B", "checks.py"]], cwd=".", timeout_s=30)),
                          ("propose_finish", dict(rationale="Replaced the old answer. The actual check exited zero."))][len(requests)-1]
            raw = json.dumps(dict(choices=[dict(message=dict(role="assistant", content="",
                tool_calls=[dict(id="fixture-"+str(len(requests)), type="function",
                    function=dict(name=name, arguments=json.dumps(args)))]), finish_reason="tool_calls")],
                usage=dict(prompt_tokens=10, completion_tokens=10, total_tokens=20))).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(raw)
        def log_message(self, *_): pass
    server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    backend = None
    observed = {}
    try:
        value = config_value(workspace, f"http://127.0.0.1:{server.server_port}/v1")
        value.update(task_max_turns=5, capabilities=["read", "write", "command"])
        value["tool_effects"].update(apply_patch="RECONCILABLE_WRITE", run_tests="NON_IDEMPOTENT_COMMAND", run_command="NON_IDEMPOTENT_COMMAND")
        value["commands"] = dict(enabled=True, executables=[dict(alias="python", path=str(Path(sys.executable).resolve()))], max_timeout_s=30)
        profile = tmp_path / "permission.json"
        profile.write_text(json.dumps(dict(policy_version="v2", rules=[
            dict(capabilities=["read", "write"], authorization="allow"),
            dict(capabilities=["command"], authorization="allow")])), encoding="utf-8")
        value["permission_profile"] = str(profile)
        backend = load_native_backend(save_config(tmp_path, value), tmp_path / "native")
        with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
            prompt = ('Replace answer.txt with ready and a newline, run the check, then propose completion.\n'
                      'file paths: ["answer.txt"]\ncheck command: ["python","-B","checks.py"]\nexpected exit: 0\n'
                      '内容断言：' + json.dumps([dict(assertion_id="IA-1", criterion_ids=["CHECK-1"],
                          kind="forbidden_text", params=dict(path="answer.txt", pattern="old"),
                          description="remove the original old answer")]))
            assert service.handle(dict(requestId="alpha02-start", method="workbench.start",
                payload=dict(workspacePath=str(workspace), prompt=prompt)))["ok"]
            pending = wait_snapshot(service, lambda s: bool(s.get("pendingDraft")))
            draft = pending["pendingDraft"]
            assert service.handle(dict(requestId="fixture-confirm", method="workbench.confirmDraft",
                payload=dict(draftId=draft["draftId"], digest=draft["digest"],
                                        displayBinding=draft["confirmationBinding"], decision="accept")))["ok"]
            terminal = wait_snapshot(service, lambda s: not backend._busy and (bool(s.get("pendingApprovals"))
                or s["header"].get("terminationReason") == "CORE_FINISH_PROPOSAL"))
            while terminal.get("pendingApprovals") and not terminal["pendingApprovals"][0]["invocationId"].startswith("verification-"):
                ticket = terminal["pendingApprovals"][0]
                assert service.handle(dict(requestId="fixture-ordinary-exact", method="workbench.approve",
                    payload=dict(requestId=ticket["requestId"], decision="allow")))["ok"]
                terminal = wait_snapshot(service, lambda s: not backend._busy and (bool(s.get("pendingApprovals"))
                    or s["header"].get("terminationReason") == "CORE_FINISH_PROPOSAL"))
            # Snapshot the deterministic RED facts before the new-behavior assertion.
            observed.update(before_formal=terminal, database=facts(tmp_path), provider_requests=len(requests),
                actual_answer=(workspace / "answer.txt").read_text(), checker_sha256=hashlib.sha256(checker).hexdigest())
            assert observed["actual_answer"] == "ready\n" and len(requests) == 3
            assert observed["database"]["native_process_results"][0]["state"] == "KNOWN"
            assert (terminal.get("verification") or {}).get("state") == "WAITING_FOR_APPROVAL", observed
            assert len(terminal["pendingApprovals"]) == 1
            approval = terminal["pendingApprovals"][0]
            run_id = terminal["header"]["runId"]
            assert approval["invocationId"].startswith("verification-")
            assert terminal["header"]["verdict"] == "UNKNOWN"
            assert service.handle(dict(requestId="fixture-exact", method="workbench.approve",
                payload=dict(requestId=approval["requestId"], decision="allow")))["ok"]
            checked = wait_snapshot(service, lambda s: (s.get("verification") or {}).get("state") == "EVIDENCE_RECORDED")
            observed["checked"] = checked
            assert checked["header"]["runId"] == run_id
            assert checked["header"]["verdict"] == "UNKNOWN" and checked["pendingReviews"]
            row = checked["verification"]["checks"][0]
            assert row["satisfied"] is True and row["exit_code"] == 0 and row["run_id"] == run_id
            assert len(facts(tmp_path)["native_checks"]) == 1
            # Fixture review checks plumbing only; never reported as a real human.
            review = checked["pendingReviews"][0]
            # R49: reviewOutput accept is retired; accept now goes through decideReview
            # with a display binding DERIVED from the presentation.
            presented = service.handle(dict(requestId="fixture-present", method="workbench.presentReview",
                payload=dict(sessionId=checked["activeSessionId"], reviewId=review["reviewId"])))
            assert presented["ok"], presented
            shown = presented["result"]["presentation"]
            decided = service.handle(dict(requestId="fixture-review", method="workbench.decideReview",
                payload=dict(reviewRef=presented["result"]["reviewRef"], decision="accept",
                    objectKind=shown["objectKind"], displayBinding=_displayed(shown))))
            assert decided["ok"], decided
            final = wait_snapshot(service, lambda s: s["header"]["verdict"] == "PASS")
            observed.update(final=final, final_database=facts(tmp_path))
            assert final["header"]["runId"] == run_id
            assert len(requests) == 3 and (workspace / "checks.py").read_bytes() == checker
            assert len(observed["final_database"]["native_process_results"]) == 1  # ordinary process only; legacy formal fact separate
            assert len(observed["final_database"]["native_checks"]) == 1
    finally:
        server.shutdown(); server.server_close(); worker.join(2)
        target_root = os.environ.get("ALPHA02_EVIDENCE_DIR")
        if target_root:
            target = Path(target_root)
            target.mkdir(parents=True, exist_ok=False)
            (target / "facts.json").write_text(json.dumps(observed, ensure_ascii=False, indent=2), encoding="utf-8")
            shutil.copytree(tmp_path, target / "bundle", ignore=shutil.ignore_patterns("*.lock"))
