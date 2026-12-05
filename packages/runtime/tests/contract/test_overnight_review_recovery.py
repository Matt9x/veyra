"""Actual Core recovery at the completed-check/pending-review boundary.

Provider replies are deterministic plumbing fixtures, never real-model evidence.
No actual user's output review is submitted by these tests.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import sqlite3
import sys
import threading
from types import SimpleNamespace

import pytest

from zonghe_runtime.desktop.native_config import load_native_backend
from zonghe_runtime.desktop.service import DesktopService
from test_upg6_native_config import config_value, save_config
from test_upg6_native_backend import wait_snapshot


def database_facts(root):
    database = next((root / "native/tasks").glob("*/authority-v05.sqlite3"))
    with sqlite3.connect(database) as db:
        db.row_factory = sqlite3.Row
        return {table: [dict(row) for row in db.execute("SELECT * FROM " + table)]
                for table in ("native_checks", "native_reviews", "reservations", "native_receipts")}


@pytest.mark.parametrize("scenario", ["normal", "stale_projection", "changed_source", "new_check", "acceptance_error"])
def test_completed_check_pending_review_resumes_without_model_or_command_replay(tmp_path, scenario, monkeypatch):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "answer.txt").write_text("old\n", encoding="utf-8")
    checker = ("from pathlib import Path\n"
               "p=Path('check-count.txt')\n"
               "p.write_text(str(int(p.read_text())+1) if p.exists() else '1')\n"
               "assert Path('answer.txt').read_text() == 'ready\\n'\n")
    (workspace / "checks.py").write_text(checker, encoding="utf-8")
    requests = []
    class Fixture(BaseHTTPRequestHandler):
        def do_POST(self):
            requests.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            name, args = [("apply_patch", dict(op="replace", path="answer.txt", content="ready\n")),
                          ("propose_finish", dict(rationale="The answer now reads ready."))][len(requests)-1]
            raw = json.dumps(dict(choices=[dict(message=dict(role="assistant", content="",
                tool_calls=[dict(id="fixture-"+str(len(requests)), type="function",
                    function=dict(name=name, arguments=json.dumps(args)))]), finish_reason="tool_calls")],
                usage=dict(prompt_tokens=10, completion_tokens=10, total_tokens=20))).encode()
            self.send_response(200); self.send_header("Content-Length", str(len(raw)))
            self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(raw)
        def log_message(self, *_): pass
    server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
    worker = threading.Thread(target=server.serve_forever, daemon=True); worker.start()
    observed = {}
    try:
        value = config_value(workspace, f"http://127.0.0.1:{server.server_port}/v1")
        value.update(task_max_turns=4, capabilities=["read", "write", "command"])
        value["tool_effects"].update(apply_patch="RECONCILABLE_WRITE", run_tests="NON_IDEMPOTENT_COMMAND", run_command="NON_IDEMPOTENT_COMMAND")
        value["commands"] = dict(enabled=True, executables=[dict(alias="python", path=sys.executable)], max_timeout_s=30)
        profile = tmp_path / "permission.json"
        profile.write_text(json.dumps(dict(policy_version="v2", rules=[dict(capabilities=["read", "write", "command"], authorization="allow")])), encoding="utf-8")
        value["permission_profile"] = str(profile)
        config = save_config(tmp_path, value)
        def open_service():
            return DesktopService(state_root=tmp_path / "service", backend=load_native_backend(config, tmp_path / "native"))
        with open_service() as service:
            prompt = ('Replace answer.txt with ready and a newline, then propose completion.\n'
                      'file paths: ["answer.txt"]\ncheck command: ["python","-B","checks.py"]\nexpected exit: 0\n'
                      'content assertion: ' + json.dumps([dict(assertion_id="IA-1", criterion_ids=["CHECK-1"],
                          kind="forbidden_text", params=dict(path="answer.txt", pattern="old"), description="remove old answer")]))
            assert service.handle(dict(requestId="fixture-start", method="workbench.start", payload=dict(workspacePath=str(workspace), prompt=prompt)))["ok"]
            draft = wait_snapshot(service, lambda s: bool(s.get("pendingDraft")))["pendingDraft"]
            assert service.handle(dict(requestId="fixture-confirm", method="workbench.confirmDraft", payload=dict(draftId=draft["draftId"],digest=draft["digest"],displayBinding=draft["confirmationBinding"],decision="accept")))["ok"]
            approval = wait_snapshot(service, lambda s: bool(s.get("pendingApprovals")))["pendingApprovals"][0]
            waiting_projection = service.handle(dict(requestId="waiting-snapshot",method="workbench.snapshot",payload={}))["result"]
            assert approval["invocationId"].startswith("verification-")
            assert service.handle(dict(requestId="fixture-exact", method="workbench.approve",payload=dict(requestId=approval["requestId"],decision="allow")))["ok"]
            checked = wait_snapshot(service, lambda s: (s.get("verification") or {}).get("state")=="EVIDENCE_RECORDED")
            assert checked["pendingReviews"] and checked["verification"]["checks"][0]["satisfied"]
            assert checked["header"]["verdict"]=="UNKNOWN"
            observed["before_close"] = checked
            before = database_facts(tmp_path)
            assert len(before["native_checks"])==1 and len(requests)==2
            assert (workspace/"check-count.txt").read_text()=="1"
            if scenario=="new_check":
                wait_snapshot(service, lambda s: not service.backend._busy)
                assert service.handle(dict(requestId="new-verification",method="workbench.verify",payload={}))["ok"]
                second=wait_snapshot(service,lambda s: bool(s["pendingApprovals"]) and (s.get("verification") or {}).get("request_id")=="new-verification")
                second_invocation=second["verification"]["checks"][0]["invocation_id"]
        if scenario=="stale_projection":
            projection=tmp_path/"native/projection.json"
            saved=json.loads(projection.read_text(encoding="utf-8"))
            saved["snapshot"]["verification"]=waiting_projection["verification"]
            projection.write_text(json.dumps(saved),encoding="utf-8")
        elif scenario=="changed_source":
            (workspace/"answer.txt").write_text("old\n",encoding="utf-8")
        elif scenario=="acceptance_error":
            from zonghe_runtime.runtime.native_verification import NativeVerificationDispatcher
            original_run=NativeVerificationDispatcher.run
            failed=[]
            def one_failed_refresh(dispatcher,request_id,*,completed_only=False):
                if completed_only and not failed:
                    failed.append(True)
                    current=dispatcher.session.core.acceptance_status
                    def unavailable():
                        error=ValueError("controlled acceptance dependency failure")
                        error.code="CORE_ACCEPTANCE_UNAVAILABLE"
                        raise error
                    dispatcher.session.core.acceptance_status=unavailable
                    try:return original_run(dispatcher,request_id,completed_only=True)
                    finally:dispatcher.session.core.acceptance_status=current
                return original_run(dispatcher,request_id,completed_only=completed_only)
            monkeypatch.setattr(NativeVerificationDispatcher,"run",one_failed_refresh)
        with open_service() as restored:
            state = restored.handle(dict(requestId="snapshot",method="workbench.snapshot",payload={}))["result"]
            observed["after_restart"] = state
            assert state["header"]["recoveryRequired"]
            assert state["pendingReviews"][0]["reviewId"]==checked["pendingReviews"][0]["reviewId"]
            ack = restored.handle(dict(requestId="recover-review",method="workbench.control",payload=dict(verb="resume")))
            observed["resume_ack"] = ack
            assert ack["ok"], ack
            resumed = wait_snapshot(restored, lambda s: not restored.backend._busy)
            if scenario in {"acceptance_error","changed_source"}:
                assert resumed["header"]["recoveryRequired"]
                expected="CORE_ACCEPTANCE_UNAVAILABLE" if scenario=="acceptance_error" else "CORE_MUTATION_CURRENT_CHANGED"
                assert resumed["availability"]["reason"]==expected
                assert resumed["header"]["verdict"]=="UNKNOWN" and resumed["criteria"]==[]
                assert "acceptance" not in resumed["verification"]
                if scenario=="acceptance_error":
                    assert restored.handle(dict(requestId="retry-current-acceptance",method="workbench.control",payload=dict(verb="resume")))["ok"]
                    resumed=wait_snapshot(restored,lambda s: not restored.backend._busy and not s["header"].get("recoveryRequired"))
            else: assert not resumed["header"].get("recoveryRequired")
            observed["resumed"] = resumed
            assert resumed["header"]["runId"]==checked["header"]["runId"]
            assert resumed["header"]["verdict"]=="UNKNOWN" and not resumed["header"].get("userConfirmed")
            assert resumed["pendingReviews"][0]["reviewId"]==checked["pendingReviews"][0]["reviewId"]
            if scenario=="new_check":
                assert resumed["verification"]["state"]=="WAITING_FOR_APPROVAL"
                assert resumed["verification"]["checks"][0]["invocation_id"]==second_invocation
            elif scenario!="changed_source":
                assert resumed["verification"]["checks"][0]["evidence_id"]==checked["verification"]["checks"][0]["evidence_id"]
                # A hot pause/resume must also stay out of the model loop.
                assert restored.handle(dict(requestId="pause-review",method="workbench.control",payload=dict(verb="pause")))["ok"]
                wait_snapshot(restored,lambda s: s["header"]["execution"]=="PAUSED" and not restored.backend._busy)
                assert restored.handle(dict(requestId="hot-resume-review",method="workbench.control",payload=dict(verb="resume")))["ok"]
                refreshed=wait_snapshot(restored,lambda s: not restored.backend._busy and not s["header"].get("recoveryRequired"))
                assert refreshed["header"]["verdict"]=="UNKNOWN"
                assert refreshed["availability"]["state"]=="available"
            after = database_facts(tmp_path); observed["database_after"] = after
            assert after["native_checks"]==before["native_checks"]
            assert after["native_reviews"]==before["native_reviews"]
            if scenario!="new_check": assert after["reservations"]==before["reservations"]
            assert len(requests)==2 and (workspace/"check-count.txt").read_text()=="1"
            assert all(json.loads(row["payload"])["state"]=="PENDING" for row in after["native_reviews"])
    finally:
        server.shutdown();server.server_close();worker.join(2)
        target = os.environ.get("OVERNIGHT03_EVIDENCE")
        if target:
            destination=Path(target+"-"+scenario);destination.mkdir(parents=True,exist_ok=False)
            (destination/"observed.json").write_text(json.dumps(observed,indent=2,ensure_ascii=False),encoding="utf-8")
            shutil.copytree(tmp_path,destination/"bundle")


@pytest.mark.parametrize("damage", ["missing", "invalid_json", "unknown", "prepared_row", "empty_checks", "missing_evidence", "stale_owner", "row_owner"])
def test_completed_only_refuses_incomplete_checkpoint_before_any_demand_or_dispatch(tmp_path, damage):
    from zonghe_runtime.runtime.native_verification import NativeVerificationDispatcher, VerificationRefused
    calls=[]
    def forbidden(*args,**kwargs):
        calls.append("unexpected Core/dispatch call")
        raise AssertionError(calls)
    core=SimpleNamespace(authority_revision=1,holder="owner",owner_epoch=1,engine_generation=1,
        request_verification=forbidden,acceptance_status=forbidden)
    session=SimpleNamespace(run_id="run",core=core,_require_owner_thread=lambda:None)
    dispatcher=object.__new__(NativeVerificationDispatcher);dispatcher.session=session;dispatcher.root=tmp_path
    row=dict(task_id="task",workspace_id="workspace",authority_digest="authority",**dispatcher._binding(),
        state="EVIDENCE_RECORDED",evidence_id="evidence",idempotency_key="checked",demand_id="demand",invocation_id="check",
        reservation_id="reservation",stdout_artifact_id="stdout",stderr_artifact_id="stderr",exit_code=0,status="SUCCEEDED",
        capture_complete=True,satisfied=True,reason=None,verification_source="HOST_ATTESTED",execution_binding={},checker_identity="0"*64,snapshot=[],artifacts=[])
    row["demand"]=dict(dispatcher._binding(),invocation_id="check",demand_id="demand")
    checkpoint=dict(request_id="complete",binding=dispatcher._binding(),state="EVIDENCE_RECORDED",checks=[row])
    path=dispatcher._path("complete")
    if damage=="unknown":checkpoint["state"]="OUTCOME_UNKNOWN"
    elif damage=="prepared_row":row["state"]="PREPARED"
    elif damage=="empty_checks":checkpoint["checks"]=[]
    elif damage=="missing_evidence":row.pop("evidence_id")
    elif damage=="stale_owner":checkpoint["binding"]["owner_epoch"]=2
    elif damage=="row_owner":row["owner_epoch"]=2
    if damage!="missing":path.write_text("{" if damage=="invalid_json" else json.dumps(checkpoint),encoding="utf-8")
    with pytest.raises((VerificationRefused,ValueError)):
        dispatcher.run("complete",completed_only=True)
    assert calls==[]
