"""Actual Desktop/Core/Broker file read, changes and exact-approved rollback."""
import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import threading
import time

import pytest

from zonghe_runtime.desktop.native_config import load_native_backend
from zonghe_runtime.desktop.service import DesktopService
from test_upg6_native_config import config_value, save_config
from test_upg6_native_backend import wait_snapshot


def call(service, identifier, method, payload=None):
    reply=service.handle(dict(requestId=identifier,method="workbench."+method,payload=payload or {}))
    assert reply["ok"],reply
    return reply["result"]


def query(service, method):
    for index in range(100):
        result=call(service,method+str(index),method)
        if result.get("reason")!="INSPECTION_PENDING":return result
        time.sleep(.05)
    raise AssertionError("inspector did not settle")


def edit_start_diagnostic(service, snapshot, http_calls):
    header = snapshot["header"]
    task = service.backend._tasks.get(header["taskId"], {})
    termination = task.get("termination", {})
    return {
        "execution": header["execution"],
        "run_id": header["runId"],
        "termination_reason": header.get("terminationReason"),
        "availability_reason": snapshot["availability"]["reason"],
        "http_calls": http_calls,
        "exception_type": termination.get("exceptionType"),
        "traceback_tail": [
            Path(frame).name for frame in termination.get("tracebackFrames", [])[-6:]
        ],
    }


@pytest.fixture
def edited_task(tmp_path,request):
    workspace=tmp_path/"workspace";workspace.mkdir()
    before=b"user\r\nwork\n\x00"
    (workspace/"answer.txt").write_bytes(before)
    partial=getattr(request,"param",None)=="catalogue"
    if partial:(workspace/".git").mkdir()
    calls=[]
    class Fixture(BaseHTTPRequestHandler):
        def do_POST(self):
            calls.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            if len(calls)==1 and not partial:
                message=dict(role="assistant",content=None,tool_calls=[dict(id="edit",type="function",
                    function=dict(name="apply_patch",arguments=json.dumps(dict(op="replace",path="answer.txt",content="ready\n"))))])
                reason="tool_calls"
            else:message=dict(role="assistant",content="The edited file awaits review.");reason="stop"
            raw=json.dumps(dict(choices=[dict(message=message,finish_reason=reason)],
                usage=dict(prompt_tokens=8,completion_tokens=4,total_tokens=12))).encode()
            self.send_response(200);self.send_header("Content-Length",str(len(raw)))
            self.send_header("Content-Type","application/json");self.end_headers();self.wfile.write(raw)
        def log_message(self,*_):pass
    server=ThreadingHTTPServer(("127.0.0.1",0),Fixture)
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    value=config_value(workspace,f"http://127.0.0.1:{server.server_port}/v1")
    value["capabilities"]=["read","write"]
    value["tool_effects"].update(apply_patch="RECONCILABLE_WRITE",list_tree="PURE_READ")
    overrun=getattr(request,"param",None) is True
    if overrun:value["tool_call_bounds"]["output_bytes"]=32
    configuration=save_config(tmp_path,value)
    def open_service():
        return DesktopService(state_root=tmp_path/"service",backend=load_native_backend(configuration,tmp_path/"native"))
    service=open_service()
    try:
        prompt='请只读查看工作区。' if partial else '请修改 answer.txt。\n文件范围：["answer.txt"]'
        call(service,"edit-task","start",dict(workspacePath=str(workspace),prompt=prompt))
        ended=wait_snapshot(service,lambda s:s["header"]["responseEnded"] or s["header"]["execution"] in {"UNKNOWN","FINISHED","BLOCKED"})
        if not overrun:
            assert ended["header"]["responseEnded"], edit_start_diagnostic(service, ended, len(calls))
        expected_bytes = before if partial else b"ready\n"
        assert (workspace / "answer.txt").read_bytes() == expected_bytes, edit_start_diagnostic(
            service, ended, len(calls)
        )
        assert len(calls)==(1 if overrun or partial else 2) and ended["header"]["verdict"]=="UNKNOWN"
        yield service,open_service,workspace,before,calls
    finally:
        service.close();server.shutdown();server.server_close();thread.join(2)


def test_read_changes_and_rollback_are_original_bytes_and_core_approved(edited_task):
    service,_,workspace,before,calls=edited_task
    files=query(service,"files")
    assert files["available"] and files["items"]==[dict(path="answer.txt",readable=True,source="workspace")],files
    changes=query(service,"changes")
    assert changes["available"] and changes["items"][0]["state"]=="APPLIED",changes
    assert len(changes["items"][0]["beforeSha"])==64
    ack=call(service,"read-answer","readFile",dict(path="answer.txt"))
    assert ack["accepted"] and ack["applied"] is False
    read=wait_snapshot(service,lambda s:(s.get("fileRead") or {}).get("state") in {"READABLE","REFUSED","UNKNOWN"})
    assert read["fileRead"]["state"]=="READABLE",read
    page=call(service,"page-answer","readArtifact",dict(artifactId=read["fileRead"]["artifactId"]))
    assert base64.b64decode(page["content_base64"])==b"ready\n"
    plan=query(service,"rollbackPreview")
    assert plan["state"]=="READY" and plan["paths"]==["answer.txt"],plan
    assert (workspace/"answer.txt").read_bytes()==b"ready\n"  # Preview changes nothing.
    ack=call(service,"restore-answer","rollback",dict(planId=plan["planId"],digest=plan["digest"]))
    assert ack["applied"] is False
    waiting=wait_snapshot(service,lambda s:(s.get("rollback") or {}).get("state") in {"WAITING_FOR_APPROVAL","REFUSED","UNKNOWN"})
    assert waiting["rollback"]["state"]=="WAITING_FOR_APPROVAL" and waiting["pendingApprovals"],waiting
    assert (workspace/"answer.txt").read_bytes()==b"ready\n"
    approval=waiting["pendingApprovals"][0]
    call(service,"approve-restore","approve",dict(requestId=approval["requestId"],decision="allow"))
    final=wait_snapshot(service,lambda s:(s.get("rollback") or {}).get("state") in {"APPLIED","PARTIAL","REFUSED","UNKNOWN"})
    assert final["rollback"]["state"]=="APPLIED",final
    assert (workspace/"answer.txt").read_bytes()==before and len(calls)==2
    assert final["header"]["verdict"]=="UNKNOWN"
    assert query(service,"rollbackPreview")["state"]=="EMPTY"


def test_changed_current_hash_refuses_an_approved_old_plan(edited_task, monkeypatch):
    service,_,workspace,_,calls=edited_task
    backend = service.backend
    publish = backend._perform_inspector_query
    published = threading.Event()
    resume_owner = threading.Event()

    def hold_owner_after_publication(job):
        publish(job)
        if job[1][1] == "rollbackPreview":
            published.set()
            resume_owner.wait(timeout=10)

    monkeypatch.setattr(backend, "_perform_inspector_query", hold_owner_after_publication)
    try:
        plan=query(service,"rollbackPreview")
        assert published.wait(timeout=10)
        call(service,"restore-conflict","rollback",dict(planId=plan["planId"],digest=plan["digest"]))
    finally:
        resume_owner.set()
    waiting=wait_snapshot(service,lambda s:bool(s["pendingApprovals"]) or (s.get("rollback") or {}).get("state") in {"REFUSED","UNKNOWN"})
    assert waiting["pendingApprovals"],waiting
    (workspace/"answer.txt").write_bytes(b"new user work")
    call(service,"approve-conflict","approve",dict(requestId=waiting["pendingApprovals"][0]["requestId"],decision="allow"))
    final=wait_snapshot(service,lambda s:(s.get("rollback") or {}).get("state") in {"REFUSED","UNKNOWN"})
    assert final["rollback"]["state"]=="REFUSED" and (workspace/"answer.txt").read_bytes()==b"new user work",final
    assert query(service,"rollbackPreview")["state"]=="CONFLICT" and len(calls)==2


def test_pending_rollback_restart_resumes_original_approval_without_model_replay(edited_task):
    service,open_service,workspace,before,calls=edited_task
    plan=query(service,"rollbackPreview")
    call(service,"restore-restart","rollback",dict(planId=plan["planId"],digest=plan["digest"]))
    waiting=wait_snapshot(service,lambda s:bool(s["pendingApprovals"]) or (s.get("rollback") or {}).get("state") in {"REFUSED","UNKNOWN"})
    assert waiting["pendingApprovals"],waiting
    service.close()
    with open_service() as restarted:
        assert (workspace/"answer.txt").read_bytes()==b"ready\n" and len(calls)==2
        call(restarted,"approve-restarted","approve",dict(requestId=waiting["pendingApprovals"][0]["requestId"],decision="allow"))
        final=wait_snapshot(restarted,lambda s:(s.get("rollback") or {}).get("state") in {"APPLIED","PARTIAL","REFUSED","UNKNOWN"})
        assert final["rollback"]["state"]=="APPLIED",final
        assert (workspace/"answer.txt").read_bytes()==before and len(calls)==2


@pytest.mark.parametrize("edited_task",[True],indirect=True)
def test_known_effect_overrun_keeps_known_change_and_stops_new_requests(edited_task):
    service,_,workspace,_,calls=edited_task
    changes=query(service,"changes")
    assert changes["available"] and changes["items"][0]["state"]=="APPLIED",changes
    files = query(service, "files")
    assert not files["available"] and files["reason"] == "INSPECTOR_UNAVAILABLE"
    plan = query(service, "rollbackPreview")
    assert not plan["available"] and plan["state"] == "UNAVAILABLE"
    snapshot = call(service, "read-overrun-state", "snapshot")
    assert snapshot["header"]["terminationReason"] == "BUDGET_OVERRUN"
    assert snapshot["header"]["verdict"] == "UNKNOWN"
    assert (workspace/"answer.txt").read_bytes()==b"ready\n" and len(calls)==1


@pytest.mark.parametrize("edited_task",["catalogue"],indirect=True)
def test_scope_filtered_catalogue_preserves_known_prefix_and_marks_partial(edited_task):
    service,_,_,_,calls=edited_task
    files=query(service,"files")
    assert files["available"] and files["truncated"],files
    assert files["items"]==[dict(path="answer.txt",readable=True,source="workspace")],files
    assert files["reason"]=="PARTIAL_WORKSPACE_LIST" and len(calls)==1
    assert call(service,"catalogue-state","snapshot")["header"]["verdict"]=="UNKNOWN"
