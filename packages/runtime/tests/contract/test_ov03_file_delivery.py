"""Real Core/DesktopService, isolated workspace, deterministic synthetic Provider.

After-bytes are produced ONLY by the ordinary native apply_patch tool. Direct
writes below are deliberately labeled external changes or pre-task fixtures.
"""
import base64
from dataclasses import replace
import hashlib
import json
import os
import sqlite3
from pathlib import Path
from uuid import uuid4

import pytest

from test_ov02_runtime_truth import configuration, call, wait
from zonghe_runtime.desktop.backend import NativeDesktopBackend
from zonghe_runtime.desktop.contracts import validate_request, RequestError
from zonghe_runtime.desktop.service import DesktopService
from zonghe_runtime.runtime.provider_transport import HttpResponse


def evidence(name, value):
    destination = os.environ.get("OV03_EVIDENCE_DIR")
    if destination:
        path = Path(destination); path.mkdir(parents=True, exist_ok=True)
        with (path / (name + "-" + uuid4().hex[:10] + ".json")).open("x", encoding="utf-8") as out:
            json.dump(value, out, ensure_ascii=False, indent=2)


def setup_task(tmp_path, monkeypatch, operations, *, narration="The file is ready.", before=None):
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    config, workspace, transport = configuration(tmp_path)
    if before:
        for name, data in before.items():
            (workspace/name).write_bytes(data)  # pre-task initial state, never after evidence
    replies = list(operations)
    def send(request, *, timeout_s):
        transport.calls += 1
        if replies:
            op = replies.pop(0)
            message = dict(role="assistant", content=None, tool_calls=[dict(id="call-"+str(transport.calls), type="function",
                function=dict(name=op.get("_tool", "apply_patch"), arguments=json.dumps({k:v for k,v in op.items() if k != "_tool"})))])
            reason = "tool_calls"
        else:
            message = dict(role="assistant", content=narration); reason = "stop"
        return HttpResponse(200, {}, json.dumps(dict(choices=[dict(message=message, finish_reason=reason)],
            usage=dict(prompt_tokens=8, completion_tokens=4, total_tokens=12))).encode())
    monkeypatch.setattr(transport, "send", send)
    config = replace(config, capabilities=("read", "write"), tool_effects=(("read_file", "PURE_READ"), ("apply_patch", "RECONCILABLE_WRITE")))
    backend = NativeDesktopBackend(config)
    service = DesktopService(state_root=tmp_path/"service", backend=backend)
    names = list(dict.fromkeys(o["path"] for o in operations)) or ["hello.py"]
    prompt = "请创建或修改文件。\n文件范围：" + json.dumps(names)
    result = call(service, "workbench.start", dict(workspacePath=str(workspace), prompt=prompt), "ov03-start")
    assert result["ok"], result
    snap = wait(service, backend)
    return service, backend, workspace, transport, config, snap


def fixture_core_facts(config):
    """Read-only evidence from this NEW test fixture; never authority for dispatch."""
    database, = (config.state_root/"tasks").rglob("authority-v05.sqlite3")
    with sqlite3.connect(database.as_uri()+"?mode=ro", uri=True) as db:
        db.execute("PRAGMA query_only=ON")
        result = dict(formalCounts={table:db.execute("SELECT COUNT(*) FROM "+table).fetchone()[0]
            for table in ("native_demands", "native_checks", "native_reviews", "native_receipts", "native_obligation_results")})
        result["effects"] = [dict(invocationId=i,runId=r,reservationId=b,settled=bool(s),binding=json.loads(c))
            for i,r,b,c,s in db.execute("SELECT invocation_id,run_id,reservation_id,content,settled FROM effect_bindings")]
        result["usage"] = [dict(reservationId=i,runId=r,started=bool(s),settlement=json.loads(c) if c else None)
            for i,r,s,c in db.execute("SELECT reservation_id,run_id,started,settlement FROM reservations")]
        result["admission"] = [dict(zip(("taskId","workspaceId","revision","generation","capabilities"), row))
            for row in db.execute("SELECT task_id,workspace_id,revision,generation,capabilities FROM tasks")]
    result["journal"] = [json.loads(p.read_bytes()) for p in (config.state_root/"tasks").rglob("native-edit-journal.json")]
    return result


def preview(service, backend, file_ref, request_id="preview"):
    reply = call(service, "workbench.fileAction", dict(fileRef=file_ref, action="PREVIEW"), request_id)
    assert reply["ok"], reply
    snap = wait(service, backend)
    return reply, snap, reply["result"] if reply["result"]["state"] != "QUEUED" else snap["fileAction"]


def test_real_create_delivery_and_plaintext_preview(tmp_path, monkeypatch):
    body = "print('hello from authorized Runtime')\n"
    service, backend, workspace, transport, config, snap = setup_task(tmp_path, monkeypatch,
        [dict(op="create", path="hello.py", content=body)])
    try:
        assert (workspace/"hello.py").read_bytes() == body.encode()
        outcome = snap["outcome"]
        assert outcome["delivery"]["state"] == "SETTLED_FILES", "RED: a real settled native CREATE is invisible"
        change, = outcome["delivery"]["changes"]
        assert change["operation"] == "CREATE" and change["settlement"] == "SETTLED_KNOWN"
        assert change["relativePath"] == "hello.py" and change["afterSha256"] == hashlib.sha256(body.encode()).hexdigest()
        assert change["currentObservation"] == "MATCHES_SETTLED" and change["fileRef"]
        assert change["capabilities"] == dict(preview=True, reveal=False, openInViewer=False)
        assert change["invocationIds"] and change["settlementRefs"] and change["sourceRefs"]
        checks, human, acceptance = outcome["checks"], outcome["humanReview"], outcome["coreAcceptance"]
        core_before = fixture_core_facts(config)
        ack, after, action = preview(service, backend, change["fileRef"])
        assert ack["result"]["state"] == "READABLE"
        assert action["state"] == "READABLE", action
        assert action["fileRead"]["previewStatus"] == "COMPLETE"
        assert action["fileRead"]["content"] == body
        assert after["outcome"]["checks"] == checks and after["outcome"]["humanReview"] == human
        assert after["outcome"]["coreAcceptance"] == acceptance
        assert transport.calls == 2
        core_after = fixture_core_facts(config)
        assert core_before["formalCounts"] == core_after["formalCounts"]
        raw_id = action["fileRead"]["artifactId"]
        blocked = call(service, "workbench.readArtifact", dict(artifactId=raw_id), "raw-preview-bypass")
        assert blocked.get("error", {}).get("code") == "PREVIEW_REVALIDATION_REQUIRED", blocked
        start = next((config.state_root/"start-queue").glob("*.json"))
        record = json.loads(start.read_text(encoding="utf-8"))
        evidence("create-preview", dict(evidenceClass="REAL_CORE_REAL_RUNTIME_SYNTHETIC_PROVIDER_NO_NETWORK",
            snapshot=snap, afterPreview=after, exactBytesBase64=base64.b64encode((workspace/"hello.py").read_bytes()).decode(),
            workspace=str(workspace), startFacts=record.get("outcome_facts"), rawBypass=blocked, providerCalls=transport.calls,
            coreBeforePreview=core_before,coreAfterPreview=core_after))
        assert "content" not in call(service, "workbench.snapshot")["result"]["fileAction"]["fileRead"]
    finally:
        service.close()


def test_no_effect_model_claim_does_not_issue_file_ref(tmp_path, monkeypatch):
    service, backend, workspace, transport, _, snap = setup_task(tmp_path, monkeypatch, [], narration="Created hello.py successfully.")
    try:
        assert snap["outcome"]["delivery"]["changes"] == []
        assert snap["outcome"]["delivery"]["state"] == "NO_PROVEN_FILES"
        assert not list(workspace.iterdir()) and transport.calls == 1
        bad = call(service, "workbench.fileAction", dict(fileRef="file-ref-forged", action="PREVIEW"), "forged")
        assert bad.get("error", {}).get("code") == "FILE_REF_INVALID", bad
    finally:
        service.close()


@pytest.mark.parametrize("mutation", ["external", "missing", "same-bytes-replaced"])
def test_external_changes_preserve_settlement_and_refuse_preview(tmp_path, monkeypatch, mutation):
    body = "print('settled')\n"
    service, backend, workspace, _, _, snap = setup_task(tmp_path, monkeypatch, [dict(op="create", path="hello.py", content=body)])
    try:
        change, = snap["outcome"]["delivery"]["changes"]
        target = workspace/"hello.py"
        if mutation == "external": target.write_text("external bytes", encoding="utf-8")
        elif mutation == "missing": target.unlink()
        else:
            replacement = workspace/"replacement"; replacement.write_bytes(body.encode()); os.replace(replacement, target)
        _, after, action = preview(service, backend, change["fileRef"])
        assert action["state"] == "REFUSED" and action["fileRead"]["previewStatus"] == "STALE", action
        current, = after["outcome"]["delivery"]["changes"]
        assert current["afterSha256"] == change["afterSha256"] and current["settlement"] == "SETTLED_KNOWN"
        assert current["currentObservation"] == ("MISSING" if mutation == "missing" else "CHANGED")
        assert not current["capabilities"]["preview"]
        evidence(mutation, dict(original=change, after=after, action=action))
    finally:
        service.close()


@pytest.mark.parametrize("operations,before,operation", [
    ([dict(op="replace",path="hello.py",content="new")], {"hello.py":b"old"}, "MODIFY"),
    ([dict(op="replace",path="hello.py",content="same")], {"hello.py":b"same"}, "UNCHANGED"),
    ([dict(op="create",path="hello.py",content="first"),dict(op="replace",path="hello.py",content="last")], None, "CREATE"),
])
def test_real_net_path_change_types(tmp_path, monkeypatch, operations, before, operation):
    service, backend, workspace, _, _, snap = setup_task(tmp_path, monkeypatch, operations, before=before)
    try:
        evidence("net-observed-"+operation.lower(),dict(snapshot=snap))
        change, = snap["outcome"]["delivery"]["changes"]
        assert change["operation"] == operation and change["settlement"] == "SETTLED_KNOWN", change
        assert len(change["invocationIds"]) == len(operations)
        if not (workspace/"hello.py").exists(): assert change["fileRef"] is None and not change["capabilities"]["preview"]
        evidence("net-"+operation.lower(), dict(snapshot=snap))
    finally:
        service.close()


@pytest.mark.parametrize("operations,before,pre_delete", [
    ([dict(op="delete", path="hello.py")], {"hello.py": b"old"}, b"old"),
    ([dict(op="create", path="hello.py", content="first"), dict(op="delete", path="hello.py")],
     None, b"first"),
], ids=["delete-existing", "create-then-delete"])
def test_exact_approved_delete_without_proven_core_settlement_stays_unknown(
    tmp_path, monkeypatch, operations, before, pre_delete,
):
    service, backend, workspace, transport, config, queued = setup_task(
        tmp_path, monkeypatch, operations, before=before,
    )
    try:
        target = workspace / "hello.py"
        assert target.read_bytes() == pre_delete
        assert queued["header"]["execution"] == "WAITING_FOR_APPROVAL"
        ticket, = queued["pendingApprovals"]
        assert ticket["toolId"] == "apply_patch" and ticket["argsDigest"] and ticket["invocationId"]
        answer = call(
            service, "workbench.approve", dict(requestId=ticket["requestId"], decision="allow"),
            "delete-approval",
        )
        assert answer["ok"], answer

        snapshot = wait(service, backend)
        assert not target.exists()
        assert transport.calls == len(operations)
        assert snapshot["header"]["terminationReason"] == "CORE_SETTLEMENT_UNKNOWN_REQUIRES_REVIEW"
        assert snapshot["header"]["verdict"] == "UNKNOWN"
        assert not snapshot["header"]["responseEnded"]
        assert any(decision["state"] == "DECIDED" for decision in snapshot["approvalDecisions"])
        by_operation = {
            effect["binding"]["actual_args"]["op"]: effect["settled"]
            for effect in fixture_core_facts(config)["effects"]
        }
        assert by_operation == ({"delete": False} if before else {"create": True, "delete": False})
        # Absence on disk is observable. The ordinary ABI has no separate
        # deletion proof that can attribute absence to the authorized invocation.
        change, = snapshot["outcome"]["delivery"]["changes"]
        assert change["operation"] == "UNKNOWN"
        assert change["settlement"] == "UNAVAILABLE"
        assert change["fileRef"] is None
        assert "FILE_SOURCE_CHAIN_INCOMPLETE" in change["reasonCodes"]
    finally:
        service.close()


def test_read_only_task_keeps_typed_action_with_empty_journal(tmp_path, monkeypatch):
    service, _, _, _, _, snap = setup_task(tmp_path, monkeypatch,
        [dict(_tool="read_file", path="hello.py")], before={"hello.py":b"existing"})
    try:
        assert snap["outcome"]["lastCompletedAction"]["toolId"] == "read_file"
        assert snap["outcome"]["lastCompletedAction"]["settlement"] == "SETTLED_KNOWN"
        assert snap["outcome"]["delivery"]["changes"] == []
    finally: service.close()


def test_unsettled_nonread_start_keeps_file_coverage_partial(tmp_path, monkeypatch):
    from zonghe_runtime.runtime.log import Actor, AttemptRef
    from zonghe_runtime.abi import RuntimeEventKind
    service, backend, _, _, _, snap = setup_task(tmp_path, monkeypatch,
        [dict(op="create", path="hello.py", content="known")])
    try:
        original = backend._facade.native_inspector_query
        def observe(request_id, kind):
            # Synthetic append-only crash frontier after a real native CREATE;
            # this is not represented as an executed command or a file effect.
            s=backend._facade._session
            s.log.append(actor=Actor.RUNTIME,kind=RuntimeEventKind.ACTION_PROPOSED,authority_epoch=s.authority_epoch,
                wall_time=1,attempt=AttemptRef(attempt_id="synthetic-command",invocation_id="synthetic-command",
                    tool_id="run_command",effect_class="NON_IDEMPOTENT_COMMAND",args_digest="d",phase="STARTED"))
            return original(request_id,kind)
        monkeypatch.setattr(backend._facade,"native_inspector_query",observe)
        assert call(service,"workbench.changes",request_id="partial-history")["ok"]
        current=wait(service,backend)
        assert current["outcome"]["delivery"]["coverage"] == "PARTIAL"
        assert current["outcome"]["delivery"]["state"] == "SETTLED_FILES"
        evidence("synthetic-unsettled-command-frontier",dict(evidenceClass="REAL_CREATE_SYNTHETIC_LOG_FRONTIER",snapshot=current))
    finally: service.close()


@pytest.mark.parametrize("payload", [
    dict(fileRef="C:\\file.py", action="PREVIEW"), dict(fileRef="../hello.py", action="PREVIEW"),
    dict(fileRef="https://example.invalid/", action="PREVIEW"),
    dict(fileRef="file-ref-x", action="PREVIEW", path="hello.py"),
    dict(fileRef="file-ref-x", folderRef="folder-ref-x", action="REVEAL"),
    dict(folderRef="folder-ref-x", action="PREVIEW"),
])
def test_file_action_schema_cannot_accept_a_path_or_ambiguous_ref(payload):
    with pytest.raises(RequestError):
        validate_request(dict(requestId="bad-schema", method="workbench.fileAction", payload=payload))


def test_direct_preview_response_body_is_not_durable_or_replayed(tmp_path):
    # Synthetic backend isolates the service response/persistence boundary; this
    # is not a Core/file-effect success test.
    class Backend:
        calls = 0
        def handle(self, request):
            self.calls += 1
            return dict(requestId=request.request_id, state="READABLE", reasonCode=None,
                fileRead=dict(previewStatus="COMPLETE", content="synthetic authorized completion"))
        def close(self): pass
    backend = Backend()
    with DesktopService(state_root=tmp_path/"service", backend=backend) as service:
        payload=dict(fileRef="file-ref-synthetic",action="PREVIEW")
        first=call(service,"workbench.fileAction",payload,"direct-body")
        assert first["result"]["fileRead"]["content"] == "synthetic authorized completion"
        duplicate=call(service,"workbench.fileAction",payload,"direct-body")
        assert "content" not in duplicate["result"]["fileRead"], "RED: preview body became a durable generic reply"
        saved=service.db.execute("SELECT response FROM requests WHERE id='direct-body'").fetchone()[0]
        assert "synthetic authorized completion" not in saved and backend.calls == 1
