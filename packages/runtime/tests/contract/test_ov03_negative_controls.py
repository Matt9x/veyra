"""OV03 additional consumer controls; original OV02 evidence is never written.

All task effects below use real Core/DesktopService/Runtime and an offline
deterministic synthetic Provider. Pre-task fixture bytes and post-task external
changes are explicitly identified. Deny-only policy and I/O faults are labeled
synthetic controls, not evidence of a native Core authority amendment.
"""
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import subprocess
from uuid import uuid4

import pytest

from test_ov03_file_delivery import setup_task as _setup_task, preview
from test_ov02_runtime_truth import configuration, call, wait
from zonghe_runtime.desktop.backend import NativeDesktopBackend
from zonghe_runtime.desktop.service import DesktopService


EVIDENCE = Path(__file__).resolve().parents[2] / "work/ov03-file-delivery-01-20261024/negative-controls"
REAL = "REAL_CORE_REAL_RUNTIME_OFFLINE_SYNTHETIC_PROVIDER"


def setup_task(tmp_path, monkeypatch, operations, **kwargs):
    result = _setup_task(tmp_path, monkeypatch, operations, **kwargs)
    service, backend, workspace, transport, config, snapshot = result
    if snapshot.get("pendingDraft"):
        # The test acts as the user for this explicitly authorized disposable
        # task, using the displayed real draft identity and digest unchanged.
        draft = snapshot["pendingDraft"]
        confirmed = call(service, "workbench.confirmDraft",
                         dict(draftId=draft["draftId"], digest=draft["digest"],
                              displayBinding=draft["confirmationBinding"], decision="accept"),
                         "ov03-control-confirm-draft")
        assert confirmed["ok"], confirmed
        snapshot = wait(service, backend)
    return service, backend, workspace, transport, config, snapshot


def record(name, **values):
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    destination = EVIDENCE / (name + "-" + uuid4().hex[:12] + ".json")
    with destination.open("x", encoding="utf-8") as output:
        json.dump(dict(evidenceClass=REAL, **values), output, ensure_ascii=False, indent=2)


def change(snapshot):
    row, = snapshot["outcome"]["delivery"]["changes"]
    assert row["settlement"] == "SETTLED_KNOWN" and row["fileRef"], row
    return row


def not_delivered(snapshot):
    delivery = snapshot["outcome"]["delivery"]
    assert delivery["state"] != "SETTLED_FILES", delivery
    assert all(not row.get("fileRef") and row.get("settlement") != "SETTLED_KNOWN"
               for row in delivery["changes"]), delivery


def rejected(reply, snapshot=None):
    if not reply["ok"]:
        assert reply.get("error", {}).get("code") not in {None, "BACKEND_UNAVAILABLE", "OUTCOME_UNKNOWN"}, reply
        return
    result = reply.get("result") or {}
    action = result if result.get("state") in {"REFUSED", "UNAVAILABLE"} else (snapshot or {})["fileAction"]
    assert action["state"] in {"REFUSED", "UNAVAILABLE"}, action
    assert "content" not in (action.get("fileRead") or {}), action


def test_failed_create_cannot_turn_the_existing_fixture_into_delivery(tmp_path, monkeypatch):
    initial = b"pre-task fixture; no successful effect\n"
    service, backend, workspace, _, _, snap = setup_task(tmp_path, monkeypatch,
        [dict(op="create", path="hello.py", content="not written")], before={"hello.py": initial})
    try:
        assert (workspace / "hello.py").read_bytes() == initial
        not_delivered(snap)
        record("failed-create", snapshot=snap, preTaskFixtureSha256=hashlib.sha256(initial).hexdigest())
    finally:
        service.close()


def test_real_adapter_io_uncertainty_has_no_delivery_and_is_not_replayed(tmp_path, monkeypatch):
    original = Path.open
    failures = []

    def fail_final_create(path, mode="r", *args, **kwargs):
        # Fault only the ordinary adapter's final exclusive CREATE. Temporary
        # file creation already set mutation_started: the real adapter must
        # produce UNKNOWN, rather than this test fabricating a ToolOutcome.
        if path.name == "hello.py" and mode == "xb":
            failures.append(str(path))
            raise OSError("synthetic final-create I/O uncertainty")
        return original(path, mode, *args, **kwargs)

    monkeypatch.setattr(Path, "open", fail_final_create)
    service, backend, workspace, transport, config, snap = setup_task(tmp_path, monkeypatch,
        [dict(op="create", path="hello.py", content="must not be claimed")])
    try:
        assert failures and not (workspace / "hello.py").exists()
        not_delivered(snap)
        assert snap["header"]["terminationReason"] == "UNKNOWN_ACTION_REQUIRES_REVIEW", snap
        assert snap["outcome"]["lastCompletedAction"]["settlement"] != "SETTLED_KNOWN", snap
        journal_path, = (config.state_root / "tasks").glob("*/runtime/native-edit-journal.json")
        journal = json.loads(journal_path.read_text(encoding="utf-8"))
        row, = journal["body"]["records"]
        assert row["state"] == "UNKNOWN" and not row["confirmed"] and row["pendingInvocationId"]
        calls = transport.calls
    finally:
        service.close()
    failures_before = len(failures)
    with DesktopService(state_root=tmp_path / "service", backend=NativeDesktopBackend(config)) as reopened:
        restored = call(reopened, "workbench.snapshot")["result"]
        not_delivered(restored)
        assert transport.calls == calls and len(failures) == failures_before
        record("unknown-no-replay", faultInjection="Path.open final xb raises after ordinary adapter temp creation",
               coreAuthorityAmendment=False, original=snap, restored=restored, journal=journal, providerCalls=calls,
               nativeFinalCreateAttempts=failures_before)


def test_cross_task_and_workspace_ref_is_rejected(tmp_path, monkeypatch):
    left = tmp_path / "left"; left.mkdir()
    right = tmp_path / "right"; right.mkdir()
    first, first_backend, _, _, _, first_snap = setup_task(left, monkeypatch,
        [dict(op="create", path="hello.py", content="left task")])
    second, second_backend, _, _, _, second_snap = setup_task(right, monkeypatch,
        [dict(op="create", path="hello.py", content="right task")])
    try:
        foreign = change(first_snap)["fileRef"]
        assert change(second_snap)["fileRef"] != foreign
        reply = call(second, "workbench.fileAction", dict(fileRef=foreign, action="PREVIEW"), "foreign-ref")
        after = wait(second, second_backend)
        rejected(reply, after)
        record("cross-task-workspace", reply=reply, snapshot=after,
               firstTask=first_snap["outcome"]["identity"], secondTask=second_snap["outcome"]["identity"])
    finally:
        first.close(); second.close()


def test_forged_ref_never_falls_back_to_reading_a_path(tmp_path, monkeypatch):
    service, backend, _, _, _, snap = setup_task(tmp_path, monkeypatch,
        [dict(op="create", path="hello.py", content="host-generated only")])
    try:
        token = change(snap)["fileRef"]
        forged = token[:-1] + ("a" if token[-1] != "a" else "b")
        reply = call(service, "workbench.fileAction", dict(fileRef=forged, action="PREVIEW"), "forged-token")
        rejected(reply, wait(service, backend))
        record("forged-ref", reply=reply)
    finally:
        service.close()


@pytest.mark.parametrize("denial", ["read-scope", "private-host-path"])
def test_current_deny_policy_blocks_previously_issued_ref(tmp_path, monkeypatch, denial):
    service, backend, _, _, _, snap = setup_task(tmp_path, monkeypatch,
        [dict(op="create", path="hello.py", content="ordinary filename")])
    try:
        token = change(snap)["fileRef"]
        session = backend._facade._session
        current_policy = session._current_native_path_policy

        def tightened():
            original = current_policy()  # actual Core projection is still read on owner
            return replace(original, read_scopes=()) if denial == "read-scope" else replace(original, host_private_paths=("hello.py",))

        # Synthetic deny-only Host policy tightening. This DOES NOT establish a
        # Core-native authority amendment/revocation was exercised.
        monkeypatch.setattr(session, "_current_native_path_policy", tightened)
        _, after, action = preview(service, backend, token, request_id="deny-" + denial)
        assert action["state"] == "REFUSED" and action["fileRead"]["previewStatus"] == "DENIED", action
        assert not action["fileRead"].get("content")
        record("current-" + denial, faultInjection="deny-only NativePathPolicy derived from real current Core projection",
               coreAuthorityAmendment=False, before=snap, after=after)
    finally:
        service.close()


@pytest.mark.parametrize("path", [".env.synthetic", "../outside.py"])
def test_sensitive_and_traversal_writes_never_issue_file_ref(tmp_path, monkeypatch, path):
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    config, workspace, transport = configuration(tmp_path)
    backend = NativeDesktopBackend(config)
    with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
        # This negative control deliberately exercises the earliest legitimate
        # admission refusal, rather than requiring a forbidden draft to admit.
        reply = call(service, "workbench.start", dict(workspacePath=str(workspace),
                     prompt="请创建文件。\n文件范围：" + json.dumps([path])), "forbidden-target")
        expected = "DRAFT_PROTECTED_PATH" if path == ".env.synthetic" else "DRAFT_PATH_OUTSIDE_WORKSPACE"
        assert reply.get("error", {}).get("code") == expected, reply
        snap = call(service, "workbench.snapshot")["result"]
        assert not (snap.get("outcome") or {}).get("delivery", {}).get("changes")
        assert transport.calls == 0
        assert not (workspace / ".env.synthetic").exists() and not (workspace.parent / "outside.py").exists()
        record("sensitive-traversal", requestedPath=path, reply=reply, snapshot=snap, providerCalls=transport.calls,
               controlStage="DESKTOP_DRAFT_ADMISSION_BEFORE_CORE", coreTaskAdmitted=False)


def test_hardlink_added_after_settlement_refuses_preview(tmp_path, monkeypatch):
    service, backend, workspace, _, _, snap = setup_task(tmp_path, monkeypatch,
        [dict(op="create", path="hello.py", content="settled hardlink control")])
    try:
        token = change(snap)["fileRef"]
        os.link(workspace / "hello.py", workspace / "external-alias")  # deliberate external mutation
        _, after, action = preview(service, backend, token, request_id="hardlink")
        assert action["state"] == "REFUSED" and not action.get("fileRead", {}).get("content"), action
        assert after["outcome"]["delivery"]["changes"][0]["settlement"] == "SETTLED_KNOWN"
        record("hardlink", before=snap, after=after)
    finally:
        service.close()


def test_windows_junction_parent_replacement_refuses_preview(tmp_path, monkeypatch):
    if os.name != "nt":
        pytest.skip("Windows reparse consumer control")
    service, backend, workspace, _, _, snap = setup_task(tmp_path, monkeypatch,
        [dict(op="create", path="inner/hello.py", content="settled junction control")])
    try:
        token = change(snap)["fileRef"]
        external = tmp_path / "externally-relocated"
        (workspace / "inner").rename(external)  # deliberate external path replacement
        junction = subprocess.run(["cmd", "/c", "mklink", "/J", str(workspace / "inner"), str(external)], capture_output=True)
        assert junction.returncode == 0, junction.stderr.decode(errors="replace")
        _, after, action = preview(service, backend, token, request_id="junction")
        assert action["state"] == "REFUSED" and not action.get("fileRead", {}).get("content"), action
        record("junction-parent", before=snap, after=after)
    finally:
        service.close()


def test_reopen_invalidates_old_ref_and_query_reissues_without_replaying_effect(tmp_path, monkeypatch):
    body = "print('historic, no replay')\n"
    service, backend, workspace, transport, config, snap = setup_task(tmp_path, monkeypatch,
        [dict(op="create", path="hello.py", content=body)])
    old = change(snap)
    service.close()
    target = workspace / "hello.py"
    fingerprint = (target.stat().st_ino, target.stat().st_mtime_ns, target.read_bytes())
    calls = transport.calls
    backend = NativeDesktopBackend(config)
    with DesktopService(state_root=tmp_path / "service", backend=backend) as reopened:
        history = call(reopened, "workbench.snapshot")["result"]
        historical, = history["outcome"]["delivery"]["changes"]
        assert historical["settlement"] == "SETTLED_KNOWN" and historical["afterSha256"] == old["afterSha256"]
        assert not historical.get("fileRef") and not historical["capabilities"]["preview"]
        reply = call(reopened, "workbench.fileAction", dict(fileRef=old["fileRef"], action="PREVIEW"), "old-ref")
        rejected(reply, wait(reopened, backend))
        requested = call(reopened, "workbench.changes", request_id="refresh-historical-delivery")
        assert requested["ok"], requested
        refreshed = wait(reopened, backend)
        fresh = change(refreshed)
        assert fresh["fileRef"] != old["fileRef"] and fresh["afterSha256"] == old["afterSha256"]
        before_checks = (refreshed["outcome"]["checks"], refreshed["outcome"]["humanReview"], refreshed["outcome"]["coreAcceptance"])
        _, after, action = preview(reopened, backend, fresh["fileRef"], request_id="restored-ref")
        assert action["state"] == "READABLE" and action["fileRead"]["content"] == body
        assert (after["outcome"]["checks"], after["outcome"]["humanReview"], after["outcome"]["coreAcceptance"]) == before_checks
        assert transport.calls == calls
        assert (target.stat().st_ino, target.stat().st_mtime_ns, target.read_bytes()) == fingerprint
        record("reopen-ref-reissue", original=snap, historical=history, refreshed=refreshed, afterPreview=after,
               providerCallsBefore=calls, providerCallsAfter=transport.calls, fileFingerprintUnchanged=True)


def test_repeated_preview_request_id_cannot_reuse_old_body(tmp_path, monkeypatch):
    body = "print('old preview body')\n"
    service, backend, workspace, _, _, snap = setup_task(tmp_path, monkeypatch,
        [dict(op="create", path="hello.py", content=body)])
    try:
        token = change(snap)["fileRef"]
        first_ack, first, action = preview(service, backend, token, request_id="repeat-preview")
        assert action["fileRead"]["content"] == body
        (workspace / "hello.py").write_bytes(b"external replacement")  # deliberate external mutation
        read_adapter = backend._facade._session.broker.adapters["read_file"]
        read_attempts = len(read_adapter.invocations)
        reply = call(service, "workbench.fileAction", dict(fileRef=token, action="PREVIEW"), "repeat-preview")
        # A durable duplicate may retain terminal metadata, but the first
        # response's body is not a reusable receipt and must never redispatch.
        assert reply["ok"] and reply["requestId"] == first_ack["requestId"], reply
        assert "content" not in reply.get("result", {}).get("fileRead", {})
        assert len(read_adapter.invocations) == read_attempts
        assert body not in json.dumps(reply, ensure_ascii=False)
        _, after, current = preview(service, backend, token, request_id="new-preview-after-change")
        assert current["state"] == "REFUSED" and current["fileRead"]["previewStatus"] == "STALE", current
        assert not current["fileRead"].get("content")
        record("duplicate-preview-revalidated", first=first, reply=reply, after=after)
    finally:
        service.close()


@pytest.mark.parametrize("action,reason", [("OPEN_IN_VIEWER", "OPEN_MODE_UNSUPPORTED"), ("REVEAL", "REVEAL_REQUIRES_OS_QUALIFICATION")])
def test_execution_and_reveal_modes_do_not_accept_a_file_ref(tmp_path, monkeypatch, action, reason):
    service, backend, _, _, _, snap = setup_task(tmp_path, monkeypatch,
        [dict(op="create", path="hello.py", content="raise RuntimeError('must never execute')\n")])
    try:
        reply = call(service, "workbench.fileAction", dict(fileRef=change(snap)["fileRef"], action=action), "unsupported-" + action)
        after = wait(service, backend)
        rejected(reply, after)
        actual_reason = reply.get("error", {}).get("code") if not reply["ok"] else (reply.get("result", {}).get("reasonCode") or after["fileAction"]["reasonCode"])
        assert actual_reason == reason, (reply, after.get("fileAction"))
        record("mode-" + action.lower(), reply=reply, action=after.get("fileAction"))
    finally:
        service.close()


def test_invalidated_authority_identity_in_host_ref_is_refused(tmp_path, monkeypatch):
    service, backend, _, _, _, snap = setup_task(tmp_path, monkeypatch,
        [dict(op="create", path="hello.py", content="bound authority identity")])
    try:
        token = change(snap)["fileRef"]
        # Synthetic corruption of a Host token's identity, never a new Core
        # authority or a fabricated file effect. The owner compares its real
        # Core client's identity against this invalidated Host reference.
        backend._file_refs[token]["identity"]["authorityRevision"] += 1
        reply = call(service, "workbench.fileAction", dict(fileRef=token, action="PREVIEW"), "invalid-identity")
        after = wait(service, backend)
        rejected(reply, after)
        reason = reply.get("error", {}).get("code") if not reply["ok"] else after["fileAction"]["reasonCode"]
        assert reason == "FILE_REF_IDENTITY_MISMATCH", (reply, after.get("fileAction"))
        record("invalid-host-authority-identity", faultInjection="Host token authorityRevision altered; real current Core unchanged",
               coreAuthorityAmendment=False, reply=reply, snapshot=after)
    finally:
        service.close()


def test_ref_from_previous_task_in_same_workspace_is_rejected(tmp_path, monkeypatch):
    service, backend, workspace, _, _, snap = setup_task(tmp_path, monkeypatch,
        [dict(op="create", path="hello.py", content="previous task delivery")])
    try:
        token = change(snap)["fileRef"]
        previous_task = snap["outcome"]["identity"]["taskId"]
        started = call(service, "workbench.start", dict(workspacePath=str(workspace), prompt="请解释现有文件。\n文件范围：[\"hello.py\"]"), "independent-new-task")
        assert started["ok"], started
        current = wait(service, backend)
        assert current["outcome"]["identity"]["taskId"] != previous_task
        reply = call(service, "workbench.fileAction", dict(fileRef=token, action="PREVIEW"), "previous-task-ref")
        after = wait(service, backend)
        rejected(reply, after)
        assert reply.get("error", {}).get("code") == "FILE_REF_IDENTITY_MISMATCH", reply
        record("same-workspace-cross-task", original=snap, current=current, reply=reply)
    finally:
        service.close()


def test_binary_nul_is_not_rendered_as_plaintext(tmp_path, monkeypatch):
    body = "synthetic binary marker\x00must not render"
    service, backend, workspace, _, _, snap = setup_task(tmp_path, monkeypatch,
        [dict(op="create", path="hello.py", content=body)])
    try:
        assert (workspace / "hello.py").read_bytes() == body.encode()
        _, after, action = preview(service, backend, change(snap)["fileRef"], request_id="binary-preview")
        assert action["state"] == "REFUSED" and action["fileRead"]["previewStatus"] == "BINARY", action
        assert not action["fileRead"].get("content")
        assert after["outcome"]["checks"] == snap["outcome"]["checks"]
        assert after["outcome"]["humanReview"] == snap["outcome"]["humanReview"]
        record("binary-nul", before=snap, after=after)
    finally:
        service.close()


def test_truncated_trusted_read_is_explicit_and_never_complete(tmp_path, monkeypatch):
    body = "print('bounded preview')\n" * 8
    service, backend, _, _, _, snap = setup_task(tmp_path, monkeypatch,
        [dict(op="create", path="hello.py", content=body)])
    try:
        token = change(snap)["fileRef"]
        session = backend._facade._session
        current_policy = session._current_native_path_policy
        tightened = lambda: replace(current_policy(), max_output_bytes=192)
        monkeypatch.setattr(session, "_current_native_path_policy", tightened)
        # Native adapters retain the original bound factory at configuration;
        # fault the actual read seam too, rather than only the preview guard.
        monkeypatch.setattr(session.broker.adapters["read_file"], "policy", tightened)
        _, after, action = preview(service, backend, token, request_id="bounded-preview")
        assert action["state"] != "READABLE" and action["fileRead"]["previewStatus"] == "TRUNCATED", action
        assert not action["fileRead"].get("complete")
        record("truncated-read", faultInjection="deny-only native max_output_bytes tightened to 192 after settlement",
               coreAuthorityAmendment=False, before=snap, after=after)
    finally:
        service.close()


def test_expired_host_ref_is_refused_without_a_read(tmp_path, monkeypatch):
    service, backend, _, _, _, snap = setup_task(tmp_path, monkeypatch,
        [dict(op="create", path="hello.py", content="expiring reference")])
    try:
        token = change(snap)["fileRef"]
        # Synthetic Host registry expiry; no Core fields, effect records, file
        # bytes, or current authority are changed to manufacture this control.
        backend._file_refs[token]["expiresAt"] = 0
        reply = call(service, "workbench.fileAction", dict(fileRef=token, action="PREVIEW"), "expired-ref")
        after = wait(service, backend)
        rejected(reply, after)
        record("expired-host-ref", faultInjection="Host token expiresAt set to past monotonic time", reply=reply, snapshot=after)
    finally:
        service.close()
