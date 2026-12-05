"""RA07-B: trusted pre-admission single-file review selection and negative-clause parsing.

Bounded synthetic fixtures drive the product path (DesktopService + real Core) for the
contract controls; the real-model integration control runs separately. The operator is
AUTOMATION_TEST_OPERATOR; nothing here is a human decision.
"""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import time
from types import SimpleNamespace

import pytest

from test_ov02_runtime_truth import configuration, call, wait
from zonghe_runtime.desktop import task_drafts
from zonghe_runtime.desktop.backend import NativeDesktopBackend
from zonghe_runtime.desktop.service import DesktopService
from zonghe_runtime.runtime.provider_transport import HttpResponse

RUNTIME = Path(__file__).resolve().parents[2]
CORE = RUNTIME.parent / "core"
BODY = "print('Hello World')"
CLAIM = "Created hello.py successfully."


def build_config(tmp_path, monkeypatch, replies):
    """Bounded scripted synthetic provider; real Core admission and settlement."""
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    config, workspace, transport = configuration(tmp_path)

    def send(request, *, timeout_s):
        transport.calls += 1
        if replies:
            op = replies.pop(0)
            message = dict(role="assistant", content=None, tool_calls=[dict(
                id="call-" + str(transport.calls), type="function",
                function=dict(name=op.get("_tool", "apply_patch"),
                              arguments=json.dumps({k: v for k, v in op.items() if k != "_tool"})))])
            reason = "tool_calls"
        else:
            message, reason = dict(role="assistant", content=CLAIM), "stop"
        return HttpResponse(200, {}, json.dumps(dict(
            choices=[dict(message=message, finish_reason=reason)],
            usage=dict(prompt_tokens=8, completion_tokens=4, total_tokens=12))).encode())

    monkeypatch.setattr(transport, "send", send)
    from dataclasses import replace
    config = replace(config, capabilities=("read", "write"),
                     tool_effects=(("read_file", "PURE_READ"), ("apply_patch", "RECONCILABLE_WRITE")))
    return config, workspace, transport


def start_draft_task(service, workspace, prompt="创建 `hello.py`，内容为 print('Hello World')。不得修改其他文件。"):
    ack = call(service, "workbench.start", dict(workspacePath=str(workspace), prompt=prompt), "ra07b-start")
    assert ack["ok"], ack
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        snap = call(service, "workbench.snapshot", {}, "ra07b-snap")["result"]
        if snap.get("pendingDraft"):
            return snap["pendingDraft"]
        time.sleep(0.05)
    raise AssertionError("draft never presented")


def confirm(service, pending, decision="accept", request_id="ra07b-confirm"):
    # ACCEPT must echo the CURRENT displayed version, and `pending` may be a stale or
    # synthetic dict (the amend/revoke tests deliberately hold an old digest). Re-read the
    # live pending draft for the binding so the test exercises the same rule the UI does;
    # the stale-digest case still refuses before the version requirement is reached.
    binding = None
    if decision == "accept":
        live = call(service, "workbench.snapshot", {}, request_id + "-binding")["result"].get("pendingDraft")
        binding = live["confirmationBinding"] if live and live.get("draftId") == pending["draftId"] else None
    return call(service, "workbench.confirmDraft",
                dict(draftId=pending["draftId"], digest=pending["digest"],
                     displayBinding=binding, decision=decision), request_id)


def update_review(service, pending, file_review, request_id="ra07b-update"):
    return call(service, "workbench.updateDraftFileReview",
                dict(draftId=pending["draftId"], fileReview=file_review), request_id)


def human_criterion(pending):
    return next(c for c in pending["criteria"] if c.get("evidence_method") == "human_review")


# ---------------------------------------------------------------- negative-clause parsing


@pytest.mark.parametrize("prompt,expected_write", [
    ("创建 `hello.py`，内容为 print('Hello World')。", ["hello.py"]),
    ("创建 `hello.py`，内容为 print('Hello World')。不得修改其他文件。", ["hello.py"]),
    ("创建 `hello.py`。不要修改其他任何文件。", ["hello.py"]),
    ("update `a.py` please. Do not modify other files.", ["a.py"]),
])
def test_negative_clause_keeps_positive_write_scope(tmp_path, prompt, expected_write):
    """A negative clause about OTHER files must not erase the declared write scope."""
    workspace = tmp_path / "ws"
    workspace.mkdir()
    candidate = task_drafts.build_task_draft(task_id="t", workspace=workspace, prompt=prompt)
    writable = [f["value"] for f in candidate.draft["allowed_paths"]]
    assert writable == expected_write, candidate.draft["allowed_paths"]
    assert candidate.needs_confirmation


def test_negative_named_file_stays_out_of_every_scope(tmp_path):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    (workspace / "config.json").write_text("{}", encoding="utf-8")
    candidate = task_drafts.build_task_draft(task_id="t", workspace=workspace,
        prompt="创建 `hello.py`。不要修改 `config.json`。")
    values = [f["value"] for f in candidate.draft["allowed_paths"]]
    assert values == ["hello.py"]
    # Not in any typed scope VALUE: not writable, not protected, not review evidence.
    # (The prompt itself appears as provenance source text; that is the user's own words.)
    scope_values = [f["value"] for f in candidate.draft["allowed_paths"]] \
        + [f["value"] for f in candidate.draft.get("must_not_modify", [])] \
        + [path for f in candidate.draft["success_conditions"]
           for path in (f["value"].get("evidence_paths") or [])]
    assert "config.json" not in scope_values


def test_conflicting_positive_and_negative_paths_refused(tmp_path):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    with pytest.raises(task_drafts.DraftRefused):
        task_drafts.build_task_draft(task_id="t", workspace=workspace,
            prompt="创建 `x.py`。不要创建 `x.py`。")


def test_workspace_only_instruction_stays_read_only(tmp_path):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    candidate = task_drafts.build_task_draft(task_id="t", workspace=workspace,
        prompt="只在当前工作区操作，说明这个目录的用途。")
    values = [f["value"] for f in candidate.draft["allowed_paths"]]
    assert values == ["."]


# ---------------------------------------------------------------- file-review selection API


@pytest.mark.parametrize("bad", [
    {"path": "../escape.py"}, {"path": "hello.*"}, {"path": "sub/"}, {"path": ".git/config"},
    {"path": "other.py"}, {"path": ""}, {"path": "D:\\abs\\hello.py"}, {"path": "hello.py/"},
    {"extra": 1}, "hello.py",
])
def test_invalid_selections_are_refused_and_leave_draft_unchanged(tmp_path, monkeypatch, bad):
    config, workspace, _ = build_config(tmp_path, monkeypatch, [])
    with DesktopService(state_root=tmp_path / "service", backend=NativeDesktopBackend(config)) as service:
        pending = start_draft_task(service, workspace)
        original_digest = pending["digest"]
        reply = update_review(service, pending, bad,
                              "invalid-" + hashlib.sha256(json.dumps(bad, default=str).encode()).hexdigest()[:8])
        assert not reply["ok"], reply
        snap = call(service, "workbench.snapshot", {}, "after-invalid")["result"]
        assert snap["pendingDraft"]["digest"] == original_digest
        assert not human_criterion(snap["pendingDraft"]).get("evidence_paths")


def test_symlink_selection_refused(tmp_path, monkeypatch):
    config, workspace, _ = build_config(tmp_path, monkeypatch, [])
    target = tmp_path / "outside.txt"
    target.write_text("x", encoding="utf-8")
    with DesktopService(state_root=tmp_path / "service", backend=NativeDesktopBackend(config)) as service:
        pending = start_draft_task(service, workspace)
        # Change the selected path after drafting so this reaches the selection check.
        try:
            (workspace / "hello.py").symlink_to(target)
        except OSError:
            pytest.skip("filesystem refuses symlinks")
        reply = update_review(service, pending, {"path": "hello.py"}, "symlink")
        assert not reply["ok"], reply
        snap = call(service, "workbench.snapshot", {}, "after-symlink")["result"]
        assert snap["pendingDraft"]["digest"] == pending["digest"]
        assert target.read_text(encoding="utf-8") == "x"


def test_selection_amends_draft_and_requires_fresh_confirmation(tmp_path, monkeypatch):
    config, workspace, _ = build_config(tmp_path, monkeypatch, [dict(op="create", path="hello.py", content=BODY)])
    backend = NativeDesktopBackend(config)
    with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
        pending = start_draft_task(service, workspace)
        stale = confirm(service, pending, request_id="confirm-stale-attempt")
        # First confirm is valid here (draft unamended); wait for the run to end
        # so the session is free for the second task below.
        assert stale["ok"], stale
        wait(service, backend)

        # A second task demonstrates amendment + stale digest:
        ack = call(service, "workbench.start", dict(workspacePath=str(workspace),
            prompt="创建 `hello.py`，内容为 print('Hello World')。不得修改其他文件。"), "ra07b-start-2")
        assert ack["ok"], ack
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            snap = call(service, "workbench.snapshot", {}, "snap2")["result"]
            if snap.get("pendingDraft"):
                break
            time.sleep(0.05)
        pending2 = snap["pendingDraft"]
        original2 = pending2["digest"]
        amended = update_review(service, pending2, {"path": "hello.py"}, "amend-2")
        assert amended["ok"], amended
        fresh = call(service, "workbench.snapshot", {}, "snap3")["result"]["pendingDraft"]
        assert fresh["digest"] != original2
        criterion = human_criterion(fresh)
        assert criterion.get("evidence_paths") == ["hello.py"]
        assert fresh["fileReview"]["selected"] == "hello.py"
        assert "hello.py" in fresh["fileReview"]["eligible"]
        stale_confirm = confirm(service, dict(draftId=fresh["draftId"], digest=original2),
                                request_id="confirm-old-digest")
        assert stale_confirm.get("error", {}).get("code") == "DRAFT_CONFIRMATION_STALE"


def test_selection_revoke_restores_exact_original_draft(tmp_path, monkeypatch):
    config, workspace, _ = build_config(tmp_path, monkeypatch, [dict(op="create", path="hello.py", content=BODY)])
    with DesktopService(state_root=tmp_path / "service", backend=NativeDesktopBackend(config)) as service:
        pending = start_draft_task(service, workspace)
        original = pending["digest"]
        assert update_review(service, pending, {"path": "hello.py"}, "select")["ok"]
        revoked = update_review(service, pending, None, "revoke")
        assert revoked["ok"], revoked
        fresh = call(service, "workbench.snapshot", {}, "after-revoke")["result"]["pendingDraft"]
        assert fresh["digest"] == original
        assert not human_criterion(fresh).get("evidence_paths")
        assert fresh["fileReview"]["selected"] is None


def _run_to_review(service, backend, pending):
    reply = confirm(service, pending, request_id="confirm-run")
    assert reply["ok"], reply
    return wait(service, backend)


def test_no_selection_run_keeps_model_reply_semantics(tmp_path, monkeypatch):
    config, workspace, _ = build_config(tmp_path, monkeypatch, [dict(op="create", path="hello.py", content=BODY)])
    backend = NativeDesktopBackend(config)
    with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
        pending = start_draft_task(service, workspace)
        snap = _run_to_review(service, backend, pending)
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline and not snap.get("reviewAlignment"):
            snap = call(service, "workbench.snapshot", {}, "review-wait")["result"]
            time.sleep(0.1)
        row = snap["reviewAlignment"][0]
        present = call(service, "workbench.presentReview",
                       dict(sessionId=snap["activeSessionId"], reviewId=row["reviewId"]), "present-noselect")
        result = wait(service, backend) and present["result"]
        assert result["state"] == "VERIFIED"
        assert result["presentation"]["declaredWorkspaceSelectors"] == []
        assert result["presentation"]["files"] in (None, [], {})


def test_selection_run_binds_single_literal_and_core_decide(tmp_path, monkeypatch):
    config, workspace, _ = build_config(tmp_path, monkeypatch, [dict(op="create", path="hello.py", content=BODY)])
    backend = NativeDesktopBackend(config)
    with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
        pending = start_draft_task(service, workspace)
        assert update_review(service, pending, {"path": "hello.py"}, "select-run")["ok"]
        pending = call(service, "workbench.snapshot", {}, "snap-select-run")["result"]["pendingDraft"]
        snap = _run_to_review(service, backend, pending)
        assert (workspace / "hello.py").read_text(encoding="utf-8") == BODY
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline and not snap.get("reviewAlignment"):
            snap = call(service, "workbench.snapshot", {}, "review-wait2")["result"]
            time.sleep(0.1)
        row = snap["reviewAlignment"][0]
        present = call(service, "workbench.presentReview",
                       dict(sessionId=snap["activeSessionId"], reviewId=row["reviewId"]), "present-select")
        assert wait(service, backend)
        result = present["result"]
        assert result["state"] == "VERIFIED"
        assert result["presentation"]["declaredWorkspaceSelectors"] == ["hello.py"]
        binding = deepcopy(result["presentation"])
        for document in binding["documents"]:
            raw = document["content"].encode("utf-8")
            document.update(sha256=hashlib.sha256(raw).hexdigest(), sizeBytes=len(raw))
        decision = call(service, "workbench.decideReview", dict(
            reviewRef=result["reviewRef"], decision="accept",
            objectKind=result["presentation"]["objectKind"], displayBinding=binding), "decide-select")
        assert decision["ok"], decision
        after = wait(service, backend)
        current = after["reviewAlignment"][0]
        assert current["currentDecisionState"] == "USER_CONFIRMED"
        # The bound file is the exact delivered version.
        binding_files = result["presentation"]["files"]
        entry = next(f for f in binding_files if f.get("path") == "hello.py")
        assert entry["sha256"] == hashlib.sha256(BODY.encode()).hexdigest()
        assert after["outcome"]["checks"]["state"] in {"NOT_RUN", "NO_DECLARED_CHECKS"}


def test_admitted_or_finished_task_cannot_gain_selector(tmp_path, monkeypatch):
    config, workspace, _ = build_config(tmp_path, monkeypatch, [dict(op="create", path="hello.py", content=BODY)])
    backend = NativeDesktopBackend(config)
    with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
        pending = start_draft_task(service, workspace)
        snap = _run_to_review(service, backend, pending)
        task_id = snap["activeSessionId"]
        reply = call(service, "workbench.updateDraftFileReview",
                     dict(draftId=task_id, fileReview={"path": "hello.py"}), "late-select")
        assert not reply["ok"], reply
        assert reply["error"]["code"] in {"UNKNOWN_DRAFT", "DRAFT_NOT_EDITABLE", "DRAFT_CONFIRMATION_REQUIRED"}


def test_unknown_state_draft_not_editable_and_not_replayed(tmp_path, monkeypatch):
    config, workspace, transport = build_config(tmp_path, monkeypatch, [])
    def dead(request, *, timeout_s):
        from zonghe_runtime.runtime.providers import ProviderFailure, ProviderFailureKind
        raise ProviderFailure("down", kind=ProviderFailureKind.CONNECTION_FAILED, provider_id="offline")
    monkeypatch.setattr(transport, "send", dead)
    backend = NativeDesktopBackend(config)
    with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
        pending = start_draft_task(service, workspace)
        reply = confirm(service, pending, request_id="confirm-unknown")
        assert reply["ok"], reply
        snap = wait(service, backend)
        assert snap["header"]["execution"] == "UNKNOWN"
        late = call(service, "workbench.updateDraftFileReview",
                    dict(draftId=pending["draftId"], fileReview={"path": "hello.py"}), "late-unknown")
        assert not late["ok"], late
        resume = call(service, "workbench.control", dict(verb="resume"), "resume-unknown")
        assert not resume["ok"], resume


def test_ct01_tampered_presentation_blocks_confirmation(tmp_path, monkeypatch):
    config, workspace, _ = build_config(tmp_path, monkeypatch, [])
    backend = NativeDesktopBackend(config)
    with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
        pending = start_draft_task(service, workspace)
        assert update_review(service, pending, {"path": "hello.py"}, "tamper-select")["ok"]
        # Simulate a damaged saved projection: the shown criterion no longer matches the draft.
        record = backend._tasks[pending["draftId"]]
        record["candidate"]["criteria"] = deepcopy(record["candidate"]["criteria"])
        record["candidate"]["criteria"][0]["description"] = "tampered"
        snap = call(service, "workbench.snapshot", {}, "tampered-snap")["result"]
        assert snap["pendingDraft"].get("presentationError") == "DRAFT_PRESENTATION_MISMATCH"
        reply = confirm(service, snap["pendingDraft"], request_id="tamper-confirm")
        assert not reply["ok"], reply
