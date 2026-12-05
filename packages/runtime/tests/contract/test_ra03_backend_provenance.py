"""Bounded consumer/source consistency controls; no Core decisions are simulated."""
from copy import deepcopy
import json
import threading
from types import SimpleNamespace

import pytest

from zonghe_runtime.desktop.backend import NativeDesktopBackend
from zonghe_runtime.desktop.service import empty_snapshot
from zonghe_runtime.desktop.contracts import DesktopRequest
from zonghe_runtime.runtime.real_core_client_v05 import CoreV05Refused
from zonghe_runtime.runtime.real_core_client_v05 import NativeHumanReview
from test_ra03_review_alignment import fixture


def backend_value(tmp_path):
    backend = object.__new__(NativeDesktopBackend)
    backend._review_sources_root = tmp_path / "sources"
    backend._review_sources_root.mkdir()
    backend._review_commands = {}
    backend._write_start_locked = lambda record: None
    backend._lock = threading.RLock()
    backend._snapshot = empty_snapshot("TEST")
    backend._snapshot.update(activeSessionId="task")
    backend._snapshot["header"].update(taskId="task", runId="run")
    backend._outcome_historical = False
    backend._persist_projection_locked = lambda: None
    backend._update_timeline_locked = lambda: None
    return backend


@pytest.mark.parametrize("authority", [None, {"spec": None}])
def test_cancel_without_authority_sample_does_not_crash_outcome_refresh(tmp_path, authority):
    """R74: cancel can close Core before a review authority sample exists.

    The outcome refresh must render the missing criteria as empty facts instead of
    dereferencing ``None`` and taking down the backend owner thread.
    """
    backend = backend_value(tmp_path)
    record = dict(task_id="task", run_id="run", outcome_version=1, outcome_facts={},
        host={"draft": {"success_conditions": []}}, target=None, review_sample=dict(
            authority=authority, verified=False, reviews=[]),
        termination={"reason": "BACKEND_UNAVAILABLE", "failureKind": None})
    backend._tasks = {"task": record}
    backend._refresh_outcome_locked()
    outcome = backend._snapshot["outcome"]
    assert outcome["execution"]["state"] == "UNKNOWN"
    assert "BACKEND_UNAVAILABLE" in outcome["execution"]["reasonCodes"]
    assert outcome["coreAcceptance"]["reasonCodes"]


def test_failed_sampling_preserves_payload_matching_history_source_refs(tmp_path):
    backend = backend_value(tmp_path)
    record = dict(task_id="task", outcome_facts={})
    previous = backend._preserve_review_sample_locked(record, fixture())
    failed = dict(identity={}, authority=None, reviews=[], acceptance=None, verified=False,
        reasonCodes=["FAULT_INJECTION_CORE_UNAVAILABLE"], observedAt=previous["observedAt"],
        reviewListAvailable=False)
    value = backend._preserve_review_sample_locked(record, failed)
    assert value["authoritySourceRef"] == previous["authoritySourceRef"]
    assert value["reviewSourceRef"] == previous["reviewSourceRef"]
    raw = json.loads((backend._review_sources_root / (value["reviewSourceRef"] + ".json")).read_text())
    assert raw["payload"] == value["reviews"]
    assert value["failureSourceRefs"]
    backend._project_review_batch_locked(record, value)
    row, = backend._snapshot["reviewAlignment"]
    assert row["currentReviewSourceRef"] is None
    assert row["currentDecisionState"] is None
    assert row["canReject"] is False


def test_select_cannot_restore_cached_review_authority(tmp_path):
    backend = backend_value(tmp_path)
    sample = fixture()
    sample.update(observedAt="2000-01-01T00:00:00Z")
    sample["reviews"][0]["expires_at"] = "2000-01-01T00:05:00Z"
    record = dict(task_id="task", review_sample=sample, outcome_facts={})
    backend._tasks = {"task": record}
    backend._snapshot["activeSessionId"] = "other"
    backend._facade_task = "task"
    backend._has_native_live_jobs = lambda: False
    backend._busy = False
    backend._archive_selected_locked = lambda: None
    backend._history_root = tmp_path
    saved = empty_snapshot("TEST")
    saved["header"].update(taskId="task", runId="run")
    saved["activeSessionId"] = "task"
    (tmp_path / "task.json").write_text(json.dumps(dict(snapshot=saved, rows=[])))
    backend._select("task")
    row, = backend._snapshot["reviewAlignment"]
    assert row["currentValidity"] == "REVALIDATION_REQUIRED"
    assert row["canReject"] is False
    assert backend._snapshot["header"]["acceptanceFreshness"] == "REVALIDATION_REQUIRED"


def test_acceptance_cannot_join_different_review_or_pending_list(tmp_path):
    backend = backend_value(tmp_path)
    sample = fixture()
    sample["acceptance"] = dict(verdict="PASS", decided_under_authority_epoch=1,
        acceptance_kind="USER_CONFIRMED", criteria=[dict(criterion_id="human", method="human_review",
        state="USER_CONFIRMED", core_refs=["foreign-review"])], obligations=[])
    backend._project_review_batch_locked(dict(task_id="task", outcome_facts={}), sample)
    assert backend._snapshot["header"]["verdict"] != "PASS"
    row, = backend._snapshot["reviewAlignment"]
    assert row["acceptanceFreshness"] != "CURRENT"


def test_snapshot_clock_cannot_keep_expired_pending_action_current(tmp_path):
    backend = backend_value(tmp_path)
    sample = fixture()
    sample.update(observedAt="2000-01-01T00:00:00Z")
    sample["reviews"][0]["expires_at"] = "2000-01-01T00:05:00Z"
    record = dict(task_id="task", review_sample=sample, outcome_facts={})
    backend._tasks = {"task": record}
    backend._project_review_batch_locked(record, sample)
    backend._expire_review_batch_locked()
    row, = backend._snapshot["reviewAlignment"]
    assert row["currentValidity"] == "EXPIRED"
    assert row["canReject"] is False
    assert row["coreReviewState"] == "PENDING"  # Host expiry does not rewrite Core's last returned state.


@pytest.mark.parametrize("code", ["UNKNOWN", "COMMIT_UNKNOWN", "FUTURE_UNRECOGNIZED_REFUSAL"])
def test_typed_unknown_refusal_never_restores_submission_eligibility(tmp_path, code):
    backend = backend_value(tmp_path)
    sample = fixture()
    record = dict(task_id="task", review_sample=sample, outcome_facts={})
    backend._tasks = {"task": record}
    backend._facade_task = "task"
    backend._review_root = tmp_path / "queue"
    backend._review_root.mkdir()
    backend._rows = []
    backend._project_review_batch_locked(record, sample)
    target = deepcopy(backend._snapshot["reviewAlignment"][0])
    request = DesktopRequest("unknown-request", "workbench.reviewOutput", dict(reviewId="review", decision="reject"))
    backend._review_commands[request.request_id] = dict(request_id=request.request_id,
        payload=request.payload, task_id="task", state="QUEUED", target=target)
    def unknown(**kwargs):
        raise CoreV05Refused(code)
    backend._facade = SimpleNamespace(native_review_sample=lambda: deepcopy(sample), native_decide_output=unknown)
    backend._decide_review(request)
    assert backend._review_commands[request.request_id]["state"] == "UNKNOWN"
    assert record["review_histories"]["review"]["resultUnknown"] is True
    target, = backend._snapshot["reviewAlignment"]
    assert target["canReject"] is False
    assert "UNKNOWN_DECISION_RESULT" in target["reasonCodes"]


def test_wrong_review_typed_receipt_cannot_mark_requested_review_decided(tmp_path):
    backend = backend_value(tmp_path)
    sample = fixture()
    record = dict(task_id="task", review_sample=sample, outcome_facts={})
    backend._tasks = {"task": record}
    backend._facade_task = "task"
    backend._review_root = tmp_path / "queue"
    backend._review_root.mkdir()
    backend._rows = []
    backend._project_review_batch_locked(record, sample)
    request = DesktopRequest("wrong-receipt", "workbench.reviewOutput", dict(reviewId="review", decision="reject"))
    backend._review_commands[request.request_id] = dict(request_id=request.request_id,
        payload=request.payload, task_id="task", state="QUEUED", target=deepcopy(backend._snapshot["reviewAlignment"][0]))
    receipt = NativeHumanReview.model_validate(dict(sample["reviews"][0], review_id="foreign", state="REJECTED"))
    backend._facade = SimpleNamespace(native_review_sample=lambda: deepcopy(sample), native_decide_output=lambda **kwargs: receipt)
    backend._decide_review(request)
    command = backend._review_commands[request.request_id]
    assert command["state"] == "UNKNOWN"
    assert command["code"] == "REVIEW_DECISION_BINDING_MISMATCH"
    assert "foreign" not in record["review_histories"]


def test_readable_empty_list_during_identity_failure_does_not_reuse_old_current_list(tmp_path):
    backend = backend_value(tmp_path)
    record = dict(task_id="task", outcome_facts={})
    prior = backend._preserve_review_sample_locked(record, fixture())
    failed = dict(prior, verified=False, reviews=[], reviewListAvailable=True,
        reasonCodes=["REVIEW_IDENTITY_CHANGED"])
    value = backend._preserve_review_sample_locked(record, failed)
    assert value["reviews"] == []
    raw = json.loads((backend._review_sources_root / (value["reviewSourceRef"] + ".json")).read_text())
    assert raw["payload"] == []


def test_empty_current_list_cannot_publish_human_pass(tmp_path):
    backend = backend_value(tmp_path)
    sample = fixture()
    sample.update(reviews=[], reviewListAvailable=True)
    sample["acceptance"] = dict(verdict="PASS", decided_under_authority_epoch=1,
        acceptance_kind="USER_CONFIRMED", criteria=[dict(criterion_id="human", method="human_review",
        state="USER_CONFIRMED", core_refs=["missing-review"])], obligations=[])
    backend._project_review_batch_locked(dict(task_id="task", outcome_facts={}), sample)
    assert backend._snapshot["header"]["verdict"] != "PASS"
    assert backend._snapshot["header"]["acceptanceFreshness"] != "CURRENT"


def test_expiry_withdraws_current_header_flags_and_keeps_saved_decision(tmp_path):
    backend = backend_value(tmp_path)
    sample = fixture()
    sample["observedAt"] = "2000-01-01T00:00:00Z"
    sample["reviews"][0].update(state="USER_CONFIRMED", expires_at="2000-01-01T00:05:00Z")
    sample["acceptance"] = dict(verdict="PASS", decided_under_authority_epoch=1,
        acceptance_kind="USER_CONFIRMED", criteria=[dict(criterion_id="human", method="human_review",
        state="USER_CONFIRMED", core_refs=["review"])], obligations=[])
    history = dict(receipt=deepcopy(sample["reviews"][0]), sourceRef="review-source:saved-decision",
        identity=sample["identity"], authority=sample["authority"], authoritySourceRef=sample["authoritySourceRef"])
    record = dict(task_id="task", review_sample=sample, review_histories={"review": history}, outcome_facts={})
    backend._tasks = {"task": record}
    backend._project_review_batch_locked(record, sample)
    assert backend._snapshot["header"]["verdict"] == "PASS"
    assert backend._snapshot["header"]["userConfirmed"] is True
    backend._expire_review_batch_locked()
    assert backend._snapshot["header"]["userConfirmed"] is False
    assert backend._snapshot["header"]["acceptanceKind"] is None
    assert backend._snapshot["header"]["acceptanceSourceRef"] is None
    assert backend._snapshot["reviewAlignment"][0]["historicalDecision"]["decision"] == "accept"
