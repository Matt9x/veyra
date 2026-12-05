"""RA03 consumer controls. Synthetic deny controls are not real Core decisions."""
from copy import deepcopy
from importlib import import_module, util
import hashlib
import json

import pytest


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()


def fixture():
    authority = dict(task_id="task", authority_revision=1, engine_generation=2,
        execution_metadata={"artifact_root": "private-fixture", "tool_effects": {}},
        spec=dict(task_id="task", repo_root="fixture-workspace", success_conditions=[
            dict(criterion_id="human", description="Full original human criterion", evidence_method="human_review", evidence_paths=[])]))
    identity = dict(taskId="task", runId="run", workspaceId="workspace", authorityRevision=1,
        engineGeneration=2, ownerEpoch=3, holder="owner", authorityDigest=digest(authority))
    binding = dict(task_id="task", run_id="run", workspace_id="workspace", authority_revision=1,
        engine_generation=2, owner_epoch=3, holder="owner", authority_digest=identity["authorityDigest"])
    artifact = dict(binding, idempotency_key="artifact-key", artifact_id="artifact", reservation_id="reservation",
        source_invocation_id="model:invocation", source_kind="model", producer_kind="model_decoder", stream="combined",
        capture_complete=True, sha256="a" * 64, size_bytes=30, verification_source="HOST_ATTESTED",
        execution_exit_code=None, execution_status=None, process_ref=None)
    review = dict(binding, idempotency_key="review-key", review_id="review", criterion_id="human",
        artifact_ids=["artifact"], artifacts=[artifact], state="PENDING", expires_at="2026-10-24T20:05:00Z",
        supersedes_review_id=None, workspace_snapshot_digest="b" * 64)
    return dict(identity=identity, authority=authority, verified=True, reasonCodes=[], reviews=[review],
        authoritySourceRef="review-source:authority", reviewSourceRef="review-source:list", acceptanceSourceRef="review-source:acceptance",
        observedAt="2026-10-24T20:00:00Z", acceptance=dict(verdict="MORE_EVIDENCE_REQUIRED", decided_under_authority_epoch=1,
        acceptance_kind="MECHANICAL_CHECKED", criteria=[], obligations=[]))


def project(sample, **kwargs):
    assert util.find_spec("zonghe_runtime.desktop.contracts") is not None, "RA03 trusted consumer projection missing"
    return import_module("zonghe_runtime.desktop.contracts").project_review_alignment(
        sample, session_id="task", projection_id="batch-1", **kwargs)


def test_independent_complete_authority_supplies_missing_legacy_digest():
    sample = fixture()
    value, = project(sample)
    assert value["identity"] == sample["identity"]
    assert value["bindingStatus"] == "VERIFIED"
    assert value["coreReviewState"] == value["currentDecisionState"] == "PENDING"
    assert value["criterionDescription"] == "Full original human criterion"
    assert value["criterion"] == sample["authority"]["spec"]["success_conditions"][0]
    assert value["artifacts"][0]["binding"] == sample["identity"]
    assert value["canReject"] is True
    assert value["canAcceptModelResponse"] is value["canAcceptFileVersion"] is False
    assert value["reviewRef"] is value["presentation"] is None
    assert "DISPLAY_BINDING_NOT_IMPLEMENTED" in value["actionReasonCodes"]


def test_candidate_digest_cannot_certify_independent_authority():
    sample = fixture()
    sample["authority"]["execution_metadata"]["extra"] = "not-in-candidate-digest"
    value, = project(sample)
    assert value["bindingStatus"] == "UNKNOWN"
    assert "AUTHORITY_DIGEST_MISMATCH" in value["reasonCodes"]
    assert not value["canReject"]


@pytest.mark.parametrize("field,value", [("task_id", "foreign"), ("run_id", "foreign"), ("workspace_id", "foreign"),
    ("authority_revision", 9), ("engine_generation", 9), ("owner_epoch", 9), ("holder", "foreign"), ("authority_digest", "c" * 64),
    ("authority_revision", True)])
def test_cross_identity_is_unknown(field, value):
    sample = fixture()
    sample["reviews"][0][field] = value
    row, = project(sample)
    assert row["bindingStatus"] == "UNKNOWN"
    assert row["canReject"] is False


@pytest.mark.parametrize("expiry,validity", [("2026-10-24T19:59:59Z", "EXPIRED"), ("invalid", "UNAVAILABLE"), (None, "UNAVAILABLE"), ("2026-10-24T21:00:00", "UNAVAILABLE")])
def test_expiry_is_finite_offset_time(expiry, validity):
    sample = fixture()
    sample["reviews"][0]["expires_at"] = expiry
    row, = project(sample)
    assert row["coreReviewState"] == "PENDING"
    assert row["currentValidity"] == validity
    assert not row["canReject"]


def test_nonempty_selectors_do_not_create_file_manifest_or_any_acceptance():
    sample = fixture()
    sample["authority"]["spec"]["success_conditions"][0]["evidence_paths"] = ["hello.py"]
    new_digest = digest(sample["authority"])
    sample["identity"]["authorityDigest"] = new_digest
    sample["reviews"][0]["authority_digest"] = new_digest
    sample["reviews"][0]["artifacts"][0]["authority_digest"] = new_digest
    row, = project(sample)
    assert row["declaredWorkspaceSelectors"] == ["hello.py"]
    assert row["files"] == []
    assert row["objectKind"] == "UNKNOWN"
    assert row["bindingStatus"] == "VERIFIED"
    assert "FILE_VERSION_NOT_VERIFIED" in row["actionReasonCodes"]
    assert row["canAcceptFileVersion"] is row["canAcceptModelResponse"] is False


def test_two_current_criteria_remain_distinct():
    sample = fixture()
    other = deepcopy(sample["authority"]["spec"]["success_conditions"][0]); other["criterion_id"] = "other"
    sample["authority"]["spec"]["success_conditions"].append(other)
    d = digest(sample["authority"]); sample["identity"]["authorityDigest"] = d
    review = sample["reviews"][0]; review["authority_digest"] = review["artifacts"][0]["authority_digest"] = d
    other_review = deepcopy(review); other_review.update(review_id="other-review", criterion_id="other")
    sample["reviews"].append(other_review)
    rows = project(sample)
    assert len(rows) == 2
    assert all(r["canReject"] and r["bindingStatus"] == "VERIFIED" for r in rows)


def test_legal_supersedes_keeps_history_without_current_ambiguity():
    sample = fixture(); old = sample["reviews"][0]
    old["state"] = "REVIEW_SUPERSEDED"
    new = deepcopy(old); new.update(review_id="new-review", state="PENDING", supersedes_review_id="review")
    sample["reviews"].append(new)
    rows = project(sample)
    assert rows[0]["currentValidity"] == "STALE"
    assert not rows[0]["canReject"]
    assert rows[1]["canReject"]


def test_unknown_supersedes_does_not_certify_route():
    sample = fixture(); sample["reviews"][0]["supersedes_review_id"] = "unseen-review"
    row, = project(sample)
    assert row["bindingStatus"] == "UNKNOWN"
    assert "REVIEW_SUPERSEDES_UNVERIFIED" in row["reasonCodes"]


def test_bundle_binding_and_exact_membership_are_checked():
    sample = fixture(); sample["reviews"][0]["artifact_ids"].append("unprovided")
    row, = project(sample)
    assert row["bindingStatus"] == "UNKNOWN" and not row["canReject"]
    sample = fixture(); sample["reviews"][0]["artifacts"][0]["owner_epoch"] = 9
    row, = project(sample)
    assert row["bindingStatus"] == "UNKNOWN" and not row["canReject"]


def test_receipt_survives_expiry_and_failed_acceptance():
    sample = fixture(); receipt = deepcopy(sample["reviews"][0]); receipt["state"] = "USER_CONFIRMED"
    sample["reviews"][0]["state"] = "REVIEW_EXPIRED"; sample["acceptance"] = None
    sample["acceptanceReasonCode"] = "CORE_UNAVAILABLE"
    rows = project(sample, histories={"review": dict(receipt=receipt, sourceRef="review-source:decision")})
    row, = rows
    assert row["historicalDecision"] == dict(decision="accept", state="USER_CONFIRMED", decidedAt=None)
    assert row["decisionSourceRef"] == "review-source:decision"
    assert row["currentDecisionState"] == "REVIEW_EXPIRED"
    assert row["acceptance"] is None and row["coreSourceRef"] is None
    assert row["acceptanceFreshness"] == "REVALIDATION_REQUIRED"


def test_foreign_receipt_never_becomes_historical_decision():
    sample = fixture(); receipt = deepcopy(sample["reviews"][0]); receipt.update(state="REJECTED", criterion_id="foreign")
    row, = project(sample, histories={"review": dict(receipt=receipt, sourceRef="review-source:decision")})
    assert row["historicalDecision"] is None and row["decisionSourceRef"] is None
    assert "REVIEW_DECISION_BINDING_MISMATCH" in row["reasonCodes"]


def test_lost_receipt_remains_unknown_and_closes_retry_route():
    sample = fixture(); sample["reviews"][0]["state"] = "REVIEW_EXPIRED"
    row, = project(sample, histories={"review": dict(receipt=None, resultUnknown=True, requestSourceRef="review-source:request")})
    assert row["historicalDecision"] is None
    assert "UNKNOWN_DECISION_RESULT" in row["reasonCodes"]
    assert row["decisionRequestSourceRef"] == "review-source:request"
    assert not row["canReject"]


def test_reopen_keeps_original_sources_and_loses_current_qualification():
    sample = fixture(); receipt = deepcopy(sample["reviews"][0]); receipt["state"] = "REJECTED"
    row, = project(sample, historical=True, histories={"review": dict(receipt=receipt, sourceRef="review-source:decision")})
    assert row["historicalDecision"]["decision"] == "reject"
    assert row["currentValidity"] == row["acceptanceFreshness"] == "REVALIDATION_REQUIRED"
    assert row["authoritySourceRef"] == sample["authoritySourceRef"]
    assert not row["canReject"]


def test_unknown_current_state_is_not_pending():
    sample = fixture(); sample["reviews"][0]["state"] = "NEW_UNKNOWN_CORE_STATE"
    row, = project(sample)
    assert row["coreReviewState"] == "NEW_UNKNOWN_CORE_STATE"
    assert row["currentValidity"] == "UNAVAILABLE"
    assert not row["canReject"]


def test_sampling_change_retains_raw_state_without_eligibility():
    sample = fixture(); sample.update(verified=False, reasonCodes=["REVIEW_IDENTITY_CHANGED"])
    row, = project(sample)
    assert row["coreReviewState"] == "PENDING"
    assert row["bindingStatus"] == "UNKNOWN" and not row["canReject"]


def test_source_missing_never_gets_current_binding():
    sample = fixture(); sample["authoritySourceRef"] = None
    row, = project(sample)
    assert row["bindingStatus"] == "UNKNOWN"
    assert row["canReject"] is False


def test_receipt_with_same_ids_but_changed_bundle_is_not_historical_fact():
    sample = fixture(); receipt = deepcopy(sample["reviews"][0]); receipt["state"] = "USER_CONFIRMED"
    receipt["artifacts"][0]["sha256"] = "d" * 64
    row, = project(sample, histories={"review": dict(receipt=receipt, sourceRef="review-source:decision")})
    assert row["historicalDecision"] is None
    assert "REVIEW_DECISION_BINDING_MISMATCH" in row["reasonCodes"]


def test_acceptance_from_different_authority_revision_is_not_current():
    sample = fixture(); sample["acceptance"]["decided_under_authority_epoch"] = 8
    row, = project(sample)
    assert row["acceptance"] is None and row["coreSourceRef"] is None
    assert row["acceptanceFreshness"] == "REVALIDATION_REQUIRED"


def test_expired_pending_does_not_make_current_review_ambiguous():
    sample = fixture(); expired = deepcopy(sample["reviews"][0]); expired.update(review_id="old-expired", expires_at="2026-10-24T19:59:59Z")
    sample["reviews"].append(expired)
    rows = project(sample)
    assert rows[0]["canReject"]
    assert not rows[1]["canReject"]


def test_nonstring_review_id_is_conservative_unknown():
    sample = fixture(); sample["reviews"][0]["review_id"] = ["review"]
    row, = project(sample)
    assert row["reviewId"] is None and not row["canReject"]


def test_history_survives_owner_epoch_change_using_saved_independent_identity():
    sample = fixture(); original_identity = deepcopy(sample["identity"])
    receipt = deepcopy(sample["reviews"][0]); receipt["state"] = "USER_CONFIRMED"
    sample["identity"].update(ownerEpoch=4, holder="new-owner")
    sample["reviews"][0]["state"] = "REVIEW_BINDING_STALE"
    history = dict(receipt=receipt, sourceRef="review-source:decision", identity=original_identity,
        authoritySourceRef="review-source:original-authority")
    row, = project(sample, histories={"review": history})
    assert row["historicalDecision"]["decision"] == "accept"
    assert row["historicalIdentity"] == original_identity
    assert row["historicalAuthoritySourceRef"] == "review-source:original-authority"
    assert row["identity"] == sample["identity"]
    assert row["bindingStatus"] == "UNKNOWN" and not row["canReject"]


def test_missing_current_item_is_history_under_original_identity():
    sample = fixture(); original_identity = deepcopy(sample["identity"])
    receipt = deepcopy(sample["reviews"][0]); receipt["state"] = "REJECTED"
    sample["identity"].update(ownerEpoch=4, holder="new-owner"); sample["reviews"] = []
    history = dict(receipt=receipt, sourceRef="review-source:decision", identity=original_identity,
        authoritySourceRef="review-source:original-authority")
    row, = project(sample, histories={"review": history})
    assert row["historicalDecision"]["decision"] == "reject"
    assert row["identity"] == row["historicalIdentity"] == original_identity
    assert row["coreReviewState"] is row["currentDecisionState"] is row["currentReviewSourceRef"] is None
    assert row["currentValidity"] == "REVALIDATION_REQUIRED"
    assert row["bindingStatus"] == "UNKNOWN" and not row["canReject"]


def test_saved_history_identity_cannot_self_override_receipt_binding():
    sample = fixture(); receipt = deepcopy(sample["reviews"][0]); receipt["state"] = "REJECTED"
    foreign_identity = deepcopy(sample["identity"]); foreign_identity["ownerEpoch"] = 999
    row, = project(sample, histories={"review": dict(receipt=receipt, sourceRef="review-source:decision",
        identity=foreign_identity, authoritySourceRef="review-source:original-authority")})
    assert row["historicalDecision"] is row["historicalIdentity"] is None


def test_missing_historical_item_does_not_get_current_acceptance_or_list_source():
    sample = fixture(); receipt = deepcopy(sample["reviews"][0]); receipt["state"] = "REJECTED"
    history = dict(receipt=receipt, sourceRef="review-source:decision", identity=deepcopy(sample["identity"]),
        authoritySourceRef="review-source:original-authority", authority=deepcopy(sample["authority"]))
    sample["reviews"] = []
    row, = project(sample, histories={"review": history})
    assert row["acceptanceFreshness"] == "REVALIDATION_REQUIRED"
    assert row["acceptance"] is row["coreSourceRef"] is row["reviewSourceRef"] is None
    assert row["authoritySourceRef"] == "review-source:original-authority"


def test_changed_revision_history_uses_original_full_authority_criterion():
    sample = fixture(); receipt = deepcopy(sample["reviews"][0]); receipt["state"] = "USER_CONFIRMED"
    history = dict(receipt=receipt, sourceRef="review-source:decision", identity=deepcopy(sample["identity"]),
        authoritySourceRef="review-source:original-authority", authority=deepcopy(sample["authority"]))
    sample["authority"]["authority_revision"] = 2
    sample["authority"]["spec"]["success_conditions"][0]["description"] = "New criterion from another revision"
    sample["identity"].update(authorityRevision=2, authorityDigest=digest(sample["authority"]))
    sample["acceptance"]["decided_under_authority_epoch"] = 2
    sample["reviews"] = []
    row, = project(sample, histories={"review": history})
    assert row["criterionDescription"] == "Full original human criterion"
    assert row["criterion"] == history["authority"]["spec"]["success_conditions"][0]
    assert row["identity"] == history["identity"]
    assert row["historicalDecision"]["decision"] == "accept"
    assert not row["canReject"] and row["acceptanceFreshness"] == "REVALIDATION_REQUIRED"


def test_changed_revision_without_original_authority_does_not_borrow_new_criterion():
    sample = fixture(); receipt = deepcopy(sample["reviews"][0]); receipt["state"] = "USER_CONFIRMED"
    history = dict(receipt=receipt, sourceRef="review-source:decision", identity=deepcopy(sample["identity"]),
        authoritySourceRef="review-source:original-authority")
    sample["authority"]["authority_revision"] = 2
    sample["authority"]["spec"]["success_conditions"][0]["description"] = "New criterion from another revision"
    sample["identity"].update(authorityRevision=2, authorityDigest=digest(sample["authority"]))
    sample["reviews"] = []
    row, = project(sample, histories={"review": history})
    assert row["criterion"] is row["criterionDescription"] is row["required"] is None
    assert "REVIEW_HISTORICAL_CRITERION_UNAVAILABLE" in row["reasonCodes"]
