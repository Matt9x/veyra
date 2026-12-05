"""Outcome facts are a consumer view, never a second completion authority."""
from copy import deepcopy
from importlib import import_module, util

import pytest


_BINDING = dict(task_id="fixture-task", run_id="fixture-run", workspace_id="fixture-workspace",
    authority_revision=1, engine_generation=1, owner_epoch=1, authority_digest="a" * 64)


def project(snapshot, **kwargs):
    assert util.find_spec("zonghe_runtime.desktop.contracts") is not None, "OV02 outcome projection is missing"
    return import_module("zonghe_runtime.desktop.contracts").project_outcome(snapshot, **kwargs)


def snapshot():
    return dict(revision="7", header=dict(taskId="fixture-task", runId="fixture-run", execution="RUNNING",
        verdict="UNKNOWN", responseEnded=False, terminationReason="MODEL_REQUEST_FAILED_OR_UNKNOWN"),
        workspace=dict(path="C:/fixture/workspace"), availability=dict(state="available", reason=None),
        criteria=[], pendingReviews=[], verification=None, artifacts=[])


def facts(**extra):
    return dict(criteriaComplete=True, criteria=[dict(criterion_id="HUMAN", evidence_method="human_review")],
                toolActionsComplete=True, identity=_BINDING, **extra)


def test_model_unknown_is_not_running_and_does_not_end_response():
    outcome = project(snapshot(), facts=facts())
    assert outcome["execution"]["state"] == "UNKNOWN"
    assert outcome["execution"]["runtimeState"] == "RUNNING"
    assert outcome["execution"]["responseEnded"] is False
    assert "MODEL_REQUEST_FAILED_OR_UNKNOWN" in outcome["execution"]["reasonCodes"]
    assert "MODEL_OUTCOME_UNKNOWN" in outcome["execution"]["reasonCodes"]
    assert outcome["summary"]["message"]


def test_no_file_chain_never_turns_model_text_or_captured_output_into_delivery():
    value = snapshot()
    value["header"].update(execution="FINISHED", responseEnded=True, terminationReason=None)
    value["timeline"] = {"rows": [dict(kind="assistant_response", summary="已创建 hello.py") ]}
    value["artifacts"] = [dict(artifactId="stdout", sizeBytes=15, readable=True, partial=False, sha256="a" * 64, stream="stdout")]
    outcome = project(value, facts=facts())
    assert outcome["delivery"]["state"] == "NO_PROVEN_FILES"
    assert outcome["delivery"]["changes"] == []
    assert outcome["delivery"]["capturedOutputs"][0]["kind"] == "CAPTURED_OUTPUT"
    assert not any(a["enabled"] and a["kind"] in {"PREVIEW", "REVEAL", "OPEN_IN_VIEWER"} for a in outcome["summary"]["nextActions"])


def test_typed_inspector_is_last_action_but_never_file_delivery():
    action = dict(invocationId="inspector-1", toolId="list_tree", origin="INSPECTOR", state="SUCCEEDED",
        effectClass="PURE_READ", settlement="SETTLED_KNOWN", sourceRef="source:inspector-1", completedAt=None,
        reasonCodes=[], message="目录检查")
    outcome = project(snapshot(), facts=facts(toolActions=[action]))
    assert outcome["lastCompletedAction"]["origin"] == "INSPECTOR"
    assert outcome["lastCompletedAction"]["settlement"] == "SETTLED_KNOWN"
    assert outcome["delivery"]["changes"] == []
    assert outcome["checks"]["state"] == "NOT_RUN"
    assert outcome["humanReview"]["state"] == "REQUIRED_NOT_READY"
    assert outcome["humanReview"]["reviewIds"] == []


def test_unobserved_command_files_have_partial_coverage():
    action = dict(invocationId="command-1", toolId="run_command", origin="TASK_EXECUTION", state="SUCCEEDED",
        effectClass="NON_IDEMPOTENT_COMMAND", settlement="SETTLED_KNOWN", sourceRef="source:command-1")
    outcome = project(snapshot(), facts=facts(toolActions=[action]))
    assert outcome["delivery"]["state"] == "UNOBSERVABLE"
    assert outcome["delivery"]["coverage"] == "PARTIAL"
    assert "FILE_EFFECT_COVERAGE_INCOMPLETE" in outcome["delivery"]["reasonCodes"]


def test_unknown_criteria_cannot_claim_checks_pass_or_review_unneeded():
    outcome = project(snapshot())
    assert outcome["checks"]["state"] == "UNKNOWN"
    assert outcome["humanReview"]["state"] == "UNKNOWN"


@pytest.mark.parametrize("states,want", [(["PASSED", "FAILED"], "FAILED"), (["PASSED", "NOT_RUN"], "NOT_RUN"),
    (["PASSED", "RECORDED"], "RECORDED"), (["PASSED", "PASSED"], "PASSED")])
def test_check_aggregate_requires_formal_bound_evidence(states, want):
    value = snapshot()
    check_rows = []
    criteria = []
    for index, state in enumerate(states):
        criterion = f"check-{index}"
        criteria.append(dict(criterion_id=criterion, method="run_tests"))
        if state != "NOT_RUN":
            check_rows.append(dict(criterionId=criterion, required=True, state=state, demandId=f"demand-{index}",
                evidenceId=f"evidence-{index}", invocationId=f"invocation-{index}", sourceRef=f"checked:{index}",
                satisfied=state == "PASSED", captureComplete=True, exitCode=0 if state == "PASSED" else 1,
                status="SUCCEEDED" if state == "PASSED" else "FAILED", **_BINDING,
                bindingValid=True, coreRecognized=state in {"PASSED", "FAILED"}))
    outcome = project(value, facts=dict(criteriaComplete=True, criteria=criteria, checks=check_rows, coreCurrent=True, identity=_BINDING))
    assert outcome["checks"]["state"] == want


def test_command_exit_zero_is_not_a_formal_check_pass():
    value = snapshot()
    value["verification"] = dict(state="EVIDENCE_RECORDED", checks=[dict(exit_code=0, state="EVIDENCE_RECORDED")])
    outcome = project(value, facts=dict(criteriaComplete=True, criteria=[dict(criterion_id="c", method="run_tests")]))
    assert outcome["checks"]["state"] != "PASSED"


@pytest.mark.parametrize("other,want", [("PENDING", "PARTIAL"), ("REJECTED", "REJECTED"), ("EXPIRED", "EXPIRED")])
def test_review_aggregation_uses_each_real_object(other, want):
    reviews = [dict(criterionId="h1", reviewId="r1", state="ACCEPTED", artifactIds=["a1"], decisionSourceRef="decision:1", **_BINDING),
               dict(criterionId="h2", reviewId="r2", state=other, artifactIds=["a2"], decisionSourceRef="decision:2" if other != "PENDING" else None, **_BINDING)]
    outcome = project(snapshot(), facts=dict(criteriaComplete=True, criteria=[dict(criterion_id="h1", method="human_review"),
        dict(criterion_id="h2", method="human_review")], reviews=reviews, coreCurrent=True, identity=_BINDING))
    assert outcome["humanReview"]["state"] == want
    assert len(outcome["humanReview"]["items"]) == 2


def test_core_user_confirmed_without_review_object_is_not_a_ready_review():
    value = snapshot()
    value["criteria"] = [dict(criterion_id="HUMAN", method="human_review", state="USER_CONFIRMED", core_refs=["opaque"])]
    outcome = project(value, facts=facts())
    assert outcome["humanReview"]["state"] == "REQUIRED_NOT_READY"
    assert outcome["humanReview"]["reviewIds"] == []


def test_historical_recovery_preserves_reason_and_marks_freshness():
    value = snapshot()
    original = deepcopy(value)
    outcome = project(value, facts=facts(historical=True, coreCurrent=False))
    assert value == original
    assert outcome["execution"]["state"] == "UNKNOWN"
    assert outcome["freshness"]["currentObservation"] == "STALE"
    assert outcome["freshness"]["coreAcceptance"] == "REVALIDATION_REQUIRED"
    assert outcome["coreAcceptance"]["verdict"] == "UNKNOWN"


def test_pre_admission_target_block_has_no_invented_core_identity():
    value = snapshot()
    value["header"].update(taskId=None, runId=None, execution="BLOCKED", terminationReason="TARGET_OUTSIDE_WORKSPACE")
    target = dict(kind="WINDOWS_DESKTOP", sourceText="桌面", displayPath="C:/actual/desktop",
        selectedWorkspacePath="C:/fixture/workspace", admittedWorkspacePath=None, status="NEEDS_USER_DECISION",
        reasonCodes=["TARGET_OUTSIDE_WORKSPACE"], decisionRequired=True)
    outcome = project(value, facts=dict(target=target, criteriaComplete=True, criteria=[], toolActionsComplete=True))
    assert outcome["identity"]["taskId"] is None
    assert outcome["identity"]["runId"] is None
    assert outcome["target"] == target
    assert outcome["execution"]["state"] == "BLOCKED"
    assert outcome["lastCompletedAction"] is None
    assert outcome["summary"]["nextActions"][0]["kind"] == "CHOOSE_ALTERNATIVE"


def test_paginated_outputs_preserve_totals_and_do_not_claim_missing_files():
    outputs = [dict(artifactId=f"o{i}", stream="stdout", sizeBytes=1, readable=True, partial=False) for i in range(205)]
    outcome = project(snapshot(), facts=facts(capturedOutputs=outputs), view_id="immutable-view")
    paginate = import_module("zonghe_runtime.desktop.contracts").paginate_outcome
    first = paginate(outcome, next_cursor="opaque:100")
    second = paginate(outcome, offsets=(0, 100, 0), next_cursor="opaque:200")
    last = paginate(outcome, offsets=(0, 200, 0))
    assert [len(page["delivery"]["capturedOutputs"]) for page in (first, second, last)] == [100, 100, 5]
    assert first["page"]["totalOutputs"] == 205
    assert first["page"]["nextCursor"] == "opaque:100"
    assert first["page"]["viewId"] == second["page"]["viewId"] == "immutable-view"
    assert len(outcome["delivery"]["capturedOutputs"]) == 205


def test_pagination_without_continuation_explicitly_marks_incomplete_coverage():
    outputs = [dict(artifactId=f"o{i}", stream="stdout", sizeBytes=1, readable=True, partial=False) for i in range(101)]
    outcome = project(snapshot(), facts=facts(capturedOutputs=outputs))
    page = import_module("zonghe_runtime.desktop.contracts").paginate_outcome(outcome)
    assert page["page"]["truncated"] is True
    assert page["delivery"]["coverage"] in {"PARTIAL", "UNAVAILABLE"}
    assert "OUTCOME_PAGE_INCOMPLETE" in page["delivery"]["reasonCodes"]


def test_malformed_current_criteria_cannot_be_treated_as_empty_required_set():
    outcome = project(snapshot(), facts=dict(criteriaComplete=True, criteria=[dict(criterion_id="unknown-method")]))
    assert outcome["checks"]["state"] == "UNKNOWN"
    assert outcome["humanReview"]["state"] == "UNKNOWN"


def test_review_without_bound_artifacts_cannot_be_accepted():
    outcome = project(snapshot(), facts=facts(reviews=[dict(criterionId="HUMAN", reviewId="review", state="ACCEPTED",
        decisionSourceRef="decision:1", artifactIds=[], **_BINDING)], coreCurrent=True))
    assert outcome["humanReview"]["state"] == "UNKNOWN"


def test_malformed_output_is_explicitly_incomplete_not_silently_counted():
    outcome = project(snapshot(), facts=facts(capturedOutputs=[dict(artifactId="missing-metadata")]))
    assert outcome["page"]["totalOutputs"] is None
    assert "OUTPUT_METADATA_INCOMPLETE" in outcome["delivery"]["reasonCodes"]


def test_history_cannot_aggregate_current_pass_even_when_old_cache_says_core_current():
    value = snapshot()
    value["header"]["terminationReason"] = None
    outcome = project(value, facts=dict(criteriaComplete=True, criteria=[dict(criterion_id="c", method="run_tests")],
        checks=[dict(criterionId="c", state="PASSED", evidenceId="e", invocationId="i", demandId="d",
            sourceRef="checked:e", bindingValid=True, coreRecognized=True, satisfied=True, captureComplete=True,
            status="SUCCEEDED", **_BINDING)], identity=_BINDING,
        historical=True, coreCurrent=True, coreSourceRef="core:receipt"))
    assert outcome["checks"]["state"] == "UNKNOWN"
    assert outcome["checks"]["items"][0]["state"] == "PASSED"
    assert outcome["freshness"]["coreAcceptance"] == "REVALIDATION_REQUIRED"


@pytest.mark.parametrize("satisfied,status", [(False, "FAILED"), (True, "FAILED"), (False, "SUCCEEDED")])
def test_normalized_pass_cannot_override_actual_checked_failure(satisfied, status):
    row = dict(criterionId="c", state="PASSED", evidenceId="e", invocationId="i", demandId="d",
        sourceRef="checked:e", bindingValid=True, coreRecognized=True, captureComplete=True,
        satisfied=satisfied, status=status, **_BINDING)
    outcome = project(snapshot(), facts=dict(criteriaComplete=True, criteria=[dict(criterion_id="c", method="run_tests")],
        checks=[row], identity=_BINDING, coreCurrent=True))
    assert outcome["checks"]["state"] == "UNKNOWN"


@pytest.mark.parametrize("state", ["PENDING", "ACCEPTED", "REJECTED", "EXPIRED"])
def test_review_from_other_task_never_changes_selected_human_result(state):
    row = dict(criterionId="HUMAN", reviewId="review", state=state, artifactIds=["a"],
        decisionSourceRef="decision:1", **dict(_BINDING, task_id="other-task"))
    outcome = project(snapshot(), facts=facts(reviews=[row], coreCurrent=True))
    assert outcome["humanReview"]["state"] == "UNKNOWN"
    assert outcome["humanReview"]["items"][0]["reviewId"] == "review"


def test_corrupt_history_collections_still_produce_unavailable_facts():
    value = snapshot()
    value["pendingReviews"] = None
    value["verification"] = dict(checks=None)
    outcome = project(value, facts=facts(toolActions=None))
    assert outcome["humanReview"]["state"] in {"UNKNOWN", "REQUIRED_NOT_READY"}
    assert outcome["lastCompletedAction"] is None


@pytest.mark.parametrize("verification", ["corrupt", dict(checks=[dict(demand="corrupt", state="PASSED")])])
def test_malformed_verification_nested_shape_does_not_break_snapshot(verification):
    value = snapshot()
    value["verification"] = verification
    outcome = project(value, facts=dict(criteriaComplete=True, criteria=[dict(criterion_id="c", method="run_tests")]))
    assert outcome["checks"]["state"] == "UNKNOWN"


def test_invalid_target_fact_preserves_legal_unknown_shape():
    outcome = project(snapshot(), facts=facts(target=dict(kind="invented", status="invented", displayPath=["bad"], decisionRequired="yes")))
    assert outcome["target"]["kind"] == "UNRESOLVED"
    assert outcome["target"]["status"] == "UNRESOLVED"
    assert outcome["target"]["displayPath"] is None
    assert outcome["target"]["decisionRequired"] is False


@pytest.mark.parametrize("state", ["PENDING", "ACCEPTED"])
def test_corrupt_nested_review_artifacts_are_unknown_instead_of_snapshot_failure(state):
    outcome = project(snapshot(), facts=facts(reviews=[dict(criterionId="HUMAN", reviewId="review", state=state,
        artifacts=None, decisionSourceRef="decision:1", **_BINDING)], coreCurrent=True))
    assert outcome["humanReview"]["state"] == "UNKNOWN"


@pytest.mark.parametrize("field", ["task_id", "run_id"])
def test_foreign_fact_identity_cannot_replace_selected_header_or_accept_its_evidence(field):
    value = snapshot()
    value["header"].update(verdict="PASS", acceptanceKind="MIXED", terminationReason=None)
    foreign = dict(_BINDING, **{field: "foreign-identity"})
    check = dict(criterionId="c", state="PASSED", evidenceId="e", invocationId="i", demandId="d",
        sourceRef="checked:e", bindingValid=True, coreRecognized=True, captureComplete=True,
        satisfied=True, status="SUCCEEDED", **foreign)
    review = dict(criterionId="h", reviewId="r", state="ACCEPTED", artifactIds=["a"],
        decisionSourceRef="decision:r", **foreign)
    outcome = project(value, facts=dict(criteriaComplete=True, criteria=[dict(criterion_id="c", method="run_tests"),
        dict(criterion_id="h", method="human_review")], identity=foreign, checks=[check], reviews=[review],
        coreCurrent=True, coreSourceRef="core:finish"))
    assert outcome["identity"]["taskId"] == "fixture-task"
    assert outcome["identity"]["runId"] == "fixture-run"
    assert "OUTCOME_IDENTITY_MISMATCH" in outcome["execution"]["reasonCodes"]
    assert outcome["checks"]["state"] == "UNKNOWN"
    assert outcome["humanReview"]["state"] == "UNKNOWN"
    assert outcome["coreAcceptance"]["verdict"] != "PASS"


def test_backend_unknown_after_a_response_does_not_claim_the_model_never_replied():
    value = snapshot()
    value["header"].update(execution="UNKNOWN", terminationReason="BACKEND_UNAVAILABLE", responseEnded=True)
    outcome = project(value, facts=facts())
    assert outcome["execution"]["state"] == "UNKNOWN"
    assert outcome["execution"]["responseEnded"] is True
    assert "未取得可显示模型回复" not in outcome["execution"]["message"]
    assert "未取得可显示模型回复" not in outcome["summary"]["message"]
