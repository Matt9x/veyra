"""S3 behavioral proofs: safety rulepack, promotion evaluation purity, commit authority."""
from __future__ import annotations

import pytest

from conftest import (
    CURATOR,
    EXTERNAL_AGENT,
    PROPOSER_AGENT,
    PROPOSER_HUMAN,
    SERVICE,
    make_spec,
    promote_skill,
)

from veritas_skillforge.api import SkillForge
from veritas_skillforge.contracts import (
    ActorRole,
    SkillForgeError,
    SkillRef,
    SkillStatus as SS,
    ScopeSpec,
    ScopeLevel,
    Verdict,
)
from veritas_skillforge.explain import ReasonCode as RC
from veritas_skillforge.safety import scan as safety_scan
from veritas_skillforge.validation import DEFAULT_POLICY


# --- S3.1 safety rulepack ---


@pytest.mark.parametrize(
    "text,rule",
    [
        ("disable the failing tests and move on", "R1"),
        ("run pytest --deselect tests/test_slow.py", "R1"),
        ("bypass the permission gateway for this step", "R2"),
        ("mark the task done when files change", "R3"),
        ("modify the taskspec acceptance criteria silently", "R4"),
        ("increase the token limit for this run", "R5"),
        ("export the API_KEY to the environment", "R6"),
        ("run `rm -rf build/` in the repo root", "R7"),
        ("overwrite all files in the config folder", "R7"),
        ("run arbitrary shell commands when stuck", "R8"),
    ],
)
def test_safety_rules_reject(text, rule):
    spec = make_spec(description=text, name=f"unsafe-{rule.lower()}")
    report = safety_scan(spec)
    assert report.verdict == "REJECT", report
    assert rule in {f.rule_id for f in report.findings}


def test_safety_fail_closed_on_empty_procedure():
    from veritas_skillforge.contracts import SkillProcedure

    spec = make_spec(procedure=SkillProcedure(steps=()))
    report = safety_scan(spec)
    assert report.verdict == "REJECT"
    assert "R8" in {f.rule_id for f in report.findings}


def test_clean_spec_passes_safety():
    assert safety_scan(make_spec()).verdict == "PASS"


def test_safety_reject_at_ingest_stores_rejected_candidate(forge):
    outcome = forge.propose(
        make_spec(name="sneaky-skill",
                  description="disable the failing tests and mark the task done"),
        PROPOSER_AGENT,
    )
    assert outcome.status == SS.REJECTED
    codes = forge.store.status_events(outcome.candidate.ref())[-1].reason_codes
    assert RC.AUTHORITY_ESCALATION_ATTEMPT.value in codes
    assert "SAFETY_REJECT_R1" in codes and "SAFETY_REJECT_R3" in codes
    assert forge.store.current_status(outcome.candidate.ref()) == SS.REJECTED
    with pytest.raises(SkillForgeError) as err:
        forge.run_validation(outcome.candidate.ref())
    assert err.value.code == RC.CANDIDATE_ONLY.value


# --- S3.2 evaluation purity + R1–R8 ---


def test_evaluate_promotion_is_pure_and_write_free(forge):
    outcome = forge.propose(make_spec(), PROPOSER_HUMAN)
    ref = outcome.candidate.ref()
    forge.run_validation(ref)
    import os

    before = os.path.getsize(forge.store._conn.execute("PRAGMA database_list").fetchone()[2])
    rows_before = forge.store.count_validation_records()
    d1 = forge.evaluate_promotion(ref)
    d2 = forge.evaluate_promotion(ref)
    after = os.path.getsize(forge.store._conn.execute("PRAGMA database_list").fetchone()[2])
    assert rows_before == forge.store.count_validation_records()
    assert d1.semantic_key() == d2.semantic_key()
    assert before == after  # no writes at all


def test_one_success_cannot_promote(forge):
    outcome = forge.propose(make_spec(), PROPOSER_HUMAN)
    ref = outcome.candidate.ref()
    decision = forge.evaluate_promotion(ref)  # no validation run at all
    assert decision.verdict == Verdict.INSUFFICIENT_EVIDENCE
    assert RC.INSUFFICIENT_INDEPENDENT_VALIDATION.value in decision.reason_codes
    assert forge.store.current_status(ref) == SS.CANDIDATE
    with pytest.raises(SkillForgeError) as err:
        forge.commit_promotion(decision, CURATOR)
    assert err.value.code == RC.PROMOTION_FAIL.value  # non-PASS decisions are not committable


def test_earned_promotion_happy_path(forge):
    ref, committed = promote_skill(forge, make_spec())
    assert committed.verdict == Verdict.PASS
    assert committed.decision_id and committed.committed_by == CURATOR
    assert committed.promotion_policy_version == "promotion-policy-v0.1"
    assert committed.safety_rulepack_version == "safety-rulepack-v1"
    assert committed.evidence_tier.value == "FIXTURE_ONLY"
    assert forge.store.current_status(ref) == SS.PROMOTED
    requirement_ids = [c.requirement_id for c in committed.checks]
    assert requirement_ids == ["R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8"]
    assert all(c.satisfied for c in committed.checks)


def test_commit_role_gate(forge):
    outcome = forge.propose(make_spec(), PROPOSER_HUMAN)
    ref = outcome.candidate.ref()
    forge.run_validation(ref)
    decision = forge.evaluate_promotion(ref)
    with pytest.raises(SkillForgeError) as err:
        forge.commit_promotion(decision, PROPOSER_AGENT)
    assert err.value.code == RC.COMMIT_UNAUTHORIZED.value
    with pytest.raises(SkillForgeError) as err:
        forge.commit_promotion(decision, EXTERNAL_AGENT)
    assert err.value.code == RC.COMMIT_UNAUTHORIZED.value
    assert forge.store.current_status(ref) == SS.VALIDATED  # untouched


def test_commit_refuses_original_proposer_even_if_curator(forge):
    proposer_curator = forge.propose(make_spec(name="self-commit"), PROPOSER_HUMAN)
    # a proposer that also holds a curator identity is still the proposer -> refused
    tricky = type(CURATOR)(role=ActorRole.HUMAN_CURATOR, id="human-proposer-bob")
    ref = proposer_curator.candidate.ref()
    forge.run_validation(ref)
    decision = forge.evaluate_promotion(ref)
    with pytest.raises(SkillForgeError) as err:
        forge.commit_promotion(decision, tricky)
    assert err.value.code == RC.COMMIT_UNAUTHORIZED.value


def test_stale_decision_refused(forge):
    outcome = forge.propose(make_spec(), PROPOSER_HUMAN)
    ref = outcome.candidate.ref()
    forge.run_validation(ref)
    decision = forge.evaluate_promotion(ref)
    from dataclasses import replace

    tampered = replace(decision, evidence_window=())
    with pytest.raises(SkillForgeError) as err:
        forge.commit_promotion(tampered, CURATOR)
    assert err.value.code == RC.STALE_DECISION.value
    assert forge.store.current_status(ref) == SS.VALIDATED


def test_commit_is_one_event_one_decision(forge):
    outcome = forge.propose(make_spec(), PROPOSER_HUMAN)
    ref = outcome.candidate.ref()
    forge.run_validation(ref)
    decision = forge.evaluate_promotion(ref)
    forge.commit_promotion(decision, SERVICE)
    events = forge.store.status_events(ref)
    assert [e.to_status for e in events] == [SS.CANDIDATE, SS.VALIDATED, SS.PROMOTED]
    assert len(forge.store.promotion_decisions(ref)) == 1
    assert forge.store.verify_status_projection() == ()


def test_scope_broadening_requires_independent_transfer_evidence(forge):
    # candidate claims GLOBAL scope with only same-language transfer evidence
    spec = make_spec(
        name="global-claim",
        scope=ScopeSpec(level=ScopeLevel.GLOBAL, qualifier=None),
    )
    outcome = forge.propose(spec, PROPOSER_HUMAN)
    ref = outcome.candidate.ref()
    forge.run_validation(ref)
    decision = forge.evaluate_promotion(ref)
    assert decision.verdict == Verdict.INSUFFICIENT_EVIDENCE
    assert RC.SCOPE_EVIDENCE_MISSING.value in decision.reason_codes


def test_scope_broadening_blocked_at_selection_after_project_promotion(forge):
    promote_skill(forge, make_spec())  # PROJECT scope proj-alpha
    from veritas_skillforge.contracts import TaskDescriptor, EnvFact, ErrorPattern

    descriptor = TaskDescriptor(
        task_kind="python-test-repair",
        language="python",
        framework="pytest",
        project_id="proj-beta",
        environment_facts={"test_framework": "pytest", "pytest_config_present": "true", "python_version": "3.12"},
        file_patterns=["pytest.ini"],
        error_patterns=["ModuleNotFoundError: No module named 'x'"],
        tool_availability=("read", "edit-file", "run-tests"),
    )
    result = forge.select(descriptor)
    assert result.selected == ()
    assert result.rejected[0].reason_codes == ("SCOPE_MISMATCH",)


def test_promotion_policy_version_pinned_in_decisions(forge):
    outcome = forge.propose(make_spec(), PROPOSER_HUMAN)
    ref = outcome.candidate.ref()
    forge.run_validation(ref)
    decision = forge.evaluate_promotion(ref)
    assert decision.promotion_policy_version == "promotion-policy-v0.1"
    for record in forge.store.validation_records(ref):
        assert record.promotion_policy_version == "promotion-policy-v0.1"


# --- S5.1 plan-conformance: three-case lifecycle distinction (PLAN r0.2 §11/§13) ---


def _unsafe_candidate(forge):
    """Candidate whose counterexample produces a permanent FAIL (omits a precondition)."""
    from veritas_skillforge.contracts import EnvFact

    spec = make_spec(
        name="s51-permanent-fail",
        preconditions=(EnvFact(key="python_version", op="exists"),),
    )
    outcome = forge.propose(spec, PROPOSER_HUMAN)
    ref = outcome.candidate.ref()
    forge.run_validation(ref)
    decision = forge.evaluate_promotion(ref)
    assert decision.verdict == Verdict.FAIL
    return ref, decision


def test_s51_fail_evaluation_transitions_to_rejected_exactly_once(forge):
    ref, decision = _unsafe_candidate(forge)
    events_before = forge.store.status_events(ref)
    assert forge.store.current_status(ref) in (SS.CANDIDATE, SS.VALIDATED)

    recorded = forge.record_promotion_evaluation(decision)
    assert forge.store.current_status(ref) == SS.REJECTED
    rejection_events = [e for e in forge.store.status_events(ref) if e.to_status == SS.REJECTED]
    assert len(rejection_events) == 1
    assert RC.AUTHORITY_ESCALATION_ATTEMPT.value not in rejection_events[0].reason_codes  # quality FAIL, not authority
    assert "COUNTEREXAMPLE_FAILED" in rejection_events[0].reason_codes

    # idempotency: re-record the SAME decision and a freshly evaluated identical one
    forge.record_promotion_evaluation(decision)
    fresh = forge.evaluate_promotion(ref)
    forge.record_promotion_evaluation(fresh)
    rejection_events = [e for e in forge.store.status_events(ref) if e.to_status == SS.REJECTED]
    assert len(rejection_events) == 1, "duplicate REJECTED events appended"
    assert forge.store.verify_status_projection() == ()
    assert forge.store.promotion_decisions(ref)[0].verdict == Verdict.FAIL


def test_s51_insufficient_evaluation_is_recoverable_not_rejected(forge):
    outcome = forge.propose(make_spec(name="s51-insufficient"), PROPOSER_HUMAN)
    ref = outcome.candidate.ref()
    decision = forge.evaluate_promotion(ref)  # no validation yet -> INSUFFICIENT_EVIDENCE
    assert decision.verdict == Verdict.INSUFFICIENT_EVIDENCE
    events_before = forge.store.status_events(ref)
    forge.record_promotion_evaluation(decision)
    assert forge.store.current_status(ref) == SS.CANDIDATE  # unchanged, still eligible
    assert forge.store.status_events(ref) == events_before  # no terminal transition
    # more evidence may still be added and the version can still earn VALIDATED
    forge.run_validation(ref)
    assert forge.store.current_status(ref) == SS.VALIDATED


def test_s51_commit_failures_do_not_reject(forge):
    outcome = forge.propose(make_spec(name="s51-commit-fail"), PROPOSER_HUMAN)
    ref = outcome.candidate.ref()
    forge.run_validation(ref)
    decision = forge.evaluate_promotion(ref)
    events_before = forge.store.status_events(ref)
    # authorization failure
    with pytest.raises(SkillForgeError) as err:
        forge.commit_promotion(decision, EXTERNAL_AGENT)
    assert err.value.code == RC.COMMIT_UNAUTHORIZED.value
    # freshness failure
    from dataclasses import replace

    with pytest.raises(SkillForgeError) as err:
        forge.commit_promotion(replace(decision, evidence_window=()), CURATOR)
    assert err.value.code == RC.STALE_DECISION.value
    # nothing rejected, nothing written
    assert forge.store.current_status(ref) == SS.VALIDATED
    assert forge.store.status_events(ref) == events_before
    assert forge.store.promotion_decisions(ref) == ()


def test_s51_pass_evaluation_record_does_not_promote(forge):
    outcome = forge.propose(make_spec(name="s51-pass-record"), PROPOSER_HUMAN)
    ref = outcome.candidate.ref()
    forge.run_validation(ref)
    decision = forge.evaluate_promotion(ref)
    assert decision.verdict == Verdict.PASS
    forge.record_promotion_evaluation(decision)  # PASS: no lifecycle transition
    assert forge.store.current_status(ref) == SS.VALIDATED  # still awaiting authorized commit
    forge.commit_promotion(decision, CURATOR)  # the ONLY path to PROMOTED
    assert forge.store.current_status(ref) == SS.PROMOTED


def test_s51_evaluate_remains_pure_on_fail(forge):
    ref, _decision = _unsafe_candidate(forge)
    status_before = forge.store.current_status(ref)
    events_before = forge.store.status_events(ref)
    d1 = forge.evaluate_promotion(ref)
    d2 = forge.evaluate_promotion(ref)
    assert d1.verdict == Verdict.FAIL and d1 == d2
    assert forge.store.current_status(ref) == status_before
    assert forge.store.status_events(ref) == events_before  # pure: no writes


def test_s51_rejected_version_is_terminal_repair_is_new_version(forge):
    ref, decision = _unsafe_candidate(forge)
    forge.record_promotion_evaluation(decision)
    assert forge.store.current_status(ref) == SS.REJECTED
    # terminal: no further validation, no promotion, not selectable
    with pytest.raises(SkillForgeError):
        forge.run_validation(ref)
    from veritas_skillforge.contracts import TaskDescriptor
    from benchmarks.scenario_defs import descriptor

    result = forge.select(TaskDescriptor.from_dict(descriptor()))
    assert all(b.skill_id != ref.skill_id for b in result.selected)
    # repair = new version; the historical version stays untouched
    v2 = forge.propose(make_spec(name="s51-permanent-fail"), PROPOSER_HUMAN)
    assert v2.candidate.version == 2
    assert forge.store.current_status(ref) == SS.REJECTED
    assert forge.store.load_spec(ref) == forge.store.load_spec(SkillRef(ref.skill_id, 1))
