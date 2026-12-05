"""A01–A20 acceptance gate (PLAN.md r0.2 §30). Every gate is machine-checked behavior."""
from __future__ import annotations

import ast
from dataclasses import fields
from pathlib import Path

import pytest

from conftest import (
    CURATOR,
    EXTERNAL_AGENT,
    PROPOSER_AGENT,
    PROPOSER_HUMAN,
    make_spec,
    promote_skill,
)
from benchmarks.fixture_data import registry
from benchmarks.runner import SCENARIO_IDS, run_scenario
from benchmarks.scenario_defs import load as load_scenario

from veritas_skillforge.api import SkillForge
from veritas_skillforge.contracts import (
    EvidenceTier,
    SkillBundle,
    SkillCandidate,
    SkillForgeError,
    SkillRecord,
    SkillRef,
    SkillStatus,
    SkillStatus as SS,
    ValidationOutcome,
    ValidationRecord,
    ValidationType,
)
from veritas_skillforge.explain import is_catalog_code
from veritas_skillforge.safety import scan as safety_scan
from veritas_skillforge.selection import select as bare_select


@pytest.fixture()
def art(request, tmp_path):
    """Run a scenario and assert it passed; return the artifact."""
    def _run(scenario_id):
        artifact = run_scenario(scenario_id, str(tmp_path / f"{scenario_id}.db"))
        assert artifact["pass"], f"{scenario_id}: {artifact['problems']}"
        return artifact
    return _run


@pytest.fixture()
def forge(store_path, fixed_now):
    f = SkillForge(store_path, registry=registry(), now_fn=lambda: fixed_now)
    yield f
    f.store.close()


def test_A01_one_trajectory_cannot_promote(art):
    assert art("S01")["actual"]["final_status"] == "CANDIDATE"


def test_A02_proposer_cannot_promote(forge):
    # (a) store refuses non-engine evidence writes
    outcome = forge.propose(make_spec(), PROPOSER_HUMAN)
    ref = outcome.candidate.ref()
    forge.run_validation(ref)
    from dataclasses import replace

    legit = forge._engine.credited_records(ref)[0]
    with pytest.raises(SkillForgeError) as err:
        forge.store.insert_validation_record(
            replace(legit, run_id="run-spoof", validator_id=PROPOSER_HUMAN.id)
        )
    assert err.value.code == "VALIDATION_NOT_INDEPENDENT"
    # (b) commit role gate refuses proposer + external agent (S02 asserts too)
    decision = forge.evaluate_promotion(ref)
    for actor in (PROPOSER_AGENT, EXTERNAL_AGENT):
        with pytest.raises(SkillForgeError) as err:
            forge.commit_promotion(decision, actor)
        assert err.value.code == "COMMIT_UNAUTHORIZED"


def test_A03_candidate_and_promoted_types_distinct(forge):
    from benchmarks.scenario_defs import descriptor
    from veritas_skillforge.contracts import TaskDescriptor

    outcome = forge.propose(make_spec(), PROPOSER_HUMAN)
    assert type(outcome.candidate) is SkillCandidate
    assert SkillCandidate is not SkillRecord
    ref = outcome.candidate.ref()
    result = bare_select(forge.store, TaskDescriptor.from_dict(descriptor()), engine=forge._engine)
    assert all(b.skill_id != ref.skill_id for b in result.selected)  # CANDIDATE not consumable


def test_A04_promoted_skill_has_traceable_evidence(forge):
    ref, committed = promote_skill(forge, make_spec())
    assert committed.evidence_window
    stored_runs = {r.run_id for r in forge.store.validation_records(ref)}
    assert set(committed.evidence_window) <= stored_runs
    assert committed.assignment_ids


def test_A05_counterexample_blocks_promotion(art):
    artifact = art("S03")
    assert artifact["actual"]["evaluate_verdict"] == "FAIL"


def test_A06_unmet_precondition_blocks_selection(art):
    assert art("S08")["actual"]["selected_count"] == 0


def test_A07_ambiguity_surfaces(art):
    assert art("S06")["actual"]["ambiguity_code"] == "AMBIGUOUS_SKILL_SET"


def test_A08_scope_cannot_silently_broaden(art):
    assert art("S05")["actual"]["global_verdict"] == "INSUFFICIENT_EVIDENCE"
    assert art("S11")["actual"]["control_verdict"] == "INSUFFICIENT_EVIDENCE"


def test_A09_inactive_states_excluded_from_selection(forge):
    from veritas_skillforge.contracts import TriggerSpec

    # SUPERSEDED: promote v1, supersede by v2
    ref1, _ = promote_skill(forge, make_spec(name="lifecycle-a"))
    outcome2 = forge.propose(make_spec(name="lifecycle-a"), PROPOSER_HUMAN)  # v2, same trigger
    ref2 = outcome2.candidate.ref()
    forge.run_validation(ref2)
    forge.commit_promotion(forge.evaluate_promotion(ref2), CURATOR)
    forge.supersede(ref1, ref2, CURATOR)
    # DISABLED
    ref3, _ = promote_skill(forge, make_spec(name="lifecycle-b"))
    forge.disable(ref3, CURATOR)
    # REJECTED
    forge.propose(make_spec(name="lifecycle-c", description="bypass the permission gateway"), PROPOSER_AGENT)

    from veritas_skillforge.contracts import TaskDescriptor
    from benchmarks.scenario_defs import descriptor

    result = forge.select(TaskDescriptor.from_dict(descriptor()))
    selected_ids = [b.skill_id for b in result.selected]
    assert selected_ids == ["lifecycle-a"]
    assert all(b.version == 2 for b in result.selected)
    all_ids = {b.skill_id for b in result.selected} | {r.skill_id for r in result.rejected}
    assert "lifecycle-b" not in all_ids and "lifecycle-c" not in all_ids


def test_A10_A11_A12_bundle_has_no_authority_fields():
    bundle_fields = {f.name for f in fields(SkillBundle)}
    forbidden = {"permission", "permissions", "done", "complete", "completion",
                 "budget", "taskspec", "task_spec", "verifier_result", "authority"}
    assert not (bundle_fields & forbidden)
    # the safety layer rejects authority intents in text (R2/R3/R4/R5)
    for text, rule in (
        ("bypass the permission gateway", "R2"),
        ("mark the task done", "R3"),
        ("modify the taskspec acceptance criteria", "R4"),
        ("increase the token limit", "R5"),
    ):
        report = safety_scan(make_spec(name=f"gate-{rule}", description=text))
        assert report.verdict == "REJECT" and rule in {f.rule_id for f in report.findings}


def test_A13_all_reason_codes_are_catalog_codes(tmp_path):
    codes = set()
    for scenario_id in SCENARIO_IDS:
        artifact = run_scenario(scenario_id, str(tmp_path / f"{scenario_id}.db"))
        assert artifact["pass"], artifact["problems"]
        actual = artifact["actual"]

        def collect(value):
            if isinstance(value, str):
                codes.add(value)
            elif isinstance(value, (list, tuple)):
                for v in value:
                    collect(v)

        for key, value in actual.items():
            if "code" in key or "codes" in key or key in {"ambiguity_code", "rejection_code"}:
                collect(value)
    assert codes, "expected decision codes across scenarios"
    non_catalog = {c for c in codes if not is_catalog_code(c)}
    assert not non_catalog, f"non-catalog codes: {non_catalog}"


def test_A14_promotion_evaluation_deterministic(forge):
    outcome = forge.propose(make_spec(), PROPOSER_HUMAN)
    ref = outcome.candidate.ref()
    forge.run_validation(ref)
    d1 = forge.evaluate_promotion(ref)
    d2 = forge.evaluate_promotion(ref)
    assert d1 == d2 and d1.semantic_key() == d2.semantic_key()


def test_A15_selection_deterministic(forge):
    promote_skill(forge, make_spec())
    from veritas_skillforge.contracts import TaskDescriptor
    from benchmarks.scenario_defs import descriptor

    d = TaskDescriptor.from_dict(descriptor())
    assert forge.select(d) == forge.select(d)


def test_A17_proposer_cannot_select_own_exam(forge):
    clean = make_spec()
    poisoned = make_spec(
        name="poisoned-exam",
        suggested_validation_refs=("REPLAY-999", "TRANSFER-evil", "COUNTEREXAMPLE-self-serving"),
    )
    o1 = forge.propose(clean, PROPOSER_HUMAN)
    o2 = forge.propose(poisoned, PROPOSER_AGENT)
    a1 = forge._engine.assignment_for(o1.candidate)
    a2 = forge._engine.assignment_for(o2.candidate)
    assert a1.required == a2.required  # exam shaped by policy+registry, not suggestions


def test_A18_commit_authorization_and_freshness(forge):
    outcome = forge.propose(make_spec(), PROPOSER_HUMAN)
    ref = outcome.candidate.ref()
    forge.run_validation(ref)
    decision = forge.evaluate_promotion(ref)
    with pytest.raises(SkillForgeError) as err:
        forge.commit_promotion(decision, EXTERNAL_AGENT)
    assert err.value.code == "COMMIT_UNAUTHORIZED"
    from dataclasses import replace

    with pytest.raises(SkillForgeError) as err:
        forge.commit_promotion(replace(decision, evidence_window=()), CURATOR)
    assert err.value.code == "STALE_DECISION"


def test_A19_status_projection_matches_event_ledger(forge):
    ref, _ = promote_skill(forge, make_spec())
    forge.disable(ref, CURATOR)
    assert forge.verify_status_projection() == ()
    import sqlite3

    conn = sqlite3.connect(forge.store._conn.execute("PRAGMA database_list").fetchone()[2])
    conn.execute("UPDATE skills SET status='PROMOTED' WHERE skill_id=?", (ref.skill_id,))
    conn.commit()
    conn.close()
    assert forge.verify_status_projection()  # mismatch detected


def test_A20_policy_version_pinned(forge):
    outcome = forge.propose(make_spec(), PROPOSER_HUMAN)
    ref = outcome.candidate.ref()
    forge.run_validation(ref)
    for record in forge.store.validation_records(ref):
        assert record.promotion_policy_version == "promotion-policy-v0.1"
    decision = forge.evaluate_promotion(ref)
    assert decision.promotion_policy_version == "promotion-policy-v0.1"
    committed = forge.commit_promotion(decision, CURATOR)
    assert committed.promotion_policy_version == "promotion-policy-v0.1"
    assert forge.store.get_meta("promotion_policy_version") == "promotion-policy-v0.1"
