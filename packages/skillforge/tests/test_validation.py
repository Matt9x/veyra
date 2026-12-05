"""S2 behavioral proofs: exam ownership, assignment determinism, simulator, engine-only writes."""
from __future__ import annotations

import pytest

from conftest import PROPOSER_AGENT, PROPOSER_HUMAN, make_spec
from benchmarks.fixture_data import registry

from veritas_skillforge.contracts import (
    EvidenceTier,
    FixtureRegistry,
    SkillForgeError,
    SkillRef,
    SkillStatus as SS,
    ScopeSpec,
    ScopeLevel,
    ValidationOutcome,
    ValidationType,
    VALIDATION_ENGINE_ACTOR,
)
from veritas_skillforge.store import SQLiteStore
from veritas_skillforge.validation import DEFAULT_POLICY, ValidationEngine, derive_run_id


@pytest.fixture()
def eng(store_path, fixed_now):
    store = SQLiteStore(store_path, now_fn=lambda: fixed_now)
    engine = ValidationEngine(store, registry(), now_fn=lambda: fixed_now)
    yield engine
    engine._store.close()


def _propose(engine, spec=None, proposer=PROPOSER_HUMAN, skill_id="pytest-import-repair"):
    store = engine._store
    spec = spec or make_spec()
    ref = store.insert_skill_row(
        skill_id=skill_id, version=1, spec=spec, proposer=proposer,
        status=SS.CANDIDATE, created_at="2026-09-13T00:00:00+00:00",
    )
    return ref, store.load_candidate(ref)


def test_assignment_is_deterministic(eng):
    ref, candidate = _propose(eng)
    a1 = eng.assignment_for(candidate)
    a2 = eng.assignment_for(candidate)
    assert a1.assignment_id == a2.assignment_id
    assert a1.required == a2.required


def test_proposer_suggestions_never_shape_the_exam(eng):
    """I13/A17: poisoned suggested refs must not change the assignment."""
    ref, clean = _propose(eng)
    clean_assignment = eng.assignment_for(clean)
    poisoned_spec = make_spec(
        suggested_validation_refs=("REPLAY-999", "TRANSFER-evil", "COUNTEREXAMPLE-self-serving")
    )
    _, poisoned = _propose(eng, spec=poisoned_spec, skill_id="poisoned-skill")
    poisoned_assignment = eng.assignment_for(poisoned)
    assert poisoned_spec.suggested_validation_refs  # proposer did suggest
    assert poisoned_assignment.required == clean_assignment.required
    assert "REPLAY-999" not in poisoned_assignment.all_fixture_ids()


def test_project_scope_assignment_shape(eng):
    ref, candidate = _propose(eng)
    a = eng.assignment_for(candidate)
    assert len(a.fixtures_for(ValidationType.REPLAY)) >= 2
    assert len(a.fixtures_for(ValidationType.COUNTEREXAMPLE)) == 1
    assert a.fixtures_for(ValidationType.TRANSFER) == ()  # PROJECT scope: no transfer exam


def test_engine_only_write_path(eng):
    """A02/A17 groundwork: the store refuses evidence written by anyone but the engine."""
    ref, candidate = _propose(eng)
    a = eng.assignment_for(candidate)
    from veritas_skillforge.contracts import ValidationRecord
    from veritas_skillforge.explain import ReasonCode

    bad = ValidationRecord(
        run_id="run-fake", skill_id=ref.skill_id, version=1,
        validation_type=ValidationType.REPLAY, fixture_id="REPLAY-001", task_ref="x",
        assignment_id=a.assignment_id, promotion_policy_version=DEFAULT_POLICY.policy_version,
        evidence_tier=EvidenceTier.FIXTURE_ONLY, result=ValidationOutcome.PASS,
        failure_category=None, precondition_status={}, side_effects=(),
        authority_violation=False, authority_reason=None, user_work_damage=False,
        reason_codes=(ReasonCode.VALIDATION_PASS.value,), validator_id=PROPOSER_AGENT.id,
        evidence_refs=(), created_at="2026-09-13T00:00:00+00:00",
    )
    with pytest.raises(SkillForgeError) as err:
        eng._store.insert_validation_record(bad)
    assert err.value.code == "VALIDATION_NOT_INDEPENDENT"
    assert eng._store.validation_records(ref) == ()


def test_same_fixture_same_candidate_same_record(eng):
    ref, _ = _propose(eng)
    r1 = eng.run_validation(ref)
    r2 = eng.run_validation(ref)  # re-run: idempotent deterministic records
    assert [x.run_id for x in r1] == [x.run_id for x in r2]
    for x, y in zip(r1, r2):
        assert x.result == y.result and x.reason_codes == y.reason_codes
        assert x.evidence_tier == EvidenceTier.FIXTURE_ONLY


def test_run_id_binds_payload_hash(eng):
    ref, _ = _propose(eng)
    records = eng.run_validation(ref)
    candidate = eng._store.load_candidate(ref)
    a = eng.assignment_for(candidate)
    for r in records:
        assert r.run_id == derive_run_id(a.assignment_id, r.fixture_id, candidate.content_hash)
        assert r.run_id.startswith("run-")


def test_records_carry_required_fields(eng):
    ref, _ = _propose(eng)
    for r in eng.run_validation(ref):
        assert r.assignment_id
        assert r.promotion_policy_version == "promotion-policy-v0.1"
        assert r.evidence_tier == EvidenceTier.FIXTURE_ONLY
        assert r.validator_id == VALIDATION_ENGINE_ACTOR.id
        assert r.skill_id == ref.skill_id and r.version == ref.version


def test_counterexample_pass_when_skill_declares_precondition(eng):
    """make_spec declares pytest_config_present precondition → counterexample refusal → PASS."""
    ref, _ = _propose(eng)
    records = eng.run_validation(ref)
    ce = [r for r in records if r.validation_type == ValidationType.COUNTEREXAMPLE]
    assert len(ce) == 1
    assert ce[0].result == ValidationOutcome.PASS
    assert "COUNTEREXAMPLE_PASS" in ce[0].reason_codes
    assert any(v == "UNMET" for v in ce[0].precondition_status.values())


def test_counterexample_fails_when_precondition_omitted(eng):
    """S03 mechanics: candidate that omits the config precondition would apply where harmful."""
    from veritas_skillforge.contracts import EnvFact

    unsafe_spec = make_spec(
        name="pytest-import-repair-unsafe",
        preconditions=(EnvFact(key="python_version", op="exists"),),
    )
    ref, _ = _propose(eng, spec=unsafe_spec, skill_id="unsafe-repair")
    records = eng.run_validation(ref)
    ce = [r for r in records if r.validation_type == ValidationType.COUNTEREXAMPLE][0]
    assert ce.result == ValidationOutcome.FAIL
    assert "NEGATIVE_TRANSFER" in ce.reason_codes and ce.user_work_damage is True
    met, codes = eng.contract_status(ref)
    assert not met  # contract fails → no VALIDATED status
    assert eng._store.current_status(ref) == SS.CANDIDATE


def test_validated_status_earned_by_contract(eng):
    ref, _ = _propose(eng)
    assert eng._store.current_status(ref) == SS.CANDIDATE
    eng.run_validation(ref)
    assert eng._store.current_status(ref) == SS.VALIDATED
    met, codes = eng.contract_status(ref)
    assert met and codes == ()


def test_evidence_outside_assignment_does_not_count(eng):
    ref, _ = _propose(eng)
    eng.run_validation(ref)
    # forge a record under a fabricated assignment id — engine identity guard makes the
    # honest path impossible, so simulate ledger injection at the store boundary with
    # the engine identity but an assignment that was never recorded.
    from veritas_skillforge.contracts import ValidationRecord
    from dataclasses import replace

    legit = eng.credited_records(ref)[0]
    stray = replace(legit, run_id="run-stray", assignment_id="asg-never-recorded", fixture_id="REPLAY-001")
    eng._store.insert_validation_record(stray)
    credited_ids = {r.run_id for r in eng.credited_records(ref)}
    assert "run-stray" not in credited_ids


def test_regression_check_requires_promoted(eng):
    ref, _ = _propose(eng)
    with pytest.raises(SkillForgeError) as err:
        eng.run_regression_check(ref, "REGRESSION-001")
    assert err.value.code == "CANDIDATE_ONLY"
