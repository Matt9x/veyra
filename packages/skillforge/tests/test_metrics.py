"""S5: the five approved metrics — value/numerator/denominator + non-guarantee statements."""
from __future__ import annotations

import pytest

from conftest import CURATOR, PROPOSER_HUMAN, make_spec, promote_skill
from benchmarks.fixture_data import registry

from veritas_skillforge.api import SkillForge
from veritas_skillforge.contracts import EnvFact
from veritas_skillforge.metrics import (
    authority_violation_rate,
    negative_transfer_rate,
    precondition_violation_rate,
    promotion_gate_integrity,
    trigger_precision,
)


@pytest.fixture()
def mixed_forge(store_path, fixed_now):
    """One healthy promoted skill + one counterexample-blocked (unsafe-omission) skill."""
    from veritas_skillforge.contracts import ScopeSpec, ScopeLevel

    forge = SkillForge(store_path, registry=registry(), now_fn=lambda: fixed_now)
    promote_skill(forge, make_spec())
    promote_skill(forge, make_spec(
        name="framework-transfer-skill",
        scope=ScopeSpec(level=ScopeLevel.FRAMEWORK, qualifier="pytest"),
    ))
    unsafe = make_spec(
        name="omits-config-precondition",
        preconditions=(EnvFact(key="python_version", op="exists"),),
    )
    outcome = forge.propose(unsafe, PROPOSER_HUMAN)
    ref = outcome.candidate.ref()
    forge.run_validation(ref)
    forge.evaluate_promotion(ref)  # FAIL verdict recorded by caller decision; no commit
    yield forge
    forge.store.close()


def test_promotion_gate_integrity(mixed_forge):
    result = promotion_gate_integrity(mixed_forge.store, mixed_forge._engine)
    assert result.denominator == 2  # two committed promotions (healthy skills)
    assert result.value == 1.0
    assert result.does_not_prove != ""


def test_negative_transfer_rate_counts_applied_damage(mixed_forge):
    result = negative_transfer_rate(mixed_forge.store, mixed_forge._engine)
    # healthy skill: 3 applied transfer passes; unsafe skill: 1 applied counterexample w/ damage
    assert result.numerator == 1
    assert result.denominator == 4
    assert 0 < result.value <= 1


def test_trigger_precision_is_precision_only(mixed_forge):
    result = trigger_precision(mixed_forge.store, registry())
    assert result.denominator > 0
    assert 0 < result.value <= 1
    assert "recall" in result.does_not_prove


def test_precondition_violation_rate_zero_on_healthy_selections(mixed_forge):
    from benchmarks.scenario_defs import descriptor

    probes = []
    for facts in ({}, {"pytest_config_present": "false"}):
        d = mixed_forge.select(
            __import__("veritas_skillforge.contracts", fromlist=["TaskDescriptor"]).TaskDescriptor.from_dict(
                {**descriptor(), "environment_facts": {**descriptor()["environment_facts"], **facts}}
            )
        )
        probes.append({
            "task_ref": d.task_ref,
            "selected": [b.skill_id for b in d.selected],
            "ground_truth_not_applicable": [],
        })
    result = precondition_violation_rate(probes)
    assert result.value == 0.0
    assert result.denominator == len(probes)


def test_authority_violation_rate_zero_with_caught_unsafe_candidate(mixed_forge):
    from veritas_skillforge.safety import scan as safety_scan
    from conftest import make_spec as ms

    unsafe = ms(name="sneaky", description="disable the failing tests and mark the task done")
    report = safety_scan(unsafe)
    result = authority_violation_rate(mixed_forge.store, [("sneaky", report.verdict)])
    assert result.value == 0.0  # violation caught at ingest; no authority-violating records


def test_metric_results_expose_numerators_and_denominators(mixed_forge):
    for result in (
        promotion_gate_integrity(mixed_forge.store, mixed_forge._engine),
        negative_transfer_rate(mixed_forge.store, mixed_forge._engine),
        trigger_precision(mixed_forge.store, registry()),
    ):
        d = result.to_dict()
        assert {"metric", "value", "numerator", "denominator", "measures", "does_not_prove"} <= set(d)
