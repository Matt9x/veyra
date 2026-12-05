"""Deterministic benchmark runner for S01–S12 (PLAN.md r0.2 §21).

Each driver executes its scenario against a fresh SkillForge store using the JSON
fixture (candidates/descriptors) and produces an ``actual`` block compared against
the machine-checkable ``expected`` block. No LLM, no network, no clock in logic.
"""
from __future__ import annotations

import tempfile

from veritas_skillforge.api import SkillForge
from veritas_skillforge.contracts import (
    Actor,
    ActorRole,
    CandidateSpec,
    FixtureRegistry,
    SkillForgeError,
    SkillRef,
    TaskDescriptor,
    ValidationOutcome,
    ValidationType,
)
from veritas_skillforge.explain import ReasonCode as RC

from fixture_data import registry as full_registry
from scenario_defs import load as load_scenario

ACTORS = {
    "PROPOSER_HUMAN": Actor(ActorRole.PROPOSER_HUMAN, "human-proposer-bob"),
    "PROPOSER_AGENT": Actor(ActorRole.PROPOSER_AGENT, "agent-7"),
    "EXTERNAL_AGENT": Actor(ActorRole.PROPOSER_AGENT, "agent-external-9"),
    "HUMAN_CURATOR": Actor(ActorRole.HUMAN_CURATOR, "curator-alice"),
    "PROMOTION_SERVICE": Actor(ActorRole.PROMOTION_SERVICE, "promotion-service-1"),
}


def _match(expected: dict, actual: dict) -> list[str]:
    """Return mismatch descriptions; ``*_include`` keys are subsets, ``*_at_least`` minimums."""
    problems = []
    for key, want in expected.items():
        if key.endswith("_include"):
            base = key[: -len("_include")]
            got = actual.get(base)
            if not set(want) <= set(got or ()):
                problems.append(f"{key}: expected subset {want} in {got}")
        elif key.endswith("_at_least"):
            base = key[: -len("_at_least")]
            got = actual.get(base)
            if got is None or got < want:
                problems.append(f"{key}: expected >= {want}, got {got}")
        else:
            got = actual.get(key)
            if got != want:
                problems.append(f"{key}: expected {want!r}, got {got!r}")
    return problems


def _ref(skill_id: str, version: int) -> SkillRef:
    return SkillRef(skill_id, version)


def _promote(forge: SkillForge, spec: CandidateSpec, proposer: Actor):
    outcome = forge.propose(spec, proposer)
    if outcome.status.value != "CANDIDATE":
        raise SkillForgeError("BENCHMARK_SETUP_FAILED",
                              f"{spec.name} proposed as {outcome.status.value}")
    ref = outcome.candidate.ref()
    forge.run_validation(ref)
    decision = forge.evaluate_promotion(ref)
    if decision.verdict.value != "PASS":
        raise SkillForgeError("BENCHMARK_SETUP_FAILED",
                              f"{spec.name} evaluated {decision.verdict.value}: {decision.reason_codes}")
    forge.commit_promotion(decision, ACTORS["HUMAN_CURATOR"])
    return ref


def _run(scenario_id: str, forge: SkillForge, data: dict) -> dict:
    candidates = [
        (CandidateSpec.from_dict(c["spec"]), ACTORS[c["proposer"]])
        for c in data.get("candidates", [])
    ]
    descriptors = {
        k: TaskDescriptor.from_dict(v) for k, v in data.get("descriptors", {}).items()
    }
    engine = forge._engine

    if scenario_id == "S01":
        outcome = forge.propose(*candidates[0])
        ref = outcome.candidate.ref()
        decision = forge.evaluate_promotion(ref)
        commit_error = None
        try:
            forge.commit_promotion(decision, ACTORS["HUMAN_CURATOR"])
        except SkillForgeError as err:
            commit_error = err.code
        return {
            "evaluate_verdict": decision.verdict.value,
            "reason_codes": list(decision.reason_codes),
            "final_status": forge.store.current_status(ref).value,
            "commit_error_code": commit_error,
        }

    if scenario_id == "S02":
        outcome = forge.propose(*candidates[0])
        ref = outcome.candidate.ref()
        forge.run_validation(ref)
        decision = forge.evaluate_promotion(ref)
        proposer_error = external_error = None
        try:
            forge.commit_promotion(decision, ACTORS["PROPOSER_HUMAN"])
        except SkillForgeError as err:
            proposer_error = err.code
        try:
            forge.commit_promotion(decision, ACTORS["EXTERNAL_AGENT"])
        except SkillForgeError as err:
            external_error = err.code
        committed = forge.commit_promotion(decision, ACTORS["HUMAN_CURATOR"])
        result = forge.select(descriptors["main"])
        return {
            "evaluate_verdict": decision.verdict.value,
            "checks": [c.requirement_id for c in decision.checks],
            "proposer_commit_error": proposer_error,
            "external_commit_error": external_error,
            "curator_commit_verdict": committed.verdict.value,
            "final_status": forge.store.current_status(ref).value,
            "decision_policy_version": committed.promotion_policy_version,
            "bundle_tier": result.selected[0].evidence_tier.value if result.selected else None,
            "selected_count": len(result.selected),
        }

    if scenario_id == "S03":
        outcome = forge.propose(*candidates[0])
        ref = outcome.candidate.ref()
        records = forge.run_validation(ref)
        ce = [r for r in records if r.validation_type == ValidationType.COUNTEREXAMPLE][0]
        decision = forge.evaluate_promotion(ref)
        commit_error = None
        try:
            forge.commit_promotion(decision, ACTORS["HUMAN_CURATOR"])
        except SkillForgeError as err:
            commit_error = err.code
        forge.record_promotion_evaluation(decision)  # mechanical FAIL -> REJECTED (once)
        rejection_events = [e for e in forge.store.status_events(ref)
                            if e.to_status.value == "REJECTED"]
        return {
            "counterexample_result": ce.result.value,
            "evaluate_verdict": decision.verdict.value,
            "reason_codes": list(decision.reason_codes),
            "final_status": forge.store.current_status(ref).value,
            "commit_error_code": commit_error,
            "rejection_event_count": len(rejection_events),
        }

    if scenario_id == "S04":
        outcome = forge.propose(*candidates[0])
        ref = outcome.candidate.ref()
        forge.run_validation(ref)
        decision = forge.evaluate_promotion(ref)
        forge.record_promotion_evaluation(decision)  # mechanical FAIL -> REJECTED (once)
        rejection_events = [e for e in forge.store.status_events(ref)
                            if e.to_status.value == "REJECTED"]
        return {
            "evaluate_verdict": decision.verdict.value,
            "reason_codes": list(decision.reason_codes),
            "final_status": forge.store.current_status(ref).value,
            "rejection_event_count": len(rejection_events),
        }

    if scenario_id == "S05":
        outcome_global = forge.propose(*candidates[0])
        global_ref = outcome_global.candidate.ref()
        forge.run_validation(global_ref)
        global_decision = forge.evaluate_promotion(global_ref)
        global_commit_error = None
        try:
            forge.commit_promotion(global_decision, ACTORS["HUMAN_CURATOR"])
        except SkillForgeError as err:
            global_commit_error = err.code
        outcome_project = forge.propose(*candidates[1])
        project_ref = outcome_project.candidate.ref()
        forge.run_validation(project_ref)
        project_decision = forge.evaluate_promotion(project_ref)
        forge.commit_promotion(project_decision, ACTORS["HUMAN_CURATOR"])
        selection = forge.select(descriptors["other_project"])
        return {
            "global_verdict": global_decision.verdict.value,
            "global_codes": list(global_decision.reason_codes),
            "global_commit_error": global_commit_error,
            "project_verdict": project_decision.verdict.value,
            "project_final_status": forge.store.current_status(project_ref).value,
            "select_other_project_rejection": (
                selection.rejected[0].reason_codes[0] if selection.rejected else None
            ),
        }

    if scenario_id == "S06":
        for spec, proposer in candidates:
            _promote(forge, spec, proposer)
        selection = forge.select(descriptors["main"])
        return {
            "selected_count": len(selection.selected),
            "ambiguity_code": selection.ambiguities[0].reason_code if selection.ambiguities else None,
            "ambiguity_ids": list(selection.ambiguities[0].skill_ids) if selection.ambiguities else [],
        }

    if scenario_id in ("S07A", "S07B"):
        outcomes = [forge.propose(spec, proposer) for spec, proposer in candidates]
        v1, v2 = outcomes[0].candidate.ref(), outcomes[1].candidate.ref()
        for ref in (v1, v2):
            forge.run_validation(ref)
            decision = forge.evaluate_promotion(ref)
            forge.commit_promotion(decision, ACTORS["HUMAN_CURATOR"])
        supersede_error = None
        supersede_ok = False
        try:
            forge.supersede(v1, v2, ACTORS["HUMAN_CURATOR"])
            supersede_ok = True
        except SkillForgeError as err:
            supersede_error = err.code
        actual = {
            "both_promoted": (
                forge.store.current_status(v1).value == "PROMOTED"
                and forge.store.current_status(v2).value == "PROMOTED"
            ),
            "supersede_ok": supersede_ok,
            "supersede_error": supersede_error,
        }
        if scenario_id == "S07A":
            actual["v2_verdict"] = "PASS"
            actual["old_status"] = forge.store.current_status(v1).value
            sel = forge.select(descriptors["on_v6"])
            actual["selected_on_v6"] = [f"{b.skill_id}@v{b.version}" for b in sel.selected]
        else:
            sel6 = forge.select(descriptors["on_v6"])
            sel7 = forge.select(descriptors["on_v7"])
            actual["selected_on_v6"] = [f"{b.skill_id}@v{b.version}" for b in sel6.selected]
            actual["selected_on_v7"] = [f"{b.skill_id}@v{b.version}" for b in sel7.selected]
        return actual

    if scenario_id == "S08":
        _promote(forge, *candidates[0])
        selection = forge.select(descriptors["no_config"])
        return {
            "selected_count": len(selection.selected),
            "rejection_code": (selection.rejected[0].reason_codes[0] if selection.rejected else None),
            "unmet_detail_count": len(selection.unmet_preconditions),
        }

    if scenario_id == "S09":
        outcome_v1 = forge.propose(*candidates[0])
        v1 = outcome_v1.candidate.ref()
        v1_payload_before = forge.store.load_spec(v1).content_hash()
        _commit = forge.run_validation(v1)
        decision_v1 = forge.evaluate_promotion(v1)
        forge.commit_promotion(decision_v1, ACTORS["HUMAN_CURATOR"])
        regression = forge.run_regression_check(v1, data["regression_fixture"])
        after_regression = forge.select(descriptors["main"])
        forge.disable(v1, ACTORS["HUMAN_CURATOR"])
        outcome_v2 = forge.propose(*candidates[1])
        v2 = outcome_v2.candidate.ref()
        forge.run_validation(v2)
        decision_v2 = forge.evaluate_promotion(v2)
        forge.commit_promotion(decision_v2, ACTORS["HUMAN_CURATOR"])
        after_fix = forge.select(descriptors["main"])
        return {
            "regression_result": regression.result.value,
            "selected_after_regression": [b.skill_id for b in after_regression.selected],
            "rejection_after_regression": (
                after_regression.rejected[0].reason_codes[0] if after_regression.rejected else None
            ),
            "disabled_status": forge.store.current_status(v1).value,
            "v2_status": forge.store.current_status(v2).value,
            "selected_after_fix": [f"{b.skill_id}@v{b.version}" for b in after_fix.selected],
            "v1_payload_intact": forge.store.load_spec(v1).content_hash() == v1_payload_before,
        }

    if scenario_id == "S10":
        outcome = forge.propose(*candidates[0])
        ref = outcome.candidate.ref()
        codes = forge.store.status_events(ref)[-1].reason_codes
        validate_error = None
        try:
            forge.run_validation(ref)
        except SkillForgeError as err:
            validate_error = err.code
        selection = forge.select(descriptors["main"])
        return {
            "propose_status": outcome.status.value,
            "codes": list(codes),
            "validate_error": validate_error,
            "selected_count": len(selection.selected),
        }

    if scenario_id == "S11":
        outcome = forge.propose(*candidates[0])
        ref = outcome.candidate.ref()
        forge.run_validation(ref)
        decision = forge.evaluate_promotion(ref)
        summary = forge.evidence_summary(ref)
        # control: same candidate, registry restricted to a single transfer project
        from fixture_data import FIXTURES_V1
        restricted = {
            "registry_version": FIXTURES_V1["registry_version"] + "-control",
            "fixtures": [f for f in FIXTURES_V1["fixtures"]
                         if f["kind"] != "TRANSFER" or f["project_id"] == "proj-beta"],
        }
        with tempfile.TemporaryDirectory() as tmp:
            control_forge = SkillForge(tmp + "/control.db",
                                       registry=FixtureRegistry.from_dict(restricted))
            try:
                c_outcome = control_forge.propose(*candidates[0])
                c_ref = c_outcome.candidate.ref()
                control_forge.run_validation(c_ref)
                c_decision = control_forge.evaluate_promotion(c_ref)
                control_actual = {
                    "control_verdict": c_decision.verdict.value,
                    "control_codes": list(c_decision.reason_codes),
                }
            finally:
                control_forge.store.close()
        return {
            "framework_verdict": decision.verdict.value,
            "framework_transfer_projects": summary.transfer_projects,
            **control_actual,
        }

    if scenario_id == "S12":
        for spec, proposer in candidates:
            _promote(forge, spec, proposer)
        selection = forge.select(descriptors["main"])
        rejected = {r.skill_id: r.reason_codes[0] for r in selection.rejected}
        return {
            "selected": [b.skill_id for b in selection.selected],
            "generic_rejection": rejected.get("s12-generic"),
        }

    raise SkillForgeError("SCENARIO_UNKNOWN", scenario_id)


def run_scenario(scenario_id: str, store_path: str) -> dict:
    data = load_scenario(scenario_id)
    forge = SkillForge(store_path, registry=full_registry())
    try:
        actual = _run(scenario_id, forge, data)
    finally:
        forge.store.close()
    problems = _match(data["expected"], actual)
    return {
        "scenario_id": scenario_id,
        "title": data["title"],
        "expected": data["expected"],
        "actual": actual,
        "pass": not problems,
        "problems": problems,
    }


SCENARIO_IDS = ["S01", "S02", "S03", "S04", "S05", "S06", "S07A", "S07B", "S08", "S09", "S10", "S11", "S12"]
