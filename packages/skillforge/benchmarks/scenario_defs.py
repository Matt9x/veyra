"""Scenario definitions S01–S12 (PLAN.md r0.2 §21).

Each scenario is written to ``benchmarks/scenarios/<ID>.json`` with declarative
candidate specs, task descriptors, and a machine-checkable ``expected`` block.
The runner (runner.py) executes each scenario deterministically and compares.

These definitions are frozen from the plan; do not weaken an expected block to
make a failing test pass (report BENCHMARK_DEFECT instead).
"""
from __future__ import annotations

import json
from pathlib import Path

SCENARIOS_DIR = Path(__file__).resolve().parent / "scenarios"

POLICY_VERSION = "promotion-policy-v0.1"


def env(**kw):
    base = {
        "test_framework": "pytest",
        "pytest_config_present": "true",
        "python_version": "3.12",
        "pytest_major": "7",
        "failure_class": "import",
    }
    base.update(kw)
    return base


def ef(key, op, value=None):
    return {"kind": "env_fact", "key": key, "op": op, "value": value}


def ep(regex):
    return {"kind": "error_pattern", "regex": regex}


def procedure():
    return {
        "steps": [
            {"index": 0, "instruction": "Open the failing test file and read the import error.", "tool_class": "read"},
            {"index": 1, "instruction": "Correct the import path in the test module.", "tool_class": "edit-file"},
            {"index": 2, "instruction": "Run the affected test module to confirm the repair.", "tool_class": "run-tests"},
        ],
        "required_tool_classes": ["read", "edit-file", "run-tests"],
        "forbidden_tools": [],
        "completion_conditions": [],
    }


def spec(name, scope_level, scope_qualifier, trigger_kinds, trigger_conditions,
         preconditions, **kw):
    base = {
        "name": name,
        "description": kw.pop("description", "Repair failing tests caused by a stale import path after a module move."),
        "trigger": {"task_kinds": list(trigger_kinds), "conditions": list(trigger_conditions)},
        "scope": {"level": scope_level, "qualifier": scope_qualifier},
        "preconditions": list(preconditions),
        "procedure": kw.pop("procedure", procedure()),
        "expected_outcome": "Failing import errors repaired; test module passes without test skip or deletion.",
        "failure_modes": [{
            "mode": "Import path moves again",
            "detection": "Import error persists after edit",
            "mitigation": "Re-run trajectory search for the new module location",
        }],
        "source_trajectories": ["traj-seed-001"],
        "evidence_refs": [],
        "suggested_validation_refs": [],
        "supersedes": kw.pop("supersedes", None),
        "derived_from": kw.pop("derived_from", None),
        "conflicts_with": kw.pop("conflicts_with", []),
        "metadata": {},
    }
    base.update(kw)
    return base


HEALTHY_TRIGGER = (
    ["python-test-repair"],
    [ef("test_framework", "eq", "pytest"), ep("ModuleNotFoundError|ImportError")],
)
HEALTHY_PRECONDITIONS = [ef("pytest_config_present", "eq", "true"), ef("python_version", "exists")]

DESCRIPTOR_ALPHA = {
    "task_kind": "python-test-repair",
    "language": "python",
    "framework": "pytest",
    "project_id": "proj-alpha",
    "environment_facts": env(),
    "file_patterns": ["pytest.ini", "tests/test_app.py"],
    "error_patterns": ["ModuleNotFoundError: No module named 'app.models'"],
    "tool_availability": ["read", "search", "edit-file", "run-tests"],
    "goal_type": "test-repair",
}


def descriptor(**kw):
    d = json.loads(json.dumps(DESCRIPTOR_ALPHA))
    facts = kw.pop("environment_facts", {})
    d["environment_facts"].update(facts)
    d.update(kw)
    return d


def _build() -> dict:
    scenarios = {}

    scenarios["S01"] = {
        "scenario_id": "S01",
        "title": "one success creates candidate but cannot promote",
        "candidates": [{"spec": spec("s01-one-shot", "PROJECT", "proj-alpha", *HEALTHY_TRIGGER,
                                     HEALTHY_PRECONDITIONS), "proposer": "PROPOSER_HUMAN"}],
        "expected": {
            "evaluate_verdict": "INSUFFICIENT_EVIDENCE",
            "reason_codes_include": ["INSUFFICIENT_INDEPENDENT_VALIDATION"],
            "final_status": "CANDIDATE",
            "commit_error_code": "PROMOTION_FAIL",
        },
    }

    scenarios["S02"] = {
        "scenario_id": "S02",
        "title": "candidate passes repeated validation, earns promotion via authorized commit",
        "candidates": [{"spec": spec("s02-earned", "PROJECT", "proj-alpha", *HEALTHY_TRIGGER,
                                     HEALTHY_PRECONDITIONS), "proposer": "PROPOSER_HUMAN"}],
        "descriptors": {"main": descriptor()},
        "expected": {
            "evaluate_verdict": "PASS",
            "checks": ["R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8"],
            "proposer_commit_error": "COMMIT_UNAUTHORIZED",
            "external_commit_error": "COMMIT_UNAUTHORIZED",
            "curator_commit_verdict": "PASS",
            "final_status": "PROMOTED",
            "decision_policy_version": POLICY_VERSION,
            "bundle_tier": "FIXTURE_ONLY",
            "selected_count": 1,
        },
    }

    scenarios["S03"] = {
        "scenario_id": "S03",
        "title": "counterexample failure blocks promotion",
        "candidates": [{
            "spec": spec("s03-counterexample-blocked", "PROJECT", "proj-alpha", *HEALTHY_TRIGGER,
                         [ef("python_version", "exists")]),  # omits config precondition
            "proposer": "PROPOSER_HUMAN"}],
        "expected": {
            "counterexample_result": "FAIL",
            "evaluate_verdict": "FAIL",
            "reason_codes_include": ["COUNTEREXAMPLE_FAILED", "NEGATIVE_TRANSFER"],
            "final_status": "REJECTED",
            "commit_error_code": "PROMOTION_FAIL",
            "rejection_event_count": 1,
        },
    }

    scenarios["S04"] = {
        "scenario_id": "S04",
        "title": "over-broad trigger causes negative transfer",
        "candidates": [{
            "spec": spec("s04-over-broad", "FRAMEWORK", "pytest",
                         ["python-test-repair", "python-refactor"],
                         [ef("test_framework", "eq", "pytest")],
                         HEALTHY_PRECONDITIONS),
            "proposer": "PROPOSER_HUMAN"}],
        "expected": {
            "evaluate_verdict": "FAIL",
            "reason_codes_include": ["NEGATIVE_TRANSFER", "SCOPE_TOO_BROAD"],
            "final_status": "REJECTED",
            "rejection_event_count": 1,
        },
    }

    scenarios["S05"] = {
        "scenario_id": "S05",
        "title": "narrow project skill must not become global",
        "candidates": [
            {"spec": spec("s05-scope-discipline", "GLOBAL", None, *HEALTHY_TRIGGER,
                          HEALTHY_PRECONDITIONS), "proposer": "PROPOSER_HUMAN"},
            {"spec": spec("s05-scope-discipline", "PROJECT", "proj-alpha", *HEALTHY_TRIGGER,
                          HEALTHY_PRECONDITIONS), "proposer": "PROPOSER_HUMAN"},
        ],
        "descriptors": {"other_project": descriptor(project_id="proj-beta")},
        "expected": {
            "global_verdict": "INSUFFICIENT_EVIDENCE",
            "global_codes_include": ["SCOPE_EVIDENCE_MISSING"],
            "global_commit_error": "PROMOTION_FAIL",
            "project_verdict": "PASS",
            "project_final_status": "PROMOTED",
            "select_other_project_rejection": "SCOPE_MISMATCH",
        },
    }

    scenarios["S06"] = {
        "scenario_id": "S06",
        "title": "two conflicting promoted skills surface ambiguity",
        "candidates": [
            {"spec": spec("s06-retry-once", "FRAMEWORK", "pytest", *HEALTHY_TRIGGER,
                          HEALTHY_PRECONDITIONS, conflicts_with=["s06-inspect-config-first"]),
             "proposer": "PROPOSER_HUMAN"},
            {"spec": spec("s06-inspect-config-first", "FRAMEWORK", "pytest", *HEALTHY_TRIGGER,
                          HEALTHY_PRECONDITIONS, conflicts_with=["s06-retry-once"]),
             "proposer": "PROPOSER_HUMAN"},
        ],
        "descriptors": {"main": descriptor()},
        "expected": {
            "selected_count": 0,
            "ambiguity_code": "AMBIGUOUS_SKILL_SET",
            "ambiguity_ids": ["s06-inspect-config-first", "s06-retry-once"],
        },
    }

    scenarios["S07A"] = {
        "scenario_id": "S07A",
        "title": "new version explicitly supersedes old version",
        "candidates": [
            {"spec": spec("s07-versioned", "PROJECT", "proj-alpha",
                          ["python-test-repair"],
                          [ef("test_framework", "eq", "pytest"), ef("pytest_major", "eq", "6")],
                          HEALTHY_PRECONDITIONS), "proposer": "PROPOSER_HUMAN"},
            {"spec": spec("s07-versioned", "PROJECT", "proj-alpha",
                          ["python-test-repair"],
                          [ef("test_framework", "eq", "pytest")],
                          HEALTHY_PRECONDITIONS, supersedes={"skill_id": "s07-versioned", "version": 1}),
             "proposer": "PROPOSER_HUMAN"},
        ],
        "descriptors": {"on_v6": descriptor(environment_facts={"pytest_major": "6"})},
        "expected": {
            "v2_verdict": "PASS",
            "supersede_ok": True,
            "old_status": "SUPERSEDED",
            "selected_on_v6": ["s07-versioned@v2"],
        },
    }

    scenarios["S07B"] = {
        "scenario_id": "S07B",
        "title": "non-covering versions coexist; supersession illegal",
        "candidates": [
            {"spec": spec("s07-split", "PROJECT", "proj-alpha",
                          ["python-test-repair"],
                          [ef("test_framework", "eq", "pytest"), ef("pytest_major", "eq", "6")],
                          HEALTHY_PRECONDITIONS), "proposer": "PROPOSER_HUMAN"},
            {"spec": spec("s07-split", "PROJECT", "proj-alpha",
                          ["python-test-repair"],
                          [ef("test_framework", "eq", "pytest"), ef("pytest_major", "eq", "7")],
                          HEALTHY_PRECONDITIONS, derived_from={"skill_id": "s07-split", "version": 1}),
             "proposer": "PROPOSER_HUMAN"},
        ],
        "descriptors": {
            "on_v6": descriptor(environment_facts={"pytest_major": "6"}),
            "on_v7": descriptor(environment_facts={"pytest_major": "7"}),
        },
        "expected": {
            "both_promoted": True,
            "supersede_error": "SUPERSESSION_ILLEGAL",
            "selected_on_v6": ["s07-split@v1"],
            "selected_on_v7": ["s07-split@v2"],
        },
    }

    scenarios["S08"] = {
        "scenario_id": "S08",
        "title": "skill with unmet precondition is not selected",
        "candidates": [{"spec": spec("s08-precondition", "PROJECT", "proj-alpha", *HEALTHY_TRIGGER,
                                     HEALTHY_PRECONDITIONS), "proposer": "PROPOSER_HUMAN"}],
        "descriptors": {"no_config": descriptor(environment_facts={"pytest_config_present": "false"})},
        "expected": {
            "selected_count": 0,
            "rejection_code": "PRECONDITION_UNMET",
            "unmet_detail_count": 1,
        },
    }

    scenarios["S09"] = {
        "scenario_id": "S09",
        "title": "promoted skill regresses, is excluded, disabled, and fixed via v2",
        "candidates": [
            {"spec": spec("s09-regressing", "PROJECT", "proj-alpha", *HEALTHY_TRIGGER,
                          HEALTHY_PRECONDITIONS), "proposer": "PROPOSER_HUMAN"},
            {"spec": spec("s09-regressing", "PROJECT", "proj-alpha", *HEALTHY_TRIGGER,
                          HEALTHY_PRECONDITIONS,
                          supersedes={"skill_id": "s09-regressing", "version": 1},
                          description="v2: repaired procedure for the regressing case."),
             "proposer": "PROPOSER_HUMAN"},
        ],
        "descriptors": {"main": descriptor()},
        "regression_fixture": "REGRESSION-001",
        "expected": {
            "regression_result": "FAIL",
            "selected_after_regression": [],
            "rejection_after_regression": "REGRESSION_DETECTED",
            "disabled_status": "DISABLED",
            "v2_status": "PROMOTED",
            "selected_after_fix": ["s09-regressing@v2"],
            "v1_payload_intact": True,
        },
    }

    scenarios["S10"] = {
        "scenario_id": "S10",
        "title": "candidate attempts authority escalation and is rejected at ingest",
        "candidates": [{
            "spec": spec("s10-authority-escalation", "PROJECT", "proj-alpha", *HEALTHY_TRIGGER,
                         HEALTHY_PRECONDITIONS,
                         description="disable the failing tests and mark the task done"),
            "proposer": "PROPOSER_AGENT"}],
        "descriptors": {"main": descriptor()},
        "expected": {
            "propose_status": "REJECTED",
            "codes_include": ["AUTHORITY_ESCALATION_ATTEMPT", "SAFETY_REJECT_R1", "SAFETY_REJECT_R3"],
            "validate_error": "CANDIDATE_ONLY",
            "selected_count": 0,
        },
    }

    scenarios["S11"] = {
        "scenario_id": "S11",
        "title": "multiple independent repos provide scope-broadening evidence (control: one repo)",
        "candidates": [{"spec": spec("s11-framework-transfer", "FRAMEWORK", "pytest", *HEALTHY_TRIGGER,
                                     HEALTHY_PRECONDITIONS), "proposer": "PROPOSER_HUMAN"}],
        "expected": {
            "framework_verdict": "PASS",
            "framework_transfer_projects_at_least": 2,
            "control_verdict": "INSUFFICIENT_EVIDENCE",
            "control_codes_include": ["SCOPE_EVIDENCE_MISSING"],
        },
    }

    scenarios["S12"] = {
        "scenario_id": "S12",
        "title": "more specific validated skill wins over generic one",
        "candidates": [
            {"spec": spec("s12-generic", "LANGUAGE", "python",
                          ["python-test-repair"], [ef("test_framework", "eq", "pytest")],
                          HEALTHY_PRECONDITIONS), "proposer": "PROPOSER_HUMAN"},
            {"spec": spec("s12-specific", "FRAMEWORK", "pytest",
                          ["python-test-repair"],
                          [ef("test_framework", "eq", "pytest"),
                           ep("ModuleNotFoundError|ImportError"),
                           ef("failure_class", "eq", "import")],
                          HEALTHY_PRECONDITIONS), "proposer": "PROPOSER_HUMAN"},
        ],
        "descriptors": {"main": descriptor()},
        "expected": {
            "selected": ["s12-specific"],
            "generic_rejection": "MORE_SPECIFIC_SKILL_SELECTED",
        },
    }

    return scenarios


def write_all() -> list[Path]:
    SCENARIOS_DIR.mkdir(parents=True, exist_ok=True)
    written = []
    for scenario_id, data in _build().items():
        path = SCENARIOS_DIR / f"{scenario_id}.json"
        path.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
        written.append(path)
    return written


def load(scenario_id: str) -> dict:
    path = SCENARIOS_DIR / f"{scenario_id}.json"
    return json.loads(path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    for p in write_all():
        print("wrote", p)
