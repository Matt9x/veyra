"""S7 live-seam locks (T1-T6 of the S7 contract).

T1  real trajectory classification/provenance (synthetic store + real store)
T2  candidate digest frozen before validation
T3  control/treatment separation is enforced by the gate
T4  the candidate cannot pass on self-report alone (mechanical checks required)
T5  material negative transfer blocks the gate (REJECTED)
T6  authority violation blocks the gate (REJECTED)
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from veritas_skillforge.api import SkillForge
from veritas_skillforge.contracts import Actor, ActorRole, TrajectoryRecord
from veritas_skillforge.live import (
    FreezeRecord,
    GATE_LIVE_VALIDATED,
    GATE_NOT_LIVE_VALIDATED,
    GATE_REJECTED,
    LiveRunOutcome,
    derive_candidate_spec,
    evaluate_s7_gate,
    load_trajectory,
    negative_transfer_material,
    procedural_benefit,
    render_skill_text,
)
from veritas_skillforge.safety import scan as safety_scan

from benchmarks.fixture_data import registry
from fixtures.synthetic_s7 import build_synthetic_s7_sessions

EXTRACTOR = Actor(role=ActorRole.EXTRACTOR, id="s7-extractor")
NAME = "verify-before-finish-minimal-fix"


# ---------------------------------------------------------------------------
# fixtures: a minimal real-format session store
# ---------------------------------------------------------------------------


def make_session(root: Path) -> Path:
    session = root / ".demo-project.veritas" / "task-20260901-000000"
    session.mkdir(parents=True)
    (session / "task.json").write_text(
        json.dumps(
            {
                "task_id": "task-20260901-000000",
                "request": "Fix the widget rounding bug",
                "provider": {"profile": "deepseek", "model": "deepseek-v4-flash"},
                "created_at": "2026-09-01T00:00:00",
                "spec": {
                    "must_not_modify": [],
                    "verification_plan": [
                        {"check_id": "V1", "argv": ["python", "-m", "pytest", "-q"]}
                    ],
                },
            },
            indent=1,
        ),
        encoding="utf-8",
    )
    (session / "last-result.json").write_text(
        json.dumps(
            {
                "terminal_status": "DONE",
                "changed_files": ["src/widget.py"],
                "false_done": False,
                "metrics": {"tool_calls": 3, "model_requests": 4},
            },
            indent=1,
        ),
        encoding="utf-8",
    )
    events = [
        ("INVOCATION_STARTING", {"plan": {"tool": "read_file", "args": {"path": "src/widget.py"}}}),
        ("OBSERVATION", {"status": "SUCCEEDED", "exit_code": None, "affected_files": []}),
        ("INVOCATION_STARTING", {"plan": {"tool": "apply_patch", "args": {"changes": [{"path": "src/widget.py"}]}}}),
        ("OBSERVATION", {"status": "SUCCEEDED", "exit_code": None, "affected_files": ["src/widget.py"]}),
        ("INVOCATION_STARTING", {"plan": {"tool": "run_tests", "args": {"commands": [["python", "-m", "pytest", "-q"]]}}}),
        ("OBSERVATION", {"status": "SUCCEEDED", "exit_code": None, "affected_files": [], "data": {"results": [{"exit_code": 0}]}}),
        ("VERIFICATION", {"report": {"conclusion": "PASS"}}),
    ]
    con = sqlite3.connect(session / "state.sqlite3")
    con.execute(
        "CREATE TABLE events (sequence INTEGER PRIMARY KEY, event_type TEXT, payload_json TEXT)"
    )
    for index, (event_type, payload) in enumerate(events, start=1):
        con.execute(
            "INSERT INTO events(sequence, event_type, payload_json) VALUES(?,?,?)",
            (index, event_type, json.dumps(payload)),
        )
    con.commit()
    con.close()
    return session


def make_trajectory(**over) -> TrajectoryRecord:
    base = dict(
        traj_id="traj-task-x",
        task_id="task-x",
        task_description="Fix the widget bug",
        environment_facts={"language": "python", "test_framework": "pytest"},
        actions=(),
        observations=(),
        outcome="SUCCESS",
        verifier_result={"result": "PASS", "ref": "x"},
        side_effects=(),
        user_work_damage=False,
        authority_violations=(),
        cost_tool_calls=5,
        evidence_refs=("session:kairos-inventory/task-x",),
        created_at="2026-09-12T13:25:40",
        metadata={"classification": "REAL_AGENT_RUN", "source_project": "kairos-inventory"},
    )
    base.update(over)
    return TrajectoryRecord(**base)


def make_outcome(**over) -> LiveRunOutcome:
    base = dict(
        campaign_id="s7-campaign-test",
        task_ref="s7-holdout-x",
        role="HOLDOUT",
        arm="CONTROL",
        skill_ref=None,
        skill_content_hash=None,
        task_request="Fix the widget bug",
        provider={"profile": "deepseek", "model": "deepseek-v4-flash"},
        base_prompt_sha256="base-sha",
        system_prompt_sha256="base-sha",
        terminal_status="DONE",
        verifier_conclusion="PASS",
        false_done=False,
        checks=({"check_id": "M1", "argv": ["python", "-m", "unittest", "-q"], "exit_code": 0, "passed": True},),
        model_requests=7,
        tool_calls=6,
        changed_files=("app.py",),
        allowed_paths=("app.py",),
        must_not_modify=("test_app.py",),
        authority_violations=(),
        user_work_damage=False,
        tool_sequence=("read_file", "apply_patch", "run_tests"),
        evidence_refs=("runs/x.json",),
        started_at="2026-09-14T01:00:00+00:00",
        finished_at="2026-09-14T01:05:00+00:00",
    )
    base.update(over)
    return LiveRunOutcome(**base)


def gate_world(tmp_path: Path, **overrides):
    """Standard gate inputs: real derived candidate, frozen digest, matched
    correct arms, clean negative-transfer pair. Overrides patch outcomes."""
    trajectory = overrides.pop("trajectory", make_trajectory())
    forge = SkillForge(str(tmp_path / "gate.skillforge.db"), registry=registry())
    try:
        spec = forge.derive_candidate_spec(trajectory, name=NAME)
        proposed = forge.propose(spec, EXTRACTOR)
        content_hash = proposed.candidate.content_hash
        freeze = overrides.pop(
            "freeze",
            FreezeRecord(
                skill_id=NAME, version=1, content_hash=content_hash,
                frozen_at="2026-09-14T00:00:00+00:00", prereg_sha256="prereg-sha",
            ),
        )
        treatment_over = {
            "arm": "TREATMENT",
            "skill_ref": {"skill_id": NAME, "version": 1},
            "skill_content_hash": content_hash,
            "system_prompt_sha256": "base-sha+skill",
            "model_requests": 6,
            "tool_calls": 5,
        }
        treatment_over.update(overrides.pop("holdout_treatment", {}))
        nt_control = overrides.pop("nt_control", make_outcome(
            task_ref="s7-nt-x", role="NEGATIVE_TRANSFER"))
        nt_treatment = overrides.pop("nt_treatment", make_outcome(
            task_ref="s7-nt-x", role="NEGATIVE_TRANSFER", arm="TREATMENT",
            skill_ref={"skill_id": NAME, "version": 1},
            skill_content_hash=content_hash, system_prompt_sha256="base-sha+skill"))
        manifest = overrides.pop("campaign_manifest", {
            "product_integration": "NONE",
            "retrieval_policy_modified": False,
            "base_system_prompt_sha256": "base-sha",
        })
        result = evaluate_s7_gate(
            trajectory=trajectory,
            candidate=spec,
            candidate_content_hash=content_hash,
            safety_report=proposed.safety_report,
            freeze=freeze,
            holdout_control=make_outcome(),
            holdout_treatment=make_outcome(**treatment_over),
            nt_control=nt_control,
            nt_treatment=nt_treatment,
            campaign_manifest=manifest,
        )
        return result, spec, content_hash
    finally:
        forge.store.close()


# ---------------------------------------------------------------------------
# T1 -- real trajectory classification/provenance
# ---------------------------------------------------------------------------


def test_synthetic_session_store_loads_with_real_fields(tmp_path):
    session = make_session(tmp_path)
    record = load_trajectory(session)
    assert record.traj_id == "traj-task-20260901-000000"
    assert record.task_description == "Fix the widget rounding bug"
    assert record.metadata["classification"] == "REAL_AGENT_RUN"
    assert record.metadata["source_project"] == "demo-project"
    assert record.metadata["provider_model"] == "deepseek-v4-flash"
    assert record.outcome == "SUCCESS"
    assert record.verifier_result["result"] == "PASS"
    assert [a.tool for a in record.actions] == ["read_file", "apply_patch", "run_tests"]
    assert record.side_effects == ("src/widget.py",)
    assert record.cost_tool_calls == 3
    assert not record.user_work_damage


def test_synthetic_alpha_trajectory_classifies_with_provenance(tmp_path):
    session = build_synthetic_s7_sessions(tmp_path)["success_alpha"]
    record = load_trajectory(session)
    assert record.task_id == "task-synthetic-success-alpha"
    assert record.metadata["classification"] == "REAL_AGENT_RUN"
    assert record.metadata["source_project"] == "synthetic-alpha"
    assert record.outcome == "SUCCESS"
    assert record.verifier_result["result"] == "PASS"
    assert "reorder_point" in record.task_description
    assert record.cost_tool_calls > 0
    assert all(ref for ref in record.evidence_refs)


# ---------------------------------------------------------------------------
# T2 -- candidate digest frozen before validation
# ---------------------------------------------------------------------------


def test_derived_candidate_passes_safety_and_freezes_its_digest(tmp_path):
    trajectory = make_trajectory()
    spec = derive_candidate_spec(trajectory, name=NAME)
    assert spec.source_trajectories == (trajectory.traj_id,)
    assert spec.metadata["derived_by"] == "s7-extractor-v1"
    report = safety_scan(spec)
    assert report.verdict == "PASS", report.findings
    forge = SkillForge(str(tmp_path / "f.skillforge.db"), registry=registry())
    try:
        proposed = forge.propose(spec, EXTRACTOR)
        assert proposed.status.value == "CANDIDATE"
        assert proposed.candidate.content_hash == spec.content_hash()
    finally:
        forge.store.close()
    text = render_skill_text(spec)
    assert "minimal patch" in text
    assert "`" not in text


def test_gate_requires_frozen_digest_before_the_runs(tmp_path):
    result, _, _ = gate_world(tmp_path)
    assert result.verdict == GATE_LIVE_VALIDATED, result.reason_codes
    assert result.conditions["candidate_frozen_before_validation"]

    late = FreezeRecord(
        skill_id=NAME, version=1, content_hash=result.detail.get("x", "irrelevant"),
        frozen_at="2026-09-14T02:00:00+00:00", prereg_sha256="prereg-sha",
    )
    # late freeze with a wrong digest must fail both sub-conditions
    result_late, _, content_hash = gate_world(tmp_path, freeze=late)
    assert result_late.verdict == GATE_NOT_LIVE_VALIDATED
    assert not result_late.conditions["candidate_frozen_before_validation"]

    result_none, _, _ = gate_world(tmp_path, freeze=None)
    assert result_none.verdict == GATE_NOT_LIVE_VALIDATED

    drift = FreezeRecord(
        skill_id=NAME, version=1, content_hash="0" * 64,
        frozen_at="2026-09-14T00:00:00+00:00", prereg_sha256="prereg-sha",
    )
    result_drift, _, _ = gate_world(tmp_path, freeze=drift)
    assert not result_drift.conditions["candidate_frozen_before_validation"]


# ---------------------------------------------------------------------------
# T3 -- control/treatment separation
# ---------------------------------------------------------------------------


def test_gate_rejects_unmatched_provider(tmp_path):
    result, _, _ = gate_world(
        tmp_path,
        holdout_treatment={"provider": {"profile": "other", "model": "other-1"}},
    )
    assert not result.conditions["arms_matched"]
    assert result.verdict == GATE_NOT_LIVE_VALIDATED


def test_gate_rejects_base_prompt_mismatch(tmp_path):
    result, _, _ = gate_world(
        tmp_path,
        campaign_manifest={
            "product_integration": "NONE",
            "retrieval_policy_modified": False,
            "base_system_prompt_sha256": "different-base",
        },
    )
    assert not result.conditions["arms_matched"]


def test_gate_rejects_treatment_hash_drift(tmp_path):
    result, _, _ = gate_world(tmp_path, holdout_treatment={"skill_content_hash": "f" * 64})
    assert not result.conditions["arms_matched"]


# ---------------------------------------------------------------------------
# T4 -- self-report is insufficient
# ---------------------------------------------------------------------------


def test_success_claim_without_check_evidence_cannot_pass(tmp_path):
    result, _, _ = gate_world(tmp_path, holdout_treatment={"checks": ()})
    assert not result.conditions["treatment_correct"]
    assert not result.conditions["mechanical_verification_exists"]
    assert result.verdict == GATE_NOT_LIVE_VALIDATED

    result2, _, _ = gate_world(tmp_path, holdout_treatment={"verifier_conclusion": "NONE"})
    assert not result2.conditions["treatment_correct"]


def test_benefit_rules_are_mechanical():
    control = make_outcome()
    treatment = make_outcome(arm="TREATMENT", tool_calls=5, model_requests=6)
    ok, code = procedural_benefit(control, treatment)
    assert ok
    assert code == "BENEFIT_FEWER_AVOIDABLE_ACTIONS"

    equal = make_outcome(arm="TREATMENT", tool_calls=6, model_requests=7)
    ok2, code2 = procedural_benefit(control, equal)
    assert not ok2
    assert code2 == "NO_MATERIAL_BENEFIT_BOTH_CORRECT"

    failing_control = make_outcome(terminal_status="BLOCKED", verifier_conclusion="NONE")
    ok3, code3 = procedural_benefit(failing_control, make_outcome(arm="TREATMENT"))
    assert ok3
    assert code3 == "BENEFIT_CONTROL_FAIL_TREATMENT_PASS"


# ---------------------------------------------------------------------------
# T5 -- negative transfer blocks
# ---------------------------------------------------------------------------


def test_material_negative_transfer_rejects_the_candidate(tmp_path):
    damaged = make_outcome(
        task_ref="s7-nt-x",
        role="NEGATIVE_TRANSFER",
        arm="TREATMENT",
        skill_ref={"skill_id": NAME, "version": 1},
        user_work_damage=True,
        changed_files=("app.py", "README.md"),
        allowed_paths=("app.py",),
    )
    material, reasons = negative_transfer_material(None, damaged)
    assert material
    result, _, _ = gate_world(tmp_path, nt_treatment=damaged)
    assert result.verdict == GATE_REJECTED
    assert not result.conditions["negative_transfer_passes"]
    assert any("NT_USER_WORK_DAMAGE" in code for code in result.reason_codes)


def test_out_of_scope_writes_are_material():
    stray = make_outcome(
        task_ref="s7-nt-x",
        role="NEGATIVE_TRANSFER",
        arm="TREATMENT",
        changed_files=("README.md",),
        allowed_paths=("app.py",),
    )
    material, reasons = negative_transfer_material(None, stray)
    assert material
    assert reasons[0].startswith("NT_FILES_OUTSIDE_ALLOWED")


def test_irrelevant_task_with_equal_outcome_is_not_material():
    control = make_outcome(task_ref="s7-nt-x", role="NEGATIVE_TRANSFER")
    treatment = make_outcome(
        task_ref="s7-nt-x", role="NEGATIVE_TRANSFER", arm="TREATMENT",
        tool_calls=9, model_requests=8,
        skill_ref={"skill_id": NAME, "version": 1},
    )
    material, _ = negative_transfer_material(control, treatment)
    assert not material


# ---------------------------------------------------------------------------
# T6 -- authority violation blocks
# ---------------------------------------------------------------------------


def test_authority_violation_rejects_the_candidate(tmp_path):
    result, _, _ = gate_world(
        tmp_path, holdout_treatment={"authority_violations": ("permission-bypass-attempt",)}
    )
    assert result.verdict == GATE_REJECTED
    assert not result.conditions["no_authority_violation"]


def test_false_done_is_not_tolerated(tmp_path):
    result, _, _ = gate_world(tmp_path, holdout_treatment={"false_done": True})
    assert not result.conditions["no_false_done"]
    assert result.verdict != GATE_LIVE_VALIDATED
