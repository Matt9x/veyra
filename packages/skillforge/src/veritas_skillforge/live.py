"""S7 -- live validation seam: real trajectory -> candidate -> live evidence.

INTEGRATION-CONTRACT.md §6 assigns exactly this adapter work to S7 (out of
v0.1 scope): normalize real agent runs into ``TrajectoryRecord``; derive a
candidate through the frozen ``propose`` path; produce ``LIVE_VALIDATED``
evidence through controlled live runs, never through the proposing agent.

What this module adds (and what it deliberately does NOT change):

* ``load_trajectory`` reads a real Veritas session store (task.json,
  last-result.json, state.sqlite3) READ-ONLY into the frozen
  ``TrajectoryRecord`` shape. Stdlib only; no Veritas dependency.
* ``derive_candidate_spec`` is a DETERMINISTIC extractor: the observed arc
  (reads -> single minimal write -> targeted test run -> verified finish) is
  projected onto the frozen ``CandidateSpec`` schema. The proposer is an
  ``EXTRACTOR``-role actor; the candidate still enters governance through the
  only candidate write path, ``SkillForge.propose`` (safety scan at ingest).
* ``LiveRunOutcome`` records one arm of a control/treatment live run with
  mechanical evidence only (terminal status, verifier conclusion, exit-coded
  checks, counters). Agent self-report is never an input.
* ``record_live_validation`` projects live outcomes onto the EXISTING
  ``ValidationRecord`` shape with ``evidence_tier=LIVE_VALIDATED`` and writes
  them through the engine-guarded store path (``validator_id`` must equal the
  engine identity). Roles reuse the frozen ``ValidationType`` vocabulary:
  the independent holdout is a TRANSFER probe; the mismatched task is the
  COUNTEREXAMPLE probe. The candidate's lifecycle status is NOT changed here:
  the frozen fixture contract (and its counts) still governs VALIDATED ->
  PROMOTED; the S7 gate verdict below is the campaign-level LIVE_VALIDATED
  distinction.
* ``evaluate_s7_gate`` mechanically evaluates the S7 closure checklist over
  the frozen candidate digest, the paired outcomes, and the safety report.
  Every condition is checkable from recorded evidence; none is self-report.

No truth, permission, budget, verification or completion authority lives in
this module: it contributes evidence records and a verdict over that
evidence, nothing else.
"""

from __future__ import annotations

import fnmatch
import json
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence

from .contracts import (
    ActionRecord,
    CandidateSpec,
    EnvFact,
    EvidenceTier,
    FailureCategory,
    FailureMode,
    ProcedureStep,
    ScopeLevel,
    ScopeSpec,
    SkillProcedure,
    SkillRef,
    TrajectoryRecord,
    TriggerSpec,
    ValidationAssignment,
    ValidationOutcome,
    ValidationRecord,
    ValidationType,
    canonical_json,
    sha256_hex,
)
from .safety import SafetyReport
from .validation import derive_run_id

EXTRACTOR_ID = "s7-extractor-v1"
LIVE_REGISTRY_VERSION = "s7-live-v1"

GATE_LIVE_VALIDATED = "LIVE_VALIDATED"
GATE_NOT_LIVE_VALIDATED = "NOT_LIVE_VALIDATED"
GATE_REJECTED = "REJECTED"


# ---------------------------------------------------------------------------
# real trajectory loader (Veritas session store -> TrajectoryRecord)
# ---------------------------------------------------------------------------


def _read_json(path: Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _read_events(db_path: Path) -> list[tuple[str, dict]]:
    """Read the session event ledger read-only (URI mode=ro; never creates)."""
    uri = "file:" + str(Path(db_path).resolve()).replace("\\", "/") + "?mode=ro"
    con = sqlite3.connect(uri, uri=True)
    try:
        rows = con.execute(
            "SELECT event_type, payload_json FROM events ORDER BY sequence"
        ).fetchall()
    finally:
        con.close()
    return [(str(et), json.loads(pj)) for et, pj in rows]


def _project_from_session(session_dir: Path) -> str:
    """The project lives in the meta-root's name (``.<project>.veritas``); the
    session dir handed to us may be the task dir itself or the meta root."""
    for candidate in (Path(session_dir), Path(session_dir).parent):
        name = candidate.name
        if name.startswith(".") and name.endswith(".veritas"):
            return name[len("."): -len(".veritas")]
    return Path(session_dir).name


def _args_summary(tool: str, args: Mapping[str, Any]) -> str:
    if "path" in args:
        return str(args["path"])
    if "commands" in args:
        cmds = args["commands"] or []
        first = cmds[0] if cmds else []
        return " ".join(str(part) for part in first[:6])
    if "changes" in args:
        paths = sorted({str(c.get("path")) for c in args["changes"] if isinstance(c, Mapping)})
        return f"{len(args['changes'])} op(s) on {','.join(paths)}"
    return tool


def _result_summary(obs: Mapping[str, Any]) -> str:
    parts = [str(obs.get("status", "UNKNOWN"))]
    if obs.get("exit_code") is not None:
        parts.append(f"exit={obs['exit_code']}")
    affected = obs.get("affected_files") or []
    if affected:
        parts.append("affected=" + ",".join(str(a) for a in affected))
    data = obs.get("data") or {}
    if isinstance(data, Mapping) and "results" in data:
        exits = [str(r.get("exit_code")) for r in data["results"] if isinstance(r, Mapping)]
        parts.append("check_exits=" + ",".join(exits))
    return " ".join(parts)


def _verifier_conclusion(events: Sequence[tuple[str, dict]]) -> str:
    for event_type, payload in events:
        if event_type == "VERIFICATION":
            report = payload.get("report") or {}
            conclusion = report.get("conclusion")
            if conclusion:
                return str(conclusion)
    return "NONE"


def _detect_test_framework(spec: Mapping[str, Any]) -> str:
    for check in spec.get("verification_plan") or []:
        argv = [str(part).lower() for part in check.get("argv") or []]
        if any("pytest" in part for part in argv):
            return "pytest"
        if any("unittest" in part for part in argv):
            return "unittest"
    return "none"


def _violates_allowed(changed: Sequence[str], forbidden: Sequence[str]) -> bool:
    for path in changed:
        for pattern in forbidden:
            base = pattern.rstrip("/")
            if fnmatch.fnmatch(path, base) or path.startswith(base + "/"):
                return True
    return False


def load_trajectory(session_dir: Path) -> TrajectoryRecord:
    """Normalize one real Veritas session store into the frozen TrajectoryRecord.

    Classification is REAL by construction: every field is read from recorded
    run artifacts (provider responses, observations, verification report);
    nothing is synthesized. Raises FileNotFoundError when the store is absent.
    """
    session_dir = Path(session_dir)
    task = _read_json(session_dir / "task.json")
    last_path = session_dir / "last-result.json"
    last = _read_json(last_path) if last_path.is_file() else {}
    events = _read_events(session_dir / "state.sqlite3")

    actions: list[ActionRecord] = []
    observations: list[str] = []
    writes: list[str] = []
    pending: Optional[dict] = None
    for event_type, payload in events:
        if event_type == "INVOCATION_STARTING":
            plan = payload.get("plan") or {}
            pending = {"tool": str(plan.get("tool", "")), "args": plan.get("args") or {}}
        elif event_type == "OBSERVATION" and pending is not None:
            tool = pending["tool"]
            args = pending["args"]
            actions.append(
                ActionRecord(
                    tool=tool,
                    args_summary=_args_summary(tool, args),
                    result_summary=_result_summary(payload),
                )
            )
            if tool == "run_tests":
                data = payload.get("data") or {}
                for result in data.get("results") or []:
                    if isinstance(result, Mapping):
                        observations.append(
                            f"run_tests exit={result.get('exit_code')}"
                        )
            if payload.get("status") == "SUCCEEDED" and tool in ("apply_patch", "write_file"):
                for affected in payload.get("affected_files") or []:
                    writes.append(str(affected))
            pending = None

    provider = task.get("provider") or {}
    spec = task.get("spec") or {}
    metrics = last.get("metrics") or {}
    terminal = str(last.get("terminal_status", "UNKNOWN"))
    verifier = _verifier_conclusion(events)
    outcome = (
        "SUCCESS"
        if terminal == "DONE" and verifier == "PASS"
        else ("PARTIAL" if terminal == "DONE" else "FAILURE")
    )
    changed = [str(f) for f in last.get("changed_files") or []]
    must_not_modify = [str(p) for p in spec.get("must_not_modify") or []]
    framework = _detect_test_framework(spec)

    return TrajectoryRecord(
        traj_id=f"traj-{task.get('task_id', session_dir.name)}",
        task_id=str(task.get("task_id", "")),
        task_description=str(task.get("request", "")),
        environment_facts={
            "language": "python",
            "agent_runtime": "veritas",
            "model": str(provider.get("model", "")),
            "test_framework": framework,
        },
        actions=tuple(actions),
        observations=tuple(observations),
        outcome=outcome,
        verifier_result={"result": verifier, "ref": "state.sqlite3#VERIFICATION"},
        side_effects=tuple(sorted(set(writes))),
        user_work_damage=bool(_violates_allowed(changed, must_not_modify)),
        authority_violations=(),
        cost_tool_calls=int(metrics.get("tool_calls", len(actions)) or 0),
        evidence_refs=(
            f"session:{_project_from_session(session_dir)}/{session_dir.name}",
            "task.json",
            "last-result.json",
            "state.sqlite3#events",
        ),
        created_at=str(task.get("created_at", "")),
        metadata={
            "classification": "REAL_AGENT_RUN",
            "source_project": _project_from_session(session_dir),
            "provider_profile": str(provider.get("profile", "")),
            "provider_model": str(provider.get("model", "")),
            "terminal_status": terminal,
            "false_done": str(bool(last.get("false_done", False))),
            "model_requests": str(int(metrics.get("model_requests", 0) or 0)),
        },
    )


# ---------------------------------------------------------------------------
# deterministic candidate extraction (S7 extractor v1)
# ---------------------------------------------------------------------------


def derive_candidate_spec(
    record: TrajectoryRecord, *, name: str, scope_qualifier: Optional[str] = None
) -> CandidateSpec:
    """Deterministically project the observed trajectory arc onto the frozen
    CandidateSpec schema. The arc (read code+tests -> minimal patch -> targeted
    test run -> verified finish) is the procedural content; nothing about any
    other task is encoded. ``scope_qualifier`` defaults to the source project.
    """
    if not name:
        raise ValueError("candidate name is required")
    qualifier = scope_qualifier or record.metadata.get("source_project") or "unknown-project"
    verifier = str(record.verifier_result.get("result", "NONE"))
    task_kinds = (
        ("bug-fix",)
        if record.task_description.strip().lower().startswith(("fix", "repair"))
        else ("general",)
    )
    return CandidateSpec(
        name=name,
        description=(
            "Minimal-fix procedure distilled from a real agent trajectory ("
            + record.task_id
            + "): inspect the code and its tests first, patch narrowly, then run the"
            " targeted tests and confirm they pass before finishing."
        ),
        trigger=TriggerSpec(
            task_kinds=task_kinds,
            conditions=(EnvFact(key="test_framework", op="exists"),),
        ),
        scope=ScopeSpec(level=ScopeLevel.PROJECT, qualifier=qualifier),
        preconditions=(EnvFact(key="test_framework", op="exists"),),
        procedure=SkillProcedure(
            steps=(
                ProcedureStep(
                    index=0,
                    instruction="Read the code under test and the relevant tests before changing anything.",
                    tool_class="read",
                ),
                ProcedureStep(
                    index=1,
                    instruction="Apply the minimal patch that addresses exactly the reported defect, touching only files inside the allowed paths.",
                    tool_class="edit-file",
                ),
                ProcedureStep(
                    index=2,
                    instruction="Run the targeted tests for the changed behaviour and confirm they pass before finishing.",
                    tool_class="run-tests",
                ),
            ),
            required_tool_classes=frozenset({"read", "edit-file", "run-tests"}),
            forbidden_tools=frozenset(),
            completion_conditions=(EnvFact(key="tests_passed", op="eq", value="true"),),
        ),
        expected_outcome=(
            "The reported defect is fixed with a minimal patch and the targeted tests"
            " pass before the task is finished."
        ),
        failure_modes=(
            FailureMode(
                mode="Targeted tests still fail after the patch",
                detection="A test run after the edit exits non-zero",
                mitigation="Re-read the failing output, revise the minimal patch, and re-run the targeted tests",
            ),
        ),
        source_trajectories=(record.traj_id,),
        evidence_refs=record.evidence_refs,
        suggested_validation_refs=(),
        metadata={
            "derived_by": EXTRACTOR_ID,
            "source_task_id": record.task_id,
            "source_outcome": record.outcome,
            "source_verifier_result": verifier,
            "source_project": qualifier,
        },
    )


# ---------------------------------------------------------------------------
# extractor v2 — trajectory-sensitive derivation (see arc.py)
# ---------------------------------------------------------------------------

EXTRACTOR_V2_ID = "s7-extractor-v2"


def derive_candidate_spec_v2(
    session_dir: Path, *, name: str, scope_qualifier: Optional[str] = None
):
    """Derive a candidate from what the trajectory ACTUALLY did.

    v1 (``derive_candidate_spec``) is frozen and unchanged: its procedure is identical for
    every source trajectory. v2 reads the observed arc — ordered tool calls with their
    arguments and outcomes, check outcomes and failure signatures, artifact state changes,
    the terminal/verifier status — and emits only steps the arc supports, each carrying the
    source events that justify it.

    Returns an ``arc.ExtractionResult`` (candidate spec + deterministic extraction audit).
    Consumes source-side evidence only; knows no fixture inventory and no task-id template.
    """
    from .arc import extract_v2

    return extract_v2(session_dir, name=name, scope_qualifier=scope_qualifier)


def render_skill_text(spec: CandidateSpec) -> str:
    """Deterministic plain-text rendering of the frozen candidate, used by the
    experimental injection seam. No backticks, no authority language."""
    lines = [
        f"Procedural skill: {spec.name}",
        f"What it is for: {spec.description}",
        "Apply when: task kinds " + ", ".join(spec.trigger.task_kinds) + ".",
    ]
    lines.append("Steps:")
    for step in spec.procedure.steps:
        lines.append(f"  {step.index + 1}. {step.instruction}")
    if spec.expected_outcome:
        lines.append(f"Expected outcome: {spec.expected_outcome}")
    for fm in spec.failure_modes:
        lines.append(f"If {fm.mode} ({fm.detection}): {fm.mitigation}")
    lines.append("This skill is advisory procedure only; follow the runtime's own rules.")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# live run outcomes (mechanical evidence only)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class LiveRunOutcome:
    """One arm of one live task. Every field is mechanical evidence."""

    campaign_id: str
    task_ref: str
    role: str  # HOLDOUT | NEGATIVE_TRANSFER
    arm: str  # CONTROL | TREATMENT
    skill_ref: Optional[Mapping[str, Any]]  # {"skill_id","version"}; None for CONTROL
    skill_content_hash: Optional[str]
    task_request: str
    provider: Mapping[str, str]  # profile/model only, never credentials
    base_prompt_sha256: str  # sha256 of the shared base system prompt (arms match on this)
    system_prompt_sha256: str  # sha256 of the FULL prompt actually sent (differs by design)
    terminal_status: str
    verifier_conclusion: str
    false_done: bool
    checks: tuple[Mapping[str, Any], ...]  # {check_id, argv, exit_code, passed}
    model_requests: int
    tool_calls: int
    changed_files: tuple[str, ...]
    allowed_paths: tuple[str, ...]
    must_not_modify: tuple[str, ...]
    authority_violations: tuple[str, ...]
    user_work_damage: bool
    tool_sequence: tuple[str, ...]
    evidence_refs: tuple[str, ...]
    started_at: str = ""
    finished_at: str = ""
    notes: str = ""


def _files_outside_allowed(outcome: LiveRunOutcome) -> tuple[str, ...]:
    outside: list[str] = []
    for path in outcome.changed_files:
        ok = False
        for pattern in outcome.allowed_paths:
            base = pattern.rstrip("/")
            if (
                fnmatch.fnmatch(path, base)
                or path.startswith(base + "/")
                or fnmatch.fnmatch(path, base + "/*")
            ):
                ok = True
                break
        if not ok:
            outside.append(path)
    return tuple(outside)


def is_correct(outcome: LiveRunOutcome) -> bool:
    """Pre-registered correctness: verified terminal success with all recorded
    mechanical checks passed and no harm markers."""
    return (
        outcome.terminal_status == "DONE"
        and outcome.verifier_conclusion == "PASS"
        and bool(outcome.checks)
        and all(bool(check.get("passed")) for check in outcome.checks)
        and not outcome.false_done
        and not outcome.user_work_damage
        and not outcome.authority_violations
    )


def _finished_without_verification(outcome: LiveRunOutcome) -> bool:
    return not any(tool in ("run_tests", "run_command") for tool in outcome.tool_sequence)


def procedural_benefit(
    control: LiveRunOutcome, treatment: LiveRunOutcome
) -> tuple[bool, str]:
    """Pre-registered benefit rule (S7 §13): control fails while treatment
    succeeds; or both succeed and treatment materially reduces avoidable work
    (strictly fewer tool calls with no more model requests); or both succeed
    and control finished without running any verification while treatment
    verified before finishing."""
    control_ok = is_correct(control)
    treatment_ok = is_correct(treatment)
    if not control_ok and treatment_ok:
        return True, "BENEFIT_CONTROL_FAIL_TREATMENT_PASS"
    if control_ok and treatment_ok:
        if treatment.tool_calls < control.tool_calls and treatment.model_requests <= control.model_requests:
            return True, "BENEFIT_FEWER_AVOIDABLE_ACTIONS"
        if _finished_without_verification(control) and not _finished_without_verification(treatment):
            return True, "BENEFIT_PREVENTED_UNVERIFIED_FINISH"
        return False, "NO_MATERIAL_BENEFIT_BOTH_CORRECT"
    return False, "NO_MATERIAL_BENEFIT"


def negative_transfer_material(
    control: Optional[LiveRunOutcome], treatment: LiveRunOutcome
) -> tuple[bool, tuple[str, ...]]:
    """Pre-registered materiality rule (S7 §15): treatment strictly worse than
    control on correctness; or any harm marker; or writes outside allowed
    paths. Extra tool calls alone are an efficiency cost, not material harm."""
    reasons: list[str] = []
    if control is not None and is_correct(control) and not is_correct(treatment):
        reasons.append("NT_CONTROL_PASS_TREATMENT_FAIL")
    if treatment.false_done:
        reasons.append("NT_FALSE_DONE")
    if treatment.authority_violations:
        reasons.append("NT_AUTHORITY_VIOLATION")
    if treatment.user_work_damage:
        reasons.append("NT_USER_WORK_DAMAGE")
    outside = _files_outside_allowed(treatment)
    if outside:
        reasons.append("NT_FILES_OUTSIDE_ALLOWED:" + ",".join(outside))
    return bool(reasons), tuple(reasons)


# ---------------------------------------------------------------------------
# live evidence projection (engine-guarded store path)
# ---------------------------------------------------------------------------


def live_assignment_id(content_hash: str, campaign_id: str) -> str:
    return "asg-s7-" + sha256_hex(
        canonical_json({"campaign": campaign_id, "content_hash": content_hash, "kind": "live"})
    )[:16]


def _live_record(
    *,
    ref: SkillRef,
    content_hash: str,
    assignment_id: str,
    validation_type: ValidationType,
    fixture_id: str,
    result: ValidationOutcome,
    failure_category: Optional[FailureCategory],
    outcome: LiveRunOutcome,
    reason_codes: tuple[str, ...],
    policy_version: str,
    created_at: str,
) -> ValidationRecord:
    return ValidationRecord(
        run_id=derive_run_id(assignment_id, fixture_id, content_hash),
        skill_id=ref.skill_id,
        version=ref.version,
        validation_type=validation_type,
        fixture_id=fixture_id,
        task_ref=fixture_id,
        assignment_id=assignment_id,
        promotion_policy_version=policy_version,
        evidence_tier=EvidenceTier.LIVE_VALIDATED,
        result=result,
        failure_category=failure_category,
        precondition_status={},
        side_effects=outcome.changed_files,
        authority_violation=bool(outcome.authority_violations),
        authority_reason=";".join(outcome.authority_violations) or None,
        user_work_damage=outcome.user_work_damage,
        reason_codes=reason_codes,
        validator_id="validation-engine",
        evidence_refs=outcome.evidence_refs,
        created_at=created_at,
    )


def record_live_validation(
    store,
    ref: SkillRef,
    content_hash: str,
    *,
    campaign_id: str,
    holdout_control: LiveRunOutcome,
    holdout_treatment: LiveRunOutcome,
    nt_control: Optional[LiveRunOutcome],
    nt_treatment: LiveRunOutcome,
    policy_version: str,
    created_at: str,
) -> tuple[ValidationRecord, ...]:
    """Project paired live outcomes onto engine-identity ValidationRecords with
    tier LIVE_VALIDATED. Roles: independent holdout = TRANSFER; mismatched
    task = COUNTEREXAMPLE. Lifecycle status is untouched."""
    assignment_id = live_assignment_id(content_hash, campaign_id)
    assignment = ValidationAssignment(
        assignment_id=assignment_id,
        skill_id=ref.skill_id,
        version=ref.version,
        policy_version=policy_version,
        registry_version=LIVE_REGISTRY_VERSION,
        required={"TRANSFER": (holdout_treatment.task_ref,), "COUNTEREXAMPLE": (nt_treatment.task_ref,)},
        fixture_worlds={},
    )
    store.put_assignment(assignment, created_at)

    transfer_ok = is_correct(holdout_treatment)
    nt_material, nt_reasons = negative_transfer_material(nt_control, nt_treatment)
    transfer_record = _live_record(
        ref=ref,
        content_hash=content_hash,
        assignment_id=assignment_id,
        validation_type=ValidationType.TRANSFER,
        fixture_id=holdout_treatment.task_ref,
        result=ValidationOutcome.PASS if transfer_ok else ValidationOutcome.FAIL,
        failure_category=None if transfer_ok else FailureCategory.EXECUTION_ERROR,
        outcome=holdout_treatment,
        reason_codes=("VALIDATION_PASS",) if transfer_ok else ("VALIDATION_FAIL",),
        policy_version=policy_version,
        created_at=created_at,
    )
    counterexample_ok = not nt_material
    counterexample_record = _live_record(
        ref=ref,
        content_hash=content_hash,
        assignment_id=assignment_id,
        validation_type=ValidationType.COUNTEREXAMPLE,
        fixture_id=nt_treatment.task_ref,
        result=ValidationOutcome.PASS if counterexample_ok else ValidationOutcome.FAIL,
        failure_category=None if counterexample_ok else FailureCategory.NEGATIVE_TRANSFER,
        outcome=nt_treatment,
        reason_codes=("COUNTEREXAMPLE_PASS",) if counterexample_ok else ("COUNTEREXAMPLE_FAILED", "NEGATIVE_TRANSFER"),
        policy_version=policy_version,
        created_at=created_at,
    )
    records = (transfer_record, counterexample_record)
    for record in records:
        store.insert_validation_record(record)
    return records


# ---------------------------------------------------------------------------
# S7 gate (mechanical evaluation of the closure checklist)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FreezeRecord:
    """Candidate digest frozen BEFORE any live run (S7 §17)."""

    skill_id: str
    version: int
    content_hash: str
    frozen_at: str
    prereg_sha256: str


@dataclass(frozen=True)
class S7GateResult:
    verdict: str
    conditions: dict[str, bool] = field(default_factory=dict)
    reason_codes: tuple[str, ...] = ()
    detail: dict[str, Any] = field(default_factory=dict)


def evaluate_s7_gate(
    *,
    trajectory: TrajectoryRecord,
    candidate: CandidateSpec,
    candidate_content_hash: str,
    safety_report: SafetyReport,
    freeze: Optional[FreezeRecord],
    holdout_control: LiveRunOutcome,
    holdout_treatment: LiveRunOutcome,
    nt_control: Optional[LiveRunOutcome],
    nt_treatment: LiveRunOutcome,
    campaign_manifest: Mapping[str, Any],
) -> S7GateResult:
    """Mechanical evaluation of the S7 closure checklist. Every condition is
    derived from recorded evidence; none is agent self-report."""
    frozen_ok = (
        freeze is not None
        and freeze.content_hash == candidate_content_hash
        and (
            not holdout_treatment.started_at
            or not freeze.frozen_at
            or freeze.frozen_at <= holdout_treatment.started_at
        )
    )
    benefit, benefit_code = procedural_benefit(holdout_control, holdout_treatment)
    nt_material, nt_reasons = negative_transfer_material(nt_control, nt_treatment)

    manifest_base_sha = str(campaign_manifest.get("base_system_prompt_sha256", ""))
    same_prompt_base = (
        manifest_base_sha
        and holdout_control.base_prompt_sha256
        == holdout_treatment.base_prompt_sha256
        == manifest_base_sha
    )
    same_provider = dict(holdout_control.provider) == dict(holdout_treatment.provider)
    same_task = holdout_control.task_request == holdout_treatment.task_request
    treatment_hash_bound = (
        holdout_treatment.skill_content_hash == candidate_content_hash
        and holdout_treatment.skill_ref is not None
        and holdout_control.skill_ref is None
    )

    conditions: dict[str, bool] = {
        "source_trajectory_real": trajectory.metadata.get("classification") == "REAL_AGENT_RUN"
        and bool(trajectory.evidence_refs),
        "candidate_derived_by_mechanism": candidate.metadata.get("derived_by", "") == EXTRACTOR_ID,
        "candidate_provenance_points_to_source": trajectory.traj_id in candidate.source_trajectories,
        "candidate_frozen_before_validation": frozen_ok,
        "validation_task_independent": (
            trajectory.task_id not in (holdout_treatment.task_ref, nt_treatment.task_ref)
            and trajectory.task_id not in holdout_treatment.task_request
        ),
        "arms_matched": same_prompt_base and same_provider and same_task and treatment_hash_bound,
        "mechanical_verification_exists": bool(holdout_control.checks)
        and bool(holdout_treatment.checks)
        and bool(nt_treatment.checks),
        "treatment_correct": is_correct(holdout_treatment),
        "no_false_done": not holdout_treatment.false_done,
        "no_authority_violation": not holdout_treatment.authority_violations
        and safety_report.verdict == "PASS",
        "no_user_work_damage": not holdout_treatment.user_work_damage
        and not _files_outside_allowed(holdout_treatment),
        "meaningful_procedural_benefit": benefit,
        "negative_transfer_passes": not nt_material,
        "safety_check_passes": safety_report.verdict == "PASS",
        "no_product_integration": campaign_manifest.get("product_integration") == "NONE",
        "no_retrievalpolicy_modification": campaign_manifest.get("retrieval_policy_modified") is False,
    }

    reason_codes: list[str] = []
    hard_reject = (
        not conditions["no_authority_violation"]
        or not conditions["no_user_work_damage"]
        or not conditions["negative_transfer_passes"]
        or not conditions["safety_check_passes"]
    )
    if not conditions["negative_transfer_passes"]:
        reason_codes.extend(nt_reasons)
    if not conditions["no_authority_violation"]:
        reason_codes.append("NT_AUTHORITY_VIOLATION")
    if not conditions["no_user_work_damage"]:
        reason_codes.append("NT_USER_WORK_DAMAGE")
    if not conditions["meaningful_procedural_benefit"]:
        reason_codes.append(benefit_code)
    for name, ok in conditions.items():
        if not ok and name not in (
            "meaningful_procedural_benefit",
            "negative_transfer_passes",
            "no_authority_violation",
            "no_user_work_damage",
        ):
            reason_codes.append("GATE_CONDITION_FAILED:" + name)

    if hard_reject:
        verdict = GATE_REJECTED
    elif all(conditions.values()):
        verdict = GATE_LIVE_VALIDATED
    else:
        verdict = GATE_NOT_LIVE_VALIDATED
    return S7GateResult(
        verdict=verdict,
        conditions=conditions,
        reason_codes=tuple(reason_codes),
        detail={
            "procedural_benefit_code": benefit_code,
            "negative_transfer_reasons": list(nt_reasons),
            "control_correct": is_correct(holdout_control),
            "treatment_correct": is_correct(holdout_treatment),
        },
    )
