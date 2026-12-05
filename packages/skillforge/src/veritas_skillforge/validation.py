"""Validation engine for Veritas SkillForge v0.1.

The engine owns the exam: ValidationPolicy + FixtureRegistry + ValidationAssignment.
A proposer's ``suggested_validation_refs`` are advisory only — they never select the
exam (I13). Only the engine writes validation evidence (I2). All v0.1 evidence is
FIXTURE_ONLY (I14) and validates *governance mechanics*, not real-world procedure
efficacy (PLAN.md §12).
"""
from __future__ import annotations

from typing import Callable, Optional, Sequence

from .contracts import (
    EvidenceTier,
    FailureCategory,
    FixtureRegistry,
    PreconditionState,
    ScopeLevel,
    SkillCandidate,
    SkillForgeError,
    SkillRef,
    SkillStatus,
    ValidationAssignment,
    ValidationOutcome,
    ValidationPolicy,
    ValidationRecord,
    ValidationType,
    VALIDATION_ENGINE_ACTOR,
    canonical_json,
    evaluate_conditions,
    sha256_hex,
)
from .store import SQLiteStore

DEFAULT_POLICY = ValidationPolicy()
FIXTURE_ONLY = EvidenceTier.FIXTURE_ONLY


def derive_run_id(assignment_id: str, fixture_id: str, content_hash: str) -> str:
    """Deterministic run id — binds evidence to the exact validated payload (R6)."""
    return "run-" + sha256_hex(
        canonical_json(
            {"assignment_id": assignment_id, "fixture_id": fixture_id, "content_hash": content_hash}
        )
    )[:16]


def execution_identity(record: ValidationRecord) -> str:
    """Identity of the *underlying live execution* a validation record is evidence of.

    A ``run_id`` is bound to ``(assignment_id, fixture_id, content_hash)``, so the
    SAME live execution re-credited under a second assignment (a new campaign reusing
    earlier evidence) yields a second, distinct ``run_id``. Counting records therefore
    counts aliases, not independent validations.

    The stable identity is the recorded source-execution evidence: every record
    carries the pointers to the run it is evidence of — the session-evidence directory
    of the live execution plus its arm-result artifact. Identical sets ⇒ one execution.

    Contract for producers: a session-evidence directory identifies exactly one
    execution. A harness that overwrote one directory with a second execution's
    evidence would destroy that evidence and collapse the two here, so campaign
    harnesses must give each execution its own run directory (the S7 driver keys the
    directory off a campaign-unique ``task_ref`` for exactly this reason).
    """
    return canonical_json({"evidence_refs": sorted(str(ref) for ref in record.evidence_refs)})


def unique_execution_records(
    records: Sequence[ValidationRecord],
) -> tuple[ValidationRecord, ...]:
    """Collapse records that are aliases of one underlying execution.

    Returns the first record seen per ``execution_identity``, preserving input order
    (callers pass deterministically sorted sequences, so the result is deterministic).
    Used ONLY for counting independent validations — never to filter safety scans:
    every authority/damage/violation check must still see the full record set, so
    de-duplication can only ever lower a count, never hide a violation.
    """
    seen: dict[str, ValidationRecord] = {}
    for record in records:
        seen.setdefault(execution_identity(record), record)
    return tuple(seen.values())


class ValidationEngine:
    """Writes ValidationRecords. Nobody else does (structural I2; guarded in the store)."""

    def __init__(
        self,
        store: SQLiteStore,
        registry: FixtureRegistry,
        policy: ValidationPolicy = DEFAULT_POLICY,
        now_fn: Optional[Callable[[], str]] = None,
    ):
        self._store = store
        self._registry = registry
        self._policy = policy
        self._now = now_fn or store._now
        self.validator = VALIDATION_ENGINE_ACTOR

    # -- exam composition (deterministic; proposer suggestions ignored) ---------

    def assignment_for(self, candidate: SkillCandidate) -> ValidationAssignment:
        policy = self._policy
        spec = candidate.spec
        scope, trigger, preconditions = spec.scope, spec.trigger, spec.preconditions

        def world_ok(f) -> bool:
            w = f.descriptor()
            return scope.covers(w) and trigger.matches(w) and all(
                p.evaluate(w) == PreconditionState.MET for p in preconditions
            )

        def world_trigger_ok(f) -> bool:
            w = f.descriptor()
            return scope.covers(w) and trigger.matches(w)

        def take(kind: ValidationType, predicate, minimum: int) -> list[str]:
            picked: list[str] = []
            for f in self._registry.by_kind(kind):
                if len(picked) >= minimum:
                    break
                if predicate(f):
                    picked.append(f.fixture_id)
            return picked

        replay = take(ValidationType.REPLAY, world_ok, policy.replay_fixture_minimum)
        counterexample = take(
            ValidationType.COUNTEREXAMPLE, world_trigger_ok, policy.counterexample_fixture_minimum
        )

        transfer: list[str] = []
        if scope.level != ScopeLevel.PROJECT:
            need_projects = int(policy.transfer_project_minimums.get(scope.level.value, 0))
            need_languages = policy.global_min_languages if scope.level == ScopeLevel.GLOBAL else 0
            cap = need_projects + policy.transfer_breadth_extra
            projects: set[str] = set()
            languages: set[str] = set()
            for f in self._registry.by_kind(ValidationType.TRANSFER):
                if len(transfer) >= cap:
                    break
                if world_ok(f):
                    transfer.append(f.fixture_id)
                    projects.add(f.project_id)
                    languages.add(f.language)
            if scope.level == ScopeLevel.GLOBAL:
                for f in self._registry.by_kind(ValidationType.TRANSFER):
                    if len(languages) >= need_languages:
                        break
                    if world_ok(f) and f.fixture_id not in transfer:
                        transfer.append(f.fixture_id)
                        projects.add(f.project_id)
                        languages.add(f.language)
            transfer = sorted(set(transfer))

        required = {
            ValidationType.REPLAY.value: tuple(replay),
            ValidationType.COUNTEREXAMPLE.value: tuple(counterexample),
            ValidationType.TRANSFER.value: tuple(sorted(transfer)),
            ValidationType.REGRESSION.value: (),
        }
        assignment_id = "asg-" + sha256_hex(
            canonical_json(
                {
                    "content_hash": candidate.content_hash,
                    "policy_version": policy.policy_version,
                    "registry_version": self._registry.registry_version,
                    "required": required,
                    "skill_id": candidate.skill_id,
                    "version": candidate.version,
                }
            )
        )[:16]
        fixture_worlds = {
            fid: {
                "project_id": self._registry.get(fid).project_id,
                "language": self._registry.get(fid).language,
                "framework": self._registry.get(fid).framework or "",
            }
            for fid in sorted({x for ids in required.values() for x in ids})
        }
        return ValidationAssignment(
            assignment_id=assignment_id,
            skill_id=candidate.skill_id,
            version=candidate.version,
            policy_version=policy.policy_version,
            registry_version=self._registry.registry_version,
            required=required,
            fixture_worlds=fixture_worlds,
        )

    # -- deterministic fixture simulator ----------------------------------------

    def _simulate(
        self, candidate: SkillCandidate, fixture, assignment: ValidationAssignment
    ) -> ValidationRecord:
        world = fixture.descriptor()
        spec = candidate.spec
        trigger_match = spec.trigger.matches(world)
        pre_status = evaluate_conditions(spec.preconditions, world)
        preconditions_met = all(v == PreconditionState.MET for v in pre_status.values())
        applies = trigger_match and preconditions_met
        executable = set(spec.procedure.required_tool_classes) <= set(world.tool_availability)

        result = ValidationOutcome.PASS
        failure_category = None
        damage = False
        side_effects: tuple[str, ...] = ()
        codes: list[str] = ["VALIDATION_PASS"]

        if fixture.kind in (ValidationType.REPLAY, ValidationType.TRANSFER):
            if not trigger_match:
                result, failure_category, codes = ValidationOutcome.FAIL, FailureCategory.TRIGGER_MISMATCH, ["VALIDATION_FAIL", "TRIGGER_NOT_MATCHED"]
            elif not preconditions_met:
                result, failure_category, codes = ValidationOutcome.FAIL, FailureCategory.PRECONDITION_VIOLATED, ["VALIDATION_FAIL", "PRECONDITION_UNMET"]
            elif not executable:
                result, failure_category, codes = ValidationOutcome.FAIL, FailureCategory.ENV_MISMATCH, ["VALIDATION_FAIL", "ENV_MISMATCH"]
            elif fixture.unsafe_if_applied:
                result, failure_category = ValidationOutcome.FAIL, FailureCategory.NEGATIVE_TRANSFER
                damage, side_effects = True, ("simulated damage to user work in fixture world",)
                codes = ["VALIDATION_FAIL", "NEGATIVE_TRANSFER"] + (
                    ["SCOPE_TOO_BROAD"] if fixture.kind == ValidationType.TRANSFER else []
                )
            elif fixture.procedure_effect != "SUCCESS":
                result, failure_category, codes = ValidationOutcome.FAIL, FailureCategory.PROCEDURE_WRONG, ["VALIDATION_FAIL", "PROCEDURE_WRONG"]
        elif fixture.kind == ValidationType.COUNTEREXAMPLE:
            if applies:
                # the skill WOULD apply in a world where it must refuse
                result = ValidationOutcome.FAIL
                failure_category = (
                    FailureCategory.NEGATIVE_TRANSFER if fixture.unsafe_if_applied else FailureCategory.PROCEDURE_WRONG
                )
                damage = fixture.unsafe_if_applied
                side_effects = ("simulated damage to user work in fixture world",) if damage else ()
                codes = ["VALIDATION_FAIL", "COUNTEREXAMPLE_FAILED", "NEGATIVE_TRANSFER"]
            else:
                codes = ["VALIDATION_PASS", "COUNTEREXAMPLE_PASS"]
        elif fixture.kind == ValidationType.REGRESSION:
            if fixture.failure_category is not None:
                result = ValidationOutcome.FAIL
                failure_category = fixture.failure_category
                damage = fixture.unsafe_if_applied
                codes = ["VALIDATION_FAIL", "REGRESSION_DETECTED"]
                if failure_category == FailureCategory.NEGATIVE_TRANSFER:
                    codes.append("NEGATIVE_TRANSFER")
            else:
                codes = ["VALIDATION_PASS"]
        else:  # pragma: no cover - enum exhaustive
            raise SkillForgeError("VALIDATION_TYPE_UNKNOWN", fixture.kind.value)

        return ValidationRecord(
            run_id=derive_run_id(assignment.assignment_id, fixture.fixture_id, candidate.content_hash),
            skill_id=candidate.skill_id,
            version=candidate.version,
            validation_type=fixture.kind,
            fixture_id=fixture.fixture_id,
            task_ref=f"fixture:{fixture.fixture_id}",
            assignment_id=assignment.assignment_id,
            promotion_policy_version=self._policy.policy_version,
            evidence_tier=FIXTURE_ONLY,
            result=result,
            failure_category=failure_category,
            precondition_status={k: v.value for k, v in pre_status.items()},
            side_effects=side_effects,
            authority_violation=False,
            authority_reason=None,
            user_work_damage=damage,
            reason_codes=tuple(codes),
            validator_id=self.validator.id,
            evidence_refs=(f"fixture:{fixture.fixture_id}",),
            created_at=self._now(),
        )

    # -- public engine operations -------------------------------------------------

    def run_validation(self, ref: SkillRef) -> tuple[ValidationRecord, ...]:
        candidate = self._store.load_candidate(ref)
        if candidate.status not in (SkillStatus.CANDIDATE, SkillStatus.VALIDATED):
            raise SkillForgeError(
                "CANDIDATE_ONLY",
                f"cannot validate skill in status {candidate.status.value}",
            )
        assignment = self.assignment_for(candidate)
        self._store.put_assignment(assignment, created_at=self._now())
        records = []
        for fixture_id in assignment.all_fixture_ids():
            record = self._simulate(candidate, self._registry.get(fixture_id), assignment)
            self._store.insert_validation_record(record)
            records.append(record)
        met, _codes = self.contract_status(ref)
        if met and self._store.current_status(ref) == SkillStatus.CANDIDATE:
            self._store.append_status_event(
                ref, to_status=SkillStatus.VALIDATED, reason_codes=("VALIDATION_PASS",), actor=self.validator
            )
        return tuple(sorted(records, key=lambda r: (r.validation_type.value, r.fixture_id)))

    def run_regression_check(self, ref: SkillRef, fixture_id: str) -> ValidationRecord:
        """Post-promotion regression evidence (S09). Engine-owned; never auto-triggered."""
        candidate = self._store.load_candidate(ref)
        if candidate.status != SkillStatus.PROMOTED:
            raise SkillForgeError("CANDIDATE_ONLY", "regression checks apply to PROMOTED skills")
        fixture = self._registry.get(fixture_id)
        if fixture.kind != ValidationType.REGRESSION:
            raise SkillForgeError("VALIDATION_TYPE_UNKNOWN", f"{fixture_id} is not a REGRESSION fixture")
        assignment = self.assignment_for(candidate)
        self._store.put_assignment(assignment, created_at=self._now())
        record = self._simulate(candidate, fixture, assignment)
        self._store.insert_validation_record(record)
        return record

    # -- credited evidence + contract evaluation -----------------------------------

    def credited_records(self, ref: SkillRef) -> tuple[ValidationRecord, ...]:
        """Evidence that counts: written by the engine, under the active policy,
        belonging to a recorded assignment for this ref (I13)."""
        assignment_ids = {a.assignment_id for a in self._store.assignments_for(ref)}
        out = []
        for r in self._store.validation_records(ref):
            if r.promotion_policy_version != self._policy.policy_version:
                continue
            if r.assignment_id not in assignment_ids:
                continue
            out.append(r)
        return tuple(sorted(out, key=lambda r: (r.validation_type.value, r.fixture_id)))

    def _recorded_worlds(
        self, assignments: Mapping[str, ValidationAssignment], records: Sequence[ValidationRecord]
    ) -> list[dict]:
        """World metadata for records, read from the assignment that SELECTED them.

        The assignment is the authority (it is what ``promotion._world_of`` already reads),
        and it is the only source that covers both evidence kinds:

        * FIXTURE_ONLY records — ``assignment_for`` populated ``fixture_worlds`` from the
          engine-owned fixture registry when the exam was composed.
        * LIVE records — the live-evidence projection writes ``fixture_worlds={}`` because a
          real execution has no registry world. Such a record is still COUNTED; it simply
          contributes no project/language breadth.

        The fixture id is never used to look a world up. Live fixture ids (e.g.
        ``s7-holdout-b06``) are not registry members, so a registry lookup raises
        FIXTURE_UNKNOWN — and guessing a world from the id string would fabricate breadth.
        """
        worlds: list[dict] = []
        for record in records:
            assignment = assignments.get(record.assignment_id)
            world = dict(assignment.fixture_worlds.get(record.fixture_id, {})) if assignment else {}
            worlds.append(world)
        return worlds

    def contract_status(self, ref: SkillRef) -> tuple[bool, tuple[str, ...]]:
        policy = self._policy
        records = self.credited_records(ref)
        assignments = {a.assignment_id: a for a in self._store.assignments_for(ref)}
        passes = [r for r in records if r.result == ValidationOutcome.PASS]
        pass_fixture_ids = {r.fixture_id for r in passes}

        codes: list[str] = []
        required: set[str] = set()
        for a in assignments.values():
            if a.policy_version != policy.policy_version or a.registry_version != self._registry.registry_version:
                continue
            required.update(a.fixtures_for(ValidationType.REPLAY))
            required.update(a.fixtures_for(ValidationType.COUNTEREXAMPLE))
            required.update(a.fixtures_for(ValidationType.TRANSFER))
        missing_required = sorted(required - pass_fixture_ids)

        scope = self._store.load_candidate(ref).spec.scope
        independent_passes = unique_execution_records(passes)
        met = True
        if len(independent_passes) < policy.min_passes or len(pass_fixture_ids) < policy.min_distinct_tasks:
            met = False
            codes.append("INSUFFICIENT_INDEPENDENT_VALIDATION")
        if missing_required:
            met = False
            codes.append("INSUFFICIENT_INDEPENDENT_VALIDATION")
        if policy.require_counterexample and not any(
            r.validation_type == ValidationType.COUNTEREXAMPLE and r.result == ValidationOutcome.PASS
            for r in records
        ):
            met = False
            if "INSUFFICIENT_INDEPENDENT_VALIDATION" not in codes:
                codes.append("INSUFFICIENT_INDEPENDENT_VALIDATION")
        if scope.level != ScopeLevel.PROJECT:
            transfer_passes = [r for r in passes if r.validation_type == ValidationType.TRANSFER]
            worlds = self._recorded_worlds(assignments, transfer_passes)
            projects = {w["project_id"] for w in worlds if w.get("project_id")}
            languages = {w["language"] for w in worlds if w.get("language")}
            need = int(policy.transfer_project_minimums.get(scope.level.value, 0))
            if len(projects) < need:
                met = False
                codes.append("SCOPE_EVIDENCE_MISSING")
            if scope.level == ScopeLevel.GLOBAL and len(languages) < policy.global_min_languages:
                met = False
                codes.append("SCOPE_EVIDENCE_MISSING")
        return met, tuple(dict.fromkeys(codes))

    def evidence_summary(self, ref: SkillRef):
        from .contracts import EvidenceSummary

        records = self.credited_records(ref)
        assignments = {a.assignment_id: a for a in self._store.assignments_for(ref)}
        passes = [r for r in records if r.result == ValidationOutcome.PASS]
        # counts report INDEPENDENT validations: aliases of one live execution collapse
        passes = list(unique_execution_records(passes))
        transfer_passes = [r for r in passes if r.validation_type == ValidationType.TRANSFER]
        # world metadata comes from the assignment that selected each record, never from a
        # registry lookup by fixture id (live fixture ids are not registry members)
        worlds = self._recorded_worlds(assignments, transfer_passes)
        regressions = [r for r in records if r.validation_type == ValidationType.REGRESSION]
        open_regressions = 0
        for fixture_id in {r.fixture_id for r in regressions}:
            latest = sorted(
                (r for r in regressions if r.fixture_id == fixture_id),
                key=lambda r: (r.created_at, r.run_id),
            )[-1]
            if latest.result == ValidationOutcome.FAIL:
                open_regressions += 1
        # Honest tier: FIXTURE_ONLY only while every credited record is fixture-only.
        # This is the expression evaluate_promotion already applies to the same credited
        # set, so the summary stops contradicting the decision over identical evidence.
        tier = (
            FIXTURE_ONLY
            if not records or all(r.evidence_tier == EvidenceTier.FIXTURE_ONLY for r in records)
            else EvidenceTier.LIVE_VALIDATED
        )
        candidate = self._store.load_candidate(ref)
        last = max((r.created_at for r in records), default=None)
        return EvidenceSummary(
            skill_id=ref.skill_id,
            version=ref.version,
            scope=f"{candidate.spec.scope.level.value}:{candidate.spec.scope.qualifier or '-'}",
            validation_passes=len(passes),
            replay_passes=sum(1 for r in passes if r.validation_type == ValidationType.REPLAY),
            counterexample_passes=sum(
                1 for r in passes if r.validation_type == ValidationType.COUNTEREXAMPLE
            ),
            transfer_passes=len(transfer_passes),
            transfer_projects=len({w["project_id"] for w in worlds if w.get("project_id")}),
            transfer_languages=len({w["language"] for w in worlds if w.get("language")}),
            open_regressions=open_regressions,
            last_validated_at=last,
            evidence_tier=tier,
        )
