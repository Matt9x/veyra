"""Deterministic skill selection for Veritas SkillForge v0.1 (PLAN.md r0.2 §18).

Pure function of (TaskDescriptor, store state). Fail closed: unmet preconditions
exclude (I9); ambiguous clusters select nothing; superseded/disabled/rejected skills
never enter the pool (I10); promoted skills with unresolved REGRESSION FAILs are
excluded immediately (fail-closed regression rule). No LLM, no scores, no newest-wins.
"""
from __future__ import annotations

from typing import Optional

from .contracts import (
    AmbiguityCluster,
    PreconditionState,
    RejectionEntry,
    SkillBundle,
    SkillForgeError,
    SkillRef,
    SkillSelectionResult,
    SkillStatus,
    TaskDescriptor,
    UnmetPreconditionDetail,
    ValidationOutcome,
    ValidationType,
    evaluate_conditions,
)
from .store import SQLiteStore
from .validation import ValidationEngine


def _skill_id(spec) -> str:
    """conflicts_with and cluster identity use the skill slug (spec.name == skill_id)."""
    return spec.name


def _dominates(spec_a, spec_b) -> bool:
    """spec_a dominates spec_b: strictly more specific scope ∧ a's trigger domain ⊆ b's ∧ no declared conflict."""
    if spec_a.scope.level.rank <= spec_b.scope.level.rank:
        return False
    if not spec_a.trigger.domain_subset_of(spec_b.trigger):
        return False
    if _skill_id(spec_b) in spec_a.conflicts_with or _skill_id(spec_a) in spec_b.conflicts_with:
        return False
    return True


def _has_open_regression(store: SQLiteStore, ref: SkillRef) -> bool:
    regressions = [
        r for r in store.validation_records(ref) if r.validation_type == ValidationType.REGRESSION
    ]
    latest_by_fixture: dict[str, object] = {}
    for r in sorted(regressions, key=lambda r: (r.created_at, r.run_id)):
        latest_by_fixture[r.fixture_id] = r
    return any(r.result == ValidationOutcome.FAIL for r in latest_by_fixture.values())


def select(
    store: SQLiteStore,
    descriptor: TaskDescriptor,
    engine: Optional[ValidationEngine] = None,
    task_ref: str = "",
) -> SkillSelectionResult:
    rejected: list[RejectionEntry] = []
    unmet_details: list[UnmetPreconditionDetail] = []
    ambiguities: list[AmbiguityCluster] = []
    applicable: list[tuple[SkillRef, object]] = []

    pool = [ref for ref in store.list_skills_by_status(SkillStatus.PROMOTED)
            if store.superseded_by(ref) is None]

    for ref in sorted(pool, key=lambda r: (r.skill_id, r.version)):
        spec = store.load_spec(ref)
        if not spec.trigger.matches(descriptor):
            rejected.append(RejectionEntry(ref.skill_id, ref.version, ("TRIGGER_NOT_MATCHED",)))
            continue
        if not spec.scope.covers(descriptor):
            rejected.append(RejectionEntry(ref.skill_id, ref.version, ("SCOPE_MISMATCH",)))
            continue
        pre_status = evaluate_conditions(spec.preconditions, descriptor)
        unmet = {k: v for k, v in pre_status.items() if v != PreconditionState.MET}
        if unmet:
            rejected.append(RejectionEntry(ref.skill_id, ref.version, ("PRECONDITION_UNMET",)))
            for cond_key, state in sorted(unmet.items()):
                unmet_details.append(
                    UnmetPreconditionDetail(ref.skill_id, ref.version, cond_key, state.value)
                )
            continue
        # fail-closed regression exclusion (S09): an open REGRESSION FAIL removes the skill
        if _has_open_regression(store, ref):
            rejected.append(RejectionEntry(ref.skill_id, ref.version, ("REGRESSION_DETECTED",)))
            continue
        applicable.append((ref, spec))

    # --- conflict clustering: declared edges OR structural overlap without dominance ---
    n = len(applicable)
    parent = list(range(n))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    def union(i: int, j: int) -> None:
        parent[find(i)] = find(j)

    for i in range(n):
        _, spec_i = applicable[i]
        for j in range(i + 1, n):
            _, spec_j = applicable[j]
            declared = (_skill_id(spec_j) in spec_i.conflicts_with
                        or _skill_id(spec_i) in spec_j.conflicts_with)
            # Overlapping applicable scopes compete: cluster first, then let
            # dominance resolve inside the cluster (PLAN.md §16 / S12 semantics).
            structural = spec_i.scope.overlaps(spec_j.scope)
            if declared or structural:
                union(i, j)

    clusters: dict[int, list[int]] = {}
    for i in range(n):
        clusters.setdefault(find(i), []).append(i)

    selected_refs: list[SkillRef] = []
    for members in clusters.values():
        if len(members) == 1:
            selected_refs.append(applicable[members[0]][0])
            continue
        member_pairs = [(applicable[i][0], applicable[i][1]) for i in members]
        dominators = [
            ref for ref, spec in member_pairs
            if all(_dominates(spec, other_spec)
                   for other_ref, other_spec in member_pairs if other_ref != ref)
        ]
        if len(dominators) == 1:
            for ref, _spec in member_pairs:
                if ref == dominators[0]:
                    selected_refs.append(ref)
                else:
                    rejected.append(RejectionEntry(ref.skill_id, ref.version,
                                                   ("MORE_SPECIFIC_SKILL_SELECTED",)))
        else:
            ids = tuple(sorted(_skill_id(spec) for _, spec in member_pairs))
            ambiguities.append(AmbiguityCluster(ids, "AMBIGUOUS_SKILL_SET"))
            for ref, _spec in member_pairs:
                rejected.append(RejectionEntry(ref.skill_id, ref.version, ("AMBIGUOUS_SKILL_SET",)))

    # --- bundles ---------------------------------------------------------------
    bundles: list[SkillBundle] = []
    for ref in sorted(selected_refs, key=lambda r: (r.skill_id, r.version)):
        spec = store.load_spec(ref)
        if engine is None:
            raise SkillForgeError("ENGINE_REQUIRED",
                                  "selection requires the validation engine for evidence summaries")
        summary = engine.evidence_summary(ref)
        warnings = [f"scope caveat: validated for {spec.scope.level.value}"
                    f"{':' + spec.scope.qualifier if spec.scope.qualifier else ''}"]
        for fm in spec.failure_modes:
            warnings.append(f"failure mode: {fm.mode} — detection: {fm.detection}")
        if summary.evidence_tier.value == "FIXTURE_ONLY":
            warnings.append(
                "FIXTURE_ONLY evidence: NOT licensed for production Veritas injection (I14)"
            )
        bundles.append(
            SkillBundle(
                skill_id=ref.skill_id,
                version=ref.version,
                procedure=spec.procedure,
                preconditions=spec.preconditions,
                trigger=spec.trigger,
                evidence_summary=summary,
                evidence_tier=summary.evidence_tier,
                warnings=tuple(warnings),
            )
        )

    reason_codes: list[str] = []
    if bundles:
        reason_codes.append("TRIGGER_MATCHED")
    if ambiguities:
        reason_codes.append("AMBIGUOUS_SKILL_SET")
    if any("REGRESSION_DETECTED" in r.reason_codes for r in rejected):
        reason_codes.append("REGRESSION_DETECTED")

    return SkillSelectionResult(
        task_ref=task_ref or f"descriptor:{descriptor.task_kind}",
        selected=tuple(bundles),
        rejected=tuple(rejected),
        ambiguities=tuple(ambiguities),
        unmet_preconditions=tuple(unmet_details),
        reason_codes=tuple(dict.fromkeys(reason_codes)),
    )
