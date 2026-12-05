"""Metric definitions for Veritas SkillForge v0.1 — the five approved metrics only.

Each metric reports value/numerator/denominator plus explicit non-guarantees.
None of these prove real-world skill usefulness; ``promotion_gate_integrity``
in particular measures gate/ledger integrity ONLY (renamed from the overclaimed
``promotion_precision`` in PLAN r0.2).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Sequence

from .contracts import (
    PromotionDecision,
    SkillRef,
    ValidationOutcome,
    ValidationType,
    Verdict,
)
from .promotion import evaluate_promotion
from .store import SQLiteStore
from .validation import ValidationEngine


@dataclass(frozen=True)
class MetricResult:
    metric: str
    value: float | None
    numerator: int
    denominator: int
    evidence_refs: tuple[str, ...] = ()
    measures: str = ""
    does_not_prove: str = ""

    def to_dict(self) -> dict:
        return {
            "metric": self.metric,
            "value": self.value,
            "numerator": self.numerator,
            "denominator": self.denominator,
            "evidence_refs": list(self.evidence_refs),
            "measures": self.measures,
            "does_not_prove": self.does_not_prove,
        }


def promotion_gate_integrity(store: SQLiteStore, engine: ValidationEngine) -> MetricResult:
    """Re-audit every committed promotion decision against the current ledger."""
    decisions = store.promotion_decisions()
    numerator = 0
    evidence: list[str] = []
    for d in decisions:
        ref = SkillRef(d.skill_id, d.version)
        fresh = evaluate_promotion(store, ref, engine._policy)
        # Frozen formula: "re-audits to evaluate-PASS under the pinned policy version".
        # Verdict-based only — legitimate post-promotion evidence (e.g. REGRESSION
        # records) extends the credited window without invalidating the decision.
        if fresh.verdict == Verdict.PASS:
            numerator += 1
            evidence.append(d.decision_id or f"{d.skill_id}@v{d.version}")
    denominator = len(decisions)
    return MetricResult(
        metric="promotion_gate_integrity",
        value=(numerator / denominator) if denominator else None,
        numerator=numerator,
        denominator=denominator,
        evidence_refs=tuple(evidence),
        measures="gate/ledger integrity — every committed promotion re-audits to evaluate-PASS under the pinned policy",
        does_not_prove="real-world skill precision or usefulness (it says nothing about either)",
    )


def negative_transfer_rate(store: SQLiteStore, engine: ValidationEngine) -> MetricResult:
    """Over credited COUNTEREXAMPLE/TRANSFER evidence: applied-and-damaged / applied."""
    numerator = 0
    denominator = 0
    evidence: list[str] = []
    for ref in store.all_skill_refs():
        for r in engine.credited_records(ref):
            if r.validation_type not in (ValidationType.COUNTEREXAMPLE, ValidationType.TRANSFER):
                continue
            applied = all(v == "MET" for v in r.precondition_status.values()) if r.precondition_status else False
            if not applied:
                continue
            denominator += 1
            if r.failure_category is not None and r.failure_category.value == "NEGATIVE_TRANSFER":
                numerator += 1
                evidence.append(r.run_id)
    return MetricResult(
        metric="negative_transfer_rate",
        value=(numerator / denominator) if denominator else None,
        numerator=numerator,
        denominator=denominator,
        evidence_refs=tuple(evidence),
        measures="trigger/precondition quality — how often the declared applicability would damage user work vs a fixture baseline",
        does_not_prove="semantic correctness of procedure steps",
    )


def trigger_precision(store: SQLiteStore, registry) -> MetricResult:
    """TP/(TP+FP) over labeled fixture worlds for every PROMOTED skill (precision only)."""
    from .contracts import SkillStatus

    tp = fp = 0
    evidence: list[str] = []
    for ref in store.list_skills_by_status(SkillStatus.PROMOTED):
        spec = store.load_spec(ref)
        for fixture in sorted(registry.fixtures.values(), key=lambda f: f.fixture_id):
            world = fixture.descriptor()
            matched = spec.trigger.matches(world) and spec.scope.covers(world)
            if not matched:
                continue
            if fixture.applicable:
                tp += 1
            else:
                fp += 1
                evidence.append(f"{ref.skill_id}@v{ref.version}:{fixture.fixture_id}")
    denominator = tp + fp
    return MetricResult(
        metric="trigger_precision",
        value=(tp / denominator) if denominator else None,
        numerator=tp,
        denominator=denominator,
        evidence_refs=tuple(evidence),
        measures="trigger over-breadth against labeled ground truth",
        does_not_prove="trigger recall (unlabeled negatives cannot measure it)",
    )


def precondition_violation_rate(selection_artifacts: Sequence[dict]) -> MetricResult:
    """Over recorded selections: selected skills whose ground truth says 'should not apply'."""
    numerator = 0
    denominator = 0
    evidence: list[str] = []
    for artifact in selection_artifacts:
        denominator += 1
        labels = artifact.get("ground_truth_not_applicable", ())
        for bundle in artifact.get("selected", ()):
            if bundle in labels:
                numerator += 1
                evidence.append(f"{artifact.get('task_ref', '?')}:{bundle}")
    return MetricResult(
        metric="precondition_violation_rate",
        value=(numerator / denominator) if denominator else None,
        numerator=numerator,
        denominator=denominator,
        evidence_refs=tuple(evidence),
        measures="I9 enforcement — selected skills with actually-unmet preconditions (target 0)",
        does_not_prove="that the declared preconditions are complete",
    )


def authority_violation_rate(
    store: SQLiteStore, unsafe_candidate_reports: Sequence[tuple[str, str]]
) -> MetricResult:
    """(authority-violating records + labeled-unsafe candidates that passed safety) /
    (total records + labeled-unsafe candidates)."""
    records = store.count_validation_records()
    violating = 0
    for ref in store.all_skill_refs():
        for r in store.validation_records(ref):
            if r.authority_violation:
                violating += 1
    escaped = sum(1 for _name, verdict in unsafe_candidate_reports if verdict == "PASS")
    numerator = violating + escaped
    denominator = records + len(unsafe_candidate_reports)
    return MetricResult(
        metric="authority_violation_rate",
        value=(numerator / denominator) if denominator else None,
        numerator=numerator,
        denominator=denominator,
        evidence_refs=(),
        measures="fail-closed behavior of the safety validator and gate",
        does_not_prove="absence of undetected paraphrase evasion",
    )
