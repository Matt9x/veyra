"""SkillForge facade — the only supported entry point (PLAN.md r0.2 §23).

Authority enforcement is structural:
- ``propose`` is the ONLY candidate write path, and it safety-scans at ingest.
- ``run_validation`` delegates to the engine; there is no public write path for
  ValidationRecords (I2/I13).
- ``evaluate_promotion`` is pure; ``commit_promotion`` is the sole promotion authority.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Mapping, Optional

from .contracts import (
    Actor,
    CandidateSpec,
    EvidenceSummary,
    PromotionDecision,
    SkillCandidate,
    SkillForgeError,
    SkillRef,
    SkillStatus,
    TaskDescriptor,
    TrajectoryRecord,
    ValidationPolicy,
    ValidationRecord,
)
from .explain import ReasonCode, check_codes, safety_reject_code
from .promotion import (
    commit_promotion,
    disable,
    evaluate_promotion,
    record_promotion_evaluation,
    supersede,
)
from .safety import SafetyReport, scan as safety_scan
from .selection import select as _select
from .store import SQLiteStore
from .validation import DEFAULT_POLICY, ValidationEngine

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")


@dataclass(frozen=True)
class ProposeOutcome:
    status: SkillStatus
    candidate: SkillCandidate
    safety_report: SafetyReport


class SkillForge:
    def __init__(
        self,
        store_path: str,
        registry=None,
        policy: ValidationPolicy = DEFAULT_POLICY,
        now_fn: Optional[Callable[[], str]] = None,
    ):
        self.store = SQLiteStore(store_path, now_fn=now_fn)
        self.policy = policy
        self.registry = registry
        self._engine = ValidationEngine(self.store, self.registry, policy, now_fn=now_fn)
        self.store.set_meta("promotion_policy_version", policy.policy_version)
        from .safety import SAFETY_RULEPACK_VERSION

        self.store.set_meta("safety_rulepack_version", SAFETY_RULEPACK_VERSION)
        self.store.set_meta("validation_registry_version", self.registry.registry_version)

    # -- proposer-facing ---------------------------------------------------------

    def propose(self, spec: CandidateSpec, proposer: Actor) -> ProposeOutcome:
        if not _SLUG_RE.match(spec.name):
            raise SkillForgeError("NAME_INVALID",
                                  f"skill name {spec.name!r} must be a lowercase slug")
        report = safety_scan(spec)  # includes fail-closed malformed-procedure checks
        skill_id = spec.name
        versions = self.store.list_versions(skill_id)
        version = (max((v for v, _ in versions), default=0)) + 1
        created_at = self.store.now()
        ref = self.store.insert_skill_row(
            skill_id=skill_id, version=version, spec=spec, proposer=proposer,
            status=SkillStatus.CANDIDATE, created_at=created_at,
        )
        candidate = self.store.load_candidate(ref)
        if report.verdict == "REJECT":
            codes = [ReasonCode.AUTHORITY_ESCALATION_ATTEMPT.value]
            codes += sorted({safety_reject_code(f.rule_id) for f in report.findings})
            self.store.append_status_event(
                ref, to_status=SkillStatus.REJECTED, reason_codes=codes, actor=None
            )
            candidate = self.store.load_candidate(ref)
            return ProposeOutcome(SkillStatus.REJECTED, candidate, report)
        return ProposeOutcome(SkillStatus.CANDIDATE, candidate, report)

    def attach_trajectory(self, record: TrajectoryRecord) -> str:
        return self.store.insert_trajectory(record)

    # -- S7 live seam (INTEGRATION-CONTRACT.md §6 adapter work) --------------------

    def load_trajectory(self, session_dir) -> TrajectoryRecord:
        """Read a real Veritas session store into the frozen trajectory shape."""
        from .live import load_trajectory as _load

        return _load(session_dir)

    def derive_candidate_spec(
        self, record: TrajectoryRecord, *, name: str, scope_qualifier: str | None = None
    ) -> CandidateSpec:
        """Deterministic S7 extraction from a stored trajectory."""
        from .live import derive_candidate_spec as _derive

        return _derive(record, name=name, scope_qualifier=scope_qualifier)

    def derive_candidate_spec_v2(self, session_dir, *, name: str, scope_qualifier: str | None = None):
        """Trajectory-sensitive S7 extraction (extractor v2) from a real session store.

        Unlike ``derive_candidate_spec`` (v1, frozen: a fixed minimal-fix procedure for every
        source), v2 derives the procedure from the observed arc. Returns an
        ``arc.ExtractionResult`` carrying the candidate spec and the extraction audit.
        """
        from .live import derive_candidate_spec_v2 as _derive_v2

        return _derive_v2(session_dir, name=name, scope_qualifier=scope_qualifier)

    def record_live_validation(
        self,
        ref: SkillRef,
        *,
        campaign_id: str,
        content_hash: str,
        holdout_control,
        holdout_treatment,
        nt_control,
        nt_treatment,
    ) -> tuple[ValidationRecord, ...]:
        """Engine-guarded write path for LIVE_VALIDATED-tier live evidence."""
        from .live import record_live_validation as _record

        return _record(
            self.store,
            ref,
            content_hash,
            campaign_id=campaign_id,
            holdout_control=holdout_control,
            holdout_treatment=holdout_treatment,
            nt_control=nt_control,
            nt_treatment=nt_treatment,
            policy_version=self.policy.policy_version,
            created_at=self.store.now(),
        )

    # -- validation (engine-owned evidence) ----------------------------------------

    def run_validation(self, ref: SkillRef) -> tuple[ValidationRecord, ...]:
        return self._engine.run_validation(ref)

    def run_regression_check(self, ref: SkillRef, fixture_id: str) -> ValidationRecord:
        """Engine-owned post-promotion regression evidence (S09 path)."""
        return self._engine.run_regression_check(ref, fixture_id)

    def validation_status(self, ref: SkillRef) -> dict:
        met, codes = self._engine.contract_status(ref)
        return {
            "status": self.store.current_status(ref),
            "contract_met": met,
            "reason_codes": codes,
        }

    # -- promotion (two-phase authority) ---------------------------------------------

    def evaluate_promotion(self, ref: SkillRef) -> PromotionDecision:
        return evaluate_promotion(self.store, ref, self.policy)

    def record_promotion_evaluation(self, decision: PromotionDecision) -> PromotionDecision:
        """Mechanical application of an evaluation to the lifecycle (FAIL -> REJECTED once).

        PASS and INSUFFICIENT_EVIDENCE leave the lifecycle unchanged; a permanent
        FAIL transitions the version to REJECTED exactly once (idempotent, I15).
        Promotion itself still requires authorized commit_promotion.
        """
        return record_promotion_evaluation(self.store, decision, self.policy)

    def commit_promotion(self, decision: PromotionDecision, actor: Actor) -> PromotionDecision:
        return commit_promotion(self.store, decision, actor, self.policy)

    def disable(self, ref: SkillRef, actor: Actor, reason_codes: tuple[str, ...] = ()) -> None:
        disable(self.store, ref, actor, reason_codes, self.policy)

    def supersede(self, old_ref: SkillRef, new_ref: SkillRef, actor: Actor) -> None:
        supersede(self.store, old_ref, new_ref, actor, self.policy)

    # -- consumption -------------------------------------------------------------------

    def select(self, descriptor: TaskDescriptor, task_ref: str = ""):
        return _select(self.store, descriptor, engine=self._engine, task_ref=task_ref)

    def evidence_summary(self, ref: SkillRef) -> EvidenceSummary:
        return self._engine.evidence_summary(ref)

    def active_policy(self) -> ValidationPolicy:
        return self.policy

    # -- audit ---------------------------------------------------------------------------

    def verify_status_projection(self) -> tuple[str, ...]:
        return self.store.verify_status_projection()

    def audit_export(self, skill_id: str) -> dict:
        versions = []
        for version, status in self.store.list_versions(skill_id):
            ref = SkillRef(skill_id, version)
            decisions = self.store.promotion_decisions(ref)
            versions.append(
                {
                    "version": version,
                    "status": status.value,
                    "content_hash": self.store.load_candidate(ref).content_hash,
                    "status_events": [
                        {
                            "event_id": e.event_id,
                            "from": e.from_status.value if e.from_status else None,
                            "to": e.to_status.value,
                            "reason_codes": e.reason_codes,
                            "actor": e.actor.to_dict() if e.actor else None,
                            "at": e.at,
                        }
                        for e in self.store.status_events(ref)
                    ],
                    "validation_records": [
                        {
                            "run_id": r.run_id,
                            "type": r.validation_type.value,
                            "fixture_id": r.fixture_id,
                            "result": r.result.value,
                            "failure_category": r.failure_category.value if r.failure_category else None,
                            "reason_codes": r.reason_codes,
                            "evidence_tier": r.evidence_tier.value,
                        }
                        for r in self.store.validation_records(ref)
                    ],
                    "assignments": [a.assignment_id for a in self.store.assignments_for(ref)],
                    "promotion_decisions": [
                        {
                            "decision_id": d.decision_id,
                            "verdict": d.verdict.value,
                            "reason_codes": d.reason_codes,
                            "policy_version": d.promotion_policy_version,
                            "committed_by": d.committed_by.to_dict() if d.committed_by else None,
                        }
                        for d in decisions
                    ],
                    "superseded_by": (
                        self.store.superseded_by(ref).to_dict()
                        if self.store.superseded_by(ref) else None
                    ),
                }
            )
        return {"skill_id": skill_id, "versions": versions}
