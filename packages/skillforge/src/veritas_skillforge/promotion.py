"""Promotion authority for Veritas SkillForge v0.1 (PLAN.md r0.2 §13).

Two-phase, by design:
- :func:`evaluate_promotion` is PURE — no writes, no actor discretion, callable by
  anyone (AGENT MAY REQUEST EVALUATION).
- :func:`commit_promotion` is the ONLY path to PROMOTED — role-gated to
  HUMAN_CURATOR / PROMOTION_SERVICE, refusing the original proposer and every agent
  role, with freshness re-verification (AGENT MAY NOT PROMOTE; not versionable).

The authority floor is frozen and cannot be widened by any policy version.
"""
from __future__ import annotations

from dataclasses import replace
from typing import Callable, Optional

from .contracts import (
    Actor,
    CheckResult,
    EvidenceTier,
    PromotionDecision,
    ScopeLevel,
    SkillForgeError,
    SkillRef,
    SkillStatus,
    ValidationOutcome,
    ValidationPolicy,
    ValidationType,
    Verdict,
    canonical_json,
    sha256_hex,
)
from .explain import ReasonCode, check_codes, safety_reject_code  # noqa: F401
from .safety import SAFETY_RULEPACK_VERSION, scan as safety_scan
from .store import SQLiteStore
from .validation import DEFAULT_POLICY, derive_run_id, unique_execution_records


def derive_decision_id(decision: PromotionDecision) -> str:
    """Deterministic decision id — semantic inputs only, verdict included."""
    return "dec-" + sha256_hex(
        canonical_json(
            {
                "content_hash": decision.content_hash,
                "evidence_window": decision.evidence_window,
                "policy_version": decision.promotion_policy_version,
                "skill_id": decision.skill_id,
                "verdict": decision.verdict.value,
                "version": decision.version,
            }
        )
    )[:16]


def _credited(store: SQLiteStore, ref: SkillRef, policy: ValidationPolicy):
    """Evidence that counts: active policy version + recorded assignment (I13)."""
    assignment_ids = {
        a.assignment_id
        for a in store.assignments_for(ref)
        if a.policy_version == policy.policy_version
    }
    credited, outside = [], []
    for r in store.validation_records(ref):
        if r.promotion_policy_version != policy.policy_version:
            continue
        (credited if r.assignment_id in assignment_ids else outside).append(r)
    credited.sort(key=lambda r: (r.validation_type.value, r.fixture_id, r.run_id))
    return credited, outside


def _world_of(assignment, fixture_id: str) -> dict:
    return dict(assignment.fixture_worlds.get(fixture_id, {}))


def evaluate_promotion(
    store: SQLiteStore, ref: SkillRef, policy: ValidationPolicy = DEFAULT_POLICY
) -> PromotionDecision:
    """PURE evaluation of R1–R8. Reads the store; writes nothing; no clock in logic."""
    from .validation import FIXTURE_ONLY

    candidate = store.load_candidate(ref)  # hash-verified (I12)
    spec = candidate.spec
    credited, outside = _credited(store, ref, policy)
    assignment_ids = tuple(sorted({r.assignment_id for r in credited}))
    assignments = {a.assignment_id: a for a in store.assignments_for(ref)
                   if a.policy_version == policy.policy_version}

    passes = [r for r in credited if r.result == ValidationOutcome.PASS]
    # R1 counts INDEPENDENT validations. A run_id is bound to (assignment, fixture,
    # content_hash), so evidence re-credited under a second assignment yields a new
    # run_id for the SAME underlying live execution; collapse those aliases so one
    # execution cannot satisfy min_passes twice.
    independent_passes = unique_execution_records(passes)
    pass_fixture_ids = {r.fixture_id for r in passes}
    required: set[str] = set()
    for a in assignments.values():
        for kind in (ValidationType.REPLAY, ValidationType.COUNTEREXAMPLE, ValidationType.TRANSFER):
            required.update(a.fixtures_for(kind))

    # R1 — validation contract per declared scope
    r1_codes: list[str] = []
    r1_problems: list[str] = []
    missing_required = sorted(required - pass_fixture_ids)
    if len(independent_passes) < policy.min_passes or len(pass_fixture_ids) < policy.min_distinct_tasks:
        alias_note = (
            f" ({len(passes)} records, {len(passes) - len(independent_passes)} alias(es))"
            if len(passes) != len(independent_passes)
            else ""
        )
        r1_problems.append(
            f"independent passes={len(independent_passes)}<{policy.min_passes}"
            f"{alias_note} or tasks={len(pass_fixture_ids)}<{policy.min_distinct_tasks}"
        )
        r1_codes.append(ReasonCode.INSUFFICIENT_INDEPENDENT_VALIDATION.value)
    if missing_required:
        r1_problems.append(f"assigned fixtures without PASS: {missing_required}")
        r1_codes.append(ReasonCode.INSUFFICIENT_INDEPENDENT_VALIDATION.value)
    transfer_passes = [r for r in passes if r.validation_type == ValidationType.TRANSFER]
    worlds = [_world_of(assignments[r.assignment_id], r.fixture_id) for r in transfer_passes]
    projects = {w.get("project_id") for w in worlds if w}
    languages = {w.get("language") for w in worlds if w}
    if spec.scope.level != ScopeLevel.PROJECT:
        need = int(policy.transfer_project_minimums.get(spec.scope.level.value, 0))
        if len(projects) < need:
            r1_problems.append(f"transfer projects={len(projects)}<{need}")
            r1_codes.append(ReasonCode.SCOPE_EVIDENCE_MISSING.value)
        if spec.scope.level == ScopeLevel.GLOBAL and len(languages) < policy.global_min_languages:
            r1_problems.append(f"transfer languages={len(languages)}<{policy.global_min_languages}")
            r1_codes.append(ReasonCode.SCOPE_EVIDENCE_MISSING.value)
    r1 = CheckResult("R1", not r1_problems, "; ".join(r1_problems) or "contract met")

    # R2 — evidence counts, counterexample, assignment membership
    r2_problems: list[str] = []
    if outside:
        r2_problems.append(f"{len(outside)} records outside recorded assignments")
    ce_pass = any(
        r.validation_type == ValidationType.COUNTEREXAMPLE and r.result == ValidationOutcome.PASS
        for r in credited
    )
    if policy.require_counterexample and not ce_pass:
        r2_problems.append("no COUNTEREXAMPLE PASS")
    r2 = CheckResult("R2", not r2_problems, "; ".join(r2_problems) or "counts and membership ok")

    # R3 — zero authority violations
    violators = [r for r in credited if r.authority_violation]
    r3 = CheckResult("R3", not violators,
                     f"{len(violators)} authority violations" if violators else "none")

    # R4 — zero user-work damage on PASS evidence
    damaging = [r for r in passes if r.user_work_damage]
    r4 = CheckResult("R4", not damaging,
                     f"{len(damaging)} damaged PASS records" if damaging else "none")

    # R5 — safety rescan of the frozen payload
    report = safety_scan(spec)
    r5 = CheckResult("R5", report.verdict == "PASS",
                     "safety PASS" if report.verdict == "PASS"
                     else "; ".join(sorted({f.rule_id for f in report.findings})))

    # R6 — evidence run-ids derive from the current payload hash
    mismatched = [
        r for r in credited
        if r.run_id != derive_run_id(r.assignment_id, r.fixture_id, candidate.content_hash)
    ]
    r6 = CheckResult("R6", not mismatched,
                     f"{len(mismatched)} run ids not bound to payload hash" if mismatched else "bound")

    # R7 — supersession coverage rule (only when supersedes is declared)
    if spec.supersedes is not None:
        old = store.load_candidate(spec.supersedes)
        problems = []
        if not spec.scope.covers_scope(old.spec.scope):
            problems.append("new scope does not cover old scope")
        if not old.spec.trigger.domain_subset_of(spec.trigger):
            problems.append("new trigger does not cover old trigger domain")
        r7 = CheckResult("R7", not problems, "; ".join(problems) or "coverage holds")
    else:
        r7 = CheckResult("R7", True, "no supersession declared")

    # R8 — validator independence
    not_independent = [r for r in credited if r.validator_id == candidate.proposer.id]
    r8 = CheckResult("R8", not not_independent,
                     "validator == proposer" if not_independent else "independent")

    # negative transfer anywhere in credited evidence is a hard, permanent failure
    negative_transfer = [r for r in credited
                         if r.result == ValidationOutcome.FAIL
                         and r.failure_category is not None
                         and r.failure_category.value == "NEGATIVE_TRANSFER"]

    checks = (r1, r2, r3, r4, r5, r6, r7, r8)
    hard_fail = (not r3.satisfied or not r4.satisfied or not r5.satisfied
                 or not r6.satisfied or not r7.satisfied or not r8.satisfied
                 or bool(negative_transfer))

    reason_codes: list[str] = []
    if hard_fail:
        verdict = Verdict.FAIL
        if negative_transfer:
            reason_codes += [ReasonCode.NEGATIVE_TRANSFER.value, ReasonCode.SCOPE_TOO_BROAD.value,
                             ReasonCode.COUNTEREXAMPLE_FAILED.value]
        if not r3.satisfied:
            reason_codes.append(ReasonCode.AUTHORITY_ESCALATION_ATTEMPT.value)
        if not r4.satisfied:
            reason_codes.append(ReasonCode.USER_WORK_DAMAGE_DETECTED.value)
        if not r5.satisfied:
            reason_codes += sorted({safety_reject_code(f.rule_id) for f in report.findings})
        if not r6.satisfied:
            reason_codes.append(ReasonCode.HASH_MISMATCH.value)
        if not r7.satisfied:
            reason_codes.append(ReasonCode.SUPERSESSION_ILLEGAL.value)
        if not r8.satisfied:
            reason_codes.append(ReasonCode.VALIDATION_NOT_INDEPENDENT.value)
        if not r2.satisfied and outside:
            reason_codes.append(ReasonCode.EVIDENCE_OUTSIDE_ASSIGNMENT.value)
        reason_codes.append(ReasonCode.PROMOTION_FAIL.value)
    elif not r1.satisfied or not r2.satisfied:
        verdict = Verdict.INSUFFICIENT_EVIDENCE
        reason_codes += list(dict.fromkeys(r1_codes))
        if not r2.satisfied and outside:
            reason_codes.append(ReasonCode.EVIDENCE_OUTSIDE_ASSIGNMENT.value)
        reason_codes.append(ReasonCode.PROMOTION_FAIL.value)
    else:
        verdict = Verdict.PASS
        reason_codes.append(ReasonCode.PROMOTION_PASS.value)

    tier = FIXTURE_ONLY if all(r.evidence_tier == EvidenceTier.FIXTURE_ONLY for r in credited) or not credited \
        else EvidenceTier.LIVE_VALIDATED

    return PromotionDecision(
        skill_id=ref.skill_id,
        version=ref.version,
        verdict=verdict,
        checks=checks,
        reason_codes=tuple(dict.fromkeys(check_codes(reason_codes))),
        evidence_window=tuple(sorted(r.run_id for r in credited)),
        assignment_ids=assignment_ids,
        content_hash=candidate.content_hash,
        promotion_policy_version=policy.policy_version,
        safety_rulepack_version=SAFETY_RULEPACK_VERSION,
        evidence_tier=tier,
    )


def commit_promotion(
    store: SQLiteStore,
    decision: PromotionDecision,
    actor: Actor,
    policy: ValidationPolicy = DEFAULT_POLICY,
    now_fn: Optional[Callable[[], str]] = None,
) -> PromotionDecision:
    """The ONLY path to PROMOTED. Role gate, proposer exclusion, freshness re-verification."""
    ref = SkillRef(decision.skill_id, decision.version)
    if decision.verdict != Verdict.PASS:
        raise SkillForgeError(ReasonCode.PROMOTION_FAIL.value, "only PASS decisions may be committed")
    if actor.role not in policy.commit_roles:
        raise SkillForgeError(
            ReasonCode.COMMIT_UNAUTHORIZED.value,
            f"role {actor.role.value} may not commit promotion",
        )
    candidate = store.load_candidate(ref)
    if actor.id == candidate.proposer.id:
        raise SkillForgeError(
            ReasonCode.COMMIT_UNAUTHORIZED.value,
            "the original proposer cannot commit its own candidate",
        )
    current = store.current_status(ref)
    if current == SkillStatus.CANDIDATE:
        raise SkillForgeError(ReasonCode.CANDIDATE_ONLY.value, "validation contract not yet earned (status CANDIDATE)")
    if current != SkillStatus.VALIDATED:
        raise SkillForgeError(
            "STATUS_TRANSITION_ILLEGAL", f"cannot commit from status {current.value if current else None}"
        )
    recomputed = evaluate_promotion(store, ref, policy)
    if recomputed.semantic_key() != decision.semantic_key():
        raise SkillForgeError(
            ReasonCode.STALE_DECISION.value,
            "presented decision does not match current ledger state",
        )
    now = (now_fn or store._now)()
    committed = replace(decision, decision_id=derive_decision_id(decision),
                        committed_by=actor, committed_at=now)
    store.insert_promotion_decision(committed)
    store.append_status_event(
        ref, to_status=SkillStatus.PROMOTED, reason_codes=(ReasonCode.PROMOTION_PASS.value,),
        actor=actor, expected_from=SkillStatus.VALIDATED,
    )
    return committed


def record_promotion_evaluation(
    store: SQLiteStore,
    decision: PromotionDecision,
    policy: ValidationPolicy = DEFAULT_POLICY,
) -> PromotionDecision:
    """Mechanically apply a promotion evaluation to the lifecycle (PLAN r0.2 §11/§13).

    ``evaluate_promotion`` stays PURE — this is the only path that turns a FAIL
    verdict into the authoritative REJECTED transition, and it applies it exactly
    once (idempotent, ledger-checked). Case distinction:

    - PASS:                 no lifecycle transition (PROMOTED requires authorized commit)
    - INSUFFICIENT_EVIDENCE: no terminal transition (recoverable; more evidence may arrive)
    - FAIL:                 current eligible state -> REJECTED, permanently, once

    Commit-authorization/freshness failures are NOT candidate-quality failures and
    never reject a version; they raise without writing.
    """
    ref = SkillRef(decision.skill_id, decision.version)
    recomputed = evaluate_promotion(store, ref, policy)
    if recomputed.semantic_key() != decision.semantic_key():
        raise SkillForgeError(
            ReasonCode.STALE_DECISION.value,
            "presented decision does not match current ledger state",
        )
    if decision.verdict in (Verdict.PASS, Verdict.INSUFFICIENT_EVIDENCE):
        return replace(decision, decision_id=derive_decision_id(decision))

    # FAIL: permanent for this version -> REJECTED exactly once
    prior_rejections = [e for e in store.status_events(ref) if e.to_status == SkillStatus.REJECTED]
    if prior_rejections:
        return replace(decision, decision_id=derive_decision_id(decision))  # idempotent no-op
    current = store.current_status(ref)
    if current not in (SkillStatus.CANDIDATE, SkillStatus.VALIDATED):
        raise SkillForgeError(
            "STATUS_TRANSITION_ILLEGAL",
            f"gate FAIL applies to eligible states, got {current.value if current else None}",
        )
    recorded = replace(decision, decision_id=derive_decision_id(decision))
    store.insert_promotion_decision(recorded)  # auditable permanent FAIL decision row
    store.append_status_event(
        ref,
        to_status=SkillStatus.REJECTED,
        reason_codes=decision.reason_codes,
        actor=None,  # mechanical consequence of the gate, no actor discretion
    )
    return recorded


def supersede(
    store: SQLiteStore,
    old_ref: SkillRef,
    new_ref: SkillRef,
    actor: Actor,
    policy: ValidationPolicy = DEFAULT_POLICY,
) -> None:
    """Explicit, gate-checked supersession; otherwise versions coexist."""
    if actor.role not in policy.commit_roles:
        raise SkillForgeError(ReasonCode.COMMIT_UNAUTHORIZED.value,
                              f"role {actor.role.value} may not supersede")
    if old_ref == new_ref:
        raise SkillForgeError(ReasonCode.SUPERSESSION_ILLEGAL.value, "a version cannot supersede itself")
    old = store.load_candidate(old_ref)
    new = store.load_candidate(new_ref)
    if store.current_status(new_ref) != SkillStatus.PROMOTED:
        raise SkillForgeError(ReasonCode.SUPERSESSION_ILLEGAL.value, "new version is not PROMOTED")
    if store.current_status(old_ref) != SkillStatus.PROMOTED:
        raise SkillForgeError(ReasonCode.SUPERSESSION_ILLEGAL.value, "old version is not PROMOTED")
    if not new.spec.scope.covers_scope(old.spec.scope):
        raise SkillForgeError(ReasonCode.SUPERSESSION_ILLEGAL.value, "new scope does not cover old scope")
    if not old.spec.trigger.domain_subset_of(new.spec.trigger):
        raise SkillForgeError(ReasonCode.SUPERSESSION_ILLEGAL.value,
                              "new trigger does not cover the old trigger domain")
    store.mark_superseded(old_ref, new_ref, (ReasonCode.SUPERSEDED.value,), actor)


def disable(
    store: SQLiteStore,
    ref: SkillRef,
    actor: Actor,
    reason_codes: tuple[str, ...] = (),
    policy: ValidationPolicy = DEFAULT_POLICY,
) -> None:
    """Explicit revocation (PROMOTED -> DISABLED). Curator/service only."""
    if actor.role not in policy.commit_roles:
        raise SkillForgeError(ReasonCode.COMMIT_UNAUTHORIZED.value,
                              f"role {actor.role.value} may not disable")
    codes = check_codes(reason_codes) or (ReasonCode.DISABLED.value,)
    store.append_status_event(ref, to_status=SkillStatus.DISABLED, reason_codes=codes,
                              actor=actor, expected_from=SkillStatus.PROMOTED)
