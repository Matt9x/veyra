"""Retrieval policy orchestration: validation, selection passes, conflict
attachment, budget enforcement, bundle assembly, and the content-free audit
projection.

Authority: PLAN.md v0.1-closure1.1 (§5, §9, §10, §12-§19; Closures 3, 4, 8;
1.1.1, 1.1.3, 1.1.4, 1.1.5). Pure: no filesystem, network, clock, randomness,
or model. The policy has no truth or authority
(RETRIEVAL_HAS_NO_TRUTH_OR_AUTHORITY).
"""

from __future__ import annotations

from typing import Sequence

from .contracts import (
    CANDIDATE_SCHEMA_VERSION,
    COUNTEREVIDENCE_MAX_LEADS,
    ConflictAvailability,
    ConflictBasis,
    ConflictRecord,
    Cost,
    EvidenceNeed,
    EvidenceState,
    NeedKind,
    NeedStatus,
    NeedStatusRecord,
    Novelty,
    PLAN_REVISION,
    RejectionReason,
    RejectionRecord,
    RetrievalBundle,
    RetrievalBundleRecord,
    RetrievalHistory,
    RetrievalHistoryEntry,
    RetrievalRequest,
    AuditItem,
    ScopeRelation,
    SelectionDecision,
    SelectionReason,
    SelectedEvidence,
    WithheldCounterpart,
    AccessClassification,
    canonicalize_repo_path,
    compute_content_hash,
)
from .evidence import apply_cycle, availability_of, known_hashes, update_state
from .ranking import (
    freshness_tier,
    match_need,
    near_duplicate,
    open_need_matches,
    rank_key,
    scope_within,
)
from .stop import should_continue

__all__ = [
    "retrieve",
    "select",
    "should_continue",
    "update_state",
    "to_audit_record",
    "validate_candidates",
]


def validate_candidates(candidates: Sequence[CandidateEvidence]) -> None:
    """Fail-fast host-contract enforcement (RETRIEVAL-SEMANTICS.md §4):
    hash verified, provenance present, source_ref portable."""
    for candidate in candidates:
        if compute_content_hash(candidate.content) != candidate.content_hash:
            raise ValueError(f"content_hash mismatch for candidate {candidate.candidate_id!r}")
        provenance = candidate.provenance
        if provenance is None or not provenance.provider_id or not provenance.query:
            raise ValueError(f"missing provenance for candidate {candidate.candidate_id!r}")
        canonicalize_repo_path(candidate.source_ref)


def _structural_pair(a, b) -> str | None:
    """Shared subject_key when BOTH value_summaries are KNOWN and different
    (1.1.4). subject_key equality alone proves nothing."""
    if a.subject_key is None or a.subject_key != b.subject_key:
        return None
    if a.value_summary is None or b.value_summary is None:
        return None
    if a.value_summary == b.value_summary:
        return None
    return a.subject_key


def _withheld_info(counterpart) -> WithheldCounterpart:
    return WithheldCounterpart(
        candidate_id=counterpart.candidate_id,
        source_id=counterpart.source_id,
        content_hash=counterpart.content_hash,
        access_classification=counterpart.access_classification,
        source_ref=counterpart.source_ref if counterpart.disclose_ref_safe else None,
    )


def _ce_targets(need: EvidenceNeed) -> tuple[str, ...]:
    targets = need.metadata.get("targets", ())
    if isinstance(targets, str):
        return (targets,)
    return tuple(str(t) for t in targets)


class _Selector:
    def __init__(self, request: RetrievalRequest, candidates: Sequence[CandidateEvidence]):
        self.request = request
        self.state = request.evidence_state
        self.cycle_id = self.state.budget_state.rounds_used + 1
        self.query_time = request.query_time
        self.candidates = tuple(candidates)

        self.held_by_id = {
            item.candidate.candidate_id: item.candidate for item in self.state.evidence_items
        }
        self.held_list = list(self.held_by_id.values())
        self.known = known_hashes(self.state)
        self.held_by_ref: dict[str, object] = {}
        for item in self.state.evidence_items:
            c = item.candidate
            prev = self.held_by_ref.get(c.source_ref)
            if prev is None or (c.updated_at is not None and (prev.updated_at is None or c.updated_at > prev.updated_at)):
                self.held_by_ref[c.source_ref] = c

        self.open_needs = tuple(n for n in self.state.needs if n.status is NeedStatus.OPEN)
        self.ce_needs = tuple(n for n in self.open_needs if n.kind is NeedKind.COUNTEREVIDENCE)

        self.selected_list: list[SelectedEvidence] = []
        self.selected_by_id: dict[str, CandidateEvidence] = {}
        self.rejected: dict[str, tuple[RejectionReason, ...]] = {}
        self.covered_so_far: set[str] = set()
        self.ce_covered_needs: set[str] = set()
        self.cost = Cost()

    # -- budget ----------------------------------------------------------

    def _within_budget(self, candidate) -> bool:
        budget = self.request.budget
        used = self.state.budget_state
        if budget.max_items is not None and used.items_used + self.cost.items + 1 > budget.max_items:
            return False
        if (
            budget.max_total_chars is not None
            and used.chars_used + self.cost.chars + candidate.effective_cost > budget.max_total_chars
        ):
            return False
        return True

    def _select(self, candidate, *, reason_codes, need_ids, novelty) -> None:
        self.selected_list.append(
            SelectedEvidence(
                candidate=candidate,
                reason_codes=reason_codes,
                need_ids=need_ids,
                novelty=novelty,
                provenance=candidate.provenance,
            )
        )
        self.selected_by_id[candidate.candidate_id] = candidate
        self.cost = Cost(items=self.cost.items + 1, chars=self.cost.chars + candidate.effective_cost)
        if SelectionReason.CONFLICT_ATTACHED not in reason_codes:
            self.covered_so_far.update(need_ids)
        if SelectionReason.COUNTEREVIDENCE_REQUESTED in reason_codes:
            self.ce_covered_needs.update(need_ids)

    def _is_batch_duplicate(self, candidate) -> bool:
        return any(near_duplicate(candidate, s.candidate) for s in self.selected_list)

    def _pool(self) -> list:
        return list(self.selected_by_id.values()) + self.held_list

    # -- pre-filters ------------------------------------------------------

    def _known_evidence_rejection(self, candidate) -> RejectionReason | None:
        if candidate.content_hash in self.known:
            if any(
                need.metadata.get("requires_fresh_check")
                and (m := match_need(candidate, need, self.request.scope, self.query_time)) is not None
                and m.matched
                for need in self.open_needs
            ):
                return None
            return RejectionReason.ALREADY_RETRIEVED
        held = self.held_by_ref.get(candidate.source_ref)
        if held is not None and held.content_hash != candidate.content_hash:
            return None
        for item in self.state.evidence_items:
            if near_duplicate(candidate, item.candidate):
                return RejectionReason.ALREADY_RETRIEVED
        return None

    def _topically_matches_ce(self, candidate) -> bool:
        return any(
            (m := match_need(candidate, need, self.request.scope, self.query_time)) is not None
            and m.matched
            for need in self.ce_needs
        )

    # -- opposition (Closure-3: explicit opposition only) ------------------

    def _declared_conflict_between(self, a, b) -> bool:
        return (
            b.candidate_id in a.declared_conflicts_with
            or a.candidate_id in b.declared_conflicts_with
        )

    def _opposes(self, candidate, targets: tuple[str, ...]) -> bool:
        for other in self._pool():
            if other.candidate_id == candidate.candidate_id:
                continue
            if self._declared_conflict_between(candidate, other):
                return True
            subject = _structural_pair(candidate, other)
            if subject is not None and (not targets or subject in targets):
                return True
        return False

    def _has_explicit_conflict(self, candidate) -> bool:
        return self._opposes(candidate, ())

    def _need_already_opposed(self, need) -> bool:
        targets = _ce_targets(need)
        pool = self._pool()
        for i, a in enumerate(pool):
            for b in pool[i + 1:]:
                if self._declared_conflict_between(a, b):
                    return True
                subject = _structural_pair(a, b)
                if subject is not None and (not targets or subject in targets):
                    return True
        return False

    def _novelty_of(self, candidate) -> tuple[Novelty, SelectionReason]:
        if candidate.source_ref in self.held_by_ref:
            return Novelty.REFRESHED, SelectionReason.REFRESHED_CONTENT
        for need in self.open_needs:
            if need.metadata.get("requires_fresh_check") and (m := match_need(
                candidate, need, self.request.scope, self.query_time
            )) is not None and m.matched:
                return Novelty.REFRESHED, SelectionReason.REFRESHED_CONTENT
        return Novelty.NOVEL, SelectionReason.NOVEL_EVIDENCE

    # -- passes ------------------------------------------------------------

    def run(self) -> SelectionDecision:
        matches: dict[str, list] = {}
        surviving: list = []

        for candidate in self.candidates:
            cid = candidate.candidate_id
            if not scope_within(candidate.scope, self.request.scope):
                self.rejected[cid] = (RejectionReason.OUT_OF_SCOPE,)
                continue
            if candidate.access_classification is not AccessClassification.PUBLIC:
                self.rejected[cid] = (RejectionReason.SOURCE_RESTRICTED,)
                continue
            if candidate.invalidated and not self._topically_matches_ce(candidate):
                self.rejected[cid] = (RejectionReason.KNOWN_INVALIDATED,)
                continue
            dup = self._known_evidence_rejection(candidate)
            if dup is not None:
                self.rejected[cid] = (dup,)
                continue
            surviving.append(candidate)
            matches[cid] = open_need_matches(
                candidate, self.state.needs, self.request.scope, self.query_time
            )

        # Pass 1: need coverage, ranked lexicographically (PLAN §12).
        ranked = [c for c in surviving if any(m.matched for m in matches[c.candidate_id])]
        ranked.sort(
            key=lambda c: rank_key(
                matches[c.candidate_id],
                c,
                novelty=1,
                counterevidence_bonus=1 if self._opposes(c, ()) else 0,
                query_time=self.query_time,
            )
        )
        for candidate in ranked:
            cid = candidate.candidate_id
            strong = [
                m for m in matches[cid] if m.matched and m.need_id not in self.covered_so_far
            ]
            effective = [
                m
                for m in strong
                if not m.counterevidence or self._opposes(candidate, _ce_targets_of(self.state, m.need_id))
            ]
            if not effective:
                continue
            if self._is_batch_duplicate(candidate):
                self.rejected[cid] = (RejectionReason.DUPLICATE_CONTENT,)
                continue
            if not self._within_budget(candidate):
                self.rejected[cid] = (RejectionReason.BUDGET_LIMIT,)
                continue
            need_ids = tuple(m.need_id for m in effective)
            novelty, novelty_code = self._novelty_of(candidate)
            codes = [SelectionReason.OPEN_NEED_MATCH]
            if min(int(m.priority_rank) for m in effective) == 0:
                codes.append(SelectionReason.HIGH_PRIORITY_NEED)
            if any(m.scope is ScopeRelation.EXACT for m in effective):
                codes.append(SelectionReason.SCOPE_EXACT)
            if any(m.explicit_source_types for m in effective):
                codes.append(SelectionReason.SOURCE_TYPE_MATCH)
            codes.append(novelty_code)
            fresh_code = freshness_tier(candidate, self.query_time)[1]
            if fresh_code is not None:
                codes.append(SelectionReason(fresh_code))
            if any(m.counterevidence for m in effective):
                codes.append(SelectionReason.COUNTEREVIDENCE_REQUESTED)
            self._select(candidate, reason_codes=tuple(codes), need_ids=need_ids, novelty=novelty)

        leftovers = [
            c
            for c in surviving
            if c.candidate_id not in self.selected_by_id and c.candidate_id not in self.rejected
        ]

        # Pass 2: conflict attachment (N03 — conflicts are surfaced, not dropped).
        attach = [c for c in leftovers if self._has_explicit_conflict(c)]
        attach.sort(key=lambda c: (c.effective_cost, c.candidate_id))
        for candidate in attach:
            cid = candidate.candidate_id
            leftovers.remove(candidate)
            if not self._within_budget(candidate):
                self.rejected[cid] = (RejectionReason.BUDGET_LIMIT,)
                continue
            self._select(
                candidate,
                reason_codes=(SelectionReason.CONFLICT_ATTACHED,),
                need_ids=(),
                novelty=Novelty.NOVEL,
            )

        # Pass 3: counterevidence leads (Closure-3; the need stays OPEN).
        for need in self.ce_needs:
            if need.need_id in self.ce_covered_needs:
                continue
            if self._need_already_opposed(need):
                continue
            topical = [
                c
                for c in leftovers
                if any(m.need_id == need.need_id and m.matched for m in matches[c.candidate_id])
            ]
            topical.sort(
                key=lambda c: (
                    -max(m.bucket for m in matches[c.candidate_id]),
                    c.effective_cost,
                    c.candidate_id,
                )
            )
            for candidate in topical[:COUNTEREVIDENCE_MAX_LEADS]:
                cid = candidate.candidate_id
                leftovers.remove(candidate)
                if not self._within_budget(candidate):
                    self.rejected[cid] = (RejectionReason.BUDGET_LIMIT,)
                    continue
                self._select(
                    candidate,
                    reason_codes=(SelectionReason.COUNTEREVIDENCE_LEAD,),
                    need_ids=(need.need_id,),
                    novelty=Novelty.NOVEL,
                )

        # Leftovers -> rejections with the stage-dominant code.
        for candidate in leftovers:
            cid = candidate.candidate_id
            if self._is_batch_duplicate(candidate):
                self.rejected[cid] = (RejectionReason.DUPLICATE_CONTENT,)
                continue
            ms = matches[cid]
            if any(m.matched for m in ms) or not ms:
                self.rejected[cid] = (RejectionReason.NO_NEED_COVERAGE,)
            else:
                self.rejected[cid] = (RejectionReason.LOW_MATCH,)

        return SelectionDecision(
            cycle_id=self.cycle_id,
            selected=tuple(self.selected_list),
            rejected=tuple(
                RejectionRecord(candidate_id=cid, reason_codes=codes)
                for cid, codes in sorted(self.rejected.items())
            ),
            conflicts=tuple(self._build_conflicts()),
            cost=self.cost,
        )

    def _build_conflicts(self) -> list[ConflictRecord]:
        conflicts: list[ConflictRecord] = []
        keys: set[frozenset] = set()

        def add(a_id, b_id, basis, availability, subject, withheld) -> None:
            key = frozenset((a_id, b_id, basis.value))
            if key in keys:
                return
            keys.add(key)
            first, second = sorted((a_id, b_id))
            conflicts.append(
                ConflictRecord(
                    conflict_id=f"cf-{self.cycle_id:03d}-{len(conflicts):03d}",
                    a_candidate_id=first,
                    b_candidate_id=second,
                    basis=basis,
                    subject_key=subject,
                    availability=availability,
                    withheld=withheld,
                    cycle_id=self.cycle_id,
                )
            )

        selected_list = list(self.selected_by_id.values())
        for candidate in selected_list:
            for target_id in candidate.declared_conflicts_with:
                if target_id == candidate.candidate_id:
                    continue
                if target_id in self.selected_by_id:
                    add(target_id, candidate.candidate_id, ConflictBasis.DECLARED, ConflictAvailability.AVAILABLE, None, None)
                elif target_id in self.held_by_id:
                    held = self.held_by_id[target_id]
                    avail = availability_of(held.access_classification)
                    withheld = _withheld_info(held) if avail is ConflictAvailability.WITHHELD else None
                    add(target_id, candidate.candidate_id, ConflictBasis.DECLARED, avail, None, withheld)
                else:
                    add(target_id, candidate.candidate_id, ConflictBasis.DECLARED, ConflictAvailability.UNAVAILABLE, None, None)
            for held in self.held_list:
                if held.candidate_id in candidate.declared_conflicts_with:
                    avail = availability_of(held.access_classification)
                    withheld = _withheld_info(held) if avail is ConflictAvailability.WITHHELD else None
                    add(held.candidate_id, candidate.candidate_id, ConflictBasis.DECLARED, avail, None, withheld)
                elif candidate.candidate_id in held.declared_conflicts_with:
                    avail = availability_of(held.access_classification)
                    withheld = _withheld_info(held) if avail is ConflictAvailability.WITHHELD else None
                    add(held.candidate_id, candidate.candidate_id, ConflictBasis.DECLARED, avail, None, withheld)
                subject = _structural_pair(candidate, held)
                if subject is not None:
                    avail = availability_of(held.access_classification)
                    withheld = _withheld_info(held) if avail is ConflictAvailability.WITHHELD else None
                    add(held.candidate_id, candidate.candidate_id, ConflictBasis.STRUCTURAL, avail, subject, withheld)
            for other in selected_list:
                if other.candidate_id == candidate.candidate_id:
                    continue
                if other.candidate_id in candidate.declared_conflicts_with:
                    add(other.candidate_id, candidate.candidate_id, ConflictBasis.DECLARED, ConflictAvailability.AVAILABLE, None, None)
                subject = _structural_pair(candidate, other)
                if subject is not None:
                    add(other.candidate_id, candidate.candidate_id, ConflictBasis.STRUCTURAL, ConflictAvailability.AVAILABLE, subject, None)

        conflicts.sort(key=lambda r: r.conflict_id)
        return conflicts


def _ce_targets_of(state: EvidenceState, need_id: str) -> tuple[str, ...]:
    for need in state.needs:
        if need.need_id == need_id:
            return _ce_targets(need)
    return ()


def select(request: RetrievalRequest, candidates: Sequence) -> SelectionDecision:
    validate_candidates(candidates)
    return _Selector(request, candidates).run()


def _assemble(request: RetrievalRequest, decision: SelectionDecision, post_state, stop: StopDecision) -> RetrievalBundle:
    involved: dict[str, tuple[str, ...]] = {}
    for record in decision.conflicts:
        for cid in (record.a_candidate_id, record.b_candidate_id):
            involved[cid] = tuple(sorted(set(involved.get(cid, ())) | {record.conflict_id}))
    selected_items = tuple(
        s.model_copy(update={"conflict_context": involved.get(s.candidate.candidate_id, ())})
        for s in decision.selected
    )
    covered = tuple(
        NeedStatusRecord(need_id=n.need_id, status=n.status)
        for n in post_state.needs
        if n.status in (NeedStatus.COVERED, NeedStatus.CONTESTED)
    )
    remaining = tuple(
        NeedStatusRecord(need_id=n.need_id, status=n.status)
        for n in post_state.needs
        if n.status in (NeedStatus.OPEN, NeedStatus.BLOCKED)
    )
    return RetrievalBundle(
        request_id=request.request_id,
        cycle_id=decision.cycle_id,
        query=request.query,
        selected_items=selected_items,
        attached_conflicts=decision.conflicts,
        covered_needs=covered,
        remaining_needs=remaining,
        rejected_candidates=decision.rejected,
        cost=decision.cost,
        stop_decision=stop,
    )


def retrieve(request: RetrievalRequest, candidates: Sequence) -> RetrievalBundle:
    """One-shot pure cycle: validate → match/rank → select → apply → stop."""
    decision = select(request, candidates)
    post = apply_cycle(
        request.evidence_state,
        cycle_id=decision.cycle_id,
        selected=decision.selected,
        conflicts=decision.conflicts,
        cost=decision.cost,
        query=request.query,
        rejected_count=len(decision.rejected),
    )
    entry = RetrievalHistoryEntry(
        cycle_id=decision.cycle_id,
        query=request.query,
        selected_candidate_ids=tuple(s.candidate.candidate_id for s in decision.selected),
        covered_need_ids=tuple(
            dict.fromkeys(nid for s in decision.selected for nid in s.need_ids)
        ),
        rejected_count=len(decision.rejected),
        cost_items=decision.cost.items,
        cost_chars=decision.cost.chars,
    )
    with_entry = post.history.appended(entry)
    stop = should_continue(post.model_copy(update={"history": with_entry}))
    final_history = RetrievalHistory(entries=with_entry.entries[:-1] + (entry.model_copy(update={"stop_state": stop.state}),))
    post = post.model_copy(update={"history": final_history})
    return _assemble(request, decision, post, stop)


def to_audit_record(bundle: RetrievalBundle) -> RetrievalBundleRecord:
    """Content-free persisted projection (Closure-5). Deterministic; no inverse."""
    items = tuple(
        AuditItem(
            candidate_id=s.candidate.candidate_id,
            source_id=s.candidate.source_id,
            source_ref=s.candidate.source_ref,
            content_hash=s.candidate.content_hash,
            byte_length=len(s.candidate.content),
            access_classification=s.candidate.access_classification,
            reason_codes=tuple(rc.value for rc in s.reason_codes),
            need_ids=s.need_ids,
            novelty=s.novelty,
            provenance=s.provenance,
        )
        for s in bundle.selected_items
    )
    return RetrievalBundleRecord(
        request_id=bundle.request_id,
        cycle_id=bundle.cycle_id,
        policy_version=bundle.policy_version,
        candidate_schema_version=bundle.candidate_schema_version,
        plan_revision=PLAN_REVISION,
        selected_items=items,
        attached_conflicts=bundle.attached_conflicts,
        covered_needs=bundle.covered_needs,
        remaining_needs=bundle.remaining_needs,
        rejected_candidates=bundle.rejected_candidates,
        cost=bundle.cost,
        stop_decision=bundle.stop_decision,
    )
